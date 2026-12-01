# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tonapi
# Purpose:      SpiderFoot plug-in to look up TON wallets with tonapi.io: TON and
#               USDT balances, scam flags, and the Telegram usernames (Fragment
#               NFTs) and TON DNS names of the wallet.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# 1 TON is 10^9 nanotons
TON_DECIMALS = 9

# Tether's USDT jetton (EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs), 6 decimals
USDT_JETTON = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs'
USDT_DECIMALS = 6

# The NFT collection of Telegram usernames sold on Fragment
TELEGRAM_USERNAMES = 'EQCA14o1-VWhS2efqoh_9M1b_A9DtKTuoqfmkn83AbJzwnPi'

# Without a key the documented limit is one request per second, or per four
# seconds on another page; a throttled request is retried once after this.
RETRY_WAIT = 4

# Telegram usernames: a letter, then letters, digits and underscores, 4 to 32 in all.
# Their TON DNS names are "<username>.t.me".
USERNAME_DNS_RE = re.compile(r'([a-z][a-z0-9_]{3,31})\.t\.me')
DNS_LABEL_RE = re.compile(r'[a-z0-9-]{1,126}')


class sfp_tonapi(SpiderFootPlugin):

    meta = {
        'name': "Tonapi",
        'summary': "Queries tonapi.io to find the TON and USDT balances, scam flags, Telegram usernames "
        "and TON DNS names of identified TON wallets.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://tonapi.io/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://docs.tonconsole.com/tonapi/rest-api",
                "https://github.com/tonkeeper/opentonapi/blob/master/api/openapi.yml",
                "https://fragment.com/about"
            ],
            'apiKeyInstructions': [
                "A key is optional: without one tonapi.io serves one request every one to four seconds",
                "Visit https://tonconsole.com/ and create an account",
                "Create a project and open its Tonapi section",
                "Create an API key and copy it",
            ],
            'favIcon': "https://tonapi.io/favicon.ico",
            'logo': "https://tonapi.io/favicon.ico",
            'description': "Tonapi, by the makers of the Tonkeeper wallet, indexes The Open Network (TON), "
            "the blockchain Telegram's wallet runs on.\n"
            "For a wallet it returns the TON balance, jetton (token) balances such as USDT, whether "
            "Tonkeeper marks the address as a scam, and the NFTs it owns, including the Telegram "
            "usernames sold as NFTs on Fragment, and the TON DNS (.ton and .t.me) names that point to it. "
            "All methods work without an API key at a low rate.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1,
        'usernames': True,
        'max_usernames': 25
    }

    # Option descriptions
    optdescs = {
        'api_key': "Optional tonapi.io API key from TON Console.",
        'pause': "Number of seconds to wait between each API call.",
        'usernames': "Look up the Telegram usernames (Fragment NFTs) a wallet owns and the TON DNS names that point to it.",
        'max_usernames': "Maximum number of Telegram usernames to report for one wallet. Collectors own hundreds."
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["TON_ADDRESS"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["TON_BALANCE", "MALICIOUS_CRYPTOCURRENCY_ADDRESS", "SOCIAL_MEDIA", "DESCRIPTION_ABSTRACT"]

    @staticmethod
    def isTonDomain(name: str) -> bool:
        """A .ton name, such as "foundation.ton" or "wallet.foundation.ton".

        Args:
            name (str): DNS name

        Returns:
            bool: name is a .ton name
        """
        labels = name.split('.')
        return len(labels) > 1 and labels[-1] == 'ton' and all(DNS_LABEL_RE.fullmatch(label) for label in labels)

    def query(self, path: str, params: dict = None, retry: bool = True):
        """GET a tonapi.io v2 path.

        Args:
            path (str): path below /v2/
            params (dict): query parameters
            retry (bool): retry once after a pause when throttled

        Returns:
            dict: the answer; None on errors and when the item does not exist (404)
        """
        url = f"https://tonapi.io/v2/{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)

        headers = {'Accept': 'application/json'}
        if self.opts['api_key']:
            headers['Authorization'] = f"Bearer {self.opts['api_key']}"

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            headers=headers
        )

        time.sleep(self.opts['pause'])

        if res['code'] == '429':
            if retry:
                self.debug(f"tonapi.io throttled the request for {path}, retrying")
                time.sleep(max(float(self.opts['pause']), RETRY_WAIT))
                return self.query(path, params, retry=False)
            self.error("You are being rate-limited by tonapi.io")
            self.errorState = True
            return None

        if res['code'] in ['401', '403']:
            self.error("Invalid tonapi.io API key.")
            self.errorState = True
            return None

        if str(res['code']).startswith('5'):
            self.error(f"tonapi.io service unavailable (HTTP {res['code']})")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 400 {"error":"can't decode address ..."}; 404 {"error":"account ... has no jetton wallet ..."}
            self.debug(f"No tonapi.io data for {path} (HTTP {res['code']})")
            return None

        try:
            data = json.loads(res['content'] or '')
        except Exception as e:
            self.debug(f"Error processing JSON response from tonapi.io: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected tonapi.io response for {path}")
            return None

        return data

    def usdtBalance(self, address: str):
        """USDT held by the wallet, in its smallest unit, or None."""
        data = self.query(f"accounts/{address}/jettons/{USDT_JETTON}")
        if data is None:
            return None

        jetton = data.get('jetton')
        balance = data.get('balance')
        if not isinstance(jetton, dict) or jetton.get('address') != cryptocurrency.ton_raw(USDT_JETTON):
            return None
        if not isinstance(balance, str) or not balance.isascii() or not balance.isdigit():
            return None
        return int(balance)

    def ownedUsernames(self, address: str, raw: str) -> list:
        """Telegram usernames whose NFT the wallet owns itself (not through a sale contract)."""
        data = self.query(f"accounts/{address}/nfts",
                          {'collection': TELEGRAM_USERNAMES, 'limit': int(self.opts['max_usernames'])})
        if data is None or not isinstance(data.get('nft_items'), list):
            return []

        names = []
        for item in data['nft_items']:
            if not isinstance(item, dict):
                continue
            collection = item.get('collection') or {}
            owner = item.get('owner') or {}
            if not isinstance(collection, dict) or not isinstance(owner, dict):
                continue
            if collection.get('address') != cryptocurrency.ton_raw(TELEGRAM_USERNAMES) or owner.get('address') != raw:
                continue
            m = USERNAME_DNS_RE.fullmatch(str(item.get('dns') or ''))
            if m:
                names.append(m.group(1))
        return names

    def dnsNames(self, address: str) -> list:
        """The TON DNS names whose wallet record points to the wallet (.ton and .t.me)."""
        data = self.query(f"accounts/{address}/dns/backresolve")
        if data is None or not isinstance(data.get('domains'), list):
            return []
        return [d for d in data['domains'] if isinstance(d, str)]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        # Scan targets may be in the raw form ("0:<hex>"), which has no checksum
        if cryptocurrency.detect(eventData) != 'TON_ADDRESS':
            self.debug(f"Skipping {eventData}, not a valid TON address")
            return

        # The bounceable and non-bounceable forms are the same wallet
        raw = cryptocurrency.ton_raw(eventData)
        if raw in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[raw] = True

        # Standard base64 ("+" and "/") goes into the URL path as base64url
        address = cryptocurrency.canonical('TON_ADDRESS', eventData)

        account = self.query(f"accounts/{address}")
        if account is None:
            return

        if account.get('address') != raw:
            self.debug(f"tonapi.io answered for another account than {eventData}")
            return

        if account.get('status') == 'nonexist':
            self.info(f"No TON account for {eventData} (never received anything)")
            return

        balance = account.get('balance')
        if not isinstance(balance, int) or isinstance(balance, bool) or balance < 0:
            self.debug(f"tonapi.io returned a non-numeric balance for {eventData}: {balance}")
            return

        self.notifyListeners(SpiderFootEvent(
            "TON_BALANCE", f"{cryptocurrency.format_amount(balance, TON_DECIMALS)} TON", self.__name__, event))

        if account.get('is_scam') is True:
            url = f"https://tonviewer.com/{urllib.parse.quote(address, safe=':')}"
            self.notifyListeners(SpiderFootEvent(
                "MALICIOUS_CRYPTOCURRENCY_ADDRESS",
                f"Tonapi [{eventData}] marked as a scam by Tonkeeper\n<SFURL>{url}</SFURL>",
                self.__name__, event))

        usdt = self.usdtBalance(address)
        if usdt:
            self.notifyListeners(SpiderFootEvent(
                "TON_BALANCE", f"{cryptocurrency.format_amount(usdt, USDT_DECIMALS)} USDT", self.__name__, event))

        if self.errorState:
            return

        usernames = []
        domains = []
        if self.opts['usernames'] and int(self.opts['max_usernames']) > 0:
            usernames = self.ownedUsernames(address, raw)
            for name in ([] if self.errorState else self.dnsNames(address)):
                m = USERNAME_DNS_RE.fullmatch(name)
                if m:
                    usernames.append(m.group(1))
                elif self.isTonDomain(name):
                    domains.append(name)

        # A wallet's name is its own .ton domain or a label from Tonkeeper's list of known accounts
        name = account.get('name')
        if isinstance(name, str) and name.strip() and name.isprintable() and name not in domains \
                and not USERNAME_DNS_RE.fullmatch(name):
            self.notifyListeners(SpiderFootEvent(
                "DESCRIPTION_ABSTRACT", f"TON account name: {name.strip()}", self.__name__, event))

        if domains:
            self.notifyListeners(SpiderFootEvent(
                "DESCRIPTION_ABSTRACT", f"TON DNS names: {', '.join(sorted(set(domains)))}", self.__name__, event))

        # The wallet owns these usernames, or their owners point them at it.
        # sfp_telegram looks each one up.
        reported = []
        for username in usernames:
            if username in reported:
                continue
            if len(reported) >= int(self.opts['max_usernames']):
                self.info(f"{eventData} has more than {self.opts['max_usernames']} Telegram usernames; the rest are skipped")
                break
            reported.append(username)
            self.notifyListeners(SpiderFootEvent(
                "SOCIAL_MEDIA", f"Telegram: <SFURL>https://t.me/{username}</SFURL>", self.__name__, event))

# End of sfp_tonapi class
