# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_trongrid
# Purpose:      SpiderFoot plug-in to look up the TRX and stablecoin (USDT, USDC,
#               USDD) balances of Tron addresses by querying TronGrid.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# 1 TRX is 1,000,000 sun
TRX_DECIMALS = 6

# TRC-20 tokens reported besides TRX: contract -> (symbol, decimals), as the
# contracts' own symbol() and decimals() return them (checked 2026-12-01).
# Any other token an address holds is left out: airdropped scam tokens with
# made-up balances are common.
TOKENS = {
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t': ('USDT', 6),
    'TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8': ('USDC', 6),
    # USDD's current contract, named "Usdd Stablecoin" (1,164 million USDD on 2026-12-01)
    'TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz': ('USDD', 18),
    # its first contract, named "Decentralized USD" (7.1 million USDD left), whose
    # symbol() is USDD too; reported as "USDD (old)" to tell the two apart
    'TPYmHEhy5n8TCEfYGqW2rPxsghSfzghPDn': ('USDD (old)', 18),
}


class sfp_trongrid(SpiderFootPlugin):

    meta = {
        'name': "TronGrid",
        'summary': "Queries TronGrid to find the TRX, USDT, USDC and USDD balances of identified Tron addresses.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.trongrid.io/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://developers.tron.network/reference/get-account-info-by-address",
                "https://developers.tron.network/reference/select-network",
                "https://developers.tron.network/reference/rate-limits"
            ],
            'apiKeyInstructions': [
                "A key is optional: without one TronGrid serves requests at a lower rate per IP address",
                "Visit https://www.trongrid.io/ and sign up or log in",
                "Open the API key list in the TronGrid console",
                "Create an API key and copy it",
            ],
            'favIcon': "https://www.trongrid.io/favicon.png",
            'logo': "https://www.trongrid.io/favicon.png",
            'description': "TronGrid is the TRON network's hosted API service, run by the TRON DAO.\n"
            "Its account endpoint returns an address's TRX balance and its TRC-20 token balances, "
            "such as Tether (USDT), the most used stablecoin on Tron. Requests without an API key "
            "are rate-limited by IP address.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': "Optional TronGrid API key (sent in the TRON-PRO-API-KEY header).",
        'pause': "Number of seconds to wait between each API call."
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
        return ["TRON_ADDRESS"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["TRON_BALANCE", "DESCRIPTION_ABSTRACT"]

    def queryAccount(self, address: str, retry: bool = True):
        headers = {'Accept': 'application/json'}
        if self.opts['api_key']:
            headers['TRON-PRO-API-KEY'] = self.opts['api_key']

        res = self.sf.fetchUrl(
            f"https://api.trongrid.io/v1/accounts/{urllib.parse.quote(address, safe='')}",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            headers=headers
        )

        time.sleep(self.opts['pause'])

        # Rate-limited requests are answered with 429 or 403, to be retried
        # after a pause: {"success":false,"error":"The key exceeds the frequency limit",...}
        if res['code'] in ['403', '429']:
            if retry:
                self.debug(f"TronGrid throttled the request for {address}, retrying")
                time.sleep(max(float(self.opts['pause']), 1))
                return self.queryAccount(address, retry=False)
            self.error(f"You are being rate-limited by TronGrid (HTTP {res['code']})")
            self.errorState = True
            return None

        # {"Error":"ApiKey not exists"}
        if res['code'] == '401':
            self.error("Invalid TronGrid API key.")
            self.errorState = True
            return None

        if str(res['code']).startswith('5'):
            self.error(f"TronGrid service unavailable (HTTP {res['code']})")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 400 {"success":false,"error":"A valid account address is required.",...}
            self.info(f"No TronGrid data found for {address} (HTTP {res['code']})")
            return None

        if not res['content']:
            self.info(f"No TronGrid data found for {address}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from TronGrid: {e}")
            return None

        if not isinstance(data, dict) or data.get('success') is not True or not isinstance(data.get('data'), list):
            self.debug(f"Unexpected TronGrid response for {address}")
            return None

        # An address that never received TRX has no account: "data": []
        if not data['data']:
            self.info(f"No Tron account for {address} (never activated)")
            return None

        account = data['data'][0]
        if not isinstance(account, dict):
            self.debug(f"Unexpected TronGrid response for {address}")
            return None

        return account

    @staticmethod
    def tokenBalances(account: dict) -> list:
        """The known TRC-20 tokens an account holds, in the order of TOKENS.

        Args:
            account (dict): TronGrid account

        Returns:
            list: (symbol, decimals, amount) tuples, for amounts above zero
        """
        held = dict()
        # "trc20": [{"<contract>": "<amount in the token's smallest unit>"}, ...]
        for entry in account.get('trc20') or []:
            if not isinstance(entry, dict):
                continue
            for contract, amount in entry.items():
                if contract in TOKENS and isinstance(amount, str) and amount.isascii() and amount.isdigit():
                    held[contract] = int(amount)

        return [TOKENS[c] + (held[c],) for c in TOKENS if held.get(c)]

    @staticmethod
    def accountName(account: dict):
        """The name the owner gave the account on chain (hex-encoded UTF-8), if any."""
        try:
            name = bytes.fromhex(account.get('account_name') or '').decode('utf-8').strip()
        except (TypeError, ValueError):
            return None
        if not name or not name.isprintable():
            return None
        return name

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not cryptocurrency.validate('TRON_ADDRESS', eventData):
            self.debug(f"Skipping {eventData}, not a valid Tron address")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        account = self.queryAccount(eventData)
        if account is None:
            return

        # A zero balance is left out of the account, as protobuf leaves out zero values
        balance = account.get('balance', 0)
        if not isinstance(balance, int) or isinstance(balance, bool) or balance < 0:
            self.debug(f"TronGrid returned a non-numeric balance for {eventData}: {balance}")
            return

        evt = SpiderFootEvent("TRON_BALANCE", f"{cryptocurrency.format_amount(balance, TRX_DECIMALS)} TRX",
                              self.__name__, event)
        self.notifyListeners(evt)

        for symbol, decimals, amount in self.tokenBalances(account):
            evt = SpiderFootEvent("TRON_BALANCE", f"{cryptocurrency.format_amount(amount, decimals)} {symbol}",
                                  self.__name__, event)
            self.notifyListeners(evt)

        name = self.accountName(account)
        if name:
            evt = SpiderFootEvent("DESCRIPTION_ABSTRACT", f"Tron account name: {name}", self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_trongrid class
