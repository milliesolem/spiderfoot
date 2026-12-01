# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_blockcypher
# Purpose:      SpiderFoot plug-in to look up the balance of Litecoin, Dogecoin
#               and Dash addresses by querying the BlockCypher API.
#
# Created:     2026-12-01
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from spiderfoot import cryptocurrency

# Address event type -> BlockCypher coin. Every one of these coins counts in
# 10^8 base units (litoshi, koinu, duff), as BlockCypher's docs state.
CHAINS = {
    'LITECOIN_ADDRESS': 'ltc',
    'DOGECOIN_ADDRESS': 'doge',
    'DASH_ADDRESS': 'dash',
}
DECIMALS = 8


class sfp_blockcypher(SpiderFootPlugin):

    meta = {
        'name': "BlockCypher",
        'summary': "Queries BlockCypher to find the balance of identified Litecoin, Dogecoin and Dash addresses.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://www.blockcypher.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.blockcypher.com/dev/bitcoin/#address-balance-endpoint",
                "https://www.blockcypher.com/dev/bitcoin/#rate-limits-and-tokens",
                "https://www.blockcypher.com/dev/bitcoin/#restful-resources"
            ],
            'apiKeyInstructions': [
                "A token is optional: without one BlockCypher allows 3 requests per second and 100 per hour",
                "Visit https://accounts.blockcypher.com/ and choose Sign Up",
                "Register a free account and confirm your email address",
                "Log in: your token is shown on the account dashboard",
            ],
            'favIcon': "https://www.blockcypher.com/dev/images/favicon-32x32-633cd4aa.png",
            'logo': "https://www.blockcypher.com/dev/images/logo-9ea4af1c.svg",
            'description': "BlockCypher is a blockchain web service that runs its own nodes for Bitcoin, "
            "Litecoin, Dogecoin and Dash.\n"
            "Its address balance endpoint returns the confirmed and unconfirmed balance, total received "
            "and number of transactions of an address. Requests without a token are served under the "
            "free tier's limits of 3 per second and 100 per hour; a free token does not raise them.\n"
            "A DigiByte or PIVX address starting with D is written the same way as a Dogecoin one; "
            "its Dogecoin balance says nothing about what it holds on those chains.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': "Optional BlockCypher token.",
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
        return list(CHAINS)

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [cryptocurrency.COINS[t].balance for t in CHAINS]

    def queryBalance(self, chain: str, address: str):
        url = f"https://api.blockcypher.com/v1/{chain}/main/addrs/{urllib.parse.quote(address, safe='')}/balance"
        # The token goes in the query string; sflib masks token= in what it logs
        if self.opts['api_key']:
            url += "?" + urllib.parse.urlencode({'token': self.opts['api_key']})

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        time.sleep(self.opts['pause'])

        if res['code'] == '429':
            # {"error": "Limits reached."}, also the answer to a token it does not know
            if self.opts['api_key']:
                self.error("BlockCypher rate limit reached, or the BlockCypher token is not valid")
            else:
                self.error("BlockCypher rate limit reached (100 requests per hour without a paid plan)")
            self.errorState = True
            return None

        if res['code'] in ['401', '403'] or str(res['code']).startswith('5'):
            self.error(f"Unexpected HTTP response code {res['code']} from BlockCypher")
            self.errorState = True
            return None

        if res['code'] != '200':
            # 404 {"error": "Wallet <address> not found"} for addresses it does not recognise
            self.info(f"No BlockCypher data found for {address} (HTTP {res['code']})")
            return None

        if not res['content']:
            self.info(f"No BlockCypher data found for {address}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from BlockCypher: {e}")
            return None

        if not isinstance(data, dict):
            self.debug(f"Unexpected BlockCypher response for {address}")
            return None

        return data

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        chain = CHAINS.get(eventName)
        if not chain:
            return

        if not cryptocurrency.validate(eventName, eventData):
            self.debug(f"Skipping {eventData}, not a valid {cryptocurrency.COINS[eventName].label}")
            return

        # Bech32 Litecoin addresses are case-insensitive; BlockCypher takes them in lower case
        address = cryptocurrency.canonical(eventName, eventData)

        if address in self.results:
            self.debug(f"Skipping {address}, already checked.")
            return

        self.results[address] = True

        data = self.queryBalance(chain, address)
        if data is None:
            return

        if data.get('address') != address:
            self.debug(f"BlockCypher answered for another address than {address}")
            return

        # final_balance counts unconfirmed transactions, as blockchain.info's does
        balance = data.get('final_balance')
        if not isinstance(balance, int) or isinstance(balance, bool) or balance < 0:
            self.debug(f"BlockCypher returned a non-numeric balance for {address}: {balance}")
            return

        coin = cryptocurrency.COINS[eventName]
        evt = SpiderFootEvent(coin.balance, f"{cryptocurrency.format_amount(balance, DECIMALS)} {coin.ticker}",
                              self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_blockcypher class
