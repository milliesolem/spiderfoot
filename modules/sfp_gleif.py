# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_gleif
# Purpose:     Search the Global LEI Index for company information using
#              Global Legal Entity Identifier Foundation (GLEIF) search API.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-06-21
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import unicodedata
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_gleif(SpiderFootPlugin):

    meta = {
        'name': "GLEIF",
        'summary': "Look up company information from Global Legal Entity Identifier Foundation (GLEIF).",
        'flags': [],
        'useCases': ["Passive", "Footprint", "Investigate"],
        'categories': ["Search Engines"],
        'dataSource': {
            'website': "https://search.gleif.org/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://www.gleif.org/en/lei-data/gleif-api",
                "https://documenter.getpostman.com/view/7679680/SVYrrxuU",
            ],
            'favIcon': "https://www.gleif.org/favicon.ico",
            'logo': "https://search.gleif.org/static/img/gleif-logo.svg",
            'description': "The Global Legal Entity Identifier Foundation (GLEIF) Global LEI Index contains "
            "historical and current LEI records including related reference data in one authoritative, central repository."
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None
    errorState = False

    # Words an autocompletion may add after the searched name and still be the
    # same entity, e.g. "Koç Holding" -> "Koç Holding A.Ş.".
    MAX_EXTRA_WORDS = 3

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["COMPANY_NAME", "LEI"]

    def producedEvents(self):
        return ["COMPANY_NAME", "LEI", "PHYSICAL_ADDRESS", "RAW_RIR_DATA"]

    def request(self, url, timeout=None):
        """Fetch a GLEIF API URL and return the decoded JSON body.

        Args:
            url (str): API URL
            timeout (int): request timeout

        Returns:
            dict: response body, or None
        """
        headers = {
            'Accept': 'application/vnd.api+json'
        }

        res = self.sf.fetchUrl(
            url,
            timeout=timeout or self.opts['_fetchtimeout'],
            headers=headers,
            useragent=self.opts['_useragent']
        )

        if not res:
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by GLEIF.")
            return None

        if res['code'] == "404":
            return None

        if res['code'] != "200":
            self.debug(f"Unexpected HTTP response code {res['code']} from GLEIF")
            return None

        try:
            results = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(results, dict):
            return None

        return results

    def searchLegalName(self, qry):
        """Fuzzy search for legal entity by name

        Args:
            qry (str): legal entity name

        Returns:
            list: search results
        """

        params = urllib.parse.urlencode({
            'q': qry,
            'field': "entity.legalName"
        })

        results = self.request(f"https://api.gleif.org/api/v1/fuzzycompletions?{params}", timeout=30)
        if not results:
            return None

        data = results.get('data')
        if not data or not isinstance(data, list):
            return None

        return data

    def searchAutocompletions(self, qry):
        """Search for legal entity name autocompletions

        Args:
            qry (str): legal entity name

        Returns:
            list: search results
        """

        params = urllib.parse.urlencode({
            'q': qry,
            'field': "fulltext"
        })

        results = self.request(f"https://api.gleif.org/api/v1/autocompletions?{params}", timeout=30)
        if not results:
            return None

        data = results.get('data')
        if not data or not isinstance(data, list):
            return None

        return data

    def retrieveRecord(self, lei):
        results = self.request(f"https://api.gleif.org/api/v1/lei-records/{lei}")

        if not results:
            self.debug(f"No record for LEI: {lei}")
            return None

        data = results.get('data')

        if not data or not isinstance(data, dict):
            return None

        return data

    @staticmethod
    def normalizeName(name):
        """Normalise a company name for comparison.

        Case, accents, punctuation and the Turkish dotless/dotted i are ignored,
        so "TÜRK HAVA YOLLARI" and "Türk Hava Yolları" compare equal.

        Args:
            name (str): company name

        Returns:
            str: normalised name
        """
        if not name:
            return ''

        name = name.replace('ı', 'i').replace('İ', 'I')
        name = unicodedata.normalize('NFKD', name)
        name = ''.join(c for c in name if not unicodedata.combining(c))
        name = re.sub(r'[^\w\s]', '', name.casefold())
        return ' '.join(name.split())

    def nameMatches(self, qry, candidate):
        """Check whether an autocompletion names the searched entity.

        Fulltext autocompletions also match other entities sharing a word and
        entities whose address contains the term, so only accept the searched
        name itself, optionally followed by a short suffix such as a legal form.

        Args:
            qry (str): searched company name
            candidate (str): autocompletion value

        Returns:
            bool
        """
        q = self.normalizeName(qry)
        c = self.normalizeName(candidate)

        if not q or not c:
            return False

        if c == q:
            return True

        if not c.startswith(q + ' '):
            return False

        return len(c[len(q):].split()) <= self.MAX_EXTRA_WORDS

    @staticmethod
    def formatAddress(address):
        if not isinstance(address, dict):
            return None

        lines = address.get('addressLines')
        if not lines:
            return None

        address_lines = ', '.join(filter(None, lines))
        location = ', '.join(
            filter(
                None,
                [
                    address_lines,
                    address.get('city'),
                    address.get('region'),
                    address.get('country'),
                    address.get('postalCode')
                ]
            )
        )

        return location or None

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Legal names this module found are already resolved to their LEI
        if eventName == "COMPANY_NAME" and srcModuleName == "sfp_gleif":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        self.results[eventData] = True

        # LEI to the event its record details should be attached to
        leis = dict()

        if eventName == "LEI":
            if not SpiderFootHelpers.validLEI(eventData):
                self.debug(f"Invalid LEI: {eventData}")
                return
            leis[eventData] = event
        elif eventName == "COMPANY_NAME":
            res = self.searchAutocompletions(eventData)

            if res is None:
                self.debug(f"Found no results for {eventData}")
                return

            e = SpiderFootEvent("RAW_RIR_DATA", json.dumps(res), self.__name__, event)
            self.notifyListeners(e)

            for record in res:
                if not isinstance(record, dict):
                    continue

                value = (record.get('attributes') or {}).get('value')
                if not self.nameMatches(eventData, value):
                    self.debug(f"Autocompletion '{value}' does not match {eventData}, skipping")
                    continue

                relationships = record.get('relationships')
                if not relationships:
                    continue

                lei_records = relationships.get('lei-records')
                if not lei_records:
                    continue

                data = lei_records.get('data')
                if not data:
                    continue

                lei = data.get('id')
                if not SpiderFootHelpers.validLEI(lei):
                    continue

                if lei in self.results or lei in leis:
                    continue

                self.results[lei] = True

                e = SpiderFootEvent("LEI", lei, self.__name__, event)
                self.notifyListeners(e)
                leis[lei] = e

            self.info(f"Found {len(leis)} LEIs matching {eventData}")
        else:
            return

        for lei, lei_event in leis.items():
            res = self.retrieveRecord(lei)
            if not res:
                self.debug(f"Found no results for {lei}")
                continue

            attributes = res.get('attributes')
            if not attributes:
                continue

            entity = attributes.get('entity')
            if not entity:
                continue

            legal_name = entity.get('legalName')
            if isinstance(legal_name, dict):
                # Current records use 'name'; earlier API versions used 'value'
                entity_name = legal_name.get('name') or legal_name.get('value')
                if entity_name and entity_name != eventData:
                    e = SpiderFootEvent("COMPANY_NAME", entity_name, self.__name__, lei_event)
                    self.notifyListeners(e)

            addresses = list()

            for key in ['legalAddress', 'headquartersAddress']:
                location = self.formatAddress(entity.get(key))
                if location and location not in addresses:
                    addresses.append(location)

            for address in addresses:
                e = SpiderFootEvent("PHYSICAL_ADDRESS", address, self.__name__, lei_event)
                self.notifyListeners(e)

# End of sfp_gleif class
