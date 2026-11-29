# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_stackoverflow
# Purpose:      Search StackOverflow for any mentions of a target domain name
#
# Author:      Jess Williams <jesscia_williams0@protonmail.com>
#
# Created:     2021-12-12
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import html
import ipaddress
import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, SpiderFootPlugin


class sfp_stackoverflow(SpiderFootPlugin):

    meta = {
        'name': "StackOverflow",
        'summary': "Search StackOverflow for any mentions of a target domain. Returns potentially related information.",
        'flags': ["errorprone", "apikey-optional"],
        'useCases': ["Passive"],
        'categories': ["Content Analysis"],
        'dataSource': {
            'website': "https://www.stackexchange.com",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://api.stackexchange.com/docs"
            ],
            'apiKeyInstructions': [
                "Visit https://stackapps.com/apps/oauth/register",
                "Fill out the details in the form with as much details as you're comfortable with.",
                "The OAuth Domain can either be a valid domain you own or control, or stackexchange.com.",
                "Select 'Register Your Application'.",
                "Under the Title 'Key' is your API key, use this for an increased request quota."
            ],
            'favIcon': "https://cdn.sstatic.net/Sites/stackoverflow/Img/favicon.ico?v=ec617d715196",
            'logo': "https://cdn.sstatic.net/Sites/stackoverflow/Img/apple-touch-icon.png",
            'description': "StackOverflow is a knowledge sharing public platform for IT professionals "
            "and students where users can post questions and get answers from other users."
        }
    }

    # Default Options
    opts = {
        'api_key': '',
    }

    # Option descriptions
    optdescs = {
        "api_key": "StackApps has an optional API key. Using an API key will increase the amount of requests allowed."
    }

    # Results Tracking
    results = None

    # Tracking the error state of the module
    errorState = False

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME"]

    # What events this module produces
    def producedEvents(self):
        return [
            "RAW_RIR_DATA",
            "EMAILADDR",
            "AFFILIATE_EMAILADDR",
            "USERNAME",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS"
        ]

    def query(self, path, params):
        """Call one Stack Exchange API 2.3 method on the stackoverflow site."""
        params = dict(params, site="stackoverflow")
        if self.opts['api_key']:
            params['key'] = self.opts['api_key']

        try:
            res = self.sf.fetchUrl(
                f"https://api.stackexchange.com/2.3/{path}?{urllib.parse.urlencode(params)}",
                timeout=self.opts['_fetchtimeout'],
                useragent="SpiderFoot"
            )
            time.sleep(1)
        except Exception as e:
            self.error(f"Error querying StackExchange API: {e}")
            self.errorState = True
            return None

        if res['content'] is None:
            self.info(f"No StackOverflow info found for {path}")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            # API errors are JSON; a non-JSON error page (e.g. a 503 from the
            # front end) is transient and should not disable the module.
            if res['code'] != "200":
                self.error(f"Unexpected reply from StackExchange API: HTTP {res['code']}")
                return None
            self.error(f"Error processing JSON response from StackOverflow: {e}")
            self.errorState = True
            return None

        if not isinstance(data, dict):
            return None

        # Errors come back as {"error_id": 502, "error_name": "throttle_violation", "error_message": ...}
        if data.get('error_id'):
            message = data.get('error_message') or ''
            self.error(f"StackExchange API error {data['error_id']} ({data.get('error_name')}): {message}")
            if data.get('error_name') in ['throttle_violation', 'access_denied', 'key_invalid'] or '`key`' in message:
                if data.get('error_name') == 'throttle_violation':
                    self.error("Throttling Error. To increase requests, use an API key.")
                self.errorState = True
            return None

        if res['code'] != "200":
            self.error(f"Unexpected reply from StackExchange API: HTTP {res['code']}")
            return None

        # The API asks clients to wait 'backoff' seconds before calling that method again.
        if data.get('backoff'):
            self.debug(f"StackExchange API asked for a {data['backoff']} second backoff")
            time.sleep(min(int(data['backoff']), 60))

        return data

    def queryOwners(self, kind, ids):
        """Map question or answer ids to their owners' display names."""
        owners = dict()
        ids = sorted(set(ids))[:100]
        if not ids:
            return owners

        data = self.query(f"{kind}/{';'.join(str(i) for i in ids)}",
                          {'order': 'desc', 'sort': 'activity', 'pagesize': 100})
        if not data:
            return owners

        id_key = 'answer_id' if kind == 'answers' else 'question_id'
        for item in data.get('items') or []:
            owner = item.get('owner') or {}
            # Deleted accounts keep a placeholder name such as "user123456".
            if owner.get('user_type') == 'does_not_exist':
                continue
            if owner.get('display_name') and item.get(id_key) in ids:
                owners[item[id_key]] = html.unescape(owner['display_name'])

        return owners

    @staticmethod
    def itemText(item):
        """Body and excerpt as plain text (the excerpt wraps hits in <span class="highlight">)."""
        text = f"{item.get('title') or ''}\n{item.get('body') or ''}\n{item.get('excerpt') or ''}"
        return html.unescape(re.sub(r"<[^>]+>", "", text))

    @staticmethod
    def isPublicIp(ip):
        try:
            return ipaddress.ip_address(ip).is_global
        except ValueError:
            return False

    def extractIP4s(self, text):
        ips = set()

        for m in re.findall(r'(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\.?\d)', text):
            if self.sf.validIP(m) and self.isPublicIp(m):
                ips.add(m)

        return sorted(ips)

    def extractIP6s(self, text):
        ips = set()

        for m in re.findall(r'(?<![0-9A-Za-z:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:])', text):
            if self.sf.validIP6(m) and self.isPublicIp(m):
                ips.add(str(ipaddress.ip_address(m)))

        return sorted(ips)

    def handleEvent(self, event):
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        query_results = self.query("search/excerpts", {'order': 'desc', 'q': eventData})
        if not query_results:
            return

        items = query_results.get('items')
        if not items:
            return

        allEmails = set()
        allIP4s = set()
        allIP6s = set()
        questionIds = list()
        answerIds = list()

        # Iterate through all results from query, creating raw_rir_data events and extracting emails
        for item in items:
            if self.checkForStop():
                return

            question = item.get("question_id")
            if not question:
                continue

            # create raw_rir_data event
            e = SpiderFootEvent(
                'RAW_RIR_DATA',
                f"<SFURL>https://stackoverflow.com/questions/{question}</SFURL>\n{item}",
                self.__name__,
                event
            )
            self.notifyListeners(e)

            text = self.itemText(item)

            for email in SpiderFootHelpers.extractEmailsFromText(text):
                allEmails.add(str(email).lower())

            allIP4s.update(self.extractIP4s(text))
            allIP6s.update(self.extractIP6s(text))

            # The author of the matching text: the answer's owner for answers.
            if item.get('item_type') == 'answer' and item.get('answer_id'):
                answerIds.append(item['answer_id'])
            else:
                questionIds.append(question)

        allUsernames = set(self.queryOwners("questions", questionIds).values())
        allUsernames.update(self.queryOwners("answers", answerIds).values())

        # create events for emails, username and IPs
        for email in sorted(allEmails):
            if self.getTarget().matches(email.split('@')[1]):
                e = SpiderFootEvent('EMAILADDR', email, self.__name__, event)
            else:
                e = SpiderFootEvent('AFFILIATE_EMAILADDR', email, self.__name__, event)
            self.notifyListeners(e)

        for username in sorted(allUsernames):
            if " " in username:
                e = SpiderFootEvent('RAW_RIR_DATA', 'Possible full name: ' + username, self.__name__, event)
            else:
                e = SpiderFootEvent('USERNAME', username, self.__name__, event)
            self.notifyListeners(e)

        for ip in sorted(allIP4s):
            e = SpiderFootEvent('AFFILIATE_IPADDR', ip, self.__name__, event)
            self.notifyListeners(e)

        for ip in sorted(allIP6s):
            e = SpiderFootEvent('AFFILIATE_IPV6_ADDRESS', ip, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_stackoverflow class
