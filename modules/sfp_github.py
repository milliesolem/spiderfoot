# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_github
# Purpose:      Identifies public code repositories in Github associated with
#               your target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     21/07/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_github(SpiderFootPlugin):

    meta = {
        'name': "Github",
        'summary': "Identify associated public code repositories on Github.",
        'flags': ["apikey-optional"],
        'useCases': ["Footprint", "Passive"],
        'categories': ["Social Media"],
        'dataSource': {
            'website': "https://github.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://docs.github.com/en/rest/search/search",
                "https://docs.github.com/en/rest/users/users",
                "https://docs.github.com/en/rest/repos/repos#list-repositories-for-a-user",
                "https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api"
            ],
            'apiKeyInstructions': [
                "A token is optional: without one GitHub allows 10 search requests per minute and 60 other requests per hour",
                "Visit https://github.com/settings/personal-access-tokens/new",
                "Create a fine-grained personal access token with 'Public repositories' (read-only) access and no extra permissions",
                "Copy the token (it starts with 'github_pat_')"
            ],
            'favIcon': "https://github.githubassets.com/favicons/favicon.png",
            'logo': "https://github.githubassets.com/favicons/favicon.png",
            'description': "GitHub brings together the world's largest community of "
            "developers to discover, share, and build better software.",
        }
    }

    # Default options
    opts = {
        'namesonly': True,
        'api_key': ''
    }

    # Option descriptions
    optdescs = {
        'namesonly': "Match repositories by name only, not by their descriptions. Helps reduce false positives.",
        'api_key': "Optional GitHub personal access token. Raises the API rate limits."
    }

    results = None
    errorState = False
    rateLimited = False

    # Longest rate limit reset (seconds) worth waiting for; the search limit resets each minute
    maxRateLimitWait = 60

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.errorState = False
        self.rateLimited = False

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["DOMAIN_NAME", "USERNAME", "SOCIAL_MEDIA"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["RAW_RIR_DATA", "GEOINFO", "PUBLIC_CODE_REPO"]

    # Seconds until a rate limit lifts, or None when the response is not a rate limit
    # https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
    def rateLimitWait(self, res):
        hdrs = res.get('headers') or dict()

        retry_after = str(hdrs.get('retry-after', ''))
        if retry_after.isdigit():
            return int(retry_after)

        if str(hdrs.get('x-ratelimit-remaining', '')) != '0':
            return None

        try:
            reset = int(hdrs.get('x-ratelimit-reset'))
        except (TypeError, ValueError):
            return None

        return max(0, reset - int(time.time())) + 1

    # Query the GitHub REST API and return the decoded JSON, or None
    def queryApi(self, url, retry=True):
        headers = {
            'Accept': "application/vnd.github+json",
            'X-GitHub-Api-Version': "2022-11-28"
        }

        if self.opts['api_key']:
            headers['Authorization'] = f"Bearer {self.opts['api_key']}"

        res = self.sf.fetchUrl(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            headers=headers
        )

        if res['content'] is None:
            self.error(f"Unable to fetch {url}")
            return None

        if res['code'] == '401':
            self.error("GitHub rejected the API token.")
            self.errorState = True
            return None

        if res['code'] in ['403', '429']:
            wait = self.rateLimitWait(res)

            if wait is None and res['code'] == '403':
                self.debug(f"GitHub denied access to {url}")
                return None

            if retry and wait is not None and wait <= self.maxRateLimitWait and not self.checkForStop():
                self.debug(f"GitHub API rate limit reached, retrying in {wait} seconds")
                time.sleep(wait)
                return self.queryApi(url, retry=False)

            # Every further request would be refused too, so give up on the current event
            self.error("GitHub API rate limit exceeded; set an API token to raise the limit.")
            self.rateLimited = True
            return None

        if res['code'] != '200':
            self.debug(f"Unexpected HTTP response code {res['code']} from GitHub for {url}")
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from GitHub: {e}")

        return None

    # Build up repo info for use as an event
    def buildRepoInfo(self, item):
        # Get repos matching the name
        name = item.get('name')
        if name is None:
            self.debug("Incomplete Github information found (name).")
            return None

        html_url = item.get('html_url')
        if html_url is None:
            self.debug("Incomplete Github information found (url).")
            return None

        # Many repositories have no description; GitHub returns null for them
        description = item.get('description') or ""

        return "\n".join([f"Name: {name}", f"URL: {html_url}", f"Description: {description}"])

    def reportRepo(self, item, event):
        repo_info = self.buildRepoInfo(item)
        if repo_info is None:
            return

        if item['html_url'] in self.results:
            return

        self.results[item['html_url']] = True

        evt = SpiderFootEvent("PUBLIC_CODE_REPO", repo_info, self.__name__, event)
        self.notifyListeners(evt)

    def handleEvent(self, event):
        eventName = event.eventType
        eventData = event.data
        srcModuleName = event.module

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Already did a search for {eventData}, skipping.")
            return

        self.results[eventData] = True
        self.rateLimited = False

        # Extract name and location from profile
        if eventName == "SOCIAL_MEDIA":
            try:
                network = eventData.split(": ")[0]
                url = eventData.split(": ")[1].replace("<SFURL>", "").replace("</SFURL>", "")
            except Exception as e:
                self.debug(f"Unable to parse SOCIAL_MEDIA: {eventData} ({e})")
                return

            # Reported as "Github" by sfp_social and sfp_gravatar, "github" by sfp_keybase
            if network.lower() != "github":
                self.debug(f"Skipping social network profile, {url}, as not a GitHub profile")
                return

            # The profile owner is the first path segment, also for repository URLs
            m = re.match(r'^https?://(?:www\.)?github\.com/([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38}))(?:[/?#]|$)', url.strip())
            if not m:
                self.debug(f"Couldn't get a username out of {url}")
                return

            username = m.group(1)

            # Several repository URLs of one owner lead to the same profile
            profile_key = f"github-profile:{username.lower()}"
            if profile_key in self.results:
                self.debug(f"Already looked up the GitHub profile {username}, skipping.")
                return

            self.results[profile_key] = True

            json_data = self.queryApi(f"https://api.github.com/users/{username}")

            if not isinstance(json_data, dict):
                return

            if not json_data.get('login'):
                self.debug(f"{username} is not a valid GitHub profile")
                return

            full_name = json_data.get('name')

            # Organisation names are not names of people
            if full_name and json_data.get('type', 'User') == 'User':
                e = SpiderFootEvent("RAW_RIR_DATA", f"Possible full name: {full_name}", self.__name__, event)
                self.notifyListeners(e)

            location = json_data.get('location')

            if not location:
                return

            if len(location) < 3 or len(location) > 100:
                self.debug(f"Skipping likely invalid location: {location}")
                return

            e = SpiderFootEvent("GEOINFO", location, self.__name__, event)
            self.notifyListeners(e)

            return

        if eventName == "DOMAIN_NAME":
            username = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
            if not username:
                return
        elif eventName == "USERNAME":
            username = eventData
        else:
            return

        self.debug(f"Looking at {username}")

        # Get all the repositories based on direct matches with the
        # name identified
        q = urllib.parse.quote(username, safe='')
        ret = self.queryApi(f"https://api.github.com/search/repositories?q={q}&per_page=100")

        if self.errorState or self.rateLimited:
            return

        if not isinstance(ret, dict) or not ret.get('items'):
            self.debug(f"No Github information for {username}")
        else:
            for item in ret['items']:
                if not isinstance(item, dict):
                    continue

                if self.opts['namesonly'] and username.lower() != str(item.get('name')).lower():
                    continue

                self.reportRepo(item, event)

        # Now look for users matching the name found
        ret = self.queryApi(f"https://api.github.com/search/users?q={q}")

        if self.errorState or self.rateLimited:
            return

        if not isinstance(ret, dict) or not ret.get('items'):
            self.debug(f"No Github users found for {username}")
            return

        # For each user matching the username, get their repos
        for user in ret['items']:
            if self.checkForStop():
                return

            if not isinstance(user, dict):
                continue

            repos_url = user.get('repos_url')
            if repos_url is None:
                self.debug("Incomplete Github information found (repos_url).")
                continue

            # A USERNAME only owns the repositories of the exactly matching account
            if eventName == "USERNAME" and str(user.get('login')).lower() != username.lower():
                continue

            repret = self.queryApi(f"{repos_url}?per_page=100")

            if self.errorState or self.rateLimited:
                return

            if not isinstance(repret, list):
                self.debug(f"Unable to process response from Github for: {repos_url}")
                continue

            for item in repret:
                if not isinstance(item, dict):
                    self.debug("Encountered an unexpected or empty response from Github.")
                    continue

                if self.opts['namesonly'] and str(item.get('name')).lower() != username.lower():
                    continue

                if eventName == "USERNAME" and f"/{username.lower()}/" not in str(item.get('html_url', '')).lower():
                    continue

                self.reportRepo(item, event)


# End of sfp_github class
