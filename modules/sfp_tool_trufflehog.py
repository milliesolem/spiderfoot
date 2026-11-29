# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_trufflehog
# Purpose:     SpiderFoot plug-in for using the trufflehog tool.
#              Tool: https://github.com/trufflesecurity/trufflehog
#
# Author:      <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import os
import re
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootPlugin, SpiderFootEvent


class sfp_tool_trufflehog(SpiderFootPlugin):

    meta = {
        'name': "Tool - TruffleHog",
        'summary': "Searches through git repositories for leaked credentials and secrets, digging deep into commit history.",
        'flags': ["tool", "slow"],
        'useCases': ["Footprint", "Investigate"],
        'categories': ["Crawling and Scanning"],
        'toolDetails': {
            'name': "TruffleHog",
            'description': "TruffleHog searches through git repositories for secrets, "
                "digging deep into commit history and branches. It classifies over 800 "
                "secret types. This is effective at finding secrets accidentally committed. "
                "SpiderFoot always runs it with --no-verification, so a secret it finds is "
                "never tried against the service it belongs to and every result is unverified.",
            'website': "https://trufflesecurity.com/trufflehog",
            'repository': "https://github.com/trufflesecurity/trufflehog",
        },
    }

    opts = {
        'trufflehog_path': '',
        'allrepos': False
    }

    optdescs = {
        'trufflehog_path': "Path to your trufflehog (v3) binary. Must be set.",
        'allrepos': "Search all code repositories found. By default TruffleHog only searches those linked from the target website."
    }

    results = None
    errorState = False

    # Code hosts whose repositories can be cloned anonymously over HTTPS.
    REPO_URL = re.compile(
        r'https?://(?:www\.)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?',
        re.IGNORECASE
    )

    # First path segments that are site features, not accounts (the same
    # lists sfp_social uses). github.com/orgs/<name> is handled separately.
    RESERVED = {
        'github.com': [
            'about', 'account', 'apps', 'blog', 'codespaces', 'collections', 'contact', 'copilot',
            'customer-stories', 'dashboard', 'discussions', 'education', 'enterprise', 'events',
            'explore', 'features', 'git-guides', 'issues', 'join', 'login', 'logout', 'marketplace',
            'mobile', 'new', 'notifications', 'open-source', 'organizations', 'partners',
            'password_reset', 'premium-support', 'pricing', 'pulls', 'readme', 'resources', 'search',
            'security', 'sessions', 'settings', 'signup', 'site', 'solutions', 'sponsors', 'stars',
            'team', 'topics', 'trending', 'users', 'watching'
        ],
        'gitlab.com': [
            '-', 'admin', 'api', 'dashboard', 'explore', 'groups', 'help', 'profile', 'projects',
            'search', 'users'
        ],
        'bitbucket.org': ['account', 'blog', 'dashboard', 'product', 'repo', 'site', 'socialauth'],
        'codeberg.org': [
            'admin', 'api', 'assets', 'explore', 'issues', 'notifications', 'org', 'pulls', 'repo', 'user'
        ],
    }

    # TruffleHog verifies a secret by using it to log in to the service it
    # belongs to (AWS STS, GitHub, Slack...). Those are other people's
    # credentials, so SpiderFoot never lets it: every scan passes this flag
    # and every result is reported as unverified.
    NO_VERIFICATION = '--no-verification'

    UNVERIFIED = "Verified: no (SpiderFoot runs TruffleHog with --no-verification and never tries a found secret against its service)"

    # Keys of SourceMetadata.Data.<Git|Github|...> worth reporting, in order.
    SOURCE_KEYS = ['repository', 'link', 'commit', 'file', 'line', 'email', 'timestamp']

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = dict()
        self.errorState = False
        self.__dataSource__ = "Target Website"

        for opt in userOpts.keys():
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['SOCIAL_MEDIA', 'PUBLIC_CODE_REPO']

    def producedEvents(self):
        return ['PASSWORD_COMPROMISED']

    def scanCommand(self, url):
        """Choose the TruffleHog source for a code hosting URL.

        A repository is cloned with the git source. A GitHub account (user
        or organisation) is enumerated with the github source.

        Args:
            url (str): repository or account URL

        Returns:
            tuple: (results key, TruffleHog arguments), or None if TruffleHog cannot scan it
        """
        m = self.REPO_URL.match(url.strip())
        if not m:
            return None

        host = m.group(1).lower()
        owner = m.group(2)
        repo = m.group(3)

        if host == 'github.com' and owner.lower() == 'orgs' and repo:
            owner, repo = repo, None

        if owner.lower() in self.RESERVED.get(host, []):
            return None

        if repo:
            repo = re.sub(r'\.git$', '', repo, flags=re.IGNORECASE)

        if repo:
            return f"{host}/{owner.lower()}/{repo.lower()}", ['git', f"https://{host}/{owner}/{repo}"]

        if host == 'github.com':
            return f"{host}/{owner.lower()}", ['github', f"--org={owner}"]

        # GitLab group scans need a token and Bitbucket has no account source.
        return None

    def describe(self, finding):
        """Build the event text for one TruffleHog JSON result.

        Args:
            finding (dict): TruffleHog v3 JSON result

        Returns:
            str: event data
        """
        # Verified and VerificationError are left out: with --no-verification
        # TruffleHog has not checked the secret.
        lines = [
            f"Detector: {finding.get('DetectorName')}",
            self.UNVERIFIED
        ]

        secret = finding.get('Raw') or finding.get('Redacted')
        if secret:
            lines.append(f"Secret: {secret}")

        metadata = finding.get('SourceMetadata') or {}
        data = metadata.get('Data') if isinstance(metadata, dict) else None
        if isinstance(data, dict):
            # Data holds a single key named after the source (Git, Github...)
            for source in data.values():
                if not isinstance(source, dict):
                    continue
                for key in self.SOURCE_KEYS:
                    if source.get(key) not in [None, '']:
                        lines.append(f"{key.capitalize()}: {source[key]}")
                break

        return "\n".join(lines)

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        url = None

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if not self.opts['trufflehog_path']:
            self.error("You enabled sfp_tool_trufflehog but did not set a path to the tool!")
            self.errorState = True
            return

        exe = self.opts['trufflehog_path']
        if self.opts['trufflehog_path'].endswith('/'):
            exe = f"{exe}trufflehog"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if eventName == "SOCIAL_MEDIA":
            # <network>: <SFURL>https://github.com/<account>[/<repo>]</SFURL>
            m = re.search(r'<SFURL>(.*?)</SFURL>', eventData)
            if m:
                url = m.group(1)
            elif ": " in eventData:
                url = eventData.split(": ", 1)[1]

        if eventName == "PUBLIC_CODE_REPO":
            if not self.opts['allrepos']:
                return
            m = self.REPO_URL.search(eventData)
            if m and m.group(3):
                url = m.group(0)

        if not url:
            return

        cmd = self.scanCommand(url)
        if not cmd:
            self.debug(f"TruffleHog cannot scan {url}, skipping.")
            return

        key, source = cmd

        if key in self.results:
            self.debug(f"Skipping {url} as already scanned.")
            return

        # A repository of an account that was already enumerated was scanned with it.
        if source[0] == 'git' and key.rsplit('/', 1)[0] in self.results:
            self.debug(f"Skipping {url} as its account was already scanned.")
            return

        self.results[key] = True

        args = [exe] + source + ['--json', '--no-update', self.NO_VERIFICATION]

        try:
            p = Popen(args, stdin=DEVNULL, stdout=PIPE, stderr=PIPE)
        except OSError as e:
            self.error(f"Unable to run trufflehog: {e}")
            self.errorState = True
            return

        timedOut = False
        try:
            out, err = p.communicate(input=None, timeout=600)
        except TimeoutExpired:
            p.kill()
            # Results are printed as they are found, so keep what arrived.
            out, err = p.communicate()
            timedOut = True
            self.debug(f"Timed out waiting for trufflehog to finish on {url}")

        stdout = out.decode('utf-8', errors='replace')
        stderr = err.decode('utf-8', errors='replace')

        seen = list()
        for row in stdout.split("\n"):
            row = row.strip()
            if not row.startswith("{"):
                continue
            try:
                rowjson = json.loads(row)
            except ValueError as e:
                self.debug(f"Could not parse trufflehog output as JSON: {row}\nException: {e}")
                continue

            if not isinstance(rowjson, dict) or not rowjson.get('DetectorName'):
                continue

            # The same secret is reported once per commit and file it appears in.
            secret = (rowjson.get('DetectorName'), rowjson.get('Raw') or rowjson.get('Redacted'))
            if secret in seen:
                continue
            seen.append(secret)

            evt = SpiderFootEvent('PASSWORD_COMPROMISED', self.describe(rowjson), self.__name__, event)
            self.notifyListeners(evt)

        if p.returncode != 0 and not timedOut and not seen:
            self.error(f"Unable to read trufflehog output for {url}: exit code {p.returncode}\nstderr: {stderr[-2000:]}")
            return

        if not seen:
            self.debug(f"trufflehog found nothing in {url}")

# End of sfp_tool_trufflehog class
