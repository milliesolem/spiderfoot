"""Live drift checks for sfp_accounts (run with SF_LIVE=1).

Every entry of the bundled list spiderfoot/dicts/accounts-extra.json gets one test: each of its known
accounts must still be detected and the random name qzx7kv2wpl9m must not be, judged by the module's own
request building and decision code. Sites whose profiles sit at the site root are also asked for a real
non-profile page of theirs, which must not count as an account. When a site fails here, take its entry out
of the bundled list rather than leaving it in. The archived WhatsMyName list and the WhatsMyName entries the
offline tests lean on are checked too.

Requests are made the way the module makes them with SpiderFoot's default settings: the default user agent
and the 5 s _fetchtimeout from sf.py (raised only by an entry's own "timeout"), certificate checks off. An
entry that only works with a longer timeout fails here, because a default scan would never report it.

Requests are spaced 1.5 s apart per site and use a fixed missing name, a few per site in all.
"""
import json
import re
import time
import unittest
import urllib.parse
from importlib import resources

from modules.sfp_accounts import AVAILABILITY_SITES, EXTRA_FILE, WMN_ACCOUNT_SITES, WMN_URL, sfp_accounts
from spiderfoot.config import DEFAULT_USER_AGENT, default_config
from test.live.conftest import live_fetch
from test.unit.modules.harness import fixture_json

MISSING = 'qzx7kv2wpl9m'
BUNDLED = json.loads(resources.files('spiderfoot.dicts').joinpath(EXTRA_FILE).read_text(encoding='utf-8'))['sites']
EXTRA = [site for site in BUNDLED if site.get('valid', True) is not False]
# {"name": ..., "valid": false} entries remove a WhatsMyName site that cannot work any more.
DISABLED = [site['name'] for site in BUNDLED if site.get('valid', True) is False]

# SpiderFoot's defaults, as every entry point gets them.
DEFAULT_USERAGENT = DEFAULT_USER_AGENT
DEFAULT_FETCHTIMEOUT = default_config()['_fetchtimeout']

# Real pages of the root-level sites that are not profiles (taken from links on their own pages, 2026-11-29).
NOT_PROFILES = {
    'G2G': 'seller',
    'Bionluk': 'freelancer-bul',
    '1000Kitap': 'yazarlar',
}

# Bundled sites whose lookup is a search the site answers for one account: asked for a known account in
# lower case, the response must name exactly that account (a prefix or fuzzy match would name another).
EXACT_LOOKUPS = {
    # The profile the members/?username= lookup redirects to: /members/<slug>.<id>/
    'Platinmods': lambda name, res: re.match(rf'^https://platinmods\.com/members/{re.escape(name.lower())}\.\d+/$',
                                             res.get('realurl') or ''),
    'ScriptBlox': lambda name, res: json.loads(res['content'])['user']['username'].lower() == name.lower(),
}

# WhatsMyName entries whose behaviour the offline tests pin, with an official or founder account each
# (X's is WhatsMyName's own known account). Steemit, X, Roblox and BoardGameGeek are username-availability
# checks, which sfp_accounts only runs with availability_checks; they are exempt from musthavename.
# Discord (User) is left out: its unauthenticated check rate-limits a datacenter IP for many minutes.
WMN_CHECKS = {
    'Game Jolt': ['gamejolt'],
    'osu!': ['peppy'],
    'Steemit': ['steemit'],
    'X': ['WebBreacher'],
    'Roblox': ['builderman'],
    'BoardGameGeek': ['Aldie'],
}


def check(site, name):
    req = sfp_accounts.buildRequest(site, name)
    started = time.monotonic()
    res = live_fetch(req['url'], postData=req['post'], headers=req['headers'], useragent=DEFAULT_USERAGENT,
                     timeout=sfp_accounts.siteTimeout(site, DEFAULT_FETCHTIMEOUT), verify=False)
    elapsed = time.monotonic() - started
    return sfp_accounts.siteDecision(site, req, res, True), res, elapsed


class TestLiveAccounts(unittest.TestCase):

    def assert_site(self, site, known, not_profiles=()):
        names = [(n, 'found') for n in known] + [(MISSING, 'missing')] + [(n, 'missing') for n in not_profiles]
        for i, (name, expected) in enumerate(names):
            if i:
                time.sleep(1.5)
            (state, reason), res, elapsed = check(site, name)
            seen = f"(HTTP {res.get('code')}, {res.get('realurl')}, {elapsed:.1f} s)"
            if expected == 'found':
                self.assertEqual('found', state, f"{site['name']}: known account {name!r} not detected: {reason} {seen}")
            else:
                self.assertNotEqual('found', state, f"{site['name']}: {name!r} reported as an account {seen}")

    def test_whatsmyname_archive_is_still_served(self):
        res = live_fetch(WMN_URL)
        self.assertEqual('200', res['code'])
        doc = json.loads(res['content'])
        self.assertEqual({'license', 'authors', 'categories', 'sites'}, set(doc))
        self.assertGreaterEqual(len(doc['sites']), 600)
        module = sfp_accounts()
        module.debug = lambda *a, **k: None
        usable = module.parseSiteList(res['content'], WMN_URL)
        self.assertGreaterEqual(len(usable), len(doc['sites']) - 5)

        # A bundled entry with a WhatsMyName name would silently replace that site; hosts should not overlap either.
        wmn_names = {s['name'].lower() for s in doc['sites']}
        wmn_hosts = {urllib.parse.urlsplit(s['uri_check']).netloc.lower().removeprefix('www.') for s in doc['sites']}
        for site in EXTRA:
            self.assertNotIn(site['name'].lower(), wmn_names)
            self.assertNotIn(urllib.parse.urlsplit(site['uri_check']).netloc.lower().removeprefix('www.'), wmn_hosts)
        for name in DISABLED:
            self.assertIn(name.lower(), wmn_names)

    def test_availability_checks_are_all_named(self):
        # Every entry of the list that asks a sign-up form whether a name is free (or another "is this
        # name taken" endpoint) is named in AVAILABILITY_SITES, and nothing else the rule catches is left
        # unnamed. The rule was checked against the whole list on 2026-11-29: the 660 entries it lets
        # through read profile pages, profile APIs or official APIs (lichess's documented exists=1,
        # archive.org's Wayback Availability API), none a sign-up form. When this fails, read the new
        # entry and either name it or refine AVAILABILITY_REQUEST / AVAILABILITY_ANSWER.
        doc = json.loads(live_fetch(WMN_URL)['content'])
        by_lower = {s['name'].lower(): s for s in doc['sites']}
        self.assertEqual(set(), AVAILABILITY_SITES - set(by_lower), "named availability checks gone from the list")
        caught = {name for name, site in by_lower.items() if sfp_accounts.isAvailabilityCheck(site)}
        self.assertEqual(AVAILABILITY_SITES, caught)
        # The patterns alone catch each named entry, so a renamed one stays caught.
        for name in AVAILABILITY_SITES:
            self.assertTrue(sfp_accounts.isAvailabilityCheck(dict(by_lower[name], name='renamed')), name)
        # They are all skipped with default options.
        module = sfp_accounts()
        module.opts = dict(sfp_accounts.opts)
        module.debug = lambda *a, **k: None
        kept = {s['name'].lower() for s in module.filterSites(module.parseSiteList(json.dumps(doc), WMN_URL))}
        self.assertEqual(set(), kept & AVAILABILITY_SITES)

    def test_hashnode_api_is_still_closed(self):
        # The bundled list removes Hashnode because its GraphQL API redirects every request to a page announcing
        # paid access. When it answers at the API again, drop {"name": "Hashnode", "valid": false}.
        self.assertIn('Hashnode', DISABLED)
        doc = json.loads(live_fetch(WMN_URL)['content'])
        site = next(s for s in doc['sites'] if s['name'] == 'Hashnode')
        (state, reason), res, elapsed = check(site, MISSING)
        self.assertNotEqual('gql.hashnode.com', urllib.parse.urlsplit(res.get('realurl') or '').netloc,
                            f"Hashnode answered at its API again (HTTP {res.get('code')}): re-enable it")
        self.assertNotEqual('found', state)

    def test_shared_site_entries_are_still_in_the_list(self):
        # WMN_ACCOUNT_SITES matches entries by name, and the offline fixture wmn-shared-sites.json copies them.
        doc = json.loads(live_fetch(WMN_URL)['content'])
        live = {s['name']: s for s in doc['sites']}
        bundled = {s['name'].lower() for s in EXTRA}
        offline = {s['name']: s for s in fixture_json('sfp_accounts/wmn-shared-sites.json')['sites']}
        by_lower = {name.lower(): name for name in live}
        for name in WMN_ACCOUNT_SITES:
            with self.subTest(site=name):
                if name in bundled:
                    continue
                self.assertIn(name, by_lower, f"{name} is no longer in the WhatsMyName list")
                self.assertEqual(offline[by_lower[name]], live[by_lower[name]])

    def test_bundled_lookups_are_exact(self):
        sites = {site['name']: site for site in EXTRA}
        for name, exact in EXACT_LOOKUPS.items():
            for i, known in enumerate(sites[name]['known']):
                with self.subTest(site=name, account=known):
                    if i:
                        time.sleep(1.5)
                    (state, reason), res, elapsed = check(sites[name], known.lower())
                    self.assertEqual('found', state, f"{name}: {known.lower()!r} not detected: {reason}")
                    self.assertTrue(exact(known, res), f"{name}: {known.lower()!r} answered for another account "
                                                       f"({res.get('realurl')})")

    def test_whatsmyname_entries_used_offline(self):
        doc = json.loads(live_fetch(WMN_URL)['content'])
        by_name = {s['name']: s for s in doc['sites']}
        for name, known in WMN_CHECKS.items():
            with self.subTest(site=name):
                self.assert_site(by_name[name], known)


def _bundled_test(site):
    def test(self):
        self.assert_site(site, site['known'], [NOT_PROFILES[site['name']]] if site['name'] in NOT_PROFILES else [])
    test.__doc__ = f"{site['name']}: known accounts detected, random name not"
    return test


for _site in EXTRA:
    _slug = re.sub(r'[^a-z0-9]+', '_', _site['name'].lower().encode('ascii', 'ignore').decode()).strip('_')
    setattr(TestLiveAccounts, f'test_bundled_{_slug}', _bundled_test(_site))
