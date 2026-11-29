# Fixtures in fixtures/sfp_accounts/ are real responses captured on 2026-11-29 between 07:19 and 07:22 UTC
# through sflib.SpiderFoot.fetchUrl (Firefox 128 user agent, redirects followed, from a datacenter IP) and
# trimmed to the <title>, a window around e_string / m_string and the username. manifest.json records
# for each file the URL, POST body, HTTP code, final URL after redirects, the response headers the module
# reads, the full and trimmed lengths and the module's decision, which was asserted equal on the full and
# trimmed bodies.
#   wmn-data.json: https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json (the final
#       archived list, 250,787 bytes, sha256 a8b8385b...0b436324) cut to 17 of its 691 sites, each a verbatim
#       copy (GNOME (GitLab), Hashnode, HudsonRock, Showup.tv and twoplustwo added from a re-download of the same
#       file at 07:37 UTC).
#   extra/<site>_known.*, extra/<site>_missing.*: each bundled site (spiderfoot/dicts/accounts-extra.json)
#       for its first known account and for the random name qzx7kv2wpl9m. The DonanimHaber and Modrinth
#       missing bodies really are empty.
#   wmn/gamejolt_*.json: Game Jolt profile API for "gamejolt" (contains WMN's m_string "null,") and qzx7kv2wpl9m.
#   wmn/osu_*.html: osu.ppy.sh/users/peppy (final page after the redirect to /users/2) and qzx7kv2wpl9m (404).
#   wmn/discord_ratelimited.json: Discord's unauthenticated username check answering a POST with HTTP 429.
#   wmn/steemit_*.json: Steemit's signup username check (POST) for the official @steemit account and qzx7kv2wpl9m
#       (captured 07:31 UTC).
#   blocked/oguser_challenge.html: oguser.com profile path behind a Cloudflare managed challenge (scripts removed).
#   blocked/yougame_429.html: yougame.biz browser-check page served with HTTP 429 (fingerprinting script removed).
#   extra/platinmods_*.html and extra/scriptblox_*.json were captured at 11:5x UTC the same day with
#       spiderfoot.config.DEFAULT_USER_AGENT (Firefox 161); Platinmods' anonymous data-csrf values are replaced
#       by "[removed]", and the ScriptBlox known body is cut after the account's createdAt.
#   wmn-shared-sites.json: the 35 WhatsMyName entries named in WMN_ACCOUNT_SITES (sites other modules check too),
#       each a verbatim copy from the same final list as wmn-data.json, with its license and author list.
#   wmn-availability-sites.json: verbatim copies (same final list, re-downloaded at 15:1x UTC, same sha256) of the
#       31 WhatsMyName entries that ask a sign-up form or another "is this name free" endpoint (AVAILABILITY_SITES),
#       and of 20 entries that look a little like them but read a profile or an official API (archive.org's
#       Wayback Availability API, lichess's documented exists=1, POST profile lookups such as LeetCode's GraphQL).
#   wmn/x_*.json, wmn/roblox_*.json, wmn/boardgamegeek_*.json: those sites' availability answers for a taken
#       name (WhatsMyName's own known account for X, Roblox's builderman, BoardGameGeek co-founder Aldie) and
#       for qzx7kv2wpl9m, captured whole at 15:19 UTC with spiderfoot.config.DEFAULT_USER_AGENT. Discord's
#       taken and free answers are sfp_discord's fixtures (the same endpoint).
import json
import re
import unittest
import urllib.parse
from importlib import resources
from unittest import mock


from modules.sfp_accounts import (AVAILABILITY_SITES, EXTRA_FILE, SAFE_HEADERS, STATE_CACHE_KEY, WMN_ACCOUNT_SITES,
                                  WMN_CACHE_KEY, WMN_URL, sfp_accounts)
from sflib import SpiderFoot
from spiderfoot import SpiderFootHelpers
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

MISSING = 'qzx7kv2wpl9m'
TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', '// ===END ICANN DOMAINS===']
WMN_ROUTE = '^' + re.escape(WMN_URL) + '$'

MANIFEST = fixture_json('sfp_accounts/manifest.json')['responses']
ROWS = {row['file']: row for row in MANIFEST}
WMN_TEXT = fixture_text('sfp_accounts/wmn-data.json')
WMN = json.loads(WMN_TEXT)
WMN_SITES = {site['name']: site for site in WMN['sites']}
EXTRA_DOC = json.loads(resources.files('spiderfoot.dicts').joinpath(EXTRA_FILE).read_text(encoding='utf-8'))
# The bundled sites, and the {"name": ..., "valid": false} entries that remove a WhatsMyName site.
EXTRA = [site for site in EXTRA_DOC['sites'] if site.get('valid', True) is not False]
DISABLED = [site for site in EXTRA_DOC['sites'] if site.get('valid', True) is False]
EXTRA_SITES = {site['name']: site for site in EXTRA}

# Every field the WhatsMyName schema (wmn-data-schema.json) allows on a site, plus SpiderFoot's one addition.
WMN_SITE_FIELDS = {'name', 'uri_check', 'uri_pretty', 'post_body', 'headers', 'strip_bad_char', 'e_code',
                   'e_string', 'm_string', 'm_code', 'known', 'cat', 'valid', 'protection'}
SPIDERFOOT_FIELDS = {'timeout'}
WMN_REQUIRED = {'name', 'uri_check', 'e_code', 'e_string', 'm_string', 'm_code', 'known', 'cat'}
# Skipped at load: 7cup is valid:false, igromania needs a CAPTCHA, VirusTotal an anti-abuse header,
# Showup.tv a cookie and GNOME (GitLab) poses as curl to get past Anubis; HudsonRock searches infostealer data
# and is never checked; the bundled list removes Hashnode, twoplustwo and MobileGTA.net.
SKIPPED = ('7cup', 'igromania', 'VirusTotal', 'Showup.tv', 'GNOME (GitLab)', 'HudsonRock', 'Hashnode', 'twoplustwo',
           'MobileGTA.net')
# Sign-up form username checks in wmn-data.json, skipped unless availability_checks is on.
AVAILABILITY = ('COLOURlovers', 'Discord (User)', 'Steemit')
AVAILABILITY_DOC = fixture_json('sfp_accounts/wmn-availability-sites.json')
AVAILABILITY_ENTRIES = {site['name']: site for site in AVAILABILITY_DOC['sites']}
# Captured availability answers: name looked up, taken reply, free reply (for MISSING), account-sites.json key.
CAPTURED_AVAILABILITY = {
    'X': ('WebBreacher', 'wmn/x_taken.json', 'wmn/x_free.json', 'x'),
    'Roblox': ('builderman', 'wmn/roblox_taken.json', 'wmn/roblox_free.json', 'roblox'),
    'BoardGameGeek': ('Aldie', 'wmn/boardgamegeek_taken.json', 'wmn/boardgamegeek_free.json', 'boardgamegeek'),
}


def label(site, url):
    return f"{site['name']} (Category: {site['cat']})\n<SFURL>{url}</SFURL>"


def row_for(site_name, kind):
    rows = [r for r in MANIFEST if r['site'] == site_name and r['file'].startswith('extra/')
            and r['file'].split('/')[1].split('_')[-1].startswith(kind)]
    assert len(rows) == 1, (site_name, kind)
    return rows[0]


def route_row(h, row, url=None, **overrides):
    """Answer the captured request of a manifest row with its trimmed body, code, headers and final URL."""
    url = url or row['url']
    realurl = row['realurl'] if row['realurl'] != row['url'] else url
    kwargs = dict(text=fixture_text(f"sfp_accounts/{row['file']}"), code=int(row['http_code']),
                  headers=row['headers'], realurl=realurl, method='POST' if row['post'] else 'GET')
    kwargs.update(overrides)
    h.route('^' + re.escape(url) + '$', **kwargs)


def route_site(h, site_name):
    """Route a bundled site: its known account answers with the known capture, any other name with the missing one."""
    site = EXTRA_SITES[site_name]
    route_row(h, row_for(site_name, 'known'))
    missing = row_for(site_name, 'missing')
    prefix = site['uri_check'].split('{account}')[0]
    redirect = missing['realurl'] if MISSING not in missing['realurl'] else None
    h.route('^' + re.escape(prefix), text=fixture_text(f"sfp_accounts/{missing['file']}"),
            code=int(missing['http_code']), headers=missing['headers'], realurl=redirect)


class TestModuleAccounts(unittest.TestCase):

    def harness(self, target_value='spiderfoot.net', target_type='INTERNET_NAME', **opts):
        base = {**self.default_options, '_internettlds': TLDS, '_maxthreads': 4}
        return ModuleHarness(sfp_accounts, self.default_options, opts={**base, **opts},
                             target_value=target_value, target_type=target_type)

    def test_opts(self):
        module = sfp_accounts()
        self.assertEqual(len(module.opts), len(module.optdescs))
        self.assertEqual(set(module.opts), set(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_accounts()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_accounts()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_accounts()
        self.assertIsInstance(module.producedEvents(), list)
        self.assertEqual(['USERNAME', 'ACCOUNT_EXTERNAL_OWNED', 'SIMILAR_ACCOUNT_EXTERNAL'], module.producedEvents())

    def test_setup_makes_no_requests(self):
        with self.harness() as h:
            self.assertEqual([], h.requests)
            self.assertIsNone(h.module.sites)

    # ------------------------------------------------------------------
    # The bundled list
    # ------------------------------------------------------------------

    def test_bundled_entries_follow_the_whatsmyname_site_schema(self):
        self.assertEqual(WMN['categories'], EXTRA_DOC['categories'])
        names = [site['name'].lower() for site in EXTRA_DOC['sites']]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(EXTRA_DOC['sites']), len(EXTRA) + len(DISABLED))
        for site in DISABLED:
            with self.subTest(disabled=site['name']):
                self.assertEqual({'name': site['name'], 'valid': False}, site)
                self.assertIn(site['name'], WMN_SITES)
        for site in EXTRA:
            with self.subTest(site=site['name']):
                self.assertLessEqual(set(site), WMN_SITE_FIELDS | SPIDERFOOT_FIELDS)
                self.assertLessEqual(WMN_REQUIRED, set(site))
                self.assertIsNone(sfp_accounts.siteProblem(site))
                self.assertIn(site['cat'], WMN['categories'])
                self.assertTrue(site['known'])
                self.assertEqual(len(site['known']), len(set(site['known'])))
                self.assertRegex(site['uri_check'], r'^https://.+\{account\}')
                self.assertTrue(100 <= site['e_code'] <= 599 and 100 <= site['m_code'] <= 599)
                self.assertNotIn('valid', site)
                for header in site.get('headers', {}):
                    self.assertIn(header.lower(), SAFE_HEADERS)

    def test_every_bundled_entry_has_known_and_missing_fixtures(self):
        for site in EXTRA:
            with self.subTest(site=site['name']):
                known = row_for(site['name'], 'known')
                self.assertEqual(site['known'][0], known['username'])
                self.assertEqual('found', known['decision'])
                self.assertEqual(MISSING, row_for(site['name'], 'missing')['username'])

    # ------------------------------------------------------------------
    # Loading the site list
    # ------------------------------------------------------------------

    def loaded_names(self, h):
        return sorted(site['name'] for site in h.module.loadSites())

    def test_remote_list_is_merged_with_bundled_sites_and_cached(self):
        with self.harness() as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            names = self.loaded_names(h)
            expected = sorted([n for n in WMN_SITES if n not in SKIPPED + AVAILABILITY] + list(EXTRA_SITES))
            self.assertEqual(expected, names)
            self.assertEqual(WMN_TEXT, h.cache[WMN_CACHE_KEY])
            self.assertEqual([WMN_URL], h.urls())
            self.assertEqual('SpiderFoot', h.requests[0]['useragent'])

    def test_cached_list_is_used_without_fetching(self):
        with self.harness() as h:
            h.cache[WMN_CACHE_KEY] = WMN_TEXT
            self.assertIn('Game Jolt', self.loaded_names(h))
            self.assertEqual([], h.requests)

    def test_bundled_sites_are_used_alone_when_the_remote_list_is_gone(self):
        with self.harness() as h:
            h.route(WMN_ROUTE, code=404)
            self.assertEqual(sorted(EXTRA_SITES), self.loaded_names(h))
            self.assertNotIn(WMN_CACHE_KEY, h.cache)

    def test_bundled_sites_are_used_alone_when_github_is_unreachable(self):
        with self.harness() as h:
            self.assertEqual(sorted(EXTRA_SITES), self.loaded_names(h))
            self.assertEqual([WMN_URL], h.unmatched)

    def test_truncated_remote_list_falls_back_and_is_not_cached(self):
        with self.harness() as h:
            h.route(WMN_ROUTE, text=WMN_TEXT[:2000])
            self.assertEqual(sorted(EXTRA_SITES), self.loaded_names(h))
            self.assertNotIn(WMN_CACHE_KEY, h.cache)

    def test_remote_list_without_sites_array_falls_back(self):
        with self.harness() as h:
            h.route(WMN_ROUTE, json={k: v for k, v in WMN.items() if k != 'sites'})
            self.assertEqual(sorted(EXTRA_SITES), self.loaded_names(h))

    def test_stale_cached_list_is_used_when_the_fetch_fails(self):
        with self.harness() as h:
            h.sf.cacheGet = lambda label, hours: WMN_TEXT if hours == 0 and label == WMN_CACHE_KEY else None
            names = self.loaded_names(h)
            self.assertIn('osu!', names)
            self.assertIn('G2G', names)
            self.assertEqual([WMN_URL], h.urls())

    def test_extrasites_off_uses_only_the_remote_list(self):
        with self.harness(extrasites=False) as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            names = self.loaded_names(h)
            self.assertIn('Game Jolt', names)
            self.assertFalse(set(names) & set(EXTRA_SITES))
            # The bundled list's removals still apply.
            self.assertFalse(set(names) & {'Hashnode', 'twoplustwo'})
            self.assertEqual(sorted(n for n in WMN_SITES if n not in SKIPPED + AVAILABILITY), names)

    def test_name_only_valid_false_entry_removes_a_remote_site(self):
        self.assertIn({'name': 'Hashnode', 'valid': False}, DISABLED)
        with self.harness() as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            self.assertNotIn('Hashnode', self.loaded_names(h))
            doc = {'sites': [{'name': 'Hashnode', 'valid': False}, {'name': 'Hashnode'}, {'name': ' ', 'valid': False}]}
            self.assertEqual([{'name': 'Hashnode', 'valid': False}], h.module.parseSiteList(json.dumps(doc), 'test'))
            merged = sfp_accounts.mergeSites([WMN_SITES['Hashnode'], WMN_SITES['Game Jolt']], DISABLED)
            self.assertEqual(['Game Jolt'], [s['name'] for s in h.module.filterSites(merged)])

    def test_no_sites_at_all_sets_error_state(self):
        with self.harness(extrasites=False) as h:
            self.assertEqual([], h.run('USERNAME', 'BoostRoom'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([WMN_URL], h.urls())
            self.assertEqual([], h.run('USERNAME', 'KingzStore'))
            self.assertEqual([WMN_URL], h.urls())

    def test_unusable_entries_are_skipped(self):
        doc = dict(WMN)
        doc['sites'] = [
            dict(WMN_SITES['osu!'], e_code='302'),
            dict(WMN_SITES['Discord (User)'], post_body='{"username":"test"}'),
            {k: v for k, v in WMN_SITES['Blogspot'].items() if k != 'e_string'},
            dict(WMN_SITES['GitHub (User)'], uri_check='ftp://api.github.com/users/{account}'),
            'not an object',
            WMN_SITES['Game Jolt'],
        ]
        with self.harness() as h:
            self.assertEqual(['Game Jolt'], [s['name'] for s in h.module.parseSiteList(json.dumps(doc), 'test')])
            self.assertEqual([], h.module.parseSiteList(b'\xff\xfe', 'test'))

    def test_bundled_entry_replaces_a_remote_entry_of_the_same_name(self):
        corrected = dict(WMN_SITES['Game Jolt'], name='GAME JOLT', e_string='"display_name":')
        disabled = dict(WMN_SITES['osu!'], valid=False)
        merged = sfp_accounts.mergeSites(list(WMN_SITES.values()), [corrected, disabled])
        self.assertEqual(len(WMN_SITES), len(merged))
        self.assertIn(corrected, merged)
        self.assertNotIn(WMN_SITES['Game Jolt'], merged)
        with self.harness() as h:
            names = [s['name'] for s in h.module.filterSites(merged)]
            self.assertNotIn('osu!', names)
            self.assertIn('GAME JOLT', names)

    def test_category_filters(self):
        with self.harness(categories='Gaming, shopping') as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            sites = h.module.loadSites()
            self.assertEqual({'gaming', 'shopping'}, {s['cat'] for s in sites})
            self.assertIn('Game Jolt', [s['name'] for s in sites])
        with self.harness(skipcategories='nsfw,shopping,social') as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            cats = {s['cat'] for s in h.module.loadSites()}
            self.assertFalse(cats & {'shopping', 'social', 'xx NSFW xx'})
            self.assertIn('gaming', cats)
        self.assertEqual({'xx nsfw xx', 'dating'}, sfp_accounts.categorySet(' NSFW ,dating,, '))

    def test_captcha_sites_are_kept_when_skipprotected_is_off(self):
        with self.harness(skipprotected=False) as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            names = self.loaded_names(h)
            self.assertIn('igromania', names)
            for name in ('VirusTotal', '7cup', 'Showup.tv', 'GNOME (GitLab)', 'HudsonRock'):
                self.assertNotIn(name, names)

    def test_breached_data_lookups_are_never_checked(self):
        # WhatsMyName's HudsonRock entry searches infostealer infection logs.
        site = WMN_SITES['HudsonRock']
        self.assertIn('info-stealer', site['e_string'])
        relabelled = dict(site, name='Something else', uri_check=site['uri_check'].replace('cavalier.', 'api.'))
        for opts in ({}, {'skipprotected': False, 'extrasites': False, 'categories': 'tech'}):
            with self.harness(**opts) as h:
                h.module.debug = mock.Mock()
                self.assertEqual([], h.module.filterSites([site, relabelled]))
                self.assertIn('Skipping HudsonRock: it looks names up in infostealer (breached) data',
                              h.module.debug.call_args_list[0][0][0])
        with self.harness(extrasites=False, skipprotected=False) as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            h.route(r'hudsonrock', text='{}')
            h.run('USERNAME', 'qzx7kv2wpl9m')
            self.assertFalse([u for u in h.urls() if 'hudsonrock' in u])
            self.assertTrue([u for u in h.urls() if 'gamejolt.com' in u])

    def test_cookies_and_non_browser_user_agents_are_never_replayed(self):
        # Showup.tv's entry sends "Cookie: accept_rules=true;" and GNOME (GitLab)'s "User-Agent: curl/8.4.0"
        # (its 'protection' is Anubis). GitHub (User) swaps in a Firefox user agent, which is allowed.
        self.assertEqual({'Cookie': 'accept_rules=true;'}, WMN_SITES['Showup.tv']['headers'])
        self.assertEqual({'User-Agent': 'curl/8.4.0'}, WMN_SITES['GNOME (GitLab)']['headers'])
        self.assertNotIn('cookie', SAFE_HEADERS)
        with self.harness(skipprotected=False) as h:
            h.module.debug = mock.Mock()
            kept = [s['name'] for s in h.module.filterSites(list(WMN_SITES.values()))]
            self.assertNotIn('Showup.tv', kept)
            self.assertNotIn('GNOME (GitLab)', kept)
            self.assertIn('GitHub (User)', kept)
            logged = ' | '.join(c[0][0] for c in h.module.debug.call_args_list)
            self.assertIn('Skipping Showup.tv: it needs request headers SpiderFoot does not replay (Cookie)', logged)
            self.assertIn('Skipping GNOME (GitLab): it needs a non-browser user agent (curl/8.4.0)', logged)

    # ------------------------------------------------------------------
    # Username-availability checks (availability_checks)
    # ------------------------------------------------------------------

    def test_availability_checks_are_opt_in(self):
        self.assertFalse(sfp_accounts.opts['availability_checks'])
        self.assertIn('availability_checks', sfp_accounts.optdescs['musthavename'])
        self.assertNotIn('POST', sfp_accounts.optdescs['musthavename'])
        with self.harness() as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            h.module.debug = mock.Mock()
            names = self.loaded_names(h)
            self.assertFalse(set(names) & set(AVAILABILITY))
            self.assertIn('Kwork', names)
            logged = [c[0][0] for c in h.module.debug.call_args_list if 'availability' in c[0][0]]
            self.assertEqual(["Skipping 3 username-availability check(s) (availability_checks is off): "
                              "COLOURlovers, Discord (User), Steemit"], logged)
        with self.harness(availability_checks=True) as h:
            h.route(WMN_ROUTE, text=WMN_TEXT)
            self.assertEqual(sorted([n for n in WMN_SITES if n not in SKIPPED] + list(EXTRA_SITES)), self.loaded_names(h))

    def test_availability_rule_on_the_whatsmyname_entries(self):
        # Every entry of the final list that asks a sign-up form is named in AVAILABILITY_SITES
        # (test_live_sfp_accounts checks that against the live list), and the request and answer
        # patterns catch each of them on their own, so a renamed or new entry is caught too.
        named = {name for name in AVAILABILITY_ENTRIES if name.lower() in AVAILABILITY_SITES}
        self.assertEqual(AVAILABILITY_SITES, {name.lower() for name in named})
        self.assertEqual(31, len(named))
        for name, site in AVAILABILITY_ENTRIES.items():
            with self.subTest(site=name):
                self.assertEqual(name in named, sfp_accounts.isAvailabilityCheck(site))
                self.assertEqual(name in named, sfp_accounts.isAvailabilityCheck(dict(site, name='Renamed entry')))
        # Lookalikes that read a profile or an official API are kept.
        for name in ('Fotolog Archived Profile', 'lichess.org', 'Slideshare', 'LeetCode', 'Kwork', 'Meta-Wiki (Wikimedia)'):
            self.assertFalse(sfp_accounts.isAvailabilityCheck(AVAILABILITY_ENTRIES[name]), name)
        # The other fixtures: only the sign-up checks are caught, and no bundled site is one.
        self.assertEqual(set(AVAILABILITY), {n for n, site in WMN_SITES.items() if sfp_accounts.isAvailabilityCheck(site)})
        self.assertEqual({'BoardGameGeek', 'Discord (User)', 'Roblox', 'X'},
                         {n for n, site in SHARED_SITES.items() if sfp_accounts.isAvailabilityCheck(site)})
        self.assertEqual([], [n for n, site in EXTRA_SITES.items() if sfp_accounts.isAvailabilityCheck(site)])

    def test_availability_rule_catches_other_spellings_of_such_endpoints(self):
        # A new or renamed entry need not spell its endpoint the way today's list does. Its answers here
        # match no AVAILABILITY_ANSWER pattern, so only the request can give it away.
        site = {'name': 'Some new site', 'e_code': 200, 'm_code': 200, 'e_string': '"ok"', 'm_string': '"no"',
                'cat': 'social'}
        for path in ('api/availability/{account}', 'api/availability?username={account}',
                     'api/username/{account}/availability', 'api/handle-availability?h={account}',
                     'api/username/available?u={account}', 'api/usernames/{account}/available',
                     'api/user/available/{account}', 'api/handle/available?h={account}',
                     'api/username/taken/{account}', 'api/is-username-taken?u={account}',
                     'api/username/is-free/{account}', 'api/v1/username_check?u={account}',
                     'api/username-check/{account}', 'nickname-check?n={account}',
                     'api/users/check?username={account}', 'join/check?u={account}',
                     'create-account/check?u={account}', 'api/accounts/exists?name={account}',
                     'api/account/exist/{account}', 'api/v2/usernames/validate/{account}'):
            with self.subTest(path=path):
                self.assertTrue(sfp_accounts.isAvailabilityCheck(dict(site, uri_check=f"https://example.com/{path}")))
        # Profile pages and APIs that only look a little like one are kept.
        for url in ('https://archive.org/wayback/available?url=https://twitter.com/{account}',
                    'https://theregister.com/author/{account}', 'https://example.com/api/users?username={account}',
                    'https://example.com/profile/{account}/checkins', 'https://example.com/members/{account}/available-games',
                    'https://example.com/api/v1/accounts/lookup?acct={account}', 'https://example.com/u/{account}/summary.json'):
            with self.subTest(url=url):
                self.assertFalse(sfp_accounts.isAvailabilityCheck(dict(site, uri_check=url)))

    def availability_routes(self, h, site_name, known):
        """Answer a captured availability site: its taken reply for `known`, its free reply for any other name."""
        site = SHARED_SITES[site_name]
        _, taken, free, _ = CAPTURED_AVAILABILITY[site_name]

        def answer(url, kw):
            row = ROWS[taken] if f"={urllib.parse.quote(known)}" in url else ROWS[free]
            return {'code': row['http_code'], 'status': None, 'headers': row['headers'], 'realurl': url,
                    'content': fixture_text(f"sfp_accounts/{row['file']}")}

        h.route('^' + re.escape(site['uri_check'].split('{account}')[0]), answer, method='GET')

    def discord_routes(self, h, known):
        def answer(url, kw):
            name = json.loads(kw['postData'])['username']
            fixture = 'username_attempt_taken.json' if name == known else 'username_attempt_free.json'
            # sfp_discord keeps its captures pretty-printed; Discord sends them compact ({"taken":true}),
            # which is what WhatsMyName's e_string and m_string match.
            body = json.dumps(fixture_json(f"sfp_discord/{fixture}"), separators=(',', ':'))
            return {'code': '200', 'status': None, 'headers': {'content-type': 'application/json'}, 'realurl': url,
                    'content': body}

        h.route(r'^https://discord\.com/api/v9/unique-username/username-attempt-unauthed$', answer, method='POST')

    def test_availability_sites_are_never_asked_with_default_options(self):
        doc = dict(WMN, sites=[SHARED_SITES[n] for n in ('X', 'Roblox', 'BoardGameGeek', 'Discord (User)')]
                   + [WMN_SITES['Steemit'], WMN_SITES['COLOURlovers'], WMN_SITES['Game Jolt']])
        for site_name, (known, _, _, _) in CAPTURED_AVAILABILITY.items():
            with self.subTest(site=site_name), self.harness(extrasites=False) as h:
                h.route(WMN_ROUTE, json=doc)
                for name in CAPTURED_AVAILABILITY:
                    self.availability_routes(h, name, known)
                self.discord_routes(h, known)
                h.route(r'^https://gamejolt\.com/', text=fixture_text('sfp_accounts/wmn/gamejolt_missing.json'), code=404)
                h.run('USERNAME', known)
                hosts = {urllib.parse.urlsplit(u).hostname for u in h.urls()}
                # The lookup ran (the random-name trust check and the name itself on Game Jolt) ...
                self.assertEqual(2, len([u for u in h.urls() if 'gamejolt.com' in u]))
                # ... and no sign-up form was asked.
                self.assertEqual({'raw.githubusercontent.com', 'gamejolt.com'}, hosts)
                self.assertEqual([], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_availability_checks_report_taken_names_when_opted_in(self):
        # musthavename stays on (the default): the answers never repeat the name, and these checks are exempt.
        # Each account is reported with the shared account-sites.json data, as the other modules report it.
        for site_name, (known, _, _, key) in CAPTURED_AVAILABILITY.items():
            self.assertNotIn(known.lower(), fixture_text(f"sfp_accounts/{ROWS[CAPTURED_AVAILABILITY[site_name][1]]['file']}").lower())
            doc = dict(WMN, sites=[SHARED_SITES[site_name]])
            with self.subTest(site=site_name), self.harness(extrasites=False, availability_checks=True, musthavename=True) as h:
                h.route(WMN_ROUTE, json=doc)
                self.availability_routes(h, site_name, known)
                h.run('USERNAME', known)
                self.assertEqual([SpiderFootHelpers.accountEventData(key, known)], h.data('ACCOUNT_EXTERNAL_OWNED'))
                # One request for the random-name trust check, one for the name.
                self.assertEqual(3, len(h.urls()))
                self.assertIn(f"={known}", h.urls()[2])
                h.run('USERNAME', MISSING)
                self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))

        # sfp_discord's captures are for "danny", a first name that ignorenamedict would skip.
        doc = dict(WMN, sites=[SHARED_SITES['Discord (User)']])
        with self.harness(extrasites=False, availability_checks=True, ignorenamedict=False) as h:
            h.route(WMN_ROUTE, json=doc)
            self.discord_routes(h, 'danny')
            h.run('USERNAME', 'danny')
            self.assertEqual([SpiderFootHelpers.accountEventData('discord', 'danny')], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual('{"username":"danny"}', h.requests[-1]['postData'])

    def test_musthavename_applies_to_every_other_site(self):
        # The exemption is for availability checks only: a profile lookup sent as a POST (Kwork) must
        # still name the account, as profile pages fetched with a GET must.
        site = WMN_SITES['Kwork']
        self.assertFalse(sfp_accounts.isAvailabilityCheck(site))
        req = sfp_accounts.buildRequest(site, 'ilkarkarakurt')
        res = {'code': '200', 'content': '{"success":true,"data":{"total":0}}', 'headers': {}, 'realurl': req['url']}
        self.assertEqual(('missing', 'username not mentioned'), sfp_accounts.siteDecision(site, req, res, True))
        self.assertEqual(('found', 'found'), sfp_accounts.siteDecision(site, req, res, False))
        res = dict(res, content='{"success":true,"data":{"user":"ilkarkarakurt"}}')
        self.assertEqual(('found', 'found'), sfp_accounts.siteDecision(site, req, res, True))
        # lichess's documented exists=1 API answers a bare true or false, so the name is never in it.
        site = {'name': 'lichess.org', 'uri_check': 'https://lichess.org/api/player/autocomplete?term={account}&exists=1',
                'uri_pretty': 'https://lichess.org/@/{account}', 'e_code': 200, 'e_string': 'true', 'm_string': 'false',
                'm_code': 200, 'cat': 'gaming'}
        req = sfp_accounts.buildRequest(site, 'mohammed01')
        for content, decision in (('true', ('found', 'found')), ('false\n', ('missing', 'm_string present')),
                                  ('["true"]', ('missing', 'username not mentioned'))):
            with self.subTest(content=content):
                res = {'code': '200', 'content': content, 'headers': {}, 'realurl': req['url']}
                self.assertEqual(decision, sfp_accounts.siteDecision(site, req, res, True))
        # A captured taken answer, with default options.
        for site_name, (known, taken, free, _) in CAPTURED_AVAILABILITY.items():
            with self.subTest(site=site_name):
                site = SHARED_SITES[site_name]
                for name, row, decision in ((known, ROWS[taken], ('found', 'found')),
                                            (MISSING, ROWS[free], ('missing', 'm_string present'))):
                    req = sfp_accounts.buildRequest(site, name)
                    self.assertEqual(row['url'], req['url'])
                    res = {'code': row['http_code'], 'content': fixture_text(f"sfp_accounts/{row['file']}"),
                           'headers': row['headers'], 'realurl': row['realurl']}
                    self.assertEqual(decision, sfp_accounts.siteDecision(site, req, res, True))
                    self.assertEqual(row['decision'], decision[0])

    # ------------------------------------------------------------------
    # Building requests
    # ------------------------------------------------------------------

    def test_post_site_sends_the_filled_body_and_headers_and_stops_after_a_rate_limit(self):
        # Discord's sign-up form check, which only runs with availability_checks.
        site = WMN_SITES['Discord (User)']
        with self.harness(availability_checks=True) as h:
            route_row(h, ROWS['wmn/discord_ratelimited.json'])
            h.module.info = mock.Mock()
            self.assertEqual([], h.module.checkSites('discord', [site]))
            self.assertEqual(1, len(h.requests))
            req = h.requests[0]
            self.assertEqual('POST', req['method'])
            self.assertEqual('https://discord.com/api/v9/unique-username/username-attempt-unauthed', req['url'])
            self.assertEqual('{"username":"discord"}', req['postData'])
            self.assertEqual({'Content-Type': 'application/json'}, req['headers'])
            self.assertEqual({'Discord (User)'}, h.module.blockedSites)
            h.module.info.assert_called_once()
            self.assertIn('rate limited (HTTP 429)', h.module.info.call_args[0][0])
            # The site is not asked again during this scan.
            self.assertEqual([], h.module.checkSites('discord', [site]))
            self.assertEqual(1, len(h.requests))

    def test_post_site_answer_without_the_name_is_found(self):
        # Steemit's signup check answers {"error":{"type":"error_api_username_used",...}} without repeating
        # the name: it is a username-availability check, which musthavename does not apply to.
        site = WMN_SITES['Steemit']
        self.assertTrue(sfp_accounts.isAvailabilityCheck(site))
        known = ROWS['wmn/steemit_known.json']
        self.assertNotIn('steemit', fixture_text(f"sfp_accounts/{known['file']}").lower())
        responses = {
            '{"username":"steemit"}': known,
            '{"username":"%s"}' % MISSING: ROWS['wmn/steemit_missing.json'],
        }

        def answer(url, kw):
            row = responses[kw['postData']]
            return {'code': row['http_code'], 'status': None, 'headers': row['headers'], 'realurl': url,
                    'content': fixture_text(f"sfp_accounts/{row['file']}")}

        with self.harness(availability_checks=True) as h:
            h.route(r'^https://signup\.steemit\.com/api/check_username$', answer, method='POST')
            self.assertEqual([label(site, 'https://steemit.com/@steemit')], h.module.checkSites('steemit', [site]))
            self.assertEqual([], h.module.checkSites(MISSING, [site]))
            self.assertEqual(['POST', 'POST'], [r['method'] for r in h.requests])

    def test_post_body_escapes_the_name_for_its_content_type(self):
        req = sfp_accounts.buildRequest(WMN_SITES['Discord (User)'], 'a"b\\c')
        self.assertEqual('a"b\\c', json.loads(req['post'])['username'])
        req = sfp_accounts.buildRequest(WMN_SITES['COLOURlovers'], 'bob smith&x')
        self.assertEqual('userName=bob+smith%26x', req['post'])
        self.assertEqual('https://www.colourlovers.com/ajax/check-username-availability', req['url'])
        self.assertEqual(label(WMN_SITES['COLOURlovers'], 'https://www.colourlovers.com/lover/bob%20smith%26x'), req['label'])
        req = sfp_accounts.buildRequest(WMN_SITES['Kwork'], 'bob')
        self.assertEqual('https://kwork.ru/user_kworks/bob', req['url'])
        self.assertEqual('bob', json.loads(req['post'])['username'])

    def test_site_headers_are_passed_to_fetchUrl(self):
        site = WMN_SITES['GitHub (User)']
        with self.harness() as h:
            self.assertEqual([], h.module.checkSites('github', [site]))
            req = h.requests[0]
            self.assertEqual('https://api.github.com/users/github', req['url'])
            self.assertEqual(site['headers'], req['headers'])
            self.assertIsNone(req['postData'])
            self.assertEqual(self.default_options['_useragent'], req['useragent'])

    def test_strip_bad_char_and_names_in_host_names(self):
        blogspot = WMN_SITES['Blogspot']
        self.assertEqual('https://johndoe.blogspot.com/?hl=en-US', sfp_accounts.buildRequest(blogspot, 'john.doe')['url'])
        self.assertIsNone(sfp_accounts.buildRequest(blogspot, 'bob_smith'))
        self.assertIsNone(sfp_accounts.buildRequest(blogspot, '...'))
        omg = WMN_SITES['omg.lol']
        self.assertEqual('bobx', sfp_accounts.buildRequest(omg, '@bob.x')['account'])
        with self.harness() as h:
            self.assertEqual([], h.module.checkSites('bob_smith', [blogspot]))
            self.assertEqual([], h.requests)

    def test_names_are_url_quoted(self):
        site = EXTRA_SITES['GTA5-Mods']
        self.assertEqual('https://www.gta5-mods.com/users/Slim%20Trashman', sfp_accounts.buildRequest(site, 'Slim Trashman')['url'])
        self.assertEqual('https://www.gta5-mods.com/users/a%2Fb%3Fc', sfp_accounts.buildRequest(site, 'a/b?c')['url'])

    # ------------------------------------------------------------------
    # Decisions on captured responses
    # ------------------------------------------------------------------

    def test_game_jolt_profile_containing_the_m_string_is_found(self):
        site = WMN_SITES['Game Jolt']
        row = ROWS['wmn/gamejolt_known.json']
        self.assertIn(site['m_string'], fixture_text(f"sfp_accounts/{row['file']}"))
        with self.harness() as h:
            route_row(h, row)
            route_row(h, ROWS['wmn/gamejolt_missing.json'])
            self.assertEqual([label(site, 'https://gamejolt.com/@gamejolt')], h.module.checkSites('gamejolt', [site]))
            self.assertEqual([], h.module.checkSites(MISSING, [site]))

    def test_osu_redirect_counts_as_its_302_e_code(self):
        site = WMN_SITES['osu!']
        row = ROWS['wmn/osu_known.html']
        self.assertEqual('https://osu.ppy.sh/users/2', row['realurl'])
        with self.harness() as h:
            route_row(h, row)
            route_row(h, ROWS['wmn/osu_missing.html'])
            self.assertEqual([label(site, 'https://osu.ppy.sh/users/peppy')], h.module.checkSites('peppy', [site]))
            self.assertEqual([], h.module.checkSites(MISSING, [site]))
        # The same page without the redirect is not the 302 the entry expects.
        with self.harness() as h:
            route_row(h, row, realurl=row['url'])
            self.assertEqual([], h.module.checkSites('peppy', [site]))

    def test_redirect_away_from_the_profile_means_missing(self):
        site = EXTRA_SITES['Z2U']
        missing = row_for('Z2U', 'missing')
        self.assertEqual('https://www.z2u.com/', missing['realurl'])
        self.assertEqual('redirected away from the profile', missing['reason'])
        # A redirect that keeps the name (to a canonical lower-case URL) is still the profile.
        known = row_for('Z2U', 'known')
        with self.harness() as h:
            route_row(h, known, realurl='https://www.z2u.com/shop/digivolt')
            self.assertEqual([label(site, known['url'])], h.module.checkSites('DigiVolt', [site]))

    def test_redirect_away_ignores_a_name_that_is_part_of_the_host(self):
        # Rule check: every missing Z2U name lands on https://www.z2u.com/ (see the missing capture). A name that
        # occurs in the host, like "z2u", must not make that redirect look like the profile. The storefront body
        # (which has the e_string) and musthavename off leave only the redirect rule to reject it.
        site = EXTRA_SITES['Z2U']
        known, missing = row_for('Z2U', 'known'), row_for('Z2U', 'missing')
        body = fixture_text(f"sfp_accounts/{known['file']}")
        self.assertIn(site['e_string'], body)
        req = sfp_accounts.buildRequest(site, 'z2u')
        res = {'code': '200', 'content': body, 'headers': {}, 'realurl': missing['realurl']}
        self.assertEqual(('missing', 'redirected away from the profile'), sfp_accounts.siteDecision(site, req, res, False))
        self.assertEqual('/shop/digivolt?', sfp_accounts.pathAndQuery('https://www.z2u.com/shop/digivolt'))

    def test_cloudflare_challenge_marks_the_site_blocked_once(self):
        site = EXTRA_SITES['G2G']
        row = ROWS['blocked/oguser_challenge.html']
        with self.harness() as h:
            h.route(r'^https://www\.g2g\.com/', text=fixture_text(f"sfp_accounts/{row['file']}"),
                    code=int(row['http_code']), headers=row['headers'])
            h.module.info = mock.Mock()
            self.assertEqual([], h.module.checkSites('BoostRoom', [site]))
            self.assertEqual({'G2G'}, h.module.blockedSites)
            self.assertIn('Cloudflare challenge', h.module.info.call_args[0][0])
            self.assertEqual([], h.module.checkSites('KingzStore', [site]))
            self.assertEqual(1, len(h.requests))
            h.module.info.assert_called_once()

    def test_sites_blocked_in_one_round_are_logged_on_one_line(self):
        challenge = ROWS['blocked/oguser_challenge.html']
        limited = ROWS['blocked/yougame_429.html']
        sites = [EXTRA_SITES['G2G'], EXTRA_SITES['Thunderstore'], EXTRA_SITES['Tahribat']]
        with self.harness() as h:
            h.route(r'^https://www\.g2g\.com/', text=fixture_text(f"sfp_accounts/{challenge['file']}"),
                    code=403, headers=challenge['headers'])
            h.route(r'^https://thunderstore\.io/', text=fixture_text(f"sfp_accounts/{limited['file']}"), code=429)
            route_site(h, 'Tahribat')
            h.module.info = mock.Mock()
            self.assertEqual([label(EXTRA_SITES['Tahribat'], 'https://www.tahribat.com/Members/HolyOne')],
                             h.module.checkSites('HolyOne', sites))
            h.module.info.assert_called_once_with(
                "2 site(s) refused the check and will not be asked again in this scan: "
                "G2G (Cloudflare challenge); Thunderstore (rate limited (HTTP 429))")
            self.assertEqual([], h.module.checkSites(MISSING, sites))
            h.module.info.assert_called_once()
            self.assertEqual(['https://www.tahribat.com/Members/qzx7kv2wpl9m'], h.urls()[3:])

    def test_slow_site_gets_its_own_timeout(self):
        # G2G took 6.7-12.5 s to serve a known storefront on 2026-11-29; the scan default is 5 s.
        g2g, tahribat = EXTRA_SITES['G2G'], EXTRA_SITES['Tahribat']
        self.assertEqual(30, g2g['timeout'])
        with self.harness(_fetchtimeout=5) as h:
            route_site(h, 'G2G')
            route_site(h, 'Tahribat')
            h.module.checkSites('BoostRoom', [g2g])
            h.module.checkSites('HolyOne', [tahribat])
            self.assertEqual([('https://www.g2g.com/BoostRoom', 30), ('https://www.tahribat.com/Members/HolyOne', 5)],
                             [(r['url'], r['timeout']) for r in h.requests])
        # The entry only ever raises the scan's timeout.
        self.assertEqual(45, sfp_accounts.siteTimeout(g2g, 45))
        self.assertEqual(30, sfp_accounts.siteTimeout(g2g, 'bad'))
        for bad in (0, 61, '30', True, 2.5):
            self.assertIn("'timeout'", sfp_accounts.siteProblem(dict(g2g, timeout=bad)))

    def test_zero_maxthreads_still_checks(self):
        site = EXTRA_SITES['Tahribat']
        with self.harness(_maxthreads=0) as h:
            route_site(h, 'Tahribat')
            self.assertEqual([label(site, 'https://www.tahribat.com/Members/HolyOne')], h.module.checkSites('HolyOne', [site]))

    def test_challenge_title_without_the_header_is_also_a_block(self):
        row = ROWS['blocked/oguser_challenge.html']
        site = EXTRA_SITES['Onedio']
        req = sfp_accounts.buildRequest(site, MISSING)
        res = {'code': '403', 'content': fixture_text(f"sfp_accounts/{row['file']}"), 'headers': {}, 'realurl': req['url']}
        self.assertEqual(('blocked', 'bot challenge page (HTTP 403)'), sfp_accounts.siteDecision(site, req, res))

    def test_http_429_browser_check_is_a_rate_limit(self):
        site = EXTRA_SITES['Thunderstore']
        row = ROWS['blocked/yougame_429.html']
        with self.harness() as h:
            h.route(r'^https://thunderstore\.io/', text=fixture_text(f"sfp_accounts/{row['file']}"), code=429)
            self.assertEqual([], h.module.checkSites('BepInEx', [site]))
            self.assertEqual({'Thunderstore'}, h.module.blockedSites)

    def test_known_profile_with_an_error_status_is_missing(self):
        site = EXTRA_SITES['G2G']
        with self.harness() as h:
            route_row(h, row_for('G2G', 'known'), code=500)
            self.assertEqual([], h.module.checkSites('BoostRoom', [site]))

    def test_sites_with_one_status_code_still_need_it(self):
        # Uludağ Sözlük answers 200 for profiles and for its "user not found" page (e_code == m_code), so m_string
        # decides; an error status never counts as the account being there, even with the profile body.
        site = EXTRA_SITES['Uludağ Sözlük']
        known, missing = row_for(site['name'], 'known'), row_for(site['name'], 'missing')
        self.assertEqual(('200', '200'), (known['http_code'], missing['http_code']))
        with self.harness() as h:
            route_row(h, missing)
            route_row(h, known)
            self.assertEqual([], h.module.checkSites(MISSING, [site]))
            self.assertEqual([label(site, 'https://www.uludagsozluk.com/uludagsozluk01')],
                             h.module.checkSites('uludagsozluk01', [site]))
        req = sfp_accounts.buildRequest(site, 'uludagsozluk01')
        for code in ('404', '403', '500'):
            res = {'code': code, 'content': fixture_text(f"sfp_accounts/{known['file']}"), 'headers': {}, 'realurl': req['url']}
            self.assertEqual(('missing', f'HTTP {code}, expected 200'), sfp_accounts.siteDecision(site, req, res))

    def test_empty_body_and_connection_failure_are_missing(self):
        site = EXTRA_SITES['DonanımHaber Forum']
        row = row_for(site['name'], 'missing')
        self.assertEqual(0, row['full_len'])
        req = sfp_accounts.buildRequest(site, MISSING)
        res = {'code': '200', 'content': '', 'headers': {}, 'realurl': req['url']}
        self.assertEqual(('missing', 'empty response (HTTP 200)'), sfp_accounts.siteDecision(site, req, res))
        with self.harness() as h:
            self.assertEqual([], h.module.checkSites('powerstorm', [site]))
            self.assertEqual(1, len(h.unmatched))
        self.assertEqual('missing', sfp_accounts.siteDecision(site, req, None)[0])

    def test_undecodable_body_is_decoded_not_fatal(self):
        site = EXTRA_SITES['G2G']
        row = row_for('G2G', 'known')
        body = fixture_text(f"sfp_accounts/{row['file']}").encode('utf-8') + b'\xff\xfe'
        with self.harness() as h:
            h.route(r'^https://www\.g2g\.com/BoostRoom$', lambda url, kw: {
                'code': '200', 'status': None, 'content': body, 'headers': {}, 'realurl': url})
            self.assertEqual([label(site, row['url'])], h.module.checkSites('BoostRoom', [site]))

    def test_musthavename(self):
        site = EXTRA_SITES['G2G']
        known = row_for('G2G', 'known')
        with self.harness() as h:
            route_row(h, known, url='https://www.g2g.com/KingzStore')
            self.assertEqual([], h.module.checkSites('KingzStore', [site]))
        with self.harness(musthavename=False) as h:
            route_row(h, known, url='https://www.g2g.com/KingzStore')
            self.assertEqual([label(site, 'https://www.g2g.com/KingzStore')], h.module.checkSites('KingzStore', [site]))

    def test_name_cut_at_the_period_is_missing(self):
        site = EXTRA_SITES['G2G']
        with self.harness(musthavename=False) as h:
            route_row(h, row_for('G2G', 'known'), url='https://www.g2g.com/BoostRoom.x')
            self.assertEqual([], h.module.checkSites('BoostRoom.x', [site]))

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def test_username_event_reports_the_account(self):
        with self.harness(categories='shopping') as h:
            for name in ('G2G', 'Z2U', 'SWAPD', 'GameSatış'):
                route_site(h, name)
            events = h.run('USERNAME', 'BoostRoom')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED'], [e.eventType for e in events])
            self.assertEqual('G2G (Category: shopping)\n<SFURL>https://www.g2g.com/BoostRoom</SFURL>', events[0].data)
            self.assertEqual('USERNAME', events[0].sourceEvent.eventType)
            self.assertEqual([WMN_URL], h.unmatched)
            # One random name for the trust check, then the real one, on each of the four sites.
            self.assertEqual(1 + 4 + 4, len(h.requests))
            state = [v for k, v in h.cache.items() if k.startswith(STATE_CACHE_KEY)]
            self.assertEqual(['None'], state)

    def test_api_site_reports_its_profile_url(self):
        with self.harness(categories='shopping') as h:
            route_site(h, 'SWAPD')
            events = h.run('USERNAME', 'SWAPD')
            self.assertEqual(['SWAPD (Category: shopping)\n<SFURL>https://swapd.co/u/SWAPD</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(1, len(events))

    def test_emailaddr_emits_username_and_its_lookup_follows(self):
        with self.harness(categories='tech') as h:
            route_site(h, 'DonanımHaber Forum')
            route_site(h, 'Tahribat')
            events = h.run('EMAILADDR', 'powerstorm@donanimhaber.com')
            self.assertEqual([('USERNAME', 'powerstorm')], [(e.eventType, e.data) for e in events])
            self.assertEqual([], h.requests)
            # The scanner hands the module its own USERNAME event back.
            h.module.handleEvent(events[0])
            self.assertEqual(['DonanımHaber Forum (Category: tech)\n<SFURL>https://forum.donanimhaber.com/profil/powerstorm</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertIs(events[0], h.emitted('ACCOUNT_EXTERNAL_OWNED')[0].sourceEvent)

    def test_emailaddr_ignored_when_userfromemail_is_off(self):
        with self.harness(userfromemail=False) as h:
            self.assertEqual([], h.run('EMAILADDR', 'powerstorm@donanimhaber.com'))

    def test_human_name_emits_both_username_forms(self):
        with self.harness() as h:
            events = h.run('HUMAN_NAME', 'Slim Trashman')
            self.assertEqual([('USERNAME', 'slim.trashman'), ('USERNAME', 'slimtrashman')],
                             [(e.eventType, e.data) for e in events])
            self.assertEqual([], h.requests)

    def test_domain_name_keyword_becomes_a_username(self):
        with self.harness() as h:
            self.assertEqual(['1000kitap'], [e.data for e in h.run('DOMAIN_NAME', '1000kitap.com')])

    def test_derived_usernames_are_filtered(self):
        with self.harness() as h:
            self.assertEqual([], h.run('EMAILADDR', 'admin@example.com'))
            self.assertEqual([], h.run('EMAILADDR', 'john@example.com'))
            self.assertEqual([], h.run('EMAILADDR', 'abc@example.com'))
            self.assertEqual(['powerstorm'], [e.data for e in h.run('EMAILADDR', 'powerstorm@example.com')])
            self.assertEqual([], h.run('EMAILADDR', 'powerstorm@example.org'))

    def test_usernames_from_other_modules_are_filtered_before_lookup(self):
        with self.harness() as h:
            for name in ('admin', 'john', 'Geometrically', 'abc'):
                self.assertEqual([], h.run('USERNAME', name))
            self.assertEqual([], h.requests)

    def test_the_target_username_is_looked_up_even_if_it_is_a_dictionary_word(self):
        with self.harness(target_value='Geometrically', target_type='USERNAME', categories='gaming') as h:
            route_site(h, 'Modrinth')
            h.run('USERNAME', 'Geometrically')
            self.assertIn('Modrinth (Category: gaming)\n<SFURL>https://modrinth.com/user/Geometrically</SFURL>',
                          h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_own_non_username_events_and_repeats_are_ignored(self):
        with self.harness() as h:
            evt = h.event('EMAILADDR', 'powerstorm@donanimhaber.com', module='sfp_accounts')
            h.module.handleEvent(evt)
            self.assertEqual([], h.events)
            self.assertEqual(1, len(h.run('EMAILADDR', 'seko@donanimhaber.com')))
            self.assertEqual([], h.run('EMAILADDR', 'seko@donanimhaber.com'))

    def test_sites_that_report_a_random_name_are_distrusted(self):
        known = row_for('G2G', 'known')
        with self.harness(categories='shopping', musthavename=False) as h:
            h.route(r'^https://www\.g2g\.com/', text=fixture_text(f"sfp_accounts/{known['file']}"), code=200)
            for name in ('Z2U', 'SWAPD', 'GameSatış'):
                route_site(h, name)
            self.assertEqual([], h.run('USERNAME', 'BoostRoom'))
            self.assertNotIn('G2G', [s['name'] for s in h.module.sites])
            g2g = [u for u in h.urls() if 'g2g.com' in u]
            self.assertEqual(1, len(g2g))
            self.assertNotIn('BoostRoom', g2g[0])
            self.assertEqual([['G2G']], [v for k, v in h.cache.items() if k.startswith(STATE_CACHE_KEY)])
            # A later scan reuses the stored verdict instead of probing again.
            cache = dict(h.cache)
        with self.harness(categories='shopping', musthavename=False) as h:
            h.cache.update({k: '\n'.join(v) if isinstance(v, list) else v for k, v in cache.items()})
            route_site(h, 'Z2U')
            h.run('USERNAME', 'DigiVolt')
            self.assertFalse([u for u in h.urls() if 'g2g.com' in u])
            self.assertEqual(['Z2U (Category: shopping)\n<SFURL>https://www.z2u.com/shop/DigiVolt</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_trust_verdict_is_redone_when_a_site_definition_changes(self):
        known = row_for('G2G', 'known')
        with self.harness(categories='shopping', musthavename=False) as h:
            h.route(r'^https://www\.g2g\.com/', text=fixture_text(f"sfp_accounts/{known['file']}"), code=200)
            for name in ('Z2U', 'SWAPD', 'GameSatış'):
                route_site(h, name)
            h.run('USERNAME', 'BoostRoom')
            cache = {k: '\n'.join(v) if isinstance(v, list) else v for k, v in h.cache.items()}
        self.assertEqual(['G2G'], [v for k, v in cache.items() if k.startswith(STATE_CACHE_KEY)])
        # Same names, but G2G's entry now looks for a different string: its old verdict no longer applies.
        changed = [dict(s, e_string='store-header') if s['name'] == 'G2G' else s for s in EXTRA]
        with self.harness(categories='shopping', musthavename=False) as h:
            h.cache.update(cache)
            h.module.bundledSites = lambda: changed
            for name in ('Z2U', 'SWAPD', 'GameSatış'):
                route_site(h, name)
            h.run('USERNAME', 'DigiVolt')
            self.assertEqual(2, len([k for k in h.cache if k.startswith(STATE_CACHE_KEY)]))
            g2g = [u for u in h.urls() if 'g2g.com' in u]
            self.assertEqual(2, len(g2g))
            self.assertEqual('https://www.g2g.com/DigiVolt', g2g[1])

    def test_permutations_replace_characters_in_place(self):
        module = sfp_accounts()
        perms = module.generatePermutations('a_b9')
        self.assertIn('4_b9', perms)
        self.assertIn('a_v9', perms)
        self.assertIn('a_n9', perms)
        self.assertNotIn('a_bv', perms)  # the old code replaced the wrong position after '_' and '9'
        self.assertNotIn('a_b9', perms)
        self.assertIn('a_b9_', perms)
        self.assertIn('-a_b9', perms)
        self.assertIn('aa_b9', perms)
        self.assertEqual(sorted(perms), perms)

    def test_permutate_reports_similar_accounts(self):
        site = EXTRA_SITES['G2G']
        known = row_for('G2G', 'known')
        with self.harness(categories='shopping', musthavename=False, permutate=True) as h:
            route_row(h, known)
            route_row(h, known, url='https://www.g2g.com/BoostRoom_')
            route_site(h, 'G2G')
            h.run('USERNAME', 'BoostRoom')
            self.assertEqual([label(site, 'https://www.g2g.com/BoostRoom')], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual([label(site, 'https://www.g2g.com/BoostRoom_')], h.data('SIMILAR_ACCOUNT_EXTERNAL'))


def _site_test(site_name, kind):
    def test(self):
        site = EXTRA_SITES[site_name]
        row = row_for(site_name, kind)
        with self.harness() as h:
            route_row(h, row)
            found = h.module.checkSites(row['username'], [site])
            self.assertEqual([row['url']], h.urls())
            if kind == 'known':
                quoted = urllib.parse.quote(row['username'], safe='')
                pretty = (site.get('uri_pretty') or site['uri_check']).replace('{account}', quoted)
                self.assertEqual([label(site, pretty)], found)
            else:
                self.assertEqual([], found)
    test.__doc__ = f"{site_name}: captured {kind} response gives the recorded decision"
    return test


for _site in EXTRA:
    _slug = re.sub(r'[^a-z0-9]+', '_', _site['name'].lower().encode('ascii', 'ignore').decode()).strip('_')
    for _kind in ('known', 'missing'):
        setattr(TestModuleAccounts, f"test_bundled_{_slug}_{_kind}", _site_test(_site['name'], _kind))


SHARED_WMN = fixture_json('sfp_accounts/wmn-shared-sites.json')
SHARED_SITES = {site['name']: site for site in SHARED_WMN['sites']}


class TestAccountReportingConvention(unittest.TestCase):
    """The convention in sfp_accounts' docstring: an account several modules find is reported with the same data."""

    def harness(self, module_cls, **opts):
        h = ModuleHarness(module_cls, self.default_options, opts={**self.default_options, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        # sfscan names each module instance; the recursion guards rely on it.
        h.module.__name__ = module_cls.__name__
        return h

    @staticmethod
    def wmn(site_name, account):
        """What sfp_accounts reports for an account on a WhatsMyName site."""
        site = SHARED_SITES.get(site_name) or EXTRA_SITES[site_name]
        return sfp_accounts.buildRequest(site, account)['label']

    def test_the_shared_sites_file_lists_the_sites_each_module_uses(self):
        from modules import sfp_discord, sfp_gamingprofiles, sfp_telegram, sfp_tool_userscanner, sfp_youtube
        doc = json.loads(resources.files('spiderfoot.dicts').joinpath('account-sites.json').read_text(encoding='utf-8'))
        uses = {
            'sfp_accounts': set(WMN_ACCOUNT_SITES.values()),
            'sfp_gamingprofiles': set(sfp_gamingprofiles.SITE),
            'sfp_tool_userscanner': set(sfp_tool_userscanner.ACCOUNT_MODULES.values()),
            'sfp_youtube': {'youtube', 'youtube-user'},
            'sfp_telegram': {'telegram'},
            'sfp_discord': {'discord'},
        }
        for module, keys in uses.items():
            with self.subTest(module=module):
                self.assertEqual(keys, {k for k, site in doc['sites'].items() if module in site['modules']})
        labels = [site['label'] for site in doc['sites'].values()]
        for key, site in doc['sites'].items():
            with self.subTest(key=key):
                # Only sites more than one module checks belong there, and the other URL
                # forms of such a site ('youtube-c' beside 'youtube'), so they share its label.
                self.assertTrue(len(set(site['modules'])) > 1 or labels.count(site['label']) > 1)
                self.assertLessEqual(set(site['modules']), set(uses))
                self.assertEqual({'label', 'category', 'url', 'modules'}, set(site))
        # No module keeps a copy of the table any more.
        for module in (sfp_discord, sfp_gamingprofiles, sfp_telegram, sfp_tool_userscanner, sfp_youtube):
            self.assertFalse(hasattr(module, 'ACCOUNT_SITES'), module.__name__)
        # user-scanner modules are named after their files; only vetted ones ever run.
        self.assertLessEqual(set(sfp_tool_userscanner.ACCOUNT_MODULES),
                             set(sfp_tool_userscanner.TIER_A) | set(sfp_tool_userscanner.TIER_B))

    def test_third_party_viewers_only_where_the_platform_has_no_profile_page(self):
        # The url rule: the site's own profile page, never a mirror; a named, widely used third-party
        # viewer only where the platform has none at all. Minecraft (NameMC) is the one such site.
        doc = json.loads(resources.files('spiderfoot.dicts').joinpath('account-sites.json').read_text(encoding='utf-8'))
        rule = ' '.join(doc['description'])
        self.assertIn('never an API endpoint, a search page or a mirror', rule)
        self.assertIn('Where the platform has no public profile page at all, a named,', rule)
        self.assertIn("Minecraft's", rule)
        self.assertIn('NameMC (namemc.com)', rule)
        self.assertEqual('https://namemc.com/profile/{account}', doc['sites']['minecraft']['url'])
        self.assertIsNone(doc['sites']['discord']['url'])
        self.assertEqual('https://truckersmp.com/user/{account}', doc['sites']['truckersmp']['url'])

    def test_every_shared_site_is_one_this_module_checks(self):
        sites = SpiderFootHelpers.accountSites()
        self.assertEqual(set(sites), set(WMN_ACCOUNT_SITES.values()))
        known = {name.lower() for name in SHARED_SITES} | {name.lower() for name in EXTRA_SITES}
        self.assertEqual(set(), set(WMN_ACCOUNT_SITES) - known)
        for key, (site, category, template) in sites.items():
            with self.subTest(key=key):
                self.assertNotIn('(User)', site)
                self.assertIn(category, SHARED_WMN['categories'])
                if template is not None:
                    self.assertTrue(template.startswith('https://'))
                    self.assertEqual(1, template.count('{account}'))

    def test_shared_sites_are_reported_by_profile_url_not_by_the_check(self):
        cases = {
            # WhatsMyName's uri_pretty is a search page, a third-party mirror or an API endpoint here.
            'Roblox': "Roblox (Category: gaming)\n<SFURL>https://www.roblox.com/users/profile?username=builderman</SFURL>",
            'MCUUID (Minecraft)': "Minecraft (Category: gaming)\n<SFURL>https://namemc.com/profile/builderman</SFURL>",
            'Discord (User)': "Discord (Category: social)\nUsername builderman is registered (Discord has no public profile URL)",
            'YouTube User2': "YouTube (Category: video)\n<SFURL>https://www.youtube.com/@builderman</SFURL>",
            'YouTube User': "YouTube (Category: video)\n<SFURL>https://www.youtube.com/user/builderman</SFURL>",
            'GitHub (User)': "GitHub (Category: coding)\n<SFURL>https://github.com/builderman</SFURL>",
            'Twitch': "Twitch (Category: gaming)\n<SFURL>https://www.twitch.tv/builderman</SFURL>",
            'TikTok': "TikTok (Category: social)\n<SFURL>https://www.tiktok.com/@builderman</SFURL>",
            'Bluesky Username': "Bluesky (Category: social)\n<SFURL>https://bsky.app/profile/builderman.bsky.social</SFURL>",
            # Unchanged from the entry's own label.
            'TruckersMP': "TruckersMP (Category: gaming)\n<SFURL>https://truckersmp.com/user/builderman</SFURL>",
            'osu!': "osu! (Category: gaming)\n<SFURL>https://osu.ppy.sh/users/builderman</SFURL>",
            'Modrinth': "Modrinth (Category: gaming)\n<SFURL>https://modrinth.com/user/builderman</SFURL>",
        }
        for site_name, data in cases.items():
            with self.subTest(site=site_name):
                self.assertEqual(data, self.wmn(site_name, 'builderman'))
        # The name is percent-encoded as it was looked up, case kept.
        self.assertEqual("Steam (Category: gaming)\n<SFURL>https://steamcommunity.com/id/Bob%20Smith</SFURL>",
                         self.wmn('Steam', 'Bob Smith'))
        # Sites no other module checks keep WhatsMyName's label.
        self.assertEqual(label(WMN_SITES['Game Jolt'], 'https://gamejolt.com/@gamejolt'),
                         sfp_accounts.buildRequest(WMN_SITES['Game Jolt'], 'gamejolt')['label'])

    def test_distrusted_sites_are_found_by_name_whatever_their_label(self):
        # The label of "GitHub (User)" starts with "GitHub": distrustSites() must still drop the right entry.
        site = SHARED_SITES['GitHub (User)']

        def answer(url, kwargs):
            # A site that says every name exists, repeating the name it was asked for.
            return {'code': str(site['e_code']), 'content': f"{site['e_string']} {url.rsplit('/', 1)[-1]}",
                    'headers': {}, 'realurl': url, 'status': None}

        with ModuleHarness(sfp_accounts, self.default_options, opts={**self.default_options, '_maxthreads': 1}) as h:
            h.route(r'^https://api\.github\.com/users/', answer)
            h.module.sites = [site, EXTRA_SITES['G2G']]
            h.module.distrustSites()
            self.assertEqual(['G2G'], [s['name'] for s in h.module.sites])
            self.assertEqual([['GitHub (User)']], list(h.cache.values()))

    def test_gaming_accounts_match_sfp_gamingprofiles(self):
        from modules.sfp_gamingprofiles import sfp_gamingprofiles
        fx = 'sfp_gamingprofiles/'
        cases = [
            ('Steam', 'robinwalker', [(r'^https://steamcommunity\.com/id/robinwalker\?xml=1$', fx + 'steam_id_robinwalker.xml', None)]),
            # Steam spells this one "xPaw"; both modules report the name looked up.
            ('Steam', 'xpaw', [(r'^https://steamcommunity\.com/id/xpaw\?xml=1$', fx + 'steam_id_xpaw.xml', None)]),
            ('Roblox', 'builderman', [(r'^https://users\.roblox\.com/v1/usernames/users$', fx + 'roblox_usernames_builderman.json', 'POST'),
                                      (r'^https://users\.roblox\.com/v1/users/156$', fx + 'roblox_user_156.json', None)]),
            ('MCUUID (Minecraft)', 'jeb_', [(r'^https://api\.mojang\.com/users/profiles/minecraft/jeb_$', fx + 'mojang_profile_jeb_.json', None)]),
            ('Twitch', 'Twitch', [(r'^https://www\.twitch\.tv/twitch$', fx + 'twitch_page_twitch.html', None)]),
            ('Kick', 'kick', [(r'^https://kick\.com/kick$', fx + 'kick_page_kick.html', None)]),
        ]
        for site_name, name, routes in cases:
            with self.subTest(site=site_name, name=name), self.harness(sfp_gamingprofiles) as h:
                for pattern, fixture, method in routes:
                    h.route(pattern, text=fixture_text(fixture), method=method)
                h.run('USERNAME', name)
                self.assertEqual([self.wmn(site_name, name)], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_youtube_accounts_match_sfp_youtube(self):
        from modules.sfp_youtube import sfp_youtube
        with self.harness(sfp_youtube) as h:
            h.route(r'^https://www\.youtube\.com/feeds/videos\.xml\?user=YouTube$', text=fixture_text('sfp_youtube/rss_user_YouTube.xml'))
            h.run('USERNAME', 'YouTube')
            self.assertEqual([self.wmn('YouTube User', 'YouTube')], h.data('ACCOUNT_EXTERNAL_OWNED'))
        # The keyed @handle path (no captured API success body yet) builds its data the same way.
        self.assertEqual(self.wmn('YouTube User2', 'GoogleDevelopers'),
                         SpiderFootHelpers.accountEventData('youtube', 'GoogleDevelopers'))

    def test_userscanner_accounts_match(self):
        from modules.sfp_tool_userscanner import TIER_A, sfp_tool_userscanner
        cases = [
            ('github.json', 'github', ['GitHub (User)', 'YouTube User2', 'TikTok']),
            ('roblox.json', 'Roblox', ['Roblox']),
            ('telegram.json', 'telegram', ['Telegram']),
            ('chesscom.json', 'chesscom', ['Chess.com']),
            ('lichess.json', 'lichess', ['lichess.org']),
        ]
        for fixture, name, sites in cases:
            with self.subTest(fixture=fixture), self.harness(sfp_tool_userscanner) as h:
                rows = fixture_json(f'sfp_tool_userscanner/{fixture}')
                h.module.processResults(h.event('USERNAME', name), name, False, rows)
                self.assertEqual([self.wmn(s, name) for s in sites], h.data('ACCOUNT_EXTERNAL_OWNED'))

        # The registration check (availability_checks) matches WhatsMyName's and sfp_discord's.
        with self.harness(sfp_tool_userscanner, availability_checks=True) as h:
            rows = [r for r in fixture_json('sfp_tool_userscanner/github.json') if r['site_name'] == 'Discord']
            h.module.processResults(h.event('USERNAME', 'github'), 'github', False, rows)
            self.assertEqual([self.wmn('Discord (User)', 'github')], h.data('ACCOUNT_EXTERNAL_OWNED'))

        # A Twitch channel user-scanner finds through TwitchTracker is the Twitch account sfp_accounts finds the same way.
        twitch = {'status': 'Found', 'reason': '', 'username': 'eslcs', 'site_name': 'Twitchtracker', 'category': 'Gaming',
                  'url': 'https://twitchtracker.com/eslcs', 'extra': {}, 'media': {}}
        self.assertEqual('https://twitchtracker.com/{account}', SHARED_SITES['Twitch']['uri_check'])
        with self.harness(sfp_tool_userscanner) as h:
            h.module.processResults(h.event('USERNAME', 'eslcs'), 'eslcs', False, [twitch])
            self.assertEqual([self.wmn('Twitch', 'eslcs')], h.data('ACCOUNT_EXTERNAL_OWNED'))

        # TruckersMP: user-scanner's truckersmp_user reads the profile page, WhatsMyName the member search.
        # Both are the same account (user-scanner's site_name for the module is "Truckersmp.user").
        truckers = {'status': 'Found', 'reason': '', 'username': 'builderman', 'site_name': 'Truckersmp.user',
                    'category': 'Gaming', 'url': 'https://truckersmp.com/user/builderman', 'extra': {}, 'media': {}}
        self.assertEqual('https://truckersmp.com/user/search?search={account}', SHARED_SITES['TruckersMP']['uri_check'])
        self.assertIn('truckersmp_user', TIER_A)
        with self.harness(sfp_tool_userscanner) as h:
            h.module.processResults(h.event('USERNAME', 'builderman'), 'builderman', False, [truckers])
            self.assertEqual([self.wmn('TruckersMP', 'builderman')], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(["TruckersMP (Category: gaming)\n<SFURL>https://truckersmp.com/user/builderman</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_telegram_and_discord_modules_follow_the_convention(self):
        from modules.sfp_discord import sfp_discord
        from modules.sfp_telegram import sfp_telegram
        with self.harness(sfp_telegram) as h:
            h.route(r'^https://t\.me/levlam$', text=fixture_text('sfp_telegram/tme_user_levlam.html'))
            h.run('USERNAME', 'levlam')
            self.assertEqual([self.wmn('Telegram', 'levlam')], h.data('ACCOUNT_EXTERNAL_OWNED'))
        # The page spells it "BotFather"; the account is reported by the name looked up, as here.
        with self.harness(sfp_telegram) as h:
            h.route(r'^https://t\.me/botfather$', text=fixture_text('sfp_telegram/tme_bot_BotFather.html'))
            h.run('USERNAME', 'botfather')
            self.assertEqual([self.wmn('Telegram', 'botfather')], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(["Telegram (Category: social)\n<SFURL>https://t.me/botfather</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
        with self.harness(sfp_discord, check_usernames=True) as h:
            h.route(r'discord\.com/api/v9/unique-username/username-attempt-unauthed',
                    text=fixture_text('sfp_discord/username_attempt_taken.json'), method='POST')
            h.run('USERNAME', 'Danny')
            self.assertEqual([self.wmn('Discord (User)', 'Danny')], h.data('ACCOUNT_EXTERNAL_OWNED'))
