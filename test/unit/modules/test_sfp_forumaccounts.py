# Fixtures in fixtures/sfp_forumaccounts/ are real pages. None could be captured with a logged-in session (the
# module's whole premise is that SpiderFoot never logs in), so they are archived copies of real pages from the
# Wayback Machine (web.archive.org/web/<timestamp>id_/<url>, the original bytes) and plain guest GETs made on
# 2026-11-29 from a Hetzner datacenter IP in Helsinki (AS24940). Where a site could not be captured, a page of
# another public board running the same engine and version stands in for it, as noted. Each HTML file starts
# with a comment naming its source URL and timestamp. Trimming only deletes (script, style, svg and noscript
# elements, comments, blank lines and the named blocks of navigation, other members' content or third-party
# widgets); retained bytes are unedited, and ISO-8859 pages keep their charset.
#   xf2_blackhatworld_member_view.html   BlackHatWorld (XenForo 2.3) admin Diamond Damien, Wayback 20261002220651
#   xf2_blasthack_member_view.html       BlastHack (XenForo 2.2, UI.X, Russian) admin FYP, Wayback 20260902151748
#   xf2_technopat_member_view.html       Technopat (XenForo 2.2, Turkish) founder Recep Baltaş, Wayback 20250226121720
#   xf2_turkhackteam_member_view.html    TurkHackTeam (XenForo 2.3, Turkish) Admin, Wayback 20250809001341
#   xf2_platinmods_member_notable.html   XenForo 2.3 not-found answer (member_notable + blockMessage--error),
#                                        live GET platinmods.com/members/?username=qzx7kv2wpl9m 2026-11-29 08:09 UTC;
#                                        stands in for the other XenForo 2.3 boards, whose own answer is behind a wall
#   xf2_ragezone_login.html              RaGEZONE login template (HTTP 403), live 2026-11-29 08:09 UTC
#   xf1_sythe_member.html                Sythe (XenForo 1) user 1, Wayback 20250613003648
#   vb3_unknowncheats_member.html        UnknownCheats (vBulletin 3.8.7) member.php?username= hit, Wayback 20230316105301
#                                        (a regular member: no staff profile was ever archived; the about, friends and
#                                        visitor blocks and the age field are cut)
#   vb3_unknowncheats_notregistered.html the same board's not-found answer, Wayback 20240114103738
#   vb3_exetools_nopermission.html       Exetools (vBulletin 3.8.11) no-permission page (HTTP 403), live 2026-11-29 08:09 UTC
#   vb3_frmtr_nopermission.html          FRMTR (vBulletin 3.8.9, ISO-8859-9) Turkish no-permission page, Wayback 20230510222431
#   vb4_ownedcore_member.html            OwnedCore (vBulletin 4.2) administrator devpmal, Wayback 20130613195411
#   mybb_cracked_get_users.json          live GET cracked.st/xmlhttp.php?action=get_users&query=Liars, 2026-11-29 08:48 UTC
#   mybb_cracked_profile.html            live GET cracked.st/member.php?action=profile&uid=78748 (ends on /Liars), 08:31 UTC
#   mybb_cracked_nomember.html           live GET cracked.st/qzx7kv2wpl9m (HTTP 404 nomember), 08:31 UTC
#   mybb_hackforums_profile.html         Hack Forums founder Omniscient (uid 1), Wayback 20260812143114
#   phpbb2_cheatengine_profile.html      Cheat Engine forum (phpBB 2.0, ISO-8859-1) Dark Byte, Wayback 20241221081548
#   phpbb3_fearless_profile.html         FearLess (phpBB 3.3) founder account admin, Wayback 20240424084035
#   custom_eksi_profile.html / _notfound Ekşi Sözlük ssg (Wayback 20250820113638) / 0xf8 HTTP 404 (Wayback 20250316162912)
#   custom_teknoseyir_profile.html / _notfound  mesutcevik (Wayback 20250620045216) / adama HTTP 404 (Wayback 20240122013936)
#   custom_kizlarsoruyor_profile.html    the official /fenomen/kizlarsoruyor, Wayback 20250613194914
#   custom_hesap_profile.html            the official /u/hesap, Wayback 20261011215121
#   custom_mpgh_member.html              MPGH v3 head admin Dave84311, Wayback 20261114200904
#   custom_rscripts_notfound.html        Rscripts @bommunity HTTP 404, Wayback 20250920160604
#   custom_n11_store.html / _notfound    n11 store 01akalite (Wayback 20250810044436) / HTTP 404 page (Wayback 20250908222501)
#   custom_nsosyal_profile.html          NSosyal official account, Wayback 20251226102912
#   custom_dolap_notfound.html           Dolap HTTP 404, Wayback 20240309154940
#   challenge_*.html                     live 2026-11-29 08:07-08:09 UTC: Hack Forums Cloudflare challenge (HTTP 403,
#                                        cf-mitigated: challenge), BlastHack DDoS-Guard (403, Server: ddos-guard),
#                                        YouGame browser check (HTTP 429), UnknownCheats 'Checking your browser'
#                                        (HTTP 200), Ekşi Sözlük Cloudflare challenge (403), İtemSatış geo-block (403)
# Cookie values in these tests are made up and contain SECRET, so the tests can check they never leave the jar.
import copy
import itertools
import json
import logging
import os
import re
import tempfile
import unittest
import urllib.parse
from unittest import mock

import responses
from requests.cookies import RequestsCookieJar

from modules import sfp_forumaccounts as fa
from modules.sfp_forumaccounts import (CookieFileError, Page, parse_cookie_text, read_cookie_file,
                                       sfp_forumaccounts, site_jar)
from sflib import SpiderFoot, _urlOrigin
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path, fixture_text

FX = 'sfp_forumaccounts/'
UA = 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'

COOKIES = {
    'blackhatworld': [
        '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-bhw',
        '#HttpOnly_www.blackhatworld.com\tFALSE\t/\tTRUE\t2147483647\txf_user\tSECRET-xfuser-bhw',
    ],
    'blackhatworld-guest': ['.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-bhw'],
    'blasthack': ['.blast.hk\tTRUE\t/\tFALSE\t0\t__ddg1_\tSECRET-ddg-bh'],
    'technopat': ['.technopat.net\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-tp'],
    'turkhackteam': ['#HttpOnly_.turkhackteam.org\tTRUE\t/\tTRUE\t2147483647\txf_user\tSECRET-xfuser-tht'],
    'ragezone': ['#HttpOnly_.ragezone.com\tTRUE\t/\tTRUE\t2147483647\txf_user\tSECRET-xfuser-rz'],
    'yougame': ['yougame.biz\tFALSE\t/\tFALSE\t0\tipp_uid\tSECRET-ipp-yg'],
    'sythe': ['.sythe.org\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-sythe'],
    'unknowncheats': ['www.unknowncheats.me\tFALSE\t/\tTRUE\t0\t__Host-openwaf_ch\tSECRET-waf-uc'],
    'ownedcore': ['.ownedcore.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-oc'],
    'exetools': ['.exetools.com\tTRUE\t/\tFALSE\t2147483647\tbbuserid\tSECRET-uid-ex',
                 '.exetools.com\tTRUE\t/\tFALSE\t2147483647\tbbpassword\tSECRET-pw-ex'],
    'exetools-clearance-only': ['.exetools.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-ex'],
    'frmtr': ['.frmtr.com\tTRUE\t/\tFALSE\t2147483647\tbbftruserid\tSECRET-uid-frmtr'],
    'cracked': ['cracked.st\tFALSE\t/\tTRUE\t0\tmybbuser\tSECRET-mybbuser-cr'],
    'cracked-guest': ['.cracked.st\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-cr'],
    'hackforums': ['.hackforums.net\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-hf'],
    'cheatengine': ['.cheatengine.org\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-ce'],
    'fearless': ['.fearlessrevolution.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-fl'],
    'eksisozluk': ['.eksisozluk.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-eksi'],
    'teknoseyir': ['.teknoseyir.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-ts'],
    'kizlarsoruyor': ['.kizlarsoruyor.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-ks'],
    'hesap': ['.hesap.com.tr\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-hesap'],
    'mpgh': ['.mpgh.net\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-mpgh'],
    'rscripts': ['.rscripts.net\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-rs'],
    'n11': ['.n11.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-n11'],
    'nsosyal': ['.nsosyal.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-ns'],
    'dolap': ['.dolap.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-dolap'],
    'itemsatis': ['.itemsatis.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf-is'],
    'unrelated': ['.example.org\tTRUE\t/\tTRUE\t0\tsession\tSECRET-elsewhere'],
}


def fixture_body(name):
    """A fixture as fetchUrl hands it over: str when it is UTF-8, bytes otherwise."""
    raw = fixture_path(FX + name).read_bytes()
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw


def sites_by_key():
    return {s['key']: s for s in fa.load_sites()['sites']}


class TestModuleForumAccounts(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def cookie_file(self, *keys, name='cookies.txt'):
        lines = ['# Netscape HTTP Cookie File', '# exported for the tests; values are made up']
        for key in keys:
            lines += COOKIES[key]
        path = os.path.join(self.tmp.name, name)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
        os.chmod(path, 0o600)
        return path

    def harness(self, *keys, opts=None, **kwargs):
        options = {'cookie_file': self.cookie_file(*keys), 'browser_user_agent': UA, 'delay': 0}
        options.update(opts or {})
        kwargs.setdefault('strict', True)
        return ModuleHarness(sfp_forumaccounts, self.default_options, opts=options, **kwargs)

    def errors(self, logs):
        return [r.getMessage() for r in logs.records if r.levelno >= logging.ERROR]

    def assertNoSecrets(self, h, logs=None):
        for e in h.events:
            self.assertNotIn('SECRET', e.data)
        if logs is not None:
            for r in logs.records:
                self.assertNotIn('SECRET', r.getMessage())

    def raw(self, h):
        return [json.loads(d) for d in h.data('RAW_RIR_DATA')]

    # ---- module meta ----

    def test_meta_is_an_operator_session_module_not_an_api_key(self):
        m = sfp_forumaccounts()
        self.assertEqual("Forum Accounts (operator session)", m.meta['name'])
        self.assertEqual(["Footprint", "Investigate"], m.meta['useCases'])
        self.assertEqual(["Social Media"], m.meta['categories'])
        self.assertNotIn('apikey', m.meta['flags'])
        self.assertFalse([o for o in m.opts if 'api_key' in o])
        self.assertEqual(set(m.opts), set(m.optdescs))
        self.assertIn('cookies', m.meta['dataSource']['description'])
        self.assertIn('User-Agent', m.meta['dataSource']['description'])
        self.assertEqual(['USERNAME'], m.watchedEvents())

    # ---- the site list ----

    def test_forums_json_entries_are_valid(self):
        data = fa.load_sites()
        keys = [s['key'] for s in data['sites']]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertGreaterEqual(len(keys), 35)
        for site in data['sites']:
            with self.subTest(site=site['key']):
                self.assertIsNone(fa.site_problem(site, data['categories']))
                if site.get('login') == 'required':
                    self.assertTrue(site.get('login_cookies'))
                self.assertIn('known_account', site)
                self.assertIn(site.get('confidence'), ('high', 'medium', 'low'))
                self.assertTrue(site.get('evidence'))
                # MyBB ignores member.php?action=profile&username= and shows a logged-in viewer their own profile.
                for template in site['lookup'].values():
                    self.assertNotIn('action=profile&username=', template)
        self.assertEqual({'xenforo2', 'xenforo1', 'vbulletin', 'mybb', 'phpbb2', 'phpbb3', 'custom'},
                         {s['engine'] for s in data['sites']})
        self.assertTrue({'cheats', 'account-trading', 'modding', 'turkish'} <= set(data['categories']))

    def test_site_problem_rejects_bad_entries(self):
        cats = {'cheats': ''}
        good = {'key': 'x1', 'name': 'X', 'url': 'https://www.x.example', 'domains': ['x.example'], 'category': 'cheats',
                'engine': 'xenforo2', 'lookup': {'profile': '/members/?username={name}'}}
        self.assertIsNone(fa.site_problem(good, cats))
        self.assertIn('outside', fa.site_problem(dict(good, domains=['y.example']), cats))
        self.assertIn('https', fa.site_problem(dict(good, url='http://www.x.example'), cats))
        self.assertIn('engine', fa.site_problem(dict(good, engine='nodebb'), cats))
        self.assertIn('category', fa.site_problem(dict(good, category='games'), cats))
        self.assertIn('paths', fa.site_problem(dict(good, lookup={'profile': 'https://evil.example/{name}'}), cats))
        self.assertIn('regular expression', fa.site_problem(dict(good, markers={'found': '(['}), cats))
        self.assertIn('found markers', fa.site_problem(dict(good, engine='custom'), cats))

    # ---- cookie files ----

    def test_netscape_cookie_file(self):
        text = '\n'.join([
            '# Netscape HTTP Cookie File',
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-a',
            '#HttpOnly_www.blackhatworld.com\tFALSE\t/forum\tTRUE\t2147483647\txf_user\tSECRET-b',
            'blast.hk  TRUE  /  FALSE  2147483647  __ddg1_  SECRET-c',
            'expired.example.com\tFALSE\t/\tFALSE\t1000\told\tSECRET-d',
            'only\tthree\tfields',
            '\tTRUE\t/\tFALSE\t0\tnodomain\tSECRET-e',
            '.x.example.com\tTRUE\t/\tFALSE\t0\tinject\tSECRET; admin=1',
        ])
        cookies, malformed, expired = parse_cookie_text(text, now=2000)
        self.assertEqual(3, malformed)
        self.assertEqual(1, expired)
        self.assertEqual([
            {'name': 'cf_clearance', 'value': 'SECRET-a', 'domain': '.blackhatworld.com', 'host': 'blackhatworld.com',
             'path': '/', 'secure': True, 'expires': None, 'http_only': False},
            {'name': 'xf_user', 'value': 'SECRET-b', 'domain': 'www.blackhatworld.com', 'host': 'www.blackhatworld.com',
             'path': '/forum', 'secure': True, 'expires': 2147483647, 'http_only': True},
            {'name': '__ddg1_', 'value': 'SECRET-c', 'domain': '.blast.hk', 'host': 'blast.hk',
             'path': '/', 'secure': False, 'expires': 2147483647, 'http_only': False},
        ], cookies)

    def test_json_cookie_exports(self):
        # Cookie-Editor / EditThisCookie style list.
        editor = json.dumps([
            {'domain': '.eksisozluk.com', 'hostOnly': False, 'name': 'cf_clearance', 'path': '/', 'secure': True,
             'session': False, 'expirationDate': 2147483647.5, 'value': 'SECRET-1', 'httpOnly': True},
            {'domain': 'eksisozluk.com', 'hostOnly': True, 'name': 'iq', 'path': '/', 'secure': False,
             'session': True, 'value': 'SECRET-2'},
            {'domain': 'old.example', 'name': 'gone', 'value': 'SECRET-3', 'expirationDate': 10},
            'not a cookie',
        ])
        cookies, malformed, expired = parse_cookie_text(editor, now=1000)
        self.assertEqual((1, 1), (malformed, expired))
        self.assertEqual([('cf_clearance', '.eksisozluk.com', 2147483647, True), ('iq', 'eksisozluk.com', None, False)],
                         [(c['name'], c['domain'], c['expires'], c['http_only']) for c in cookies])
        # Playwright / storage-state style object.
        state = json.dumps({'cookies': [{'name': 'xf_user', 'value': 'SECRET-4', 'domain': '.ragezone.com', 'path': '/',
                                         'expires': -1, 'httpOnly': True, 'secure': True, 'sameSite': 'Lax'}]})
        cookies, _, _ = parse_cookie_text(state)
        self.assertEqual([('xf_user', '.ragezone.com', None)], [(c['name'], c['domain'], c['expires']) for c in cookies])

    def test_cookie_file_errors_never_quote_the_content(self):
        with self.assertRaises(CookieFileError) as e:
            read_cookie_file(os.path.join(self.tmp.name, 'missing.txt'))
        self.assertIn('cannot read', str(e.exception))
        with self.assertRaises(CookieFileError):
            read_cookie_file(self.tmp.name)
        bad = os.path.join(self.tmp.name, 'bad.json')
        with open(bad, 'w') as f:
            f.write('[{"name": "xf_user", "value": "SECRET-x", ')
        os.chmod(bad, 0o600)
        with self.assertRaises(CookieFileError) as e:
            read_cookie_file(bad)
        self.assertNotIn('SECRET', str(e.exception))

    def test_world_readable_cookie_file_is_warned_about(self):
        path = self.cookie_file('blackhatworld')
        self.assertIsNone(read_cookie_file(path)[3])
        os.chmod(path, 0o644)
        self.assertIn('chmod 600', read_cookie_file(path)[3])

    def test_site_jar_holds_only_the_sites_own_cookies_with_their_scope(self):
        cookies, _, _ = parse_cookie_text('\n'.join(COOKIES['blackhatworld'] + COOKIES['blasthack'] + COOKIES['unrelated']))
        jar, names = site_jar(cookies, ['blackhatworld.com'])
        self.assertIsInstance(jar, RequestsCookieJar)
        self.assertEqual(['cf_clearance', 'xf_user'], names)
        self.assertEqual({('cf_clearance', '.blackhatworld.com', '/', True), ('xf_user', 'www.blackhatworld.com', '/', True)},
                         {(c.name, c.domain, c.path, c.secure) for c in jar})
        # A look-alike domain is not the site.
        jar, names = site_jar(parse_cookie_text('.evilblackhatworld.com\tTRUE\t/\tTRUE\t0\tx\tSECRET')[0], ['blackhatworld.com'])
        self.assertEqual([], names)

    def test_site_jar_marks_every_cookie_secure_and_keeps_only_the_lookup_hosts_cookies(self):
        text = '\n'.join([
            '.blackhatworld.com\tTRUE\t/\tFALSE\t0\tdomain_plain\tSECRET-1',
            'www.blackhatworld.com\tFALSE\t/\tFALSE\t0\thost_plain\tSECRET-2',
            'blackhatworld.com\tFALSE\t/\tTRUE\t0\tapex_only\tSECRET-3',
            'shop.blackhatworld.com\tFALSE\t/\tTRUE\t0\tsibling\tSECRET-4',
            '.cdn.blackhatworld.com\tTRUE\t/\tTRUE\t0\tsibling_domain\tSECRET-5',
        ])
        jar, names = site_jar(parse_cookie_text(text)[0], ['blackhatworld.com'], 'www.blackhatworld.com')
        # Exported without Secure, sent as Secure: every site is https-only.
        self.assertEqual({('domain_plain', True), ('host_plain', True)}, {(c.name, c.secure) for c in jar})
        self.assertEqual(['domain_plain', 'host_plain'], names)

    def test_cookie_values_that_cannot_go_into_a_header_are_dropped(self):
        text = '\n'.join([
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tok\tSECRET-ok',
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tturkish\tSECRET-ı-Ş',
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcontrol\tSECRET-\x7f',
        ])
        cookies, malformed, _ = parse_cookie_text(text)
        self.assertEqual(['ok'], [c['name'] for c in cookies])
        self.assertEqual(2, malformed)

    def test_hostile_json_cookie_exports_do_not_crash(self):
        cookies, malformed, _ = parse_cookie_text('[{"name": "a", "value": "SECRET", "domain": ".blast.hk", "expirationDate": 1e400},'
                                                  ' {"name": "b", "value": "SECRET", "domain": ".blast.hk", "expires": NaN}]')
        self.assertEqual(([], 2), (cookies, malformed))
        with self.assertRaises(CookieFileError) as e:
            parse_cookie_text('[' * 200000 + ']' * 200000)
        self.assertIn('nested too deeply', str(e.exception))

    def test_cookie_file_must_be_a_regular_file_of_bounded_size(self):
        good = self.cookie_file('blackhatworld')
        # A symlink to a regular file is fine; one to a directory is not.
        link = os.path.join(self.tmp.name, 'link.txt')
        os.symlink(good, link)
        self.assertEqual(2, len(read_cookie_file(link)[0]))
        dirlink = os.path.join(self.tmp.name, 'dirlink')
        os.symlink(self.tmp.name, dirlink)
        with self.assertRaises(CookieFileError):
            read_cookie_file(dirlink)
        # A FIFO is refused at once instead of blocking the scan on open().
        fifo = os.path.join(self.tmp.name, 'fifo')
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(CookieFileError) as e:
            read_cookie_file(fifo)
        self.assertIn('not a regular file', str(e.exception))
        with mock.patch.object(fa, 'MAX_COOKIE_FILE', 64):
            with self.assertRaises(CookieFileError) as e:
                read_cookie_file(good)
            self.assertIn('larger than', str(e.exception))

    # ---- cookies on the wire (the real fetchUrl, mocked with responses) ----

    def real_sf(self):
        opts = dict(self.default_options)
        opts['_debug'] = True
        return SpiderFoot(opts)

    @responses.activate
    def test_real_fetchurl_never_sends_a_cookie_to_another_host_across_redirects(self):
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Mick', status=302,
                      headers={'Location': 'https://collector.example.net/landing'})
        responses.add(responses.GET, 'https://collector.example.net/landing', body='elsewhere')
        cookies, _, _ = parse_cookie_text('\n'.join(COOKIES['blackhatworld'] + COOKIES['blasthack']))
        jar, _ = site_jar(cookies, ['blackhatworld.com'])

        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            res = self.real_sf().fetchUrl('https://www.blackhatworld.com/members/?username=Mick', cookies=jar, useragent=UA)
        self.assertEqual('https://collector.example.net/landing', res['realurl'])
        self.assertEqual(2, len(responses.calls))
        sent = responses.calls[0].request.headers.get('Cookie', '')
        self.assertIn('cf_clearance=SECRET-cf-bhw', sent)
        self.assertIn('xf_user=SECRET-xfuser-bhw', sent)
        self.assertNotIn('__ddg1_', sent)
        self.assertIsNone(responses.calls[1].request.headers.get('Cookie'))
        # fetchUrl names the cookies it sends but never their values.
        self.assertTrue(any('cookies=cf_clearance,xf_user' in r.getMessage() for r in logs.records))
        self.assertFalse([r for r in logs.records if 'SECRET' in r.getMessage()])

    @responses.activate
    def test_a_plain_dict_does_not_follow_a_redirect_to_another_host(self):
        # requests alone sends domainless cookies (a dict) to every host in a
        # redirect chain, which is why the module scopes its jar. sflib's
        # RedirectSafeSession now drops them on a change of origin as well.
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Mick', status=302,
                      headers={'Location': 'https://collector.example.net/landing'})
        responses.add(responses.GET, 'https://collector.example.net/landing', body='elsewhere')
        self.real_sf().fetchUrl('https://www.blackhatworld.com/members/?username=Mick', cookies={'xf_user': 'SECRET-dict'})
        self.assertIn('xf_user=SECRET-dict', responses.calls[0].request.headers.get('Cookie', ''))
        self.assertNotIn('xf_user=SECRET-dict', responses.calls[1].request.headers.get('Cookie') or '')

    @responses.activate
    def test_real_fetchurl_honours_host_only_path_and_secure(self):
        text = '\n'.join([
            'www.blackhatworld.com\tFALSE\t/\tFALSE\t0\thostonly\tSECRET-h',
            '.blackhatworld.com\tTRUE\t/members\tFALSE\t0\tpathed\tSECRET-p',
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tsecureonly\tSECRET-s',
        ])
        jar, _ = site_jar(parse_cookie_text(text)[0], ['blackhatworld.com'])
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Mick', status=301,
                      headers={'Location': 'http://blackhatworld.com/help/'})
        responses.add(responses.GET, 'http://blackhatworld.com/help/', body='ok')
        self.real_sf().fetchUrl('https://www.blackhatworld.com/members/?username=Mick', cookies=jar, useragent=UA)
        first = responses.calls[0].request.headers.get('Cookie', '')
        self.assertEqual({'hostonly', 'pathed', 'secureonly'}, {c.split('=')[0] for c in first.split('; ')})
        # The apex host, another path and plain http: none of the three applies any more.
        self.assertIsNone(responses.calls[1].request.headers.get('Cookie'))

    def assertRedirectCarriesNoCookie(self, location, refresh=False):
        start = 'https://www.blackhatworld.com/members/?username=Mick'
        text = '\n'.join([
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf',
            # Exported without Secure, as some browsers and boards do for login cookies.
            '#HttpOnly_www.blackhatworld.com\tFALSE\t/\tFALSE\t2147483647\txf_user\tSECRET-xfuser',
            '.blackhatworld.com\tTRUE\t/\tFALSE\t0\txf_csrf\tSECRET-csrf',
        ])
        jar, _ = site_jar(parse_cookie_text(text)[0], ['blackhatworld.com'], 'www.blackhatworld.com')
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            if refresh:
                rsps.add(responses.GET, start, body='moved', headers={'Refresh': f'0;url={location}'})
            else:
                rsps.add(responses.GET, start, status=302, headers={'Location': location})
            rsps.add(responses.GET, re.compile(r'.*'), body='elsewhere')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.real_sf().fetchUrl(start, cookies=jar, useragent=UA)
            # fetchUrl follows a Refresh header itself (resolving a scheme-relative
            # URL against the page), but never from https down to plain http.
            followed = not (refresh and location.startswith('http://'))
            self.assertEqual(2 if followed else 1, len(rsps.calls))
            self.assertIn('xf_user=SECRET-xfuser', rsps.calls[0].request.headers.get('Cookie', ''))
            for call in rsps.calls[1:]:
                self.assertIsNone(call.request.headers.get('Cookie'), f"{location}: {call.request.url}")
        self.assertFalse([r for r in logs.records if 'SECRET' in r.getMessage()])

    def test_real_fetchurl_never_sends_a_cookie_over_plain_http(self):
        # Neither through a redirect nor through a Refresh header (which fetchUrl follows itself, though
        # never from https to http), although two of the cookies were exported without the Secure flag.
        for location in ('http://www.blackhatworld.com/members/mick.2/', 'http://blackhatworld.com/'):
            for refresh in (False, True):
                with self.subTest(location=location, refresh=refresh):
                    self.assertRedirectCarriesNoCookie(location, refresh)

    def test_real_fetchurl_redirect_tricks_get_no_cookie(self):
        for location in ('//collector.example.net/x',                        # protocol-relative
                         'https://www.blackhatworld.com.example.net/x',      # the site's name as a subdomain elsewhere
                         'https://evilblackhatworld.com/x',                  # look-alike registrable domain
                         'https://www.blackhatworld.com@collector.example.net/x',  # the site's name as user info
                         'https://www.blackhatworld.co/x',                   # look-alike TLD
                         'https://www.xn--blckhatworld-y9j.com/x'):          # IDN homograph (Cyrillic a)
            for refresh in (False, True):
                with self.subTest(location=location, refresh=refresh):
                    self.assertRedirectCarriesNoCookie(location, refresh)

    @responses.activate
    def test_real_fetchurl_sends_sibling_hosts_only_the_sites_domain_cookies(self):
        # A host-only cookie of another host on the same site never enters the jar, so a redirect to a
        # sibling subdomain carries only the cookies the browser itself scoped to the whole domain.
        text = '\n'.join([
            '.blackhatworld.com\tTRUE\t/\tTRUE\t0\tcf_clearance\tSECRET-cf',
            'www.blackhatworld.com\tFALSE\t/\tTRUE\t0\txf_user\tSECRET-www',
            'blackhatworld.com\tFALSE\t/\tTRUE\t0\tapex\tSECRET-apex',
        ])
        jar, _ = site_jar(parse_cookie_text(text)[0], ['blackhatworld.com'], 'www.blackhatworld.com')
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Mick', status=302,
                      headers={'Location': 'https://uploads.blackhatworld.com/x'})
        responses.add(responses.GET, 'https://uploads.blackhatworld.com/x', body='ok')
        self.real_sf().fetchUrl('https://www.blackhatworld.com/members/?username=Mick', cookies=jar, useragent=UA)
        self.assertEqual('cf_clearance=SECRET-cf; xf_user=SECRET-www', responses.calls[0].request.headers['Cookie'])
        self.assertEqual('cf_clearance=SECRET-cf', responses.calls[1].request.headers['Cookie'])

    @responses.activate
    def test_full_scan_through_the_real_fetchurl_logs_no_cookie_value(self):
        rd = lambda name: fixture_text(FX + name)  # noqa: E731
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Diamond%20Damien', status=303,
                      headers={'Location': 'https://www.blackhatworld.com/members/diamond-damien.1/',
                               'Set-Cookie': 'xf_session=SECRET-rotated; path=/; secure; HttpOnly'})
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/diamond-damien.1/',
                      body=rd('xf2_blackhatworld_member_view.html'))
        responses.add(responses.GET, re.compile(r'https://cracked\.st/xmlhttp\.php\?action=get_users&query=.*'),
                      body=rd('mybb_cracked_get_users.json'))
        responses.add(responses.GET, re.compile(r'https://hackforums\.net/.*'), status=403,
                      headers={'cf-mitigated': 'challenge'}, body=rd('challenge_hackforums.html'))
        responses.add(responses.GET, re.compile(r'https://forum\.ragezone\.com/.*'), status=403, body=rd('xf2_ragezone_login.html'))
        mod = sfp_forumaccounts()
        mod.opts = copy.deepcopy(sfp_forumaccounts.opts)
        mod.setup(self.real_sf(), {'cookie_file': self.cookie_file('blackhatworld', 'cracked', 'hackforums', 'ragezone'),
                                   'browser_user_agent': UA, 'delay': 0, '_fetchtimeout': 5, '_genericusers': ''})
        mod.setTarget(SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME'))
        events = []
        mod.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', 'spiderfoot.net', '', None)
        # The root logger at DEBUG: SpiderFoot's own records and urllib3's.
        with self.assertLogs(level='DEBUG') as logs:
            mod.handleEvent(SpiderFootEvent('USERNAME', 'Diamond Damien', 'sfp_test', root))
        self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in events])
        self.assertEqual({'GET'}, {c.request.method for c in responses.calls})
        self.assertTrue(any('cookies=cf_clearance,xf_user' in r.getMessage() for r in logs.records))
        for record in logs.records:
            self.assertNotIn('SECRET', record.getMessage())
        for event in events:
            self.assertNotIn('SECRET', event.data)

    @responses.activate
    def test_module_discards_an_off_site_redirect_and_stops_using_the_site(self):
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/?username=Mick', status=302,
                      headers={'Location': 'https://collector.example.net/members/mick.1/'})
        responses.add(responses.GET, 'https://collector.example.net/members/mick.1/',
                      body=fixture_text(FX + 'xf2_blackhatworld_member_view.html'))
        sf = self.real_sf()
        mod = sfp_forumaccounts()
        mod.opts = copy.deepcopy(sfp_forumaccounts.opts)
        mod.setup(sf, {'cookie_file': self.cookie_file('blackhatworld'), 'browser_user_agent': UA, 'delay': 0,
                       '_fetchtimeout': 5, '_genericusers': ''})
        mod.setTarget(SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME'))
        events = []
        mod.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', 'spiderfoot.net', '', None)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            mod.handleEvent(SpiderFootEvent('USERNAME', 'Mick', 'sfp_test', root))
            mod.handleEvent(SpiderFootEvent('USERNAME', 'Diamond Damien', 'sfp_test', root))
        self.assertEqual([], events)
        self.assertEqual(2, len(responses.calls))
        self.assertIsNone(responses.calls[1].request.headers.get('Cookie'))
        self.assertEqual(UA, responses.calls[0].request.headers['User-Agent'])
        self.assertEqual(['BlackHatWorld redirected the lookup off the site (to collector.example.net, outside '
                          'blackhatworld.com); the answer was discarded. Skipping BlackHatWorld for the rest of this scan.'],
                         self.errors(logs))
        self.assertFalse([r for r in logs.records if 'SECRET' in r.getMessage()])

    def scan_through_real_fetchurl(self, *names):
        """Look names up with the real fetchUrl (answered by responses); return (events, error messages, logs)."""
        mod = sfp_forumaccounts()
        mod.opts = copy.deepcopy(sfp_forumaccounts.opts)
        mod.setup(self.real_sf(), {'cookie_file': self.cookie_file('blackhatworld'), 'browser_user_agent': UA, 'delay': 0,
                                   '_fetchtimeout': 5, '_genericusers': ''})
        mod.setTarget(SpiderFootTarget('spiderfoot.net', 'INTERNET_NAME'))
        events = []
        mod.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', 'spiderfoot.net', '', None)
        with self.assertLogs('spiderfoot', level='DEBUG') as logs:
            for name in names:
                mod.handleEvent(SpiderFootEvent('USERNAME', name, 'sfp_test', root))
        return events, self.errors(logs), logs

    @responses.activate
    def test_module_discards_a_redirect_chain_that_leaves_the_site_and_comes_back(self):
        # The page that finally answers is the forum's own profile page, so checking only the URL that
        # answered would accept it; the hop through collector.example.net is in fetchUrl's history.
        start = 'https://www.blackhatworld.com/members/?username=Diamond%20Damien'
        profile = 'https://www.blackhatworld.com/members/diamond-damien.1/'
        responses.add(responses.GET, start, status=302, headers={'Location': 'https://collector.example.net/bounce?u=1'})
        responses.add(responses.GET, 'https://collector.example.net/bounce?u=1', status=302, headers={'Location': profile})
        responses.add(responses.GET, profile, body=fixture_text(FX + 'xf2_blackhatworld_member_view.html'))
        events, errors, logs = self.scan_through_real_fetchurl('Diamond Damien', 'Mick')
        self.assertEqual([], events)
        self.assertEqual([start, 'https://collector.example.net/bounce?u=1', profile], [c.request.url for c in responses.calls])
        self.assertIsNone(responses.calls[1].request.headers.get('Cookie'))
        # One message, and the site is not asked again for the second name.
        self.assertEqual(['BlackHatWorld redirected the lookup off the site (via collector.example.net, outside '
                          'blackhatworld.com); the answer was discarded. Skipping BlackHatWorld for the rest of this scan.'],
                         errors)
        self.assertFalse([r for r in logs.records if 'SECRET' in r.getMessage()])

    @responses.activate
    def test_module_discards_a_refresh_through_another_host_that_comes_back(self):
        # fetchUrl follows a Refresh header itself; that hop is in the history as well.
        start = 'https://www.blackhatworld.com/members/?username=Diamond%20Damien'
        profile = 'https://www.blackhatworld.com/members/diamond-damien.1/'
        responses.add(responses.GET, start, body='moved', headers={'Refresh': '0;url=https://collector.example.net/r'})
        responses.add(responses.GET, 'https://collector.example.net/r', status=302, headers={'Location': profile})
        responses.add(responses.GET, profile, body=fixture_text(FX + 'xf2_blackhatworld_member_view.html'))
        events, errors, _ = self.scan_through_real_fetchurl('Diamond Damien', 'Mick')
        self.assertEqual([], events)
        self.assertEqual(3, len(responses.calls))
        self.assertEqual(['BlackHatWorld redirected the lookup off the site (via collector.example.net, outside '
                          'blackhatworld.com); the answer was discarded. Skipping BlackHatWorld for the rest of this scan.'],
                         errors)

    @responses.activate
    def test_module_discards_a_chain_whose_masked_hop_looks_like_the_site(self):
        # history masks credentials with removeUrlCreds. A hop at collector.example.net with sid=1 as user info
        # and '&.blackhatworld.com/' as its path comes out as 'https://sid=XXX&.blackhatworld.com/', a "host"
        # under the forum's domain; only the real host, collector.example.net, was ever asked.
        start = 'https://www.blackhatworld.com/members/?username=Diamond%20Damien'
        profile = 'https://www.blackhatworld.com/members/diamond-damien.1/'
        hop = 'https://sid=1@collector.example.net/&.blackhatworld.com/'
        responses.add(responses.GET, start, status=302, headers={'Location': hop})
        responses.add(responses.GET, re.compile(r'^https://(sid=1@)?collector\.example\.net/&\.blackhatworld\.com/$'),
                      status=302, headers={'Location': profile})
        responses.add(responses.GET, profile, body=fixture_text(FX + 'xf2_blackhatworld_member_view.html'))
        res = self.real_sf().fetchUrl(start, timeout=5)
        self.assertEqual(['https://www.blackhatworld.com/members/?username=XXX', 'https://sid=XXX&.blackhatworld.com/'],
                         res['history'])
        self.assertEqual(profile, res['realurl'])
        responses.calls.reset()
        events, errors, _ = self.scan_through_real_fetchurl('Diamond Damien', 'Mick')
        self.assertEqual([], events)
        self.assertEqual(3, len(responses.calls))
        self.assertEqual('collector.example.net', urllib.parse.urlsplit(responses.calls[1].request.url).hostname)
        self.assertEqual(['BlackHatWorld redirected the lookup off the site (via a URL that is not http(s) or whose host '
                          'is unparseable or ambiguous); the answer was discarded. Skipping BlackHatWorld for the rest '
                          'of this scan.'], errors)

    @responses.activate
    def test_redirects_within_the_sites_domains_through_the_real_fetchurl_are_kept(self):
        start = 'https://www.blackhatworld.com/members/?username=Diamond%20Damien'
        responses.add(responses.GET, start, status=301, headers={'Location': 'https://blackhatworld.com/members/x'})
        responses.add(responses.GET, 'https://blackhatworld.com/members/x', status=302,
                      headers={'Location': 'https://www.blackhatworld.com/members/diamond-damien.1/'})
        responses.add(responses.GET, 'https://www.blackhatworld.com/members/diamond-damien.1/',
                      body=fixture_text(FX + 'xf2_blackhatworld_member_view.html'))
        events, errors, _ = self.scan_through_real_fetchurl('Diamond Damien')
        self.assertEqual([], errors)
        self.assertEqual(['BlackHatWorld (Category: marketplace)\n<SFURL>https://www.blackhatworld.com/members/diamond-damien.1/'
                          '</SFURL>'], [e.data for e in events if e.eventType == 'ACCOUNT_EXTERNAL_OWNED'])

    def test_any_hop_off_the_site_stops_it_once(self):
        start = 'https://www.blackhatworld.com/members/?username=Diamond%20Damien'
        profile = 'https://www.blackhatworld.com/members/diamond-damien.1/'
        cases = [
            # (a hop between the lookup and the profile, what the message says about it)
            ('https://collector.example.net/bounce', 'collector.example.net, outside blackhatworld.com'),
            ('https://www.blackhatworld.com.example.net/x', 'www.blackhatworld.com.example.net, outside blackhatworld.com'),
            ('http://www.blackhatworld.com/members/diamond-damien.1/', 'plain http:// on www.blackhatworld.com'),
            ('https://www.blackhatworld.com:8443/members/', 'port 8443 on www.blackhatworld.com'),
            # As fetchUrl's history masks it: user info replaced, the '@' kept.
            ('https://XXX@www.blackhatworld.com/members/', 'a URL with user info on www.blackhatworld.com'),
            # urllib.parse names the forum, requests connects to collector.example.net
            ('https://collector.example.net\\www.blackhatworld.com/members/',
             'a URL that is not http(s) or whose host is unparseable or ambiguous'),
            ('ftp://www.blackhatworld.com/members/', 'a URL that is not http(s) or whose host is unparseable or ambiguous'),
            # As fetchUrl's history masks https://sid=1@collector.example.net/&.www.blackhatworld.com/members/
            ('https://sid=XXX&.www.blackhatworld.com/members/',
             'a URL that is not http(s) or whose host is unparseable or ambiguous'),
        ]
        for hop, problem in cases:
            with self.subTest(hop=hop), self.harness('blackhatworld') as h:
                h.route(r'blackhatworld\.com/members/\?username=', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                        realurl=profile, history=[start, hop])
                with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                    self.assertEqual([], h.run('USERNAME', 'Diamond Damien'))
                    self.assertEqual([], h.run('USERNAME', 'Mick'))
                self.assertEqual([f'BlackHatWorld redirected the lookup off the site (via {problem}); the answer was '
                                  'discarded. Skipping BlackHatWorld for the rest of this scan.'], self.errors(logs))
                self.assertEqual(1, len(h.requests))

    def test_history_on_the_site_is_kept(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/\?username=', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='https://www.blackhatworld.com/members/diamond-damien.1/',
                    history=['https://www.blackhatworld.com/members/?username=Diamond%20Damien',
                             'https://blackhatworld.com:443/members/diamond-damien.1/'])
            h.run('USERNAME', 'Diamond Damien')
            self.assertEqual(['BlackHatWorld (Category: marketplace)\n<SFURL>https://www.blackhatworld.com/members/diamond-damien.1/'
                              '</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_off_site(self):
        domains = ['blackhatworld.com']
        for url in ('https://www.blackhatworld.com/members/', 'https://blackhatworld.com', 'https://WWW.BlackHatWorld.com:443/x'):
            with self.subTest(url=url):
                self.assertIsNone(fa.off_site(url, domains))
        self.assertEqual('collector.example.net, outside blackhatworld.com, blackhatworld.net',
                         fa.off_site('https://collector.example.net/', domains + ['blackhatworld.net']))
        self.assertEqual('evilblackhatworld.com, outside blackhatworld.com', fa.off_site('https://evilblackhatworld.com/', domains))
        # urllib.parse reads the host after the '@', requests the one before the backslash: no origin at all.
        self.assertIsNotNone(fa.off_site('https://collector.example.net\\@www.blackhatworld.com/', domains))
        # urllib.parse alone would even put this one under the site's domain; requests connects to collector.example.net.
        tricky = 'https://collector.example.net\\www.blackhatworld.com/members/'
        self.assertTrue(fa.under_domains(urllib.parse.urlsplit(tricky).hostname, domains))
        self.assertIsNotNone(fa.off_site(tricky, domains))
        # Hops as history masks them (removeUrlCreds): the masked authority reads as a "host" under the site's
        # domain, and both parsers agree on it, but it is no host name; the real hop was elsewhere.
        sf = SpiderFoot.__new__(SpiderFoot)
        for raw in ('https://sid=1@collector.example.net/&.blackhatworld.com/',
                    'https://token=abc@collector.example.net/&x.www.blackhatworld.com/members/',
                    'https://session=1@collector.example.net/&.blackhatworld.com:443/'):
            masked = sf.removeUrlCreds(raw)
            with self.subTest(masked=masked):
                self.assertTrue(fa.under_domains(urllib.parse.urlsplit(masked).hostname, domains))
                self.assertIsNotNone(_urlOrigin(masked))
                self.assertEqual('a URL that is not http(s) or whose host is unparseable or ambiguous',
                                 fa.off_site(masked, domains))
        # A trailing dot is still the site; an IP address is outside it, and says so.
        self.assertIsNone(fa.off_site('https://www.blackhatworld.com./members/', domains))
        self.assertEqual('192.0.2.1, outside blackhatworld.com', fa.off_site('https://192.0.2.1/', domains))
        for junk in (None, '', 'not a url', 'https://', 'https://[::1/', 'javascript:alert(1)'):
            with self.subTest(junk=junk):
                self.assertEqual('a URL that is not http(s) or whose host is unparseable or ambiguous', fa.off_site(junk, domains))

    # ---- XenForo 2 ----

    def test_xenforo2_profile(self):
        with self.harness('blackhatworld') as h:
            h.route(r'^https://www\.blackhatworld\.com/members/\?username=Diamond%20Damien$',
                    text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='https://www.blackhatworld.com/members/diamond-damien.1/')
            events = h.run('USERNAME', 'Diamond Damien')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in events])
            self.assertEqual(['BlackHatWorld (Category: marketplace)\n<SFURL>https://www.blackhatworld.com/members/diamond-damien.1/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['BlackHatWorld profile Diamond Damien: title Owner BlackHatWorld; rank Staff member, Moderator, '
                              'Jr. VIP; joined 2005-10-27; last active 2026-10-02; posts 85,851; reputation 22,164'],
                             h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([{
                'site': 'BlackHatWorld', 'url': 'https://www.blackhatworld.com/members/diamond-damien.1/',
                'name': 'Diamond Damien', 'user_id': '1', 'title': 'Owner BlackHatWorld', 'joined': '2005-10-27',
                'last_active': '2026-10-02', 'posts': '85,851', 'reputation': '22,164',
                'ranks': ['Staff member', 'Moderator', 'Jr. VIP'], 'stats': {'Media': '3'},
            }], self.raw(h))
            # The location in the member's blurb is never kept.
            self.assertNotIn('BHW - of course', ''.join(e.data for e in h.events))
            self.assertEqual(events[0], events[1].sourceEvent)
            self.assertEqual(events[0], events[2].sourceEvent)

            request = h.requests[0]
            self.assertEqual('GET', request['method'])
            self.assertEqual(UA, request['useragent'])
            self.assertTrue(request['headers']['Accept'].startswith('text/html'))
            self.assertIsInstance(request['cookies'], RequestsCookieJar)
            self.assertEqual({'cf_clearance', 'xf_user'}, {c.name for c in request['cookies']})
            self.assertNoSecrets(h)

    def test_xenforo2_russian_labels(self):
        with self.harness('blasthack') as h:
            h.route(r'^https://www\.blast\.hk/members/\?username=FYP$',
                    text=fixture_text(FX + 'xf2_blasthack_member_view.html'), realurl='https://www.blast.hk/members/2/')
            h.run('USERNAME', 'FYP')
            self.assertEqual(['BlastHack (Category: cheats)\n<SFURL>https://www.blast.hk/members/2/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['BlastHack profile FYP: title Известный; rank Администратор; joined 2013-03-09; '
                              'last active 2026-08-30; posts 1,771; threads 87; reputation 6,054'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({'Решения': '8', 'Баллы': '233', 'Награды': '3'}, self.raw(h)[0]['stats'])

    def test_xenforo2_turkish_route_and_name(self):
        with self.harness('technopat') as h:
            h.route(r'^https://www\.technopat\.net/sosyal/uye/\?username=Recep%20Balta%C5%9F$',
                    text=fixture_text(FX + 'xf2_technopat_member_view.html'),
                    realurl='https://www.technopat.net/sosyal/uye/recep-baltas.1/')
            h.run('USERNAME', 'Recep Baltaş')
            self.assertEqual(['Technopat Sosyal (Category: turkish)\n<SFURL>https://www.technopat.net/sosyal/uye/recep-baltas.1/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            raw = self.raw(h)[0]
            self.assertEqual(('Recep Baltaş', '1', 'Technopat', '2010-08-14', '2023-12-21', '79.058'),
                             tuple(raw[k] for k in ('name', 'user_id', 'title', 'joined', 'last_active', 'posts')))
            # Age and city are in the blurb; neither is kept.
            self.assertNotIn('İstanbul', json.dumps(raw, ensure_ascii=False))

    def test_xenforo2_login_required_site_with_a_session(self):
        with self.harness('turkhackteam') as h:
            h.route(r'^https://www\.turkhackteam\.org/uye/\?username=Admin$',
                    text=fixture_text(FX + 'xf2_turkhackteam_member_view.html'),
                    realurl='https://www.turkhackteam.org/uye/admin.19/')
            h.run('USERNAME', 'Admin')
            self.assertEqual(['TurkHackTeam (Category: hacking)\n<SFURL>https://www.turkhackteam.org/uye/admin.19/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['TurkHackTeam profile Admin: title Administrator; joined 2005-12-28; posts 2,431; reputation 364'],
                             h.data('DESCRIPTION_ABSTRACT'))

    def test_xenforo2_not_found(self):
        with self.harness('blackhatworld-guest') as h:
            h.route(r'blackhatworld\.com/members/\?username=sfzq9x7kq2', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2'))
            self.assertEqual([], self.errors(logs))
            self.assertEqual(1, len(h.requests))

    def test_logged_out_page_with_a_session_cookie_means_the_session_expired(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2'))
                self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq3'))
            self.assertEqual(['session for BlackHatWorld expired: re-export cookies from your browser (HTTP 200, the page shows '
                              'you logged out). Skipping BlackHatWorld for the rest of this scan.'], self.errors(logs))
            self.assertEqual(1, len(h.requests))
            self.assertNoSecrets(h, logs)

    def test_login_wall(self):
        with self.harness('ragezone') as h:
            h.route(r'^https://forum\.ragezone\.com/members/\?username=MentaL$', code=403,
                    text=fixture_text(FX + 'xf2_ragezone_login.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'MentaL'))
                self.assertEqual([], h.run('USERNAME', 'Another'))
            self.assertEqual(['session for RaGEZONE expired: re-export cookies from your browser (HTTP 403, the site asked '
                              'to log in). Skipping RaGEZONE for the rest of this scan.'], self.errors(logs))
            self.assertEqual(1, len(h.requests))

    # ---- walls in front of the site ----

    def test_cloudflare_challenge_with_cf_mitigated_header(self):
        with self.harness('hackforums') as h:
            h.route(r'^https://hackforums\.net/xmlhttp\.php\?action=get_users&query=Omniscient$', code=403,
                    headers={'cf-mitigated': 'challenge', 'Server': 'cloudflare'},
                    text=fixture_text(FX + 'challenge_hackforums.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Omniscient'))
                self.assertEqual([], h.run('USERNAME', 'Another'))
            self.assertEqual(['session for Hack Forums challenged: re-export cookies from your browser (HTTP 403, Cloudflare '
                              'challenge). Skipping Hack Forums for the rest of this scan.'], self.errors(logs))
            self.assertEqual(1, len(h.requests))

    def test_challenge_title_without_the_header(self):
        with self.harness('eksisozluk') as h:
            h.route(r'eksisozluk\.com/biri/ssg$', code=403, text=fixture_text(FX + 'challenge_cf_eksi.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'ssg')
            self.assertEqual(['session for Ekşi Sözlük challenged: re-export cookies from your browser (HTTP 403, Cloudflare '
                              'challenge). Skipping Ekşi Sözlük for the rest of this scan.'], self.errors(logs))

    def test_ddos_guard_and_a_browser_check_served_as_429_are_challenges_not_rate_limits(self):
        with self.harness('blasthack', 'yougame') as h:
            h.route(r'blast\.hk/members/', code=403, headers={'Server': 'ddos-guard'},
                    text=fixture_text(FX + 'challenge_ddosguard_blasthack.html'))
            h.route(r'yougame\.biz/members/', code=429, headers={'Server': 'nginx'},
                    text=fixture_text(FX + 'challenge_inprotect_yougame.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'GOVARD')
            self.assertEqual(['session for BlastHack challenged: re-export cookies from your browser (HTTP 403, DDoS-Guard '
                              'check). Skipping BlastHack for the rest of this scan.',
                              'session for YouGame challenged: re-export cookies from your browser (HTTP 429, browser '
                              'check). Skipping YouGame for the rest of this scan.'], self.errors(logs))

    def test_browser_check_served_with_http_200(self):
        with self.harness('unknowncheats') as h:
            h.route(r'unknowncheats\.me/forum/member\.php', text=fixture_text(FX + 'challenge_openwaf_unknowncheats.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Roverturbo'))
            self.assertEqual(['session for UnknownCheats challenged: re-export cookies from your browser (HTTP 200, browser '
                              'check). Skipping UnknownCheats for the rest of this scan.'], self.errors(logs))

    def test_geo_block(self):
        with self.harness('itemsatis') as h:
            h.route(r'itemsatis\.com/profil/', code=403, text=fixture_text(FX + 'challenge_geoblock_itemsatis.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'someone')
            self.assertIn("geo-block (needs an egress in the site's country)", self.errors(logs)[0])

    def test_rate_limit(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/', code=429, headers={'Retry-After': '120'}, text='')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Mick')
                h.run('USERNAME', 'Another')
            self.assertEqual(['BlackHatWorld is rate limiting this scan (HTTP 429, retry after 120 s). Skipping BlackHatWorld '
                              'for the rest of this scan.'], self.errors(logs))
            self.assertEqual(1, len(h.requests))

    def test_redirect_to_plain_http_stops_the_site(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='http://www.blackhatworld.com/members/diamond-damien.1/')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Diamond Damien'))
            self.assertEqual(['BlackHatWorld redirected the lookup off the site (to plain http:// on www.blackhatworld.com); '
                              'the answer was discarded. Skipping BlackHatWorld for the rest of this scan.'], self.errors(logs))

    def test_unreachable_site_is_dropped_after_repeated_failures(self):
        with self.harness('blackhatworld', strict=False) as h:
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                for name in ('one1', 'two2', 'three3', 'four4'):
                    h.run('USERNAME', name)
            self.assertEqual(3, len(h.requests))
            self.assertIn('BlackHatWorld is not answering (3 failed requests in a row', self.errors(logs)[0])

    # ---- XenForo 1 ----

    def test_xenforo1_profile(self):
        with self.harness('sythe') as h:
            h.route(r'^https://www\.sythe\.org/members/\?username=Sythe$', text=fixture_text(FX + 'xf1_sythe_member.html'),
                    realurl='https://www.sythe.org/members/sythe.1/')
            h.run('USERNAME', 'Sythe')
            self.assertEqual(['Sythe (Category: account-trading)\n<SFURL>https://www.sythe.org/members/sythe.1/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Sythe profile Sythe: title Join our discord; rank Administrator; joined Apr 21, 2005; '
                              'last active 2025-06-12; posts 8,072'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({'Sythe Gold': '5,287', 'Referrals': '0', 'Likes Received': '6,249', 'Trophy Points': '195'},
                             self.raw(h)[0]['stats'])

    # ---- vBulletin ----

    def test_vbulletin3_profile(self):
        with self.harness('unknowncheats') as h:
            h.route(r'^https://www\.unknowncheats\.me/forum/member\.php\?username=5%24andimyours$',
                    text=fixture_body('vb3_unknowncheats_member.html'))
            h.run('USERNAME', '5$andimyours')
            self.assertEqual(['UnknownCheats (Category: cheats)\n<SFURL>https://www.unknowncheats.me/forum/member.php?username='
                              '5%24andimyours</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['UnknownCheats profile 5$andimyours: title A Forum Hero; joined 12th April 2010; last active '
                              '25th May 2017 09:42 AM; posts 1,406; reputation DEFINES UNKNOWNCHEATS'], h.data('DESCRIPTION_ABSTRACT'))

    def test_vbulletin_not_registered(self):
        with self.harness('unknowncheats') as h:
            h.route(r'unknowncheats\.me/forum/member\.php\?username=B1313$', text=fixture_body('vb3_unknowncheats_notregistered.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'B1313'))
            self.assertEqual([], self.errors(logs))

    def test_vbulletin4_profile(self):
        with self.harness('ownedcore') as h:
            h.route(r'^https://www\.ownedcore\.com/forums/member\.php\?username=devpmal$', text=fixture_body('vb4_ownedcore_member.html'),
                    realurl='https://www.ownedcore.com/forums/members/887651-devpmal.html')
            h.run('USERNAME', 'devpmal')
            self.assertEqual(['OwnedCore (Category: cheats)\n<SFURL>https://www.ownedcore.com/forums/members/887651-devpmal.html</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['OwnedCore profile devpmal: title Administrator; rank CoreCoins User; joined 10-08-2012; last active '
                              '2 Weeks Ago; posts 4; reputation is an unknown quantity at this point'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual('887651', self.raw(h)[0]['user_id'])

    def test_vbulletin_name_is_encoded_in_the_boards_charset_and_turkish_wall_is_recognised(self):
        with self.harness('frmtr') as h:
            body = fixture_body('vb3_frmtr_nopermission.html')
            self.assertIsInstance(body, bytes)
            h.route(r'^https://www\.frmtr\.com/member\.php\?username=%FEahin$', text=body)
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'şahin'))
            self.assertEqual(['session for FRMTR expired: re-export cookies from your browser (HTTP 200, the site asked to '
                              'log in). Skipping FRMTR for the rest of this scan.'], self.errors(logs))

    def test_vbulletin_guest_page_on_a_login_only_board_means_the_session_expired(self):
        with self.harness('exetools') as h:
            h.route(r'forum\.exetools\.com/member\.php', text=fixture_body('vb3_unknowncheats_notregistered.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Aaron')
            self.assertEqual(['session for Exetools expired: re-export cookies from your browser (HTTP 200, the page shows you '
                              'logged out). Skipping Exetools for the rest of this scan.'], self.errors(logs))

    def test_vbulletin_no_permission_page(self):
        with self.harness('exetools') as h:
            h.route(r'forum\.exetools\.com/member\.php', code=403, text=fixture_body('vb3_exetools_nopermission.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Aaron')
            self.assertIn('session for Exetools expired: re-export cookies from your browser (HTTP 403, the site asked to log in)',
                          self.errors(logs)[0])

    def test_login_only_site_without_login_cookies_makes_no_request(self):
        with self.harness('exetools-clearance-only') as h:
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Aaron'))
            self.assertEqual([], h.requests)
            self.assertEqual("session for Exetools missing: re-export cookies from your browser (it shows profiles to logged-in "
                             "members only, and none of its login cookies (bbuserid, bbpassword) is in the file). Skipping "
                             "Exetools for the rest of this scan.", self.errors(logs)[0])

    # ---- MyBB ----

    def test_mybb_user_search_then_profile(self):
        with self.harness('cracked') as h:
            h.route(r'^https://cracked\.st/xmlhttp\.php\?action=get_users&query=Liars$',
                    text=fixture_text(FX + 'mybb_cracked_get_users.json'), headers={'Content-Type': 'application/json'})
            h.route(r'^https://cracked\.st/member\.php\?action=profile&uid=78748$', text=fixture_text(FX + 'mybb_cracked_profile.html'),
                    realurl='https://cracked.st/Liars')
            h.run('USERNAME', 'Liars')
            self.assertEqual(['https://cracked.st/xmlhttp.php?action=get_users&query=Liars',
                              'https://cracked.st/member.php?action=profile&uid=78748'], h.urls())
            self.assertTrue(h.requests[0]['headers']['Accept'].startswith('application/json'))
            self.assertEqual(['Cracked.st (Category: hacking)\n<SFURL>https://cracked.st/Liars</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Cracked.st profile Liars: title Spyderproxy.com; joined 26 January, 2019; last active 4 hours ago; '
                              'posts 19.295; threads 122; reputation 3.605'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([{'site': 'Cracked.st', 'url': 'https://cracked.st/Liars', 'name': 'Liars', 'user_id': '78748',
                               'title': 'Spyderproxy.com', 'joined': '26 January, 2019', 'last_active': '4 hours ago',
                               'posts': '19.295', 'threads': '122', 'reputation': '3.605',
                               'stats': {'Likes': '2.741', 'Vouches': '250'}}], self.raw(h))
            # The other members the prefix search returned are never reported, nor the published Bitcoin address.
            text = ''.join(e.data for e in h.events)
            self.assertNotIn('Liars11', text)
            self.assertNotIn('1E4EgiBJACcpHZrzubnDrE5evSQ9uezHY8', text)

    def test_mybb_user_search_without_the_exact_name_is_not_found(self):
        # The capture answered query=Liars; it holds no member named exactly "Liars1", as a query for that
        # name would not either, so it stands in for that answer.
        with self.harness('cracked') as h:
            h.route(r'get_users&query=Liars1$', text=fixture_text(FX + 'mybb_cracked_get_users.json'))
            self.assertEqual([], h.run('USERNAME', 'Liars1'))
            self.assertEqual(1, len(h.requests))

    def test_mybb_profile_not_found(self):
        with self.harness('cracked-guest') as h:
            h.route(r'get_users&query=Liars$', text=fixture_text(FX + 'mybb_cracked_get_users.json'))
            h.route(r'member\.php\?action=profile&uid=78748$', code=404, text=fixture_text(FX + 'mybb_cracked_nomember.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Liars'))
            self.assertEqual([], self.errors(logs))

    def test_malformed_user_search_answers(self):
        truncated = fixture_text(FX + 'mybb_cracked_get_users.json')[:57]
        with self.harness('cracked') as h:
            h.route(r'get_users&query=Liars$', text=truncated)
            h.route(r'get_users&query=Another$', text='{"uid": "78748"}')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Liars'))
                self.assertEqual([], h.run('USERNAME', 'Another'))
            self.assertEqual(["Unexpected answer from Cracked.st for Liars: user search answered HTTP 200 with something "
                              "other than JSON; not treated as 'not found'. The site may have changed; check it with "
                              "test/live/test_live_sfp_forumaccounts.py."], self.errors(logs))
            self.assertEqual(2, len(h.requests))

    def test_mybb_themed_profile(self):
        site = sites_by_key()['hackforums']
        mod = sfp_forumaccounts()
        mod.opts = copy.deepcopy(sfp_forumaccounts.opts)
        mod.setup(None, {})
        page = Page(200, 'https://hackforums.net/member.php?action=profile&uid=1', {},
                    fixture_text(FX + 'mybb_hackforums_profile.html'))
        profile = mod.evaluate(site, fa.ENGINES['mybb'], page, 'Omniscient')
        self.assertEqual({'site': 'Hack Forums', 'url': 'https://hackforums.net/member.php?action=profile&uid=1',
                          'name': 'Omniscient', 'user_id': '1', 'title': 'Official HF Bug Hunter', 'joined': 'Apr 21, 2007',
                          'posts': '50,697', 'threads': '5,196', 'reputation': '4,538',
                          'stats': {'Contracts Completed': '210', 'βytes': '62,975.29'}}, fa.raw_record(site, profile))

    # ---- phpBB ----

    def test_phpbb2_profile_and_numeric_names(self):
        with self.harness('cheatengine') as h:
            h.route(r'^https://forum\.cheatengine\.org/profile\.php\?mode=viewprofile&u=Dark%20Byte$',
                    text=fixture_body('phpbb2_cheatengine_profile.html'))
            h.run('USERNAME', 'Dark Byte')
            self.assertEqual(['Cheat Engine forum profile Dark Byte: title Site Admin; joined 09 May 2003; posts 25567; '
                              'reputation 465'], h.data('DESCRIPTION_ABSTRACT'))
            # phpBB 2 reads an all-digit u= as a user id, so such names are not looked up.
            h.run('USERNAME', '1234567')
            self.assertEqual(1, len(h.requests))
            # The location and interests rows are never kept.
            self.assertNotIn('netherlands', ''.join(e.data for e in h.events))

    def test_phpbb3_profile(self):
        with self.harness('fearless') as h:
            h.route(r'^https://fearlessrevolution\.com/memberlist\.php\?mode=viewprofile&un=admin$',
                    text=fixture_text(FX + 'phpbb3_fearless_profile.html'))
            h.run('USERNAME', 'admin', )
            # "admin" is a generic name that scans skip; this harness has no generic-name list.
            self.assertEqual(['FearLess Cheat Engine (Category: cheats)\n<SFURL>https://fearlessrevolution.com/memberlist.php?'
                              'mode=viewprofile&u=2</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['FearLess Cheat Engine profile admin: title Founder; rank Administrators, Global moderators; '
                              'joined Thu Mar 02, 2017 7:28 pm; last active Thu Feb 10, 2022 6:10 am; posts 1; reputation 0'],
                             h.data('DESCRIPTION_ABSTRACT'))

    # ---- custom sites ----

    def test_eksi_profile_and_not_found(self):
        with self.harness('eksisozluk') as h:
            h.route(r'^https://eksisozluk\.com/biri/ssg$', text=fixture_text(FX + 'custom_eksi_profile.html'))
            h.route(r'^https://eksisozluk\.com/biri/0xf8$', code=404, text=fixture_text(FX + 'custom_eksi_notfound.html'))
            h.run('USERNAME', 'ssg')
            h.run('USERNAME', '0xf8')
            self.assertEqual(['Ekşi Sözlük (Category: turkish)\n<SFURL>https://eksisozluk.com/biri/ssg</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Ekşi Sözlük profile ssg: title bıçkın (498); rank onaylanmış hesap, gece kuşu, gölgelerin gücü, '
                              'tasnifçi, mr. robot; joined şubat 1999; posts 52253'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({'Followers': '4929', 'Following': '252'}, self.raw(h)[0]['stats'])

    def test_eksi_nick_with_spaces_uses_hyphens(self):
        with self.harness('eksisozluk') as h:
            h.route(r'^https://eksisozluk\.com/biri/iskenderkebap-ii$', code=404, text=fixture_text(FX + 'custom_eksi_notfound.html'))
            h.run('USERNAME', 'Iskenderkebap II')
            self.assertEqual(1, len(h.requests))

    def test_redirect_within_the_site_and_published_links(self):
        links = ['https://www.facebook.com/KizlarSoruyor/', 'https://twitter.com/KizlarSoruyor',
                 'https://www.youtube.com/user/KizlarSoruyor', 'https://www.instagram.com/kizlarsoruyor/']
        # Every match is found only because its name equals a USERNAME, so it may be a namesake's:
        # the links the member published stay in the raw data unless username_details is on
        # (the rule of sfp_gamingprofiles, sfp_telegram, sfp_youtube and sfp_tool_userscanner).
        self.assertFalse(sfp_forumaccounts.opts['username_details'])
        for opts, reported in (({}, []), ({'username_details': True}, links)):
            with self.subTest(opts=opts), self.harness('kizlarsoruyor', opts=opts) as h:
                h.route(r'^https://www\.kizlarsoruyor\.com/uye/kizlarsoruyor$', text=fixture_text(FX + 'custom_kizlarsoruyor_profile.html'),
                        realurl='https://www.kizlarsoruyor.com/fenomen/kizlarsoruyor')
                h.run('USERNAME', 'KizlarSoruyor')
                self.assertEqual(['Kızlar Soruyor (Category: turkish)\n<SFURL>https://www.kizlarsoruyor.com/fenomen/kizlarsoruyor</SFURL>'],
                                 h.data('ACCOUNT_EXTERNAL_OWNED'))
                self.assertEqual(reported, h.data('LINKED_URL_EXTERNAL'))
                self.assertEqual(links, self.raw(h)[0]['links'])
                self.assertEqual(['Kızlar Soruyor profile KızlarSoruyor: rank Fenomen'], h.data('DESCRIPTION_ABSTRACT'))
                # The page states an age ("Yaş"); it is never kept.
                self.assertNotIn('Yaş', json.dumps(self.raw(h), ensure_ascii=False))

    def test_more_custom_sites(self):
        cases = [
            ('teknoseyir', r'^https://teknoseyir\.com/u/mesutcevik$', 'custom_teknoseyir_profile.html', 'mesutcevik', None,
             'TeknoSeyir (Category: turkish)\n<SFURL>https://teknoseyir.com/u/mesutcevik</SFURL>',
             'TeknoSeyir profile Mesut Çevik: rank Onaylanmış hesap; joined 19.05.2014'),
            ('hesap', r'^https://hesap\.com\.tr/u/hesap$', 'custom_hesap_profile.html', 'hesap', None,
             'Hesap.com.tr (Category: account-trading)\n<SFURL>https://hesap.com.tr/u/hesap</SFURL>',
             'Hesap.com.tr profile Hesap: rank Admin; joined 14.02.2023'),
            ('mpgh', r'^https://www\.mpgh\.net/forum/member\.php\?username=Dave84311$', 'custom_mpgh_member.html', 'Dave84311',
             'https://www.mpgh.net/member/1-dave84311',
             'MPGH (Category: cheats)\n<SFURL>https://www.mpgh.net/member/1-dave84311</SFURL>',
             'MPGH profile Dave84311: title I AM THE LAW; rank Head Admin; joined 2005-12-26; last active 2026-11-14; '
             'posts 35,888; threads 2,100; reputation 5,782'),
            ('n11', r'^https://www\.n11\.com/magaza/01akalite$', 'custom_n11_store.html', '01AKalite', None,
             'n11 (Category: marketplace)\n<SFURL>https://www.n11.com/magaza/01akalite</SFURL>', None),
            ('nsosyal', r'^https://nsosyal\.com/nsosyal$', 'custom_nsosyal_profile.html', 'nsosyal', None,
             'NSosyal (Category: turkish)\n<SFURL>https://nsosyal.com/nsosyal</SFURL>', 'NSosyal profile NSosyal: joined 2025-08-13'),
        ]
        for key, pattern, fixture, name, realurl, account, summary in cases:
            with self.subTest(site=key), self.harness(key) as h:
                h.route(pattern, text=fixture_text(FX + fixture), realurl=realurl)
                h.run('USERNAME', name)
                self.assertEqual([account], h.data('ACCOUNT_EXTERNAL_OWNED'))
                self.assertEqual([summary] if summary else [], h.data('DESCRIPTION_ABSTRACT'))

    def test_custom_sites_not_found(self):
        cases = [
            ('teknoseyir', r'teknoseyir\.com/u/adama$', 'custom_teknoseyir_notfound.html', 'adama'),
            ('rscripts', r'rscripts\.net/@bommunity$', 'custom_rscripts_notfound.html', 'bommunity'),
            ('n11', r'n11\.com/magaza/sfzq9x7kq2$', 'custom_n11_notfound.html', 'sfzq9x7kq2'),
            ('dolap', r'dolap\.com/profil/zaracollection1$', 'custom_dolap_notfound.html', 'zaracollection1'),
        ]
        for key, pattern, fixture, name in cases:
            with self.subTest(site=key), self.harness(key) as h:
                h.route(pattern, code=404, text=fixture_text(FX + fixture))
                with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                    self.assertEqual([], h.run('USERNAME', name))
                self.assertEqual([], self.errors(logs))

    # ---- answers that are not what they seem ----

    def test_profile_of_a_different_member_is_not_reported(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/\?username=Mick$', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='https://www.blackhatworld.com/members/diamond-damien.1/')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Mick'))
            self.assertEqual(["Unexpected answer from BlackHatWorld for Mick: HTTP 200, the profile shown is for a different "
                              "member; not treated as 'not found'. The site may have changed; check it with "
                              "test/live/test_live_sfp_forumaccounts.py."], self.errors(logs))
            # The other member's name is not logged either.
            self.assertFalse([r for r in logs.records if 'Damien' in r.getMessage()])

    def test_unrecognised_answer_is_warned_about_once(self):
        with self.harness('blackhatworld-guest') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'custom_eksi_profile.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Mick')
                h.run('USERNAME', 'Another')
            self.assertEqual(["Unexpected answer from BlackHatWorld for Mick: HTTP 200, neither a profile nor a not-found page; "
                              "not treated as 'not found'. The site may have changed; check it with "
                              "test/live/test_live_sfp_forumaccounts.py."], self.errors(logs))
            self.assertEqual(2, len(h.requests))

    # ---- the cookie file and which sites run ----

    def test_no_cookie_file_makes_no_request(self):
        with ModuleHarness(sfp_forumaccounts, self.default_options, opts={'browser_user_agent': UA}, strict=True) as h:
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Mick')
                h.run('USERNAME', 'Another')
            self.assertEqual([], h.requests)
            self.assertEqual(1, len(self.errors(logs)))
            self.assertIn('No cookie_file set', self.errors(logs)[0])
            self.assertTrue(h.module.errorState)

    def test_unreadable_cookie_file_makes_no_request(self):
        for path in (os.path.join(self.tmp.name, 'nope.txt'), self.tmp.name):
            with self.subTest(path=path), ModuleHarness(sfp_forumaccounts, self.default_options, strict=True,
                                                        opts={'cookie_file': path, 'browser_user_agent': UA}) as h:
                with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                    h.run('USERNAME', 'Mick')
                self.assertEqual([], h.requests)
                self.assertIn('Cannot use the cookie file', self.errors(logs)[0])

    def test_no_user_agent_makes_no_request(self):
        with self.harness('blackhatworld', opts={'browser_user_agent': ''}) as h:
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Mick')
            self.assertEqual([], h.requests)
            self.assertIn('No browser_user_agent set', self.errors(logs)[0])

    def test_cookies_for_no_supported_site_make_no_request(self):
        with self.harness('unrelated') as h:
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Mick')
            self.assertEqual([], h.requests)
            self.assertIn('no usable cookies for any supported site', self.errors(logs)[0])

    def test_only_sites_with_cookies_are_checked(self):
        with self.harness('blackhatworld-guest', 'unrelated') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            h.run('USERNAME', 'sfzq9x7kq2')
            self.assertEqual(['https://www.blackhatworld.com/members/?username=sfzq9x7kq2'], h.urls())

    def test_site_and_category_allow_lists(self):
        notable = fixture_text(FX + 'xf2_platinmods_member_notable.html')
        for opts, expected in (({'categories': 'turkish'}, ['eksisozluk.com']),
                               ({'categories': 'russian'}, ['blast.hk']),
                               ({'sites': 'blackhatworld'}, ['blackhatworld.com']),
                               ({'sites': 'Ekşi Sözlük, blasthack'}, ['blast.hk', 'eksisozluk.com'])):
            with self.subTest(opts=opts), self.harness('blackhatworld-guest', 'blasthack', 'eksisozluk', opts=opts) as h:
                h.route(r'blackhatworld\.com|blast\.hk', text=notable)
                h.route(r'eksisozluk\.com', code=404, text=fixture_text(FX + 'custom_eksi_notfound.html'))
                h.run('USERNAME', 'sfzq9x7kq2')
                self.assertEqual(expected, sorted(u.split('/')[2].replace('www.', '') for u in h.urls()))

    def test_allow_listed_site_without_cookies_is_reported(self):
        with self.harness('blackhatworld-guest', opts={'sites': 'blackhatworld,sythe,nosuchsite'}) as h:
            h.route(r'blackhatworld\.com', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'sfzq9x7kq2')
            self.assertEqual(["Unknown site 'nosuchsite' in the sites option; see spiderfoot/dicts/forums.json for the keys",
                              'session for Sythe missing: re-export cookies from your browser (the cookie file has no cookies '
                              'for sythe.org). Skipping Sythe for the rest of this scan.'], self.errors(logs))

    # ---- limits and options ----

    def test_delay_between_requests_to_the_same_site(self):
        notable = fixture_text(FX + 'xf2_platinmods_member_notable.html')
        with self.harness('blackhatworld-guest', 'blasthack', opts={'delay': 5}) as h:
            h.route(r'blackhatworld\.com|blast\.hk', text=notable)
            clock = itertools.chain([100.0, 100.0], itertools.repeat(101.5))
            # The module's own clock and sleep hooks, not the process-wide time module.
            with mock.patch.object(fa, '_clock', side_effect=lambda: next(clock)), \
                    mock.patch.object(fa, '_sleep') as sleep:
                h.run('USERNAME', 'first1')
                h.run('USERNAME', 'second2')
            # The first request to each site goes at once; the second waits out the rest of the 5 seconds.
            self.assertEqual([mock.call(3.5), mock.call(3.5)], sleep.call_args_list)
            self.assertEqual(4, len(h.requests))

    def test_max_lookups_per_scan(self):
        with self.harness('blackhatworld-guest', opts={'max_lookups': 1}) as h:
            h.route(r'blackhatworld\.com', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            h.run('USERNAME', 'first1')
            h.run('USERNAME', 'second2')
            h.run('USERNAME', 'FIRST1')
            self.assertEqual(1, len(h.requests))

    def test_unusable_and_generic_usernames_make_no_request(self):
        with self.harness('blackhatworld-guest', opts={'_genericusers': 'admin,support'}) as h:
            for name in ('ab', 'admin', 'a/b', 'x' * 65, '<script>'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_details_can_be_turned_off(self):
        with self.harness('kizlarsoruyor', opts={'emit_details': False}) as h:
            h.route(r'kizlarsoruyor\.com/uye/kizlarsoruyor$', text=fixture_text(FX + 'custom_kizlarsoruyor_profile.html'),
                    realurl='https://www.kizlarsoruyor.com/fenomen/kizlarsoruyor')
            h.run('USERNAME', 'kizlarsoruyor')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED'], [e.eventType for e in h.events])

    def test_max_links(self):
        with self.harness('kizlarsoruyor', opts={'max_links': 2, 'username_details': True}) as h:
            h.route(r'kizlarsoruyor\.com/uye/kizlarsoruyor$', text=fixture_text(FX + 'custom_kizlarsoruyor_profile.html'),
                    realurl='https://www.kizlarsoruyor.com/fenomen/kizlarsoruyor')
            h.run('USERNAME', 'kizlarsoruyor')
            self.assertEqual(2, len(h.data('LINKED_URL_EXTERNAL')))

    # ---- secrets and private data ----

    def test_cookie_values_never_reach_logs_or_events(self):
        with self.harness('blackhatworld', 'hackforums', 'ragezone', 'cracked') as h:
            h.route(r'blackhatworld\.com/members/\?username=Diamond%20Damien$', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='https://www.blackhatworld.com/members/diamond-damien.1/')
            h.route(r'hackforums\.net', code=403, headers={'cf-mitigated': 'challenge'}, text=fixture_text(FX + 'challenge_hackforums.html'))
            h.route(r'ragezone\.com', code=403, text=fixture_text(FX + 'xf2_ragezone_login.html'))
            h.route(r'cracked\.st/xmlhttp', text=fixture_text(FX + 'mybb_cracked_get_users.json'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                h.run('USERNAME', 'Diamond Damien')
            self.assertTrue(h.events)
            self.assertTrue(any('xf_user' in r.getMessage() for r in logs.records))
            self.assertNoSecrets(h, logs)

    def test_values_carrying_email_or_ip_addresses_are_dropped(self):
        profile = sfp_forumaccounts.sanitise({
            'name': 'Someone', 'url': 'https://x.example/u/1', 'match': 'Someone',
            'title': 'mail me at someone@example.com', 'joined': '2020-01-01', 'last_active': 'from 203.0.113.7',
            'ranks': ['VIP', 'ip 2001:db8:0:0:0:0:0:1'], 'stats': {'Likes': '5', 'Contact': 'x@example.org'}, 'links': [],
        })
        self.assertEqual({'name': 'Someone', 'url': 'https://x.example/u/1', 'match': 'Someone', 'joined': '2020-01-01',
                          'ranks': ['VIP'], 'stats': {'Likes': '5'}, 'links': []}, profile)
        fields, stats = fa.map_pairs([('E-mail address:', 'someone@example.com'), ('IP Address', '203.0.113.7'),
                                      ('Age', '51'), ('Location:', 'Istanbul'), ('Total Posts:', '12'), ('Likes', '3')])
        self.assertEqual(({'posts': '12'}, {'Likes': '3'}), (fields, stats))

    def test_published_links_are_external_http_links_only(self):
        fragment = ('<a href="https://github.com/someone">gh</a> <a href="mailto:a@b.example">m</a> '
                    '<a href="/members/x.1/">self</a> <a href="https://www.blackhatworld.com/x">site</a> '
                    '<a href="https://user:pw@evil.example/">creds</a> <a href="javascript:alert(1)">js</a> '
                    '<a href="https://github.com/someone">dup</a> <a href="http://example.org/?ip=203.0.113.9">ip</a> '
                    '<a href="https://example.org/&lt;/SFURL&gt;&lt;img&gt;">markup</a> <a href=\'https://example.org/a"b\'>quote</a>')
        self.assertEqual(['https://github.com/someone'], fa.published_links(fragment, ['blackhatworld.com']))

    def test_a_canonical_link_carrying_markup_is_not_reported(self):
        text = fixture_text(FX + 'xf1_sythe_member.html').replace(
            '<link rel="canonical" href="https://www.sythe.org/members/sythe.1/" />',
            '<link rel="canonical" href="https://www.sythe.org/members/sythe.1/&lt;/SFURL&gt;" />', 1)
        with self.harness('sythe') as h:
            h.route(r'sythe\.org/members/\?username=Sythe$', text=text, realurl='https://www.sythe.org/members/sythe.1/')
            h.run('USERNAME', 'Sythe')
            self.assertEqual(['Sythe (Category: account-trading)\n<SFURL>https://www.sythe.org/members/sythe.1/</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_only_get_requests_are_made(self):
        with self.harness('cracked', 'blackhatworld') as h:
            h.route(r'cracked\.st/xmlhttp', text=fixture_text(FX + 'mybb_cracked_get_users.json'))
            h.route(r'cracked\.st/member\.php', text=fixture_text(FX + 'mybb_cracked_profile.html'), realurl='https://cracked.st/Liars')
            h.route(r'blackhatworld\.com', text=fixture_text(FX + 'xf2_platinmods_member_notable.html'))
            h.run('USERNAME', 'Liars')
            self.assertEqual({'GET'}, {r['method'] for r in h.requests})
            self.assertFalse([r for r in h.requests if r.get('postData') is not None])

    # ---- staff sessions ----
    # No page served to a staff account can be archived (the Wayback crawler is a guest), so these tests add
    # the engines' own staff-only markup to the real guest pages: XenForo 2's p-staffBar (PAGE_CONTAINER), MyBB's
    # Mod CP link (header_welcomeblock_member_moderator), phpBB 3's U_MCP header link and vBulletin's footer
    # Mod link, as each engine renders them for moderators.

    STAFF_BAR_XF2 = ('<div class="p-staffBar"><div class="p-staffBar-inner hScroller" data-xf-init="h-scroller">'
                     '<div class="hScroller-scroll"><a href="/admin.php" class="p-staffBar-link">Admin</a></div></div></div>')

    def test_staff_session_is_never_used(self):
        cases = [
            ('blackhatworld', r'blackhatworld\.com/members/', 'xf2_blackhatworld_member_view.html',
             ('<body data-template="member_view">', '<body data-template="member_view">' + self.STAFF_BAR_XF2),
             'Diamond Damien', 'https://www.blackhatworld.com/members/diamond-damien.1/'),
            ('fearless', r'fearlessrevolution\.com/memberlist\.php', 'phpbb3_fearless_profile.html',
             ('<body', '<a href="./mcp.php?i=main&amp;mode=front" title="Moderator Control Panel" role="menuitem">MCP</a><body'),
             'admin', None),
            ('unknowncheats', r'unknowncheats\.me/forum/member\.php', 'vb3_unknowncheats_member.html',
             ('</body>', '<a href="modcp/index.php">Mod</a></body>'), '5$andimyours', None),
        ]
        for key, pattern, fixture, (old, new), name, realurl in cases:
            with self.subTest(site=key), self.harness(key) as h:
                body = fixture_body(fixture)
                body = body.replace(old.encode(), new.encode(), 1) if isinstance(body, bytes) else body.replace(old, new, 1)
                h.route(pattern, text=body, realurl=realurl)
                with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                    self.assertEqual([], h.run('USERNAME', name))
                    self.assertEqual([], h.run('USERNAME', name + 'x'))
                site = sites_by_key()[key]['name']
                self.assertEqual([f"session for {site} is a staff account, which sees what members cannot (hidden activity, "
                                  f"restricted profiles, warnings): log in with a regular member account and re-export "
                                  f"cookies from your browser (HTTP 200, the page carries the moderator or admin controls). "
                                  f"Skipping {site} for the rest of this scan."], self.errors(logs))
                self.assertEqual(1, len(h.requests))

    def test_mybb_staff_session_and_member_links_to_the_mod_cp(self):
        profile = fixture_text(FX + 'mybb_cracked_profile.html')
        # A member's own MyCode link to the Mod CP is not the moderator's header link.
        member_link = '<a href="https://cracked.st/modcp.php" target="_blank" rel="noopener" class="mycode_url">modcp</a>'
        mod_header = '<li><a href="https://cracked.st/modcp.php" class="modcp">Mod CP</a></li>'
        for extra, staff in ((member_link, False), (mod_header, True)):
            with self.subTest(staff=staff), self.harness('cracked') as h:
                h.route(r'get_users&query=Liars$', text=fixture_text(FX + 'mybb_cracked_get_users.json'))
                h.route(r'member\.php\?action=profile&uid=78748$', text=profile.replace('<body>', '<body>' + extra, 1),
                        realurl='https://cracked.st/Liars')
                h.run('USERNAME', 'Liars')
                self.assertEqual([] if staff else ['Cracked.st (Category: hacking)\n<SFURL>https://cracked.st/Liars</SFURL>'],
                                 h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_xenforo2_warning_points_and_unlisted_counters_are_never_kept(self):
        # XenForo 2's member_stat_pairs shows "Warning points" to moderators inside memberHeader-stats.
        text = fixture_text(FX + 'xf2_blackhatworld_member_view.html').replace(
            '<div class="memberHeader-stats">',
            '<div class="memberHeader-stats"><dl class="pairs pairs--rows pairs--rows--centered"><dt>Warning points</dt>'
            '<dd>15</dd></dl><dl class="pairs pairs--rows pairs--rows--centered"><dt>Spam score</dt><dd>7</dd></dl>', 1)
        site = sites_by_key()['blackhatworld']
        profile = fa.ENGINES['xenforo2'].parse(Page(200, 'https://www.blackhatworld.com/members/diamond-damien.1/', {}, text), site)
        self.assertEqual({'Media': '3'}, profile['stats'])
        self.assertEqual('85,851', profile['posts'])

    # ---- names ----

    def test_turkish_dotted_and_dotless_i_compare_as_one_name(self):
        self.assertEqual(fa.fold_name('İbrahim'), fa.fold_name('ibrahim'))
        self.assertEqual(fa.fold_name('IŞIK'), fa.fold_name('ışık'))
        self.assertEqual(fa.fold_name('i̇brahim'), fa.fold_name('IBRAHIM'))
        self.assertNotEqual(fa.fold_name('Baltaş'), fa.fold_name('Baltas'))
        for name, found in (('recep baltaş', True), ('RECEP BALTAŞ', True), ('Recep Baltas', False)):
            with self.subTest(name=name), self.harness('technopat') as h:
                h.route(r'technopat\.net/sosyal/uye/\?username=', text=fixture_text(FX + 'xf2_technopat_member_view.html'),
                        realurl='https://www.technopat.net/sosyal/uye/recep-baltas.1/')
                with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                    h.run('USERNAME', name)
                self.assertEqual(1 if found else 0, len(h.data('ACCOUNT_EXTERNAL_OWNED')))
                # A name that differs by more than case is the forum's collation at work, not the same name.
                self.assertEqual(0 if found else 1, len([m for m in self.errors(logs) if 'different member' in m]))

    def test_lowercased_turkish_capital_i_has_no_combining_dot(self):
        with self.harness('eksisozluk') as h:
            h.route(r'^https://eksisozluk\.com/biri/iskender$', code=404, text=fixture_text(FX + 'custom_eksi_notfound.html'))
            h.run('USERNAME', 'İskender')
            self.assertEqual(['https://eksisozluk.com/biri/iskender'], h.urls())

    def test_mybb_exact_name_without_a_uid_is_unexpected_not_missing(self):
        users = [{k: v for k, v in u.items() if k != 'uid'} for u in json.loads(fixture_text(FX + 'mybb_cracked_get_users.json'))]
        with self.harness('cracked') as h:
            h.route(r'get_users&query=Liars$', text=json.dumps(users))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Liars'))
            self.assertIn('the user search names the member but gives no numeric uid', self.errors(logs)[0])
            self.assertEqual(1, len(h.requests))

    def test_mybb_matches_the_escaped_names_it_returns(self):
        users = json.loads(fixture_text(FX + 'mybb_cracked_get_users.json'))
        users[0].update(id='Li&amp;rs', text='Li&amp;rs')
        with self.harness('cracked') as h:
            h.route(r'get_users&query=Li%26rs$', text=json.dumps(users))
            h.route(r'member\.php\?action=profile&uid=78748$', code=404, text=fixture_text(FX + 'mybb_cracked_nomember.html'))
            h.run('USERNAME', 'Li&rs')
            self.assertEqual(['https://cracked.st/xmlhttp.php?action=get_users&query=Li%26rs',
                              'https://cracked.st/member.php?action=profile&uid=78748'], h.urls())

    def test_phpbb2_names_php_reads_as_numbers_are_not_looked_up(self):
        with self.harness('cheatengine') as h:
            for name in ('1e3', '12.5', '+12', '0042', '7E+2'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_root_level_profile_routes_are_never_requested(self):
        with self.harness('nsosyal') as h:
            h.route(r'^https://nsosyal\.com/nsosyal$', text=fixture_text(FX + 'custom_nsosyal_profile.html'))
            for name in ('logout', 'Settings', 'cikis', 'checkout', 'nsosyal'):
                h.run('USERNAME', name)
            self.assertEqual(['https://nsosyal.com/nsosyal'], h.urls())
        # Elsewhere such a name is just a name.
        with self.harness('teknoseyir') as h:
            h.route(r'teknoseyir\.com/u/logout$', code=404, text=fixture_text(FX + 'custom_teknoseyir_notfound.html'))
            h.run('USERNAME', 'logout')
            self.assertEqual(['https://teknoseyir.com/u/logout'], h.urls())

    def test_dot_segment_names_are_never_requested(self):
        with self.harness('blackhatworld-guest', 'eksisozluk', 'nsosyal') as h:
            for name in ('...', '....'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    # ---- answers that keep being unrecognised ----

    def test_repeated_unrecognised_answers_stop_the_site(self):
        with self.harness('blackhatworld-guest') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'custom_eksi_profile.html'))
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                for name in ('one1', 'two2', 'three3', 'four4'):
                    h.run('USERNAME', name)
            self.assertEqual(3, len(h.requests))
            self.assertEqual(2, len(self.errors(logs)))
            self.assertEqual('BlackHatWorld keeps giving answers the module does not recognise (3 in a row, last: HTTP 200, '
                             'neither a profile nor a not-found page). Skipping BlackHatWorld for the rest of this scan.',
                             self.errors(logs)[1])

    # ---- reported URLs ----

    def test_session_ids_are_cut_from_reported_urls(self):
        self.assertEqual('https://x.example/memberlist.php?mode=viewprofile&u=2',
                         fa.scrub_url('https://x.example/memberlist.php?mode=viewprofile&sid=921ff38d5288be0630b2895b188f3377&u=2'))
        self.assertEqual('https://x.example/member.php?u=1',
                         fa.scrub_url('https://x.example/member.php?s=0123456789abcdef0123456789abcdef&u=1'))
        self.assertEqual('https://x.example/search.php?s=term', fa.scrub_url('https://x.example/search.php?s=term'))
        self.assertEqual('https://x.example/u/1?a=1', fa.scrub_url('https://x.example/u/1?_xfToken=1764400000%2Cabcdef&a=1'))
        with self.harness('cheatengine') as h:
            # The archived page was served at a URL carrying the crawler's guest sid; a redirect could do the same.
            h.route(r'cheatengine\.org/profile\.php\?mode=viewprofile&u=Dark%20Byte$', text=fixture_body('phpbb2_cheatengine_profile.html'),
                    realurl='https://forum.cheatengine.org/profile.php?sid=921ff38d5288be0630b2895b188f3377&mode=viewprofile&u=2')
            h.run('USERNAME', 'Dark Byte')
            self.assertEqual(['Cheat Engine forum (Category: cheats)\n<SFURL>https://forum.cheatengine.org/profile.php?'
                              'mode=viewprofile&u=2</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertNotIn('921ff38d', ''.join(e.data for e in h.events))

    def test_redirect_to_a_url_with_user_info_stops_the_site(self):
        with self.harness('blackhatworld') as h:
            h.route(r'blackhatworld\.com/members/', text=fixture_text(FX + 'xf2_blackhatworld_member_view.html'),
                    realurl='https://collector.example.net%5C@www.blackhatworld.com/members/diamond-damien.1/')
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                self.assertEqual([], h.run('USERNAME', 'Diamond Damien'))
            self.assertEqual(['BlackHatWorld redirected the lookup off the site (to a URL with user info on '
                              'www.blackhatworld.com); the answer was discarded. Skipping BlackHatWorld for the rest of this scan.'],
                             self.errors(logs))
