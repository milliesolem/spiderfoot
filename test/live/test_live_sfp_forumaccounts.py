"""Live checks for sfp_forumaccounts, run with your own browser session.

These tests reach sites that block plain requests, so they need the same
operator session a scan uses (see docs/forum-sessions.md):

    SF_LIVE=1 SF_FORUM_COOKIES=~/.config/spiderfoot/forum-cookies.txt \\
        SF_FORUM_UA='Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' \\
        .venv/bin/python -m pytest test/live/test_live_sfp_forumaccounts.py -v

For every site in spiderfoot/dicts/forums.json that the cookie file has
cookies for, the module's own lookup runs twice: for the site's known
account (an official or staff account, or the name in SF_FORUM_KNOWN_<KEY>,
for example SF_FORUM_KNOWN_ELITEPVPERS), which must be found and must be the
same member, and for a random name, which must come back as not found. Sites
without cookies in the file are skipped. A challenge, a login wall or an
expired session fails the test with the module's own "re-export cookies"
message, so a failing site tells you which export to redo. Requests to one
site are spaced by SF_FORUM_DELAY seconds (default 5), as in a scan.
SF_FORUM_SOCKS=<host>:<port> sends the requests through a SOCKS5 proxy, for
when the browser's egress (the one its clearance cookies are bound to) is
reached through one, as a scan would with SpiderFoot's SOCKS setting.

Only GET requests to member lookup and profile pages are made, and a found
profile is reported as the module reports it; nothing is posted.
"""
import copy
import os
import random
import string
import urllib.parse

import pytest

from modules import sfp_forumaccounts as fa
from sflib import SpiderFoot

SITES = fa.load_sites()['sites']
COOKIES = os.environ.get('SF_FORUM_COOKIES', '')
UA = os.environ.get('SF_FORUM_UA', '')
SOCKS = os.environ.get('SF_FORUM_SOCKS', '')


def random_name():
    """A name no forum has: 'sfzq' and eight random letters and digits."""
    rng = random.SystemRandom()
    return 'sfzq' + ''.join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(8))


@pytest.fixture(scope='module')
def module():
    if not COOKIES or not UA:
        pytest.skip("set SF_FORUM_COOKIES (your exported cookies.txt) and SF_FORUM_UA (that browser's User-Agent)")
    opts = {'_debug': False, '_useragent': UA, '_fetchtimeout': 30, '_socks1type': '', '__logging': True}
    if SOCKS:
        host, _, port = SOCKS.rpartition(':')
        opts.update(_socks1type='5', _socks2addr=host, _socks3port=port)
    sf = SpiderFoot(opts)
    if SOCKS:
        # The proxy URL sfscan.py builds for a scan with SOCKS v5 set.
        sf.socksProxy = f"socks5://{SOCKS}"
    mod = fa.sfp_forumaccounts()
    mod.opts = copy.deepcopy(fa.sfp_forumaccounts.opts)
    mod.setup(sf, {
        'cookie_file': COOKIES,
        'browser_user_agent': UA,
        'delay': float(os.environ.get('SF_FORUM_DELAY', '5')),
        '_fetchtimeout': 30,
        '_genericusers': '',
    })
    if not mod.prepare():
        pytest.skip('the cookie file has no usable cookies for any site in forums.json')
    return mod


def lookup(mod, site, name):
    """The module's lookup, with its stop reasons turned into test failures."""
    try:
        return mod.check_site(site, name)
    except fa.SiteStop as stop:
        detail = f" ({stop.detail})" if stop.detail else ''
        if stop.state in ('missing', 'expired', 'challenged'):
            pytest.fail(f"session for {site['name']} {stop.state}: re-export cookies from your browser{detail}")
        if stop.state == 'staff':
            pytest.fail(f"session for {site['name']} is a staff account: log in with a regular member account and "
                        f"re-export cookies from your browser{detail}")
        pytest.fail(f"{site['name']}: {stop.state}{detail}")
    except fa.Unexpected as e:
        pytest.fail(f"{site['name']} answered {name!r} with something the module does not recognise: {e}. "
                    "The site may have changed; update its entry in spiderfoot/dicts/forums.json.")
    except fa.Transient as e:
        pytest.fail(f"{site['name']} did not answer: {e}")


class TestLiveForumAccounts:

    @pytest.mark.parametrize('site', SITES, ids=[s['key'] for s in SITES])
    def test_known_account_found_and_random_name_not(self, module, site):
        if site['key'] in module.stopped:
            pytest.fail(f"session for {site['name']} {module.stopped[site['key']]}: re-export cookies from your browser "
                        f"(login cookies expected: {', '.join(site.get('login_cookies', [])) or 'none'})")
        if site['key'] not in module.jars:
            pytest.skip(f"no cookies for {', '.join(site['domains'])} in SF_FORUM_COOKIES")

        known = os.environ.get(f"SF_FORUM_KNOWN_{site['key'].upper()}") or site.get('known_account')
        if known:
            profile = lookup(module, site, known)
            assert profile, f"{site['name']}: the known account {known!r} was not found"
            assert module.canon(site, profile['match']) == module.canon(site, known)
            assert fa.under_domains(urllib.parse.urlparse(profile['url']).hostname, site['domains'])
            assert profile.get('name')

        name = random_name()
        assert lookup(module, site, name) is None, f"{site['name']}: the random name {name!r} was reported as found"

        if not known:
            pytest.skip(f"the not-found answer works; no known account is listed, so set "
                        f"SF_FORUM_KNOWN_{site['key'].upper()} to an official or staff account to check a hit")
