"""Live drift checks for sfp_tool_userscanner.

Needs SF_LIVE=1 and SF_TOOL_USERSCANNER=<path to the user-scanner executable>
(installed on its own, e.g. `pipx install user-scanner==1.5.2.6`).

The checks run the real tool through the module's own invocation code
(private config, stdin /dev/null, -s 1, --no-nsfw) against brand accounts
(GitHub's own "github" account) and a random nonexistent handle (on every
vetted module) only, and re-read the installed module sources to confirm every
vetted module still uses plain transport and every vetted email check is still
read-only.
"""

import os
import random
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest

from modules.sfp_tool_userscanner import (ACCOUNT_MODULES, EMAIL_ALLOW, TIER_A, TIER_B, UNKNOWN_MODULE_RE,
                                          sfp_tool_userscanner)
from test.unit.modules.harness import ModuleHarness

RESULT_KEYS = {'status', 'reason', 'username', 'site_name', 'category', 'url', 'extra', 'media'}


def tool() -> str:
    exe = os.environ.get('SF_TOOL_USERSCANNER', '')
    if not exe:
        pytest.skip('SF_TOOL_USERSCANNER not set')
    return exe


class TestLiveToolUserscanner(unittest.TestCase):

    def harness(self, **opts):
        base = {'userscanner_path': tool(), 'verify_transport': True, '_socks1type': '', 'ignoreworddict': False}
        base.update(opts)
        return ModuleHarness(sfp_tool_userscanner, self.default_options, opts=base,
                             target_value='github', target_type='USERNAME')

    def ready(self, h):
        h.module.checked = True
        self.assertTrue(h.module.firstRun())
        self.assertIsNotNone(h.module.package, 'could not locate the installed user_scanner package')

    def test_brand_accounts_shape(self):
        with self.harness() as h:
            self.ready(h)
            rows = h.module.runBatch('github', False, ['github', 'youtube', 'telegram'])
        self.assertIsInstance(rows, list)
        by_site = {r['site_name']: r for r in rows}
        for r in rows:
            self.assertEqual(RESULT_KEYS, set(r))
            self.assertEqual('github', r['username'])
        self.assertEqual('Found', by_site['Github']['status'])
        self.assertEqual('https://github.com/github', by_site['Github']['url'])
        self.assertEqual('Found', by_site['Youtube']['status'])
        self.assertRegex(by_site['Youtube']['extra'].get('youtube_channel_id', ''), r'^UC[\w-]+$')
        self.assertRegex(by_site['Youtube']['extra'].get('channel_url', ''), r'^https://www\.youtube\.com/channel/UC[\w-]+$')
        self.assertIn(by_site['Telegram']['status'], ('Found', 'Not Found'))

    def test_end_to_end_events(self):
        # username_details: the profiles' own links are reported only with it (or for a profile
        # linked from the target's pages); a plain USERNAME match gets the accounts alone.
        with self.harness(modules='github,youtube', batch_size=10, username_details=True) as h:
            h.run('USERNAME', 'github')
            accounts = h.data('ACCOUNT_EXTERNAL_OWNED')
            # Reported as sfp_accounts reports the same sites (the convention in sfp_accounts.py).
            self.assertIn("GitHub (Category: coding)\n<SFURL>https://github.com/github</SFURL>", accounts)
            self.assertIn("YouTube (Category: video)\n<SFURL>https://www.youtube.com/@github</SFURL>", accounts)
            self.assertTrue([d for d in h.data('SOCIAL_MEDIA')
                             if re.match(r'^YouTube: <SFURL>https://www\.youtube\.com/channel/UC[\w-]+</SFURL>$', d)])
            self.assertFalse(h.module.errorState)
        with self.harness(modules='github,youtube', batch_size=10) as h:
            h.run('USERNAME', 'github')
            self.assertIn("GitHub (Category: coding)\n<SFURL>https://github.com/github</SFURL>", h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertLessEqual(h.types(), {'ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'})

    def test_nonexistent_handle_is_not_found(self):
        # A random handle on every vetted module (about one request per site): none may answer
        # "Found". Errors (a site blocking this network) are tolerated, false positives are not.
        handle = 'sfzq' + ''.join(random.SystemRandom().choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(10))
        with self.harness() as h:
            self.ready(h)
            rows = []
            for i in range(0, len(TIER_A), 25):
                batch = h.module.runBatch(handle, False, TIER_A[i:i + 25])
                self.assertIsInstance(batch, list, batch)
                rows += batch
        self.assertEqual(len(TIER_A), len(rows))
        self.assertEqual([], [(r['site_name'], r['url']) for r in rows if r['status'] == 'Found'])
        self.assertTrue([r for r in rows if r['status'] == 'Not Found'])

    def test_site_names_map_to_the_shared_account_sites(self):
        # ACCOUNT_MODULES is keyed by module name, recovered from user-scanner's site_name by stemOf().
        with self.harness() as h:
            self.ready(h)
            rows = h.module.runBatch('github', False, sorted(set(ACCOUNT_MODULES) & set(TIER_A)))
        self.assertTrue(rows)
        for r in rows:
            with self.subTest(site=r['site_name']):
                self.assertIn(sfp_tool_userscanner.stemOf(r['site_name']), ACCOUNT_MODULES)

    def test_unknown_module_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run([tool(), '--username=github', '-m', 'notarealmodule', '-f', 'json', '-o',
                                os.path.join(tmp, 'x.json')], stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=120, cwd=tmp,
                               env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': tmp,
                                    'USER_SCANNER_CONFIG': os.path.join(tmp, 'c.json'), 'PYTHONIOENCODING': 'utf-8'})
        self.assertEqual(1, p.returncode)
        self.assertEqual('notarealmodule', UNKNOWN_MODULE_RE.search(p.stdout).group(1))

    def test_vetted_modules_keep_plain_transport(self):
        with self.harness() as h:
            self.ready(h)
            for stem in TIER_A + TIER_B:
                with self.subTest(module=stem):
                    self.assertEqual(set(), h.module.moduleFlags('user_scan', stem))
            for stem in EMAIL_ALLOW:
                with self.subTest(email_module=stem):
                    self.assertEqual(set(), h.module.moduleFlags('email_scan', stem))
            # None of the vetted email checks has joined upstream's loud (notifying) list
            helpers = Path(h.module.package, 'core', 'helpers.py').read_text(encoding='utf-8')
            block = re.search(r'LOUD_MODULES[^=]*=\s*\{(.*?)\n\}', helpers, re.S)
            self.assertIsNotNone(block)
            loud = set(re.findall(r'"([^"]+)"', block.group(1)))
            self.assertIn('ravelry', loud)
            self.assertFalse(loud & set(EMAIL_ALLOW))
