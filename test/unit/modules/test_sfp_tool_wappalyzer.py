# Fixtures (test/unit/modules/fixtures/sfp_tool_wappalyzer/), written 2026-11-29 for
# wappalyzer-next 2.0.4 (s0md3v/wappalyzer-next, PyPI "wappalyzer"), the successor of the
# Wappalyzer CLI whose repository is gone and whose npm package (7.0.3, 2023-08-23) is
# marked "Package no longer supported". The tool is not installed here, so the files
# follow its source rather than a captured run:
#   full_scan_stdout.json      - stdout of `wappalyzer -i https://<host> --scan-type full -oJ -`:
#                                write_to_file() json.dump()s {url: {technology: {version,
#                                confidence, categories, groups}}} plus a newline. Category
#                                and group names are those wappalyzer/data/technologies.json,
#                                categories.json and groups.json give these technologies
#   nothing_found_stdout.json  - the same when nothing was recognised
#   browser_missing_stderr.txt - stderr of a full scan when Playwright's Chromium is not
#                                installed (the exception escapes main(), exit 1)
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_wappalyzer import sfp_tool_wappalyzer
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path


class FakePopen:
    """Stand-in for subprocess.Popen that records each command line."""

    def __init__(self, stdout=b'', stderr=b'', returncode=0, timeout=False, oserror=None):
        self.calls = []
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.timeout = timeout
        self.oserror = oserror
        self.proc = None

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.oserror:
            raise self.oserror
        proc = mock.Mock()
        if self.timeout:
            proc.communicate.side_effect = [TimeoutExpired(args, 120), (b'', b'')]
        else:
            proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleWappalyzer(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_wappalyzer()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_wappalyzer()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_wappalyzer()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_wappalyzer()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_wappalyzer()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.exe = os.path.join(self.tooldir, 'wappalyzer')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for wappalyzer-next\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def run_tool(self, fake, host='www.example.com', **opts):
        opts = {'wappalyzer_path': self.exe, **opts}
        with ModuleHarness(sfp_tool_wappalyzer, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_wappalyzer.Popen', fake):
            h.run('INTERNET_NAME', host)
            return h

    def test_handleEvent_technologies_are_reported_once_each(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wappalyzer/full_scan_stdout.json').read_bytes(),
                         stderr=b'\n\twappalyzer\n\n')
        h = self.run_tool(fake)

        # Nginx (Web servers + Reverse proxies) and WordPress (CMS + Blogs) are in two categories.
        self.assertEqual([
            ('WEBSERVER_TECHNOLOGY', 'Nginx'),
            ('OPERATING_SYSTEM', 'Ubuntu'),
            ('SOFTWARE_USED', 'WordPress'),
            ('SOFTWARE_USED', 'PHP'),
            ('SOFTWARE_USED', 'MySQL'),
            ('SOFTWARE_USED', 'jQuery'),
            ('SOFTWARE_USED', 'Cloudflare'),
        ], [(e.eventType, e.data) for e in h.emitted()])
        for evt in h.emitted():
            self.assertEqual('INTERNET_NAME', evt.sourceEvent.eventType)

        args, kwargs = fake.calls[0]
        self.assertEqual([self.exe, '-i', 'https://www.example.com', '--scan-type', 'full', '-oJ', '-'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_scan_type_option(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wappalyzer/nothing_found_stdout.json').read_bytes())
        self.run_tool(fake, scan_type='Fast')
        self.assertEqual(['--scan-type', 'fast'], fake.calls[0][0][3:5])

        fake = FakePopen()
        h = self.run_tool(fake, scan_type='turbo')
        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_legacy_cli_js_path_sets_errorState(self):
        cli = os.path.join(self.tooldir, 'cli.js')
        with open(cli, 'w') as f:
            f.write('// old Wappalyzer CLI\n')
        fake = FakePopen()
        h = self.run_tool(fake, wappalyzer_path=cli)

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_directory_path_appends_executable_name(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wappalyzer/nothing_found_stdout.json').read_bytes())
        self.run_tool(fake, wappalyzer_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0][0])

    def test_handleEvent_nothing_found(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wappalyzer/nothing_found_stdout.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_tool_failure_emits_nothing(self):
        fake = FakePopen(stderr=fixture_path('sfp_tool_wappalyzer/browser_missing_stderr.txt').read_bytes(), returncode=1)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_output_emits_nothing(self):
        for stdout in [b'', b'{"https://www.example.com": {"Nginx": {"vers', b'["Nginx"]',
                       b'{"https://www.example.com": ["Nginx"]}']:
            fake = FakePopen(stdout=stdout)
            h = self.run_tool(fake)
            self.assertEqual([], h.emitted(), stdout)

    def test_handleEvent_legacy_category_objects_are_understood(self):
        stdout = b'{"https://www.example.com/": {"Windows Server": {"categories": [{"id": 28, "slug": "operating-systems", "name": "Operating systems"}]}, "IIS": {"categories": [{"id": 22, "name": "Web servers"}]}, "ASP.NET": null}}'
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake)

        self.assertEqual([('OPERATING_SYSTEM', 'Windows Server'), ('WEBSERVER_TECHNOLOGY', 'IIS'), ('SOFTWARE_USED', 'ASP.NET')],
                         [(e.eventType, e.data) for e in h.emitted()])

    def test_handleEvent_timeout_kills_tool(self):
        fake = FakePopen(timeout=True)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        fake.proc.kill.assert_called_once_with()

    def test_handleEvent_unrunnable_tool_sets_errorState(self):
        fake = FakePopen(oserror=PermissionError(13, 'Permission denied'))
        h = self.run_tool(fake)

        self.assertTrue(h.module.errorState)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakePopen()
        h = self.run_tool(fake, wappalyzer_path=os.path.join(self.tooldir, 'missing'))

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_scans_each_host_once(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wappalyzer/nothing_found_stdout.json').read_bytes())
        opts = {'wappalyzer_path': self.exe}
        with ModuleHarness(sfp_tool_wappalyzer, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_wappalyzer.Popen', fake):
            h.run('INTERNET_NAME', 'www.example.com')
            h.run('INTERNET_NAME', 'www.example.com')
            h.run('INTERNET_NAME', 'shop.example.com')

        self.assertEqual(['https://www.example.com', 'https://shop.example.com'], [c[0][2] for c in fake.calls])
