# Fixtures (test/unit/modules/fixtures/sfp_tool_snallygaster/), written 2026-11-29
# from snallygaster 0.0.15 (hannob/snallygaster main, pushed 2026-10-18). The tool
# is not installed here, so the files follow its source rather than a captured run:
#   findings_stdout.json      - stdout of `snallygaster --nowww -j <host>`: the single
#                               print(json.dumps(json_out)) at exit, one object per
#                               pout(cause, url, misc) call (git_dir, dotenv,
#                               optionsbleed with the Allow header in misc, and the
#                               hostname-level axfr test whose url is the bare host)
#   nothing_found_stdout.json - the same when no test fired
#   crash_stdout.txt          - what new_excepthook() prints to stdout before exiting 1
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_snallygaster import sfp_tool_snallygaster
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
            proc.communicate.side_effect = [TimeoutExpired(args, 600), (b'', b'')]
        else:
            proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleToolSnallygaster(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_snallygaster()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_snallygaster()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_snallygaster()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_snallygaster()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_snallygaster()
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
        self.exe = os.path.join(self.tooldir, 'snallygaster')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for snallygaster\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def run_tool(self, fake, host='www.example.com', **opts):
        opts = {'snallygaster_path': self.exe, **opts}
        with ModuleHarness(sfp_tool_snallygaster, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_snallygaster.Popen', fake):
            h.run('INTERNET_NAME', host)
            return h

    def test_handleEvent_findings_become_vulnerabilities(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_snallygaster/findings_stdout.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([
            "Cause: git_dir\nURL: http://www.example.com/.git/config",
            "Cause: dotenv\nURL: http://www.example.com/.env",
            "Cause: optionsbleed\nURL: https://www.example.com\nAdditional Info: GET,HEAD,OPTIONS,,HEAD,,HEAD",
            "Cause: axfr\nURL: www.example.com\nAdditional Info: ns1.example.com.",
        ], h.data('VULNERABILITY_GENERAL'))
        self.assertEqual({'VULNERABILITY_GENERAL'}, h.types())
        for evt in h.emitted():
            self.assertEqual('INTERNET_NAME', evt.sourceEvent.eventType)
            self.assertEqual('www.example.com', evt.sourceEvent.data)

        args, kwargs = fake.calls[0]
        self.assertEqual([self.exe, '--nowww', '-j', 'www.example.com'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_directory_path_appends_executable_name(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_snallygaster/findings_stdout.json').read_bytes())
        h = self.run_tool(fake, snallygaster_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0][0])
        self.assertEqual(4, len(h.data('VULNERABILITY_GENERAL')))

    def test_handleEvent_nothing_found(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_snallygaster/nothing_found_stdout.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_crash_exit_code_emits_nothing(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_snallygaster/crash_stdout.txt').read_bytes(),
                         stderr=b'Traceback (most recent call last):\n', returncode=1)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        fake = FakePopen(stdout=b'[{"cause": "git_dir", "url": "http://www.exa')
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_unexpected_json_shapes_are_skipped(self):
        fake = FakePopen(stdout=b'[null, "text", {"url": "http://www.example.com/"}, {"cause": "ds_store", "url": "http://www.example.com/.DS_Store"}]')
        h = self.run_tool(fake)

        self.assertEqual(["Cause: ds_store\nURL: http://www.example.com/.DS_Store"], h.data('VULNERABILITY_GENERAL'))

        fake = FakePopen(stdout=b'{"cause": "git_dir"}')
        h = self.run_tool(fake)
        self.assertEqual([], h.emitted())

    def test_handleEvent_timeout_kills_tool(self):
        fake = FakePopen(timeout=True)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        fake.proc.kill.assert_called_once_with()
        self.assertFalse(h.module.errorState)

    def test_handleEvent_unrunnable_tool_sets_errorState(self):
        fake = FakePopen(oserror=PermissionError(13, 'Permission denied'))
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertTrue(h.module.errorState)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakePopen()
        h = self.run_tool(fake, snallygaster_path=os.path.join(self.tooldir, 'nope'))

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_unsafe_hostname_is_not_passed_to_tool(self):
        fake = FakePopen()
        h = self.run_tool(fake, host='www.example.com;id')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_scans_each_host_once(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_snallygaster/nothing_found_stdout.json').read_bytes())
        opts = {'snallygaster_path': self.exe}
        with ModuleHarness(sfp_tool_snallygaster, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_snallygaster.Popen', fake):
            h.run('INTERNET_NAME', 'www.example.com')
            h.run('INTERNET_NAME', 'www.example.com')
            h.run('INTERNET_NAME', 'mail.example.com')

        self.assertEqual(['www.example.com', 'mail.example.com'], [c[0][-1] for c in fake.calls])
