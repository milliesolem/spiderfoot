# Fixtures (test/unit/modules/fixtures/sfp_tool_wafw00f/), written 2026-11-29 from
# WAFW00F 2.4.2 (EnableSecurity/wafw00f master, released 2026-01-26). The tool is not
# installed here, so the files are produced by the same code as main(): records from
# buildResultRecord() serialised with json.dump(results, indent=2, sort_keys=True):
#   findall_detected.json - `-a`: two plugin matches (NAMEs 'Cloudflare (Cloudflare Inc.)'
#                           and 'AWS Elastic Load Balancer (Amazon)') followed by the
#                           "detected": false record the generic check adds when it
#                           finds nothing
#   generic_only.json     - only the generic check fired (firewall Generic / Unknown)
#   not_detected.json     - nothing found: firewall and manufacturer are the string 'None'
#   site_down.json        - the site did not answer, results stay empty
import json
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_wafw00f import sfp_tool_wafw00f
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
            proc.communicate.side_effect = [TimeoutExpired(args, 300), (b'', b'')]
        else:
            proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleToolWafw00f(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_wafw00f()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_wafw00f()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_wafw00f()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_wafw00f()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_wafw00f()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'INTERNET_NAME'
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
        self.exe = os.path.join(self.tooldir, 'wafw00f')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for wafw00f\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def run_tool(self, fake, host='www.example.com', **opts):
        opts = {'wafw00f_path': self.exe, **opts}
        with ModuleHarness(sfp_tool_wafw00f, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_wafw00f.Popen', fake):
            h.run('INTERNET_NAME', host)
            return h

    def test_handleEvent_detected_wafs_are_reported(self):
        stdout = fixture_path('sfp_tool_wafw00f/findall_detected.json').read_bytes()
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake)

        # The trailing "detected": false record is not reported as "None None".
        self.assertEqual(['Cloudflare Inc. Cloudflare', 'Amazon AWS Elastic Load Balancer'],
                         h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual(['RAW_RIR_DATA', 'WEBSERVER_TECHNOLOGY', 'WEBSERVER_TECHNOLOGY'],
                         [e.eventType for e in h.emitted()])
        self.assertEqual(json.loads(stdout), json.loads(h.data('RAW_RIR_DATA')[0]))
        for evt in h.emitted():
            self.assertEqual('INTERNET_NAME', evt.sourceEvent.eventType)

        args, kwargs = fake.calls[0]
        self.assertEqual(['python3', self.exe, '-a', '-o-', '-f', 'json', 'www.example.com'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_generic_detection_is_raw_data_only(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wafw00f/generic_only.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in h.emitted()])
        self.assertEqual('Generic', json.loads(h.data('RAW_RIR_DATA')[0])[0]['firewall'])

    def test_handleEvent_no_waf_detected_emits_nothing(self):
        for fixture in ['not_detected.json', 'site_down.json']:
            fake = FakePopen(stdout=fixture_path(f'sfp_tool_wafw00f/{fixture}').read_bytes())
            h = self.run_tool(fake)

            self.assertEqual([], h.emitted(), fixture)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_empty_python_path_runs_executable_directly(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wafw00f/not_detected.json').read_bytes())
        self.run_tool(fake, python_path='')

        self.assertEqual([self.exe, '-a', '-o-', '-f', 'json', 'www.example.com'], fake.calls[0][0])

    def test_handleEvent_custom_python_and_directory_path(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wafw00f/not_detected.json').read_bytes())
        self.run_tool(fake, python_path='/opt/wafw00f/bin/python', wafw00f_path=self.tooldir + '/')

        self.assertEqual(['/opt/wafw00f/bin/python', self.exe], fake.calls[0][0][:2])

    def test_handleEvent_non_zero_exit_emits_nothing(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_wafw00f/findall_detected.json').read_bytes(),
                         stderr=b'Usage: wafw00f url1 [url2 [url3 ... ]]\n', returncode=2)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_malformed_output_emits_nothing(self):
        for stdout in [b'', b'[\n  {\n    "detected": true,', b'{"detected": true, "firewall": "Cloudflare"}']:
            fake = FakePopen(stdout=stdout)
            h = self.run_tool(fake)
            self.assertEqual([], h.emitted(), stdout)

    def test_handleEvent_timeout_kills_tool(self):
        fake = FakePopen(timeout=True)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        fake.proc.kill.assert_called_once_with()

    def test_handleEvent_unrunnable_interpreter_sets_errorState(self):
        fake = FakePopen(oserror=FileNotFoundError(2, 'No such file or directory'))
        h = self.run_tool(fake, python_path='/no/python3')

        self.assertTrue(h.module.errorState)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakePopen()
        h = self.run_tool(fake, wafw00f_path=os.path.join(self.tooldir, 'missing'))

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_unsafe_hostname_is_not_passed_to_tool(self):
        fake = FakePopen()
        self.run_tool(fake, host='www.example.com --proxy=http://127.0.0.1')

        self.assertEqual([], fake.calls)

    def test_handleEvent_failure_is_logged_as_text(self):
        fake = FakePopen(stderr=b'Usage: wafw00f url1 [url2 [url3 ... ]]\n', returncode=2)
        with mock.patch.object(sfp_tool_wafw00f, 'error') as error:
            self.run_tool(fake)

        message = error.call_args[0][0]
        self.assertIn('stderr: Usage: wafw00f url1', message)
        self.assertNotIn("b'", message)
