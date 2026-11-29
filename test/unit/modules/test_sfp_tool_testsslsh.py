# Fixtures (test/unit/modules/fixtures/sfp_tool_testsslsh/), written 2026-11-29 from
# testssl.sh 3.2.5 (testssl/testssl.sh, branch 3.2, released 2026-11-04). The tool is
# not installed here, so the files follow its source rather than a captured run:
#   vulnerable.json     - flat --jsonfile report of `-U --severity LOW`, laid out the way
#                         json_header(), fileout_json_finding() and fileout_json_footer()
#                         write it. Findings, CVE and CWE strings are copied from
#                         run_renego, run_breach, run_tls_fallback_scsv, run_sweet32,
#                         run_beast (BEAST_CBC_TLS1 and BEAST share CVE-2011-3389),
#                         run_lucky13 and a WARN from run_robot (scan problems such as
#                         WARN are always written, whatever --severity says)
#   not_vulnerable.json - the same with nothing at LOW or above: "[" and "]" only
#   connect_failed.json - what fatal() leaves behind on ERR_CONNECT (exit 246): a
#                         scanProblem FATAL finding and no closing bracket
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_testsslsh import sfp_tool_testsslsh
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

RATINGS = {
    'CVE-2011-1473': 'VULNERABILITY_CVE_MEDIUM',
    'CVE-2013-3587': 'VULNERABILITY_CVE_HIGH',
    'CVE-2016-2183': 'VULNERABILITY_CVE_HIGH',
    'CVE-2016-6329': 'VULNERABILITY_CVE_MEDIUM',
    'CVE-2011-3389': 'VULNERABILITY_CVE_MEDIUM',
    'CVE-2013-0169': 'VULNERABILITY_CVE_LOW',
}


def cve_info(cve, sources="circl,nist"):
    return RATINGS.get(cve, 'VULNERABILITY_GENERAL'), f"{cve}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cve}</SFURL>"


class FakeTestssl:
    """Stand-in for Popen: writes the JSON report like testssl.sh, then exits."""

    def __init__(self, reports, returncode=0, stdout=b'', timeout=False):
        self.reports = reports
        self.returncode = returncode
        self.stdout = stdout
        self.timeout = timeout
        self.calls = []
        self.jsonfiles = []
        self.proc = None

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        jsonfile = args[args.index('--jsonfile') + 1]
        self.jsonfiles.append(jsonfile)
        # testssl.sh refuses to write into a non-empty file.
        assert os.path.getsize(jsonfile) == 0
        report = self.reports.get(args[-1])
        if report is not None:
            with open(jsonfile, 'w') as f:
                f.write(report)
        proc = mock.Mock()
        if self.timeout:
            proc.communicate.side_effect = [TimeoutExpired(args, 300), (b'', b'')]
        else:
            proc.communicate.return_value = (self.stdout, b'')
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleToolTestsslsh(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_testsslsh()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_testsslsh()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_testsslsh()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_testsslsh()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_testsslsh()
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
        self.exe = os.path.join(self.tooldir, 'testssl.sh')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for testssl.sh\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        h = ModuleHarness(sfp_tool_testsslsh, self.default_options,
                          opts={'testsslsh_path': self.exe, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        h.sf.cveInfo = cve_info
        return h

    def run_tool(self, fake, event_type='INTERNET_NAME', data='www.example.com', **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_testsslsh.Popen', fake):
            h.run(event_type, data)
            return h

    def pairs(self, h):
        return [(e.eventType, e.data.split('\n')[0]) for e in h.emitted()]

    def test_handleEvent_vulnerable_host_reports_each_cve_once(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/vulnerable.json')})
        h = self.run_tool(fake)

        self.assertEqual([
            ('VULNERABILITY_CVE_MEDIUM', 'CVE-2011-1473'),
            ('VULNERABILITY_CVE_HIGH', 'CVE-2013-3587'),
            ('VULNERABILITY_GENERAL', 'fallback_SCSV (NOT supported)'),
            ('VULNERABILITY_CVE_HIGH', 'CVE-2016-2183'),
            ('VULNERABILITY_CVE_MEDIUM', 'CVE-2016-6329'),
            ('VULNERABILITY_CVE_MEDIUM', 'CVE-2011-3389'),
            ('VULNERABILITY_CVE_LOW', 'CVE-2013-0169'),
        ], self.pairs(h))
        self.assertIn('CVE-2013-3587\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2013-3587</SFURL>',
                      h.data('VULNERABILITY_CVE_HIGH'))
        for evt in h.emitted():
            self.assertEqual('INTERNET_NAME', evt.sourceEvent.eventType)

        args, kwargs = fake.calls[0]
        self.assertEqual([self.exe, '-U', '--warnings', 'batch', '--connect-timeout', '5', '--openssl-timeout', '5',
                          '--severity', 'LOW', '--jsonfile', fake.jsonfiles[0], 'www.example.com'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        self.assertFalse(os.path.exists(fake.jsonfiles[0]))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_ambiguous_results_exit_code_still_reports(self):
        # 3.x exits with 1+n after n ambiguous results; the report is complete.
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/vulnerable.json')}, returncode=3)
        h = self.run_tool(fake)

        self.assertEqual(7, len(h.emitted()))

    def test_handleEvent_severity_threshold_is_passed_to_tool(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/not_vulnerable.json')})
        self.run_tool(fake, mincve=' high ')

        args = fake.calls[0][0]
        self.assertEqual('HIGH', args[args.index('--severity') + 1])

    def test_handleEvent_invalid_severity_threshold_sets_errorState(self):
        fake = FakeTestssl({})
        h = self.run_tool(fake, mincve='INFO')

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_not_vulnerable_emits_nothing(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/not_vulnerable.json')})
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_connect_failure_emits_nothing(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/connect_failed.json')}, returncode=246,
                           stdout=b" Unable to open a socket to 93.184.215.14:443. \n")
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)
        self.assertFalse(os.path.exists(fake.jsonfiles[0]))

    def test_handleEvent_socket_warning_in_completed_scan_still_reports(self):
        # One test failing to connect does not end the scan; the report is complete.
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/vulnerable.json')}, returncode=1,
                           stdout=b" Unable to open a socket to 93.184.215.14:443. \n")
        h = self.run_tool(fake)

        self.assertEqual(7, len(h.emitted()))

    def test_handleEvent_fatal_error_emits_nothing(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/vulnerable.json')}, returncode=250)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(os.path.exists(fake.jsonfiles[0]))

    def test_handleEvent_truncated_report_emits_nothing(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/connect_failed.json')})
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_missing_report_emits_nothing(self):
        fake = FakeTestssl({'www.example.com': ''})
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_timeout_kills_tool_and_removes_report(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/vulnerable.json')}, timeout=True)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        fake.proc.kill.assert_called_once_with()
        self.assertFalse(os.path.exists(fake.jsonfiles[0]))

    def test_handleEvent_netblock_reports_vulnerable_ip_addresses(self):
        fake = FakeTestssl({
            '192.0.2.1': fixture_text('sfp_tool_testsslsh/vulnerable.json'),
            '192.0.2.2': fixture_text('sfp_tool_testsslsh/not_vulnerable.json'),
        })
        with self.harness() as h, mock.patch('modules.sfp_tool_testsslsh.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')
            # An address inside the scanned block is not tested again.
            h.run('IP_ADDRESS', '192.0.2.2')

        self.assertEqual(['192.0.2.1', '192.0.2.2'], [c[0][-1] for c in fake.calls])
        self.assertEqual(['192.0.2.1'], h.data('IP_ADDRESS'))
        ip_event = h.emitted('IP_ADDRESS')[0]
        self.assertEqual('NETBLOCK_OWNER', ip_event.sourceEvent.eventType)
        others = [e for e in h.emitted() if e.eventType != 'IP_ADDRESS']
        self.assertEqual(7, len(others))
        for evt in others:
            self.assertIs(ip_event, evt.sourceEvent)

    def test_handleEvent_netblock_larger_than_maximum_is_skipped(self):
        fake = FakeTestssl({})
        self.run_tool(fake, event_type='NETBLOCK_OWNER', data='192.0.2.0/23')

        self.assertEqual([], fake.calls)

    def test_handleEvent_netblock_scanning_disabled_is_skipped(self):
        fake = FakeTestssl({})
        h = self.run_tool(fake, event_type='NETBLOCK_OWNER', data='192.0.2.0/30', netblockscan=False)

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_own_events_are_ignored(self):
        fake = FakeTestssl({})
        with self.harness() as h, mock.patch('modules.sfp_tool_testsslsh.Popen', fake):
            evt = SpiderFootEvent('IP_ADDRESS', '192.0.2.1', 'sfp_tool_testsslsh', h.root)
            h.module.handleEvent(evt)

        self.assertEqual([], fake.calls)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakeTestssl({})
        h = self.run_tool(fake, testsslsh_path=os.path.join(self.tooldir, 'missing.sh'))

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_directory_path_appends_script_name(self):
        fake = FakeTestssl({'www.example.com': fixture_text('sfp_tool_testsslsh/not_vulnerable.json')})
        self.run_tool(fake, testsslsh_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0][0])

    def test_handleEvent_netblock_skips_hosts_already_scanned(self):
        fake = FakeTestssl({
            '192.0.2.1': fixture_text('sfp_tool_testsslsh/not_vulnerable.json'),
            '192.0.2.2': fixture_text('sfp_tool_testsslsh/not_vulnerable.json'),
        })
        with self.harness() as h, mock.patch('modules.sfp_tool_testsslsh.Popen', fake):
            h.run('IP_ADDRESS', '192.0.2.1')
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')
            # The same netblock reported again is not tested again.
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')

        self.assertEqual(['192.0.2.1', '192.0.2.2'], [c[0][-1] for c in fake.calls])
