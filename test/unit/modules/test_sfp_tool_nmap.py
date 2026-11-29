# Fixtures (test/unit/modules/fixtures/sfp_tool_nmap/), written 2026-11-29.
# nmap is not installed here and OS detection must not be pointed at third
# parties, so these are `nmap -O --osscan-limit` normal-output transcripts over
# RFC 5737 addresses, using the exact strings nmap master prints (output.cc:
# "Nmap scan report for %s" with Target::NameIP() "name (ip)" or a bare ip,
# "OS details: %s", "No exact OS matches for host ...", "Warning: OSScan results
# may be unreliable ..."; NmapOps.cc for the non-root fatal error):
#   single_host.txt     - one host with an exact OS match
#   netblock.txt        - a /24: a host skipped by --osscan-limit, a named and an
#                         unnamed host with OS details, and one with no exact match
#   no_exact_match.txt  - only guesses
#   unreliable.txt      - OS details printed next to the "unreliable" warning
#   not_root_stderr.txt - stderr of `nmap -O` without root
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_nmap import sfp_tool_nmap
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path


class FakeNmap:
    """Stand-in for Popen that records the command and prints canned output."""

    def __init__(self, stdout=b'', stderr=b'', returncode=0):
        self.calls = []
        self.stdout = stdout
        self.stderr = stderr
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.code
        return proc


class TestModuleToolNmap(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_nmap()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_nmap()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_nmap()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_nmap()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_nmap()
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
        self.exe = os.path.join(self.tooldir, 'nmap')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for nmap\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_nmap, self.default_options, opts={'nmappath': self.exe, **opts},
                             target_value='192.0.2.0/24', target_type='NETBLOCK_OWNER')

    def run_tool(self, fake, event_type, data, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_nmap.Popen', fake):
            h.run(event_type, data)
            return h

    def test_handleEvent_ip_address_os_details(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([[self.exe, '-O', '--osscan-limit', '192.0.2.10']], fake.calls)
        self.assertEqual(['Linux 4.15 - 5.19'], h.data('OPERATING_SYSTEM'))
        self.assertEqual({'OPERATING_SYSTEM'}, h.types())
        self.assertEqual('IP_ADDRESS', h.emitted()[0].sourceEvent.eventType)

    def test_handleEvent_netblock_reports_os_per_host(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/24')

        self.assertEqual([[self.exe, '-O', '--osscan-limit', '192.0.2.0/24']], fake.calls)
        # Hosts with and without reverse DNS; no exact match and no OS scan are skipped
        self.assertEqual(['192.0.2.10', '192.0.2.20'], h.data('IP_ADDRESS'))
        self.assertEqual(['Linux 4.15 - 5.19', 'Microsoft Windows 10 1709 - 21H2, Microsoft Windows 11 21H2'],
                         h.data('OPERATING_SYSTEM'))
        ips = h.emitted('IP_ADDRESS')
        oses = h.emitted('OPERATING_SYSTEM')
        self.assertTrue(all(e.sourceEvent.eventType == 'NETBLOCK_OWNER' for e in ips))
        self.assertEqual([ips[0], ips[1]], [e.sourceEvent for e in oses])

    def test_handleEvent_no_exact_match_emits_nothing(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/no_exact_match.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.30')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_unreliable_results_emit_nothing(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/unreliable.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.40')

        self.assertEqual([], h.emitted())

    def test_handleEvent_report_for_other_host_is_ignored(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.11')

        self.assertEqual([], h.emitted())

    def test_handleEvent_empty_output_emits_nothing(self):
        h = self.run_tool(FakeNmap(b''), 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_not_root_sets_errorState(self):
        fake = FakeNmap(b'', fixture_path('sfp_tool_nmap/not_root_stderr.txt').read_bytes(), returncode=1)
        with self.harness() as h, mock.patch('modules.sfp_tool_nmap.Popen', fake):
            h.run('IP_ADDRESS', '192.0.2.10')
            h.run('IP_ADDRESS', '192.0.2.11')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(fake.calls))
            self.assertEqual([], h.emitted())

    def test_handleEvent_other_failure_does_not_stop_module(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/single_host.txt').read_bytes(), b'Failed to resolve', returncode=1)
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_netblock_scanning_disabled(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/single_host.txt').read_bytes())
        with self.harness(netblockscan=False) as h, mock.patch('modules.sfp_tool_nmap.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/24')

            self.assertEqual([], fake.calls)
            self.assertEqual([], h.emitted())

            # The skipped netblock does not stop its own addresses being scanned
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertEqual([[self.exe, '-O', '--osscan-limit', '192.0.2.10']], fake.calls)
            self.assertEqual(['Linux 4.15 - 5.19'], h.data('OPERATING_SYSTEM'))

    def test_handleEvent_netblock_too_big_is_skipped(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.0.0/16')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_ip_inside_scanned_netblock_is_skipped(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/netblock.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_nmap.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/24')
            h.run('IP_ADDRESS', '192.0.2.10')

            self.assertEqual(1, len(fake.calls))

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeNmap()
        with self.harness() as h, mock.patch('modules.sfp_tool_nmap.Popen', fake):
            h.run('IP_ADDRESS', '192.0.2.10 -iL /etc/passwd')
            h.run('IP_ADDRESS', 'not-an-ip')
            # inet_aton() forms that sf.validIP() accepts but nmap reads as other hosts
            h.run('IP_ADDRESS', '127.1')
            h.run('IP_ADDRESS', '0x7f.0.0.1')
            # a netblock where an address is expected, and the other way round
            h.run('IP_ADDRESS', '192.0.2.0/24')
            h.run('NETBLOCK_OWNER', '192.0.2.10')
            h.run('NETBLOCK_OWNER', '10/8')
            h.run('NETBLOCK_OWNER', '192.0.2.0/024')

            self.assertEqual([], fake.calls)
            self.assertFalse(h.module.errorState)

    def test_strictIPv4(self):
        self.assertTrue(sfp_tool_nmap.strictIPv4('192.0.2.10'))
        self.assertTrue(sfp_tool_nmap.strictIPv4('192.0.2.0/24', netblock=True))
        self.assertTrue(sfp_tool_nmap.strictIPv4('0.0.0.0/0', netblock=True))
        for value in ['192.0.2.0/33', '192.0.2.0/', '192.0.2.0/-1', '192.0.2.0/24 -sS', None]:
            self.assertFalse(sfp_tool_nmap.strictIPv4(value, netblock=True), value)
        for value in ['192.0.2.256', '127.1', '10', ' 192.0.2.10', '2001:db8::1', '']:
            self.assertFalse(sfp_tool_nmap.strictIPv4(value), value)

    def test_handleEvent_tool_directory_path(self):
        fake = FakeNmap(fixture_path('sfp_tool_nmap/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10', nmappath=self.tooldir)

        self.assertEqual(self.exe, fake.calls[0][0])
        self.assertEqual(['Linux 4.15 - 5.19'], h.data('OPERATING_SYSTEM'))

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeNmap()
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10', nmappath=os.path.join(self.tooldir, 'bin', 'nmap'))

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)
