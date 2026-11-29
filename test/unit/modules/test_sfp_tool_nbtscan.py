# Fixtures (test/unit/modules/fixtures/sfp_tool_nbtscan/), written 2026-11-29.
# nbtscan is not installed here and NetBIOS is not reachable from the internet,
# so the files are produced with the exact printf() formats of nbtscan 1.7.2
# (github.com/resurrecting-open-source-projects/nbtscan, src/nbtscan.c: main()
# and v_print_hostinfo()) over RFC 5737 addresses:
#   single_host.txt - `nbtscan -v 192.0.2.10`: one Windows host with an adapter address
#   netblock.txt    - `nbtscan -v 192.0.2.0/24`: that host, a Samba host (zero MAC)
#                     and a truncated reply without an adapter address
#   no_reply.txt    - nothing answered
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_nbtscan import sfp_tool_nbtscan
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path

WS01_TABLE = (
    "NetBIOS Name Table for Host 192.0.2.10:\n"
    "Name             Service          Type\n"
    "----------------------------------------\n"
    "WS01             <00>             UNIQUE\n"
    "WORKGROUP        <00>              GROUP\n"
    "WS01             <20>             UNIQUE\n"
    "WORKGROUP        <1e>              GROUP\n"
    "Adapter address: 00:15:5d:01:02:03\n"
)


class FakeNbtscan:
    """Stand-in for Popen that records the command and prints canned output."""

    def __init__(self, stdout=b'', returncode=0):
        self.calls = []
        self.stdout = stdout
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, b'')
        proc.returncode = self.code
        return proc


class TestModuleToolNbtscan(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_nbtscan()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_nbtscan()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_nbtscan()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_nbtscan()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_nbtscan()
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
        self.exe = os.path.join(self.tooldir, 'nbtscan')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for nbtscan\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_nbtscan, self.default_options, opts={'nbtscan_path': self.exe, **opts},
                             target_value='192.0.2.0/24', target_type='NETBLOCK_OWNER')

    def run_tool(self, fake, event_type, data, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_nbtscan.Popen', fake):
            h.run(event_type, data)
            return h

    def test_handleEvent_ip_address_name_table(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([[self.exe, '-v', '192.0.2.10']], fake.calls)
        self.assertEqual(['UDP_PORT_OPEN', 'UDP_PORT_OPEN_INFO'], [e.eventType for e in h.emitted()])
        self.assertEqual(['192.0.2.10:137'], h.data('UDP_PORT_OPEN'))
        self.assertEqual([WS01_TABLE], h.data('UDP_PORT_OPEN_INFO'))
        port, info = h.emitted()
        self.assertEqual('IP_ADDRESS', port.sourceEvent.eventType)
        self.assertIs(port, info.sourceEvent)

    def test_handleEvent_netblock_reports_each_host(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/24')

        self.assertEqual([[self.exe, '-v', '192.0.2.0/24']], fake.calls)
        self.assertEqual(['192.0.2.10', '192.0.2.20', '192.0.2.30'], h.data('IP_ADDRESS'))
        self.assertEqual(['192.0.2.10:137', '192.0.2.20:137', '192.0.2.30:137'], h.data('UDP_PORT_OPEN'))
        infos = h.data('UDP_PORT_OPEN_INFO')
        self.assertEqual(WS01_TABLE, infos[0])
        self.assertTrue(infos[1].startswith("NetBIOS Name Table for Host 192.0.2.20:\n"))
        self.assertTrue(infos[1].endswith("Adapter address: 00:00:00:00:00:00\n"))
        self.assertNotIn("192.0.2.30", infos[1])
        # A reply without an adapter address still ends its own table
        self.assertEqual(
            "NetBIOS Name Table for Host 192.0.2.30:\n"
            "Incomplete packet, 155 bytes long.\n"
            "Name             Service          Type\n"
            "----------------------------------------\n"
            "PRINTER7         <00>             UNIQUE\n",
            infos[2])
        for e in h.emitted('IP_ADDRESS'):
            self.assertEqual('NETBLOCK_OWNER', e.sourceEvent.eventType)
        for e in h.emitted('UDP_PORT_OPEN'):
            self.assertEqual('IP_ADDRESS', e.sourceEvent.eventType)
            self.assertEqual(e.data.split(':')[0], e.sourceEvent.data)

    def test_handleEvent_no_reply_emits_nothing(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/no_reply.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.99')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_empty_output_emits_nothing(self):
        h = self.run_tool(FakeNbtscan(b''), 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([], h.emitted())

    def test_handleEvent_nonzero_exit_emits_nothing(self):
        fake = FakeNbtscan(b'Error: 192.0.2.300 is not an IP address or address range.\n', returncode=2)
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10')

        self.assertEqual([], h.emitted())

    def test_handleEvent_reply_from_other_host_is_ignored(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.11')

        self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_too_big_is_skipped(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.0.0/16')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_scanning_disabled(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/24', netblockscan=False)

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_ip_inside_scanned_netblock_is_skipped(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/netblock.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_nbtscan.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/24')
            h.run('IP_ADDRESS', '192.0.2.10')

            self.assertEqual(1, len(fake.calls))

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/single_host.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_nbtscan.Popen', fake):
            # Not an address: used to raise AddrFormatError in the dedupe loop
            h.run('IP_ADDRESS', 'host.example.net')
            # inet_aton() forms nbtscan would read as other addresses
            h.run('IP_ADDRESS', '127.1')
            h.run('IP_ADDRESS', '192.0.2.0/24')
            h.run('NETBLOCK_OWNER', '10/8')
            h.run('NETBLOCK_OWNER', '192.0.2.10')

            self.assertEqual([], fake.calls)
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
            # Later valid input is still scanned
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertEqual([[self.exe, '-v', '192.0.2.10']], fake.calls)

    def test_handleEvent_events_from_itself_are_ignored(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/single_host.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_nbtscan.Popen', fake):
            h.module.handleEvent(SpiderFootEvent('IP_ADDRESS', '192.0.2.10', 'sfp_tool_nbtscan', h.root))

            self.assertEqual([], fake.calls)

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeNbtscan()
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10', nbtscan_path=os.path.join(self.tooldir, 'missing'))

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_tool_directory_path(self):
        fake = FakeNbtscan(fixture_path('sfp_tool_nbtscan/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.10', nbtscan_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0])
        self.assertEqual(['192.0.2.10:137'], h.data('UDP_PORT_OPEN'))
