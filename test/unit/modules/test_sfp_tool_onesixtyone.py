# Fixtures (test/unit/modules/fixtures/sfp_tool_onesixtyone/), written 2026-11-29.
# onesixtyone is not installed here and SNMP must not be probed on third
# parties, so these are transcripts of `onesixtyone -c <file> <host>` built from
# onesixtyone 0.3.4 (github.com/trailofbits/onesixtyone, onesixtyone.c):
# "Scanning %d hosts, %d communities", replies logged as "<ip> [<community>]
# <sysDescr>" with control characters printed as spaces, the README's sample
# devices, and the lines receive_snmp() prints for an ICMP port unreachable
# (followed by a decode error). Addresses are RFC 5737:
#   single_host.txt - one host answering two communities
#   netblock.txt    - a /24 with three answering hosts, one ICMP unreachable and
#                     one reply from outside the netblock
#   no_reply.txt    - nothing answered
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_onesixtyone import sfp_tool_onesixtyone
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path

LINUX = "Linux edge-rtr 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64"


class FakeOnesixtyone:
    """Stand-in for Popen that records the command and prints canned output."""

    def __init__(self, stdout=b'', returncode=0):
        self.calls = []
        self.communities = []
        self.stdout = stdout
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        with open(args[2]) as f:
            self.communities.append(f.read().splitlines())
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, b'')
        proc.returncode = self.code
        return proc


class TestModuleToolOnesixtyone(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_onesixtyone()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_onesixtyone()
        module.setup(sf, dict())

        # setup() writes the default communities, finish() removes the file
        with open(module.communitiesFile) as f:
            communities = f.read().splitlines()
        self.assertEqual(module.opts['communities'].split(','), communities)
        module.finish()
        self.assertFalse(os.path.exists(module.communitiesFile))

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_onesixtyone()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_onesixtyone()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_onesixtyone()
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
        module.finish()

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.exe = os.path.join(self.tooldir, 'onesixtyone')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for onesixtyone\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_onesixtyone, self.default_options,
                             opts={'onesixtyone_path': self.exe, **opts},
                             target_value='192.0.2.0/24', target_type='NETBLOCK_OWNER')

    def run_tool(self, fake, event_type, data, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_onesixtyone.Popen', fake):
            h.run(event_type, data)
            h.module.finish()
            return h

    def test_handleEvent_ip_address_snmp_replies(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.161', communities='public, private,')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([self.exe, '-c'], fake.calls[0][:2])
        self.assertEqual('192.0.2.161', fake.calls[0][3])
        self.assertEqual([['public', 'private']], fake.communities)

        # One open port, one info event per community that answered
        self.assertEqual(['192.0.2.161:161'], h.data('UDP_PORT_OPEN'))
        self.assertEqual([f"192.0.2.161 [public] {LINUX}", f"192.0.2.161 [private] {LINUX}"],
                         h.data('UDP_PORT_OPEN_INFO'))
        self.assertEqual({'UDP_PORT_OPEN', 'UDP_PORT_OPEN_INFO'}, h.types())
        port = h.emitted('UDP_PORT_OPEN')[0]
        self.assertEqual('IP_ADDRESS', port.sourceEvent.eventType)
        self.assertTrue(all(e.sourceEvent is port for e in h.emitted('UDP_PORT_OPEN_INFO')))
        # The communities file is removed when the module finishes
        self.assertFalse(os.path.exists(fake.calls[0][2]))

    def test_handleEvent_netblock_scanned_in_one_run(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/24')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual('192.0.2.0/24', fake.calls[0][3])
        # ICMP unreachable and the reply from outside the netblock are not open ports
        self.assertEqual(['192.0.2.1', '192.0.2.40', '192.0.2.50'], h.data('IP_ADDRESS'))
        self.assertEqual(['192.0.2.1:161', '192.0.2.40:161', '192.0.2.50:161'], h.data('UDP_PORT_OPEN'))
        infos = h.data('UDP_PORT_OPEN_INFO')
        self.assertEqual(3, len(infos))
        self.assertTrue(infos[0].startswith('192.0.2.1 [public] Cisco IOS Software, C2960 Software'))
        self.assertTrue(infos[0].endswith('Compiled Sat 19-Aug-17 09:34 by prod_rel_team'))
        self.assertEqual('192.0.2.40 [public] HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,'
                         'EEPROM JSI24090012,CIDATE 08/03/2023', infos[1])
        self.assertEqual('192.0.2.50 [private] Host responded with error NO SUCH NAME', infos[2])
        for e in h.emitted('IP_ADDRESS'):
            self.assertEqual('NETBLOCK_OWNER', e.sourceEvent.eventType)
        for e in h.emitted('UDP_PORT_OPEN'):
            self.assertEqual(e.data.split(':')[0], e.sourceEvent.data)

    def test_handleEvent_no_reply_emits_nothing(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/no_reply.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.161')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_icmp_unreachable_is_not_an_open_port(self):
        fake = FakeOnesixtyone(b'Scanning 1 hosts, 49 communities\n192.0.2.25 ICMP unreach received\n'
                               b'192.0.2.25 Unable to decode SNMP packet: buffer overflow\n')
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.25')

        self.assertEqual([], h.emitted())

    def test_handleEvent_nonzero_exit_emits_nothing(self):
        fake = FakeOnesixtyone(b'Malformed IP address: 192.0.2.161\n', returncode=1)
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.161')

        self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_scanning_disabled(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/single_host.txt').read_bytes())
        with self.harness(netblockscan=False) as h, mock.patch('modules.sfp_tool_onesixtyone.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/24')

            self.assertEqual([], fake.calls)
            self.assertEqual([], h.emitted())

            # The skipped netblock does not stop its own addresses being scanned
            h.run('IP_ADDRESS', '192.0.2.161')
            h.module.finish()
            self.assertEqual(['192.0.2.161'], [c[3] for c in fake.calls])
            self.assertEqual(['192.0.2.161:161'], h.data('UDP_PORT_OPEN'))

    def test_handleEvent_netblock_too_big_is_skipped(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/netblock.txt').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.0.0/16')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_ip_inside_scanned_netblock_is_skipped(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/netblock.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_onesixtyone.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/24')
            h.run('IP_ADDRESS', '192.0.2.40')
            h.module.finish()

            self.assertEqual(1, len(fake.calls))

    def test_handleEvent_ipv6_is_skipped(self):
        fake = FakeOnesixtyone()
        h = self.run_tool(fake, 'IP_ADDRESS', '2001:db8::1')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/single_host.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_onesixtyone.Popen', fake):
            # inet_aton() forms: IPNetwork() reads "127.1" as 127.1.0.0, onesixtyone as 127.0.0.1
            h.run('IP_ADDRESS', '127.1')
            h.run('IP_ADDRESS', 'host.example.net')
            h.run('IP_ADDRESS', '192.0.2.0/24')
            h.run('NETBLOCK_OWNER', '10/8')
            h.run('NETBLOCK_OWNER', '192.0.2.161')
            h.module.finish()

            self.assertEqual([], fake.calls)
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)

    def test_handleEvent_events_from_itself_are_ignored(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/single_host.txt').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_onesixtyone.Popen', fake):
            h.module.handleEvent(SpiderFootEvent('IP_ADDRESS', '192.0.2.161', 'sfp_tool_onesixtyone', h.root))
            h.module.finish()

            self.assertEqual([], fake.calls)

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeOnesixtyone()
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.161', onesixtyone_path=self.tooldir + '/bin/')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_tool_directory_path(self):
        fake = FakeOnesixtyone(fixture_path('sfp_tool_onesixtyone/single_host.txt').read_bytes())
        h = self.run_tool(fake, 'IP_ADDRESS', '192.0.2.161', onesixtyone_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0])
        self.assertEqual(['192.0.2.161:161'], h.data('UDP_PORT_OPEN'))
