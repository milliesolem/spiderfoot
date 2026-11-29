# Fixtures (test/unit/modules/fixtures/sfp_portscan_tcp/):
#   banners.json  the first recv(4096) after connecting, captured 2026-11-29 from github.com:22 (SSH),
#                 ftp.gnu.org:21 (FTP) and smtp.gmail.com:587 (SMTP)
#   ports.txt     a port list file for the '@file' form of the 'ports' option, with junk lines
# Connections go through a fake SpiderFoot.safeSocket; nothing touches the network.
import socket
import threading
import unittest
from unittest.mock import MagicMock

from modules.sfp_portscan_tcp import sfp_portscan_tcp
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_path

BANNERS = fixture_json('sfp_portscan_tcp/banners.json')


class FakeNetwork:
    """safeSocket stand-in: hosts map to {port: banner bytes, or None for a silent open port}."""

    def __init__(self, hosts):
        self.hosts = hosts
        self.connects = []
        self.lock = threading.Lock()

    def safeSocket(self, host, port, timeout):
        with self.lock:
            self.connects.append((host, port, timeout))
        ports = self.hosts.get(host, {})
        if port not in ports:
            raise ConnectionRefusedError(111, 'Connection refused')
        sock = MagicMock(name=f'{host}:{port}')
        if ports[port] is None:
            sock.recv.side_effect = socket.timeout('timed out')
        else:
            sock.recv.return_value = ports[port]
        return sock


class TestModulePortscanTcp(unittest.TestCase):

    def test_opts(self):
        module = sfp_portscan_tcp()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_portscan_tcp()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_portscan_tcp()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_portscan_tcp()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, hosts, **opts):
        options = dict(self.default_options, ports=['21', '22', '25', '80', '587'], randomize=False,
                       timeout=3, maxthreads=2)
        options.update(opts)
        h = ModuleHarness(sfp_portscan_tcp, self.default_options, opts=options, target_value='192.0.2.10',
                          target_type='IP_ADDRESS')
        net = FakeNetwork(hosts)
        h.sf.safeSocket = net.safeSocket
        return h, net

    def test_handleEvent_ip_reports_open_ports_and_banners(self):
        h, net = self.harness({'192.0.2.10': {
            22: BANNERS['ssh'].encode(),
            80: None,
            587: BANNERS['smtp'].encode(),
        }})
        with h:
            h.run('IP_ADDRESS', '192.0.2.10')

            self.assertEqual(['192.0.2.10:22', '192.0.2.10:80', '192.0.2.10:587'], h.data('TCP_PORT_OPEN'))
            self.assertEqual([BANNERS['ssh'], BANNERS['smtp']], h.data('TCP_PORT_OPEN_BANNER'))
            # Banners hang off the port they came from, ports off the IP
            banners = h.emitted('TCP_PORT_OPEN_BANNER')
            self.assertEqual(['192.0.2.10:22', '192.0.2.10:587'], [b.sourceEvent.data for b in banners])
            self.assertTrue(all(e.sourceEvent.eventType == 'IP_ADDRESS' for e in h.emitted('TCP_PORT_OPEN')))
            self.assertEqual(sorted(p for _, p, _ in net.connects), [21, 22, 25, 80, 587])
            self.assertTrue(all(t == 3 for _, _, t in net.connects))
            self.assertEqual([], h.requests)

    def test_handleEvent_all_ports_closed_emits_nothing(self):
        h, net = self.harness({})
        with h:
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.10'))
            self.assertEqual(5, len(net.connects))

    def test_handleEvent_ip_is_scanned_once(self):
        h, net = self.harness({'192.0.2.10': {21: BANNERS['ftp'].encode()}})
        with h:
            h.run('IP_ADDRESS', '192.0.2.10')
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertEqual(['192.0.2.10:21'], h.data('TCP_PORT_OPEN'))
            self.assertEqual(['220 GNU FTP server ready.\r\n'], h.data('TCP_PORT_OPEN_BANNER'))
            self.assertEqual(5, len(net.connects))

    def test_handleEvent_netblock_scans_every_host_and_skips_ones_already_scanned(self):
        h, net = self.harness({'192.0.2.2': {22: BANNERS['ssh'].encode()}}, ports=['22'], netblockscanmax=29)
        with h:
            h.run('IP_ADDRESS', '192.0.2.1')
            net.connects.clear()

            # Before the fix the first already-scanned IP ended the whole netblock scan
            h.run('NETBLOCK_OWNER', '192.0.2.0/29')

            # Network (.0) and broadcast (.7) addresses are left out
            self.assertEqual(['192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '192.0.2.6'],
                             sorted(host for host, _, _ in net.connects))
            self.assertEqual(['192.0.2.2:22'], h.data('TCP_PORT_OPEN'))
            self.assertEqual('NETBLOCK_OWNER', h.emitted('TCP_PORT_OPEN')[0].sourceEvent.eventType)

    def test_handleEvent_netblock_limits(self):
        h, net = self.harness({}, ports=['22'], netblockscanmax=24)
        with h:
            h.run('NETBLOCK_OWNER', '198.51.100.0/23')
            h.run('NETBLOCK_OWNER', 'not a netblock')
            self.assertEqual([], net.connects)

        h, net = self.harness({}, ports=['22'], netblockscan=False)
        with h:
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')
            self.assertEqual([], net.connects)

    def test_setup_port_list_does_not_grow_across_instances(self):
        # portlist used to be a class attribute that every setup() appended to
        for _ in range(3):
            h, net = self.harness({}, ports=['22', '80', '22'])
            with h:
                self.assertEqual([22, 80], h.module.portlist)

    def test_setup_port_list_from_file_skips_invalid_entries(self):
        h, net = self.harness({}, ports=['@' + str(fixture_path('sfp_portscan_tcp/ports.txt'))])
        with h:
            self.assertEqual([22, 80, 443], h.module.portlist)

    def test_setup_port_list_from_url(self):
        h, net = self.harness({})
        with h:
            loaded = []
            h.sf.optValueToData = lambda val: loaded.append(val) or '25\n110\n'
            h.module.setup(h.sf, dict(self.default_options, ports=['https://example.com/ports.txt'], randomize=False))
            self.assertEqual(['https://example.com/ports.txt'], loaded)
            self.assertEqual([25, 110], h.module.portlist)

    def test_handleEvent_empty_port_list_sets_errorState(self):
        h, net = self.harness({}, ports=['@/nonexistent/ports.txt'])
        with h:
            self.assertEqual([], h.module.portlist)
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertTrue(h.module.errorState)
            self.assertEqual([], net.connects)
