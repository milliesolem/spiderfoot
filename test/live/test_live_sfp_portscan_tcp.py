import unittest

from modules.sfp_portscan_tcp import sfp_portscan_tcp
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget

OPTS = {'_debug': False, '__logging': False, '_useragent': 'SpiderFoot', '_dnsserver': '', '_fetchtimeout': 20,
        '_socks1type': ''}


class TestLivePortscanTcp(unittest.TestCase):
    """sfp_portscan_tcp still connects and reads banners from real services."""

    def test_ssh_banner(self):
        sf = SpiderFoot(OPTS)
        ip = sf.resolveHost('github.com')[0]
        module = sfp_portscan_tcp()
        module.opts = dict(module.opts)
        module.setup(sf, dict(OPTS, ports=['22', '443'], timeout=10, randomize=False))
        module.setTarget(SpiderFootTarget(ip, 'IP_ADDRESS'))
        events = []
        module.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', ip, '', None)
        module.handleEvent(SpiderFootEvent('IP_ADDRESS', ip, 'sfp_test', root))

        self.assertEqual([f'{ip}:22', f'{ip}:443'], [e.data for e in events if e.eventType == 'TCP_PORT_OPEN'])
        banners = [e.data for e in events if e.eventType == 'TCP_PORT_OPEN_BANNER']
        self.assertEqual(1, len(banners))
        self.assertTrue(banners[0].startswith('SSH-2.0-'))
