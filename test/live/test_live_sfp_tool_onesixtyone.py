"""Live check for sfp_tool_onesixtyone.

The module runs `onesixtyone -c <communities file> <ip|ip/mask>` and treats
each "<ip> [<community>] <sysDescr>" line as an open SNMP service; lines such
as "<ip> ICMP unreach received" are not. These checks read onesixtyone's
current source on GitHub to catch changes to that contract.
"""

import unittest

from test.live.conftest import live_fetch


class TestLiveToolOnesixtyone(unittest.TestCase):

    def test_cli_and_reply_format(self):
        res = live_fetch('https://raw.githubusercontent.com/trailofbits/onesixtyone/master/onesixtyone.c')
        self.assertEqual('200', res['code'])
        src = res['content']

        self.assertIn('-c <communityfile> file with community names to try', src)
        self.assertIn('host is either an IPv4 address or an IPv4 address and a netmask', src)
        self.assertIn('logr("%s ", inet_ntoa(remote_addr->sin_addr));', src)
        self.assertIn('logr("[");', src)
        self.assertIn('logr("] ");', src)
        self.assertIn('"%s ICMP unreach received\\n"', src)
