"""Live check for sfp_tool_nmap.

The module runs `nmap -O --osscan-limit <ip|cidr>` and parses normal output
per "Nmap scan report for <ip>" / "... for <name> (<ip>)" block, taking the
"OS details: " line unless the block says there is no exact or reliable match.
These checks read nmap's current source on GitHub to catch changes to those
strings.
"""

import unittest

from test.live.conftest import live_fetch

RAW = 'https://raw.githubusercontent.com/nmap/nmap/master/'


class TestLiveToolNmap(unittest.TestCase):

    def source(self, path):
        res = live_fetch(RAW + path, timeout=30)
        self.assertEqual('200', res['code'], path)
        return res['content']

    def test_report_and_os_lines(self):
        src = self.source('output.cc')
        self.assertIn('"Nmap scan report for %s\\n"', src)
        self.assertIn('"OS details: %s"', src)
        self.assertIn('"No exact OS matches for host', src)
        self.assertIn('OSScan results may be unreliable', src)
        self.assertIn('"OS detection performed.', src)

    def test_host_name_and_ip_layout(self):
        src = self.source('Target.cc')
        self.assertIn('Snprintf(buf, buflen, "%s (%s)", hostname, targetipstring);', src)

    def test_non_root_os_scan_error(self):
        src = self.source('NmapOps.cc')
        self.assertIn('fatal("TCP/IP fingerprinting (for OS scan) requires %s", privreq);', src)
        self.assertIn('const char *privreq = "root privileges.";', src)
