"""Live check for sfp_tool_nbtscan.

The module runs `nbtscan -v <ip|cidr>` and splits the output on
"NetBIOS Name Table for Host <ip>:" headers; each table ends at the next
header (usually after "Adapter address: ..."). These checks read the
maintained nbtscan source (the one Debian, Ubuntu and Kali package) on GitHub
to catch changes to that format.
"""

import unittest

from test.live.conftest import live_fetch

RAW = 'https://raw.githubusercontent.com/resurrecting-open-source-projects/nbtscan/master/'


class TestLiveToolNbtscan(unittest.TestCase):

    def test_verbose_name_table_format(self):
        res = live_fetch(RAW + 'src/nbtscan.c')
        self.assertEqual('200', res['code'])
        src = res['content']

        self.assertIn('"\\nNetBIOS Name Table for Host %s:\\n\\n"', src)
        self.assertIn('"\\nAdapter address: "', src)
        self.assertIn('"%-17s%-17s%-17s\\n", "Name", "Service", "Type"', src)

    def test_verbose_flag(self):
        res = live_fetch(RAW + 'man/nbtscan.txt')
        self.assertEqual('200', res['code'])
        self.assertIn('-v                Verbose output.', res['content'])
