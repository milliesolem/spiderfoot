"""Live check for sfp_tool_dnstwist.

The module runs `dnstwist --format json --registered <domain>` (or
`python3 dnstwist.py ...`) and reads the "domain" key of each object in the
JSON list. dnstwist prints nothing when no permutation is registered. These
checks read dnstwist's current source on GitHub to catch changes to that
contract.
"""

import unittest

from test.live.conftest import live_fetch


class TestLiveToolDnstwist(unittest.TestCase):

    def test_cli_and_json_output(self):
        res = live_fetch('https://raw.githubusercontent.com/elceef/dnstwist/master/dnstwist.py')
        self.assertEqual('200', res['code'])
        src = res['content']

        self.assertIn("parser.add_argument('-f', '--format'", src)
        self.assertIn("parser.add_argument('-r', '--registered'", src)
        self.assertIn("self['domain'] = kwargs.pop('domain', '')", src)
        self.assertIn("fuzzer='*original'", src)
        self.assertIn('return json.dumps(self.domains', src)
        # Output only happens when there is something to print
        self.assertIn("if domains:\n\t\tif args.format == 'csv':", src)
