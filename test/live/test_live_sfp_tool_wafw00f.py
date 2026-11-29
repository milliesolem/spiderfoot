import unittest

from test.live.conftest import live_fetch

SOURCE = 'https://raw.githubusercontent.com/EnableSecurity/wafw00f/master/wafw00f/'


class TestLiveToolWafw00f(unittest.TestCase):
    """WAFW00F still takes the flags sfp_tool_wafw00f passes and writes the JSON records it parses."""

    def test_cli_flags_and_json_records(self):
        res = live_fetch(SOURCE + 'main.py')
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn("parser.add_option('-a', '--findall'", src)
        self.assertIn("parser.add_option('-o', '--output'", src)
        self.assertIn("parser.add_option('-f', '--format'", src)
        self.assertIn("if options.output == '-':", src)
        self.assertIn("json.dump(results, sys.stdout, indent=2, sort_keys=True)", src)
        # buildResultRecord(): the "nothing found" record the module must skip
        self.assertIn("result['detected'] = False", src)
        self.assertIn("result['firewall'] = 'None'", src)
        self.assertIn("result['manufacturer'] = 'None'", src)
        self.assertIn("result['firewall'] = 'Generic'", src)

    def test_plugin_names_carry_manufacturer(self):
        # buildResultRecord() splits NAME on "(" into firewall and manufacturer
        res = live_fetch(SOURCE + 'plugins/cloudflare.py')
        self.assertEqual('200', res['code'])
        self.assertIn("NAME = 'Cloudflare (Cloudflare Inc.)'", res['content'])
