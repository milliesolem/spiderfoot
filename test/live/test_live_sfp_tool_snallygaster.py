import json
import unittest

from test.live.conftest import live_fetch

SOURCE = 'https://raw.githubusercontent.com/hannob/snallygaster/main/snallygaster'


class TestLiveToolSnallygaster(unittest.TestCase):
    """snallygaster still takes the flags sfp_tool_snallygaster passes and prints the JSON it parses."""

    def test_cli_flags_and_json_output(self):
        res = live_fetch(SOURCE)
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn('parser.add_argument("--nowww", action="store_true"', src)
        self.assertIn('parser.add_argument("-j", "--json", action="store_true"', src)
        # One {cause, url, misc} object per finding, printed as a single list at exit.
        self.assertIn('json_out.append({"cause": cause, "url": url, "misc": misc})', src)
        self.assertIn('print(json.dumps(json_out))', src)

    def test_pypi_package(self):
        res = live_fetch('https://pypi.org/pypi/snallygaster/json')
        self.assertEqual('200', res['code'])
        info = json.loads(res['content'])['info']
        self.assertEqual('https://github.com/hannob/snallygaster', info['project_urls']['Source'])
