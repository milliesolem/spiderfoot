import json
import unittest

from test.live.conftest import live_fetch

SOURCE = 'https://raw.githubusercontent.com/s0md3v/wappalyzer-next/main/wappalyzer/'


class TestLiveToolWappalyzer(unittest.TestCase):
    """wappalyzer-next still takes the flags sfp_tool_wappalyzer passes and prints the JSON it parses."""

    def test_pypi_package_is_wappalyzer_next(self):
        res = live_fetch('https://pypi.org/pypi/wappalyzer/json')
        self.assertEqual('200', res['code'])
        info = json.loads(res['content'])['info']
        self.assertEqual('https://github.com/s0md3v/wappalyzer-next', info['project_urls']['Homepage'])

    def test_cli_flags(self):
        res = live_fetch(SOURCE + '__main__.py')
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn("parser.add_argument('-i'", src)
        self.assertIn("choices=('fast', 'balanced', 'full')", src)
        self.assertIn("parser.add_argument('-oJ'", src)
        self.assertIn("write_to_file(args.json_output_file, result, format='json')", src)

    def test_json_output(self):
        res = live_fetch(SOURCE + 'core/utils.py')
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn("json.dump(data, sys.stdout)", src)
        self.assertIn("this_tech['categories'], this_tech['groups'] = get_cats_and_groups(tech_name)", src)

    def test_category_names(self):
        res = live_fetch(SOURCE + 'data/categories.json')
        self.assertEqual('200', res['code'])
        categories = json.loads(res['content'])
        self.assertEqual('Operating systems', categories['28']['name'])
        self.assertEqual('Web servers', categories['22']['name'])

    def test_original_cli_is_discontinued(self):
        res = live_fetch('https://registry.npmjs.org/wappalyzer')
        self.assertEqual('200', res['code'])
        package = json.loads(res['content'])
        latest = package['dist-tags']['latest']
        self.assertIn('no longer supported', package['versions'][latest].get('deprecated', ''))
