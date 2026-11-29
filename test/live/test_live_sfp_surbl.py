import html
import re
import unittest

from modules.sfp_surbl import sfp_surbl
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveSurbl(unittest.TestCase):
    """multi.surbl.org, as queried by sfp_surbl.query().

    The permanent test points test.surbl.org and 127.0.0.2 answer 127.0.0.254,
    a bitmask with every list set. The resolver must not be one SURBL blocks
    (Cloudflare's answers SERVFAIL).
    """

    def module(self):
        module = sfp_surbl()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_resolver_returns_test_point(self):
        self.assertTrue(self.module().checkResolver())

    def test_test_points_decode_to_every_list(self):
        module = self.module()
        for point in ['test.surbl.org', '127.0.0.2']:
            answers = [r for r in module.query(point) if r.startswith('127.')]
            self.assertEqual(['127.0.0.254'], answers)
            self.assertEqual(sorted(sfp_surbl.lists.values()), sorted(module.decode(answers[0])))

    def test_unlisted_domain_has_no_answer(self):
        self.assertEqual([], self.module().query('example.com'))

    def test_documented_bitmask_matches_module(self):
        res = live_fetch('https://www.surbl.org/lists')
        self.assertEqual('200', res['code'])
        text = re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', res['content'])))
        for bit, name in sfp_surbl.lists.items():
            self.assertIn(f"{bit} = listed on {name.split(' ')[0]}", text)
        self.assertIn('Blocked Result Code 127.0.0.1', text)
