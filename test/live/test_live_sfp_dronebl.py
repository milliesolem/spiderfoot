import unittest

from modules.sfp_dronebl import sfp_dronebl
from sflib import SpiderFoot
from test.live.conftest import live_fetch


class TestLiveDronebl(unittest.TestCase):
    """dnsbl.dronebl.org, as queried by sfp_dronebl.queryAddr().

    The 127.0.0.2 test point answers 127.0.0.1 ("Testing class"); every
    answer must be a class the module knows, see https://dronebl.org/classes.
    """

    def module(self):
        module = sfp_dronebl()
        module.setup(SpiderFoot({'_debug': False, '__logging': False}), dict())
        return module

    def test_test_point_answers_known_class(self):
        res = self.module().queryAddr('127.0.0.2')
        answers = [r for r in res if not r.endswith('.dnsbl.dronebl.org')]
        self.assertIn('127.0.0.1', answers)
        for answer in answers:
            self.assertIn(answer, sfp_dronebl.checks)

    def test_unlisted_address_has_no_answer(self):
        self.assertEqual([], self.module().queryAddr('127.0.0.1'))

    def test_every_published_class_is_known(self):
        res = live_fetch('https://dronebl.org/classes?format=txt')
        self.assertEqual('200', res['code'])
        ids = [line.split('\t')[0] for line in res['content'].splitlines() if line.strip()]
        self.assertIn('19', ids)
        for class_id in ids:
            self.assertIn(f'127.0.0.{class_id}', sfp_dronebl.checks)
