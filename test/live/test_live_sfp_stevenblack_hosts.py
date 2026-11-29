import datetime
import re
import unittest

from modules.sfp_stevenblack_hosts import sfp_stevenblack_hosts
from test.live.conftest import live_fetch


class TestLiveStevenblackHosts(unittest.TestCase):
    """The Steven Black unified hosts file, as parsed by sfp_stevenblack_hosts.

    Blocked hosts are "0.0.0.0 host" lines; the header states the file date
    and the number of unique domains, which the parser must reproduce.
    """

    def test_hosts_file_parses_to_stated_domain_count(self):
        res = live_fetch(sfp_stevenblack_hosts.url, timeout=60)
        self.assertEqual('200', res['code'])
        stated = int(re.search(r'^# Number of unique domains: ([\d,]+)', res['content'], re.M).group(1).replace(',', ''))
        hosts = sfp_stevenblack_hosts().parseBlocklist(res['content'])
        self.assertGreater(len(hosts), 50000)
        self.assertLess(abs(len(hosts) - stated), stated * 0.005)
        self.assertIn('doubleclick.net', hosts)

        date = re.search(r'^# Date: (\d+ \w+ \d{4})', res['content'], re.M).group(1)
        age = datetime.datetime.now() - datetime.datetime.strptime(date, '%d %B %Y')
        self.assertLess(age.days, 60)
