import csv
import io
import unittest

from test.live.conftest import live_fetch

LIST = 'https://raw.githubusercontent.com/growlfm/ipcat/main/datacenters.csv'


class TestLiveHosting(unittest.TestCase):
    """The maintained ipcat fork still serves datacenters.csv in the format sfp_hosting parses."""

    def test_datacenters_csv_shape(self):
        res = live_fetch(LIST)
        self.assertEqual('200', res['code'])
        rows = list(csv.reader(io.StringIO(res['content'])))
        self.assertGreater(len(rows), 1000)
        four = [r for r in rows if len(r) == 4]
        # Nearly every line is start,end,name,url with dotted-quad bounds.
        self.assertGreater(len(four) / len(rows), 0.99)
        start, end, name, url = four[0]
        self.assertEqual(4, len(start.split('.')))
        self.assertEqual(4, len(end.split('.')))
        self.assertTrue(url.startswith('http'))
        names = {r[2] for r in four}
        for provider in ('Amazon AWS', 'Google Cloud', 'Cloudflare Inc'):
            self.assertIn(provider, names)
