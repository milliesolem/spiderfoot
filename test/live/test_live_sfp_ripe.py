import json
import unittest

from test.live.conftest import live_fetch

STAT = 'https://stat.ripe.net/data'


def data_call(name, resource):
    url = f'{STAT}/{name}/data.json?resource={resource}&sourceapp=spiderfoot'
    res = live_fetch(url)
    if res['content'] is None:
        raise AssertionError(f"no reply from {url} (HTTP {res['code']})")
    return res, json.loads(res['content'])


class TestLiveRipe(unittest.TestCase):
    """RIPEstat still serves the data calls and fields sfp_ripe parses."""

    def test_network_info_shape(self):
        res, j = data_call('network-info', '193.0.6.139')
        self.assertEqual('200', res['code'])
        self.assertEqual('ok', j['status'])
        self.assertEqual('193.0.0.0/21', j['data']['prefix'])
        self.assertIn('3333', j['data']['asns'])

    def test_unrouted_ip_has_empty_prefix(self):
        res, j = data_call('network-info', '192.0.2.1')
        self.assertEqual('200', res['code'])
        self.assertFalse(j['data']['prefix'])

    def test_whois_prefix_shape(self):
        res, j = data_call('whois', '193.0.0.0/21')
        self.assertEqual('200', res['code'])
        data = j['data']
        self.assertIsInstance(data['records'], list)
        self.assertIsInstance(data['irr_records'], list)
        origins = [r['value'] for rec in data['irr_records'] for r in rec if r['key'] == 'origin']
        self.assertIn('3333', origins)
        keys = {r['key'] for rec in data['records'] for r in rec}
        self.assertTrue({'inetnum', 'descr', 'org', 'mnt-by'} <= keys)

    def test_whois_aut_num_shape(self):
        res, j = data_call('whois', '3333')
        self.assertEqual('200', res['code'])
        keys = {r['key'] for rec in j['data']['records'] for r in rec}
        self.assertIn('as-name', keys)

    def test_announced_prefixes_shape(self):
        res, j = data_call('announced-prefixes', 'AS3333')
        self.assertEqual('200', res['code'])
        prefixes = [p['prefix'] for p in j['data']['prefixes']]
        self.assertIn('193.0.0.0/21', prefixes)

    def test_invalid_resource_is_error_status(self):
        res, j = data_call('network-info', 'notanip')
        self.assertEqual('400', res['code'])
        self.assertEqual('error', j['status'])
