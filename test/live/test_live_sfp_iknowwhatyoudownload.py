import json
import unittest

from test.live.conftest import live_fetch, live_key


class TestLiveIknowwhatyoudownload(unittest.TestCase):
    """api.antitor.com Peer API (GET /history/peer/), as used by sfp_iknowwhatyoudownload.query().

    A bogus key gets HTTP 403 {"error": "API_KEY_UNKNOWN", ...}, the error
    the module treats as fatal; the swagger spec still documents the
    PeerResponse "contents"[].torrent.name / endDate fields it reads.
    """

    def test_peer_api_rejects_unknown_key(self):
        res = live_fetch('https://api.antitor.com/history/peer/?ip=8.8.8.8&days=30&key=invalidkey')
        self.assertEqual('403', res['code'])
        self.assertEqual('API_KEY_UNKNOWN', json.loads(res['content'])['error'])

    def test_peer_api_schema(self):
        res = live_fetch('https://api.antitor.com/swagger.json')
        self.assertEqual('200', res['code'])
        spec = json.loads(res['content'])
        params = {p['name'] for p in spec['paths']['/history/peer']['get']['parameters']}
        self.assertTrue({'ip', 'days', 'key'} <= params)
        defs = spec['definitions']
        self.assertIn('contents', defs['PeerResponse']['properties'])
        self.assertIn('endDate', defs['Content']['properties'])
        self.assertIn('name', defs['Torrent']['properties'])

    def test_peer_api_response_shape(self):
        key = live_key('IKNOWWHATYOUDOWNLOAD')
        res = live_fetch(f'https://api.antitor.com/history/peer/?ip=8.8.8.8&days=30&key={key}')
        self.assertEqual('200', res['code'])
        self.assertIn('ip', json.loads(res['content']))
