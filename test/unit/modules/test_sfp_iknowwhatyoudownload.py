# Fixtures (sfp_iknowwhatyoudownload/), taken on 2026-11-29:
#   peer.json - a /history/peer response built from the PeerResponse, Content
#   and Torrent schemas in https://api.antitor.com/swagger.json (the spec has
#   no example body), with documentation-range IP and placeholder titles.
#   api_key_unknown.json - the HTTP 403 body api.antitor.com returned to a live
#   probe of /history/peer/?ip=8.8.8.8&days=30&key=invalidkey.
import unittest

from modules.sfp_iknowwhatyoudownload import sfp_iknowwhatyoudownload
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {'api_key': 'k', '_fetchtimeout': 5, '_useragent': 'SpiderFoot'}
PEER = fixture_json('sfp_iknowwhatyoudownload/peer.json')
URL = r'^https://api\.antitor\.com/history/peer/\?ip=192\.0\.2\.10&days=30&key=k$'


class TestModuleIknowwhatyoudownload(unittest.TestCase):

    def test_opts(self):
        module = sfp_iknowwhatyoudownload()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_iknowwhatyoudownload()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_iknowwhatyoudownload()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_iknowwhatyoudownload()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_iknowwhatyoudownload()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, opts=None):
        return ModuleHarness(sfp_iknowwhatyoudownload, self.default_options, opts={**OPTS, **(opts or {})},
                             target_value='192.0.2.10', target_type='IP_ADDRESS')

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('IP_ADDRESS', '192.0.2.10')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_peer_history(self):
        with self.harness() as h:
            h.route(URL, json=PEER)
            events = h.run('IP_ADDRESS', '192.0.2.10')
        self.assertEqual([(
            'MALICIOUS_IPADDR',
            "<SFURL>https://iknowwhatyoudownload.com/en/peer/?ip=192.0.2.10</SFURL>\n"
            "Example.Movie.2026.1080p.WEB (2026-11-21T08:40:00.000Z)\n"
            "Example.Tool.v2.zip (Date unknown)",
        )], [(e.eventType, e.data) for e in events])
        self.assertEqual([], h.unmatched)

    def test_handleEvent_name_falls_back_to_content_name(self):
        body = dict(PEER, contents=[{'name': 'Example Movie', 'endDate': '2026-11-21T08:40:00.000Z',
                                     'torrent': {'infohash': '0123456789abcdef0123456789abcdef01234567'}}])
        with self.harness() as h:
            h.route(URL, json=body)
            events = h.run('IP_ADDRESS', '192.0.2.10')
        self.assertEqual([
            "<SFURL>https://iknowwhatyoudownload.com/en/peer/?ip=192.0.2.10</SFURL>\n"
            "Example Movie (2026-11-21T08:40:00.000Z)",
        ], [e.data for e in events])

    def test_handleEvent_no_downloads_emits_nothing(self):
        cases = [
            ('empty contents', dict(PEER, contents=[])),
            ('contents without torrents', dict(PEER, contents=[{'category': 'Movies', 'torrent': None}])),
            ('torrent is not an object', dict(PEER, contents=[{'name': 'Example', 'torrent': 'abc'}, 'junk'])),
            ('no contents key', {'ip': '192.0.2.10'}),
        ]
        for name, body in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.route(URL, json=body)
                    events = h.run('IP_ADDRESS', '192.0.2.10')
                self.assertEqual([], events)

    def test_handleEvent_unknown_key_sets_errorState(self):
        with self.harness() as h:
            errors = []
            h.module.error = errors.append
            h.route(r'api\.antitor\.com', json=fixture_json('sfp_iknowwhatyoudownload/api_key_unknown.json'), code=403)
            events = h.run('IP_ADDRESS', '192.0.2.10')
            h.run('IP_ADDRESS', '192.0.2.11')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('API key is unknown', errors[0])

    def test_handleEvent_invalid_days_sets_errorState(self):
        with self.harness(opts={'daysback': 365}) as h:
            errors = []
            h.module.error = errors.append
            h.route(r'api\.antitor\.com', json={'error': 'INVALID_DAYS', 'message': 'Days are invalid'}, code=400)
            events = h.run('IP_ADDRESS', '192.0.2.10')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertIn('(365)', errors[0])

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('server error', dict(text='', code=500)),
            ('bad request', dict(json={'error': 'BAD_IP', 'message': 'bad ip'}, code=400)),
            ('malformed json', dict(text='<html>oops</html>')),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'api\.antitor\.com', **kwargs)
                    events = h.run('IP_ADDRESS', '192.0.2.10')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)
