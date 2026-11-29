# Fixtures (sfp_seon/), taken on 2026-11-29:
#   ip.json, email.json, phone.json - the response examples from SEON's API
#   reference (https://docs.seon.io/api-reference/ip-api, /email-api (v3) and
#   /phone-api (v2)), trimmed to the fields the module reads.
#   invalid_key.json - the HTTP 401 body api.seon.io returned to a live probe
#   with a bogus X-API-KEY.
import json

import unittest

from modules.sfp_seon import sfp_seon
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json

OPTS = {'api_key': 'k', '_useragent': 'SpiderFoot', '_fetchtimeout': 5}


class TestModuleSeon(unittest.TestCase):

    def test_opts(self):
        module = sfp_seon()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_seon()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_seon()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_seon()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_seon()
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

    def harness(self, opts=None, target='1.1.1.1', target_type='IP_ADDRESS'):
        return ModuleHarness(sfp_seon, self.default_options, opts={**OPTS, **(opts or {})},
                             target_value=target, target_type=target_type)

    def test_handleEvent_no_api_key_makes_no_request(self):
        with self.harness(opts={'api_key': ''}) as h:
            events = h.run('IP_ADDRESS', '1.1.1.1')
        self.assertEqual([], events)
        self.assertEqual([], h.requests)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_ip_address(self):
        with self.harness() as h:
            h.route(r'^https://api\.seon\.io/SeonRestService/ip-api/v1/1\.1\.1\.1$', json=fixture_json('sfp_seon/ip.json'), method='GET')
            events = h.run('IP_ADDRESS', '1.1.1.1')
        self.assertEqual([
            ('GEOINFO', 'Brisbane, Queensland, AU'),
            ('PHYSICAL_COORDINATES', '-27.48159, 153.0175'),
            ('TCP_PORT_OPEN', '1.1.1.1:8080'),
            ('TCP_PORT_OPEN', '1.1.1.1:80'),
        ], [(e.eventType, e.data) for e in events[:-1]])
        self.assertEqual('RAW_RIR_DATA', events[-1].eventType)
        self.assertEqual('1.1.1.1', json.loads(events[-1].data)['ip'])
        self.assertEqual('k', h.requests[0]['headers']['X-API-KEY'])

    def test_handleEvent_ip_address_flags_and_threshold(self):
        body = fixture_json('sfp_seon/ip.json')
        body['data'].update({'score': 90, 'tor': True, 'vpn': True, 'web_proxy': True, 'public_proxy': True,
                             'open_ports': [], 'country': None})
        with self.harness() as h:
            h.route(r'ip-api/v1/', json=body)
            events = h.run('IP_ADDRESS', '1.1.1.1')
        self.assertEqual([
            ('MALICIOUS_IPADDR', 'SEON [1.1.1.1]\n - FRAUD SCORE: 90'),
            ('TOR_EXIT_NODE', '1.1.1.1'),
            ('VPN_HOST', '1.1.1.1'),
            ('PROXY_HOST', '1.1.1.1'),
        ], [(e.eventType, e.data) for e in events[:-1]])
        self.assertEqual('RAW_RIR_DATA', events[-1].eventType)

    def test_handleEvent_email_v3(self):
        with self.harness(opts={'fraud_threshold': 10}, target='seon.io', target_type='INTERNET_NAME') as h:
            h.route(r'^https://api\.seon\.io/SeonRestService/email-api/v3$', json=fixture_json('sfp_seon/email.json'), method='POST')
            events = h.run('EMAILADDR', 'johndoe@seon.io')
        self.assertEqual([
            ('MALICIOUS_EMAILADDR', 'SEON [johndoe@seon.io]\n - FRAUD SCORE: 11.26'),
            ('EMAILADDR_DELIVERABLE', 'johndoe@seon.io'),
            ('EMAILADDR_COMPROMISED', 'johndoe@seon.io [Apollo]'),
            ('EMAILADDR_COMPROMISED', 'johndoe@seon.io [Canva]'),
        ], [(e.eventType, e.data) for e in events[:-1]])
        self.assertEqual('RAW_RIR_DATA', events[-1].eventType)
        request = h.requests[0]
        self.assertEqual({'email': 'johndoe@seon.io'}, json.loads(request['postData']))
        self.assertEqual('application/json', request['headers']['Content-Type'])

    def test_handleEvent_email_disposable_undeliverable(self):
        body = fixture_json('sfp_seon/email.json')
        body['data']['email_details']['deliverable'] = False
        body['data']['email_domain_details']['disposable'] = True
        del body['data']['breach_details']
        with self.harness(target='seon.io', target_type='INTERNET_NAME') as h:
            h.route(r'email-api/v3', json=body)
            events = h.run('EMAILADDR', 'johndoe@seon.io')
        self.assertEqual([
            ('EMAILADDR_UNDELIVERABLE', 'johndoe@seon.io'),
            ('EMAILADDR_DISPOSABLE', 'johndoe@seon.io'),
            ('RAW_RIR_DATA', json.dumps(body['data'])),
        ], [(e.eventType, e.data) for e in events])

    def test_handleEvent_phone_v2(self):
        with self.harness(opts={'fraud_threshold': 60}, target='spiderfoot.net', target_type='INTERNET_NAME') as h:
            h.route(r'^https://api\.seon\.io/SeonRestService/phone-api/v2$', json=fixture_json('sfp_seon/phone.json'), method='POST')
            events = h.run('PHONE_NUMBER', '+36 30 123 4567')
        self.assertEqual([
            ('MALICIOUS_PHONE_NUMBER', 'SEON [+36 30 123 4567]\n - FRAUD SCORE: 67.62'),
            ('PHONE_NUMBER_TYPE', 'MOBILE'),
            ('PROVIDER_TELCO', 'Verizon Ltd'),
        ], [(e.eventType, e.data) for e in events[:-1]])
        self.assertEqual('RAW_RIR_DATA', events[-1].eventType)
        self.assertEqual({'phone': '36301234567'}, json.loads(h.requests[0]['postData']))

    def test_handleEvent_regional_endpoint(self):
        with self.harness(opts={'api_endpoint': 'https://api.us-east-1-main.seon.io/'}) as h:
            h.route(r'^https://api\.us-east-1-main\.seon\.io/SeonRestService/ip-api/v1/1\.1\.1\.1$', json=fixture_json('sfp_seon/ip.json'))
            events = h.run('IP_ADDRESS', '1.1.1.1')
        self.assertIn('GEOINFO', [e.eventType for e in events])
        self.assertEqual([], h.unmatched)

    def test_handleEvent_endpoint_without_scheme_sets_errorState(self):
        with self.harness(opts={'api_endpoint': 'api.seon.io'}) as h:
            errors = []
            h.module.error = errors.append
            urls = []
            # SpiderFoot.fetchUrl returns None for a URL that is not http(s)
            h.sf.fetchUrl = lambda url, **kw: urls.append(url)
            events = h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '8.8.8.8')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(['api.seon.io/SeonRestService/ip-api/v1/1.1.1.1'], urls)
        self.assertIn('api.seon.io', errors[0])

    def test_handleEvent_invalid_key_sets_errorState(self):
        with self.harness() as h:
            h.route(r'api\.seon\.io', json=fixture_json('sfp_seon/invalid_key.json'), code=401)
            errors = []
            h.module.error = errors.append
            events = h.run('IP_ADDRESS', '1.1.1.1')
            h.run('IP_ADDRESS', '8.8.8.8')
        self.assertEqual([], events)
        self.assertTrue(h.module.errorState)
        self.assertEqual(1, len(h.requests))
        self.assertIn('invalid license key', errors[0])

    def test_handleEvent_failures_emit_nothing(self):
        cases = [
            ('server error', dict(text='', code=500)),
            ('rate limited', dict(text='', code=429)),
            ('malformed json', dict(text='<html>oops</html>')),
            ('empty data', dict(json={'success': True, 'error': {}, 'data': {}})),
            ('success false', dict(json={'success': False, 'error': {'code': '2001', 'message': 'bad input'}, 'data': {}})),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.harness() as h:
                    h.module.error = lambda *a, **kw: None
                    h.route(r'api\.seon\.io', **kwargs)
                    events = h.run('IP_ADDRESS', '1.1.1.1')
                self.assertEqual([], events)
                self.assertFalse(h.module.errorState)

    def test_handleEvent_skips_duplicates(self):
        with self.harness() as h:
            h.route(r'ip-api/v1/', json=fixture_json('sfp_seon/ip.json'))
            h.run('IP_ADDRESS', '1.1.1.1')
            events = h.run('IP_ADDRESS', '1.1.1.1')
        self.assertEqual([], events)
        self.assertEqual(1, len(h.requests))
