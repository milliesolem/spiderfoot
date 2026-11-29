# Fixtures (sfp_hackertarget/), captured 2026-11-29 from the keyless API:
#   reverseiplookup_8_8_8_8.txt   - first 8 lines of https://api.hackertarget.com/reverseiplookup/?q=8.8.8.8
#   zonetransfer_zonetransfer_me.txt - full reply of https://api.hackertarget.com/zonetransfer/?q=zonetransfer.me
#                                      (the AXFR is listed once per name server)
#   httpheaders_1_1_1_1.txt       - full reply of https://api.hackertarget.com/httpheaders/?q=1.1.1.1
#                                   (two redirects, then the final response)
#   "error check your search parameter" is the real 200 reply for 192.0.2.1, and "Error invalid key"
#   the real 200 reply with a wrong X-API-Key. The quota message is
#   the one theHarvester and others match on ("API count exceeded").
import json
import unittest
from unittest import mock


from modules.sfp_hackertarget import sfp_hackertarget
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TLDS = ['// ===BEGIN ICANN DOMAINS===', 'com', 'net', 'org', 'me', 'ninja', '// ===END ICANN DOMAINS===']

REVERSE = r'^https://api\.hackertarget\.com/reverseiplookup/\?q='
ZONE = r'^https://api\.hackertarget\.com/zonetransfer/\?q='
HEADERS = r'^https://api\.hackertarget\.com/httpheaders/\?q='


class TestModuleHackertarget(unittest.TestCase):

    def setUp(self):
        # query() spaces requests to stay under 2 req/s; keep the offline tests fast.
        patcher = mock.patch('modules.sfp_hackertarget.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def test_opts(self):
        module = sfp_hackertarget()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_hackertarget()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_hackertarget()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_hackertarget()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, target='spiderfoot.net', **opts):
        return ModuleHarness(sfp_hackertarget, self.default_options,
                             opts={**self.default_options, '_internettlds': TLDS, **opts},
                             target_value=target, target_type='INTERNET_NAME')

    def test_handleEvent_reverse_ip_should_emit_verified_cohosts(self):
        with self.harness() as h:
            h.route(REVERSE + r'8\.8\.8\.8$', text=fixture_text('sfp_hackertarget/reverseiplookup_8_8_8_8.txt'))
            h.dns_answer('A', '0.magas.services', ['8.8.8.8'])
            h.dns_answer('A', '000625.com', ['8.8.4.4', '8.8.8.8'])
            h.dns_answer('A', '001.fangji123.xyz', ['203.0.113.7'])
            h.run('IP_ADDRESS', '8.8.8.8')

            self.assertEqual(['0.magas.services', '000625.com'], h.data('CO_HOSTED_SITE'))
            self.assertEqual({'CO_HOSTED_SITE'}, h.types())
            # HTTP headers are off by default, and no key means no key header.
            self.assertEqual(1, len(h.requests))
            self.assertNotIn('X-API-Key', h.requests[0]['headers'])

    def test_handleEvent_reverse_ip_without_verification(self):
        with self.harness(verify=False, maxcohost=3) as h:
            h.route(REVERSE, text=fixture_text('sfp_hackertarget/reverseiplookup_8_8_8_8.txt'))
            h.run('IP_ADDRESS', '8.8.8.8')
            self.assertEqual(['0.0.d.5.9.6.0.7.4.0.1.0.0.2.ip6.arpa', '0.d.5.9.6.0.7.4.0.1.0.0.2.ip6.arpa',
                              '0.magas.services'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_hosts_on_target_domain_are_not_cohosts(self):
        with self.harness(verify=False) as h:
            h.route(REVERSE, text='spiderfoot.net\nwww.spiderfoot.net\nexample.org\n')
            h.run('IP_ADDRESS', '192.0.2.10')
            self.assertEqual(['example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_http_headers_of_final_response(self):
        with self.harness(verify=False, http_headers=True) as h:
            h.route(REVERSE + r'1\.1\.1\.1$', text='No DNS A records found for 1.1.1.1')
            h.route(REVERSE + r'1\.0\.0\.1$', text='one.one.one.one')
            h.route(HEADERS, text=fixture_text('sfp_hackertarget/httpheaders_1_1_1_1.txt'))
            # Without co-hosts the IP is skipped entirely, headers included.
            h.run('IP_ADDRESS', '1.1.1.1')
            self.assertEqual([], h.data('WEBSERVER_HTTPHEADERS'))

            h.run('IP_ADDRESS', '1.0.0.1')
            headers = h.emitted('WEBSERVER_HTTPHEADERS')
            self.assertEqual(1, len(headers))
            parsed = json.loads(headers[0].data)
            self.assertEqual('a61faf14dde27f60-IAD', parsed['cf-ray'])
            self.assertEqual('text/html; charset=utf-8', parsed['content-type'])
            self.assertEqual('DENY', parsed['x-frame-options'])
            # Headers of the two redirects in front of it are not merged in.
            self.assertNotIn('location', parsed)
            self.assertEqual('1.0.0.1', headers[0].actualSource)

    def test_handleEvent_zone_transfer_should_emit_records_once(self):
        with self.harness(target='zonetransfer.me', verify=False) as h:
            h.route(ZONE + r'zonetransfer\.me$', text=fixture_text('sfp_hackertarget/zonetransfer_zonetransfer_me.txt'))
            h.run('DOMAIN_NAME_PARENT', 'zonetransfer.me')

            records = h.data('RAW_DNS_RECORDS')
            self.assertEqual(1, len(records))
            self.assertEqual(52, len(records[0].splitlines()))
            self.assertNotIn(';', records[0][:1])
            self.assertEqual([
                'zonetransfer.me', 'asfdbauthdns.zonetransfer.me', 'asfdbbox.zonetransfer.me',
                'asfdbvolume.zonetransfer.me', 'canberra-office.zonetransfer.me', 'dc-office.zonetransfer.me',
                'deadbeef.zonetransfer.me', 'email.zonetransfer.me', 'home.zonetransfer.me',
                'intns1.zonetransfer.me', 'intns2.zonetransfer.me', 'office.zonetransfer.me',
                'ipv6actnow.org.zonetransfer.me', 'owa.zonetransfer.me', 'staging.zonetransfer.me',
                'alltcpportsopen.firewall.test.zonetransfer.me', 'testing.zonetransfer.me',
                'vpn.zonetransfer.me', 'www.zonetransfer.me',
            ], h.data('INTERNET_NAME'))
            self.assertEqual(['zonetransfer.me'], h.data('DOMAIN_NAME'))
            self.assertEqual([], h.data('AFFILIATE_INTERNET_NAME'))

            # The same parent domain is not transferred twice.
            h.run('DOMAIN_NAME_PARENT', 'zonetransfer.me')
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_failed_zone_transfer_should_emit_nothing(self):
        failed = '\n; > DiG > -t axfr @ns1.spiderfoot.net spiderfoot.net\n; (1 server found)\n;; global options: +cmd\n; Transfer failed.\n'
        with self.harness() as h:
            h.route(ZONE, text=failed)
            self.assertEqual([], h.run('DOMAIN_NAME_PARENT', 'spiderfoot.net'))

    def test_handleEvent_netblock_emits_each_ip_once(self):
        with self.harness(verify=False) as h:
            h.route(REVERSE + r'192\.0\.2\.1$', text='example.org\nexample.com\n')
            h.route(REVERSE, text='No DNS A records found for this IP')
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')

            self.assertEqual(4, len(h.requests))
            self.assertEqual(['192.0.2.1'], h.data('IP_ADDRESS'))
            cohosts = h.emitted('CO_HOSTED_SITE')
            self.assertEqual(['example.org', 'example.com'], [e.data for e in cohosts])
            for e in cohosts:
                self.assertEqual('IP_ADDRESS', e.sourceEvent.eventType)
                self.assertEqual('192.0.2.1', e.sourceEvent.data)

    def test_handleEvent_requests_are_spaced_for_rate_limit(self):
        with self.harness(verify=False) as h:
            h.route(REVERSE, text='No DNS A records found for this IP')
            h.run('NETBLOCK_OWNER', '192.0.2.0/31')
            self.assertEqual(2, len(h.requests))
            # Only the second request waits, and for at most half a second (2 req/s).
            self.assertEqual(1, self.sleep.call_count)
            wait = self.sleep.call_args[0][0]
            self.assertGreater(wait, 0)
            self.assertLessEqual(wait, 0.5)

    def test_handleEvent_netblock_larger_than_maxnetblock_is_skipped(self):
        with self.harness(maxnetblock=24) as h:
            self.assertEqual([], h.run('NETBLOCK_OWNER', '192.0.0.0/16'))
            self.assertEqual([], h.requests)

    def test_handleEvent_search_parameter_error_should_emit_nothing(self):
        with self.harness() as h:
            h.route(REVERSE, text='error check your search parameter')
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertFalse(h.module.errorState)

    def test_handleEvent_quota_exceeded_should_set_errorState(self):
        with self.harness() as h:
            h.route(ZONE, text='API count exceeded - Increase Quota with Membership')
            h.route(REVERSE, text='API count exceeded - Increase Quota with Membership')
            self.assertEqual([], h.run('DOMAIN_NAME_PARENT', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_rate_limited_should_set_errorState(self):
        with self.harness() as h:
            h.route(REVERSE, code=429, text='')
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertTrue(h.module.errorState)

    def test_handleEvent_api_key_is_sent_in_header(self):
        with self.harness(api_key='member-key', verify=False) as h:
            h.route(REVERSE, text='example.org')
            h.run('IP_ADDRESS', '192.0.2.1')
            self.assertEqual('member-key', h.requests[0]['headers']['X-API-Key'])
            self.assertNotIn('member-key', h.urls()[0])
            self.assertEqual(['example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_invalid_api_key_should_set_errorState(self):
        with self.harness(api_key='wrong') as h:
            h.route(REVERSE, text='Error invalid key')
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.1'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('IP_ADDRESS', '192.0.2.2'))
            self.assertEqual(1, len(h.requests))
