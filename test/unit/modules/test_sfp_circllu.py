# Fixtures (test/unit/modules/fixtures/sfp_circllu/). CIRCL Passive DNS / Passive SSL need partner
# credentials, so these come from the official docs (read 2026-11-29) or were built in their format:
#   pssl_172.228.24.0_28_docs.json   the /v2pssl/query/172.228.24.0/28 sample output from
#                                    https://www.circl.lu/services/passive-ssl/, trimmed to two IPs
#   pdns_circl.lu_docs.ndjson        the /pdns/query/circl.lu sample from https://www.circl.lu/services/passive-dns/
#                                    (Passive DNS 2.0; note the owner name sits in rdata there)
#   pdns_ip_185.194.93.128_*.ndjson  hand-built replies for an IP, once in the COF draft layout (owner in
#   pdns_name_fetta2.circl.lu_*.ndjson  rrname) and once in the layout of the CIRCL examples (owner in
#                                    rdata); hosts resolved to those addresses on 2026-11-29, example.org /
#                                    example.net names are placeholders
import base64
import json
import unittest
from unittest import mock

from modules.sfp_circllu import sfp_circllu
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

PDNS = r'^https://www\.circl\.lu/pdns/query/'
PSSL = r'^https://www\.circl\.lu/v2pssl/query/'
# 2026-11-29, when the fixtures were written; age_limit_days is measured from here
NOW = 1795939200


class TestModuleCircllu(unittest.TestCase):

    def test_opts(self):
        module = sfp_circllu()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_circllu()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_circllu()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_circllu()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_api_key_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_circllu()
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

    def harness(self, **opts):
        return ModuleHarness(sfp_circllu, self.default_options,
                             opts={**self.default_options, 'api_key_login': 'user', 'api_key_password': 'pass', **opts},
                             target_value='circl.lu', target_type='INTERNET_NAME')

    def test_handleEvent_netblock_reports_ips_and_host_certificates(self):
        with self.harness() as h:
            h.route(PSSL + r'172\.228\.24\.0/28$', json=fixture_json('sfp_circllu/pssl_172.228.24.0_28_docs.json'))

            h.run('NETBLOCK_OWNER', '172.228.24.0/28')

            self.assertEqual([], h.unmatched)
            self.assertEqual('Basic ' + base64.b64encode(b'user:pass').decode(), h.requests[0]['headers']['Authorization'])
            self.assertEqual(['172.228.24.7', '172.228.24.8'], h.data('IP_ADDRESS'))
            certs = {(e.sourceEvent.data, e.data) for e in h.emitted('SSL_CERTIFICATE_ISSUED')}
            # CA subjects (Baltimore CyberTrust Root, Verizon Akamai SureServer CA, ...) are left out
            self.assertEqual({
                ('172.228.24.7', 'C=JP, ST=Tokyo, L=Minato-ku, O=Sony corporation, OU=NPS, CN=psn-rsc.prod.dl.playstation.net'),
                ('172.228.24.7', 'C=CY, ST=Cyprus, L=Limassol, O=Blue Capital Markets Limited, OU=IT, CN=www.easy-forex.com'),
                ('172.228.24.7', 'C=CY, ST=Cyprus, L=Limassol, O=Easy Forex, OU=IT, CN=www.easy-forex.com'),
                ('172.228.24.8', 'C=US, ST=MARYLAND, L=Hanover, O=Allegis Group Inc, OU=IT, CN=*.apac.allegisgroup.com'),
                ('172.228.24.8', '1.3.6.1.4.1.311.60.2.1.3=AU/businessCategory=Private Organization/serialNumber=85 092 445 442, '
                                 'C=AU/postalCode=1230, ST=NSW, L=Sydney/street=680 George Street, O=HotelClub Pty. Ltd., '
                                 'OU=Engineering, CN=www.hotelclub.cn'),
            }, certs)

    def test_handleEvent_netblock_larger_than_23_is_not_queried(self):
        with self.harness() as h:
            h.run('NETBLOCK_OWNER', '172.228.0.0/16')
            self.assertEqual([], h.requests)

    def ip_cohosts(self, fixture):
        with self.harness() as h:
            h.route(PSSL, text='{}')
            h.route(PDNS + r'185\.194\.93\.128$', text=fixture_text(fixture))
            h.dns_answer('A', 'misp-project.org', ['185.194.93.128'])
            h.dns_answer('A', 'www.misp-project.org', ['185.194.93.128'])
            h.dns_answer('A', 'retired.example.org', ['185.194.93.128'])
            # ail-project.org does not resolve here, so verification drops it

            h.run('IP_ADDRESS', '185.194.93.128')

            self.assertEqual([], h.unmatched)
            return h.data('CO_HOSTED_SITE')

    def test_handleEvent_ip_cohosts_from_cof_layout(self):
        self.assertEqual(['misp-project.org', 'www.misp-project.org', 'retired.example.org'],
                         self.ip_cohosts('sfp_circllu/pdns_ip_185.194.93.128_cof.ndjson'))

    def test_handleEvent_ip_cohosts_from_circl_example_layout(self):
        self.assertEqual(['misp-project.org', 'www.misp-project.org', 'retired.example.org'],
                         self.ip_cohosts('sfp_circllu/pdns_ip_185.194.93.128_docs_layout.ndjson'))

    def test_handleEvent_age_limit_and_maxcohost(self):
        # The clock is pinned to the fixtures' capture date so the 365-day
        # window does not drift past the "fresh" records (time_last 2026-11-18).
        with mock.patch('modules.sfp_circllu.time.time', return_value=NOW), \
                self.harness(age_limit_days=365, verify=False, maxcohost=2) as h:
            h.route(PSSL, text='{}')
            h.route(PDNS, text=fixture_text('sfp_circllu/pdns_ip_185.194.93.128_cof.ndjson'))

            h.run('IP_ADDRESS', '185.194.93.128')

            self.assertEqual(['misp-project.org', 'www.misp-project.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_age_limit_drops_stale_records(self):
        # retired.example.org was last seen in 2020; ail-project.org would only
        # be dropped by verification, which is off here.
        for days, expected in ((365, ['misp-project.org', 'www.misp-project.org', 'ail-project.org']),
                               (0, ['misp-project.org', 'www.misp-project.org', 'ail-project.org', 'retired.example.org'])):
            with self.subTest(age_limit_days=days), \
                    mock.patch('modules.sfp_circllu.time.time', return_value=NOW), \
                    self.harness(age_limit_days=days, verify=False) as h:
                h.route(PSSL, text='{}')
                h.route(PDNS, text=fixture_text('sfp_circllu/pdns_ip_185.194.93.128_docs_layout.ndjson'))

                h.run('IP_ADDRESS', '185.194.93.128')

                self.assertEqual(expected, h.data('CO_HOSTED_SITE'))

    def test_handleEvent_maxcohost_is_shared_across_events(self):
        with self.harness(verify=False, maxcohost=3) as h:
            h.route(PSSL, text='{}')
            h.route(PDNS + r'185\.194\.93\.128$', text=fixture_text('sfp_circllu/pdns_ip_185.194.93.128_cof.ndjson'))
            h.route(PDNS + r'fetta2\.circl\.lu$', text=fixture_text('sfp_circllu/pdns_name_fetta2.circl.lu_cof.ndjson'))

            h.run('IP_ADDRESS', '185.194.93.128')
            h.run('INTERNET_NAME', 'fetta2.circl.lu')

            self.assertEqual(['misp-project.org', 'www.misp-project.org', 'ail-project.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_example_layout_is_recognised_without_address_records(self):
        # A name reply in the swapped layout of the CIRCL examples that has no
        # A/AAAA record: the MX value in rrname still gives the layout away,
        # so the alias in rdata is read as the owner of the CNAME.
        reply = '\n'.join(json.dumps(r) for r in (
            {"rrtype": "MX", "rrname": "10 mail.example.org", "rdata": "fetta2.circl.lu", "count": "3",
             "time_first": "1696798385", "time_last": "1795000000"},
            {"rrtype": "CNAME", "rrname": "fetta2.circl.lu", "rdata": "cve-mirror.example.org", "count": "4",
             "time_first": "1696798385", "time_last": "1795000000"},
            {"rrtype": "CNAME", "rrname": "cdn.example.net", "rdata": "fetta2.circl.lu", "count": "9",
             "time_first": "1696798385", "time_last": "1795000000"},
        ))
        with self.harness() as h:
            h.route(PDNS + r'fetta2\.circl\.lu$', text=reply)
            h.run('INTERNET_NAME', 'fetta2.circl.lu')
            # cdn.example.net is the CNAME target of our name, not a co-host
            self.assertEqual(['cve-mirror.example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_name_cohosts_are_external_aliases_only(self):
        for fixture in ('sfp_circllu/pdns_name_fetta2.circl.lu_cof.ndjson',
                        'sfp_circllu/pdns_name_fetta2.circl.lu_docs_layout.ndjson'):
            with self.subTest(fixture=fixture), self.harness() as h:
                h.route(PDNS + r'fetta2\.circl\.lu$', text=fixture_text(fixture))

                h.run('INTERNET_NAME', 'fetta2.circl.lu')

                # cve/vulnerability.circl.lu are on the target; the NS record is no co-host
                self.assertEqual(['cve-mirror.example.org'], h.data('CO_HOSTED_SITE'))

    def test_handleEvent_domain_docs_example_yields_no_bogus_cohosts(self):
        # Before the fix the MX/NS/SOA values and the IP address in this
        # reply were all reported as co-hosted sites.
        with self.harness() as h:
            h.route(PDNS + r'circl\.lu$', text=fixture_text('sfp_circllu/pdns_circl.lu_docs.ndjson'))
            h.run('DOMAIN_NAME', 'circl.lu')
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_rejected_credentials_set_errorState(self):
        with self.harness() as h:
            h.route(r'^https://www\.circl\.lu/', text='<title>401 Unauthorized</title>', code=401)

            h.run('IP_ADDRESS', '185.194.93.128')
            h.run('INTERNET_NAME', 'www.circl.lu')

            self.assertTrue(h.module.errorState)
            self.assertEqual(1, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_server_error_and_bad_bodies_emit_nothing(self):
        with self.harness() as h:
            h.route(PSSL + r'185', text='not json')
            h.route(PSSL + r'9\.9', json={'9.9.9.9': {'subjects': ['x']}, '999.1.1.1': {}, '1.2.3.4': 'x'})
            h.route(PDNS + r'(185|9\.9)', text='garbage\n{"rrtype": "A"\n[]\n')
            h.route(PDNS, text='', code=500)

            h.run('IP_ADDRESS', '185.194.93.128')
            h.run('IP_ADDRESS', '9.9.9.9')
            h.run('INTERNET_NAME', 'www.circl.lu')

            self.assertEqual(5, len(h.requests))
            self.assertEqual([], h.emitted())
            self.assertFalse(h.module.errorState)
