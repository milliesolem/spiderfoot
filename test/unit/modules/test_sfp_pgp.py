# Fixtures (test/unit/modules/fixtures/sfp_pgp/), real key server replies captured 2026-11-29:
#   hockeypuck_index_security.debian.org.html  https://keyserver.ubuntu.com/pks/lookup?fingerprint=on&op=index
#                                              &search=security.debian.org, with the "sig" lines removed
#   hockeypuck_get_security@debian.org.asc     https://keyserver.ubuntu.com/pks/lookup?op=get&search=security@debian.org,
#                                              armour cut to eight lines of key data
#   onak_key_not_found.html                    https://the.earth.li/pks/lookup?...&op=index&search=spiderfoot.net
# Only Debian role addresses appear in them.
import unittest

from modules.sfp_pgp import sfp_pgp
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text

UBUNTU = r'^https://keyserver\.ubuntu\.com/pks/lookup\?'
EARTH = r'^https://the\.earth\.li/pks/lookup\?'
# The module's class-level defaults, before any test touches them
DEFAULTS = dict(sfp_pgp.opts)


class TestModulePgp(unittest.TestCase):

    def test_opts(self):
        module = sfp_pgp()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_pgp()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_pgp()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_pgp()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_keyserver_urls_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_pgp()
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

        # setup() writes into the class-level dict; copy it so these blanks stay in this test
        module.opts = dict(module.opts)
        module.opts['keyserver_search1'] = ''
        module.opts['keyserver_search2'] = ''
        module.opts['keyserver_fetch1'] = ''
        module.opts['keyserver_fetch2'] = ''

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def harness(self, **opts):
        return ModuleHarness(sfp_pgp, self.default_options, opts={**DEFAULTS, **self.default_options, **opts},
                             target_value='debian.org', target_type='INTERNET_NAME')

    def test_handleEvent_domain_search_classifies_addresses(self):
        with self.harness() as h:
            h.route(UBUNTU + r'fingerprint=on&op=index&search=security\.debian\.org$',
                    text=fixture_text('sfp_pgp/hockeypuck_index_security.debian.org.html'))

            h.run('INTERNET_NAME', 'security.debian.org')

            self.assertEqual([], h.unmatched)
            self.assertEqual(['security@debian.org'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['debian-security-private@lists.debian.org', 'team@security.debian.org'],
                             sorted(h.data('EMAILADDR')))
            self.assertEqual(['debian-security-private@lists.infodrom.org'], h.data('AFFILIATE_EMAILADDR'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_email_fetches_armoured_key(self):
        with self.harness() as h:
            h.route(UBUNTU + r'op=get&search=security@debian\.org$',
                    text=fixture_text('sfp_pgp/hockeypuck_get_security@debian.org.asc'))

            h.run('EMAILADDR', 'security@debian.org')

            keys = h.data('PGP_KEY')
            self.assertEqual(1, len(keys))
            self.assertTrue(keys[0].startswith('-----BEGIN PGP PUBLIC KEY BLOCK-----'))
            self.assertTrue(keys[0].endswith('-----END PGP PUBLIC KEY BLOCK-----'))

    def test_handleEvent_falls_back_to_backup_server_on_404_and_500(self):
        for code, body in (('404', 'Not Found\n'), ('500', 'Internal Server Error\n')):
            with self.subTest(code=code), self.harness() as h:
                h.route(UBUNTU, text=body, code=int(code))
                h.route(EARTH + r'op=get&search=security@debian\.org$',
                        text=fixture_text('sfp_pgp/hockeypuck_get_security@debian.org.asc'))

                h.run('EMAILADDR', 'security@debian.org')

                self.assertEqual(2, len(h.requests))
                self.assertEqual(1, len(h.data('PGP_KEY')))

    def test_handleEvent_nothing_found_anywhere_emits_nothing(self):
        with self.harness() as h:
            h.route(UBUNTU, text='Not Found\n', code=404)
            h.route(EARTH, text=fixture_text('sfp_pgp/onak_key_not_found.html'))

            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('EMAILADDR', 'nobody@spiderfoot.net')

            self.assertEqual(4, len(h.requests))
            self.assertEqual([], h.emitted())

    def test_handleEvent_retrieve_keys_disabled_and_query_is_quoted(self):
        with self.harness(retrieve_keys=False) as h:
            h.route(UBUNTU, text='Not Found\n', code=404)
            h.run('EMAILADDR', 'security@debian.org')
            self.assertEqual([], h.requests)

        with self.harness() as h:
            h.route(UBUNTU, text='Not Found\n', code=404)
            h.route(EARTH, text=fixture_text('sfp_pgp/onak_key_not_found.html'))
            h.run('EMAILADDR', 'first+tag@debian.org')
            self.assertTrue(h.urls()[0].endswith('search=first%2Btag@debian.org'))
