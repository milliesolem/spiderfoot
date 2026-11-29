# Fixtures (sfp_torch/): TORCH is only reachable as an onion service and no Tor client
# was available when this module was reviewed on 2026-11-29, so no live page could be
# captured. The fixtures are minimal pages in the result markup the module has parsed
# since 2017 (<h5><a href="..." target="_blank">, "<b>0</b> results"), with real onion
# addresses of Qubes OS and Kicksecure. The onion address itself was checked against
# https://torchsearch.wordpress.com/ the same day (see test/live/test_live_sfp_torch.py).
import unittest

from modules.sfp_torch import sfp_torch, TORCH_URL
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text

TORCH = TORCH_URL
SEARCH = r'^http://torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd\.onion/search\?action=search&query=torproject\.org'
QUBES = 'http://qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion/doc/'
KICKSECURE = 'http://www.w5j6stm77zs6652pgsij4awcjeel3eco7kvipheu6mtr623eyyehj4yd.onion/w/index.php?title=Tor&action=history'


class TestModuleTorch(unittest.TestCase):

    def test_opts(self):
        module = sfp_torch()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_torch()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_torch()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_torch()
        self.assertIsInstance(module.producedEvents(), list)

    def harness(self, **opts):
        return ModuleHarness(sfp_torch, self.default_options,
                             opts={**self.default_options, '_socks1type': 'TOR', '_socks2addr': '127.0.0.1',
                                   '_socks3port': '9050', **opts},
                             target_value='torproject.org', target_type='INTERNET_NAME')

    def test_handleEvent_without_tor_should_set_errorState(self):
        with self.harness(_socks1type='') as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'torproject.org'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.requests)

    def test_handleEvent_results_should_be_reported_until_no_new_links(self):
        with self.harness(fetchlinks=False) as h:
            h.route(SEARCH, text=fixture_text('sfp_torch/search_results.html'))
            h.run('DOMAIN_NAME', 'torproject.org')
            self.assertEqual([QUBES, KICKSECURE], h.data('DARKNET_MENTION_URL'))
            # Page 2 repeats page 1, so paging stops there.
            self.assertEqual([f'{TORCH}search?action=search&query=torproject.org',
                              f'{TORCH}search?action=search&query=torproject.org&page=1'], h.urls())

    def test_handleEvent_fetched_pages_must_mention_the_target(self):
        with self.harness(fetchlinks=True, pages=1) as h:
            h.route(SEARCH, text=fixture_text('sfp_torch/search_results.html'))
            h.route(r'qubesosfasa4zl44', text='Get Qubes from qubes-os.org; Tor Browser from torproject.org.')
            h.route(r'w5j6stm77zs6652p', text='<html>Kicksecure</html>')
            h.run('DOMAIN_NAME', 'torproject.org')
            self.assertEqual([QUBES], h.data('DARKNET_MENTION_URL'))
            self.assertEqual(['...Get Qubes from qubes-os.org; Tor Browser from torproject.org....'],
                             h.data('DARKNET_MENTION_CONTENT'))
            self.assertEqual([], h.unmatched)

    def test_handleEvent_no_results_should_emit_nothing(self):
        with self.harness() as h:
            h.route(SEARCH, text=fixture_text('sfp_torch/search_no_results.html'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'torproject.org'))
            self.assertEqual(1, len(h.requests))

    def test_handleEvent_unreachable_service_should_emit_nothing(self):
        with self.harness() as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'torproject.org'))
            self.assertEqual(1, len(h.requests))
            self.assertFalse(h.module.errorState)
