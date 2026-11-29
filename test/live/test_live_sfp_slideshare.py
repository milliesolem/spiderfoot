import unittest

from modules.sfp_slideshare import sfp_slideshare
from test.live.conftest import live_fetch


class TestLiveSlideshare(unittest.TestCase):
    """SlideShare profile pages still carry the meta tags sfp_slideshare parses.

    As of 2026-11-29 every slideshare.net URL answers non-browser clients with a
    JavaScript "Client Challenge" page, so the module collects no data. While that
    lasts this check is skipped (not passed), so the live report shows the source as
    unusable. Once the challenge is gone it asserts the markup the parser reads.
    """

    def test_profile_meta_tags(self):
        res = live_fetch('https://www.slideshare.net/linkedin')
        self.assertEqual('200', res['code'])
        content = res['content'] or ''
        if sfp_slideshare().isChallenge(content):
            self.skipTest('SlideShare serves a JavaScript client challenge; sfp_slideshare cannot collect data')
        module = sfp_slideshare()
        self.assertTrue(module.extractMeta('slideshare:name', content),
                        'slideshare:name meta tag missing: the profile markup changed')
