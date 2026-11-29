import unittest

from modules.sfp_twitter import sfp_twitter
from test.live.conftest import live_fetch


class TestLiveTwitter(unittest.TestCase):
    """sfp_twitter reads the user_result_by_screen_name JSON x.com embeds in profile pages."""

    def test_profile_page_embeds_user_data(self):
        res = live_fetch('https://x.com/XDevelopers', useragent='SpiderFoot')
        self.assertEqual('200', res['code'])
        self.assertIn('user_result_by_screen_name', res['content'])
        self.assertIn('<meta property="og:title" content="Developers (@XDevelopers) on X"', res['content'])

        name, location = sfp_twitter().parseProfile(res['content'], 'XDevelopers')
        self.assertEqual('Developers', name)
        self.assertTrue(location)

    def test_unknown_profile_is_404(self):
        res = live_fetch('https://x.com/qzxvnonexist9931', useragent='SpiderFoot')
        self.assertEqual('404', res['code'])
