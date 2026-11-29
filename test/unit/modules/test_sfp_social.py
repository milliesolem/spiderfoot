# Fixtures (test/unit/modules/fixtures/sfp_social/):
#   links.txt - external links captured 2026-11-29 from the home pages of
#   intel471.com (spiderfoot.net redirects there), getbootstrap.com,
#   w3schools.com, wordpress.org/news, kali.org, hurriyet.com.tr, python.org,
#   mozilla.org and wireshark.org. Before the repair only twitter.com/ThePSF
#   and the two github.com/<x>/<y> links were recognised (and
#   github.com/sponsors/twbs gave the username "sponsors").
import unittest

from modules.sfp_social import sfp_social
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleSocial(unittest.TestCase):

    def test_opts(self):
        module = sfp_social()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_social()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_social()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_social()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_url_containing_social_media_profile_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_social()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'SOCIAL_MEDIA'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "LinkedIn (Individual): <SFURL>https://linkedin.com/in/spiderfoot</SFURL>"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_social)

        event_type = 'ROOT'
        event_data = 'https://linkedin.com/in/spiderfoot'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_url_not_containing_social_media_profile_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_social()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_social)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_real_profile_links(self):
        links = fixture_text('sfp_social/links.txt').split()
        with ModuleHarness(sfp_social, self.default_options) as h:
            for link in links:
                h.run('LINKED_URL_EXTERNAL', link)

            self.assertEqual({'SOCIAL_MEDIA', 'USERNAME'}, h.types())
            self.assertEqual([
                'Facebook: <SFURL>https://www.facebook.com/Intel471Inc/</SFURL>',
                'Instagram: <SFURL>https://www.instagram.com/intel471inc/?hl=en</SFURL>',
                'LinkedIn (Company): <SFURL>https://www.linkedin.com/company/intel-471/</SFURL>',
                'YouTube: <SFURL>https://www.youtube.com/channel/UCIL4ElcM6oLd3n36hM4_wkg</SFURL>',
                'Twitter: <SFURL>https://x.com/Intel471Inc</SFURL>',
                'Github: <SFURL>https://github.com/twbs</SFURL>',
                'Github: <SFURL>https://github.com/twbs/bootstrap/issues</SFURL>',
                'YouTube: <SFURL>https://www.youtube.com/@w3schools</SFURL>',
                'Discord: <SFURL>https://discord.com/invite/w3schools</SFURL>',
                'Discord: <SFURL>https://discord.com/invite/fT2jvkawGj</SFURL>',
                'TikTok: <SFURL>https://www.tiktok.com/@wordpress</SFURL>',
                'Gitlab: <SFURL>https://gitlab.com/kalilinux</SFURL>',
                'YouTube: <SFURL>https://www.youtube.com/user/hurriyettvcom</SFURL>',
                'YouTube: <SFURL>https://www.youtube.com/c/hurriyet</SFURL>',
                'Twitter: <SFURL>https://twitter.com/ThePSF</SFURL>',
                'Bluesky: <SFURL>https://bsky.app/profile/wordpress.org</SFURL>',
                'Threads: <SFURL>https://www.threads.net/@wordpress</SFURL>',
                'LinkedIn (Company): <SFURL>https://www.linkedin.com/company/python-software-foundation/</SFURL>',
            ], h.data('SOCIAL_MEDIA'))
            # Invite links and channel IDs are not usernames; "twbs",
            # "wordpress" and Intel471Inc/intel471inc are only reported once.
            self.assertEqual([
                'Intel471Inc', 'intel-471', 'twbs', 'w3schools', 'wordpress',
                'kalilinux', 'hurriyettvcom', 'hurriyet', 'ThePSF', 'python-software-foundation',
            ], h.data('USERNAME'))

    def test_handleEvent_telegram_discord_steam_and_streaming_links(self):
        cases = [
            ('https://t.me/durov', 'Telegram', 'durov'),
            ('https://t.me/+AbCdEf123456', 'Telegram', None),
            ('https://discord.gg/fT2jvkawGj', 'Discord', None),
            ('https://discord.com/users/80351110224678912', 'Discord', None),
            ('https://steamcommunity.com/id/gabelogannewell', 'Steam', 'gabelogannewell'),
            ('https://steamcommunity.com/profiles/76561197960287930', 'Steam', None),
            ('https://www.twitch.tv/shroud', 'Twitch', 'shroud'),
            ('https://kick.com/xqc', 'Kick', 'xqc'),
            ('https://www.reddit.com/user/spez/', 'Reddit', 'spez'),
            ('https://twitter.com/#!/smicallef', 'Twitter', 'smicallef'),
            ('https://eksisozluk.com/biri/ssg', 'Ekşi Sözlük', None),
        ]
        for url, network, username in cases:
            with self.subTest(url=url):
                with ModuleHarness(sfp_social, self.default_options) as h:
                    events = h.run('LINKED_URL_EXTERNAL', url)
                    self.assertEqual(f"{network}: <SFURL>{url}</SFURL>", events[0].data)
                    self.assertEqual([username] if username else [], h.data('USERNAME'))

    def test_handleEvent_telegram_link_forms(self):
        # A t.me/{name} link names a chat: a user, group, channel or bot. Only the first three can
        # be someone's handle elsewhere; bot names end in "bot". Channel previews (t.me/s/), posts,
        # invites and phone-number links are reported as presence only.
        cases = [
            ('https://t.me/durov', 'durov'),
            ('https://t.me/abcd', 'abcd'),  # 4-character collectible name
            ('https://telegram.me/durov', 'durov'),
            ('https://telegram.dog/durov', 'durov'),
            ('https://www.t.me/durov/', 'durov'),
            ('https://durov.t.me', 'durov'),
            ('https://durov.t.me/', 'durov'),
            ('https://t.me/AcmeSupportBot', None),
            ('https://t.me/acme_bot?start=welcome', None),
            ('https://t.me/s/telegram', None),
            ('https://t.me/s/telegram/123', None),
            ('https://t.me/telegram/123', None),
            ('https://t.me/somegroup/12/345', None),  # a post in a forum group's topic
            ('https://t.me/joinchat/AbCdEf1234567890', None),
            ('https://t.me/+905551234567', None),
        ]
        for url, username in cases:
            with self.subTest(url=url):
                with ModuleHarness(sfp_social, self.default_options) as h:
                    events = h.run('LINKED_URL_EXTERNAL', url)
                    self.assertEqual(f"Telegram: <SFURL>{url}</SFURL>", events[0].data)
                    self.assertEqual([username] if username else [], h.data('USERNAME'))

    def test_handleEvent_telegram_feature_links_and_invalid_names_are_ignored(self):
        links = [
            'https://t.me/addlist/AbCdEfGh1234', 'https://t.me/boost/durov', 'https://t.me/boost?c=1',
            'https://t.me/giftcode/AbCdEf123', 'https://t.me/invoice/AbCdEf123', 'https://t.me/contact/AbCdEf',
            'https://t.me/nft/PlushPepe-1', 'https://t.me/premium', 'https://t.me/iv?url=https://x.y&rhash=1',
            'https://t.me/bg/AbCd', 'https://t.me/addstickers/Animals', 'https://t.me/addemoji/Animals',
            'https://t.me/share/url?url=x', 'https://t.me/joinchat', 'https://t.me/s/share', 'https://t.me/proxy?server=x',
            'https://t.me/c/1234567890/42', 'https://addlist.t.me/', 'https://share.t.me/',
            'https://t.me/abc', 'https://t.me/durov_', 'https://t.me/1durov', 'https://nott.me/durov',
        ]
        with ModuleHarness(sfp_social, self.default_options) as h:
            for link in links:
                h.run('LINKED_URL_EXTERNAL', link)
            self.assertEqual([], h.emitted())

    def test_handleEvent_gaming_and_discord_link_forms(self):
        cases = [
            ('https://www.roblox.com/users/261/profile', 'Roblox', None),
            ('https://roblox.com/users/261', 'Roblox', None),
            ('https://www.roblox.com/tr/users/261/profile', 'Roblox', None),
            ('https://web.roblox.com/users/261/profile', 'Roblox', None),
            ('https://namemc.com/profile/jeb_', 'Minecraft', 'jeb_'),
            ('https://namemc.com/profile/jeb_.1', 'Minecraft', 'jeb_'),
            ('https://namemc.com/profile/853c80ef-3c37-49fd-aa49-938b674adae6', 'Minecraft', None),
            ('https://namemc.com/profile/853c80ef3c3749fdaa49938b674adae6', 'Minecraft', None),
            ('https://discord.gg/invite/lichess', 'Discord', None),
            ('https://ptb.discord.com/invite/lichess', 'Discord', None),
            ('https://discordapp.com/invite/lichess', 'Discord', None),
            ('https://music.youtube.com/channel/UCIL4ElcM6oLd3n36hM4_wkg', 'YouTube', None),
            ('https://music.youtube.com/@w3schools', 'YouTube', 'w3schools'),
            # Sub-pages of a gaming profile name it too (sfp_gamingprofiles resolves them).
            ('https://www.twitch.tv/eslcs/videos', 'Twitch', 'eslcs'),
            ('https://kick.com/xqc/clips', 'Kick', 'xqc'),
            ('https://steamcommunity.com/id/robinwalker/games', 'Steam', 'robinwalker'),
            ('https://steamcommunity.com/profiles/76561197960435530/friends', 'Steam', None),
            ('https://www.roblox.com/users/261/profile/', 'Roblox', None),
            ('https://namemc.com/profile/jeb_.1/', 'Minecraft', 'jeb_'),
        ]
        for url, network, username in cases:
            with self.subTest(url=url):
                with ModuleHarness(sfp_social, self.default_options) as h:
                    events = h.run('LINKED_URL_EXTERNAL', url)
                    self.assertEqual(f"{network}: <SFURL>{url}</SFURL>", events[0].data)
                    self.assertEqual([username] if username else [], h.data('USERNAME'))

        ignored = [
            'https://www.roblox.com/users/261/friends', 'https://www.roblox.com/games/920587237/Adopt-Me',
            'https://namemc.com/server/hypixel.net', 'https://discord.gg/', 'https://discordapp.gg/lichess',
            'https://music.youtube.com/playlist', 'https://www.youtube.com/@.dot', 'https://www.twitch.tv/drops',
            # Feature pages that name a channel in the next segment are not that channel's profile.
            'https://www.twitch.tv/subs/eslcs', 'https://www.twitch.tv/videos/2253948823', 'https://kick.com/popout/xqc/chat',
        ]
        with ModuleHarness(sfp_social, self.default_options) as h:
            for link in ignored:
                h.run('LINKED_URL_EXTERNAL', link)
            self.assertEqual([], h.emitted())

    def test_links_the_platform_modules_resolve_are_all_reported(self):
        # sfp_telegram, sfp_discord, sfp_youtube and sfp_gamingprofiles leave the SOCIAL_MEDIA event
        # for a link to this module (they report only profiles found in page text), so every link
        # form they resolve must be recognised here, under the network name they select by.
        from modules.sfp_discord import INVITE_RE, USER_RE
        from modules.sfp_gamingprofiles import NETWORKS, UNCOVERED, parse_link
        from modules.sfp_telegram import sfp_telegram
        from modules.sfp_youtube import sfp_youtube

        telegram = [
            'https://t.me/durov', 'https://t.me/abcd', 'https://t.me/s/durov', 'https://t.me/durov/123', 'https://t.me/durov/12/345',
            'https://telegram.me/durov', 'https://telegram.dog/durov', 'https://durov.t.me',
            'https://t.me/joinchat/AbCdEf1234567890', 'https://t.me/+AbCdEf1234567890',
        ]
        for link in telegram:
            with self.subTest(link=link):
                names, invites = sfp_telegram().namesInUrl(link)
                self.assertTrue(names or invites)
                self.assertEqual('Telegram', sfp_social.identify(link)[0])

        discord = [
            'https://discord.gg/lichess', 'https://discord.gg/invite/lichess', 'https://discord.com/invite/fT2jvkawGj',
            'https://ptb.discord.com/invite/lichess', 'https://discordapp.com/invite/lichess',
            'https://discord.com/users/80351110224678912',
        ]
        for link in discord:
            with self.subTest(link=link):
                self.assertTrue(INVITE_RE.match(link) or USER_RE.match(link))
                self.assertEqual('Discord', sfp_social.identify(link)[0])

        youtube = [
            'https://www.youtube.com/channel/UCIL4ElcM6oLd3n36hM4_wkg', 'https://www.youtube.com/@w3schools',
            'https://m.youtube.com/@w3schools', 'https://music.youtube.com/channel/UCIL4ElcM6oLd3n36hM4_wkg',
            'https://www.youtube.com/user/hurriyettvcom', 'https://www.youtube.com/c/hurriyet',
        ]
        for link in youtube:
            with self.subTest(link=link):
                self.assertNotEqual([], [k for k, _ in sfp_youtube.refsInUrl(link) if k != 'video'])
                self.assertEqual('YouTube', sfp_social.identify(link)[0])

        # With no UNCOVERED platform left, sfp_gamingprofiles never reports a link itself.
        self.assertEqual(set(), UNCOVERED)
        gaming = [
            'https://steamcommunity.com/id/robinwalker', 'https://steamcommunity.com/profiles/76561197960435530',
            'https://www.roblox.com/users/261/profile', 'https://www.roblox.com/de/users/261/profile',
            'https://roblox.com/users/261', 'https://namemc.com/profile/jeb_.1',
            'https://namemc.com/profile/853c80ef-3c37-49fd-aa49-938b674adae6', 'https://www.twitch.tv/eslcs',
            'https://kick.com/xqc',
            # Sub-pages of a profile, which parse_link() resolves to the profile.
            'https://steamcommunity.com/id/robinwalker/games', 'https://steamcommunity.com/profiles/76561197960435530/friends',
            'https://www.roblox.com/users/261/profile/', 'https://namemc.com/profile/jeb_/', 'https://www.twitch.tv/eslcs/videos',
            'https://kick.com/xqc/videos',
        ]
        for link in gaming:
            with self.subTest(link=link):
                self.assertIsNotNone(parse_link(link))
                self.assertIn(sfp_social.identify(link)[0].lower(), NETWORKS)
        # Neither module takes a feature page for the account it names.
        for link in ('https://www.twitch.tv/subs/eslcs', 'https://kick.com/popout/xqc/chat'):
            with self.subTest(link=link):
                self.assertIsNone(parse_link(link))
                self.assertIsNone(sfp_social.identify(link))

    def test_handleEvent_share_buttons_site_pages_and_lookalike_hosts_are_ignored(self):
        links = [
            'https://www.facebook.com/sharer.php?u=https%3A%2F%2Fspiderfoot.net',
            'https://twitter.com/intent/tweet?text=x',
            'https://x.com/home',
            'https://t.me/share/url?url=https%3A%2F%2Fspiderfoot.net',
            'https://www.youtube.com/watch?v=KS5dcvZXuUg',
            'https://github.com/sponsors/twbs',
            'https://www.twitch.tv/directory',
            'https://www.instagram.com/explore/',
            'https://notfacebook.com/spiderfoot',
            'https://youtu.be/KS5dcvZXuUg?si=rh9tyBUEOoUA4ypf',
        ]
        with ModuleHarness(sfp_social, self.default_options) as h:
            for link in links:
                h.run('LINKED_URL_EXTERNAL', link)
            self.assertEqual([], h.emitted())

    def test_handleEvent_help_docs_and_blog_subdomains_are_not_profiles(self):
        # Footer and cookie-banner links of real sites; the first path segment
        # of these subdomains is a language or a section, not an account.
        links = [
            'https://docs.github.com/en',
            'https://help.twitter.com/en',
            'https://help.x.com/en/rules-and-policies',
            'https://business.x.com/en',
            'https://developers.facebook.com/docs/',
            'https://about.gitlab.com/pricing/',
            'https://dev.twitch.tv/docs',
            'https://help.instagram.com/581066165581870',
            'https://blog.youtube.com/news',
            'https://music.youtube.com/explore',
            'https://kick.com/category',
            'https://www.slideshare.net/featured',
        ]
        with ModuleHarness(sfp_social, self.default_options) as h:
            for link in links:
                h.run('LINKED_URL_EXTERNAL', link)
            self.assertEqual([], h.emitted())

    def test_handleEvent_profile_subdomains_and_encoded_usernames(self):
        cases = [
            ('https://tr.linkedin.com/in/ay%C5%9Fe-y%C4%B1lmaz-123/', 'LinkedIn (Individual)', 'ayşe-yılmaz-123'),
            ('https://tr-tr.facebook.com/hurriyet', 'Facebook', 'hurriyet'),
            ('https://m.facebook.com/hurriyet', 'Facebook', 'hurriyet'),
            ('https://mobile.twitter.com/Hurriyet', 'Twitter', 'Hurriyet'),
            ('https://old.reddit.com/user/spez', 'Reddit', 'spez'),
            ('https://vk.com/durov', 'VK', 'durov'),
            ('https://vk.com/id1', 'VK', None),
            ('https://eksisozluk1923.com/biri/ssg', 'Ekşi Sözlük', None),
        ]
        for url, network, username in cases:
            with self.subTest(url=url):
                with ModuleHarness(sfp_social, self.default_options) as h:
                    events = h.run('LINKED_URL_EXTERNAL', url)
                    self.assertEqual(f"{network}: <SFURL>{url}</SFURL>", events[0].data)
                    self.assertEqual([username] if username else [], h.data('USERNAME'))
