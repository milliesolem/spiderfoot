"""Live drift checks for sfp_gamingprofiles.

Each test fetches the real page or API the module reads and runs the module's own
parser over it, so a change in what Steam, Roblox, Mojang, Twitch or Kick serve
fails here. The accounts are official or long-standing staff accounts (Valve's
Robin Walker, Roblox's builderman, Mojang's jeb_, Twitch's and Kick's own channels).
Steam and the Roblox username-history and Mojang session endpoints rate limit after
a handful of requests per IP, so they are called at most twice, and a 429 skips
the test instead of failing it (a rate limit says nothing about the format).
"""
import json
import time
import unittest

from modules.sfp_gamingprofiles import (kick_channel, ld_profile, minecraft_textures, parse_meta,
                                        parse_steam_xml)
from test.live.conftest import live_fetch


class TestLiveGamingProfiles(unittest.TestCase):

    def fetch(self, url, pause=0, **kwargs):
        # Mojang's endpoints answer bursts with 429, so its calls are spaced out.
        time.sleep(pause)
        res = live_fetch(url, **kwargs)
        if res['code'] == '429':
            headers = res.get('headers') or {}
            self.skipTest(f"rate limited by {url} (retry-after {headers.get('retry-after')}, "
                          f"x-minecraft-rate-limit-result {headers.get('x-minecraft-rate-limit-result')})")
        return res

    def test_steam_profile_xml(self):
        res = self.fetch('https://steamcommunity.com/id/robinwalker?xml=1')
        self.assertEqual('200', res['code'])
        profile = parse_steam_xml(res['content'])
        self.assertEqual('76561197960435530', profile['steamid64'])
        self.assertEqual('robinwalker', profile['custom_url'])
        self.assertEqual('public', profile['privacy'])
        self.assertEqual('Robin Walker', profile['realname'])
        self.assertTrue(profile['location'].endswith('United States'))
        self.assertEqual('September 12, 2003', profile['member_since'])
        self.assertIn('Valve', profile['groups'])
        self.assertIn('linkfilter/?u=', profile['summary'])

        res = self.fetch('https://steamcommunity.com/id/sfzq9x7kq2noexist?xml=1')
        self.assertEqual('200', res['code'])
        self.assertIsNone(parse_steam_xml(res['content']))

    def test_roblox_lookup_and_details(self):
        res = self.fetch('https://users.roblox.com/v1/usernames/users',
                         headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
                         postData=json.dumps({'usernames': ['builderman'], 'excludeBannedUsers': False}))
        self.assertEqual('200', res['code'])
        user = json.loads(res['content'])['data'][0]
        self.assertEqual({'requestedUsername': 'builderman', 'id': 156, 'name': 'builderman'},
                         {k: user[k] for k in ('requestedUsername', 'id', 'name')})

        res = self.fetch('https://users.roblox.com/v1/usernames/users',
                         headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
                         postData=json.dumps({'usernames': ['sfzq9x7kq2noexist'], 'excludeBannedUsers': False}))
        self.assertEqual({'data': []}, json.loads(res['content']))

        res = self.fetch('https://users.roblox.com/v1/users/156')
        data = json.loads(res['content'])
        for key in ('name', 'displayName', 'description', 'created', 'isBanned', 'hasVerifiedBadge'):
            self.assertIn(key, data)
        self.assertTrue(data['created'].startswith('2006-03-08'))

        res = self.fetch('https://users.roblox.com/v1/users/999999999999')
        self.assertEqual('404', res['code'])

    def test_mojang_profile_and_textures(self):
        res = self.fetch('https://api.mojang.com/users/profiles/minecraft/jeb_')
        self.assertEqual('200', res['code'])
        self.assertEqual({'id': '853c80ef3c3749fdaa49938b674adae6', 'name': 'jeb_'}, json.loads(res['content']))
        self.assertIn(res['headers'].get('x-minecraft-rate-limit-result'), ('UNDER_LIMIT', None))

        res = self.fetch('https://api.mojang.com/users/profiles/minecraft/sfzq9x7kq2noex', pause=2)
        self.assertEqual('404', res['code'])

        res = self.fetch('https://sessionserver.mojang.com/session/minecraft/profile/853c80ef3c3749fdaa49938b674adae6',
                         pause=2)
        self.assertEqual('200', res['code'])
        skin, cape = minecraft_textures(json.loads(res['content']))
        self.assertRegex(skin, r'^https?://textures\.minecraft\.net/texture/[0-9a-f]+$')
        self.assertRegex(cape, r'^https?://textures\.minecraft\.net/texture/[0-9a-f]+$')

    def test_twitch_channel_page(self):
        res = self.fetch('https://www.twitch.tv/twitch')
        self.assertEqual('200', res['code'])
        meta = parse_meta(res['content'])
        self.assertEqual('profile', meta.get('og:type'))
        self.assertEqual('twitch', meta.get('og:profile:username'))
        person = ld_profile(res['content'])['mainEntity']
        self.assertEqual('twitch', person['alternateName'])
        self.assertTrue(person['description'])
        self.assertTrue(all(u.startswith('https://') for u in person['sameAs']))
        self.assertIsInstance(person['interactionStatistic']['userInteractionCount'], int)

        # Twitch answers an unknown login with HTTP 200 and its generic page.
        res = self.fetch('https://www.twitch.tv/sfzq9x7kq2noexist')
        self.assertEqual('200', res['code'])
        meta = parse_meta(res['content'])
        self.assertEqual('website', meta.get('og:type'))
        self.assertNotIn('og:profile:username', meta)

    def test_kick_channel_page(self):
        res = self.fetch('https://kick.com/kick')
        self.assertEqual('200', res['code'])
        meta = parse_meta(res['content'])
        self.assertEqual('KICK Live Stream - Watch Live on KICK', meta.get('og:title'))
        self.assertEqual('https://kick.com/kick', meta.get('og:url'))
        channel = kick_channel(res['content'], 'kick')
        self.assertEqual('kick', channel['slug'])
        self.assertIsInstance(channel['followers_count'], int)
        self.assertIsInstance(channel['verified'], bool)
        for key in ('bio', 'username', 'instagram', 'twitter', 'youtube', 'discord', 'tiktok', 'facebook'):
            self.assertIn(key, channel['user'])
        self.assertEqual('ProfilePage', ld_profile(res['content'])['@type'])

        res = self.fetch('https://kick.com/sfzq9x7kq2noexist')
        self.assertEqual('404', res['code'])
        self.assertIn('Channel Not Found - KICK Streaming', res['content'])
