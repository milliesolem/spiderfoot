# Live drift checks for sfp_discord (run with SF_LIVE=1). Started from the research drafts verified on
# 2026-11-29 from Hetzner FI. The unauthenticated username check is rate limited per IP (a 429 with
# retry_after of about 750 seconds was served after roughly a dozen checks; at 07:11 UTC a single check
# was followed by a 429 with retry_after 1814 and x-ratelimit-scope: shared), so a 429 there checks the
# rate-limit shape the module reads and skips instead of failing.
#
# Bot-token path: the tests that use a token read it from SF_KEY_DISCORD_BOT and skip without it. The token
# is only ever put in the Authorization header, never in an assertion message. Known account: 80088516616269824
# (Danny, the discord.py author and a long-standing staff account, the inviter in invite_r3sSKJJ.json).
import io
import json
import logging
import random
import time
import unittest

import pytest

from modules.sfp_discord import BOT_TOKEN_RE, DISCORD_EPOCH_MS, sfp_discord
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.live.conftest import UA, live_fetch, live_key

API = 'https://discord.com/api'
DANNY = '80088516616269824'


def bot_token():
    """SF_KEY_DISCORD_BOT as the module reads it (trimmed, any "Bot " prefix dropped), or skip.

    A stray space or line break would otherwise make requests quote the whole header value,
    token included, in its InvalidHeader error, which pytest prints with a failing test.
    """
    token = live_key('discord_bot').strip()
    if token[:4].lower() == 'bot ':
        token = token[4:].strip()
    if len(token) > 200 or not BOT_TOKEN_RE.fullmatch(token):
        pytest.skip('SF_KEY_DISCORD_BOT is not in the form Discord issues')
    return token


def random_snowflake():
    """A well-formed id from the last hour with random low bits: almost certainly no account."""
    ms = int(time.time() * 1000) - DISCORD_EPOCH_MS - random.SystemRandom().randint(60000, 3600000)
    return str((ms << 22) | random.SystemRandom().getrandbits(22))


class TestLiveDiscord(unittest.TestCase):

    def test_invite_resolution_shape(self):
        res = live_fetch(f'{API}/v10/invites/discord-developers?with_counts=true&with_expiration=true')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('613425648685547541', data['guild']['id'])
        for key in ('name', 'description', 'vanity_url_code', 'features', 'verification_level', 'nsfw'):
            self.assertIn(key, data['guild'])
        self.assertIsInstance(data['approximate_member_count'], int)
        self.assertIsInstance(data['approximate_presence_count'], int)
        self.assertIn('expires_at', data)

    def test_invite_with_inviter(self):
        res = live_fetch(f'{API}/v10/invites/r3sSKJJ?with_counts=true&with_expiration=true')
        self.assertEqual('200', res['code'])
        inviter = json.loads(res['content'])['inviter']
        self.assertEqual('80088516616269824', inviter['id'])
        self.assertIn('username', inviter)
        self.assertIn('global_name', inviter)

    def test_unknown_invite(self):
        res = live_fetch(f'{API}/v10/invites/sfnoexist0invite9x?with_counts=true')
        self.assertEqual('404', res['code'])
        self.assertEqual(10006, json.loads(res['content'])['code'])

    def test_username_attempt_unauthed(self):
        url = f'{API}/v9/unique-username/username-attempt-unauthed'
        hdr = {'Content-Type': 'application/json'}
        taken = live_fetch(url, headers=hdr, postData=json.dumps({'username': 'danny'}))
        if taken['code'] == '429':
            self.assertIsInstance(json.loads(taken['content'])['retry_after'], (int, float))
            pytest.skip('username check is rate limited from this IP right now')
        self.assertEqual('200', taken['code'])
        self.assertIs(True, json.loads(taken['content'])['taken'])
        free = live_fetch(url, headers=hdr, postData=json.dumps({'username': 'sfzq9x7kq2noexist'}))
        if free['code'] == '429':
            pytest.skip('username check is rate limited from this IP right now')
        self.assertIs(False, json.loads(free['content'])['taken'])

    def test_username_attempt_validation_error(self):
        # Validation runs before the rate limit: a 1-character name still gets the 400 shape.
        res = live_fetch(f'{API}/v9/unique-username/username-attempt-unauthed',
                         headers={'Content-Type': 'application/json'}, postData=json.dumps({'username': 'a'}))
        self.assertEqual('400', res['code'])
        err = json.loads(res['content'])
        self.assertEqual(50035, err['code'])
        self.assertEqual('BASE_TYPE_BAD_LENGTH', err['errors']['username']['_errors'][0]['code'])

    def test_widget(self):
        res = live_fetch(f'{API}/guilds/267624335836053506/widget.json')
        self.assertEqual('200', res['code'])
        data = json.loads(res['content'])
        self.assertEqual('267624335836053506', data['id'])
        self.assertIn('presence_count', data)
        self.assertIn('instant_invite', data)
        off = live_fetch(f'{API}/guilds/613425648685547541/widget.json')
        self.assertEqual('403', off['code'])
        self.assertEqual(50004, json.loads(off['content'])['code'])

    # ------------------------------------------------------------------ bot token path

    def test_bot_routes_need_a_token(self):
        # No secret needed: pins the 401 body the module reads as "token refused"
        res = live_fetch(f'{API}/v10/users/{DANNY}', headers={'Accept': 'application/json'})
        self.assertEqual('401', res['code'])
        self.assertEqual({'message': '401: Unauthorized', 'code': 0}, json.loads(res['content']))

    def test_bot_user_lookup(self):
        hdr = {'Accept': 'application/json', 'Authorization': f"Bot {bot_token()}"}
        res = live_fetch(f'{API}/v10/users/{DANNY}', headers=hdr)
        self.assertEqual('200', res['code'])
        user = json.loads(res['content'])
        self.assertEqual(DANNY, user['id'])
        self.assertEqual('0', user['discriminator'])
        for key in ('username', 'global_name', 'avatar', 'public_flags', 'banner', 'accent_color'):
            self.assertIn(key, user)
        self.assertNotIn('email', user)

        missing = live_fetch(f'{API}/v10/users/{random_snowflake()}', headers=hdr)
        self.assertEqual('404', missing['code'])
        self.assertEqual(10013, json.loads(missing['content'])['code'])

    def test_bot_guild_preview(self):
        hdr = {'Accept': 'application/json', 'Authorization': f"Bot {bot_token()}"}
        guild = json.loads(live_fetch(f'{API}/v10/invites/discord-developers?with_counts=true')['content'])['guild']
        res = live_fetch(f"{API}/v10/guilds/{guild['id']}/preview", headers=hdr)
        data = json.loads(res['content'])
        if 'DISCOVERABLE' in guild['features']:
            self.assertEqual('200', res['code'])
            self.assertEqual(guild['id'], data['id'])
            for key in ('name', 'description', 'features', 'approximate_member_count', 'approximate_presence_count'):
                self.assertIn(key, data)
        else:
            # Not in Server Discovery: the 404 the module treats as "no preview"
            self.assertEqual('404', res['code'])
            self.assertEqual(10004, data['code'])

    def test_module_resolves_a_known_id_and_not_a_random_one_without_logging_the_token(self):
        token = bot_token()
        options = {'_debug': True, '__logging': True, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '',
                   '_genericusers': ''}
        module = sfp_discord()
        module.__name__ = 'sfp_discord'
        module.opts = json.loads(json.dumps(sfp_discord.opts))
        module.setup(SpiderFoot(options), {**options, 'api_key': token, 'fetch_widget': False})
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        events = []
        module.notifyListeners = events.append
        root = SpiderFootEvent('ROOT', 'example.com', '', None)

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger('spiderfoot')
        level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            for uid in (DANNY, random_snowflake()):
                module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{uid}', 'sfp_spider', root))
        finally:
            logger.removeHandler(handler)
            logger.setLevel(level)

        raws = [json.loads(e.data) for e in events if e.eventType == 'RAW_RIR_DATA']
        self.assertEqual(2, len(raws))
        self.assertEqual('danny', raws[0]['profile']['username'])
        self.assertNotIn('profile', raws[1])
        self.assertEqual(['danny'], [e.data for e in events if e.eventType == 'USERNAME'])
        self.assertFalse(token in stream.getvalue(), 'the bot token appeared in the log output')
