# Live drift checks for sfp_telegram (run with SF_LIVE=1). Started from the research drafts verified on
# 2026-11-29 from Hetzner FI; the pagination and invite checks were added with the module.
#
# Bot API path: the tests that use a token read it from SF_KEY_TELEGRAM_BOT and skip without it. The URL holding
# the token is never put in an assertion message and live_fetch does not log. Known chats: @telegram (channel),
# @BotFather (bot) and @pythontelegrambotgroup (supergroup); @levlam is a user, which getChat cannot read by username.
import io
import json
import logging
import random
import re
import string
import unittest

import pytest

from modules.sfp_telegram import BOT_TOKEN_RE, sfp_telegram
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.live.conftest import UA, live_fetch, live_key

TITLE = re.compile(r'<div class="tgme_page_title"[^>]*>\s*<span dir="auto">')
HDR = {'Accept-Language': 'en'}


def bot_token():
    """SF_KEY_TELEGRAM_BOT as the module reads it (trimmed, any "bot" prefix dropped), or skip.

    Anything else could change the URL path the token is sent in, or escape the /bot<token>/ log mask.
    """
    token = live_key('telegram_bot').strip()
    if token[:3].lower() == 'bot' and BOT_TOKEN_RE.fullmatch(token[3:]):
        token = token[3:]
    if not BOT_TOKEN_RE.fullmatch(token):
        pytest.skip('SF_KEY_TELEGRAM_BOT is not in the <digits>:<secret> form BotFather issues')
    return token


class TestLiveTelegram(unittest.TestCase):

    def test_channel_page(self):
        res = live_fetch('https://t.me/telegram', headers=HDR)
        self.assertEqual('200', res['code'])
        self.assertIn('<title>Telegram: View @telegram</title>', res['content'])
        self.assertRegex(res['content'], TITLE)
        self.assertRegex(res['content'], r'<div class="tgme_page_extra">[\d\s]+ subscribers</div>')
        self.assertIn('href="/s/telegram"', res['content'])
        self.assertIn('<meta name="twitter:app:url:iphone" content="tg://resolve?domain=telegram">', res['content'])
        # verified and has_photo
        self.assertIn('class="verified-icon"', res['content'])
        self.assertRegex(res['content'], r'<img class="tgme_page_photo_image" src="https://cdn\d?\.telesco\.pe/')

    def test_bot_page(self):
        res = live_fetch('https://t.me/BotFather', headers=HDR)
        self.assertIn('<title>Telegram: Launch @BotFather</title>', res['content'])
        self.assertIn('>Start Bot</a>', res['content'])
        self.assertRegex(res['content'], r'<div class="tgme_page_extra">[\d\s]+ monthly users</div>')

    def test_group_page(self):
        res = live_fetch('https://t.me/pythontelegrambotgroup', headers=HDR)
        self.assertRegex(res['content'], r'<div class="tgme_page_extra">[\d\s]+ members, [\d\s]+ online</div>')
        self.assertRegex(res['content'], r'<div class="tgme_page_description[^"]*"[^>]*>')

    def test_user_page(self):
        res = live_fetch('https://t.me/levlam', headers=HDR)
        self.assertIn('<title>Telegram: Contact @levlam</title>', res['content'])
        self.assertRegex(res['content'], TITLE)
        self.assertRegex(res['content'], r'<div class="tgme_page_extra">\s*@levlam\s*</div>')
        self.assertIn('>Send Message</a>', res['content'])

    def test_missing_name_has_no_title(self):
        res = live_fetch('https://t.me/sfzq9x7kq2noexist', headers=HDR)
        self.assertEqual('200', res['code'])
        self.assertNotRegex(res['content'], TITLE)
        self.assertIn('tgme_page_icon', res['content'])

    def test_channel_preview(self):
        res = live_fetch('https://t.me/s/durov', headers=HDR)
        self.assertEqual('https://t.me/s/durov', res['realurl'])
        self.assertRegex(res['content'], r'data-post="durov/\d+"')
        self.assertRegex(res['content'], r'<a class="tgme_widget_message_date" href="https://t\.me/durov/\d+"><time datetime="')
        self.assertRegex(res['content'], r'<div class="tgme_widget_message_text[^"]*"[^>]*>')
        # The post text is read up to the footer (or reactions) that follows it
        self.assertRegex(res['content'], r'<div class="tgme_widget_message_(?:footer|reactions)')
        self.assertIn('class="tgme_channel_info_description"', res['content'])

    def test_channel_preview_second_page(self):
        first = live_fetch('https://t.me/s/durov', headers=HDR)
        oldest = min(int(p) for p in re.findall(r'data-post="durov/(\d+)"', first['content']))
        res = live_fetch(f'https://t.me/s/durov?before={oldest}', headers=HDR)
        self.assertEqual('200', res['code'])
        older = [int(p) for p in re.findall(r'data-post="durov/(\d+)"', res['content'])]
        self.assertTrue(older)
        self.assertLess(max(older), oldest)

    def test_preview_of_non_channel_redirects(self):
        res = live_fetch('https://t.me/s/levlam', headers=HDR)
        self.assertEqual('https://t.me/levlam', res['realurl'])

    def test_invalid_invite_has_no_title(self):
        res = live_fetch('https://t.me/joinchat/AAAAAAAAAAAAAAAAAAAAAA', headers=HDR)
        self.assertEqual('200', res['code'])
        self.assertIn('<title>Telegram: Join Group Chat</title>', res['content'])
        self.assertNotRegex(res['content'], TITLE)

    # ------------------------------------------------------------------ Bot API path

    def test_bot_api_refuses_an_unknown_token(self):
        # No secret needed: pins the 401 body the module reads as "token refused"
        res = live_fetch('https://api.telegram.org/bot123456:' + 'A' * 35 + '/getChat?chat_id=%40telegram')
        self.assertEqual('401', res['code'])
        self.assertEqual({'ok': False, 'error_code': 401, 'description': 'Unauthorized'}, json.loads(res['content']))

    def test_bot_api_getchat(self):
        url = f"https://api.telegram.org/bot{bot_token()}/getChat?chat_id=%40"

        def chat(name):
            res = live_fetch(url + name)
            return res['code'], json.loads(res['content'])

        code, data = chat('telegram')
        self.assertEqual('200', code)
        self.assertEqual(('channel', 'telegram'), (data['result']['type'], data['result']['username']))
        self.assertIsInstance(data['result']['id'], int)
        self.assertLess(data['result']['id'], 0)
        self.assertIn('telegram', data['result']['active_usernames'])
        self.assertIn('description', data['result'])

        code, data = chat('BotFather')
        self.assertEqual(('200', 'private', 'BotFather'), (code, data['result']['type'], data['result']['username']))

        code, data = chat('pythontelegrambotgroup')
        self.assertEqual(('200', 'supergroup'), (code, data['result']['type']))

        # A user's @username and a random name both get "chat not found"
        for name in ('levlam', 'sfq' + ''.join(random.SystemRandom().choices(string.ascii_lowercase + string.digits, k=12))):
            code, data = chat(name)
            self.assertEqual(('400', False), (code, data['ok']))
            self.assertIn('chat not found', data['description'])

    def test_module_reads_a_known_channel_and_not_a_random_name_without_logging_the_token(self):
        token = bot_token()
        options = {'_debug': True, '__logging': True, '_useragent': UA, '_fetchtimeout': 20, '_socks1type': '',
                   '_genericusers': ''}
        module = sfp_telegram()
        module.__name__ = 'sfp_telegram'
        module.opts = json.loads(json.dumps(sfp_telegram.opts))
        module.setup(SpiderFoot(options), {**options, 'api_key': token, 'fetch_channel_posts': False})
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
            for name in ('telegram', 'sfq' + ''.join(random.SystemRandom().choices(string.ascii_lowercase + string.digits, k=12))):
                module.handleEvent(SpiderFootEvent('USERNAME', name, 'sfp_test', root))
        finally:
            logger.removeHandler(handler)
            logger.setLevel(level)

        raws = [json.loads(e.data) for e in events if e.eventType == 'RAW_RIR_DATA']
        self.assertEqual(1, len(raws))
        self.assertEqual(('channel', 'telegram'), (raws[0]['bot_api']['type'], raws[0]['bot_api']['username']))
        self.assertEqual(['Telegram (Category: social)\n<SFURL>https://t.me/telegram</SFURL>'],
                         [e.data for e in events if e.eventType == 'ACCOUNT_EXTERNAL_OWNED'])
        text = stream.getvalue()
        self.assertFalse(token in text or token.split(':')[1] in text, 'the Bot API token appeared in the log output')
        self.assertIn('botXXX/getChat', text)
