# Fixtures in fixtures/sfp_telegram/ are trimmed real t.me pages (head metadata and the tgme_page block kept, CDN
# image tokens cut). They were captured with Accept-Language: en from a Hetzner datacenter IP in Helsinki, FI:
#   2026-11-29 05:52-06:02 UTC (re-checked at 06:17 UTC: same markers):
#     tme_channel_telegram.html              GET https://t.me/telegram (channel)
#     tme_bot_BotFather.html                 GET https://t.me/BotFather (bot)
#     tme_group_pythontelegrambotgroup.html  GET https://t.me/pythontelegrambotgroup (public group)
#     tme_user_levlam.html                   GET https://t.me/levlam (user; Telegram's long-standing lead developer)
#     tme_notfound.html                      GET https://t.me/sfzq9x7kq2noexist (unassigned name, still HTTP 200)
#     tme_joinchat_invalid.html              GET https://t.me/joinchat/AAAAAAAAAAAAAAAAAAAAAA (invalid invite, HTTP 200)
#     tme_s_durov.html                       GET https://t.me/s/durov (channel preview; 3 of 20 posts kept: 556, 557, 577)
#   2026-11-29 06:22-06:30 UTC:
#     tme_s_durov_before_556.html            GET https://t.me/s/durov?before=556 (second preview page; posts 538 and 555 kept)
#     tme_channel_durov.html                 GET https://t.me/durov (channel; Telegram founder's official channel)
#   2026-11-29 07:05 UTC (review):
#     tme_s_durov_before_546.html            GET https://t.me/s/durov?before=546 (post 545 kept; it links a Telegram gift
#                                            page, t.me/nft/algorithmcup-7. A link to a student's competition profile
#                                            and his name were cut from the post text)
#   cloudflare_challenge_403.html            a Cloudflare "Just a moment..." challenge (www.faceit.com, 06:01 UTC), standing
#                                            in for any page that is not a t.me page (proxy, captive portal, block page)
# For a user, bot, group or missing name, GET https://t.me/s/{name} is a 302 to https://t.me/{name}, so the
# routes for that case set realurl to the t.me/{name} page.
#
# Bot API path (getChat). No bot token was available, and the Bot API documentation has field tables but no example
# objects, so:
#   botapi_401_unauthorized.json   real: GET https://api.telegram.org/bot123456:AAAA...(35 x A)/getChat?chat_id=@telegram,
#                                  2026-11-29 10:11 UTC from the Hetzner FI host (HTTP 401; a well-formed but unknown token)
#   botapi_404_not_found.json      real: GET https://api.telegram.org/botnotatoken/getChat?chat_id=@telegram, same time (HTTP 404)
#   botapi_400_chat_not_found.json, botapi_403_kicked.json, botapi_429_retry_after.json
#                                  the exact bodies the official Bot API server writes, from github.com/tdlib/telegram-bot-api
#                                  at d94d4fb9 (2026-11-21): Query.cpp JsonQueryError {"ok","error_code","description",
#                                  "parameters"} and set_retry_after_error ("Too Many Requests: retry after N" with
#                                  parameters.retry_after), Client.cpp TdOnCheckChatCallback ("Bad Request: chat not found",
#                                  also what a @username of a user gets) and check_chat_access ("Forbidden: bot was kicked
#                                  from the channel chat")
#   botapi_getchat_channel_telegram.json, botapi_getchat_supergroup_pythontelegrambotgroup.json, botapi_getchat_bot_BotFather.json
#                                  {"ok":true,"result":ChatFullInfo} assembled field by field from the ChatFullInfo table of
#                                  https://core.telegram.org/bots/api (Bot API 10.5, fetched 2026-11-29 10:09 UTC), in the order
#                                  and with the per-type fields of Client::JsonChat::store at the same commit. Titles,
#                                  usernames and the channel description are the ones the real t.me pages above show. Every
#                                  id, linked_chat_id, invite_link, photo file id, the group's description and its second
#                                  active username (ptbgroup_placeholder) are PLACEHOLDERS, not those chats' real values.
#                                  The invite_link, permissions and photo fields (what an admin bot could see) are there to
#                                  prove they are dropped.
# TOKEN is the example token from the docs' "Making requests" section, not a real credential.
import contextlib
import io
import json
import logging
import re
import unittest
from unittest import mock

import requests
import responses

from modules.sfp_telegram import looks_like_person, sfp_telegram
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.logger import SpiderFootLogRedactor, isSecretOption
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

TOKEN = '123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11'
GETCHAT = r'^https://api\.telegram\.org/bot' + re.escape(TOKEN) + r'/getChat\?chat_id=%40'

TELEGRAM_BOT_API = {'id': -1001000000001, 'type': 'channel', 'title': 'Telegram News', 'username': 'telegram',
                    'description': 'The official Telegram on Telegram. Much recursion. Very Telegram. Wow.',
                    'active_usernames': ['telegram']}
GROUP_BOT_API = {'id': -1001000000002, 'type': 'supergroup', 'title': '>>> telegram.Bot()', 'username': 'pythontelegrambotgroup',
                 'description': 'placeholder description: see tme_group_pythontelegrambotgroup.html for the real one',
                 'linked_chat_id': -1001000000003, 'active_usernames': ['pythontelegrambotgroup', 'ptbgroup_placeholder']}
BOTFATHER_BOT_API = {'id': 1000000004, 'type': 'private', 'username': 'BotFather', 'active_usernames': ['BotFather']}


@contextlib.contextmanager
def captured_logs():
    """Every log line SpiderFoot and its modules write, formatted with any traceback, at DEBUG level."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter('%(name)s %(levelname)s %(message)s'))
    handler.setLevel(logging.DEBUG)
    logger = logging.getLogger('spiderfoot')
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        yield stream
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


TELEGRAM_RAW = {'username': 'telegram', 'kind': 'channel', 'title': 'Telegram News', 'verified': True, 'count': 9035016,
                'has_photo': True, 'description': 'The official Telegram on Telegram. Much recursion. Very Telegram. Wow.',
                'links': []}


class TestModuleTelegram(unittest.TestCase):

    def harness(self, **opts):
        h = ModuleHarness(sfp_telegram, self.default_options, opts={**self.default_options, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        # sfscan names each module instance; the recursion guard relies on it.
        h.module.__name__ = 'sfp_telegram'
        return h

    @staticmethod
    def page(h, name, fixture, **kw):
        h.route(r'^https://t\.me/' + name + r'$', text=fixture_text(f'sfp_telegram/{fixture}'), **kw)

    def test_opts(self):
        module = sfp_telegram()
        self.assertEqual(set(module.opts), set(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_telegram()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        self.assertEqual(['USERNAME', 'SOCIAL_MEDIA', 'LINKED_URL_EXTERNAL', 'TARGET_WEB_CONTENT'], sfp_telegram().watchedEvents())

    def test_producedEvents_should_return_list(self):
        self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'SOCIAL_MEDIA', 'HUMAN_NAME', 'DESCRIPTION_ABSTRACT',
                          'LINKED_URL_EXTERNAL', 'RAW_RIR_DATA'], sfp_telegram().producedEvents())

    def test_meta(self):
        meta = sfp_telegram.meta
        # The Bot API token is optional: t.me stays the default path
        self.assertEqual(['apikey-optional'], meta['flags'])
        self.assertEqual('FREE_NOAUTH_UNLIMITED', meta['dataSource']['model'])
        steps = meta['dataSource']['apiKeyInstructions']
        self.assertIsInstance(steps, list)
        self.assertTrue(any('@BotFather' in s for s in steps))
        self.assertEqual('', sfp_telegram.opts['api_key'])

    def test_looks_like_person(self):
        for name in ('Aliaksei Levin', 'Çağrı Öztürk', 'İsmail Şahin Yılmaz', "Ayşe O'Neil-Kaya", 'Павел Дуров'):
            self.assertTrue(looks_like_person(name), name)
        for name in ('BotFather', 'Telegram News 2', '>>> telegram.Bot()', 'levlam', 'ali veli', 'A B', 'One Two Three Four Five',
                     'SUPPORT TEAM', 'Telegram Support', 'John Smith Official', 'Destek Ekibi', 'Resmi Kanal'):
            self.assertFalse(looks_like_person(name), name)

    # ------------------------------------------------------------------ page kinds

    def test_channel_link_is_enriched(self):
        with self.harness(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            social = h.event('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/telegram</SFURL>', module='sfp_social')
            h.module.handleEvent(social)

            self.assertEqual(['https://t.me/telegram'], h.urls())
            self.assertEqual({'Accept-Language': 'en'}, h.requests[0]['headers'])
            self.assertEqual(['DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual(['Telegram channel @telegram (Telegram News): The official Telegram on Telegram. '
                              'Much recursion. Very Telegram. Wow.'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(TELEGRAM_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertTrue(all(e.sourceEvent is social for e in h.events))

    def test_bot_link_is_enriched_without_human_name(self):
        with self.harness() as h:
            self.page(h, 'BotFather', 'tme_bot_BotFather.html')
            h.run('LINKED_URL_EXTERNAL', 'https://telegram.me/BotFather')

            self.assertEqual(['https://t.me/BotFather'], h.urls())
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(('bot', 7945953, True, True), (raw['kind'], raw['count'], raw['verified'], raw['has_photo']))
            self.assertEqual(['Telegram bot @BotFather (BotFather): BotFather is the one bot to rule them all. Use it to '
                              'create new bot accounts and manage your existing bots.'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([], h.data('HUMAN_NAME'))

    def test_group_named_in_page_text_is_reported_with_its_links(self):
        with self.harness() as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            content = h.event('TARGET_WEB_CONTENT', '<p>Questions? Ask in t.me/pythontelegrambotgroup.</p>', module='sfp_spider')
            h.module.handleEvent(content)

            self.assertEqual(['SOCIAL_MEDIA', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA', 'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL'],
                             [e.eventType for e in h.events])
            social = h.emitted('SOCIAL_MEDIA')[0]
            self.assertEqual('Telegram: <SFURL>https://t.me/pythontelegrambotgroup</SFURL>', social.data)
            self.assertIs(content, social.sourceEvent)
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(('group', '>>> telegram.Bot()', 9840, 703), (raw['kind'], raw['title'], raw['count'], raw['online']))
            # The linked off-topic group and the plain-text website in the description
            self.assertEqual(['https://t.me/pythontelegrambottalk', 'https://python-telegram-bot.org'], h.data('LINKED_URL_EXTERNAL'))
            self.assertTrue(all(e.sourceEvent is social for e in h.events[1:]))
            # Groups have no post preview
            self.assertEqual(['https://t.me/pythontelegrambotgroup'], h.urls())

    def test_user_account_for_username(self):
        with self.harness(username_details=True) as h:
            self.page(h, 'levlam', 'tme_user_levlam.html')
            username = h.event('USERNAME', 'levlam')
            h.module.handleEvent(username)

            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'RAW_RIR_DATA', 'HUMAN_NAME'], [e.eventType for e in h.events])
            account = h.events[0]
            self.assertEqual('Telegram (Category: social)\n<SFURL>https://t.me/levlam</SFURL>', account.data)
            self.assertIs(username, account.sourceEvent)
            self.assertEqual(['Aliaksei Levin'], h.data('HUMAN_NAME'))
            self.assertEqual({'username': 'levlam', 'kind': 'user', 'title': 'Aliaksei Levin', 'verified': False,
                              'count': None, 'has_photo': False, 'links': []}, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertTrue(all(e.sourceEvent is account for e in h.events[1:]))

    def test_human_name_option(self):
        for origin in ('USERNAME', 'LINKED_URL_EXTERNAL'):
            with self.subTest(origin=origin), self.harness(emit_human_name=False, username_details=True) as h:
                self.page(h, 'levlam', 'tme_user_levlam.html')
                h.run(origin, 'levlam' if origin == 'USERNAME' else 'https://t.me/levlam')
                self.assertEqual([], h.data('HUMAN_NAME'))
                self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    # ---- username-only matches and accounts linked from the target ----

    def test_username_only_match_reports_no_personal_details(self):
        # The account named like a USERNAME may be a namesake's: its display name and the sites its
        # bio and posts link to are not reported (sfp_gamingprofiles' rule), only the account, its
        # description and the raw data.
        self.assertFalse(sfp_telegram.opts['username_details'])
        with self.harness() as h:
            self.page(h, 'levlam', 'tme_user_levlam.html')
            h.run('USERNAME', 'levlam')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual('Aliaksei Levin', json.loads(h.data('RAW_RIR_DATA')[0])['title'])
        with self.harness() as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            h.run('USERNAME', 'pythontelegrambotgroup')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual(['https://t.me/pythontelegrambottalk', 'https://python-telegram-bot.org'],
                             json.loads(h.data('RAW_RIR_DATA')[0])['links'])
        with self.harness(max_preview_pages=3) as h:
            self.route_durov(h)
            h.route(r't\.me/s/durov\?before=538$', text=fixture_text('sfp_telegram/tme_s_durov_before_556.html'))
            h.run('USERNAME', 'durov')
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))
            self.assertIn('https://telegram.org/safety', json.loads(h.data('RAW_RIR_DATA')[0])['post_links'])
            self.assertLessEqual(h.types(), {'ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'})

    def test_username_details_option_reports_them(self):
        with self.harness(username_details=True) as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            h.run('USERNAME', 'pythontelegrambotgroup')
            account = h.emitted('ACCOUNT_EXTERNAL_OWNED')[0]
            self.assertEqual(['https://t.me/pythontelegrambottalk', 'https://python-telegram-bot.org'], h.data('LINKED_URL_EXTERNAL'))
            self.assertTrue(all(e.sourceEvent is account for e in h.emitted('LINKED_URL_EXTERNAL')))
        with self.harness(max_preview_pages=3, username_details=True) as h:
            self.route_durov(h)
            h.route(r't\.me/s/durov\?before=538$', text=fixture_text('sfp_telegram/tme_s_durov_before_556.html'))
            h.run('USERNAME', 'durov')
            self.assertEqual(['https://telegram.org/safety'], h.data('LINKED_URL_EXTERNAL'))

    def test_account_linked_from_the_target_keeps_its_details(self):
        for origin, data in (('LINKED_URL_EXTERNAL', 'https://t.me/levlam'),
                             ('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/levlam</SFURL>'),
                             ('TARGET_WEB_CONTENT', '<p>Write to me: t.me/levlam</p>')):
            with self.subTest(origin=origin), self.harness() as h:
                self.page(h, 'levlam', 'tme_user_levlam.html')
                link = h.event(origin, data, module='sfp_spider')
                h.module.handleEvent(link)
                self.assertEqual(['Aliaksei Levin'], h.data('HUMAN_NAME'))
                self.assertEqual([], h.data('ACCOUNT_EXTERNAL_OWNED'))
                parent = h.emitted('SOCIAL_MEDIA')[0] if origin == 'TARGET_WEB_CONTENT' else link
                self.assertIs(parent, h.emitted('HUMAN_NAME')[0].sourceEvent)

    def test_details_held_back_from_a_username_match_follow_a_later_link(self):
        # The same account is often reached both ways (a USERNAME from an e-mail address, and a
        # link on the target's pages). Whichever comes first, the linked account gets its details,
        # from the one fetch.
        with self.harness() as h:
            self.page(h, 'levlam', 'tme_user_levlam.html')
            h.run('USERNAME', 'levlam')
            self.assertEqual([], h.data('HUMAN_NAME'))
            link = h.event('LINKED_URL_EXTERNAL', 'https://t.me/LevLam', module='sfp_spider')
            h.module.handleEvent(link)
            self.assertEqual(['Aliaksei Levin'], h.data('HUMAN_NAME'))
            self.assertIs(link, h.emitted('HUMAN_NAME')[0].sourceEvent)
            # Reported once.
            h.run('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/levlam</SFURL>')
            self.assertEqual(1, len(h.data('HUMAN_NAME')))
            self.assertEqual(['https://t.me/levlam'], h.urls())
        with self.harness() as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            h.run('USERNAME', 'pythontelegrambotgroup')
            content = h.event('TARGET_WEB_CONTENT', '<p>Questions? Ask in t.me/pythontelegrambotgroup.</p>', module='sfp_spider')
            h.module.handleEvent(content)
            social = h.emitted('SOCIAL_MEDIA')[0]
            self.assertIs(content, social.sourceEvent)
            self.assertEqual(['https://t.me/pythontelegrambottalk', 'https://python-telegram-bot.org'], h.data('LINKED_URL_EXTERNAL'))
            self.assertTrue(all(e.sourceEvent is social for e in h.emitted('LINKED_URL_EXTERNAL')))
            self.assertEqual(['https://t.me/pythontelegrambotgroup'], h.urls())

    def test_account_url_is_the_username_as_looked_up(self):
        # The page spells the name "BotFather"; the account keeps the USERNAME's spelling so that
        # it merges with what sfp_accounts and sfp_tool_userscanner report (top of sfp_accounts.py).
        with self.harness() as h:
            self.page(h, 'botfather', 'tme_bot_BotFather.html')
            h.run('USERNAME', 'botfather')
            self.assertEqual(['Telegram (Category: social)\n<SFURL>https://t.me/botfather</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            # What the page says about the account keeps the page's spelling.
            self.assertTrue(all('@BotFather' in d for d in h.data('DESCRIPTION_ABSTRACT')))

    # ------------------------------------------------------------------ not found and false positives

    def test_unassigned_name_is_not_found(self):
        with self.harness() as h:
            self.page(h, 'sfzq9x7kq2noexist', 'tme_notfound.html')
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(1, len(h.requests))

    def test_page_about_another_name_is_ignored(self):
        # e.g. a redirect or cached page for a different account
        with self.harness() as h:
            self.page(h, 'levlamx', 'tme_user_levlam.html')
            self.assertEqual([], h.run('USERNAME', 'levlamx'))

    def test_page_that_is_not_a_telegram_page_is_an_error_not_a_miss(self):
        # The same page would come back for every name, so t.me is not asked again this scan
        with self.harness() as h:
            h.route(r't\.me/', text=fixture_text('sfp_telegram/cloudflare_challenge_403.html'))
            with mock.patch.object(h.module, 'error') as error:
                self.assertEqual([], h.run('USERNAME', 'levlam'))
                self.assertEqual([], h.run('USERNAME', 'durov'))
            self.assertEqual(1, error.call_count)
            self.assertEqual(['https://t.me/levlam'], h.urls())

    def test_challenge_stops_tme_lookups(self):
        challenge = fixture_text('sfp_telegram/cloudflare_challenge_403.html')
        for code in (403, 503):
            with self.harness() as h:
                h.route(r'^https://t\.me/levlam$', text=challenge, code=code, headers={'cf-mitigated': 'challenge'})
                self.page(h, 'durov', 'tme_channel_durov.html')
                with mock.patch.object(h.module, 'error') as error:
                    self.assertEqual([], h.run('USERNAME', 'levlam'), code)
                    self.assertEqual([], h.run('USERNAME', 'durov'), code)
                self.assertEqual(['https://t.me/levlam'], h.urls(), code)
                self.assertEqual(1, error.call_count, code)
                self.assertIn('does not solve challenges', error.call_args[0][0])

    def test_reply_from_another_host_or_over_http_is_not_read_as_a_tme_page(self):
        # Even a real t.me page is not used when it did not come from https://t.me; other names are still looked up
        for realurl in ('https://portal.example/t.me/levlam', 'http://t.me/levlam', 'https://t.me.portal.example/levlam',
                        'https://telegram.org/'):
            with self.harness(fetch_channel_posts=False) as h:
                h.route(r'^https://t\.me/levlam$', text=fixture_text('sfp_telegram/tme_user_levlam.html'), realurl=realurl)
                self.page(h, 'durov', 'tme_channel_durov.html')
                with mock.patch.object(h.module, 'error') as error:
                    self.assertEqual([], h.run('USERNAME', 'levlam'), realurl)
                    h.run('USERNAME', 'durov')
                error.assert_not_called()
                self.assertEqual(['https://t.me/levlam', 'https://t.me/durov'], h.urls(), realurl)
                self.assertEqual(['durov'], [json.loads(d)['username'] for d in h.data('RAW_RIR_DATA')], realurl)

    def test_non_200_and_failed_fetches_emit_nothing(self):
        with self.harness() as h:
            h.route(r't\.me/levlam$', text='', code=502)
            self.assertEqual([], h.run('USERNAME', 'levlam'))
            self.assertEqual([], h.run('USERNAME', 'durov'))  # unrouted: no response
            self.assertEqual(2, len(h.requests))

    def test_rate_limit_disables_lookups(self):
        with self.harness() as h:
            h.route(r't\.me/', text='', code=429)
            with mock.patch.object(h.module, 'error') as error:
                h.run('USERNAME', 'levlam')
                h.run('USERNAME', 'durov')
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, error.call_count)

    def test_usernames_that_cannot_be_telegram_names_are_not_looked_up(self):
        with self.harness() as h:
            for name in ('abc', 'user@example.com', '12345678', 'admin', 'support', 'ends_', '1abcdef', 'has space',
                         'joinchat', 'x' * 33, 'dash-name'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_check_usernames_off(self):
        with self.harness(check_usernames=False) as h:
            h.run('USERNAME', 'levlam')
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ links

    def test_link_forms_in_page_text(self):
        with self.harness() as h:
            h.route(r't\.me/', text=fixture_text('sfp_telegram/tme_notfound.html'))
            h.run('TARGET_WEB_CONTENT',
                  'https://t.me/durov/577 t.me/s/telegram https://telegram.me/BotFather telegram.dog/levlam '
                  'pythontelegrambotgroup.t.me <a href="tg://resolve?domain=pavelchan">app</a> '
                  'https://t.me/share/url?url=x https://t.me/addstickers/Animals https://t.me/+42777 '
                  'www.t.me example.org/t.me/notthis')
            self.assertEqual(['https://t.me/durov', 'https://t.me/telegram', 'https://t.me/BotFather', 'https://t.me/levlam',
                              'https://t.me/pythontelegrambotgroup', 'https://t.me/pavelchan'], h.urls())

    def test_http_links_in_href_attributes_are_left_to_linked_url_events(self):
        with self.harness() as h:
            h.run('TARGET_WEB_CONTENT', '<a href="https://t.me/durov">Telegram</a>')
            # Also when the link text repeats the name: sfp_social reports that link as SOCIAL_MEDIA already
            h.run('TARGET_WEB_CONTENT', '<a href="https://telegram.me/levlam">t.me/levlam</a> <a href="//t.me/BotFather">botfather.t.me</a>')
            self.assertEqual([], h.requests)

    def test_subdomain_links_in_text(self):
        with self.harness() as h:
            h.route(r't\.me/', text=fixture_text('sfp_telegram/tme_notfound.html'))
            # An email address is not a link, a sentence may end after one, another host is not Telegram
            h.run('TARGET_WEB_CONTENT', 'Write to bob@abcd.t.me or join durov.t.me. Not levlam.t.me.example.com')
            self.assertEqual(['https://t.me/durov'], h.urls())

    def test_name_is_looked_up_once_per_scan(self):
        with self.harness(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            h.run('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/telegram</SFURL>')
            h.run('USERNAME', 'Telegram')
            h.run('TARGET_WEB_CONTENT', 'telegram.t.me')
            self.assertEqual(1, len(h.requests))

    def test_other_networks_and_hosts_are_ignored(self):
        with self.harness() as h:
            h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://t.me/telegram</SFURL>')
            h.run('LINKED_URL_EXTERNAL', 'https://example.org/t.me/telegram')
            h.run('LINKED_URL_EXTERNAL', 'https://nott.me/telegram')
            self.assertEqual([], h.requests)

    def test_invalid_invite_found_on_target_is_checked_and_dropped(self):
        with self.harness() as h:
            h.route(r't\.me/joinchat/', text=fixture_text('sfp_telegram/tme_joinchat_invalid.html'))
            h.run('TARGET_WEB_CONTENT', 'Join: https://t.me/joinchat/AAAAAAAAAAAAAAAAAAAAAA or t.me/+BBBBBBBBBBBBBBBB')
            h.run('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/+AAAAAAAAAAAAAAAAAAAAAA</SFURL>')
            self.assertEqual(['https://t.me/joinchat/AAAAAAAAAAAAAAAAAAAAAA', 'https://t.me/joinchat/BBBBBBBBBBBBBBBB'], h.urls())
            self.assertEqual([], h.events)

    def test_phone_number_links_are_never_resolved(self):
        with self.harness() as h:
            h.run('TARGET_WEB_CONTENT', 'Call t.me/+905321234567 or https://t.me/+4477009001234567')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/+4477009001234567')
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ channel preview

    def route_durov(self, h):
        self.page(h, 'durov', 'tme_channel_durov.html')
        h.route(r't\.me/s/durov$', text=fixture_text('sfp_telegram/tme_s_durov.html'))
        h.route(r't\.me/s/durov\?before=556$', text=fixture_text('sfp_telegram/tme_s_durov_before_556.html'))

    def test_channel_preview_is_read(self):
        with self.harness() as h:
            self.route_durov(h)
            h.run('USERNAME', 'durov')

            self.assertEqual(['https://t.me/durov', 'https://t.me/s/durov'], h.urls())
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual(['Telegram channel @durov (Pavel Durov): Founder/CEO/Owner of Telegram. Founder of TON/Gram. '
                              'Half-part troll.'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({
                'username': 'durov', 'kind': 'channel', 'title': 'Pavel Durov', 'verified': True, 'count': 9849362,
                'has_photo': True, 'description': 'Founder/CEO/Owner of Telegram.\nFounder of TON/Gram.\nHalf-part troll.',
                'links': [],
                'first_post': '2026-11-11T12:27:06+00:00', 'last_post': '2026-11-28T17:02:19+00:00',
                'post_ids': [556, 557, 577],
                'mentions': ['TotalGlitchBot', 'cointelegraph', 'totalglitch_en'],
                'post_links': ['https://t.me/cointelegraph/73166', 'https://t.me/TotalGlitchBot?startapp',
                               'https://t.me/totalglitch_en/121'],
            }, json.loads(h.data('RAW_RIR_DATA')[0]))
            # Links to other Telegram chats stay in the raw data; posts on page 1 link nowhere else
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))
            # Durov's personal channel is not a person's profile page
            self.assertEqual([], h.data('HUMAN_NAME'))

    def test_channel_preview_pages_and_external_post_links(self):
        with self.harness(max_preview_pages=3) as h:
            self.route_durov(h)
            h.route(r't\.me/s/durov\?before=538$', text=fixture_text('sfp_telegram/tme_s_durov_before_556.html'))
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/durov')

            # The third page repeats the second (no older posts), so reading stops there
            self.assertEqual(['https://t.me/durov', 'https://t.me/s/durov', 'https://t.me/s/durov?before=556',
                              'https://t.me/s/durov?before=538'], h.urls())
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual([538, 555, 556, 557, 577], raw['post_ids'])
            self.assertEqual('2026-08-04T15:20:04+00:00', raw['first_post'])
            self.assertEqual(['https://telegram.org/safety'], h.data('LINKED_URL_EXTERNAL'))

    def test_post_links_are_capped(self):
        with self.harness(max_preview_pages=2, max_post_links=3) as h:
            self.route_durov(h)
            h.run('USERNAME', 'durov')
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(3, len(raw['post_links']))
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))

    def test_telegram_links_in_posts_that_name_no_account_stay_in_raw_data(self):
        with self.harness() as h:
            self.page(h, 'durov', 'tme_channel_durov.html')
            # The ?before=546 capture stands in for the first preview page; pages are parsed alike
            h.route(r't\.me/s/durov$', text=fixture_text('sfp_telegram/tme_s_durov_before_546.html'))
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/durov')

            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual([545], raw['post_ids'])
            self.assertEqual(('2026-08-30T09:10:19+00:00', '2026-08-30T09:10:19+00:00'), (raw['first_post'], raw['last_post']))
            # t.me/nft/... is a Telegram gift page, not an account and not another site
            self.assertEqual(['https://t.me/nft/algorithmcup-7'], raw['post_links'])
            self.assertEqual([], raw['mentions'])
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))

    def test_channel_posts_option_off(self):
        with self.harness(fetch_channel_posts=False) as h:
            self.route_durov(h)
            h.run('USERNAME', 'durov')
            self.assertEqual(['https://t.me/durov'], h.urls())
            self.assertNotIn('post_ids', json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_preview_redirect_means_no_preview(self):
        with self.harness() as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            h.route(r't\.me/s/telegram$', text=fixture_text('sfp_telegram/tme_channel_telegram.html'), realurl='https://t.me/telegram')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            self.assertEqual(['https://t.me/telegram', 'https://t.me/s/telegram'], h.urls())
            self.assertEqual(TELEGRAM_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))

    # ------------------------------------------------------------------ recursion

    def test_recursion_guard_stops_lookups_of_own_findings(self):
        with self.harness() as h:
            self.route_durov(h)
            h.run('USERNAME', 'durov')
            mine = h.emitted('RAW_RIR_DATA')[0]
            # A post link this module reported comes back through sfp_social as SOCIAL_MEDIA and USERNAME
            link = h.event('LINKED_URL_EXTERNAL', 'https://t.me/cointelegraph', source=mine, module='sfp_telegram')
            social = h.event('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/cointelegraph</SFURL>', source=link, module='sfp_social')
            username = h.event('USERNAME', 'cointelegraph', source=link, module='sfp_social')
            before = len(h.requests)
            h.module.handleEvent(link)
            h.module.handleEvent(social)
            h.module.handleEvent(username)
            self.assertEqual(before, len(h.requests))

    def test_recursion_guard_walks_three_parents_up(self):
        def chain(h, modules):
            evt = h.event('RAW_RIR_DATA', '{}', module='sfp_telegram')
            for module in modules:
                evt = h.event('LINKED_URL_EXTERNAL', 'https://example.org/', source=evt, module=module)
            return evt

        with self.harness() as h:
            self.page(h, 'levlam', 'tme_user_levlam.html')
            # Own event as the third parent: not looked up
            h.module.handleEvent(h.event('USERNAME', 'levlam', source=chain(h, ['sfp_a', 'sfp_b']), module='sfp_c'))
            self.assertEqual([], h.requests)
            # Four levels up is far enough away
            h.module.handleEvent(h.event('USERNAME', 'levlam', source=chain(h, ['sfp_a', 'sfp_b', 'sfp_c']), module='sfp_d'))
            self.assertEqual(1, len(h.requests))

    # ------------------------------------------------------------------ Bot API token

    def bot(self, **opts):
        return self.harness(api_key=TOKEN, **opts)

    def route_chat(self, h, name, fixture, **kw):
        h.route(GETCHAT + name + '$', text=fixture_text(f'sfp_telegram/{fixture}'), **kw)

    def test_without_a_token_the_bot_api_is_never_called(self):
        with self.harness(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            self.assertEqual(['https://t.me/telegram'], h.urls())
            self.assertEqual(TELEGRAM_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_channel_is_also_read_with_getchat(self):
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.route_chat(h, 'telegram', 'botapi_getchat_channel_telegram.json')
            social = h.event('SOCIAL_MEDIA', 'Telegram: <SFURL>https://t.me/telegram</SFURL>', module='sfp_social')
            h.module.handleEvent(social)

            # t.me first, then the official URL form
            self.assertEqual(['https://t.me/telegram', f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram'], h.urls())
            self.assertEqual({'Accept': 'application/json'}, h.requests[1]['headers'])
            self.assertEqual('GET', h.requests[1]['method'])
            self.assertEqual(['DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual({**TELEGRAM_RAW, 'bot_api': TELEGRAM_BOT_API}, json.loads(h.data('RAW_RIR_DATA')[0]))
            # What an admin bot could see, and the photo file ids, are dropped
            for event in h.events:
                for value in ('PLACEHOLDERinvite', 'placeholder-channel', 'accepted_gift_types', TOKEN):
                    self.assertNotIn(value, event.data)

    def test_supergroup_linked_chat_and_active_usernames(self):
        with self.bot() as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            self.route_chat(h, 'pythontelegrambotgroup', 'botapi_getchat_supergroup_pythontelegrambotgroup.json')
            h.run('USERNAME', 'pythontelegrambotgroup')

            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(GROUP_BOT_API, raw['bot_api'])
            self.assertEqual(('group', 9840), (raw['kind'], raw['count']))
            self.assertNotIn('permissions', json.dumps(raw))
            # Found by username only, so its links are held back ...
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))
            # Another active username of the same chat is not looked up again
            before = len(h.requests)
            h.run('USERNAME', 'ptbgroup_placeholder')
            self.assertEqual([], h.data('LINKED_URL_EXTERNAL'))
            link = h.event('LINKED_URL_EXTERNAL', 'https://t.me/ptbgroup_placeholder', module='sfp_spider')
            h.module.handleEvent(link)
            self.assertEqual(before, len(h.requests))
            # ... until a link on the target's pages leads to the chat by that other name.
            self.assertEqual(['https://t.me/pythontelegrambottalk', 'https://python-telegram-bot.org'], h.data('LINKED_URL_EXTERNAL'))
            self.assertTrue(all(e.sourceEvent is link for e in h.emitted('LINKED_URL_EXTERNAL')))

    def test_bot_is_read_with_getchat(self):
        with self.bot() as h:
            self.page(h, 'BotFather', 'tme_bot_BotFather.html')
            self.route_chat(h, 'BotFather', 'botapi_getchat_bot_BotFather.json')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/BotFather')
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(BOTFATHER_BOT_API, raw['bot_api'])
            self.assertEqual('bot', raw['kind'])
            self.assertEqual([], h.data('HUMAN_NAME'))

    def test_users_are_never_sent_to_getchat(self):
        # The Bot API answers "chat not found" for a user's @username, so the request is not made
        with self.bot() as h:
            self.page(h, 'levlam', 'tme_user_levlam.html')
            h.run('USERNAME', 'levlam')
            self.assertEqual(['https://t.me/levlam'], h.urls())
            self.assertNotIn('bot_api', json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_names_that_are_not_in_use_are_never_sent_to_getchat(self):
        with self.bot() as h:
            self.page(h, 'sfzq9x7kq2noexist', 'tme_notfound.html')
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(['https://t.me/sfzq9x7kq2noexist'], h.urls())

    def test_chat_not_found_adds_nothing_and_keeps_the_bot_api_on(self):
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            self.route_chat(h, 'pythontelegrambotgroup', 'botapi_400_chat_not_found.json', code=400)
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.route_chat(h, 'telegram', 'botapi_getchat_channel_telegram.json')
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/pythontelegrambotgroup')
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            error.assert_not_called()
            raws = [json.loads(d) for d in h.data('RAW_RIR_DATA')]
            self.assertNotIn('bot_api', raws[0])
            self.assertEqual(TELEGRAM_BOT_API, raws[1]['bot_api'])

    def test_refused_token_stops_only_the_bot_api(self):
        for fixture, code in (('botapi_401_unauthorized.json', 401), ('botapi_404_not_found.json', 404)):
            with self.bot(fetch_channel_posts=False) as h:
                self.page(h, 'telegram', 'tme_channel_telegram.html')
                self.page(h, 'BotFather', 'tme_bot_BotFather.html')
                h.route(GETCHAT, text=fixture_text(f'sfp_telegram/{fixture}'), code=code)
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/BotFather')
                self.assertEqual(1, error.call_count, fixture)
                message = error.call_args[0][0]
                self.assertIn(f'HTTP {code}: ', message)
                self.assertNotIn(TOKEN, message)
                # One getChat; both t.me pages are still read and reported
                self.assertEqual(['https://t.me/telegram', f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram',
                                  'https://t.me/BotFather'], h.urls(), fixture)
                self.assertEqual(2, len(h.data('RAW_RIR_DATA')), fixture)
                self.assertFalse(any('bot_api' in d for d in h.data('RAW_RIR_DATA')), fixture)

    def test_403_is_about_that_chat_only(self):
        # telegram-bot-api check_chat_access answers 403 when the bot was kicked from (or is not in) that chat:
        # the token is fine and other chats are still read
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'durov', 'tme_channel_durov.html')
            self.route_chat(h, 'durov', 'botapi_403_kicked.json', code=403)
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.route_chat(h, 'telegram', 'botapi_getchat_channel_telegram.json')
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/durov')
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            error.assert_not_called()
            self.assertFalse(h.module.botDisabled)
            self.assertEqual([None, TELEGRAM_BOT_API], [json.loads(d).get('bot_api') for d in h.data('RAW_RIR_DATA')])

    def test_rate_limit_with_long_retry_stops_the_bot_api(self):
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.page(h, 'BotFather', 'tme_bot_BotFather.html')
            h.route(GETCHAT, text=fixture_text('sfp_telegram/botapi_429_retry_after.json'), code=429)
            with mock.patch('modules.sfp_telegram.time.sleep') as sleep, mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/BotFather')
                sleep.assert_not_called()
            self.assertEqual(1, error.call_count)
            self.assertIn('retry after 17 seconds', error.call_args[0][0])
            self.assertEqual(1, len([u for u in h.urls() if 'api.telegram.org' in u]))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            # t.me is a separate limit and carries on
            self.assertFalse(h.module.disabled)

    def test_rate_limit_with_short_retry_waits_once(self):
        limited = fixture_json('sfp_telegram/botapi_429_retry_after.json')
        limited['parameters']['retry_after'] = 1
        answers = [response(json_body=limited, code=429),
                   response(content=fixture_text('sfp_telegram/botapi_getchat_channel_telegram.json'))]
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            h.route(GETCHAT, lambda url, kw: answers.pop(0))
            with mock.patch('modules.sfp_telegram.time.sleep') as sleep:
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
                sleep.assert_called_once_with(1.0)
            self.assertEqual(TELEGRAM_BOT_API, json.loads(h.data('RAW_RIR_DATA')[0])['bot_api'])
            self.assertEqual(1, h.module.botLookups)

    def test_challenge_or_malformed_reply_stops_the_bot_api(self):
        challenge = fixture_text('sfp_telegram/cloudflare_challenge_403.html')
        for kw in ({'text': challenge, 'code': 403, 'headers': {'cf-mitigated': 'challenge'}},
                   {'text': challenge, 'code': 200},
                   {'text': '{"ok":true,"result":{"id":-10010', 'code': 200},
                   {'text': '{"result": {}}', 'code': 200}):
            with self.bot(fetch_channel_posts=False) as h:
                self.page(h, 'telegram', 'tme_channel_telegram.html')
                self.page(h, 'BotFather', 'tme_bot_BotFather.html')
                h.route(GETCHAT, **kw)
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/BotFather')
                self.assertEqual(1, error.call_count, kw)
                self.assertEqual(1, len([u for u in h.urls() if 'api.telegram.org' in u]), kw)
                self.assertEqual(TELEGRAM_RAW, json.loads(h.data('RAW_RIR_DATA')[0]), kw)

    def test_server_errors_and_failed_connections_skip_only_that_chat(self):
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.page(h, 'BotFather', 'tme_bot_BotFather.html')
            self.page(h, 'pythontelegrambotgroup', 'tme_group_pythontelegrambotgroup.html')
            self.route_chat(h, 'telegram', 'botapi_400_chat_not_found.json', code=502)
            # BotFather: unrouted, so no response at all
            self.route_chat(h, 'pythontelegrambotgroup', 'botapi_getchat_supergroup_pythontelegrambotgroup.json')
            for name in ('telegram', 'BotFather', 'pythontelegrambotgroup'):
                h.run('LINKED_URL_EXTERNAL', f'https://t.me/{name}')
            self.assertEqual([None, None, GROUP_BOT_API], [json.loads(d).get('bot_api') for d in h.data('RAW_RIR_DATA')])

    def test_getchat_reply_about_another_chat_is_ignored(self):
        with self.bot(fetch_channel_posts=False) as h:
            self.page(h, 'durov', 'tme_channel_durov.html')
            self.route_chat(h, 'durov', 'botapi_getchat_channel_telegram.json')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/durov')
            self.assertNotIn('bot_api', json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_malformed_token_is_never_sent(self):
        arabic = ''.join(chr(0x0660 + int(c)) for c in '123456') + TOKEN[6:]
        fullwidth = ''.join(chr(0xFF10 + int(c)) for c in '123456') + TOKEN[6:]
        for bad in ('not a token', TOKEN + '/getMe?x=', TOKEN + '\n', '123456:short', '123456:' + 'A' * 35 + '#frag',
                    TOKEN.replace(':', '%3A'), arabic, fullwidth, 'bot' + arabic, TOKEN.replace('-', '\n', 1)):
            with self.harness(api_key=bad, fetch_channel_posts=False) as h:
                self.page(h, 'telegram', 'tme_channel_telegram.html')
                self.page(h, 'durov', 'tme_channel_durov.html')
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
                    h.run('LINKED_URL_EXTERNAL', 'https://t.me/durov')
                if bad.strip() == TOKEN:
                    # Surrounding whitespace is trimmed: that one is a good token
                    continue
                self.assertEqual(['https://t.me/telegram', 'https://t.me/durov'], h.urls(), bad)
                self.assertEqual(1, error.call_count, bad)
                self.assertNotIn(bad.strip(), error.call_args[0][0])
                self.assertEqual(TELEGRAM_RAW, json.loads(h.data('RAW_RIR_DATA')[0]), bad)

    def test_token_pasted_with_the_bot_prefix(self):
        with self.harness(api_key=f' bot{TOKEN} ', fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.route_chat(h, 'telegram', 'botapi_getchat_channel_telegram.json')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            self.assertEqual(f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram', h.urls()[-1])

    def test_names_with_non_ascii_letters_or_a_line_break_are_not_looked_up(self):
        # re.I lets [A-Za-z] in the link pattern match İ, ı, ſ and the Kelvin sign; Telegram names are ASCII
        with self.bot() as h:
            h.run('TARGET_WEB_CONTENT', 'Kanalımız: t.me/kanal\u0131m, t.me/\u0130stanbul_haber ve t.me/\u212aelvin_tr')
            for name in ('durov\n', '\u0130stanbul', 'istanbu\u0131', '\u212aelvin'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_page_naming_itself_in_non_ascii_letters_is_ignored(self):
        # "\u212a".lower() == "k": a page whose @name only matches after lowercasing is not about this name
        page = fixture_text('sfp_telegram/tme_user_levlam.html').replace('@levlam', '@levlam\u212a')
        page = re.sub(r'tg://resolve\?domain=levlam', 'tg://resolve?domain=other', page)
        with self.bot() as h:
            h.route(r'^https://t\.me/levlamk$', text=page)
            self.assertEqual([], h.run('USERNAME', 'levlamk'))

    def test_bot_lookups_are_capped(self):
        with self.bot(max_bot_lookups=1, fetch_channel_posts=False) as h:
            self.page(h, 'telegram', 'tme_channel_telegram.html')
            self.page(h, 'BotFather', 'tme_bot_BotFather.html')
            h.route(GETCHAT, text=fixture_text('sfp_telegram/botapi_400_chat_not_found.json'), code=400)
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
            h.run('LINKED_URL_EXTERNAL', 'https://t.me/BotFather')
            self.assertEqual(1, len([u for u in h.urls() if 'api.telegram.org' in u]))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))

    # ------------------------------------------------------------------ the token stays secret

    def test_sflib_masks_the_bot_path_form(self):
        sf = SpiderFoot(self.default_options)
        url = f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram'
        self.assertEqual('https://api.telegram.org/botXXX/getChat?chat_id=%40telegram', sf.removeUrlCreds(url))
        self.assertEqual('https://api.telegram.org/file/botXXX/photos/a.jpg',
                         sf.removeUrlCreds(f'https://api.telegram.org/file/bot{TOKEN}/photos/a.jpg'))
        # The scan log redactor treats this module's option as a secret, tracebacks included
        self.assertTrue(isSecretOption('sfp_telegram:api_key'))
        redactor = SpiderFootLogRedactor({'__modules__': {'sfp_telegram': {'opts': {'api_key': TOKEN}}}},
                                         scanConfigLookup=lambda scanId: {})
        record = logging.LogRecord('spiderfoot.sfp_telegram', logging.ERROR, __file__, 1, f'oops {TOKEN}', None, None)
        redactor.filter(record)
        self.assertNotIn(TOKEN, record.getMessage())

    def test_token_never_appears_in_log_output(self):
        with captured_logs() as logs:
            with self.bot() as h:
                self.route_durov(h)
                self.route_chat(h, 'durov', 'botapi_400_chat_not_found.json', code=400)
                self.page(h, 'telegram', 'tme_channel_telegram.html')
                h.route(GETCHAT + 'telegram$', text=fixture_text('sfp_telegram/botapi_401_unauthorized.json'), code=401)
                h.run('USERNAME', 'durov')
                h.run('LINKED_URL_EXTERNAL', 'https://t.me/telegram')
        text = logs.getvalue()
        self.assertIn('The Telegram Bot API has no chat for @durov: HTTP 400 Bad Request: chat not found', text)
        self.assertIn('The Telegram Bot API refused the token (HTTP 401: Unauthorized)', text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(TOKEN.split(':')[1], text)

    def real_module(self, **opts):
        """sfp_telegram on a real SpiderFoot object, so requests go through sflib.fetchUrl (mocked by responses)."""
        options = {**self.default_options, '_debug': True}
        module = sfp_telegram()
        module.__name__ = 'sfp_telegram'
        module.opts = json.loads(json.dumps(sfp_telegram.opts))
        module.setup(SpiderFoot(options), {**options, **opts})
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        events = []
        module.notifyListeners = events.append
        return module, events

    @responses.activate
    def test_real_fetch_logs_only_the_masked_url(self):
        url = f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40'
        responses.add(responses.GET, 'https://t.me/telegram', body=fixture_text('sfp_telegram/tme_channel_telegram.html'))
        responses.add(responses.GET, 'https://t.me/BotFather', body=fixture_text('sfp_telegram/tme_bot_BotFather.html'))
        responses.add(responses.GET, 'https://t.me/pythontelegrambotgroup',
                      body=fixture_text('sfp_telegram/tme_group_pythontelegrambotgroup.html'))
        responses.add(responses.GET, url + 'telegram', body=fixture_text('sfp_telegram/botapi_getchat_channel_telegram.json'))
        # urllib3's wording, which quotes the request path apart from the host
        responses.add(responses.GET, url + 'BotFather', body=requests.exceptions.ConnectionError(
            f"HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: "
            f"/bot{TOKEN}/getChat?chat_id=%40BotFather (Caused by NewConnectionError('Failed to establish a new connection'))"))
        responses.add(responses.GET, url + 'pythontelegrambotgroup', status=401,
                      body=fixture_text('sfp_telegram/botapi_401_unauthorized.json'))
        module, events = self.real_module(api_key=TOKEN, fetch_channel_posts=False)
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        with captured_logs() as logs:
            for name in ('telegram', 'BotFather', 'pythontelegrambotgroup'):
                module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://t.me/{name}', 'sfp_spider', root))

        self.assertEqual(['https://t.me/telegram', url + 'telegram', 'https://t.me/BotFather', url + 'BotFather',
                          'https://t.me/pythontelegrambotgroup', url + 'pythontelegrambotgroup'],
                         [call.request.url for call in responses.calls])
        text = logs.getvalue()
        self.assertIn('Fetching (GET): https://api.telegram.org/botXXX/getChat?chat_id=%40telegram', text)
        self.assertIn('Failed to connect to https://api.telegram.org/botXXX/getChat?chat_id=%40BotFather', text)
        self.assertIn('/botXXX/getChat?chat_id=%40BotFather (Caused by', text)
        self.assertIn('refused the token (HTTP 401: Unauthorized)', text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(TOKEN.split(':')[1], text)
        raws = [json.loads(e.data) for e in events if e.eventType == 'RAW_RIR_DATA']
        self.assertEqual([TELEGRAM_BOT_API, None, None], [r.get('bot_api') for r in raws])
        self.assertFalse(any(TOKEN in e.data for e in events))

    @responses.activate
    def test_real_fetch_reply_from_another_host_is_not_used(self):
        url = f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram'
        responses.add(responses.GET, 'https://t.me/telegram', body=fixture_text('sfp_telegram/tme_channel_telegram.html'))
        responses.add(responses.GET, url, status=302, headers={'Location': 'https://portal.example/login'})
        responses.add(responses.GET, 'https://portal.example/login',
                      body=fixture_text('sfp_telegram/botapi_getchat_channel_telegram.json'))
        module, events = self.real_module(api_key=TOKEN, fetch_channel_posts=False)
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        with captured_logs() as logs:
            module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', 'https://t.me/telegram', 'sfp_spider', root))
        self.assertEqual(['https://t.me/telegram', url, 'https://portal.example/login'], [c.request.url for c in responses.calls])
        self.assertEqual([TELEGRAM_RAW], [json.loads(e.data) for e in events if e.eventType == 'RAW_RIR_DATA'])
        self.assertIn('redirected to another host', logs.getvalue())
        self.assertNotIn(TOKEN, logs.getvalue())
        self.assertTrue(module.botDisabled)

    @responses.activate
    def test_real_fetch_reply_over_plain_http_or_another_port_is_not_used(self):
        url = f'https://api.telegram.org/bot{TOKEN}/getChat?chat_id=%40telegram'
        for location in ('http://api.telegram.org/getChat', 'https://api.telegram.org:8443/getChat',
                         'https://api.telegram.org.portal.example/getChat', '//portal.example/getChat'):
            with self.subTest(location=location):
                responses.reset()
                target = ('https:' + location) if location.startswith('//') else location
                responses.add(responses.GET, 'https://t.me/telegram', body=fixture_text('sfp_telegram/tme_channel_telegram.html'))
                responses.add(responses.GET, url, status=302, headers={'Location': location})
                responses.add(responses.GET, target, body=fixture_text('sfp_telegram/botapi_getchat_channel_telegram.json'))
                module, events = self.real_module(api_key=TOKEN, fetch_channel_posts=False)
                root = SpiderFootEvent('ROOT', 'example.com', '', None)
                with captured_logs() as logs:
                    module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', 'https://t.me/telegram', 'sfp_spider', root))
                self.assertEqual(['https://t.me/telegram', url, target], [c.request.url for c in responses.calls])
                self.assertEqual([TELEGRAM_RAW], [json.loads(e.data) for e in events if e.eventType == 'RAW_RIR_DATA'])
                self.assertTrue(module.botDisabled)
                self.assertNotIn(TOKEN, logs.getvalue())
