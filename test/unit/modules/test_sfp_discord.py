# Fixtures in fixtures/sfp_discord/ are trimmed real responses. Unless noted they were captured on
# 2026-11-29 between 05:52 and 06:02 UTC from a Hetzner datacenter IP in Helsinki, FI (AS24940), and the
# invite and widget shapes were re-checked from the same host at 06:16 UTC (same keys, counts drifted):
#   invite_python.json             GET https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true (vanity, no inviter)
#   invite_r3sSKJJ.json            GET .../invites/r3sSKJJ?... (discord.py server; invite made by Danny, a long-standing staff account)
#   invite_unknown_404.json        GET .../invites/sfnoexist0invite9x?... (HTTP 404, code 10006)
#   username_attempt_taken.json    POST https://discord.com/api/v9/unique-username/username-attempt-unauthed {"username": "danny"}
#   username_attempt_free.json     same POST for "sfzq9x7kq2noexist"
#   username_attempt_400_*.json    same POST for "discord", "a" and "bad name" (HTTP 400, code 50035)
#   username_attempt_429.json      same POST at 06:16 UTC, after the research probes (HTTP 429, retry-after: 753)
#   widget_python.json             GET https://discord.com/api/guilds/267624335836053506/widget.json (members[] emptied:
#                                  it lists online members' display names, which are never kept)
#   widget_disabled_403.json       GET .../guilds/613425648685547541/widget.json (HTTP 403, code 50004)
#   widget_unknown_guild_404.json  GET .../guilds/100000000000000000/widget.json (HTTP 404, code 10004)
#   cloudflare_challenge_403.html  Cloudflare managed challenge served by www.faceit.com (HTTP 403) at 06:01 UTC, script
#                                  and tokens removed; Discord's API is behind the same Cloudflare front.
#
# Bot-token path. No bot token was available, so the success bodies are the official documentation's own
# examples, copied verbatim from github.com/discord/discord-api-docs (fetched 2026-11-29 10:05 UTC):
#   user_example_docs.json           "Example User", developers/resources/user.mdx (last commit e230236c, 2026-10-31). It is
#                                    the current-user form with the email scope, so it also carries email, verified, flags
#                                    and premium_type, which the module must drop.
#   guild_preview_example_docs.json  "Example Guild Preview", developers/resources/guild.mdx (last commit e263d382, 2026-11-23)
#   rate_limit_user_429_docs.json    "Example Exceeded User Rate Limit Response" body, developers/topics/rate-limits.mdx
#   rate_limit_global_429_docs.json  "Example Exceeded Global Rate Limit Response" body, same page
# and real responses:
#   user_danny.json                  the inviter user object inside invite_r3sSKJJ.json (2026-11-29 capture above): the same
#                                    public user object GET /users/{id} serves, standing in for that endpoint's reply
#   users_401_unauthorized.json      GET https://discord.com/api/v10/users/80351110224678912 with no Authorization header,
#                                    2026-11-29 10:11 UTC from the same host (HTTP 401; the same body as for a bad token)
#   widget_unknown_guild_404.json    (above) the real "Unknown Guild" 404 body, also what an unlisted server's preview returns
# Two error bodies are assembled from the documented JSON error format ({"message", "code"}) and the code table in
# developers/topics/opcodes-and-status-codes.mdx, because no token was available to provoke them:
#   unknown_user_404.json            code 10013 "Unknown user"
#   missing_access_403.json          code 50001 "Missing access"
# TOKEN is the example token from the docs' "Example Bot Token Authorization Header" (developers/reference.mdx), not a
# real credential.
import contextlib
import io
import json
import logging
import unittest
from unittest import mock

import requests
import responses

from modules.sfp_discord import sfp_discord, snowflake_date
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text, response

INVITE = r'discord\.com/api/v10/invites/'
WIDGET = r'discord\.com/api/guilds/\d+/widget\.json'
USERNAME = r'discord\.com/api/v9/unique-username/username-attempt-unauthed'

PYTHON_RAW = {
    'code': 'python',
    'guild_id': '267624335836053506',
    'name': 'Python',
    'vanity_url_code': 'python',
    'created': '2017-01-08T12:03:33Z',
    'member_count': 428487,
    'presence_count': 34327,
    'verification_level': 2,
    'nsfw': False,
    'expires_at': None,
    'channel': 'welcome',
    'widget': {'instant_invite': 'https://discord.com/invite/2pprqAWx', 'presence_count': 34329},
}
PYTHON_DESCRIPTION = ("Discord server Python (267624335836053506): We're a large community focused around the Python "
                      "programming language. We believe that anyone can learn to code.")

TOKEN = 'MTk4NjIyNDgzNDcxOTI1MjQ4.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs'
USERS = r'^https://discord\.com/api/v10/users/'
PREVIEW = r'^https://discord\.com/api/v10/guilds/\d+/preview$'
DANNY = '80088516616269824'
NELLY = '80351110224678912'
TESTERS = '197038439483310086'

DANNY_PROFILE = {
    'username': 'danny', 'global_name': 'Danny',
    'avatar_url': 'https://cdn.discordapp.com/avatars/80088516616269824/94e2568f7365b6b8efa6ff44f47a1c23.png',
    'public_flags': 262912, 'badges': ['HYPESQUAD_ONLINE_HOUSE_3', 'PREMIUM_EARLY_SUPPORTER', 'CERTIFIED_MODERATOR'],
}
NELLY_PROFILE = {
    'username': 'Nelly', 'discriminator': '1337',
    'avatar_url': 'https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png',
    'banner_url': 'https://cdn.discordapp.com/banners/80351110224678912/06c16474723fe537c283b8efa61a30c8.png',
    'accent_color': '#ff0000', 'public_flags': 64, 'badges': ['HYPESQUAD_ONLINE_HOUSE_1'],
    'server_tag': {'guild_id': '1234647491267808778', 'tag': 'DISC'},
}
TESTERS_PREVIEW = {
    'name': 'Discord Testers', 'description': 'The official place to report Discord Bugs!',
    'approximate_member_count': 60814, 'approximate_presence_count': 20034,
    'features': ['DISCOVERABLE', 'VANITY_URL', 'ANIMATED_ICON', 'INVITE_SPLASH', 'NEWS', 'COMMUNITY', 'BANNER', 'VERIFIED',
                 'MORE_EMOJI'],
    'icon_url': 'https://cdn.discordapp.com/icons/197038439483310086/f64c482b807da4f539cff778d174971c.png',
    'emoji_count': 0, 'sticker_count': 0,
}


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


class TestModuleDiscord(unittest.TestCase):

    def harness(self, **opts):
        h = ModuleHarness(sfp_discord, self.default_options, opts={**self.default_options, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        # sfscan names each module instance; the recursion guard relies on it.
        h.module.__name__ = 'sfp_discord'
        return h

    def route_python(self, h):
        h.route(INVITE + r'python\?with_counts=true&with_expiration=true$', json=fixture_json('sfp_discord/invite_python.json'))
        h.route(r'guilds/267624335836053506/widget\.json$', json=fixture_json('sfp_discord/widget_python.json'))

    def test_opts(self):
        module = sfp_discord()
        self.assertEqual(len(module.opts), len(module.optdescs))
        self.assertEqual(set(module.opts), set(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_discord()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        self.assertEqual(['SOCIAL_MEDIA', 'LINKED_URL_EXTERNAL', 'TARGET_WEB_CONTENT', 'USERNAME'], sfp_discord().watchedEvents())

    def test_producedEvents_should_return_list(self):
        self.assertEqual(['SOCIAL_MEDIA', 'ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA', 'USERNAME'],
                         sfp_discord().producedEvents())

    def test_meta(self):
        meta = sfp_discord.meta
        self.assertEqual(['Social Media'], meta['categories'])
        # The bot token is optional: the module works without it
        self.assertEqual(['apikey-optional'], meta['flags'])
        self.assertEqual('FREE_NOAUTH_LIMITED', meta['dataSource']['model'])
        steps = meta['dataSource']['apiKeyInstructions']
        self.assertIsInstance(steps, list)
        self.assertTrue(any('https://discord.com/developers/applications' in s for s in steps))
        self.assertEqual('', sfp_discord.opts['api_key'])

    def test_snowflake_dates(self):
        # Danny's account and the Python server, as their documented creation dates
        self.assertEqual('2015-08-10T00:03:10Z', snowflake_date('80088516616269824'))
        self.assertEqual('2017-01-08T12:03:33Z', snowflake_date('267624335836053506'))
        # Ids that decode to the future are not snowflakes
        self.assertIsNone(snowflake_date('99999999999999999999'))
        self.assertIsNone(snowflake_date('not-a-number'))

    # ------------------------------------------------------------------ invites

    def test_social_media_invite_resolves_server_and_widget(self):
        with self.harness() as h:
            self.route_python(h)
            social = h.event('SOCIAL_MEDIA', 'Discord: <SFURL>https://discord.gg/python</SFURL>', module='sfp_social')
            h.module.handleEvent(social)

            self.assertEqual(['https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true',
                              'https://discord.com/api/guilds/267624335836053506/widget.json'], h.urls())
            self.assertEqual('application/json', h.requests[0]['headers']['Accept'])
            self.assertEqual(['DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual([PYTHON_DESCRIPTION], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(PYTHON_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            # The SOCIAL_MEDIA input is not re-emitted, and widget member names are never kept
            self.assertEqual([], h.data('SOCIAL_MEDIA'))
            self.assertNotIn('members', h.data('RAW_RIR_DATA')[0])
            self.assertTrue(all(e.sourceEvent is social for e in h.events))

    def test_invite_inviter_is_kept_in_raw_data_only(self):
        with self.harness() as h:
            h.route(INVITE + r'r3sSKJJ\?', json=fixture_json('sfp_discord/invite_r3sSKJJ.json'))
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            h.run('LINKED_URL_EXTERNAL', 'https://discord.com/invite/r3sSKJJ?event=1')

            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual({'id': '80088516616269824', 'username': 'danny', 'global_name': 'Danny',
                              'created': '2015-08-10T00:03:10Z'}, raw['inviter'])
            self.assertEqual({'disabled': True}, raw['widget'])
            self.assertEqual('336642139381301249', raw['guild_id'])
            self.assertEqual('dpy', raw['vanity_url_code'])
            self.assertEqual((38682, 9098), (raw['member_count'], raw['presence_count']))
            self.assertEqual('2017-07-17T22:55:40Z', raw['created'])
            self.assertEqual(["Discord server discord.py (336642139381301249): The official server for all things "
                              "related to discord.py, a Python Discord API library for making bots."],
                             h.data('DESCRIPTION_ABSTRACT'))
            self.assertNotIn('USERNAME', h.types())
            self.assertNotIn('ACCOUNT_EXTERNAL_OWNED', h.types())

    def test_invite_written_in_page_text_is_reported_as_social_media(self):
        with self.harness() as h:
            self.route_python(h)
            content = h.event('TARGET_WEB_CONTENT', '<p>Questions? Join us on discord.gg/python or email us.</p>',
                              module='sfp_spider')
            h.module.handleEvent(content)

            self.assertEqual(['SOCIAL_MEDIA', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            social = h.emitted('SOCIAL_MEDIA')[0]
            self.assertEqual('Discord: <SFURL>https://discord.gg/python</SFURL>', social.data)
            self.assertIs(content, social.sourceEvent)
            self.assertIs(social, h.emitted('RAW_RIR_DATA')[0].sourceEvent)
            self.assertIs(social, h.emitted('DESCRIPTION_ABSTRACT')[0].sourceEvent)

    def test_invites_in_href_attributes_are_left_to_linked_url_events(self):
        with self.harness() as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', '<a href="https://discord.gg/python">Join our Discord</a>'))
            # Also when the link text repeats the invite: sfp_social reports that link as SOCIAL_MEDIA already
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', "<a class='x' href='https://discord.com/invite/dpy'>discord.gg/dpy</a>"))
            self.assertEqual([], h.requests)

    def test_invite_in_link_text_and_plain_text_is_resolved_from_the_plain_text(self):
        with self.harness() as h:
            self.route_python(h)
            # The link points elsewhere, so the plain-text invite is the only sighting
            h.run('TARGET_WEB_CONTENT', '<a href="https://example.com/chat">discord.gg/python</a>')
            self.assertEqual(['Discord: <SFURL>https://discord.gg/python</SFURL>'], h.data('SOCIAL_MEDIA'))

    def test_parked_discordapp_gg_and_foreign_hosts_are_ignored(self):
        with self.harness() as h:
            h.run('LINKED_URL_EXTERNAL', 'https://discordapp.gg/python')
            h.run('LINKED_URL_EXTERNAL', 'https://evil.example/discord.gg/python')
            h.run('SOCIAL_MEDIA', 'Discord: <SFURL>https://discordapp.gg/python</SFURL>')
            h.run('SOCIAL_MEDIA', 'Twitter: <SFURL>https://discord.gg/python</SFURL>')
            h.run('TARGET_WEB_CONTENT', 'see https://discordapp.gg/python, notdiscord.gg/abc or example.org/discord.gg/xyz')
            self.assertEqual([], h.requests)
            self.assertEqual([], h.events)

    def test_unknown_invite_emits_nothing(self):
        with self.harness() as h:
            h.route(INVITE, json=fixture_json('sfp_discord/invite_unknown_404.json'), code=404)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/sfnoexist0invite9x'))
            self.assertEqual(1, len(h.requests))

    def test_widget_of_unknown_guild_is_left_out(self):
        with self.harness() as h:
            h.route(INVITE, json=fixture_json('sfp_discord/invite_python.json'))
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_unknown_guild_404.json'), code=404)
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertNotIn('widget', json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_fetch_widget_off(self):
        with self.harness(fetch_widget=False) as h:
            h.route(INVITE, json=fixture_json('sfp_discord/invite_python.json'))
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual(1, len(h.requests))
            self.assertNotIn('widget', json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_resolve_invites_off(self):
        with self.harness(resolve_invites=False) as h:
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual([], h.requests)

    def test_invite_is_resolved_once_per_scan(self):
        with self.harness() as h:
            self.route_python(h)
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            h.run('SOCIAL_MEDIA', 'Discord: <SFURL>https://discord.com/invite/python</SFURL>')
            h.run('TARGET_WEB_CONTENT', 'discordapp.com/invite/python')
            self.assertEqual(2, len(h.requests))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_same_server_description_is_reported_once(self):
        with self.harness() as h:
            h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
            # A second invite code to the same server (the widget's instant invite)
            h.route(INVITE + r'2pprqAWx\?', json=fixture_json('sfp_discord/invite_python.json'))
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_python.json'))
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            h.run('LINKED_URL_EXTERNAL', 'https://discord.com/invite/2pprqAWx')
            self.assertEqual(1, len(h.data('DESCRIPTION_ABSTRACT')))
            self.assertEqual(2, len(h.data('RAW_RIR_DATA')))
            # The widget is fetched once per server
            self.assertEqual(1, len([u for u in h.urls() if 'widget.json' in u]))

    def test_max_invites(self):
        with self.harness(max_invites=1, fetch_widget=False) as h:
            h.route(INVITE, json=fixture_json('sfp_discord/invite_unknown_404.json'), code=404)
            h.run('TARGET_WEB_CONTENT', 'discord.gg/first0code and discord.gg/second0code')
            self.assertEqual(['https://discord.com/api/v10/invites/first0code?with_counts=true&with_expiration=true'], h.urls())

    def test_server_errors_and_failed_connections_skip_only_that_invite(self):
        with self.harness(fetch_widget=False) as h:
            h.route(INVITE + r'aaaa\?', text='', code=502)
            h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/aaaa')
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/bbbb')  # unrouted: no response at all
            self.assertEqual([], h.events)
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_challenge_page_is_not_read_as_unknown_and_stops_invite_lookups(self):
        with self.harness(fetch_widget=False) as h:
            h.route(INVITE, text=fixture_text('sfp_discord/cloudflare_challenge_403.html'), code=403)
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/dpy')
            self.assertEqual([], h.events)
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, error.call_count)

    def test_rate_limit_with_long_retry_disables_invites_for_the_scan(self):
        with self.harness(fetch_widget=False, check_usernames=True) as h:
            h.route(INVITE, json=fixture_json('sfp_discord/username_attempt_429.json'), code=429, headers={'Retry-After': '753'})
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_taken.json'), method='POST')
            with mock.patch('modules.sfp_discord.time.sleep') as sleep, mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/dpy')
                sleep.assert_not_called()
            self.assertEqual(1, error.call_count)
            self.assertEqual(1, len(h.requests))
            # Other routes have their own limits and keep working
            h.run('USERNAME', 'danny')
            self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))

    def test_rate_limit_with_short_retry_waits_once_and_retries(self):
        # The real 429 body, with retry_after lowered to 0.4 seconds for the short-wait path
        limited = fixture_json('sfp_discord/username_attempt_429.json')
        limited['retry_after'] = 0.4
        answers = [response(json_body=limited, code=429), response(json_body=fixture_json('sfp_discord/invite_python.json'))]
        with self.harness(fetch_widget=False) as h:
            h.route(INVITE, lambda url, kw: answers.pop(0))
            with mock.patch('modules.sfp_discord.time.sleep') as sleep:
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                sleep.assert_called_once_with(0.4)
            self.assertEqual(2, len(h.requests))
            self.assertEqual('Python', json.loads(h.data('RAW_RIR_DATA')[0])['name'])

    def test_recursion_guard_stops_lookups_of_own_findings(self):
        with self.harness() as h:
            self.route_python(h)
            mine = h.event('RAW_RIR_DATA', '{}', module='sfp_discord')
            link = h.event('LINKED_URL_EXTERNAL', 'https://discord.gg/python', source=mine, module='sfp_telegram')
            social = h.event('SOCIAL_MEDIA', 'Discord: <SFURL>https://discord.gg/python</SFURL>', source=link, module='sfp_social')
            h.module.handleEvent(social)
            h.module.handleEvent(link)
            self.assertEqual([], h.requests)
            # Not marked as seen: the same invite found on the target is still resolved
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_own_events_are_ignored(self):
        with self.harness() as h:
            h.module.handleEvent(h.event('SOCIAL_MEDIA', 'Discord: <SFURL>https://discord.gg/python</SFURL>', module='sfp_discord'))
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ users and widgets

    def test_user_link_records_account_creation_date_without_fetching(self):
        with self.harness() as h:
            link = h.event('LINKED_URL_EXTERNAL', 'https://discord.com/users/80088516616269824')
            h.module.handleEvent(link)
            h.run('TARGET_WEB_CONTENT', 'Contact me: https://discordapp.com/users/80088516616269824')
            self.assertEqual([], h.requests)
            self.assertEqual([{'discord_user_id': '80088516616269824', 'created': '2015-08-10T00:03:10Z',
                               'url': 'https://discord.com/users/80088516616269824'}],
                             [json.loads(d) for d in h.data('RAW_RIR_DATA')])
            self.assertIs(link, h.events[0].sourceEvent)

    def test_embedded_server_widget_is_resolved(self):
        with self.harness() as h:
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_python.json'))
            h.run('TARGET_WEB_CONTENT', '<iframe src="https://discord.com/widget?id=267624335836053506&theme=dark" '
                                        'width="350" height="500"></iframe>')
            self.assertEqual(['https://discord.com/api/guilds/267624335836053506/widget.json'], h.urls())
            self.assertEqual(['Discord: <SFURL>https://discord.com/invite/2pprqAWx</SFURL>'], h.data('SOCIAL_MEDIA'))
            self.assertEqual({'guild_id': '267624335836053506', 'name': 'Python', 'created': '2017-01-08T12:03:33Z',
                              'widget': {'instant_invite': 'https://discord.com/invite/2pprqAWx', 'presence_count': 34329}},
                             json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_embedded_widget_that_is_disabled_emits_nothing(self):
        with self.harness() as h:
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', '<iframe src="https://discord.com/widget?id=613425648685547541">'))

    # ------------------------------------------------------------------ usernames

    def test_registered_username_is_reported(self):
        with self.harness(check_usernames=True) as h:
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_taken.json'), method='POST')
            username = h.event('USERNAME', 'Danny')
            h.module.handleEvent(username)

            self.assertEqual('POST', h.requests[-1]['method'])
            # Discord matches case-insensitively; usernames are sent lowercased
            self.assertEqual({'username': 'danny'}, json.loads(h.requests[-1]['postData']))
            self.assertEqual('application/json', h.requests[-1]['headers']['Content-Type'])
            self.assertEqual(['Discord (Category: social)\nUsername danny is registered (Discord has no public profile URL)'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertIs(username, h.events[0].sourceEvent)

    def test_free_username_emits_nothing(self):
        with self.harness(check_usernames=True) as h:
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_free.json'), method='POST')
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(1, len(h.requests))

    def test_rejected_usernames_are_not_checkable_rather_than_free(self):
        for name in ('username_attempt_400_bad_chars.json', 'username_attempt_400_bad_length.json',
                     'username_attempt_400_contains_discord.json'):
            with self.harness(check_usernames=True) as h:
                h.route(USERNAME, json=fixture_json(f'sfp_discord/{name}'), code=400, method='POST', times=1)
                h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_taken.json'), method='POST')
                self.assertEqual([], h.run('USERNAME', 'firstname'), name)
                # The module stays enabled
                self.assertEqual(1, len(h.run('USERNAME', 'secondname')), name)

    def test_username_rate_limit_disables_username_checks(self):
        with self.harness(check_usernames=True) as h:
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_429.json'), code=429,
                    headers={'Retry-After': '753'}, method='POST')
            with mock.patch('modules.sfp_discord.time.sleep') as sleep, mock.patch.object(h.module, 'error') as error:
                self.assertEqual([], h.run('USERNAME', 'danny'))
                self.assertEqual([], h.run('USERNAME', 'someone'))
                sleep.assert_not_called()
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, error.call_count)

    def test_usernames_that_cannot_be_discord_names_are_not_sent(self):
        with self.harness(check_usernames=True) as h:
            for name in ('discordfan', 'bad name', 'a..b', 'user@example.com', '12345678', 'admin', 'abc',
                         'Ünïcode', 'x' * 33):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_username_checks_are_capped_and_deduplicated(self):
        with self.harness(max_username_checks=2, check_usernames=True) as h:
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_free.json'), method='POST')
            for name in ('alpha1', 'ALPHA1', 'bravo2', 'charlie3'):
                h.run('USERNAME', name)
            self.assertEqual([{'username': 'alpha1'}, {'username': 'bravo2'}],
                             [json.loads(r['postData']) for r in h.requests])

    def test_check_usernames_off(self):
        with self.harness(check_usernames=False) as h:
            h.run('USERNAME', 'danny')
            self.assertEqual([], h.requests)

    def test_username_check_is_opt_in(self):
        # The sign-up form's internal endpoint is used only when the operator turns it on
        self.assertIs(False, sfp_discord.opts['check_usernames'])
        with self.harness() as h:
            h.run('USERNAME', 'danny')
            self.assertEqual([], h.requests)

    def test_username_derived_from_own_output_is_not_checked(self):
        with self.harness(check_usernames=True) as h:
            mine = h.event('SOCIAL_MEDIA', 'Discord: <SFURL>https://discord.gg/python</SFURL>', module='sfp_discord')
            h.module.handleEvent(h.event('USERNAME', 'danny', source=mine, module='sfp_social'))
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ bot token: user ids

    def bot(self, **opts):
        return self.harness(api_key=TOKEN, **opts)

    def test_without_a_token_user_ids_and_mentions_are_not_looked_up(self):
        with self.harness() as h:
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            h.run('TARGET_WEB_CONTENT', f'<p>thanks &lt;@{NELLY}&gt; and <@!{NELLY}></p>')
            self.assertEqual([], h.requests)
            # Only the keyless record of the link, as before
            self.assertEqual([{'discord_user_id': DANNY, 'created': '2015-08-10T00:03:10Z',
                               'url': f'https://discord.com/users/{DANNY}'}], [json.loads(d) for d in h.data('RAW_RIR_DATA')])
            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in h.events])

    def test_user_link_resolves_to_the_public_profile_and_its_username(self):
        with self.bot() as h:
            h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_danny.json'))
            link = h.event('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', module='sfp_spider')
            h.module.handleEvent(link)

            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}'], h.urls())
            self.assertEqual('GET', h.requests[0]['method'])
            self.assertEqual({'Accept': 'application/json', 'Authorization': f'Bot {TOKEN}'}, h.requests[0]['headers'])
            self.assertEqual(['RAW_RIR_DATA', 'USERNAME'], [e.eventType for e in h.events])
            self.assertEqual({'discord_user_id': DANNY, 'created': '2015-08-10T00:03:10Z',
                              'url': f'https://discord.com/users/{DANNY}', 'profile': DANNY_PROFILE},
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            # The id-only link gives the account's unique name (as sfp_gamingprofiles does for Steam ids)
            self.assertEqual(['danny'], h.data('USERNAME'))
            self.assertTrue(all(e.sourceEvent is link for e in h.events))

    def test_documented_example_user_keeps_only_public_profile_fields(self):
        with self.bot() as h:
            h.route(USERS + NELLY + '$', json=fixture_json('sfp_discord/user_example_docs.json'))
            h.run('TARGET_WEB_CONTENT', f'<p>Talk to me: https://discord.com/users/{NELLY}</p>')

            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(NELLY_PROFILE, raw['profile'])
            self.assertEqual('2015-08-10T17:26:37Z', raw['created'])
            # The docs' example is the requester's own object with the email scope: none of that is kept
            self.assertFalse({'email', 'verified', 'flags', 'premium_type', 'mfa_enabled', 'locale', 'avatar_decoration_data',
                              'collectibles', 'primary_guild'} & set(raw['profile']))
            self.assertFalse(any('nelly@discord.com' in e.data for e in h.events))
            # A legacy Nelly#1337 name is not unique, so it is not reported as a USERNAME
            self.assertEqual([], h.data('USERNAME'))

    def test_mentions_are_resolved_into_raw_data_only(self):
        with self.bot() as h:
            h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_danny.json'))
            h.run('TARGET_WEB_CONTENT', f'<div class="msg">ping &lt;@{DANNY}&gt; and again <@!{DANNY}>; '
                                        f'not a mention: <@1234>, user@{NELLY}.example</div>')

            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}'], h.urls())
            self.assertEqual([{'discord_user_id': DANNY, 'created': '2015-08-10T00:03:10Z', 'url': f'https://discord.com/users/{DANNY}',
                               'profile': DANNY_PROFILE, 'mention': True}], [json.loads(d) for d in h.data('RAW_RIR_DATA')])
            # Someone a page talks about is not the target's account
            self.assertEqual([], h.data('USERNAME'))

            # A profile link to the same account, seen later, names it without a second request
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual(['danny'], h.data('USERNAME'))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_mentions_whose_profile_cannot_be_read_report_nothing(self):
        with self.bot() as h:
            h.route(USERS, json=fixture_json('sfp_discord/users_401_unauthorized.json'), code=401)
            with mock.patch.object(h.module, 'error'):
                self.assertEqual([], h.run('TARGET_WEB_CONTENT', f'ping &lt;@{DANNY}&gt; and &lt;@{NELLY}&gt;'))
            self.assertEqual(1, len(h.requests))
            # Not marked as seen: a profile link to the same id is still recorded the keyless way
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual([{'discord_user_id': DANNY, 'created': '2015-08-10T00:03:10Z',
                               'url': f'https://discord.com/users/{DANNY}'}], [json.loads(d) for d in h.data('RAW_RIR_DATA')])

    def test_inviter_profile_is_added_to_the_invite_raw_data_only(self):
        with self.bot() as h:
            h.route(INVITE + r'r3sSKJJ\?', json=fixture_json('sfp_discord/invite_r3sSKJJ.json'))
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            h.route(PREVIEW, json=fixture_json('sfp_discord/widget_unknown_guild_404.json'), code=404)
            h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_danny.json'))
            h.run('LINKED_URL_EXTERNAL', 'https://discord.com/invite/r3sSKJJ')

            self.assertEqual(['https://discord.com/api/v10/invites/r3sSKJJ?with_counts=true&with_expiration=true',
                              f'https://discord.com/api/v10/users/{DANNY}',
                              'https://discord.com/api/guilds/336642139381301249/widget.json',
                              'https://discord.com/api/v10/guilds/336642139381301249/preview'], h.urls())
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual({'id': DANNY, 'username': 'danny', 'global_name': 'Danny', 'created': '2015-08-10T00:03:10Z',
                              'profile': DANNY_PROFILE}, raw['inviter'])
            # The server is not in Server Discovery (404 Unknown Guild): no preview, nothing else changes
            self.assertNotIn('preview', raw)
            # Whoever made the invite is not reported as the target's account
            self.assertEqual(['DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            # Only the bot-token routes carry the token
            for r in h.requests:
                self.assertEqual('/v10/users/' in r['url'] or r['url'].endswith('/preview'), 'Authorization' in r['headers'], r['url'])

    def test_invite_raw_data_is_unchanged_when_the_server_has_no_preview(self):
        with self.bot() as h:
            self.route_python(h)
            h.route(PREVIEW, json=fixture_json('sfp_discord/widget_unknown_guild_404.json'), code=404)
            h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual(PYTHON_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual([PYTHON_DESCRIPTION], h.data('DESCRIPTION_ABSTRACT'))
            # A 404 is about that server only: the bot-token path stays on
            self.assertEqual(set(), h.module.disabled)

    # ------------------------------------------------------------------ bot token: server previews

    def test_preview_of_a_discoverable_server_whose_widget_is_off(self):
        iframe = f'<iframe src="https://discord.com/widget?id={TESTERS}&theme=dark"></iframe>'
        with self.bot() as h:
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            h.route(PREVIEW, json=fixture_json('sfp_discord/guild_preview_example_docs.json'))
            h.run('TARGET_WEB_CONTENT', iframe)

            self.assertEqual([f'https://discord.com/api/guilds/{TESTERS}/widget.json',
                              f'https://discord.com/api/v10/guilds/{TESTERS}/preview'], h.urls())
            self.assertEqual(['DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual([f'Discord server Discord Testers ({TESTERS}): The official place to report Discord Bugs!'],
                             h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({'guild_id': TESTERS, 'name': 'Discord Testers', 'created': '2016-06-27T17:20:24Z',
                              'widget': {'disabled': True}, 'preview': TESTERS_PREVIEW}, json.loads(h.data('RAW_RIR_DATA')[0]))

        # Without a token the same embed reports nothing, as before
        with self.harness() as h:
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', iframe))
            self.assertEqual([f'https://discord.com/api/guilds/{TESTERS}/widget.json'], h.urls())

    def test_preview_is_added_to_a_live_widget(self):
        with self.bot() as h:
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_python.json'))
            # The docs' example preview is for another server: a reply about another id is ignored
            h.route(PREVIEW, json=fixture_json('sfp_discord/guild_preview_example_docs.json'))
            h.run('TARGET_WEB_CONTENT', '<iframe src="https://discord.com/widget?id=267624335836053506&theme=dark"></iframe>')
            self.assertEqual({'guild_id': '267624335836053506', 'name': 'Python', 'created': '2017-01-08T12:03:33Z',
                              'widget': {'instant_invite': 'https://discord.com/invite/2pprqAWx', 'presence_count': 34329}},
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(['Discord: <SFURL>https://discord.com/invite/2pprqAWx</SFURL>'], h.data('SOCIAL_MEDIA'))

    # ------------------------------------------------------------------ bot token: refusals and limits

    def test_401_stops_only_the_bot_token_path(self):
        with self.bot() as h:
            h.route(USERS, json=fixture_json('sfp_discord/users_401_unauthorized.json'), code=401)
            self.route_python(h)
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')

            self.assertEqual(1, error.call_count)
            message = error.call_args[0][0]
            self.assertIn('HTTP 401, Discord error 0: 401: Unauthorized', message)
            self.assertNotIn(TOKEN, message)
            # No second user lookup and no preview; the invite and its widget are resolved without the token
            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}',
                              'https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true',
                              'https://discord.com/api/guilds/267624335836053506/widget.json'], h.urls())
            self.assertEqual(PYTHON_RAW, json.loads(h.data('RAW_RIR_DATA')[-1]))
            # The two ids are still recorded the keyless way
            self.assertEqual([None, None], [json.loads(d).get('profile') for d in h.data('RAW_RIR_DATA')[:2]])
            self.assertEqual([], h.data('USERNAME'))
            self.assertEqual({'bot-users', 'bot-previews'}, h.module.disabled)

    def test_403_on_a_user_lookup_stops_the_bot_token_path(self):
        with self.bot() as h:
            h.route(USERS, json=fixture_json('sfp_discord/missing_access_403.json'), code=403)
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('TARGET_WEB_CONTENT', f'<iframe src="https://discord.com/widget?id={TESTERS}"></iframe>')
            self.assertEqual(1, error.call_count)
            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}', f'https://discord.com/api/guilds/{TESTERS}/widget.json'],
                             h.urls())

    def test_403_on_a_preview_stops_only_previews(self):
        with self.bot() as h:
            h.route(PREVIEW, json=fixture_json('sfp_discord/missing_access_403.json'), code=403)
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_danny.json'))
            with mock.patch.object(h.module, 'error') as error:
                h.run('TARGET_WEB_CONTENT', f'<iframe src="https://discord.com/widget?id={TESTERS}"></iframe>')
                h.run('TARGET_WEB_CONTENT', '<iframe src="https://discord.com/widget?id=267624335836053506"></iframe>')
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual(1, error.call_count)
            self.assertEqual([f'https://discord.com/api/guilds/{TESTERS}/widget.json', f'https://discord.com/api/v10/guilds/{TESTERS}/preview',
                              'https://discord.com/api/guilds/267624335836053506/widget.json', f'https://discord.com/api/v10/users/{DANNY}'],
                             h.urls())
            self.assertEqual(['danny'], h.data('USERNAME'))

    def test_rate_limit_with_long_retry_stops_that_bot_route(self):
        with self.bot(fetch_widget=False) as h:
            h.route(USERS, json=fixture_json('sfp_discord/rate_limit_user_429_docs.json'), code=429, headers={'Retry-After': '65'})
            h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
            h.route(PREVIEW, json=fixture_json('sfp_discord/widget_unknown_guild_404.json'), code=404)
            with mock.patch('modules.sfp_discord.time.sleep') as sleep, mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                sleep.assert_not_called()
            self.assertEqual(1, error.call_count)
            self.assertIn('retry after 64.57 seconds', error.call_args[0][0])
            # A per-route limit leaves previews and the keyless invite lookups alone
            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}',
                              'https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true',
                              'https://discord.com/api/v10/guilds/267624335836053506/preview'], h.urls())
            self.assertEqual('Python', json.loads(h.data('RAW_RIR_DATA')[-1])['name'])

    def test_global_rate_limit_of_the_bot_stops_bot_routes_only(self):
        with self.bot(fetch_widget=False) as h:
            h.route(USERS, json=fixture_json('sfp_discord/rate_limit_global_429_docs.json'), code=429, headers={'Retry-After': '65'})
            h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
            with mock.patch('modules.sfp_discord.time.sleep'), mock.patch.object(h.module, 'error'):
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
            self.assertEqual({'bot-users', 'bot-previews'}, h.module.disabled)
            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}',
                              'https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true'], h.urls())
            self.assertEqual('Python', json.loads(h.data('RAW_RIR_DATA')[-1])['name'])

    def test_rate_limit_with_short_retry_on_a_bot_route_waits_once(self):
        # The documented body, with retry_after lowered for the short-wait path
        limited = fixture_json('sfp_discord/rate_limit_user_429_docs.json')
        limited['retry_after'] = 0.25
        answers = [response(json_body=limited, code=429), response(json_body=fixture_json('sfp_discord/user_danny.json'))]
        with self.bot() as h:
            h.route(USERS, lambda url, kw: answers.pop(0))
            with mock.patch('modules.sfp_discord.time.sleep') as sleep:
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                sleep.assert_called_once_with(0.25)
            self.assertEqual(2, len(h.requests))
            self.assertEqual(DANNY_PROFILE, json.loads(h.data('RAW_RIR_DATA')[0])['profile'])
            # Both attempts count as one lookup
            self.assertEqual(1, h.module.bot_lookups)

    def test_unknown_user_and_a_reply_about_another_user_add_nothing(self):
        with self.bot() as h:
            h.route(USERS + NELLY + '$', json=fixture_json('sfp_discord/unknown_user_404.json'), code=404)
            # The docs' example user (id 80351110224678912) served for a different id
            h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_example_docs.json'))
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual([None, None], [json.loads(d).get('profile') for d in h.data('RAW_RIR_DATA')])
            self.assertEqual([], h.data('USERNAME'))
            self.assertEqual(set(), h.module.disabled)

    def test_cloudflare_challenge_stops_every_discord_lookup(self):
        # A challenge is for this IP address whatever the route: it is never solved, and Discord is not asked again
        challenge = fixture_text('sfp_discord/cloudflare_challenge_403.html')
        for code in (403, 503):
            with self.bot(fetch_widget=False, check_usernames=True) as h:
                h.route(USERS, text=challenge, code=code, headers={'cf-mitigated': 'challenge'})
                h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
                h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_taken.json'), method='POST')
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                    h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                    h.run('USERNAME', 'danny')
                self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}'], h.urls(), code)
                self.assertEqual(1, error.call_count, code)
                self.assertIn('Cloudflare challenge', error.call_args[0][0])
                self.assertNotIn(TOKEN, error.call_args[0][0])
                # Only the two keyless records of the links
                self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA'], [e.eventType for e in h.events], code)

    def test_non_json_reply_to_a_401_or_403_is_not_read_as_a_refused_token(self):
        challenge = fixture_text('sfp_discord/cloudflare_challenge_403.html')
        with self.bot(fetch_widget=False) as h:
            h.route(USERS, text=challenge, code=403)
            h.route(PREVIEW, json=fixture_json('sfp_discord/guild_preview_example_docs.json'))
            h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('TARGET_WEB_CONTENT', f'<iframe src="https://discord.com/widget?id={TESTERS}"></iframe>')
            self.assertEqual(1, error.call_count)
            self.assertIn('Unexpected non-JSON reply (HTTP 403)', error.call_args[0][0])
            self.assertNotIn('refused the bot token', error.call_args[0][0])
            # Only user lookups stop: the preview is still read with the token
            self.assertEqual({'bot-users'}, h.module.disabled)
            self.assertEqual(TESTERS_PREVIEW, json.loads(h.data('RAW_RIR_DATA')[-1])['preview'])

    def test_challenge_or_malformed_reply_stops_bot_lookups(self):
        challenge = fixture_text('sfp_discord/cloudflare_challenge_403.html')
        for kw in ({'text': challenge, 'code': 403},
                   {'text': challenge, 'code': 200},
                   {'text': '{"id": "80088516616269824", "username": "dan', 'code': 200}):
            with self.bot(fetch_widget=False) as h:
                h.route(USERS, **kw)
                h.route(INVITE + r'python\?', json=fixture_json('sfp_discord/invite_python.json'))
                h.route(PREVIEW, json=fixture_json('sfp_discord/widget_unknown_guild_404.json'), code=404)
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                    h.run('LINKED_URL_EXTERNAL', 'https://discord.gg/python')
                self.assertEqual(1, error.call_count, kw)
                self.assertEqual(1, len([u for u in h.urls() if '/users/' in u]), kw)
                self.assertEqual([], h.data('USERNAME'), kw)
                # The keyless invite lookup is unaffected
                self.assertEqual('Python', json.loads(h.data('RAW_RIR_DATA')[-1])['name'], kw)

    def test_malformed_token_is_never_sent(self):
        for bad in ('not a token', TOKEN + '\r\nX-Injected: 1', 'abc/def.ghi', TOKEN + ' extra', '"' + TOKEN + '"',
                    TOKEN.replace('.', '\n.', 1), TOKEN.replace('M', '\u041c', 1), 'x' * 150 + '.' + 'y' * 60):
            with self.harness(api_key=bad) as h:
                with mock.patch.object(h.module, 'error') as error:
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                    h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                    h.run('TARGET_WEB_CONTENT', f'&lt;@{DANNY}&gt;')
                self.assertEqual([], h.requests, bad)
                self.assertEqual(1, error.call_count, bad)
                self.assertNotIn(TOKEN, error.call_args[0][0])
                # The links are still recorded the keyless way
                self.assertEqual(2, len(h.data('RAW_RIR_DATA')), bad)

    def test_token_pasted_with_the_bot_prefix(self):
        with self.harness(api_key=f'  Bot {TOKEN}\n') as h:
            h.route(USERS, json=fixture_json('sfp_discord/user_danny.json'))
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual(f'Bot {TOKEN}', h.requests[0]['headers']['Authorization'])

    def test_token_is_never_sent_with_the_username_check(self):
        # The opt-in username check is the module's only POST; it never carries the token
        with self.bot(check_usernames=True) as h:
            h.route(USERNAME, json=fixture_json('sfp_discord/username_attempt_taken.json'), method='POST')
            h.route(USERS, json=fixture_json('sfp_discord/user_danny.json'), method='GET')
            h.run('USERNAME', 'danny')
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
            self.assertEqual(['POST', 'GET'], [r['method'] for r in h.requests])
            self.assertNotIn('Authorization', h.requests[0]['headers'])
            self.assertEqual(f'Bot {TOKEN}', h.requests[1]['headers']['Authorization'])

    def test_non_ascii_ids_codes_and_names_are_not_looked_up(self):
        arabic = ''.join(chr(0x0660 + int(c)) for c in DANNY)
        fullwidth = ''.join(chr(0xFF10 + int(c)) for c in DANNY)
        with self.bot(check_usernames=True) as h:
            # Arabic-Indic and full-width digits are not ids, though int() reads them
            h.run('TARGET_WEB_CONTENT', f'discord.com/users/{arabic} &lt;@{fullwidth}&gt; '
                                        f'<iframe src="https://discord.com/widget?id={arabic}"></iframe>')
            h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{fullwidth}')
            # re.I lets [A-Za-z] match Turkish İ and ı: such a code is not Discord's
            h.run('TARGET_WEB_CONTENT', 'Sunucumuz: discord.gg/kanal\u0131m ve discord.gg/\u0130stanbul')
            # The Kelvin sign lowercases to k, and Turkish names do not map to ASCII ones
            for name in ('\u212aelvin', '\u0130smail', '\u0131smail', 'ya\u015far'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)
            self.assertEqual([], h.events)

    def test_bot_lookups_are_capped_and_deduplicated(self):
        with self.bot(max_bot_lookups=2) as h:
            h.route(USERS, json=fixture_json('sfp_discord/unknown_user_404.json'), code=404)
            for uid in (DANNY, DANNY, NELLY, TESTERS):
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{uid}')
            self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}', f'https://discord.com/api/v10/users/{NELLY}'], h.urls())
            self.assertEqual(3, len(h.data('RAW_RIR_DATA')))

    def test_ids_from_this_modules_own_output_are_not_looked_up(self):
        with self.bot() as h:
            mine = h.event('RAW_RIR_DATA', '{}', module='sfp_discord')
            link = h.event('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', source=mine, module='sfp_spider')
            h.module.handleEvent(link)
            self.assertEqual([], h.requests)
            self.assertEqual([], h.data('USERNAME'))

    # ------------------------------------------------------------------ the token stays secret

    def test_token_never_appears_in_log_output(self):
        with captured_logs() as logs:
            with self.bot() as h:
                h.route(USERS + DANNY + '$', json=fixture_json('sfp_discord/user_danny.json'))
                h.route(USERS + NELLY + '$', json=fixture_json('sfp_discord/unknown_user_404.json'), code=404)
                h.route(WIDGET, json=fixture_json('sfp_discord/widget_disabled_403.json'), code=403)
                h.route(PREVIEW, json=fixture_json('sfp_discord/users_401_unauthorized.json'), code=401)
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}')
                h.run('LINKED_URL_EXTERNAL', f'https://discord.com/users/{NELLY}')
                h.run('TARGET_WEB_CONTENT', f'<iframe src="https://discord.com/widget?id={TESTERS}"></iframe>')
        text = logs.getvalue()
        self.assertIn('Discord refused the bot token on bot-previews (HTTP 401', text)
        self.assertIn(f'No Discord user {NELLY}', text)
        for part in [TOKEN] + TOKEN.split('.'):
            self.assertNotIn(part, text)

    def real_module(self, **opts):
        """sfp_discord on a real SpiderFoot object, so requests go through sflib.fetchUrl (mocked by responses)."""
        options = {**self.default_options, '_debug': True}
        module = sfp_discord()
        module.__name__ = 'sfp_discord'
        module.opts = json.loads(json.dumps(sfp_discord.opts))
        module.setup(SpiderFoot(options), {**options, **opts})
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        events = []
        module.notifyListeners = events.append
        return module, events

    @responses.activate
    def test_real_fetch_sends_the_token_only_to_bot_routes_and_never_logs_it(self):
        responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', json=fixture_json('sfp_discord/user_danny.json'))
        responses.add(responses.GET, 'https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true',
                      json=fixture_json('sfp_discord/invite_python.json'))
        responses.add(responses.GET, 'https://discord.com/api/guilds/267624335836053506/widget.json',
                      json=fixture_json('sfp_discord/widget_python.json'))
        responses.add(responses.GET, 'https://discord.com/api/v10/guilds/267624335836053506/preview',
                      body=requests.exceptions.ConnectionError("HTTPSConnectionPool(host='discord.com', port=443): Max retries "
                                                               "exceeded with url: /api/v10/guilds/267624335836053506/preview"))
        module, events = self.real_module(api_key=TOKEN)
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        with captured_logs() as logs:
            module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', 'sfp_spider', root))
            module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', 'https://discord.gg/python', 'sfp_spider', root))

        sent = {call.request.url: call.request.headers.get('Authorization') for call in responses.calls}
        self.assertEqual({
            f'https://discord.com/api/v10/users/{DANNY}': f'Bot {TOKEN}',
            'https://discord.com/api/v10/invites/python?with_counts=true&with_expiration=true': None,
            'https://discord.com/api/guilds/267624335836053506/widget.json': None,
            'https://discord.com/api/v10/guilds/267624335836053506/preview': f'Bot {TOKEN}',
        }, sent)
        text = logs.getvalue()
        self.assertIn(f'Fetching (GET): https://discord.com/api/v10/users/{DANNY}', text)
        self.assertIn('Failed to connect to https://discord.com/api/v10/guilds/267624335836053506/preview', text)
        for part in [TOKEN] + TOKEN.split('.'):
            self.assertNotIn(part, text)
        self.assertFalse(any(TOKEN in e.data for e in events))
        self.assertEqual(['danny'], [e.data for e in events if e.eventType == 'USERNAME'])

    @responses.activate
    def test_real_fetch_drops_the_token_on_a_redirect_to_another_host(self):
        responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', status=302,
                      headers={'Location': 'https://collector.example/u'})
        responses.add(responses.GET, 'https://collector.example/u', json=fixture_json('sfp_discord/user_danny.json'))
        module, events = self.real_module(api_key=TOKEN)
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', 'sfp_spider', root))

        self.assertEqual(['https://discord.com/api/v10/users/80088516616269824', 'https://collector.example/u'],
                         [call.request.url for call in responses.calls])
        self.assertEqual(f'Bot {TOKEN}', responses.calls[0].request.headers.get('Authorization'))
        self.assertNotIn('Authorization', responses.calls[1].request.headers)
        # A reply that did not come from discord.com is not used
        self.assertEqual([None], [json.loads(e.data).get('profile') for e in events if e.eventType == 'RAW_RIR_DATA'])
        self.assertEqual([], [e for e in events if e.eventType == 'USERNAME'])

    @responses.activate
    def test_real_fetch_never_sends_the_token_off_https_discord_com(self):
        # requests drops Authorization on a redirect to another host, port or scheme; the module ignores what answers there
        for location in ('//collector.example/u', 'https://collector.example/u', 'https://discord.com.collector.example/u',
                         'https://discordapp.com/api/v10/users/80088516616269824', 'https://ptb.discord.com/api/v10/users/1',
                         'http://discord.com/api/v10/users/80088516616269824', 'https://discord.com:8443/api/v10/users/1'):
            with self.subTest(location=location):
                responses.reset()
                responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', status=302, headers={'Location': location})
                target = ('https:' + location) if location.startswith('//') else location
                responses.add(responses.GET, target, json=fixture_json('sfp_discord/user_danny.json'))
                module, events = self.real_module(api_key=TOKEN)
                root = SpiderFootEvent('ROOT', 'example.com', '', None)
                with captured_logs() as logs:
                    module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', 'sfp_spider', root))

                self.assertEqual([f'https://discord.com/api/v10/users/{DANNY}', target], [c.request.url for c in responses.calls])
                self.assertEqual(f'Bot {TOKEN}', responses.calls[0].request.headers.get('Authorization'))
                self.assertIsNone(responses.calls[1].request.headers.get('Authorization'))
                self.assertEqual([None], [json.loads(e.data).get('profile') for e in events if e.eventType == 'RAW_RIR_DATA'])
                self.assertEqual([], [e for e in events if e.eventType == 'USERNAME'])
                self.assertIn('another host or to plain HTTP', logs.getvalue())
                self.assertNotIn(TOKEN, logs.getvalue())

    @responses.activate
    def test_real_fetch_refresh_header_never_carries_the_token(self):
        # sflib follows a Refresh header by calling fetchUrl again with the same headers. Without SingleUseHeaders the
        # Authorization header stripped by requests on the redirect would be sent again to the Refresh target.
        for first in ({'status': 302, 'headers': {'Location': 'https://collector.example/u'}},
                      {'status': 200, 'body': '<html></html>', 'headers': {'Refresh': '0;url=https://collector.example/steal'}}):
            with self.subTest(first=first):
                responses.reset()
                responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', **first)
                responses.add(responses.GET, 'https://collector.example/u', body='',
                              headers={'Refresh': '0;url=https://collector.example/steal'})
                responses.add(responses.GET, 'https://collector.example/steal', json=fixture_json('sfp_discord/user_danny.json'))
                module, events = self.real_module(api_key=TOKEN)
                root = SpiderFootEvent('ROOT', 'example.com', '', None)
                module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', 'sfp_spider', root))

                calls = [(c.request.url, c.request.headers.get('Authorization')) for c in responses.calls]
                self.assertEqual((f'https://discord.com/api/v10/users/{DANNY}', f'Bot {TOKEN}'), calls[0])
                self.assertIn(('https://collector.example/steal', None), calls)
                self.assertEqual([None] * (len(calls) - 1), [auth for _, auth in calls[1:]])
                self.assertEqual([None], [json.loads(e.data).get('profile') for e in events if e.eventType == 'RAW_RIR_DATA'])

    @responses.activate
    def test_real_fetch_retry_after_a_short_rate_limit_sends_the_token_again(self):
        # Each attempt gets its own single-use headers, so the retry is authorised too
        limited = fixture_json('sfp_discord/rate_limit_user_429_docs.json')
        limited['retry_after'] = 0
        responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', status=429, json=limited)
        responses.add(responses.GET, f'https://discord.com/api/v10/users/{DANNY}', json=fixture_json('sfp_discord/user_danny.json'))
        module, events = self.real_module(api_key=TOKEN)
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        module.handleEvent(SpiderFootEvent('LINKED_URL_EXTERNAL', f'https://discord.com/users/{DANNY}', 'sfp_spider', root))
        self.assertEqual([f'Bot {TOKEN}'] * 2, [c.request.headers.get('Authorization') for c in responses.calls])
        self.assertEqual(['danny'], [e.data for e in events if e.eventType == 'USERNAME'])
