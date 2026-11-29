# Fixtures in fixtures/sfp_youtube/ are trimmed real responses captured on 2026-11-29 from a Hetzner datacenter
# IP in Helsinki, FI (an EU address, so every channel *page* redirects to the cookie consent form):
#   05:52-06:02 UTC (re-checked at 06:17 UTC: same structure, view counts drifted):
#     rss_channel_UCBR8-60-B28hp2BmDPdntcQ.xml  GET https://www.youtube.com/feeds/videos.xml?channel_id=UCBR8-60-B28hp2BmDPdntcQ
#                                               (YouTube's official channel; 2 of 15 entries kept). The feed-level
#                                               yt:channelId has lost its UC prefix; the entries keep it.
#     oembed_video_jNQXAC9IVRw.json             GET https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=jNQXAC9IVRw&format=json
#     data_api_v3_no_key_403.json               GET https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics&forHandle=%40YouTube (no key)
#     data_api_v3_bad_key_400.json              the same with an invalid key
#     handle_consent_redirect_FI.json           GET https://www.youtube.com/@YouTube: the 302 to consent.youtube.com
#   06:17-06:24 UTC:
#     rss_user_YouTube.xml                      GET https://www.youtube.com/feeds/videos.xml?user=YouTube (1 of 15 entries kept)
#     rss_user_notfound_404.html                GET https://www.youtube.com/feeds/videos.xml?user=sfzq9x7kq2noexist (HTTP 404)
#     oembed_notfound_404.txt                   GET .../oembed?url=https://www.youtube.com/watch?v=AAAAAAAAAAA&format=json (HTTP 404)
#     consent_page_trimmed.html                 the consent page that redirect lands on (title kept, form removed)
# A successful Data API v3 channels.list reply could not be captured (no operator key was available), so the
# keyed success path is covered only by test/live/test_live_sfp_youtube.py (SF_KEY_YOUTUBE).
import json
import unittest
from unittest import mock


from modules.sfp_youtube import sfp_youtube
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_json, fixture_text

CHANNEL = 'UCBR8-60-B28hp2BmDPdntcQ'
RSS_CHANNEL = r'^https://www\.youtube\.com/feeds/videos\.xml\?channel_id=UCBR8-60-B28hp2BmDPdntcQ$'
RSS_USER = r'^https://www\.youtube\.com/feeds/videos\.xml\?user=YouTube$'
OEMBED = r'^https://www\.youtube\.com/oembed\?url=https://www\.youtube\.com/watch\?v=jNQXAC9IVRw&format=json$'
API = r'^https://www\.googleapis\.com/youtube/v3/channels\?'

CHANNEL_RAW = {
    'channel_id': CHANNEL,
    'title': 'YouTube',
    'url': f'https://www.youtube.com/channel/{CHANNEL}',
    'latest_videos': [
        {'id': 'GGProxIvLkk', 'title': 'saw the football paper bags and knew this would slap',
         'published': '2026-11-28T17:00:33+00:00', 'views': 11671},
        {'id': 'bywdvlhUtS4', 'title': '@patrickisanavajo is keeping indigenous tradition alive and beautiful as ever',
         'published': '2026-11-28T14:00:29+00:00', 'views': 8470},
    ],
}
VIDEO_RAW = {'video_id': 'jNQXAC9IVRw', 'url': 'https://www.youtube.com/watch?v=jNQXAC9IVRw', 'title': 'Me at the zoo',
             'author_name': 'jawed', 'author_url': 'https://www.youtube.com/@jawed', 'author_handle': '@jawed'}


# A channels.list reply shaped after the documented resource (developers.google.com/youtube/v3/docs/channels),
# not a capture (see above): YouTube's Google Developers channel, with its country.
API_CHANNEL = {
    'kind': 'youtube#channelListResponse',
    'pageInfo': {'totalResults': 1, 'resultsPerPage': 5},
    'items': [{
        'kind': 'youtube#channel',
        'id': 'UC_x5XG1OV2P6uZZ5FSM9Ttw',
        'snippet': {'title': 'Google for Developers', 'description': 'Subscribe to join a community of creative developers.',
                    'customUrl': '@googledevelopers', 'publishedAt': '2007-08-23T00:34:43Z', 'country': 'US'},
        'statistics': {'viewCount': '1', 'subscriberCount': '1', 'hiddenSubscriberCount': False, 'videoCount': '1'},
    }],
}


class TestModuleYouTube(unittest.TestCase):

    def harness(self, **opts):
        h = ModuleHarness(sfp_youtube, self.default_options, opts={**self.default_options, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        # sfscan names each module instance; the recursion guard relies on it.
        h.module.__name__ = 'sfp_youtube'
        return h

    def test_opts(self):
        module = sfp_youtube()
        self.assertEqual(set(module.opts), set(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_youtube()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        self.assertEqual(['SOCIAL_MEDIA', 'LINKED_URL_EXTERNAL', 'TARGET_WEB_CONTENT', 'USERNAME'], sfp_youtube().watchedEvents())

    def test_producedEvents_should_return_list(self):
        self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'SOCIAL_MEDIA', 'DESCRIPTION_ABSTRACT', 'COUNTRY_NAME', 'RAW_RIR_DATA'],
                         sfp_youtube().producedEvents())

    def test_meta_declares_the_optional_key(self):
        meta = sfp_youtube.meta
        self.assertIn('apikey-optional', meta['flags'])
        self.assertEqual('FREE_AUTH_LIMITED', meta['dataSource']['model'])
        self.assertTrue(meta['dataSource']['apiKeyInstructions'][0].startswith('Visit https://console.cloud.google.com/'))

    def test_link_parsing(self):
        refs = sfp_youtube.refsInUrl
        self.assertEqual([('channel', CHANNEL)], refs(f'https://www.youtube.com/channel/{CHANNEL}/videos'))
        self.assertEqual([('handle', 'GoogleDevelopers')], refs('https://youtube.com/@GoogleDevelopers'))
        self.assertEqual([('handle', 'YouTube')], refs('https://m.youtube.com/@YouTube/videos'))
        self.assertEqual([('c', 'YouTube')], refs('https://www.youtube.com/c/YouTube'))
        self.assertEqual([('user', 'YouTube')], refs('https://www.youtube.com/user/YouTube'))
        self.assertEqual([('video', 'jNQXAC9IVRw')], refs('https://youtu.be/jNQXAC9IVRw'))
        self.assertEqual([('video', 'jNQXAC9IVRw')], refs('https://www.youtube.com/watch?feature=x&v=jNQXAC9IVRw'))
        self.assertEqual([('video', 'GGProxIvLkk')], refs('https://www.youtube.com/shorts/GGProxIvLkk'))
        self.assertEqual([], refs(f'https://notyoutube.com/channel/{CHANNEL}'))
        self.assertEqual([], refs(f'https://example.org/youtube.com/channel/{CHANNEL}'))
        self.assertEqual([], refs('https://www.youtube.com/results?search_query=spiderfoot'))
        self.assertEqual([('channel', CHANNEL)], refs(f'https://music.youtube.com/channel/{CHANNEL}'))
        content = sfp_youtube.refsInContent('see youtube.com/@jawed. or <a href="https://www.youtube.com/@ignored">x</a>')
        self.assertEqual([('handle', 'jawed')], content)

    def test_page_text_parsing(self):
        refs = sfp_youtube.refsInContent
        # Another host ending in youtube.com, or youtu.be as a path segment, is not YouTube
        self.assertEqual([], refs(f'notyoutube.com/channel/{CHANNEL} evil-youtube.com/@jawed fakeyoutube.com/watch?v=jNQXAC9IVRw '
                                  'example.org/youtu.be/jNQXAC9IVRw xyoutu.be/jNQXAC9IVRw'))
        # A sentence-final full stop is not part of a /user/ or /c/ name; dots inside one are
        self.assertEqual([('user', 'YouTube'), ('c', 'You.Tube')], refs('See youtube.com/user/YouTube. Or youtube.com/c/You.Tube, too'))
        self.assertEqual([('channel', CHANNEL), ('video', 'jNQXAC9IVRw')],
                         refs(f'music.youtube.com/channel/{CHANNEL} <iframe src="//www.youtube.com/embed/jNQXAC9IVRw"></iframe>'))
        # A link whose text repeats its own URL arrives as LINKED_URL_EXTERNAL; only the plain-text channel is kept
        self.assertEqual([('user', 'GoogleDevelopers')],
                         refs(f'<a href="https://www.youtube.com/channel/{CHANNEL}">youtube.com/channel/{CHANNEL}</a> '
                              'and youtube.com/user/GoogleDevelopers'))

    # ------------------------------------------------------------------ keyless feeds

    def test_channel_link_is_resolved_from_the_feed(self):
        with self.harness() as h:
            h.route(RSS_CHANNEL, text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            social = h.event('SOCIAL_MEDIA', f'YouTube: <SFURL>https://www.youtube.com/channel/{CHANNEL}</SFURL>', module='sfp_social')
            h.module.handleEvent(social)

            self.assertEqual([f'https://www.youtube.com/feeds/videos.xml?channel_id={CHANNEL}'], h.urls())
            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in h.events])
            # The channel id keeps its UC prefix although the feed-level yt:channelId lost it
            self.assertEqual(CHANNEL_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertIs(social, h.events[0].sourceEvent)

    def test_max_videos(self):
        with self.harness(max_videos=1) as h:
            h.route(RSS_CHANNEL, text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}')
            self.assertEqual(['GGProxIvLkk'], [v['id'] for v in json.loads(h.data('RAW_RIR_DATA')[0])['latest_videos']])

    def test_legacy_user_link_is_resolved_to_its_channel(self):
        with self.harness() as h:
            h.route(RSS_USER, text=fixture_text('sfp_youtube/rss_user_YouTube.xml'))
            h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/YouTube')
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual((CHANNEL, 'YouTube'), (raw['channel_id'], raw['title']))
            self.assertEqual(1, len(raw['latest_videos']))

    def test_channel_named_in_page_text_is_reported_as_social_media(self):
        with self.harness() as h:
            h.route(RSS_CHANNEL, text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            content = h.event('TARGET_WEB_CONTENT', f'Subscribe at youtube.com/channel/{CHANNEL} today', module='sfp_spider')
            h.module.handleEvent(content)

            self.assertEqual(['SOCIAL_MEDIA', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual(f'YouTube: <SFURL>https://www.youtube.com/channel/{CHANNEL}</SFURL>', h.events[0].data)
            self.assertIs(content, h.events[0].sourceEvent)
            self.assertIs(h.events[0], h.events[1].sourceEvent)

    def test_channel_is_reported_once(self):
        with self.harness() as h:
            h.route(RSS_CHANNEL, text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            h.route(RSS_USER, text=fixture_text('sfp_youtube/rss_user_YouTube.xml'))
            h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/YouTube')
            h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}')
            h.run('SOCIAL_MEDIA', f'YouTube: <SFURL>https://youtube.com/channel/{CHANNEL}</SFURL>')
            # The channel id was already reported via the /user/ link, so its feed is not fetched again
            self.assertEqual(['https://www.youtube.com/feeds/videos.xml?user=YouTube'], h.urls())
            self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_missing_channel_feed_emits_nothing(self):
        with self.harness() as h:
            h.route(r'feeds/videos\.xml', text=fixture_text('sfp_youtube/rss_user_notfound_404.html'), code=404)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/sfzq9x7kq2noexist'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/channel/UCsfzq9x7kq2noexist00000'))
            self.assertEqual(2, len(h.requests))

    def test_feed_about_another_channel_is_ignored(self):
        with self.harness() as h:
            h.route(r'feeds/videos\.xml\?channel_id=UCaaaaaaaaaaaaaaaaaaaaaa', text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/channel/UCaaaaaaaaaaaaaaaaaaaaaa'))

    def test_malformed_feed_is_an_error_not_a_miss(self):
        truncated = fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml')[:900]
        with self.harness() as h:
            h.route(RSS_CHANNEL, text=truncated)
            h.route(RSS_USER, text=fixture_text('sfp_youtube/consent_page_trimmed.html'))
            with mock.patch.object(h.module, 'error') as error:
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}'))
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/YouTube'))
            self.assertEqual(1, error.call_count)

    def test_server_errors_and_failed_connections_emit_nothing(self):
        with self.harness() as h:
            h.route(RSS_CHANNEL, text='', code=500)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/YouTube'))  # unrouted
            self.assertEqual(2, len(h.requests))

    def test_consent_wall_stops_keyless_lookups(self):
        consent = fixture_json('sfp_youtube/handle_consent_redirect_FI.json')['response_headers']['location'][0]
        with self.harness() as h:
            h.route(r'www\.youtube\.com/', text=fixture_text('sfp_youtube/consent_page_trimmed.html'), realurl=consent)
            with mock.patch.object(h.module, 'info') as info, mock.patch.object(h.module, 'error') as error:
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}'))
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/user/YouTube'))
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://youtu.be/jNQXAC9IVRw'))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len([c for c in info.call_args_list if 'consent' in c.args[0]]))
            error.assert_not_called()

    def test_handles_need_a_key(self):
        with self.harness() as h:
            h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/@GoogleDevelopers')
            h.run('SOCIAL_MEDIA', 'YouTube: <SFURL>https://www.youtube.com/c/YouTube</SFURL>')
            h.run('TARGET_WEB_CONTENT', 'youtube.com/@jawed')
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ videos

    def test_video_link_puts_its_uploader_in_raw_data_only(self):
        with self.harness() as h:
            h.route(OEMBED, json=fixture_json('sfp_youtube/oembed_video_jNQXAC9IVRw.json'))
            link = h.event('LINKED_URL_EXTERNAL', 'https://youtu.be/jNQXAC9IVRw')
            h.module.handleEvent(link)
            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual(VIDEO_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertIs(link, h.events[0].sourceEvent)

    def test_embedded_video_in_page_is_looked_up_once(self):
        with self.harness() as h:
            h.route(OEMBED, json=fixture_json('sfp_youtube/oembed_video_jNQXAC9IVRw.json'))
            h.run('TARGET_WEB_CONTENT', '<iframe src="https://www.youtube.com/embed/jNQXAC9IVRw?rel=0"></iframe>'
                                        '<iframe src="https://www.youtube-nocookie.com/embed/jNQXAC9IVRw"></iframe>')
            h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/watch?v=jNQXAC9IVRw')
            self.assertEqual(1, len(h.requests))
            self.assertEqual([VIDEO_RAW], [json.loads(d) for d in h.data('RAW_RIR_DATA')])
            self.assertNotIn('ACCOUNT_EXTERNAL_OWNED', h.types())
            self.assertNotIn('SOCIAL_MEDIA', h.types())

    def test_unknown_video_emits_nothing(self):
        with self.harness() as h:
            h.route(r'oembed\?', text=fixture_text('sfp_youtube/oembed_notfound_404.txt'), code=404)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/watch?v=AAAAAAAAAAA'))

    def test_video_lookups_are_capped_and_optional(self):
        with self.harness(max_video_links=1) as h:
            h.route(r'oembed\?', text=fixture_text('sfp_youtube/oembed_notfound_404.txt'), code=404)
            h.run('TARGET_WEB_CONTENT', 'youtu.be/AAAAAAAAAAA youtu.be/BBBBBBBBBBB')
            self.assertEqual(1, len(h.requests))
        with self.harness(resolve_video_links=False) as h:
            h.run('LINKED_URL_EXTERNAL', 'https://youtu.be/jNQXAC9IVRw')
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ usernames

    def test_username_is_checked_as_a_legacy_name_without_a_key(self):
        with self.harness() as h:
            h.route(RSS_USER, text=fixture_text('sfp_youtube/rss_user_YouTube.xml'))
            username = h.event('USERNAME', 'YouTube')
            h.module.handleEvent(username)
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual('YouTube (Category: video)\n<SFURL>https://www.youtube.com/user/YouTube</SFURL>', h.events[0].data)
            self.assertIs(username, h.events[0].sourceEvent)
            self.assertIs(h.events[0], h.events[1].sourceEvent)
            self.assertEqual(CHANNEL, json.loads(h.events[1].data)['channel_id'])

    def test_unknown_legacy_username_emits_nothing(self):
        with self.harness() as h:
            h.route(r'feeds/videos\.xml\?user=sfzq9x7kq2noexist$', text=fixture_text('sfp_youtube/rss_user_notfound_404.html'), code=404)
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(1, len(h.requests))

    def test_usernames_that_cannot_be_handles_are_skipped(self):
        with self.harness() as h:
            for name in ('abc', 'user@example.com', '12345678', 'admin', 'has space', '.dotfirst', 'x' * 31):
                h.run('USERNAME', name)
            # legacy names are letters and digits only
            h.run('USERNAME', 'under_score')
            self.assertEqual([], h.requests)

    def test_check_usernames_off(self):
        with self.harness(check_usernames=False) as h:
            h.run('USERNAME', 'YouTube')
            self.assertEqual([], h.requests)

    # ------------------------------------------------------------------ Data API v3 (keyed)

    def test_api_key_is_sent_in_a_header_for_handle_lookups(self):
        with self.harness(api_key='operator-key') as h:
            h.route(API, json=fixture_json('sfp_youtube/data_api_v3_bad_key_400.json'), code=400)
            with mock.patch.object(h.module, 'error'):
                h.run('USERNAME', 'GoogleDevelopers')
            self.assertEqual(['https://www.googleapis.com/youtube/v3/channels?part=snippet%2Cstatistics%2CbrandingSettings'
                              '&forHandle=%40GoogleDevelopers'], h.urls())
            self.assertEqual('operator-key', h.requests[0]['headers']['X-Goog-Api-Key'])
            self.assertNotIn('operator-key', h.urls()[0])

    def test_invalid_key_stops_api_use_but_not_keyless_lookups(self):
        with self.harness(api_key='bad') as h:
            h.route(API, json=fixture_json('sfp_youtube/data_api_v3_bad_key_400.json'), code=400)
            h.route(RSS_CHANNEL, text=fixture_text(f'sfp_youtube/rss_channel_{CHANNEL}.xml'))
            h.route(RSS_USER, text=fixture_text('sfp_youtube/rss_user_YouTube.xml'))
            with mock.patch.object(h.module, 'error') as error:
                self.assertEqual([], h.run('USERNAME', 'GoogleDevelopers'))
                self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/@jawed'))
                h.run('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}')
                # With the API disabled, usernames fall back to the legacy-name feed
                h.run('USERNAME', 'YouTube')
            self.assertEqual(1, error.call_count)
            self.assertIn('API_KEY_INVALID', error.call_args.args[0])
            self.assertEqual(1, len([u for u in h.urls() if 'googleapis' in u]))
            self.assertEqual(CHANNEL_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(['YouTube (Category: video)\n<SFURL>https://www.youtube.com/user/YouTube</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_permission_denied_stops_api_use(self):
        with self.harness(api_key='k') as h:
            h.route(API, json=fixture_json('sfp_youtube/data_api_v3_no_key_403.json'), code=403)
            with mock.patch.object(h.module, 'error') as error:
                h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/@GoogleDevelopers')
                h.run('LINKED_URL_EXTERNAL', 'https://www.youtube.com/@YouTube')
            self.assertEqual(1, len(h.requests))
            self.assertIn('PERMISSION_DENIED', error.call_args.args[0])
            self.assertEqual([], h.events)

    # ------------------------------------------------------------------ username-only matches

    def test_username_only_match_reports_no_country(self):
        # A channel whose handle equals a USERNAME may be a namesake's: its country is not
        # reported (sfp_gamingprofiles' rule); the account, description and raw data are.
        self.assertFalse(sfp_youtube.opts['username_details'])
        with self.harness(api_key='operator-key') as h:
            h.route(API, json=API_CHANNEL)
            h.run('USERNAME', 'GoogleDevelopers')
            self.assertEqual(['YouTube (Category: video)\n<SFURL>https://www.youtube.com/@GoogleDevelopers</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual([], h.data('COUNTRY_NAME'))
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'], [e.eventType for e in h.events])
            self.assertEqual('US', json.loads(h.data('RAW_RIR_DATA')[0])['country'])
        with self.harness(api_key='operator-key', username_details=True) as h:
            h.route(API, json=API_CHANNEL)
            h.run('USERNAME', 'GoogleDevelopers')
            self.assertEqual(['United States'], h.data('COUNTRY_NAME'))
            self.assertIs(h.emitted('ACCOUNT_EXTERNAL_OWNED')[0], h.emitted('COUNTRY_NAME')[0].sourceEvent)

    def test_channel_linked_from_the_target_keeps_its_country(self):
        for origin, data in (('LINKED_URL_EXTERNAL', 'https://www.youtube.com/@GoogleDevelopers'),
                             ('SOCIAL_MEDIA', 'YouTube: <SFURL>https://www.youtube.com/@GoogleDevelopers</SFURL>'),
                             ('TARGET_WEB_CONTENT', '<p>Watch us on youtube.com/@GoogleDevelopers</p>')):
            with self.subTest(origin=origin), self.harness(api_key='operator-key') as h:
                h.route(API, json=API_CHANNEL)
                link = h.event(origin, data, module='sfp_spider')
                h.module.handleEvent(link)
                self.assertEqual(['United States'], h.data('COUNTRY_NAME'))
                parent = h.emitted('SOCIAL_MEDIA')[0] if origin == 'TARGET_WEB_CONTENT' else link
                self.assertIs(parent, h.emitted('COUNTRY_NAME')[0].sourceEvent)

    def test_country_held_back_from_a_username_match_follows_a_later_link(self):
        for data in ('https://www.youtube.com/@GoogleDevelopers', 'https://www.youtube.com/channel/UC_x5XG1OV2P6uZZ5FSM9Ttw'):
            with self.subTest(link=data), self.harness(api_key='operator-key') as h:
                h.route(API, json=API_CHANNEL)
                h.run('USERNAME', 'GoogleDevelopers')
                self.assertEqual([], h.data('COUNTRY_NAME'))
                link = h.event('LINKED_URL_EXTERNAL', data, module='sfp_spider')
                h.module.handleEvent(link)
                self.assertEqual(['United States'], h.data('COUNTRY_NAME'))
                self.assertIs(link, h.emitted('COUNTRY_NAME')[0].sourceEvent)
                # Reported once, and the channel is not reported again.
                h.run('SOCIAL_MEDIA', 'YouTube: <SFURL>https://www.youtube.com/@GoogleDevelopers</SFURL>')
                self.assertEqual(1, len(h.data('COUNTRY_NAME')))
                self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    # ------------------------------------------------------------------ recursion

    def test_recursion_guard_and_own_events(self):
        with self.harness() as h:
            mine = h.event('RAW_RIR_DATA', '{}', module='sfp_youtube')
            link = h.event('LINKED_URL_EXTERNAL', f'https://www.youtube.com/channel/{CHANNEL}', source=mine, module='sfp_x')
            h.module.handleEvent(link)
            h.module.handleEvent(h.event('SOCIAL_MEDIA', f'YouTube: <SFURL>https://www.youtube.com/channel/{CHANNEL}</SFURL>',
                                         module='sfp_youtube'))
            h.module.handleEvent(h.event('USERNAME', 'YouTube', source=link, module='sfp_social'))
            self.assertEqual([], h.requests)

    def test_other_networks_are_ignored(self):
        with self.harness() as h:
            h.run('SOCIAL_MEDIA', f'Twitter: <SFURL>https://www.youtube.com/channel/{CHANNEL}</SFURL>')
            self.assertEqual([], h.requests)
