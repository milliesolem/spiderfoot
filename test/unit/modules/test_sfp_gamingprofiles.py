# Fixtures in fixtures/sfp_gamingprofiles/ are trimmed real responses, captured through
# sflib.SpiderFoot.fetchUrl (Firefox 128 User-Agent) on 2026-11-29 between 06:39 and 06:45 UTC
# from a Hetzner datacenter IP in Helsinki, FI (AS24940). Trimming only cuts; nothing is added.
#   steam_id_robinwalker.xml        GET https://steamcommunity.com/id/robinwalker?xml=1 (Valve developer's public
#                                   profile; 31 of its 33 nameless <group> id stubs removed). The same body is served
#                                   for /profiles/76561197960435530?xml=1 (only group member counts differed).
#   steam_id_xpaw.xml               GET https://steamcommunity.com/id/xpaw?xml=1 (SteamDB founder, public, no realname)
#   steam_id_gabelogannewell_friendsonly.xml  GET https://steamcommunity.com/id/gabelogannewell?xml=1 (friendsonly)
#   steam_notfound.xml              GET https://steamcommunity.com/id/sfzq9x7kq2noexist?xml=1 (HTTP 200 <response><error>);
#                                   /profiles/76561190000000001?xml=1 returned the identical body
#   steam_429.html                  GET https://steamcommunity.com/id/robinwalker at 06:44 UTC, HTTP 429 after about a
#                                   dozen Steam requests from this host that morning (title and error message kept)
#   roblox_usernames_builderman.json  POST https://users.roblox.com/v1/usernames/users
#                                   {"usernames": ["builderman"], "excludeBannedUsers": false} (Roblox's official account)
#   roblox_usernames_notfound.json  the same POST for "sfzq9x7kq2noexist" (HTTP 200, empty data)
#   roblox_user_156.json, roblox_user_261.json  GET https://users.roblox.com/v1/users/{156,261} (builderman, Shedletsky:
#                                   long-standing Roblox staff accounts)
#   roblox_user_invalid_404.json    GET https://users.roblox.com/v1/users/999999999999 (HTTP 404, code 3)
#   roblox_username_history_261.json  GET .../v1/users/261/username-history?limit=10&sortOrder=Asc (HTTP 200)
#   roblox_username_history_429.json  the same GET one second later (HTTP 429, headers in HISTORY_429_HEADERS)
#   mojang_profile_jeb_.json        GET https://api.mojang.com/users/profiles/minecraft/jeb_ (Mojang's lead developer)
#   mojang_profile_notfound_404.json  GET .../users/profiles/minecraft/sfzq9x7kq2noex (HTTP 404)
#   mojang_session_jeb_.json        GET https://sessionserver.mojang.com/session/minecraft/profile/853c80ef3c3749fdaa49938b674adae6
#                                   A second sessionserver call one second later returned HTTP 429 with an empty body
#                                   and x-minecraft-rate-limit-result: OVER_LIMIT; an unknown UUID
#                                   (00000000000000000000000000000001) later returned HTTP 204 with an empty body.
#   twitch_page_twitch.html         GET https://www.twitch.tv/twitch: title, og/twitter/description meta tags (attribute
#                                   order as served, which varies between requests) and the ld+json graph with its
#                                   clip list cut to the first item and re-serialised
#   twitch_page_notfound.html       GET https://www.twitch.tv/sfzq9x7kq2noexist (HTTP 200), meta tags
#   kick_page_kick.html             GET https://kick.com/kick: meta tags, both ld+json blocks and the Next.js payload
#                                   chunk holding the "Channel info kick" query, cut after that query
#   kick_page_notfound_404.html     GET https://kick.com/sfzq9x7kq2noexist (HTTP 404), meta tags
#   cloudflare_challenge_403.html   GET https://www.faceit.com/en/players/s1mple at 06:45 UTC: HTTP 403, cf-mitigated:
#                                   challenge, scripts removed. Kick is served through the same Cloudflare front.
# Captured by the reviewer the same way and from the same host, 2026-11-29 07:17-07:18 UTC, while both channels were live:
#   twitch_page_eslcs_live.html     GET https://www.twitch.tv/eslcs (ESL's official Counter-Strike channel, live rerun):
#                                   head tags and the ld+json graph (ProfilePage, BreadcrumbList, the VOD ItemList cut to its
#                                   first item, then the live VideoObject), re-serialised after the cut
#   kick_page_xqc_live.html         GET https://kick.com/xqc (the streamer's official channel, live): head tags, ld+json and
#                                   the Next.js chunk holding the "Channel info xqc" query (with its livestream), cut after it
import json
import unittest
from unittest import mock


from modules.sfp_gamingprofiles import minecraft_textures, sfp_gamingprofiles
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent
from test.unit.modules.harness import ModuleHarness, fixture_text

FX = 'sfp_gamingprofiles/'
NAME = 'sfp_gamingprofiles'

STEAM_ROBIN = r'^https://steamcommunity\.com/id/robinwalker\?xml=1$'
ROBLOX_LOOKUP = r'^https://users\.roblox\.com/v1/usernames/users$'
ROBLOX_HISTORY = r'^https://users\.roblox\.com/v1/users/\d+/username-history\?limit=10&sortOrder=Asc$'
MOJANG = r'^https://api\.mojang\.com/users/profiles/minecraft/'
SESSION = r'^https://sessionserver\.mojang\.com/session/minecraft/profile/'

HISTORY_429_HEADERS = {'retry-after': '5', 'x-ratelimit-limit': '1, 1;w=60', 'x-ratelimit-remaining': '0',
                       'x-envoy-ratelimited': 'true', 'content-type': 'application/json; charset=utf-8'}
MOJANG_HEADERS = {'x-minecraft-rate-limit-result': 'UNDER_LIMIT', 'cache-control': 'max-age=300',
                  'content-type': 'application/json'}
CHALLENGE_HEADERS = {'cf-mitigated': 'challenge', 'server': 'cloudflare', 'content-type': 'text/html; charset=UTF-8'}

ROBIN_URL = 'https://steamcommunity.com/id/robinwalker'
ROBIN_SUMMARY = (
    "If there's someone on Discord claiming to be me, they're trying to scam you. No one from Valve or Steam "
    "Support will ever contact you over Discord, or any other social / chat service, including Steam chat itself. "
    "Instead, all Steam's support issues are resolved directly through Steam's support site at "
    "https://help.steampowered.com/ I don't have the ability to take down scammer Discord accounts, so please "
    "report any such scammers to Discord at: "
    "https://support.discord.com/hc/en-us/articles/360000291932-How-to-Properly-Report-Issues-to-Trust-Safety")
ROBIN_LINKS = ['https://help.steampowered.com/',
               'https://support.discord.com/hc/en-us/articles/360000291932-How-to-Properly-Report-Issues-to-Trust-Safety']
ROBIN_RAW = {
    'steamid64': '76561197960435530', 'persona': 'Robin', 'custom_url': 'robinwalker', 'privacy': 'public',
    'member_since': 'September 12, 2003', 'vac_banned': False, 'trade_ban': 'None', 'limited': False,
    'groups': ['Valve', 'Dota 2 Internal', "garry's mod"],
}


def kinds(events):
    return [e.eventType for e in events]


class TestModuleGamingProfiles(unittest.TestCase):

    def harness(self, **opts):
        h = ModuleHarness(sfp_gamingprofiles, self.default_options, opts={**self.default_options, **opts},
                          target_value='example.com', target_type='INTERNET_NAME')
        # sfscan names each module instance; the recursion guard relies on it.
        h.module.__name__ = NAME
        return h

    def only(self, platform, **opts):
        """A harness with every platform but one switched off."""
        flags = {f"check_{p}": p == platform for p in ('steam', 'roblox', 'minecraft', 'twitch', 'kick')}
        return self.harness(**{**flags, **opts})

    def route_robin(self, h):
        h.route(STEAM_ROBIN, text=fixture_text(FX + 'steam_id_robinwalker.xml'),
                headers={'content-type': 'text/xml; charset=utf-8'})

    def route_builderman(self, h):
        h.route(ROBLOX_LOOKUP, text=fixture_text(FX + 'roblox_usernames_builderman.json'), method='POST')
        h.route(r'^https://users\.roblox\.com/v1/users/156$', text=fixture_text(FX + 'roblox_user_156.json'))

    def route_jeb(self, h):
        h.route(MOJANG + r'(?i:jeb_)$', text=fixture_text(FX + 'mojang_profile_jeb_.json'), headers=MOJANG_HEADERS)

    # ---- module contract ----

    def test_opts(self):
        module = sfp_gamingprofiles()
        self.assertEqual(set(module.opts), set(module.optdescs))
        self.assertNotIn('api_key', ' '.join(module.opts))

    def test_setup(self):
        module = sfp_gamingprofiles()
        module.setup(SpiderFoot(self.default_options), dict())
        self.assertEqual(set(), module.disabled)
        self.assertEqual(0, module.usernames_checked)

    def test_watchedEvents_should_return_list(self):
        self.assertEqual(['USERNAME', 'SOCIAL_MEDIA', 'LINKED_URL_EXTERNAL', 'TARGET_WEB_CONTENT'],
                         sfp_gamingprofiles().watchedEvents())

    def test_producedEvents_should_return_list(self):
        self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'SOCIAL_MEDIA', 'HUMAN_NAME', 'GEOINFO', 'COUNTRY_NAME',
                          'DESCRIPTION_ABSTRACT', 'LINKED_URL_EXTERNAL', 'USERNAME', 'RAW_RIR_DATA'],
                         sfp_gamingprofiles().producedEvents())

    def test_meta(self):
        meta = sfp_gamingprofiles.meta
        self.assertEqual(["Social Media"], meta['categories'])
        self.assertEqual([], meta['flags'])
        self.assertEqual("FREE_NOAUTH_LIMITED", meta['dataSource']['model'])
        for site in ('Steam', 'Roblox', 'Minecraft', 'Twitch', 'Kick'):
            self.assertIn(site, meta['dataSource']['description'])

    # ---- Steam ----

    def test_steam_username_public_profile(self):
        with self.only('steam', username_details=True) as h:
            self.route_robin(h)
            events = h.run('USERNAME', 'robinwalker')

            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'HUMAN_NAME', 'GEOINFO', 'COUNTRY_NAME', 'DESCRIPTION_ABSTRACT',
                              'DESCRIPTION_ABSTRACT', 'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL', 'RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual([f"Steam (Category: gaming)\n<SFURL>{ROBIN_URL}</SFURL>"], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Robin Walker'], h.data('HUMAN_NAME'))
            self.assertEqual(['Bellevue, Washington, United States'], h.data('GEOINFO'))
            self.assertEqual(['United States'], h.data('COUNTRY_NAME'))
            self.assertEqual([f"Steam profile robinwalker (76561197960435530): {ROBIN_SUMMARY}",
                              "Steam account robinwalker (76561197960435530) created 2003-09-12"],
                             h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(ROBIN_LINKS, h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual(ROBIN_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
            # A name collision: no USERNAME or SOCIAL_MEDIA, and the details hang off the account.
            self.assertEqual([], h.data('USERNAME') + h.data('SOCIAL_MEDIA'))
            account = events[0]
            self.assertTrue(all(e.sourceEvent is account for e in events[1:]))
            self.assertEqual(NAME, account.module)
            self.assertEqual([], h.unmatched)

    def test_username_match_reports_no_personal_details_or_links_by_default(self):
        # A USERNAME hit only means someone on Steam uses that name: the account, its description and
        # RAW_RIR_DATA are reported, but its real name, location and links (which other modules would
        # search and spider) are not, unless username_details is on.
        with self.only('steam', username_details=False) as h:
            self.route_robin(h)
            events = h.run('USERNAME', 'robinwalker')
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual(ROBIN_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))
        # The same profile reached through a link on the target's site is the target's: details are reported.
        with self.only('steam', username_details=False) as h:
            self.route_robin(h)
            events = h.run('SOCIAL_MEDIA', f"Steam: <SFURL>{ROBIN_URL}</SFURL>")
            self.assertEqual(['HUMAN_NAME', 'GEOINFO', 'COUNTRY_NAME', 'DESCRIPTION_ABSTRACT', 'DESCRIPTION_ABSTRACT',
                              'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL', 'RAW_RIR_DATA'], kinds(events))
        self.assertFalse(sfp_gamingprofiles.opts['username_details'])

    def test_undecodable_body_is_read_with_replacement_characters(self):
        # fetchUrl hands back bytes when a body is neither valid UTF-8 nor ASCII.
        body = fixture_text(FX + 'steam_id_robinwalker.xml').encode('utf-8').replace(b'Bellevue', b'Bellevue\xff')
        with self.only('steam', username_details=True) as h:
            h.route(STEAM_ROBIN, text=body)
            h.run('USERNAME', 'robinwalker')
            self.assertEqual(['Bellevue\ufffd, Washington, United States'], h.data('GEOINFO'))
            self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))

    def test_steam_username_match_ignores_case_and_skips_empty_fields(self):
        with self.only('steam', username_details=True) as h:
            h.route(r'^https://steamcommunity\.com/id/xpaw\?xml=1$', text=fixture_text(FX + 'steam_id_xpaw.xml'))
            events = h.run('USERNAME', 'xpaw')

            # The account is reported under the name looked up, not Steam's spelling of it (see
            # sfp_accounts.py), so sfp_accounts' and user-scanner's reports of it are identical.
            self.assertEqual(["Steam (Category: gaming)\n<SFURL>https://steamcommunity.com/id/xpaw</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            # realname and location are empty in this profile.
            self.assertEqual([], h.data('HUMAN_NAME') + h.data('GEOINFO') + h.data('COUNTRY_NAME'))
            self.assertEqual(['Steam profile xPaw (76561197972494985): https://xpaw.me',
                              'Steam account xPaw (76561197972494985) created 2004-12-27'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(['https://xpaw.me'], h.data('LINKED_URL_EXTERNAL'))
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual(['SteamDB', 'mY.RuN ~ Community ~ Public', 'maGicalwinhacks'], raw['groups'])
            self.assertEqual('xPaw', raw['custom_url'])
            self.assertEqual(5, len(events))

    def test_steam_friendsonly_profile_reports_id64_url_and_no_personal_fields(self):
        with self.only('steam') as h:
            h.route(r'^https://steamcommunity\.com/id/gabelogannewell\?xml=1$',
                    text=fixture_text(FX + 'steam_id_gabelogannewell_friendsonly.xml'))
            events = h.run('USERNAME', 'gabelogannewell')

            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'RAW_RIR_DATA'], kinds(events))
            # The profile has no custom URL in its XML, but answers at the vanity URL that was looked up.
            self.assertEqual(["Steam (Category: gaming)\n<SFURL>https://steamcommunity.com/id/gabelogannewell</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual({'steamid64': '76561197960287930', 'persona': 'Rabscuttle', 'custom_url': None,
                              'privacy': 'friendsonly', 'member_since': None, 'vac_banned': False, 'trade_ban': 'None',
                              'limited': False, 'groups': []}, json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_steam_not_found(self):
        with self.only('steam') as h:
            h.route(r'steamcommunity\.com/id/sfzq9x7kq2noexist\?xml=1$', text=fixture_text(FX + 'steam_notfound.xml'))
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(1, len(h.requests))

    def test_steam_username_must_equal_custom_url(self):
        # /id/{name} resolving to a public profile whose custom URL is something else is not reported.
        with self.only('steam') as h:
            h.route(r'steamcommunity\.com/id/robin\?xml=1$', text=fixture_text(FX + 'steam_id_robinwalker.xml'))
            self.assertEqual([], h.run('USERNAME', 'robin'))

    def test_steam_rate_limit_disables_steam_for_the_scan(self):
        with self.only('steam') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            h.route(r'steamcommunity\.com/', text=fixture_text(FX + 'steam_429.html'), code=429,
                    headers={'content-type': 'text/html; charset=UTF-8'})
            self.assertEqual([], h.run('USERNAME', 'robinwalker'))
            self.assertEqual([], h.run('USERNAME', 'gabelogannewell'))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://steamcommunity.com/id/xpaw'))
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, error.call_count)
            self.assertIn('steam rate limited', error.call_args[0][0])

    def test_steam_truncated_xml_is_an_error_not_a_miss(self):
        with self.only('steam') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            h.route(STEAM_ROBIN, text=fixture_text(FX + 'steam_id_robinwalker.xml')[:900])
            self.assertEqual([], h.run('USERNAME', 'robinwalker'))
            self.assertEqual(1, error.call_count)
            self.assertIn('XML parse error', error.call_args[0][0])
            # Not a rate limit: later lookups still go out.
            h.route(r'steamcommunity\.com/id/xpaw\?xml=1$', text=fixture_text(FX + 'steam_id_xpaw.xml'))
            h.run('USERNAME', 'xpaw')
            self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))

    def test_steam_html_instead_of_xml_is_an_error(self):
        with self.only('steam') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            # The real Steam HTML error page, routed here with status 200 to stand for HTML served in place of XML.
            h.route(STEAM_ROBIN, text=fixture_text(FX + 'steam_429.html'))
            self.assertEqual([], h.run('USERNAME', 'robinwalker'))
            self.assertIn('unexpected XML root <html>', error.call_args[0][0])

    def test_steam_outage_and_server_error_are_skipped(self):
        with self.only('steam') as h:
            h.route(STEAM_ROBIN, code=503, text='')
            self.assertEqual([], h.run('USERNAME', 'robinwalker'))
            self.assertEqual([], h.run('USERNAME', 'xpaw'))  # unrouted: fetchUrl returns code None
            self.assertEqual(2, len(h.requests))
            self.assertEqual(set(), h.module.disabled)

    def test_steam_location_country_uses_other_country_names(self):
        # The real robinwalker body with its location swapped in-test: Steam writes "Türkiye",
        # and a country's longer or older name must map to the one SpiderFoot uses.
        for location, countries in (('Istanbul, İstanbul, Türkiye', ['Turkey']),
                                    ('Amsterdam, North Holland, The Netherlands', ['Netherlands']),
                                    ('Vilnius, Republic of Lithuania', ['Lithuania']),
                                    ('Somewhere, Atlantis', [])):
            with self.subTest(location=location):
                body = fixture_text(FX + 'steam_id_robinwalker.xml')
                body = body.replace('Bellevue, Washington, United States', location)
                with self.only('steam', username_details=True) as h:
                    h.route(STEAM_ROBIN, text=body, headers={'content-type': 'text/xml; charset=utf-8'})
                    h.run('USERNAME', 'robinwalker')
                    self.assertEqual([location], h.data('GEOINFO'))
                    self.assertEqual(countries, h.data('COUNTRY_NAME'))

    def test_steam_profiles_link_reports_custom_url_as_username(self):
        with self.only('steam') as h:
            h.route(r'^https://steamcommunity\.com/profiles/76561197960435530\?xml=1$',
                    text=fixture_text(FX + 'steam_id_robinwalker.xml'))
            social = 'Steam: <SFURL>https://steamcommunity.com/profiles/76561197960435530</SFURL>'
            events = h.run('SOCIAL_MEDIA', social)

            self.assertEqual(['USERNAME', 'HUMAN_NAME', 'GEOINFO', 'COUNTRY_NAME', 'DESCRIPTION_ABSTRACT',
                              'DESCRIPTION_ABSTRACT', 'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL', 'RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual(['robinwalker'], h.data('USERNAME'))
            # The SOCIAL_MEDIA input already represents the account.
            self.assertEqual([], h.data('ACCOUNT_EXTERNAL_OWNED') + h.data('SOCIAL_MEDIA'))
            self.assertTrue(all(e.sourceEvent.data == social for e in events))

    def test_steam_vanity_link_from_spider_is_enriched_without_new_social_media(self):
        with self.only('steam') as h:
            self.route_robin(h)
            events = h.run('LINKED_URL_EXTERNAL', 'https://steamcommunity.com/id/robinwalker/')
            # sfp_social reports the link and its name; this module adds the details.
            self.assertNotIn('SOCIAL_MEDIA', kinds(events))
            self.assertNotIn('USERNAME', kinds(events))
            self.assertEqual(ROBIN_RAW, json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_steam_links_in_page_text(self):
        page = ('<p>Add me: steamcommunity.com/id/robinwalker or https://steamcommunity.com/id/robinwalker again.</p>'
                '<a href="https://steamcommunity.com/id/xpaw">linked, arrives as LINKED_URL_EXTERNAL</a>'
                '<p>notsteamcommunity.com/id/gabelogannewell</p>')
        with self.only('steam') as h:
            self.route_robin(h)
            events = h.run('TARGET_WEB_CONTENT', page)

            self.assertEqual(['https://steamcommunity.com/id/robinwalker?xml=1'], h.urls())
            self.assertEqual([f"Steam: <SFURL>{ROBIN_URL}</SFURL>"], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['robinwalker'], h.data('USERNAME'))
            social = events[0]
            self.assertEqual('SOCIAL_MEDIA', social.eventType)
            self.assertTrue(all(e.sourceEvent is social for e in events[1:]))

    def test_steam_links_also_in_link_attributes_are_left_to_sfp_social(self):
        # sfp_spider reports every href (quoted or not) as LINKED_URL_EXTERNAL and sfp_social turns it into
        # SOCIAL_MEDIA, so the same profile shown as the anchor text, or mentioned again in the text, is skipped.
        page = ('<a href="https://steamcommunity.com/id/xpaw">https://steamcommunity.com/id/xpaw</a>'
                '<a href=https://steamcommunity.com/id/gabelogannewell>Gabe</a>'
                '<a href="//steamcommunity.com/profiles/76561197972494985">protocol-relative</a>'
                '<p>Also on steamcommunity.com/id/GabeLoganNewell, steamcommunity.com/profiles/76561197972494985 '
                'and, in text only, steamcommunity.com/id/robinwalker</p>')
        with self.only('steam') as h:
            self.route_robin(h)
            h.run('TARGET_WEB_CONTENT', page)
            self.assertEqual(['https://steamcommunity.com/id/robinwalker?xml=1'], h.urls())
            self.assertEqual([f"Steam: <SFURL>{ROBIN_URL}</SFURL>"], h.data('SOCIAL_MEDIA'))

    def test_steam_links_in_page_text_are_capped(self):
        page = ' '.join(f"https://steamcommunity.com/profiles/765611979604355{n:02d}" for n in range(10))
        with self.only('steam', max_content_profiles=3) as h:
            h.run('TARGET_WEB_CONTENT', page)
            self.assertEqual(3, len(h.requests))
        with self.only('steam', max_content_profiles=0) as h:
            h.run('TARGET_WEB_CONTENT', page)
            self.assertEqual([], h.requests)

    def test_same_steam_account_is_fetched_once(self):
        with self.only('steam') as h:
            self.route_robin(h)
            h.run('USERNAME', 'robinwalker')
            self.assertEqual([], h.run('SOCIAL_MEDIA', f"Steam: <SFURL>{ROBIN_URL}</SFURL>"))
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://steamcommunity.com/profiles/76561197960435530'))
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', 'steamcommunity.com/id/RobinWalker'))
            self.assertEqual(1, len(h.requests))

    # ---- recursion guard ----

    def test_links_derived_from_own_output_are_not_followed(self):
        with self.harness() as h:
            self.route_robin(h)
            mine = SpiderFootEvent('LINKED_URL_EXTERNAL', 'https://www.twitch.tv/twitch', NAME, h.root)
            social = SpiderFootEvent('SOCIAL_MEDIA', 'Twitch: <SFURL>https://www.twitch.tv/twitch</SFURL>', 'sfp_social', mine)
            name = SpiderFootEvent('USERNAME', 'twitch', 'sfp_social', mine)
            deeper = SpiderFootEvent('USERNAME', 'robinwalker', 'sfp_accounts',
                                     SpiderFootEvent('SOCIAL_MEDIA', 'x', 'sfp_social', name))
            for evt in (mine, social, name, deeper):
                h.module.handleEvent(evt)
            self.assertEqual([], h.requests)
            self.assertEqual([], h.events)

    # ---- Roblox ----

    def test_roblox_username(self):
        with self.only('roblox') as h:
            self.route_builderman(h)
            events = h.run('USERNAME', 'builderman')

            lookup = h.requests[0]
            self.assertEqual('POST', lookup['method'])
            self.assertEqual({'usernames': ['builderman'], 'excludeBannedUsers': False}, json.loads(lookup['postData']))
            self.assertEqual('application/json', lookup['headers']['Content-Type'])
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'],
                             kinds(events))
            # By name, which redirects to /users/156/profile: sfp_accounts never learns the id.
            self.assertEqual(["Roblox (Category: gaming)\n<SFURL>https://www.roblox.com/users/profile?username=builderman</SFURL>"],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Roblox profile builderman (156): Welcome to Roblox!',
                              'Roblox account builderman (156) created 2006-03-08'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual({'id': 156, 'name': 'builderman', 'displayName': 'builderman',
                              'created': '2006-03-08T17:17:52.9Z', 'isBanned': False, 'verified': True,
                              'previous_names': None}, json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(2, len(h.requests))

    def test_roblox_username_not_found(self):
        with self.only('roblox') as h:
            h.route(ROBLOX_LOOKUP, text=fixture_text(FX + 'roblox_usernames_notfound.json'), method='POST')
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(1, len(h.requests))

    def test_roblox_lookup_answer_for_another_name_is_ignored(self):
        with self.only('roblox') as h:
            self.route_builderman(h)
            self.assertEqual([], h.run('USERNAME', 'buildermanx'))
            self.assertEqual(1, len(h.requests))

    def test_roblox_profile_link(self):
        with self.only('roblox') as h:
            h.route(r'^https://users\.roblox\.com/v1/users/261$', text=fixture_text(FX + 'roblox_user_261.json'))
            events = h.run('LINKED_URL_EXTERNAL', 'https://www.roblox.com/users/261/profile')

            # sfp_social reports the link as SOCIAL_MEDIA; the name behind the id is only known here.
            self.assertEqual(['USERNAME', 'DESCRIPTION_ABSTRACT', 'DESCRIPTION_ABSTRACT', 'RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual([], h.data('SOCIAL_MEDIA'))
            self.assertEqual(['Shedletsky'], h.data('USERNAME'))
            self.assertTrue(all(e.sourceEvent.eventType == 'LINKED_URL_EXTERNAL' for e in events))
            self.assertEqual(['Roblox profile Shedletsky (261): https://www.roblox.com/communities/2/LOL#!/about',
                              'Roblox account Shedletsky (261) created 2006-06-22'], h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual([], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_roblox_invalid_id(self):
        with self.only('roblox') as h:
            h.route(r'users\.roblox\.com/v1/users/999999999999$', text=fixture_text(FX + 'roblox_user_invalid_404.json'), code=404)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://www.roblox.com/users/999999999999/profile'))

    def test_roblox_username_history_is_opt_in_and_throttled(self):
        with self.only('roblox') as h:
            self.route_builderman(h)
            h.run('USERNAME', 'builderman')
            self.assertFalse(any('username-history' in u for u in h.urls()))

        with self.only('roblox', roblox_username_history=True) as h:
            self.route_builderman(h)
            h.route(r'v1/users/261$', text=fixture_text(FX + 'roblox_user_261.json'))
            h.route(ROBLOX_HISTORY, text=fixture_text(FX + 'roblox_username_history_261.json'))
            h.run('USERNAME', 'builderman')
            self.assertEqual([], json.loads(h.data('RAW_RIR_DATA')[0])['previous_names'])
            # Roblox allows one history call per minute: the next user does without.
            h.run('LINKED_URL_EXTERNAL', 'https://www.roblox.com/users/261/profile')
            self.assertEqual(1, sum('username-history' in u for u in h.urls()))
            self.assertIsNone(json.loads(h.data('RAW_RIR_DATA')[1])['previous_names'])

    def test_roblox_username_history_rate_limit(self):
        with self.only('roblox', roblox_username_history=True) as h, \
                mock.patch.object(sfp_gamingprofiles, 'error') as error:
            self.route_builderman(h)
            h.route(r'v1/users/261$', text=fixture_text(FX + 'roblox_user_261.json'))
            h.route(ROBLOX_HISTORY, text=fixture_text(FX + 'roblox_username_history_429.json'), code=429,
                    headers=HISTORY_429_HEADERS)
            h.run('USERNAME', 'builderman')
            # The account is still reported, without previous names.
            self.assertEqual(1, len(h.data('ACCOUNT_EXTERNAL_OWNED')))
            self.assertIsNone(json.loads(h.data('RAW_RIR_DATA')[0])['previous_names'])
            self.assertIn('retry-after 5', error.call_args[0][0])
            # Over a minute later, history stays off for the scan; the rest of Roblox does not.
            h.module.last_history_call -= 61
            h.run('LINKED_URL_EXTERNAL', 'https://www.roblox.com/users/261/profile')
            self.assertEqual(1, sum('username-history' in u for u in h.urls()))
            self.assertEqual(['Shedletsky'], h.data('USERNAME'))
            self.assertEqual({'roblox_history'}, h.module.disabled)

    def test_roblox_name_rules(self):
        with self.only('roblox') as h:
            for name in ('bad.name', 'two__underscores', '_leading', 'abcdefghijklmnopqrstu'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    # ---- Minecraft ----

    def test_minecraft_username(self):
        with self.only('minecraft') as h:
            self.route_jeb(h)
            events = h.run('USERNAME', 'jeb_')

            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'RAW_RIR_DATA'], kinds(events))
            self.assertEqual(['Minecraft (Category: gaming)\n<SFURL>https://namemc.com/profile/jeb_</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual({'uuid': '853c80ef3c3749fdaa49938b674adae6', 'name': 'jeb_', 'skin': None, 'cape': None},
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            self.assertEqual(1, len(h.requests))

    def test_minecraft_textures(self):
        with self.only('minecraft', minecraft_textures=True) as h:
            self.route_jeb(h)
            h.route(SESSION + '853c80ef3c3749fdaa49938b674adae6$', text=fixture_text(FX + 'mojang_session_jeb_.json'))
            h.run('USERNAME', 'JEB_')
            raw = json.loads(h.data('RAW_RIR_DATA')[0])
            self.assertEqual('http://textures.minecraft.net/texture/7fd9ba42a7c81eeea22f1524271ae85a8e045ce0af5a6ae16c6406ae917e68b5',
                             raw['skin'])
            self.assertEqual('http://textures.minecraft.net/texture/9e507afc56359978a3eb3e32367042b853cddd0995d17d0da995662913fb00f7',
                             raw['cape'])

    def test_minecraft_textures_tolerate_unusual_payloads(self):
        session = json.loads(fixture_text(FX + 'mojang_session_jeb_.json'))
        self.assertEqual(('http://textures.minecraft.net/texture/7fd9ba42a7c81eeea22f1524271ae85a8e045ce0af5a6ae16c6406ae917e68b5',
                          'http://textures.minecraft.net/texture/9e507afc56359978a3eb3e32367042b853cddd0995d17d0da995662913fb00f7'),
                         minecraft_textures(session))
        for value in ('W10=', 'Im5vdCBhbiBvYmplY3Qi', 'eyJ0ZXh0dXJlcyI6IFtdfQ==', '!!'):  # [], "not an object", {"textures": []}
            session['properties'][0]['value'] = value
            self.assertEqual((None, None), minecraft_textures(session))

    def test_minecraft_session_rate_limit_only_disables_textures(self):
        with self.only('minecraft', minecraft_textures=True) as h, mock.patch.object(sfp_gamingprofiles, 'error'):
            self.route_jeb(h)
            h.route(SESSION, text='', code=429, headers={'x-minecraft-rate-limit-result': 'OVER_LIMIT'})
            h.run('USERNAME', 'jeb_')
            self.assertEqual(['Minecraft (Category: gaming)\n<SFURL>https://namemc.com/profile/jeb_</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertIsNone(json.loads(h.data('RAW_RIR_DATA')[0])['skin'])
            self.assertEqual({'minecraft_session'}, h.module.disabled)

    def test_minecraft_not_found(self):
        with self.only('minecraft') as h:
            h.route(MOJANG, text=fixture_text(FX + 'mojang_profile_notfound_404.json'), code=404, headers=MOJANG_HEADERS)
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noex'))
            self.assertEqual(set(), h.module.disabled)

    def test_minecraft_answer_for_another_name_is_ignored(self):
        with self.only('minecraft') as h:
            h.route(MOJANG, text=fixture_text(FX + 'mojang_profile_jeb_.json'), headers=MOJANG_HEADERS)
            self.assertEqual([], h.run('USERNAME', 'jeb_x'))

    def test_minecraft_namemc_links(self):
        with self.only('minecraft') as h:
            self.route_jeb(h)
            events = h.run('LINKED_URL_EXTERNAL', 'https://namemc.com/profile/jeb_.1')
            # sfp_social reports the link as SOCIAL_MEDIA and the name in it as USERNAME.
            self.assertEqual(['RAW_RIR_DATA'], kinds(events))
            self.assertEqual({'uuid': '853c80ef3c3749fdaa49938b674adae6', 'name': 'jeb_', 'skin': None, 'cape': None},
                             json.loads(h.data('RAW_RIR_DATA')[0]))
            # The UUID form of the same account is already known.
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://namemc.com/profile/853c80ef-3c37-49fd-aa49-938b674adae6'))
            self.assertEqual(1, len(h.requests))

    def test_minecraft_uuid_link_unknown(self):
        with self.only('minecraft') as h:
            h.route(SESSION, text='', code=204)
            self.assertEqual([], h.run('LINKED_URL_EXTERNAL', 'https://namemc.com/profile/00000000000000000000000000000001'))
            self.assertEqual(['https://sessionserver.mojang.com/session/minecraft/profile/00000000000000000000000000000001'],
                             h.urls())

    # ---- Twitch ----

    def test_twitch_username(self):
        with self.only('twitch', username_details=True) as h:
            h.route(r'^https://www\.twitch\.tv/twitch$', text=fixture_text(FX + 'twitch_page_twitch.html'))
            events = h.run('USERNAME', 'Twitch')

            self.assertEqual(['https://www.twitch.tv/twitch'], h.urls())
            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT'] + ['LINKED_URL_EXTERNAL'] * 4 + ['RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual(['Twitch (Category: gaming)\n<SFURL>https://www.twitch.tv/Twitch</SFURL>'],
                             h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Twitch profile twitch: Twitch is where thousands of communities come together for '
                              'whatever, every day.'], h.data('DESCRIPTION_ABSTRACT'))
            same_as = ['https://twitter.com/twitch', 'https://www.instagram.com/twitch/',
                       'https://www.tiktok.com/@twitch', 'https://www.youtube.com/twitch']
            self.assertEqual(same_as, h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual({'login': 'twitch', 'display_name': 'Twitch', 'followers': 2511218, 'sameAs': same_as},
                             json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_twitch_live_channel(self):
        # While live, og:type stays "profile" and the ld+json gains a live VideoObject after the ProfilePage.
        with self.only('twitch') as h:
            h.route(r'^https://www\.twitch\.tv/eslcs$', text=fixture_text(FX + 'twitch_page_eslcs_live.html'))
            events = h.run('SOCIAL_MEDIA', 'Twitch: <SFURL>https://www.twitch.tv/eslcs</SFURL>')

            self.assertEqual(['DESCRIPTION_ABSTRACT'] + ['LINKED_URL_EXTERNAL'] * 5 + ['RAW_RIR_DATA'], kinds(events))
            self.assertEqual(['Twitch profile eslcs: Home of everything Counter-Strike'], h.data('DESCRIPTION_ABSTRACT'))
            same_as = ['https://twitter.com/eslcs', 'https://www.instagram.com/eslcs/',
                       'https://www.tiktok.com/@eslcounterstrike', 'https://www.youtube.com/eslcs',
                       'https://pro.eslgaming.com/tour/csgo/']
            self.assertEqual(same_as, h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual({'login': 'eslcs', 'display_name': 'ESLCS', 'followers': 6822031, 'sameAs': same_as},
                             json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_twitch_links_are_capped(self):
        with self.only('twitch', max_links=2) as h:
            h.route(r'www\.twitch\.tv/twitch$', text=fixture_text(FX + 'twitch_page_twitch.html'))
            h.run('SOCIAL_MEDIA', 'Twitch: <SFURL>https://www.twitch.tv/twitch</SFURL>')
            self.assertEqual(2, len(h.data('LINKED_URL_EXTERNAL')))
            self.assertEqual([], h.data('ACCOUNT_EXTERNAL_OWNED'))

    def test_twitch_not_found(self):
        with self.only('twitch') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            h.route(r'www\.twitch\.tv/', text=fixture_text(FX + 'twitch_page_notfound.html'))
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(0, error.call_count)

    def test_twitch_page_for_another_login_is_ignored(self):
        with self.only('twitch') as h:
            h.route(r'www\.twitch\.tv/', text=fixture_text(FX + 'twitch_page_twitch.html'))
            self.assertEqual([], h.run('USERNAME', 'twitchx'))

    def test_twitch_reserved_paths_are_not_fetched(self):
        with self.only('twitch') as h:
            for url in ('https://www.twitch.tv/directory', 'https://www.twitch.tv/videos/123', 'https://www.twitch.tv/'):
                h.run('LINKED_URL_EXTERNAL', url)
            self.assertEqual([], h.requests)

    # ---- Kick ----

    def test_kick_username(self):
        with self.only('kick', username_details=True) as h:
            h.route(r'^https://kick\.com/kick$', text=fixture_text(FX + 'kick_page_kick.html'))
            events = h.run('USERNAME', 'kick')

            self.assertEqual(['ACCOUNT_EXTERNAL_OWNED', 'DESCRIPTION_ABSTRACT'] + ['LINKED_URL_EXTERNAL'] * 4 + ['RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual(['Kick (Category: gaming)\n<SFURL>https://kick.com/kick</SFURL>'], h.data('ACCOUNT_EXTERNAL_OWNED'))
            self.assertEqual(['Kick profile kick: From Every Angle'], h.data('DESCRIPTION_ABSTRACT'))
            # tiktok is "kick.com" (not a handle) and facebook is null: both skipped.
            self.assertEqual(['https://www.instagram.com/KickStreaming', 'https://x.com/KICK',
                              'https://www.youtube.com/@KickStreaming', 'https://discord.gg/KickStreaming'],
                             h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual({'slug': 'kick', 'name': 'KICK', 'followers': 66666, 'verified': True, 'is_banned': False,
                              'socials': {'instagram': 'KickStreaming', 'twitter': 'KICK', 'youtube': '@KickStreaming',
                                          'discord': 'KickStreaming'}},
                             json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_kick_live_channel(self):
        # While live, the page still has the channel og:title, and the channel record carries the livestream.
        with self.only('kick') as h:
            h.route(r'^https://kick\.com/xqc$', text=fixture_text(FX + 'kick_page_xqc_live.html'))
            events = h.run('SOCIAL_MEDIA', 'Kick: <SFURL>https://kick.com/xqc</SFURL>')

            self.assertEqual(['DESCRIPTION_ABSTRACT', 'LINKED_URL_EXTERNAL', 'LINKED_URL_EXTERNAL', 'RAW_RIR_DATA'],
                             kinds(events))
            self.assertEqual(['Kick profile xqc: THE BEST AT ABSOLUTELY EVERYTHING. THE JUICER. LEADER OF THE JUICERS.'],
                             h.data('DESCRIPTION_ABSTRACT'))
            self.assertEqual(['https://x.com/xqc', 'https://discord.gg/xqcow'], h.data('LINKED_URL_EXTERNAL'))
            self.assertEqual({'slug': 'xqc', 'name': 'xQc', 'followers': 1890413, 'verified': True, 'is_banned': False,
                              'socials': {'twitter': 'xqc', 'discord': 'xqcow'}}, json.loads(h.data('RAW_RIR_DATA')[0]))

    def test_kick_reserved_paths_are_not_fetched(self):
        # kick.com/browse is a 200 feature page and kick.com/api a 404 JSON stub: neither is a channel.
        with self.only('kick') as h:
            h.run('USERNAME', 'browse')
            h.run('LINKED_URL_EXTERNAL', 'https://kick.com/api/v2/channels/xqc')
            self.assertEqual([], h.requests)

    def test_kick_not_found(self):
        with self.only('kick') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            h.route(r'kick\.com/', text=fixture_text(FX + 'kick_page_notfound_404.html'), code=404)
            self.assertEqual([], h.run('USERNAME', 'sfzq9x7kq2noexist'))
            self.assertEqual(0, error.call_count)

    def test_kick_challenge_disables_kick_for_the_scan(self):
        with self.only('kick') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            h.route(r'kick\.com/', text=fixture_text(FX + 'cloudflare_challenge_403.html'), code=403,
                    headers=CHALLENGE_HEADERS)
            self.assertEqual([], h.run('USERNAME', 'kick'))
            self.assertEqual([], h.run('SOCIAL_MEDIA', 'Kick: <SFURL>https://kick.com/xqc</SFURL>'))
            self.assertEqual(1, len(h.requests))
            self.assertEqual({'kick'}, h.module.disabled)
            self.assertIn('bot challenge', error.call_args[0][0])

    def test_kick_unexpected_page_is_not_a_miss(self):
        with self.only('kick') as h, mock.patch.object(sfp_gamingprofiles, 'error') as error:
            # A 200 that is not a channel page (here Twitch's not-found page) is logged, not reported as missing.
            h.route(r'kick\.com/', text=fixture_text(FX + 'twitch_page_notfound.html'))
            self.assertEqual([], h.run('USERNAME', 'kick'))
            self.assertIn('Unexpected reply from https://kick.com/kick', error.call_args[0][0])
            self.assertEqual(set(), h.module.disabled)

    # ---- USERNAME handling across platforms ----

    def test_username_goes_to_each_platform_whose_rules_allow_it(self):
        with self.harness() as h:
            h.run('USERNAME', 'robin_w')
            self.assertEqual(['https://steamcommunity.com/id/robin_w?xml=1', 'https://users.roblox.com/v1/usernames/users',
                              'https://api.mojang.com/users/profiles/minecraft/robin_w', 'https://www.twitch.tv/robin_w',
                              'https://kick.com/robin_w'], h.urls())
            # Roblox allows a single underscore, Minecraft at most 16 characters.
            h.run('USERNAME', 'robin_walker_1977')
            self.assertEqual(['https://steamcommunity.com/id/robin_walker_1977?xml=1',
                              'https://www.twitch.tv/robin_walker_1977', 'https://kick.com/robin_walker_1977'], h.urls()[5:])

    def test_username_guards(self):
        with self.harness() as h:
            for name in ('a@b.com', 'two words', '123456', 'admin', 'Support', 'abc'):
                h.run('USERNAME', name)
            self.assertEqual([], h.requests)

    def test_username_cap_and_dedup(self):
        with self.only('minecraft', max_usernames=2) as h:
            for name in ('alpha_one', 'ALPHA_ONE', 'bravo_two', 'charlie_3'):
                h.run('USERNAME', name)
            self.assertEqual(['https://api.mojang.com/users/profiles/minecraft/alpha_one',
                              'https://api.mojang.com/users/profiles/minecraft/bravo_two'], h.urls())

    def test_platforms_can_be_switched_off(self):
        with self.harness(check_steam=False, check_roblox=False, check_minecraft=False, check_twitch=False,
                          check_kick=False) as h:
            h.run('USERNAME', 'robinwalker')
            h.run('SOCIAL_MEDIA', f"Steam: <SFURL>{ROBIN_URL}</SFURL>")
            h.run('LINKED_URL_EXTERNAL', 'https://www.roblox.com/users/156/profile')
            h.run('TARGET_WEB_CONTENT', 'steamcommunity.com/id/xpaw')
            self.assertEqual([], h.requests)

    def test_human_name_option(self):
        with self.only('steam', emit_human_name=False, username_details=True) as h:
            self.route_robin(h)
            h.run('USERNAME', 'robinwalker')
            self.assertEqual([], h.data('HUMAN_NAME'))
            self.assertEqual(['Bellevue, Washington, United States'], h.data('GEOINFO'))

    def test_other_networks_and_links_are_ignored(self):
        with self.harness() as h:
            h.run('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/robinwalker</SFURL>')
            h.run('SOCIAL_MEDIA', 'Steam: <SFURL>https://steamcommunity.com/groups/Valve</SFURL>')
            h.run('SOCIAL_MEDIA', 'not a social media event')
            h.run('LINKED_URL_EXTERNAL', 'https://example.org/id/robinwalker')
            h.run('LINKED_URL_EXTERNAL', 'https://kick.com/browse')
            self.assertEqual([], h.requests)
