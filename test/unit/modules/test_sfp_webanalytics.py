# Fixtures (test/unit/modules/fixtures/sfp_webanalytics/), captured 2026-11-29:
#   wireshark_gtag.html  - the gtag.js snippet of https://www.wireshark.org/
#                          (a GA4 "G-" measurement ID, unseen before the repair)
#   mozilla_head.html    - msvalidate.01 and google-site-verification <meta> tags
#                          and the GTM container attribute of https://www.mozilla.org/en-US/
#   hurriyet_adsense.html - AdSense Funding Choices script and GTM snippet of
#                          https://www.hurriyet.com.tr/
#   dns_txt.txt          - TXT records of mozilla.org, cloudflare.com, atlassian.com,
#                          stripe.com and dropbox.com (dig TXT @1.1.1.1), one per line,
#                          unquoted as sfp_dnsraw emits them.
import unittest

from modules.sfp_webanalytics import sfp_webanalytics
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleWebAnalytics(unittest.TestCase):

    def test_opts(self):
        module = sfp_webanalytics()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_webanalytics()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_webanalytics()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_webanalytics()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_target_web_content_containing_web_analytics_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webanalytics()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'WEB_ANALYTICS_ID'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "Google Analytics: ua-1111111111-123"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webanalytics)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = '<p>example data ua-1111111111-123 example data</p>'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_target_web_content_not_containing_web_analytics_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webanalytics()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webanalytics)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_event_dns_text_containing_web_analytics_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webanalytics()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'WEB_ANALYTICS_ID'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "Google Site Verification: abcdefghijklmnopqrstuvwxyz1234567890abc_def"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webanalytics)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DNS_TEXT'
        event_data = 'google-site-verification=abcdefghijklmnopqrstuvwxyz1234567890abc_def'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_dns_text_not_containing_web_analytics_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webanalytics()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webanalytics)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'DNS_TEXT'
        event_data = 'example data'
        event_module = 'example module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_ga4_measurement_id(self):
        with ModuleHarness(sfp_webanalytics, self.default_options, target_value='wireshark.org') as h:
            events = h.run('TARGET_WEB_CONTENT', fixture_text('sfp_webanalytics/wireshark_gtag.html'))
            self.assertEqual([('WEB_ANALYTICS_ID', 'Google Analytics: G-YLHRKD6LH6')], [(e.eventType, e.data) for e in events])

    def test_handleEvent_verification_meta_tags_and_tag_manager(self):
        with ModuleHarness(sfp_webanalytics, self.default_options, target_value='mozilla.org') as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_webanalytics/mozilla_head.html'))
            self.assertEqual([
                'Google Tag Manager: GTM-MW3R8V',
                'Google Site Verification: U9a6gH32vLIykvntaDToj-ytYhlZ1AfAgVEKstixQIE',
                'Bing Site Verification: B7B177115A634927D608514DA17B2574',
            ], h.data('WEB_ANALYTICS_ID'))

        with ModuleHarness(sfp_webanalytics, self.default_options, target_value='hurriyet.com.tr') as h:
            h.run('TARGET_WEB_CONTENT', fixture_text('sfp_webanalytics/hurriyet_adsense.html'))
            self.assertEqual(
                ['Google AdSense: pub-4133813641255581', 'Google Tag Manager: GTM-NVDWP6'],
                h.data('WEB_ANALYTICS_ID')
            )

    def test_handleEvent_tracking_pixels(self):
        content = """<script>fbq('init', '1234567890123456');fbq('track', 'PageView');</script>
<script>(function(h,o,t,j,a,r){h._hjSettings={hjid:3456789,hjsv:6};})(window,document);</script>
<script>ym(98765432, "init", {clickmap:true, trackLinks:true});</script>
<script>(function(c,l,a,r,i,t,y){})(window, document, "clarity", "script", "k1x2y3z4w5");</script>
<script>gtag('config', 'AW-987654321');</script>
<meta content="0123456789abcdef" name="yandex-verification" />"""
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual([
                'Google Ads: AW-987654321',
                'Yandex Site Verification: 0123456789abcdef',
                'Facebook Pixel: 1234567890123456',
                'Yandex Metrica: 98765432',
                'Hotjar: 3456789',
                'Microsoft Clarity: k1x2y3z4w5',
            ], h.data('WEB_ANALYTICS_ID'))

    def test_handleEvent_placeholder_ids_are_ignored(self):
        content = "gtag('config', 'G-XXXXXXXXXX'); GTM-XXXXXX ua-123456-1 pub-1234567890123456 <p>G-SHOCK watches</p>"
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', content))

    def test_handleEvent_dns_txt_verification_records(self):
        records = fixture_text('sfp_webanalytics/dns_txt.txt').splitlines()
        with ModuleHarness(sfp_webanalytics, self.default_options, target_value='mozilla.org') as h:
            for record in records:
                h.run('DNS_TEXT', record)

            self.assertEqual({'WEB_ANALYTICS_ID'}, h.types())
            self.assertEqual([
                'Google Site Verification: Lo_B34AJAe70BQVNF1Fo1zGGJudPmw9bLTnP2C8lV-s',
                'Zoom.us Domain Verification: lGxIzL49Id7PipUgDgTd9K',
                'Zoom.us Domain Verification: 671ea7b9c47d4b7b8cc9441f40817e3e',
                'Microsoft 365 Domain Verification: ms14343235',
                'OpenAI Domain Verification: dv-J6NgbJamHFrHSyNqlhElIX5K',
                'Apple Domain Verification: DNnWJoArJobFJKhJ',
                'Statuspage Domain Verification: r14frwljwbxs',
                'Docker Domain Verification: c578e21c-34fb-4474-9b90-d55ee4cba10c',
                'Facebook Domain Verification: h9mm6zopj6p2po54woa16m5bskm6oo',
                'LogMeIn Domain Verification: b3433c86-3823-4808-8a7e-58042469f654',
                'Stripe Domain Verification: 5096d01ff2cf194285dd51cae18f24fa9c26dc928cebac3636d462b4c6925623',
                'Drift Domain Verification: f037808a26ae8b25bc13b1f1f2b4c3e0f78c03e67f24cefdd4ec520efa8e719f',
                'Cisco Live Domain Verification: 27e926884619804ef987ae4aa1c4168f6b152ada84f4c8bfc74eb2bd2912ad72',
                'Atlassian Domain Verification: WxxKyN9aLnjEsoOjUYI6T0bb5vcqmKzaIkC9Rx2QkNb751G3LL/cus8/ZDOgh8xB',
                'Canva Domain Verification: oOyaVnHC-OiFoR1BPvetNA',
                'HackerOne Domain Verification: KhpNX9YNAc7bX95agGvFsPPKbYTVe1KC6xj7P1zKZrRzxcuS',
                'Adobe IDP Site Verification: 45af865bd23a9cbf05c82c7c47118beaae9fa1806a8906132943dbf19c9f470b',
                'Citrix Domain Verification: b29deae6-12fa-4939-a5b1-9585f5fc82ba',
                'DocuSign Domain Verification: 1d2cd2cd-53da-4c43-b487-46a5d4745f60',
            ], h.data('WEB_ANALYTICS_ID'))

    def test_handleEvent_dns_txt_spf_and_bare_tokens_are_ignored(self):
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            h.run('DNS_TEXT', 'v=spf1 include:_spf.google.com ~all')
            h.run('DNS_TEXT', 'yandex-verification')
            h.run('DNS_TEXT', 'bzbkzkxj2ws8gvtw6hpssfy7lv9kym88')
            self.assertEqual([], h.emitted())

    def test_handleEvent_same_content_is_only_analysed_once(self):
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            content = fixture_text('sfp_webanalytics/wireshark_gtag.html')
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual([], h.run('TARGET_WEB_CONTENT', content))
            self.assertEqual(1, len(h.emitted()))

    def test_handleEvent_unterminated_meta_tags_are_scanned_in_linear_time(self):
        # Hostile or broken pages (up to 10 MB from sfp_spider) must not stall the scan.
        import time
        content = '<meta name="google-site-verification" content="x ' * 40000
        content += '<meta name="msvalidate.01" content="B7B177115A634927D608514DA17B2574">'
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            start = time.monotonic()
            h.run('TARGET_WEB_CONTENT', content)
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(['Bing Site Verification: B7B177115A634927D608514DA17B2574'], h.data('WEB_ANALYTICS_ID'))

    def test_handleEvent_meta_tag_attribute_order_and_quoting(self):
        content = ("<meta content='U9a6gH32vLIykvntaDToj-ytYhlZ1AfAgVEKstixQIE' name='google-site-verification' />"
                   '<meta name=yandex-verification content=0123456789abcdef>'
                   '<meta property="og:title" name="facebook-domain-verification" data-x="1" content="h9mm6zopj6p2po54woa16m5bskm6oo">'
                   '<meta name="msvalidate.01" content="not-a-bing-token">'
                   '<meta data-name="msvalidate.01" content="B7B177115A634927D608514DA17B2574">')
        with ModuleHarness(sfp_webanalytics, self.default_options) as h:
            h.run('TARGET_WEB_CONTENT', content)
            self.assertEqual([
                'Google Site Verification: U9a6gH32vLIykvntaDToj-ytYhlZ1AfAgVEKstixQIE',
                'Yandex Site Verification: 0123456789abcdef',
                'Facebook Domain Verification: h9mm6zopj6p2po54woa16m5bskm6oo',
            ], h.data('WEB_ANALYTICS_ID'))
