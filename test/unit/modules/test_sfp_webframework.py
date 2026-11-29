# Fixtures (test/unit/modules/fixtures/sfp_webframework/), captured 2026-11-29:
#   intel471_nextjs.html       - two /_next/static/ script tags of https://www.intel471.com/
#   wireshark_astro.html       - generator meta and an /_astro/ stylesheet of https://www.wireshark.org/
#   xenforo_html.html          - the <html id="XF"> tag of https://xenforo.com/community/
#   discourse_generator.html   - generator meta of https://meta.discourse.org/
#   mozilla_foundation_link.html - a /en-US/foundation/ link on https://www.mozilla.org/en-US/,
#                                  which the old "/foundation/" pattern reported as ZURB Foundation
import unittest

from modules.sfp_webframework import sfp_webframework
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


def _web_content(h, content, url, module='sfp_spider'):
    evt = h.event('TARGET_WEB_CONTENT', content, module=module)
    evt.actualSource = url
    before = len(h.events)
    h.module.handleEvent(evt)
    return h.events[before:]


class TestModuleWebFramework(unittest.TestCase):

    def test_opts(self):
        module = sfp_webframework()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_webframework()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_webframework()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_webframework()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_web_content_containing_webframework_string_should_create_url_web_framework_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webframework()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'URL_WEB_FRAMEWORK'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = "Wordpress"
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webframework)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data /wp-includes/ example data'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://spiderfoot.net/"

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_web_content_not_containing_webframework_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webframework()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webframework)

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
        evt.actualSource = "https://spiderfoot.net/"

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_event_data_web_content_from_external_url_containing_webframework_string_should_not_create_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_webframework()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_webframework)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data /wp-includes/ example data'
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = "https://externalhost.local/"

        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_modern_frameworks_and_forum_engines(self):
        cases = [
            ('intel471_nextjs.html', 'intel471.com', ['Next.js']),
            ('wireshark_astro.html', 'wireshark.org', ['Astro']),
            ('xenforo_html.html', 'xenforo.com', ['XenForo']),
            ('discourse_generator.html', 'discourse.org', ['Discourse']),
        ]
        for fixture, target, expected in cases:
            with self.subTest(fixture=fixture):
                with ModuleHarness(sfp_webframework, self.default_options, target_value=target) as h:
                    events = _web_content(h, fixture_text(f'sfp_webframework/{fixture}'), f'https://www.{target}/')
                    self.assertEqual({'URL_WEB_FRAMEWORK'}, {e.eventType for e in events})
                    self.assertEqual(expected, h.data('URL_WEB_FRAMEWORK'))

    def test_handleEvent_page_path_named_foundation_is_not_zurb_foundation(self):
        with ModuleHarness(sfp_webframework, self.default_options, target_value='mozilla.org') as h:
            content = fixture_text('sfp_webframework/mozilla_foundation_link.html')
            self.assertEqual([], _web_content(h, content, 'https://www.mozilla.org/en-US/'))

    def test_handleEvent_asset_signatures_and_generator_meta(self):
        content = """<meta content="WordPress 6.8.1" name="generator">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>
<script src="https://unpkg.com/vue@3/dist/vue.global.prod.js"></script>
<form><input type="hidden" name="csrfmiddlewaretoken" value="x"></form>
<meta name=generator content="Hugo 0.140.0">"""
        with ModuleHarness(sfp_webframework, self.default_options) as h:
            _web_content(h, content, 'https://spiderfoot.net/')
            self.assertEqual(['jQuery', 'Bootstrap', 'Vue.js', 'Django', 'Wordpress', 'Hugo'], h.data('URL_WEB_FRAMEWORK'))

    def test_handleEvent_framework_names_in_page_text_are_not_frameworks(self):
        content = '<a href="/vue/index.php" title="Vue.js Tutorial">VUE</a> <p>Learn React.js and Bootstrap today</p>'
        with ModuleHarness(sfp_webframework, self.default_options) as h:
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/'))

    def test_handleEvent_same_framework_is_reported_once_per_page(self):
        content = fixture_text('sfp_webframework/intel471_nextjs.html')
        with ModuleHarness(sfp_webframework, self.default_options, target_value='intel471.com') as h:
            _web_content(h, content, 'https://www.intel471.com/')
            _web_content(h, content + ' ', 'https://www.intel471.com/')
            self.assertEqual(['Next.js'], h.data('URL_WEB_FRAMEWORK'))
            self.assertEqual([], _web_content(h, content, None))

    def test_handleEvent_nextjs_is_not_extjs(self):
        with ModuleHarness(sfp_webframework, self.default_options, target_value='intel471.com') as h:
            content = fixture_text('sfp_webframework/intel471_nextjs.html') + '<div class="nextjs-toast-errors">Deploy your nextjs app</div>'
            _web_content(h, content, 'https://www.intel471.com/')
            self.assertEqual(['Next.js'], h.data('URL_WEB_FRAMEWORK'))

        with ModuleHarness(sfp_webframework, self.default_options) as h:
            _web_content(h, '<script src="https://cdn.sencha.com/ext/gpl/4.2.1/ext-all.js"></script>', 'https://spiderfoot.net/')
            _web_content(h, '<script src="/static/extjs/ext.js"></script>', 'https://spiderfoot.net/app')
            self.assertEqual(['ExtJS', 'ExtJS'], h.data('URL_WEB_FRAMEWORK'))

    def test_handleEvent_unterminated_tags_are_scanned_in_linear_time(self):
        import time
        content = '<meta name="generator" content="x ' * 40000 + '<html class=a ' * 40000
        content += '<meta name=generator content="Hugo 0.152.2">'
        with ModuleHarness(sfp_webframework, self.default_options) as h:
            start = time.monotonic()
            _web_content(h, content, 'https://spiderfoot.net/')
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(['Hugo'], h.data('URL_WEB_FRAMEWORK'))

    def test_handleEvent_generator_needs_the_name_attribute(self):
        content = ('<meta data-name="generator" content="WordPress 6.8">'
                   '<meta property="generator" content="Joomla! 5">'
                   "<meta content='MyBB' name='generator'>")
        with ModuleHarness(sfp_webframework, self.default_options) as h:
            _web_content(h, content, 'https://spiderfoot.net/forum/')
            self.assertEqual(['MyBB'], h.data('URL_WEB_FRAMEWORK'))
