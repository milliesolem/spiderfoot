# Fixtures (test/unit/modules/fixtures/sfp_pageinfo/):
#   hurriyet_scripts.html - the <script src> tags of https://www.hurriyet.com.tr/
#   as served on 2026-11-29 (the page is one minified line), plus the
#   newsletter <form>/<input type="email"> of https://www.mozilla.org/en-US/.
#   The greedy script regex used before the repair matched only the last tag
#   of a line, so it reported none of the external scripts on this page.
import unittest

from modules.sfp_pageinfo import sfp_pageinfo
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


def _web_content(h, content, url, module='sfp_spider'):
    evt = h.event('TARGET_WEB_CONTENT', content, module=module)
    evt.actualSource = url
    before = len(h.events)
    h.module.handleEvent(evt)
    return h.events[before:]


class TestModulePageInfo(unittest.TestCase):

    def test_opts(self):
        module = sfp_pageinfo()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_pageinfo()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_pageinfo()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_pageinfo()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_minified_page_reports_every_external_script(self):
        with ModuleHarness(sfp_pageinfo, self.default_options, target_value='hurriyet.com.tr') as h:
            events = _web_content(h, fixture_text('sfp_pageinfo/hurriyet_scripts.html'), 'https://www.hurriyet.com.tr/')

            self.assertEqual(
                ['URL_JAVASCRIPT', 'URL_FORM', 'PROVIDER_JAVASCRIPT', 'PROVIDER_JAVASCRIPT',
                 'PROVIDER_JAVASCRIPT', 'PROVIDER_JAVASCRIPT', 'PROVIDER_JAVASCRIPT'],
                [e.eventType for e in events]
            )
            self.assertEqual(['https://www.hurriyet.com.tr/'], h.data('URL_JAVASCRIPT'))
            self.assertEqual(['https://www.hurriyet.com.tr/'], h.data('URL_FORM'))
            self.assertEqual([
                'https://securepubads.g.doubleclick.net/tag/js/gpt.js',
                'https://ad.medyanetads.com/adservice/adservicev2.js',
                'https://fundingchoicesmessages.google.com/i/pub-4133813641255581?ers=1',
                # protocol-relative src="//cdn.netmera-web.com/..."
                'https://cdn.netmera-web.com/wsdkjs/qzJenl_DxcOREsVGujcbH2nBPoQHOijNufZA6yZWi8HGolvt8-6Byw',
                'https://s-voltran.demirorenmedya.com/js/sdk.min.js?v=azure-3801',
            ], h.data('PROVIDER_JAVASCRIPT'))

    def test_handleEvent_login_and_upload_form(self):
        content = ('<form action="/login" method="post"><input type="text" name="user">'
                   '<input\n class="pw" type="password" name="pass"><input type="file" name="avatar"></form>'
                   '<object data="/intro.swf" type="application/x-shockwave-flash"></object>')
        with ModuleHarness(sfp_pageinfo, self.default_options) as h:
            events = _web_content(h, content, 'https://spiderfoot.net/login')
            self.assertEqual(['URL_FORM', 'URL_PASSWORD', 'URL_UPLOAD', 'URL_FLASH'], [e.eventType for e in events])
            self.assertEqual({'https://spiderfoot.net/login'}, {e.data for e in events})

    def test_handleEvent_page_without_scripts_or_forms_is_static(self):
        with ModuleHarness(sfp_pageinfo, self.default_options) as h:
            events = _web_content(h, '<html><body><h1>Hello</h1></body></html>', 'https://spiderfoot.net/about')
            self.assertEqual([('URL_STATIC', 'https://spiderfoot.net/about')], [(e.eventType, e.data) for e in events])

    def test_handleEvent_external_javascript_css_and_non_spider_content_is_ignored(self):
        content = fixture_text('sfp_pageinfo/hurriyet_scripts.html')
        with ModuleHarness(sfp_pageinfo, self.default_options) as h:
            self.assertEqual([], _web_content(h, content, 'https://www.hurriyet.com.tr/'))
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/static/app.js?v=2'))
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/static/site.css'))
            self.assertEqual([], _web_content(h, content, 'https://spiderfoot.net/', module='sfp_webcache'))

    def test_handleEvent_web_content_without_source_url_does_not_crash(self):
        with ModuleHarness(sfp_pageinfo, self.default_options) as h:
            self.assertEqual([], _web_content(h, '<script src="https://cdn.example.com/a.js"></script>', None))

    def test_handleEvent_unterminated_tags_are_scanned_in_linear_time(self):
        import time
        content = '<script async ' * 40000 + '<input type=text ' * 40000
        content += '<script src="https://cdn.example.com/lib.js"></script>'
        with ModuleHarness(sfp_pageinfo, self.default_options) as h:
            start = time.monotonic()
            _web_content(h, content, 'https://spiderfoot.net/')
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(['https://cdn.example.com/lib.js'], h.data('PROVIDER_JAVASCRIPT'))
            self.assertEqual([], h.data('URL_PASSWORD'))
