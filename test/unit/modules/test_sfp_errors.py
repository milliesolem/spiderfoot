# Fixtures (test/unit/modules/fixtures/sfp_errors/), 2026-11-29:
#   php8_display_errors.html - PHP 8 display_errors/html_errors output (warning plus an
#     uncaught mysqli_sql_exception), in the format php_error_cb prints
#   aspnet_runtime_error.html - the ASP.NET "Server Error in '/' Application" runtime error page
#   flask_debug_traceback.html - a traceback produced by running a failing sqlite3 query
#     under CPython 3.12, wrapped in a debug error page
#   tomcat_500.html - Apache Tomcat 9 "HTTP Status 500" exception report
#   iana_contact.html - https://www.iana.org/contact as fetched, a page with no errors
import unittest

from modules.sfp_errors import sfp_errors
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleErrors(unittest.TestCase):

    def test_opts(self):
        module = sfp_errors()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_errors()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_errors()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_errors()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_should_only_handle_events_from_sfp_spider(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_errors()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_errors)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data Internal Server Error example data'
        event_module = 'something else entirely'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = 'https://spiderfoot.net/'
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_should_only_handle_events_within_target_scope(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_errors()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_errors)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data Internal Server Error example data'
        event_module = 'sfp_spider'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = 'https://something.else.entirely/'
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_event_data_containing_error_string_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_errors()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'ERROR_MESSAGE'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'Generic Error'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_errors)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)
        self.assertIsNone(result)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data Internal Server Error example data'
        event_module = 'sfp_spider'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = 'https://spiderfoot.net/'

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_not_containing_error_string_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_errors()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_errors)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = 'example data'
        event_module = 'sfp_spider'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        evt.actualSource = 'https://spiderfoot.net/'
        result = module.handleEvent(evt)

        self.assertIsNone(result)


class TestModuleErrorsHarness(unittest.TestCase):

    def page(self, h, data, url='https://spiderfoot.net/profile.php', module='sfp_spider'):
        evt = h.event('TARGET_WEB_CONTENT', data, module=module)
        evt.actualSource = url
        before = len(h.events)
        h.module.handleEvent(evt)
        return [e.data for e in h.events[before:]]

    def test_error_pages(self):
        expected = {
            'php8_display_errors.html': ['PHP Error', 'MySQL Error'],
            'aspnet_runtime_error.html': ['ASP Error'],
            'flask_debug_traceback.html': ['SQLite Error', 'Python Error'],
            'tomcat_500.html': ['Generic Error', 'Java Error'],
        }
        for name, groups in expected.items():
            with ModuleHarness(sfp_errors, self.default_options) as h:
                self.assertEqual(groups, self.page(h, fixture_text(f'sfp_errors/{name}')), name)
                self.assertEqual({'ERROR_MESSAGE'}, h.types())

    def test_database_driver_messages(self):
        with ModuleHarness(sfp_errors, self.default_options) as h:
            data = self.page(h, "<b>Warning</b>:  pg_query(): Query failed: ERROR:  syntax error at or near \"'\" "
                                "in <b>/var/www/html/search.php</b> on line <b>8</b><br />", url='https://spiderfoot.net/a')
            self.assertEqual(['PHP Error', 'PostgreSQL Error'], data)
            data = self.page(h, "Microsoft OLE DB Provider for ODBC Drivers error '80040e14' Unclosed quotation mark after the character string ''.", url='https://spiderfoot.net/b.asp')
            self.assertEqual(['MSSQL Error'], data)
            self.assertEqual(['Oracle Error'], self.page(h, 'ORA-00933: SQL command not properly ended', url='https://spiderfoot.net/c'))

    def test_page_without_errors_produces_nothing(self):
        with ModuleHarness(sfp_errors, self.default_options, target_value='iana.org') as h:
            self.assertEqual([], self.page(h, fixture_text('sfp_errors/iana_contact.html'), url='https://www.iana.org/contact'))

    def test_each_group_is_reported_once_per_url(self):
        php = fixture_text('sfp_errors/php8_display_errors.html')
        with ModuleHarness(sfp_errors, self.default_options) as h:
            self.page(h, php)
            self.assertEqual([], self.page(h, php))
            self.assertEqual(['PHP Error', 'MySQL Error'], self.page(h, php, url='https://spiderfoot.net/other.php'))

    def test_content_from_other_modules_or_sites_is_ignored(self):
        php = fixture_text('sfp_errors/php8_display_errors.html')
        with ModuleHarness(sfp_errors, self.default_options) as h:
            self.assertEqual([], self.page(h, php, module='sfp_archiveorg'))
            self.assertEqual([], self.page(h, php, url='https://example.com/profile.php'))
