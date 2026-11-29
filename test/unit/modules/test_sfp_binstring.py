# Fixtures (test/unit/modules/fixtures/sfp_binstring/):
#   loader.gif - copy of spiderfoot/static/img/loader.gif as of git HEAD, byte-identical to
#   https://raw.githubusercontent.com/smicallef/spiderfoot/master/spiderfoot/static/img/loader.gif
#   (fetched 2026-11-29, 1737 bytes, image/gif). Its GIF comment block reads
#   "Created with ajaxload.info".
import unittest

from modules.sfp_binstring import sfp_binstring
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_path, response


class TestModuleBinstring(unittest.TestCase):

    def test_opts(self):
        module = sfp_binstring()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_binstring()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_binstring()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_binstring()
        self.assertIsInstance(module.producedEvents(), list)


GIF_URL = 'https://spiderfoot.net/static/img/loader.gif'


class TestModuleBinstringHarness(unittest.TestCase):

    def opts(self, **kwargs):
        return {'_useragent': self.default_options['_useragent'], **kwargs}

    def gif(self):
        return fixture_path('sfp_binstring/loader.gif').read_bytes()

    def test_strings_are_extracted_from_binary_content(self):
        with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts()) as h:
            # fetchUrl returns bytes when disableContentEncoding is set
            h.route(r'loader\.gif$', response(content=self.gif(), headers={'Content-Type': 'image/gif'}))
            events = h.run('LINKED_URL_INTERNAL', GIF_URL)

            self.assertEqual(['RAW_FILE_META_DATA'], [e.eventType for e in events])
            self.assertEqual('NETSCAPE2.0\nCreated\najaxload.info', events[0].data)
            self.assertEqual(GIF_URL, events[0].sourceEvent.data)

            req = h.requests[0]
            self.assertEqual(GIF_URL, req['url'])
            self.assertTrue(req['disableContentEncoding'])
            self.assertEqual(1000000, req['sizeLimit'])

    def test_url_with_query_string_is_fetched(self):
        with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts()) as h:
            h.route(r'loader\.gif\?v=2$', response(content=self.gif(), headers={'Content-Type': 'image/gif'}))
            h.run('LINKED_URL_INTERNAL', GIF_URL + '?v=2')
            self.assertEqual(['NETSCAPE2.0\nCreated\najaxload.info'], h.data('RAW_FILE_META_DATA'))
            self.assertEqual(1, len(h.requests))

    def test_without_filters_every_printable_run_is_reported(self):
        opts = self.opts(usedict=False, filterchars='')
        with ModuleHarness(sfp_binstring, self.default_options, opts=opts) as h:
            h.route(r'loader\.gif$', response(content=self.gif(), headers={'Content-Type': 'image/gif'}))
            h.run('LINKED_URL_INTERNAL', GIF_URL)
            words = h.data('RAW_FILE_META_DATA')[0].split('\n')
            self.assertEqual('GIF89a', words[0])
            self.assertIn('ajaxload.info', words)
            self.assertGreater(len(words), 3)

    def test_maxwords_limits_strings_reported(self):
        opts = self.opts(usedict=False, filterchars='', maxwords=2)
        with ModuleHarness(sfp_binstring, self.default_options, opts=opts) as h:
            h.route(r'loader\.gif$', response(content=self.gif(), headers={'Content-Type': 'image/gif'}))
            h.run('LINKED_URL_INTERNAL', GIF_URL)
            self.assertEqual(['GIF89a\n```@@@DDDnnn'], h.data('RAW_FILE_META_DATA'))

    def test_other_file_types_are_not_fetched(self):
        with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts()) as h:
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/index.html'))
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/gif/about'))
            self.assertEqual([], h.requests)

    def test_error_responses_produce_nothing(self):
        for resp in [response(content=None, code=None),
                     response(content=b'', code=200),
                     response(content=b'GIF89a NETSCAPE2.0 Created', code=404, headers={'Content-Type': 'image/gif'}),
                     response(content='<html><title>Page not found - SpiderFoot</title></html>', code=200,
                              headers={'Content-Type': 'text/html; charset=UTF-8'})]:
            with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts()) as h:
                h.route(r'loader\.gif$', resp)
                self.assertEqual([], h.run('LINKED_URL_INTERNAL', GIF_URL))
                self.assertEqual(1, len(h.requests))

    def test_url_is_only_fetched_once(self):
        with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts()) as h:
            h.route(r'loader\.gif$', response(content=self.gif(), headers={'Content-Type': 'image/gif'}))
            h.run('LINKED_URL_INTERNAL', GIF_URL)
            h.run('LINKED_URL_INTERNAL', GIF_URL)
            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(h.emitted('RAW_FILE_META_DATA')))

    def test_getStrings_handles_bytes_and_text(self):
        with ModuleHarness(sfp_binstring, self.default_options, opts=self.opts(usedict=False)) as h:
            content = b'\x00\x01HelloWorldString\x00\x02another_one\xff\xfeLast'
            self.assertEqual(['HelloWorldString', 'another_one'], h.module.getStrings(content))
            self.assertEqual(['HelloWorldString', 'another_one'], h.module.getStrings(content.decode('latin-1')))
            self.assertIsNone(h.module.getStrings(b'\x00\x01\x02'))
            self.assertIsNone(h.module.getStrings(None))
