# Fixtures (test/unit/modules/fixtures/sfp_intfiles/):
#   links_docker.txt - the first six URLs are internal links captured from
#   https://www.docker.com/ on 2026-11-29 (the host name contains ".doc", which
#   the old substring check reported as an interesting file); the document and
#   archive URLs after them are realistic additions in the same URL layout.
import unittest

from modules.sfp_intfiles import sfp_intfiles
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleIntfiles(unittest.TestCase):

    def test_opts(self):
        module = sfp_intfiles()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_intfiles()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_intfiles()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_intfiles()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_event_data_internal_url_with_interesting_file_extension_should_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_intfiles()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            expected = 'INTERESTING_FILE'
            if str(event.eventType) != expected:
                raise Exception(f"{event.eventType} != {expected}")

            expected = 'https://spiderfoot.net/example.zip'
            if str(event.data) != expected:
                raise Exception(f"{event.data} != {expected}")

            raise Exception("OK")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_intfiles)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'LINKED_URL_INTERNAL'
        event_data = 'https://spiderfoot.net/example.zip'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        with self.assertRaises(Exception) as cm:
            module.handleEvent(evt)

        self.assertEqual("OK", str(cm.exception))

    def test_handleEvent_event_data_internal_url_without_interesting_file_extension_should_not_return_event(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_intfiles()
        module.setup(sf, dict())

        target_value = 'spiderfoot.net'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(module, sfp_intfiles)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'LINKED_URL_INTERNAL'
        event_data = 'https://spiderfoot.net/example'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def test_handleEvent_docker_links_emit_only_document_and_archive_urls(self):
        links = fixture_text('sfp_intfiles/links_docker.txt').split()
        with ModuleHarness(sfp_intfiles, self.default_options, target_value='docker.com', target_type='INTERNET_NAME') as h:
            for link in links:
                h.run('LINKED_URL_INTERNAL', link)

            self.assertEqual({'INTERESTING_FILE'}, h.types())
            self.assertEqual([
                'https://www.docker.com/app/uploads/2025/03/docker-state-of-app-dev-2025.pdf',
                'https://www.docker.com/app/uploads/2024/06/Docker-Brand-Guidelines.zip',
                'https://www.docker.com/download.php?file=docker-desktop-onboarding.pptx',
                'https://www.docker.com/app/uploads/2025/01/subprocessor-list.docx#page=2',
                'https://www.docker.com/app/uploads/2025/01/subprocessor-list.DOCX?ver=3',
            ], h.data('INTERESTING_FILE'))
            self.assertEqual([], h.requests)

    def test_handleEvent_host_name_containing_extension_is_not_a_file(self):
        with ModuleHarness(sfp_intfiles, self.default_options, target_value='docker.com') as h:
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://www.docker.com/resources/'))
            self.assertEqual([], h.run('LINKED_URL_INTERNAL', 'https://www.zipcar.docker.com/'))
            self.assertEqual([], h.emitted())

    def test_handleEvent_docx_is_reported_once_not_also_as_doc(self):
        with ModuleHarness(sfp_intfiles, self.default_options) as h:
            events = h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/files/report.docx')
            self.assertEqual(['INTERESTING_FILE'], [e.eventType for e in events])
            self.assertEqual('https://spiderfoot.net/files/report.docx', events[0].data)
            self.assertEqual('LINKED_URL_INTERNAL', events[0].sourceEvent.eventType)

    def test_handleEvent_respects_configured_extensions(self):
        with ModuleHarness(sfp_intfiles, self.default_options, opts={'fileexts': ['key']}) as h:
            h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/slides/deck.key')
            h.run('LINKED_URL_INTERNAL', 'https://spiderfoot.net/files/report.pdf')
            self.assertEqual(['https://spiderfoot.net/slides/deck.key'], h.data('INTERESTING_FILE'))
