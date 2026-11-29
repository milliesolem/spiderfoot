# Runs the module end to end on content captured from https://www.rfc-editor.org/contact/
# on 2026-11-29 (test/unit/modules/fixtures/sfp_email/rfc-editor_contact.html), with the
# real SpiderFootHelpers extraction and a trimmed copy of the public suffix list.
import unittest

from modules.sfp_email import sfp_email
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import fixture_text


class TestModuleIntegrationEmail(unittest.TestCase):

    def test_handleEvent(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_email()
        module.opts = dict(module.opts)
        module.setup(sf, {'_internettlds': fixture_text('sfp_email/public_suffix_list.dat').splitlines(),
                          '_genericusers': self.default_options['_genericusers']})

        target_value = 'rfc-editor.org'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        events = []
        module.notifyListeners = events.append

        event_type = 'ROOT'
        event_data = 'rfc-editor.org'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        event_type = 'TARGET_WEB_CONTENT'
        event_data = fixture_text('sfp_email/rfc-editor_contact.html')
        event_module = 'sfp_spider'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertEqual([
            ('AFFILIATE_EMAILADDR', 'legal@ietf.org'),
            ('EMAILADDR', 'rfc-editor@rfc-editor.org'),
            ('EMAILADDR', 'rfc-interest@rfc-editor.org'),
            ('AFFILIATE_EMAILADDR', 'support@ietf.org'),
        ], [(e.eventType, e.data) for e in events])
