"""Live check for sfp_strangeheaders.

The module's list of standard headers includes every permanent, provisional
and deprecated entry of the IANA HTTP Field Name Registry. When IANA
registers a new field, this check fails until the field is added to the
list, so standard headers do not start showing up as "strange".
"""

import csv
import io
import unittest

from modules.sfp_strangeheaders import headers
from test.live.conftest import live_fetch

REGISTRY = 'https://www.iana.org/assignments/http-fields/field-names.csv'


class TestLiveStrangeHeaders(unittest.TestCase):

    def test_iana_registered_fields_are_known_standard_headers(self):
        res = live_fetch(REGISTRY)
        self.assertEqual('200', res['code'])

        rows = list(csv.DictReader(io.StringIO(res['content'])))
        self.assertIn('Field Name', rows[0])
        self.assertIn('Status', rows[0])

        registered = {
            r['Field Name'].strip().lower() for r in rows
            if r['Status'].strip().lower() in ('permanent', 'provisional', 'deprecated')
        }
        registered.discard('*')
        self.assertGreater(len(registered), 150)
        self.assertEqual([], sorted(registered - headers))
