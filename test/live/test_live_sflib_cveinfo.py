"""Live check for SpiderFoot.cveInfo, which the tool wrappers and sfp_shodan,
sfp_onyphe and others use to rate the CVEs they find.

cveInfo asks the NVD API 2.0 ('nist') and CIRCL's Vulnerability-Lookup
('circl', CVE JSON 5) for a CVE's CVSS score and maps it to an event type.
CVE-2024-3094 (the xz/liblzma backdoor) is scored 10.0 in both, so each
source on its own must rate it critical; anything else means that source's
record shape or availability changed.
"""
import unittest

from sflib import SpiderFoot
from spiderfoot.config import default_config

CVE = 'CVE-2024-3094'


class TestLiveCveInfo(unittest.TestCase):

    def test_each_source_rates_the_xz_backdoor_critical(self):
        sf = SpiderFoot({**default_config(), '_fetchtimeout': 20, '__logging': False})
        # cveInfo caches each record for a day; ask the sources themselves.
        sf.cacheGet = lambda label, hours: None
        sf.cachePut = lambda label, data: None
        for source in ('nist', 'circl'):
            with self.subTest(source=source):
                event_type, text = sf.cveInfo(CVE, sources=source)
                self.assertEqual('VULNERABILITY_CVE_CRITICAL', event_type, text)
                self.assertIn(f'<SFURL>https://nvd.nist.gov/vuln/detail/{CVE}</SFURL>', text)
                self.assertIn('Score: 10.0', text)
