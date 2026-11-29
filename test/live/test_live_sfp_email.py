"""Live check for sfp_email.

sfp_email has no remote API of its own, but it drops every address whose
domain SpiderFoot.validHost rejects, and validHost parses the public suffix
list a scan downloads from the '_internettlds' URL with only_icann=True.
That needs the ICANN section markers. If the list moves or loses them,
the module silently reports nothing, so this checks the served list.
"""

import unittest

from sflib import SpiderFoot
from test.live.conftest import live_fetch


# The '_internettlds' default in sf.py
PSL_URL = 'https://publicsuffix.org/list/effective_tld_names.dat'


class TestLiveEmail(unittest.TestCase):

    def test_public_suffix_list_shape(self):
        res = live_fetch(PSL_URL)
        self.assertEqual('200', res['code'])
        content = res['content']
        self.assertIsInstance(content, str)
        self.assertIn('// ===BEGIN ICANN DOMAINS===', content)
        self.assertIn('// ===END ICANN DOMAINS===', content)

        # The same shape sfscan.py hands to modules
        tlds = content.splitlines()
        sf = SpiderFoot({'__logging': False})
        self.assertTrue(sf.validHost('rfc-editor.org', tlds))
        self.assertTrue(sf.validHost('turkiye.gov.tr', tlds))
        self.assertFalse(sf.validHost('logo.png', tlds))
