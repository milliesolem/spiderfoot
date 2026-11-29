"""Live check for sfp_tool_cmseek.

The module runs `python3 cmseek.py --follow-redirect --batch -u <host>`, treats
"CMS Detection failed" / "Aborting ..." on stdout as no result, and reads
Result/<host>/cms.json: cms_name plus the version from cms_version, wp_version
(WordPress deep scan) or joomla_version (Joomla deep scan). These checks read
CMSeeK's current source on GitHub to catch changes to that contract.
"""

import unittest

from test.live.conftest import live_fetch

RAW = 'https://raw.githubusercontent.com/Tuhinshubhra/CMSeeK/master/'


class TestLiveToolCmseek(unittest.TestCase):

    def source(self, path):
        res = live_fetch(RAW + path)
        self.assertEqual('200', res['code'], path)
        return res['content']

    def test_command_line_flags(self):
        src = self.source('cmseek.py')
        for flag in ["'-u', '--url'", "'--follow-redirect'", "'--batch'"]:
            self.assertIn(flag, src)

    def test_result_file_location(self):
        src = self.source('cmseekdb/basic.py')
        self.assertIn('os.path.join(access_directory, "Result", url)', src)
        self.assertIn("'cms.json'", src)

    def test_failure_messages_and_report_keys(self):
        src = self.source('cmseekdb/core.py')
        self.assertIn("cmseek.error('CMS Detection failed", src)
        self.assertIn('Aborting CMSeek!', src)
        self.assertIn("update_log('cms_name'", src)
        self.assertIn("update_log('cms_version'", src)
        # The module picks the version key from the detected cms_id
        self.assertIn("cmseek.update_log('cms_id', cms)", src)

    def test_deep_scan_cms_ids(self):
        src = self.source('cmseekdb/cmss.py')
        for cms_id, name in [('wp', 'WordPress'), ('joom', 'Joomla')]:
            self.assertIn(f"{cms_id} = {{\n    'name':'{name}',", src)

    def test_deep_scan_version_keys(self):
        self.assertIn("update_log('wp_version'", self.source('deepscans/wp/init.py'))
        self.assertIn("update_log('joomla_version'", self.source('deepscans/joom/init.py'))
