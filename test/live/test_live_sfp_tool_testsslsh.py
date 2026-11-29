import unittest

from test.live.conftest import live_fetch

# The stable release line; 3.3dev is the default branch.
SOURCE = 'https://raw.githubusercontent.com/testssl/testssl.sh/3.2/'


class TestLiveToolTestsslsh(unittest.TestCase):
    """testssl.sh still takes the flags sfp_tool_testsslsh passes and writes the flat JSON it parses."""

    @classmethod
    def setUpClass(cls):
        cls.res = live_fetch(SOURCE + 'testssl.sh', timeout=60)

    def test_cli_flags(self):
        self.assertEqual('200', self.res['code'])
        src = self.res['content']
        for flag in ['-U|--vulnerable', '--jsonfile|--jsonfile=*', '--severity|--severity=*',
                     '--warnings|--warnings=*', '--connect-timeout|--connect-timeout=*',
                     '--openssl-timeout|--openssl-timeout=*']:
            self.assertIn(flag, src)
        # --warnings batch answers the prompts that would otherwise read stdin
        self.assertIn('[[ "$WARNINGS" == batch ]] && return 1', src)

    def test_exit_codes(self):
        src = self.res['content']
        self.assertIn('declare -r ERR_CONNECT=246', src)
        self.assertIn('declare -r ERR_CHILD=242', src)

    def test_flat_json_fields(self):
        src = self.res['content']
        for field in ['id', 'ip', 'port', 'severity', 'cve', 'cwe']:
            self.assertRegex(src, rf'fileout_json_print_parameter "{field}" +"\s*" "\$')
        self.assertIn('fileout_json_print_parameter "finding"', src)
        # Every -U finding names its CVE(s), space separated
        self.assertIn('local cve="CVE-2016-2183 CVE-2016-6329"', src)

    def test_exit_status_documentation(self):
        res = live_fetch(SOURCE + 'doc/testssl.1.md')
        self.assertEqual('200', res['code'])
        self.assertIn('1+n  same as previous. The errors or ambiguous results are added, also per IP.', res['content'])
