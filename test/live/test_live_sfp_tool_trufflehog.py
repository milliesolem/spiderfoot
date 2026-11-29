import json
import unittest

from test.live.conftest import live_fetch

SOURCE = 'https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/'


class TestLiveToolTrufflehog(unittest.TestCase):
    """TruffleHog v3 still has the sub-commands and flags sfp_tool_trufflehog uses and the JSON it parses."""

    def test_cli_flags(self):
        res = live_fetch(SOURCE + 'main.go')
        self.assertEqual('200', res['code'])
        src = res['content']
        for flag in ['cli.Flag("json"', 'cli.Flag("no-verification"', 'cli.Flag("no-update"']:
            self.assertIn(flag, src)
        self.assertIn('gitScan.Arg("uri"', src)
        self.assertIn('githubScan.Flag("org"', src)

    def test_github_org_scan_also_lists_user_repositories(self):
        res = live_fetch(SOURCE + 'pkg/sources/github/github.go')
        self.assertEqual('200', res['code'])
        self.assertIn('getReposByOrgOrUser', res['content'])

    def test_json_result_fields(self):
        res = live_fetch(SOURCE + 'pkg/output/json.go')
        self.assertEqual('200', res['code'])
        src = res['content']
        # Verified and VerificationError are not read: the module always
        # passes --no-verification.
        for field in ['SourceMetadata', 'DetectorName', 'Raw', 'Redacted']:
            self.assertRegex(src, rf'\n\s+{field}\s+')

    def test_readme_json_example(self):
        res = live_fetch(SOURCE + 'README.md')
        self.assertEqual('200', res['code'])
        line = next(x for x in res['content'].splitlines() if x.startswith('{"SourceMetadata"'))
        result = json.loads(line)
        git = result['SourceMetadata']['Data']['Git']
        for key in ['repository', 'commit', 'file', 'line', 'email', 'timestamp']:
            self.assertIn(key, git)
        self.assertEqual('AWS', result['DetectorName'])
        self.assertIn('Raw', result)
