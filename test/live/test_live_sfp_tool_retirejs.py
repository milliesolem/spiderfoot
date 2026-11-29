"""Live check for sfp_tool_retirejs.

The module downloads a JavaScript file with fetchUrl(disableContentEncoding=True),
writes it to a scratch directory and runs `retire --outputformat json --path
<dir>` (exit code 0, or 13 when something is vulnerable). It reads
data[].results[].component/version/vulnerabilities[] with identifiers.CVE,
identifiers.summary, severity and info. These checks cover the download path,
the retire CLI options and report shape on GitHub, and the vulnerability
repository the tool fetches at run time.
"""

import json
import unittest

from test.live.conftest import live_fetch

RAW = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/'


class TestLiveToolRetirejs(unittest.TestCase):

    def test_javascript_download_is_bytes(self):
        res = live_fetch('https://code.jquery.com/jquery-1.8.1.min.js', disableContentEncoding=True)
        self.assertEqual('200', res['code'])
        self.assertIsInstance(res['content'], bytes)
        self.assertTrue(res['content'].startswith(b'/*! jQuery v@1.8.1'))

    def test_cli_options(self):
        res = live_fetch(RAW + 'node/src/cli.ts')
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn(".option('--path <path>'", src)
        self.assertIn("'--outputformat <format>'", src)
        self.assertIn('exitwith: prg.exitwith ?? 13', src)
        # -j/--js went away with the 4.0 rewrite; passing it is now an error
        self.assertNotIn("'-j, --js'", src)

    def test_json_report_shape(self):
        res = live_fetch(RAW + 'node/src/reporters/json.ts')
        self.assertEqual('200', res['code'])
        self.assertIn('data: [] as unknown[]', res['content'])
        self.assertIn('finalResults.data.push(finding)', res['content'])

        res = live_fetch(RAW + 'node/src/types.ts')
        self.assertEqual('200', res['code'])
        for field in ['CVE?: string[];', 'summary?: string;', 'severity: SeverityLevel;', 'info: string[];',
                      'results: Component[];', 'vulnerabilities?: Vulnerability[];']:
            self.assertIn(field, res['content'])

    def test_file_name_rules_run_before_content(self):
        # The module keeps the URL's file name so these filename rules apply
        res = live_fetch(RAW + 'node/src/scanner.ts')
        self.assertEqual('200', res['code'])
        self.assertIn('retire.scanFileName(file, repo', res['content'])
        self.assertIn('retire.scanFileContent(content, repo', res['content'])

    def test_vulnerability_repository(self):
        res = live_fetch(RAW + 'repository/jsrepository-v5.json', timeout=30)
        self.assertEqual('200', res['code'])
        repo = json.loads(res['content'])
        self.assertIn('jquery-(§§version§§)(\\.min)?\\.js', repo['jquery']['extractors']['filename'])
        self.assertIn('filecontent', repo['jquery']['extractors'])
        vulns = repo['jquery']['vulnerabilities']
        cves = [cve for v in vulns for cve in v.get('identifiers', {}).get('CVE', [])]
        self.assertIn('CVE-2015-9251', cves)
        for v in vulns:
            self.assertIn('below', v)
            self.assertIsInstance(v.get('info'), list)
