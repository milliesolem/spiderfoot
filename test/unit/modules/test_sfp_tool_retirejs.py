# Fixtures (test/unit/modules/fixtures/sfp_tool_retirejs/), written 2026-11-29.
#   jquery-1.8.1.min.js.head - first line of https://code.jquery.com/jquery-1.8.1.min.js,
#                              fetched that day (the file the module downloads)
#   jquery-1.8.1.json        - the `retire --outputformat json --path <dir>` report for
#                              that file: retire 6.1.2 is not installed here, so it was
#                              computed with retire's own check() rules (node/lib/retire.js)
#                              over the live repository/jsrepository-v5.json, in the shape
#                              of node/src/reporters/json.ts (version/start/data/messages/
#                              errors/time/vulnerabilityRepositories)
#   clean.json               - the same report with no vulnerable library
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_retirejs import sfp_tool_retirejs
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_path

JS_URL = 'https://www.example.net/assets/js/jquery-1.8.1.min.js'


class FakeRetire:
    """Stand-in for Popen: records the command and the file it was asked to scan."""

    def __init__(self, stdout=b'', returncode=13):
        self.calls = []
        self.scanned = []
        self.names = []
        self.stdout = stdout
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        scandir = args[args.index('--path') + 1]
        names = os.listdir(scandir)
        self.names.append(names)
        with open(os.path.join(scandir, names[0]), 'rb') as f:
            self.scanned.append(f.read())
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, b'')
        proc.returncode = self.code
        return proc


def fake_cve_info(calls):
    def cveInfo(cve, sources="circl,nist"):
        calls.append(cve)
        return ("VULNERABILITY_CVE_MEDIUM", f"{cve}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cve}</SFURL>\nScore: 6.1")
    return cveInfo


class TestModuleToolRetirejs(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_retirejs()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_retirejs()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_retirejs()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_retirejs()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.exe = os.path.join(self.tooldir, 'retire')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for retire\n')
        self.js = fixture_path('sfp_tool_retirejs/jquery-1.8.1.min.js.head').read_bytes()

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        options = {'retirejs_path': self.exe, '_fetchtimeout': 5, '_useragent': 'SpiderFoot', **opts}
        return ModuleHarness(sfp_tool_retirejs, self.default_options, opts=options,
                             target_value='example.net', target_type='INTERNET_NAME')

    def run_tool(self, fake, url=JS_URL, content=None, code=200, cves=None, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            h.route(r'^https://www\.example\.net/', text=self.js if content is None else content, code=code)
            h.sf.cveInfo = fake_cve_info([] if cves is None else cves)
            h.run('LINKED_URL_INTERNAL', url)
            return h

    def test_handleEvent_vulnerable_jquery(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_bytes())
        cves = []
        h = self.run_tool(fake, cves=cves)

        self.assertEqual([JS_URL], h.urls())
        self.assertTrue(h.requests[0]['disableContentEncoding'])
        args, kwargs = fake.calls[0]
        self.assertEqual([self.exe, '--outputformat', 'json', '--path', kwargs['cwd']], args)
        self.assertNotIn('-j', args)
        self.assertEqual([self.js], fake.scanned)
        # The URL's file name is kept so retire's filename rules can match
        self.assertEqual([['jquery-1.8.1.min.js']], fake.names)
        # The scratch directory is gone once the scan is over
        self.assertFalse(os.path.exists(kwargs['cwd']))

        self.assertEqual(['CVE-2012-6708', 'CVE-2020-7656', 'CVE-2015-9251', 'CVE-2019-11358', 'CVE-2020-11023'], cves)
        self.assertEqual(5, len(h.data('VULNERABILITY_CVE_MEDIUM')))
        self.assertEqual([
            "parseHTML() executes scripts in event handlers\n"
            "Component: jquery 1.8.1\n"
            "Severity: medium\n"
            "Info: <SFURL>http://research.insecurelabs.org/jquery/test/</SFURL>",
            "jQuery 1.x and 2.x are End-of-Life and no longer receiving security updates\n"
            "Component: jquery 1.8.1\n"
            "Severity: low\n"
            "Info: <SFURL>https://github.com/jquery/jquery.com/issues/162</SFURL>",
        ], h.data('VULNERABILITY_GENERAL'))
        self.assertEqual({'VULNERABILITY_CVE_MEDIUM', 'VULNERABILITY_GENERAL'}, h.types())
        self.assertTrue(all(e.sourceEvent.eventType == 'LINKED_URL_INTERNAL' for e in h.emitted()))

    def test_handleEvent_vulnerability_without_summary_or_info(self):
        report = json.loads(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_text())
        report['data'][0]['results'][0]['vulnerabilities'] = [
            {"info": [], "below": "1.9.0", "severity": "medium", "identifiers": {"issue": "11974"}, "cwe": ["CWE-79"]},
            {"below": "1.9.0", "identifiers": {}},
        ]
        fake = FakeRetire(json.dumps(report).encode())
        h = self.run_tool(fake)

        self.assertEqual(["11974\nComponent: jquery 1.8.1\nSeverity: medium",
                          "Vulnerable version\nComponent: jquery 1.8.1\nSeverity: unknown"],
                         h.data('VULNERABILITY_GENERAL'))

    def test_handleEvent_url_with_query_string(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/clean.json').read_bytes(), returncode=0)
        h = self.run_tool(fake, url='https://www.example.net/wp-includes/js/jquery/jquery.min.js?ver=3.7.1')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_unusual_file_names_are_saved_as_lib_js(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/clean.json').read_bytes(), returncode=0)
        with self.harness() as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            h.route(r'example\.net', text=self.js)
            for url in ['https://www.example.net/static/.js', 'https://www.example.net/js/app%20bundle.js',
                        'https://www.example.net/js/-rf.js', 'https://www.example.net/js/main.JS?v=2']:
                h.run('LINKED_URL_INTERNAL', url)

            self.assertEqual([['lib.js'], ['lib.js'], ['lib.js'], ['main.JS']], fake.names)

    def test_handleEvent_odd_report_values_are_tolerated(self):
        report = json.loads(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_text())
        report['data'].insert(0, 'not a finding')
        report['data'][1]['results'].insert(0, None)
        report['data'][1]['results'][1]['vulnerabilities'] = [
            None,
            {"severity": "high", "identifiers": {"CVE": "CVE-2012-6708"}, "info": "https://example.org/a"},
            {"severity": "low", "identifiers": ["bad"], "info": "https://example.org/b"},
        ]
        fake = FakeRetire(json.dumps(report).encode())
        cves = []
        h = self.run_tool(fake, cves=cves)

        self.assertEqual(['CVE-2012-6708'], cves)
        self.assertEqual(["Vulnerable version\nComponent: jquery 1.8.1\nSeverity: low\n"
                          "Info: <SFURL>https://example.org/b</SFURL>"], h.data('VULNERABILITY_GENERAL'))

    def test_handleEvent_clean_library_emits_nothing(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/clean.json').read_bytes(), returncode=0)
        h = self.run_tool(fake)

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_non_javascript_urls_are_not_fetched(self):
        fake = FakeRetire()
        with self.harness() as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            for url in ['https://www.example.net/api/config.json', 'https://www.example.net/index.jsp',
                        'https://www.example.net/page.html?lib=a.js']:
                h.run('LINKED_URL_INTERNAL', url)

            self.assertEqual([], h.requests)
            self.assertEqual([], fake.calls)

    def test_handleEvent_http_error_is_not_scanned(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_bytes())
        h = self.run_tool(fake, content=b'<html>Not Found</html>', code=404)

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_unreachable_url_is_not_scanned(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_bytes())
        with self.harness() as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            h.run('LINKED_URL_EXTERNAL', 'https://cdn.example.org/jquery.js')

            self.assertEqual(['https://cdn.example.org/jquery.js'], h.unmatched)
            self.assertEqual([], fake.calls)

    def test_handleEvent_retire_error_exit_emits_nothing(self):
        fake = FakeRetire(b"error: unknown option '-j'\n", returncode=1)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_report_emits_nothing(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/jquery-1.8.1.json').read_bytes()[:500])
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_str_content_is_written_as_utf8(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/clean.json').read_bytes(), returncode=0)
        with self.harness() as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            h.route(r'example\.net', text='/*! jQuery v3.7.1 | (c) OpenJS Foundation */ // é')
            h.run('LINKED_URL_INTERNAL', JS_URL)

            self.assertEqual(['/*! jQuery v3.7.1 | (c) OpenJS Foundation */ // é'.encode()], fake.scanned)

    def test_handleEvent_url_scanned_once(self):
        fake = FakeRetire(fixture_path('sfp_tool_retirejs/clean.json').read_bytes(), returncode=0)
        with self.harness() as h, mock.patch('modules.sfp_tool_retirejs.Popen', fake):
            h.route(r'example\.net', text=self.js)
            h.run('LINKED_URL_INTERNAL', JS_URL)
            h.run('LINKED_URL_INTERNAL', JS_URL)

            self.assertEqual(1, len(h.requests))
            self.assertEqual(1, len(fake.calls))

    def test_handleEvent_no_tool_path_sets_errorState(self):
        fake = FakeRetire()
        h = self.run_tool(fake, retirejs_path='')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeRetire()
        h = self.run_tool(fake, retirejs_path=self.tooldir + '/bin/')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_tool_cannot_start_sets_errorState(self):
        def popen(args, **kwargs):
            raise PermissionError(13, 'Permission denied', args[0])

        h = self.run_tool(popen)

        self.assertTrue(h.module.errorState)
        self.assertEqual([], h.emitted())
