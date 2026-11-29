# Fixtures (test/unit/modules/fixtures/sfp_tool_nuclei/), written 2026-11-29.
# Nuclei is not installed here and must not be pointed at third parties, so the
# lines are `nuclei -silent -jsonl -omit-raw -omit-template` results laid out
# like nuclei v3.11.1 writes them: ResultEvent in pkg/output/output.go (field
# order, omitempty), model.Info / Classification in pkg/model/model.go (cve-id
# lower-cased by StringSlice.Normalize, reference as a list), and the bare
# host / port / scheme / url fields of pkg/protocols/utils/fields.go. Template
# ids, names and metadata are taken from nuclei-templates; hosts are RFC 5737
# and example.net:
#   host.jsonl     - tech-detect, missing headers, an SSL extractor, an exposure
#                    without a matcher name and a CVE template against one host
#   netblock.jsonl - network/javascript results for two hosts of 192.0.2.0/24
#                    plus one for a host outside it
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_nuclei import sfp_tool_nuclei
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path


class FakeNuclei:
    """Stand-in for Popen that records the command and stdin, and prints canned output."""

    def __init__(self, stdout=b'', returncode=0):
        self.calls = []
        self.stdin = []
        self.stdout = stdout
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        proc = mock.Mock()

        def communicate(input=None, timeout=None):  # noqa: A002 - Popen.communicate's own parameter name
            self.stdin.append(input)
            return (self.stdout, b'')

        proc.communicate.side_effect = communicate
        proc.returncode = self.code
        return proc


def fake_cve_info(calls):
    def cveInfo(cve, sources="circl,nist"):
        calls.append(cve)
        return ("VULNERABILITY_CVE_HIGH", f"{cve}\n<SFURL>https://nvd.nist.gov/vuln/detail/{cve}</SFURL>\nScore: 7.5")
    return cveInfo


class TestModuleToolNuclei(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_nuclei()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_nuclei()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_nuclei()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_nuclei()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_nuclei()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.exe = os.path.join(self.tooldir, 'nuclei')
        self.templates = os.path.join(self.tooldir, 'nuclei-templates')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for nuclei\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_nuclei, self.default_options,
                             opts={'nuclei_path': self.exe, 'template_path': self.templates, **opts},
                             target_value='example.net', target_type='INTERNET_NAME')

    def run_tool(self, fake, event_type, data, cves=None, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_nuclei.Popen', fake):
            h.sf.cveInfo = fake_cve_info([] if cves is None else cves)
            h.run(event_type, data)
            return h

    def test_handleEvent_host_results(self):
        fake = FakeNuclei(fixture_path('sfp_tool_nuclei/host.jsonl').read_bytes())
        cves = []
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net', cves=cves)

        self.assertEqual([[self.exe, '-silent', '-jsonl', '-omit-raw', '-omit-template', '-concurrency', '100',
                           '-retries', '1', '-t', self.templates, '-no-interactsh', '-etags', 'dos,fuzz,misc']],
                         fake.calls)
        self.assertEqual([b'www.example.net'], fake.stdin)

        self.assertEqual([
            "Template: Wappalyzer Technology Detection(tech-detect)\n"
            "Matcher: nginx\n"
            "Matched at: https://www.example.net",
            "Template: HTTP Missing Security Headers(http-missing-security-headers)\n"
            "Matcher: strict-transport-security\n"
            "Matched at: https://www.example.net",
        ], h.data('WEBSERVER_TECHNOLOGY'))
        # A finding without a named matcher is still reported
        self.assertEqual([
            "Template: Git Configuration - Detect(git-config)\n"
            "Severity: medium\n"
            "Matched at: https://www.example.net/.git/config",
        ], h.data('VULNERABILITY_GENERAL'))
        # The CVE comes from the classification, once, not from every mention
        self.assertEqual(['CVE-2021-41773'], cves)
        self.assertEqual(['CVE-2021-41773\n<SFURL>https://nvd.nist.gov/vuln/detail/CVE-2021-41773</SFURL>\nScore: 7.5'],
                         h.data('VULNERABILITY_CVE_HIGH'))
        # Results are about the scanned host itself: no new host events
        self.assertEqual({'WEBSERVER_TECHNOLOGY', 'VULNERABILITY_GENERAL', 'VULNERABILITY_CVE_HIGH'}, h.types())
        self.assertTrue(all(e.sourceEvent.eventType == 'INTERNET_NAME' for e in h.emitted()))

    def test_handleEvent_netblock_results_per_host(self):
        fake = FakeNuclei(fixture_path('sfp_tool_nuclei/netblock.jsonl').read_bytes())
        cves = []
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/27', cves=cves)

        # Every usable address of the netblock goes to nuclei on stdin
        self.assertEqual([''.join(f'192.0.2.{i}\n' for i in range(1, 31)).encode()], fake.stdin)
        # 198.51.100.7 is outside the netblock
        self.assertEqual(['192.0.2.10', '192.0.2.20'], h.data('IP_ADDRESS'))
        self.assertEqual(['CVE-2024-6387'], cves)
        self.assertEqual([
            "Template: FTP Anonymous Login(ftp-anonymous-login)\n"
            "Severity: medium\n"
            "Matched at: 192.0.2.20:21\n"
            "Reference: <SFURL>https://tools.ietf.org/html/rfc2577</SFURL>",
        ], h.data('VULNERABILITY_GENERAL'))
        ips = {e.data: e for e in h.emitted('IP_ADDRESS')}
        self.assertTrue(all(e.sourceEvent.eventType == 'NETBLOCK_OWNER' for e in ips.values()))
        self.assertIs(ips['192.0.2.10'], h.emitted('VULNERABILITY_CVE_HIGH')[0].sourceEvent)
        self.assertIs(ips['192.0.2.20'], h.emitted('VULNERABILITY_GENERAL')[0].sourceEvent)

    def test_handleEvent_result_for_other_host_creates_host_event(self):
        line = json.loads(fixture_path('sfp_tool_nuclei/host.jsonl').read_text().splitlines()[0])
        line['host'] = 'cdn.example.net'
        line['matched-at'] = 'https://cdn.example.net/'
        fake = FakeNuclei((json.dumps(line) + "\n").encode())
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual(['cdn.example.net'], h.data('INTERNET_NAME'))
        self.assertIs(h.emitted('INTERNET_NAME')[0], h.emitted('WEBSERVER_TECHNOLOGY')[0].sourceEvent)

    def test_handleEvent_third_party_host_is_an_affiliate(self):
        # An HTTP redirect puts the redirected host in "host"; it must not
        # become an in-scope INTERNET_NAME for other (invasive) modules.
        line = json.loads(fixture_path('sfp_tool_nuclei/host.jsonl').read_text().splitlines()[0])
        line['host'] = 'shop.example.org'
        line['matched-at'] = 'https://shop.example.org/'
        fake = FakeNuclei((json.dumps(line) + "\n").encode())
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual([], h.data('INTERNET_NAME'))
        self.assertEqual(['shop.example.org'], h.data('AFFILIATE_INTERNET_NAME'))
        self.assertIs(h.emitted('AFFILIATE_INTERNET_NAME')[0], h.emitted('WEBSERVER_TECHNOLOGY')[0].sourceEvent)
        self.assertEqual('INTERNET_NAME', h.emitted('AFFILIATE_INTERNET_NAME')[0].sourceEvent.eventType)

    def test_handleEvent_other_ip_hosts_get_matching_types(self):
        lines = []
        for host, matched in [('198.51.100.7', '198.51.100.7:22'), ('2001:db8::7', '[2001:db8::7]:22')]:
            line = json.loads(fixture_path('sfp_tool_nuclei/netblock.jsonl').read_text().splitlines()[1])
            line['host'] = host
            line['matched-at'] = matched
            lines.append(json.dumps(line))
        fake = FakeNuclei(("\n".join(lines) + "\n").encode())
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual(['198.51.100.7'], h.data('AFFILIATE_IPADDR'))
        self.assertEqual(['2001:db8::7'], h.data('AFFILIATE_IPV6_ADDRESS'))
        self.assertEqual([], h.data('IP_ADDRESS'))
        self.assertEqual(2, len(h.data('VULNERABILITY_GENERAL')))
        for name in h.types() - {'VULNERABILITY_GENERAL'}:
            self.assertIn(name, h.module.producedEvents())

    def test_handleEvent_netblock_ignores_ipv6_and_outside_hosts(self):
        line = json.loads(fixture_path('sfp_tool_nuclei/netblock.jsonl').read_text().splitlines()[1])
        line['host'] = '2001:db8::7'
        line['matched-at'] = '[2001:db8::7]:21'
        fake = FakeNuclei((json.dumps(line) + "\n").encode())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/30')

        self.assertEqual([], h.emitted())

    def test_handleEvent_legacy_url_host_field(self):
        # nuclei v2 put the URL in "host" and had no scheme/port fields
        line = {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection", "severity": "info"},
                "matcher-name": "apache", "type": "http", "host": "https://www.example.net:443",
                "matched-at": "https://www.example.net:443/", "timestamp": "2023-03-01T10:00:00.000000000Z"}
        fake = FakeNuclei((json.dumps(line) + "\n").encode())
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual(["Template: Wappalyzer Technology Detection(tech-detect)\nMatcher: apache\n"
                          "Matched at: https://www.example.net:443/"], h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual([], h.data('INTERNET_NAME'))

    def test_handleEvent_no_findings_emits_nothing(self):
        fake = FakeNuclei(b'')
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())

    def test_handleEvent_malformed_lines_are_skipped(self):
        lines = fixture_path('sfp_tool_nuclei/host.jsonl').read_text().splitlines()
        stdout = "\n".join(['[INF] Current nuclei version: v3.11.1', lines[0][:80], lines[0], '[]', '{"info": {}}'])
        fake = FakeNuclei(stdout.encode())
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual(1, len(h.data('WEBSERVER_TECHNOLOGY')))
        self.assertEqual({'WEBSERVER_TECHNOLOGY'}, h.types())

    def test_handleEvent_nonzero_exit_emits_nothing(self):
        fake = FakeNuclei(fixture_path('sfp_tool_nuclei/host.jsonl').read_bytes(), returncode=1)
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net')

        self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_scanning_disabled(self):
        fake = FakeNuclei(fixture_path('sfp_tool_nuclei/netblock.jsonl').read_bytes())
        h = self.run_tool(fake, 'NETBLOCK_OWNER', '192.0.2.0/24', netblockscan=False)

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_netblock_too_big_does_not_block_its_ips(self):
        fake = FakeNuclei(b'')
        with self.harness() as h, mock.patch('modules.sfp_tool_nuclei.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.0.0/16')
            h.run('IP_ADDRESS', '192.0.2.10')

            self.assertEqual([b'192.0.2.10'], fake.stdin)

    def test_handleEvent_ip_inside_scanned_netblock_is_skipped(self):
        fake = FakeNuclei(b'')
        with self.harness() as h, mock.patch('modules.sfp_tool_nuclei.Popen', fake):
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')
            h.run('IP_ADDRESS', '192.0.2.2')
            h.run('NETBLOCK_OWNER', '192.0.2.0/30')

            self.assertEqual(1, len(fake.calls))

    def test_handleEvent_missing_templates_sets_errorState(self):
        fake = FakeNuclei()
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net', template_path='')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeNuclei()
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net', nuclei_path=os.path.join(self.tooldir, 'bin/'))

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeNuclei()
        h = self.run_tool(fake, 'INTERNET_NAME', 'www.example.net -l /etc/passwd')

        self.assertEqual([], fake.calls)
        self.assertFalse(h.module.errorState)

    def test_resultHost_forms(self):
        with self.harness() as h:
            m = h.module
            self.assertEqual('www.example.net', m.resultHost({'host': 'www.example.net', 'matched-at': 'https://www.example.net'}))
            self.assertEqual('www.example.net', m.resultHost({'matched-at': 'https://WWW.example.net:8443/x'}))
            self.assertEqual('192.0.2.10', m.resultHost({'matched-at': '192.0.2.10:22'}))
            self.assertEqual('2001:db8::1', m.resultHost({'host': '2001:db8::1', 'matched-at': '[2001:db8::1]:22'}))
            self.assertEqual('2001:db8::1', m.resultHost({'matched-at': '[2001:db8::1]:22'}))
            self.assertEqual('example.net', m.resultHost({'host': 'example.net.', 'type': 'dns'}))
            self.assertIsNone(m.resultHost({}))
