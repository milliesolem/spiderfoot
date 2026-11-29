# Fixtures (test/unit/modules/fixtures/sfp_tool_dnstwist/), written 2026-11-29.
# dnstwist is not installed here, so the files reproduce what dnstwist 20250130
# prints for `--format json --registered`: Format.json() is
# json.dumps(domains, indent=4, sort_keys=True) over Permutation dicts with
# "fuzzer", "domain" and the first dns_* records. The records are real `dig`
# answers for spiderfoot.net and two TLD swaps taken the same day:
#   registered.json        - current key names, including the "*original" entry
#   registered_legacy.json - pre-20201022 releases that used "domain-name"
import os
import shutil
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_dnstwist import sfp_tool_dnstwist
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_path

TLDS = ['com', 'net', 'io', 'uk', 'co.uk']


class FakeDnstwist:
    """Stand-in for Popen that records the command and prints canned output."""

    def __init__(self, stdout=b'', stderr=b'', returncode=0):
        self.calls = []
        self.stdout = stdout
        self.stderr = stderr
        self.code = returncode

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.code
        return proc


class TestModuleToolDnstwist(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_dnstwist()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_dnstwist()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_dnstwist()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_dnstwist()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.script = os.path.join(self.tooldir, 'dnstwist.py')
        with open(self.script, 'w') as f:
            f.write('# stand-in for dnstwist\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def run_tool(self, fake, domain='spiderfoot.net', which=None, wildcard=False, **opts):
        options = {'_internettlds': TLDS, 'dnstwistpath': self.tooldir, **opts}
        with ModuleHarness(sfp_tool_dnstwist, self.default_options, opts=options,
                           target_value='spiderfoot.net', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_dnstwist.Popen', fake), \
                mock.patch('modules.sfp_tool_dnstwist.which', return_value=which):
            h.sf.checkDnsWildcard = lambda tld: wildcard
            h.run('DOMAIN_NAME', domain)
            return h

    def test_handleEvent_registered_permutations_become_similar_domains(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([['python3', self.script, '--format', 'json', '--registered', 'spiderfoot.net']], fake.calls)
        # The "*original" entry is the target itself and is skipped
        self.assertEqual(['spiderfoot.io', 'spiderfoot.com'], h.data('SIMILARDOMAIN'))
        self.assertEqual({'SIMILARDOMAIN'}, h.types())
        self.assertTrue(all(e.sourceEvent.eventType == 'DOMAIN_NAME' for e in h.emitted()))

    def test_handleEvent_legacy_domain_name_key(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered_legacy.json').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual(['spiderfoot.com'], h.data('SIMILARDOMAIN'))

    def test_handleEvent_installed_command_on_path(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered.json').read_bytes())
        h = self.run_tool(fake, which=self.script, dnstwistpath='')

        self.assertEqual([self.script, '--format', 'json', '--registered', 'spiderfoot.net'], fake.calls[0])
        self.assertEqual(2, len(h.data('SIMILARDOMAIN')))

    def test_handleEvent_configured_path_wins_over_path_lookup(self):
        fake = FakeDnstwist(stdout=b'[]')
        self.run_tool(fake, which='/usr/bin/true', pythonpath='/opt/py/bin/python3')

        self.assertEqual(['/opt/py/bin/python3', self.script], fake.calls[0][:2])

    def test_handleEvent_configured_executable(self):
        exe = os.path.join(self.tooldir, 'dnstwist')
        shutil.copy(self.script, exe)
        fake = FakeDnstwist(stdout=b'[]')
        self.run_tool(fake, dnstwistpath=exe)

        self.assertEqual([exe, '--format', 'json', '--registered', 'spiderfoot.net'], fake.calls[0])

    def test_handleEvent_no_registered_permutations_prints_nothing(self):
        fake = FakeDnstwist(stdout=b'')
        h = self.run_tool(fake)

        self.assertEqual(1, len(fake.calls))
        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_json_emits_nothing(self):
        fake = FakeDnstwist(stdout=b'[{"fuzzer": "tld-swap", "domain": "spiderfoot.com"')
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_nonzero_exit_emits_nothing(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered.json').read_bytes(),
                            stderr=b'dnstwist: error: argument -f/--format: invalid choice', returncode=2)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_wildcard_tld_is_skipped(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered.json').read_bytes())
        h = self.run_tool(fake, wildcard=True)

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_no_tool_sets_errorState(self):
        fake = FakeDnstwist()
        h = self.run_tool(fake, dnstwistpath='')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_missing_tool_file_sets_errorState(self):
        fake = FakeDnstwist()
        h = self.run_tool(fake, dnstwistpath=os.path.join(self.tooldir, 'nowhere', 'dnstwist.py'))

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeDnstwist()
        h = self.run_tool(fake, domain='spiderfoot.net;id')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_original_domain_skipped_when_not_the_target(self):
        # DOMAIN_NAME events also arrive for scans whose target is an IP
        # address, so target.matches() alone does not filter "*original".
        for name in ['registered.json', 'registered_legacy.json']:
            fake = FakeDnstwist(stdout=fixture_path(f'sfp_tool_dnstwist/{name}').read_bytes())
            options = {'_internettlds': TLDS, 'dnstwistpath': self.tooldir}
            with ModuleHarness(sfp_tool_dnstwist, self.default_options, opts=options,
                               target_value='216.150.1.1', target_type='IP_ADDRESS') as h, \
                    mock.patch('modules.sfp_tool_dnstwist.Popen', fake):
                h.sf.checkDnsWildcard = lambda tld: False
                h.run('DOMAIN_NAME', 'spiderfoot.net')

                self.assertNotIn('spiderfoot.net', h.data('SIMILARDOMAIN'))
                self.assertIn('spiderfoot.com', h.data('SIMILARDOMAIN'))

    def test_handleEvent_similar_domain_reported_once_across_domains(self):
        fake = FakeDnstwist(stdout=fixture_path('sfp_tool_dnstwist/registered.json').read_bytes())
        options = {'_internettlds': TLDS, 'dnstwistpath': self.tooldir}
        with ModuleHarness(sfp_tool_dnstwist, self.default_options, opts=options,
                           target_value='spiderfoot.net', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_dnstwist.Popen', fake):
            h.sf.checkDnsWildcard = lambda tld: False
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'spiderfoot.net')
            h.run('DOMAIN_NAME', 'www.spiderfoot.net')

            self.assertEqual(2, len(fake.calls))
            self.assertEqual(['spiderfoot.io', 'spiderfoot.com'], h.data('SIMILARDOMAIN'))
