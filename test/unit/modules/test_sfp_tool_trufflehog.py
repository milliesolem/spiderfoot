# Fixtures (test/unit/modules/fixtures/sfp_tool_trufflehog/), written 2026-11-29 for
# TruffleHog v3 (trufflesecurity/trufflehog, latest tag v3.100.1). The tool is not
# installed here, so the files follow its documentation and source:
#   git_scan_stdout.jsonl    - stdout of `trufflehog git <repo> --json --no-verification`,
#                              one result per line. Line 1 is the JSON example from the
#                              README with what only verification fills in taken out
#                              (Verified false, ExtraData's arn and user_id gone); lines
#                              2-3 use the field set of JSONPrinter.Print
#                              (pkg/output/json.go): a URI secret and the README's AWS
#                              key again from another commit
#   github_org_stdout.jsonl  - a `trufflehog github --org=<account> --no-verification`
#                              result: metadata under Data.Github
#                              (proto/source_metadata.proto), Verified false and no
#                              VerificationError
#   clone_failed_stderr.txt  - log lines on stderr when the clone fails (exit 1)
# SpiderFoot never lets TruffleHog verify a secret (that means logging in to the
# service with someone else's credentials), so every result is reported unverified.
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_trufflehog import sfp_tool_trufflehog
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path

UNVERIFIED = ("Verified: no (SpiderFoot runs TruffleHog with --no-verification"
              " and never tries a found secret against its service)")

AWS_FINDING = "\n".join([
    "Detector: AWS",
    UNVERIFIED,
    "Secret: AKIAYVP4CIPPERUVIFXG",
    "Repository: https://github.com/trufflesecurity/test_keys",
    "Commit: fbc14303ffbf8fb1c2c1914e8dda7d0121633aca",
    "File: keys",
    "Line: 4",
    "Email: counter <counter@counters-MacBook-Air.local>",
    "Timestamp: 2022-06-16 10:17:40 -0700 PDT",
])

URI_FINDING = "\n".join([
    "Detector: URI",
    UNVERIFIED,
    "Secret: https://admin:admin@the-internet.herokuapp.com",
    "Repository: https://github.com/trufflesecurity/test_keys",
    "Commit: 77b2a3e56973785a52ba4ae4b8dac61d4bac016f",
    "File: keys",
    "Line: 3",
    "Email: counter <counter@counters-MacBook-Air.local>",
    "Timestamp: 2022-06-16 10:27:56 -0700 PDT",
])


class FakePopen:
    """Stand-in for subprocess.Popen that records each command line."""

    def __init__(self, stdout=b'', stderr=b'', returncode=0, timeout=False, oserror=None):
        self.calls = []
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.timeout = timeout
        self.oserror = oserror
        self.proc = None

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.oserror:
            raise self.oserror
        proc = mock.Mock()
        if self.timeout:
            proc.communicate.side_effect = [TimeoutExpired(args, 600), (self.stdout, self.stderr)]
        else:
            proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleToolTrufflehog(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_trufflehog()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_trufflehog()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_trufflehog()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_trufflehog()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_trufflehog()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example value'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        self.tooldir = tempfile.mkdtemp()
        self.exe = os.path.join(self.tooldir, 'trufflehog')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for trufflehog\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_trufflehog, self.default_options,
                             opts={'trufflehog_path': self.exe, **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def run_events(self, fake, events, **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_trufflehog.Popen', fake):
            for event_type, data in events:
                h.run(event_type, data)
            return h

    def run_tool(self, fake, data, event_type='SOCIAL_MEDIA', **opts):
        return self.run_events(fake, [(event_type, data)], **opts)

    def test_handleEvent_repository_link_is_scanned_with_git_source(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_trufflehog/git_scan_stdout.jsonl').read_bytes())
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>')

        # The AWS key found in two commits is reported once.
        self.assertEqual([AWS_FINDING, URI_FINDING], h.data('PASSWORD_COMPROMISED'))
        self.assertEqual({'PASSWORD_COMPROMISED'}, h.types())
        for evt in h.emitted():
            self.assertEqual('SOCIAL_MEDIA', evt.sourceEvent.eventType)

        args, kwargs = fake.calls[0]
        self.assertEqual([self.exe, 'git', 'https://github.com/trufflesecurity/test_keys',
                          '--json', '--no-update', '--no-verification'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_account_link_is_scanned_with_github_source(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_trufflehog/github_org_stdout.jsonl').read_bytes())
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity</SFURL>')

        self.assertEqual(["\n".join([
            "Detector: AWS",
            UNVERIFIED,
            "Secret: AKIAYVP4CIPPERUVIFXG",
            "Repository: https://github.com/trufflesecurity/test_keys.git",
            "Link: https://github.com/trufflesecurity/test_keys/blob/fbc14303ffbf8fb1c2c1914e8dda7d0121633aca/keys#L4",
            "Commit: fbc14303ffbf8fb1c2c1914e8dda7d0121633aca",
            "File: keys",
            "Line: 4",
            "Email: counter <counter@counters-MacBook-Air.local>",
            "Timestamp: 2022-06-16 17:17:40 +0000",
        ])], h.data('PASSWORD_COMPROMISED'))
        self.assertEqual([self.exe, 'github', '--org=trufflesecurity', '--json', '--no-update', '--no-verification'],
                         fake.calls[0][0])

    def test_verification_cannot_be_switched_on(self):
        module = sfp_tool_trufflehog()
        self.assertEqual({'trufflehog_path', 'allrepos'}, set(module.opts))
        self.assertNotIn('verify', module.optdescs)
        self.assertNotIn('verified_only', module.optdescs)
        self.assertIn('--no-verification', module.meta['toolDetails']['description'])

        # A scan configuration saved before the options were removed still
        # gets --no-verification and never --results=verified.
        for stale in [{'verify': True}, {'verify': True, 'verified_only': True}, {'verified_only': True}]:
            fake = FakePopen()
            self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>', **stale)
            self.assertEqual(['--json', '--no-update', '--no-verification'], fake.calls[0][0][3:], stale)

            fake = FakePopen()
            self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity</SFURL>', **stale)
            self.assertEqual([self.exe, 'github', '--org=trufflesecurity', '--json', '--no-update', '--no-verification'],
                             fake.calls[0][0], stale)

    def test_results_are_described_as_unverified(self):
        # Whatever the JSON carries in Verified or VerificationError, nothing
        # was checked on SpiderFoot's behalf, so neither is repeated.
        row = (b'{"SourceMetadata":null,"DetectorName":"Slack","Verified":true,'
               b'"VerificationError":"lookup slack.com: i/o timeout","Raw":"xoxb-0000"}\n')
        fake = FakePopen(stdout=row)
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>')

        self.assertEqual(["\n".join(["Detector: Slack", UNVERIFIED, "Secret: xoxb-0000"])],
                         h.data('PASSWORD_COMPROMISED'))
        for text in h.data('PASSWORD_COMPROMISED'):
            self.assertNotIn('Verified: True', text)
            self.assertNotIn('Verification error', text)

    def test_handleEvent_public_code_repo_needs_allrepos(self):
        repo = "Name: test_keys\nURL: https://github.com/trufflesecurity/test_keys\nDescription: Test keys"

        fake = FakePopen()
        self.run_tool(fake, repo, event_type='PUBLIC_CODE_REPO')
        self.assertEqual([], fake.calls)

        fake = FakePopen(stdout=fixture_path('sfp_tool_trufflehog/git_scan_stdout.jsonl').read_bytes())
        h = self.run_tool(fake, repo, event_type='PUBLIC_CODE_REPO', allrepos=True)
        self.assertEqual('https://github.com/trufflesecurity/test_keys', fake.calls[0][0][2])
        self.assertEqual(2, len(h.data('PASSWORD_COMPROMISED')))
        self.assertEqual('PUBLIC_CODE_REPO', h.emitted()[0].sourceEvent.eventType)

    def test_handleEvent_url_forms(self):
        cases = [
            ('Github: <SFURL>https://github.com/trufflesecurity/test_keys.git</SFURL>',
             ['git', 'https://github.com/trufflesecurity/test_keys']),
            ('Github: <SFURL>https://www.github.com/trufflesecurity/trufflehog/tree/main/pkg</SFURL>',
             ['git', 'https://github.com/trufflesecurity/trufflehog']),
            ('Github: <SFURL>https://github.com/orgs/trufflesecurity/people</SFURL>',
             ['github', '--org=trufflesecurity']),
            ('Gitlab: <SFURL>https://gitlab.com/gitlab-org/gitlab-runner</SFURL>',
             ['git', 'https://gitlab.com/gitlab-org/gitlab-runner']),
            ('Bitbucket: <SFURL>https://bitbucket.org/atlassian/python-bitbucket</SFURL>',
             ['git', 'https://bitbucket.org/atlassian/python-bitbucket']),
        ]
        for data, source in cases:
            fake = FakePopen()
            self.run_tool(fake, data)
            self.assertEqual([self.exe] + source, fake.calls[0][0][:len(source) + 1], data)

    def test_handleEvent_links_trufflehog_cannot_scan_are_skipped(self):
        for data in [
            'Twitter: <SFURL>https://twitter.com/spiderfoot</SFURL>',
            'Gitlab: <SFURL>https://gitlab.com/gitlab-org</SFURL>',
            'Bitbucket: <SFURL>https://bitbucket.org/atlassian</SFURL>',
            'Github: <SFURL>https://github.com/sponsors/trufflesecurity</SFURL>',
            'Github: <SFURL>https://github.com/features/actions</SFURL>',
            'Github: <SFURL>https://github.com/security</SFURL>',
            'Gitlab: <SFURL>https://gitlab.com/explore/projects</SFURL>',
            'Gitlab: <SFURL>https://gitlab.com/-/snippets</SFURL>',
            'Bitbucket: <SFURL>https://bitbucket.org/product/features</SFURL>',
            'Codeberg: <SFURL>https://codeberg.org/explore/repos</SFURL>',
            'Github: no link here',
        ]:
            fake = FakePopen()
            h = self.run_tool(fake, data)
            self.assertEqual([], fake.calls, data)
            self.assertFalse(h.module.errorState)

    def test_handleEvent_each_repository_is_scanned_once(self):
        fake = FakePopen()
        self.run_events(fake, [
            ('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/trufflesecurity</SFURL>'),
            ('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/TruffleSecurity</SFURL>'),
            # Already covered by the account scan above.
            ('PUBLIC_CODE_REPO', 'Name: test_keys\nURL: https://github.com/trufflesecurity/test_keys\nDescription: '),
            ('SOCIAL_MEDIA', 'Github: <SFURL>https://github.com/spiderfoot/spiderfoot</SFURL>'),
            ('PUBLIC_CODE_REPO', 'Name: spiderfoot\nURL: https://github.com/spiderfoot/spiderfoot\nDescription: '),
        ], allrepos=True)

        self.assertEqual([['github', '--org=trufflesecurity'], ['git', 'https://github.com/spiderfoot/spiderfoot']],
                         [c[0][1:3] for c in fake.calls])

    def test_handleEvent_clone_failure_emits_nothing(self):
        fake = FakePopen(stderr=fixture_path('sfp_tool_trufflehog/clone_failed_stderr.txt').read_bytes(), returncode=1)
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/example/does-not-exist</SFURL>')

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_unparseable_lines_are_skipped(self):
        lines = fixture_path('sfp_tool_trufflehog/git_scan_stdout.jsonl').read_bytes().split(b'\n')
        stdout = b'\n'.join([b'not json', lines[0][:80], b'{"SourceMetadata": null}', b'[1, 2]', lines[1], b''])
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>')

        self.assertEqual([URI_FINDING], h.data('PASSWORD_COMPROMISED'))

    def test_handleEvent_result_without_metadata(self):
        fake = FakePopen(stdout=b'{"SourceMetadata":null,"DetectorName":"Github","Verified":false,"Raw":"ghp_0000000000000000000000000000000000"}\n')
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>')

        self.assertEqual([f"Detector: Github\n{UNVERIFIED}\nSecret: ghp_0000000000000000000000000000000000"],
                         h.data('PASSWORD_COMPROMISED'))

    def test_handleEvent_timeout_keeps_results_found_so_far(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_trufflehog/github_org_stdout.jsonl').read_bytes(),
                         returncode=-9, timeout=True)
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity</SFURL>')

        fake.proc.kill.assert_called_once_with()
        self.assertEqual(1, len(h.data('PASSWORD_COMPROMISED')))
        self.assertFalse(h.module.errorState)

    def test_handleEvent_unrunnable_tool_sets_errorState(self):
        fake = FakePopen(oserror=OSError(8, 'Exec format error'))
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>')

        self.assertEqual([], h.emitted())
        self.assertTrue(h.module.errorState)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakePopen()
        h = self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>',
                          trufflehog_path=self.tooldir + '/bin/')

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_directory_path_appends_binary_name(self):
        fake = FakePopen()
        self.run_tool(fake, 'Github: <SFURL>https://github.com/trufflesecurity/test_keys</SFURL>',
                      trufflehog_path=self.tooldir + '/')

        self.assertEqual(self.exe, fake.calls[0][0][0])
