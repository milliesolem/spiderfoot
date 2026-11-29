# Fixtures (test/unit/modules/fixtures/sfp_tool_whatweb/), written 2026-11-29 from
# WhatWeb 0.6.4 (urbanadventurer/WhatWeb master, released 2026-04-03). Ruby is not
# installed here, so the files follow the source rather than a captured run:
#   wordpress_site.json  - `--log-json` output as LoggingJSON (lib/logging/json.rb) writes
#                          it: "[" on open, one JSON.generate({target, http_status,
#                          request_config, plugins}) per target, "]" on close. Plugin
#                          names are those of plugins/*.rb (HTTPServer, X-Powered-By,
#                          MetaGenerator, JQuery, nginx...), fields in json.rb's order
#   redirect.json        - a 301 seen with --follow-redirect=never (CloudFlare plugin)
#   unreachable.json     - nothing logged: the target could not be opened
#   unreachable_stderr.txt, bad_aggression_stderr.txt
#                        - messages error() (lib/messages.rb) writes to STDERR
import json
import os
import shutil
import tempfile
import unittest
from subprocess import DEVNULL, TimeoutExpired
from unittest import mock


from modules.sfp_tool_whatweb import sfp_tool_whatweb
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path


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
            proc.communicate.side_effect = [TimeoutExpired(args, 300), (b'', b'')]
        else:
            proc.communicate.return_value = (self.stdout, self.stderr)
        proc.returncode = self.returncode
        self.proc = proc
        return proc


class TestModuleToolWhatweb(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_whatweb()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_tool_whatweb()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_whatweb()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_whatweb()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_whatweb()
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
        self.exe = os.path.join(self.tooldir, 'whatweb')
        with open(self.exe, 'w') as f:
            f.write('# stand-in for WhatWeb\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def run_tool(self, fake, host='www.example.com', **opts):
        opts = {'whatweb_path': self.exe, **opts}
        with ModuleHarness(sfp_tool_whatweb, self.default_options, opts=opts,
                           target_value='example.com', target_type='INTERNET_NAME') as h, \
                mock.patch('modules.sfp_tool_whatweb.Popen', fake):
            h.run('INTERNET_NAME', host)
            return h

    def test_handleEvent_wordpress_site(self):
        stdout = fixture_path('sfp_tool_whatweb/wordpress_site.json').read_bytes()
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake)

        self.assertEqual([
            ('WEBSERVER_BANNER', 'nginx/1.24.0 (Ubuntu)'),
            ('WEBSERVER_TECHNOLOGY', 'PHP/8.3.6'),
            ('WEBSERVER_TECHNOLOGY', 'JQuery'),
            ('WEBSERVER_TECHNOLOGY', 'PHP'),
            ('WEBSERVER_TECHNOLOGY', 'WordPress'),
            ('WEBSERVER_TECHNOLOGY', 'nginx'),
            ('RAW_RIR_DATA', json.dumps(json.loads(stdout))),
        ], [(e.eventType, e.data) for e in h.emitted()])
        for evt in h.emitted():
            self.assertEqual('INTERNET_NAME', evt.sourceEvent.eventType)

        args, kwargs = fake.calls[0]
        self.assertEqual(['ruby', self.exe, '--quiet', '--aggression=1', '--log-json=/dev/stdout',
                          '--user-agent=Mozilla/5.0', '--follow-redirect=never', 'www.example.com'], args)
        self.assertIs(DEVNULL, kwargs['stdin'])
        # Popen() takes no timeout; the old module passed one and never ran WhatWeb.
        self.assertNotIn('timeout', kwargs)
        self.assertEqual(300, fake.proc.communicate.call_args.kwargs['timeout'])
        self.assertFalse(h.module.errorState)
        self.assertEqual([], h.requests)

    def test_handleEvent_redirect_reports_banner(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_whatweb/redirect.json').read_bytes())
        h = self.run_tool(fake, host='example.com')

        self.assertEqual(['cloudflare'], h.data('WEBSERVER_BANNER'))
        self.assertEqual(['CloudFlare'], h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_aggression_levels_whatweb_accepts(self):
        for level, expected in [(1, 1), (2, 1), ('3', 3), (4, 4), (9, 4), (0, 1), ('heavy', 1)]:
            fake = FakePopen(stdout=fixture_path('sfp_tool_whatweb/unreachable.json').read_bytes())
            self.run_tool(fake, aggression=level)
            self.assertIn(f'--aggression={expected}', fake.calls[0][0], level)

    def test_handleEvent_unreachable_target_emits_nothing(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_whatweb/unreachable.json').read_bytes(),
                         stderr=fixture_path('sfp_tool_whatweb/unreachable_stderr.txt').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_option_error_without_output_emits_nothing(self):
        # WhatWeb exits 0 with nothing on stdout when it rejects an option.
        fake = FakePopen(stderr=fixture_path('sfp_tool_whatweb/bad_aggression_stderr.txt').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_non_zero_exit_emits_nothing(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_whatweb/wordpress_site.json').read_bytes(),
                         stderr=b"/usr/bin/whatweb:31:in `require': cannot load such file -- addressable (LoadError)\n",
                         returncode=1)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_malformed_output_emits_nothing(self):
        for stdout in [b'[\n{"target":"http://www.example.com","plugins":{"nginx"', b'{"plugins": {"nginx": {}}}',
                       b'[\n{"target":"http://www.example.com","http_status":200,"plugins":["nginx"]}\n]\n',
                       b'[\n{"target":"http://www.example.com","http_status":200,"plugins":{}},\n"x"\n]\n']:
            fake = FakePopen(stdout=stdout)
            h = self.run_tool(fake)
            self.assertEqual([], h.emitted(), stdout)

    def test_handleEvent_timeout_kills_tool(self):
        fake = FakePopen(timeout=True)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        fake.proc.kill.assert_called_once_with()

    def test_handleEvent_unrunnable_ruby_sets_errorState(self):
        fake = FakePopen(oserror=FileNotFoundError(2, "No such file or directory: 'ruby'"))
        h = self.run_tool(fake)

        self.assertTrue(h.module.errorState)

    def test_handleEvent_missing_executable_sets_errorState(self):
        fake = FakePopen()
        h = self.run_tool(fake, whatweb_path=self.tooldir + '/bin/')

        self.assertEqual([], fake.calls)
        self.assertTrue(h.module.errorState)

    def test_handleEvent_directory_path_and_ruby_path(self):
        fake = FakePopen(stdout=fixture_path('sfp_tool_whatweb/unreachable.json').read_bytes())
        self.run_tool(fake, whatweb_path=self.tooldir + '/', ruby_path='/usr/local/bin/ruby3.3')

        self.assertEqual(['/usr/local/bin/ruby3.3', self.exe], fake.calls[0][0][:2])

    def test_handleEvent_unsafe_hostname_is_not_passed_to_tool(self):
        fake = FakePopen()
        self.run_tool(fake, host='--input-file=/etc/passwd')

        self.assertEqual([], fake.calls)

    def test_handleEvent_header_and_page_plugins_are_not_technologies(self):
        stdout = (b'[\n{"target":"https://www.example.com","http_status":200,"request_config":{},"plugins":{'
                  b'"Content-Security-Policy":{"string":["default-src \'self\'"]},"Modern-Security-Headers":{},'
                  b'"WWW-Authenticate":{"module":["Basic"],"string":["Restricted"]},"X-Host":{"string":["web01"]},'
                  b'"Meta-Geo":{"string":["TR-34"]},"MetaPoweredBy":{"string":["Drupal"]},"Object":{},'
                  b'"Index-Of":{},"robots_txt":{},"Drupal":{"version":["10"]},'
                  b'"X-Powered-By":{"string":["Drupal"]},"HTTPServer":{"string":["Apache","Apache"]}}}\n]\n')
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake)

        self.assertEqual(['Apache'], h.data('WEBSERVER_BANNER'))
        # X-Powered-By "Drupal" and the Drupal plugin give one event.
        self.assertEqual(['Drupal'], h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual(1, len(h.data('RAW_RIR_DATA')))

    def test_handleEvent_only_ignored_plugins_emits_nothing(self):
        stdout = (b'[\n{"target":"https://www.example.com","http_status":200,"request_config":{},"plugins":{'
                  b'"Country":{"string":["TURKEY"],"module":["TR"]},"IP":{"string":["192.0.2.10"]},'
                  b'"Title":{"string":["Anasayfa"]},"HTML5":{}}}\n]\n')
        fake = FakePopen(stdout=stdout)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
