# Fixtures (test/unit/modules/fixtures/sfp_tool_cmseek/), written 2026-11-29 from
# CMSeeK master (78f6782e, 2026-11-16); the tool is not installed here, so the
# files follow its source rather than a captured run:
#   wordpress_cms.json       - Result/<site>/cms.json after a WordPress deep scan:
#                              keys from deepscans/wp/init.py (version in wp_version),
#                              layout from basic.handle_quit() (sort_keys, indent 4)
#   drupal_cms.json          - version detection path of cmseekdb/core.py (cms_version)
#   unknown_version_cms.json - CMS found, no version (no *_version key)
#   detected_stdout.txt      - start of the result.cms() banner
#   detection_failed_stdout.txt / connect_failed_stdout.txt
#                            - basic.error() lines from core.main_proc()
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


from modules.sfp_tool_cmseek import sfp_tool_cmseek
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.modules.harness import ModuleHarness, fixture_path, fixture_text


class FakeCmseek:
    """Stand-in for Popen: optionally writes cms.json like CMSeeK, then exits."""

    def __init__(self, calls, stdout=b'', returncode=0, report=None, resultdir=None):
        self.calls = calls
        self.stdout = stdout
        self.code = returncode
        self.report = report
        self.resultdir = resultdir

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.report is not None:
            site = os.path.join(self.resultdir, args[-1])
            os.makedirs(site, exist_ok=True)
            with open(os.path.join(site, 'cms.json'), 'w', encoding='utf-8') as f:
                f.write(self.report)
        proc = mock.Mock()
        proc.communicate.return_value = (self.stdout, b'')
        proc.returncode = self.code
        return proc


class TestModuleToolCmseek(unittest.TestCase):

    def test_opts(self):
        module = sfp_tool_cmseek()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_cmseek()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_tool_cmseek()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_tool_cmseek()
        self.assertIsInstance(module.producedEvents(), list)

    def test_handleEvent_no_tool_path_configured_should_set_errorState(self):
        sf = SpiderFoot(self.default_options)

        module = sfp_tool_cmseek()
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
        self.resultdir = os.path.join(self.tooldir, 'Result')
        with open(os.path.join(self.tooldir, 'cmseek.py'), 'w') as f:
            f.write('# stand-in for CMSeeK\n')

    def tearDown(self):
        shutil.rmtree(self.tooldir, ignore_errors=True)

    def harness(self, **opts):
        return ModuleHarness(sfp_tool_cmseek, self.default_options,
                             opts={'cmseekpath': self.tooldir, **opts},
                             target_value='example.com', target_type='INTERNET_NAME')

    def run_tool(self, fake, host='www.example.com', **opts):
        with self.harness(**opts) as h, mock.patch('modules.sfp_tool_cmseek.Popen', fake):
            h.run('INTERNET_NAME', host)
            return h

    def test_handleEvent_wordpress_deep_scan_reports_wp_version(self):
        calls = []
        fake = FakeCmseek(calls, stdout=fixture_path('sfp_tool_cmseek/detected_stdout.txt').read_bytes(),
                          report=fixture_text('sfp_tool_cmseek/wordpress_cms.json'), resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual(['WordPress 6.8.3'], h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual({'WEBSERVER_TECHNOLOGY'}, h.types())
        self.assertEqual('INTERNET_NAME', h.emitted()[0].sourceEvent.eventType)
        args, kwargs = calls[0]
        self.assertEqual(['python3', os.path.join(self.tooldir, 'cmseek.py'), '--follow-redirect', '--batch',
                          '-u', 'www.example.com'], args)
        # CMSeeK can call input() at import time; it must never wait on our stdin
        self.assertIs(subprocess.DEVNULL, kwargs['stdin'])
        self.assertFalse(h.module.errorState)

    def test_handleEvent_version_key_follows_detected_cms(self):
        # cms.json is updated in place: keys from an earlier scan of the same
        # site (here a Drupal cms_version and a WordPress wp_version) survive.
        wordpress = json.loads(fixture_text('sfp_tool_cmseek/wordpress_cms.json'))
        drupal = json.loads(fixture_text('sfp_tool_cmseek/drupal_cms.json'))

        stale_drupal = dict(wordpress, cms_version=drupal['cms_version'])
        fake = FakeCmseek([], report=json.dumps(stale_drupal), resultdir=self.resultdir)
        self.assertEqual(['WordPress 6.8.3'], self.run_tool(fake).data('WEBSERVER_TECHNOLOGY'))

        shutil.rmtree(self.resultdir)
        stale_wordpress = {k: v for k, v in drupal.items() if k != 'cms_version'}
        stale_wordpress['wp_version'] = wordpress['wp_version']
        fake = FakeCmseek([], report=json.dumps(stale_wordpress), resultdir=self.resultdir)
        self.assertEqual(['Drupal'], self.run_tool(fake).data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_joomla_deep_scan_reports_joomla_version(self):
        report = {"cms_id": "joom", "cms_name": "joomla", "cms_url": "https://joomla.org",
                  "joomla_version": "5.2.1", "url": "http://www.example.com"}
        fake = FakeCmseek([], report=json.dumps(report), resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual(['joomla 5.2.1'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_timeout_kills_cmseek(self):
        procs = []

        def popen(args, **kwargs):
            proc = mock.Mock()
            proc.communicate.side_effect = [subprocess.TimeoutExpired(args, 300), (b'', b'')]
            procs.append(proc)
            return proc

        h = self.run_tool(popen)

        self.assertEqual(1, procs[0].kill.call_count)
        self.assertEqual(300, procs[0].communicate.call_args_list[0].kwargs['timeout'])
        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_version_detection_reports_cms_version(self):
        fake = FakeCmseek([], report=fixture_text('sfp_tool_cmseek/drupal_cms.json'), resultdir=self.resultdir)
        h = self.run_tool(fake, pythonpath='/usr/bin/python3.12')

        self.assertEqual(['Drupal 10.3'], h.data('WEBSERVER_TECHNOLOGY'))
        self.assertEqual('/usr/bin/python3.12', fake.calls[0][0][0])

    def test_handleEvent_cms_without_version(self):
        fake = FakeCmseek([], report=fixture_text('sfp_tool_cmseek/unknown_version_cms.json'), resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual(['Hugo'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_path_to_cmseek_py(self):
        fake = FakeCmseek([], report=fixture_text('sfp_tool_cmseek/drupal_cms.json'), resultdir=self.resultdir)
        h = self.run_tool(fake, cmseekpath=os.path.join(self.tooldir, 'cmseek.py'))

        self.assertEqual(['Drupal 10.3'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_detection_failed_ignores_stale_report(self):
        # A cms.json from an earlier scan of the same site is still on disk.
        site = os.path.join(self.resultdir, 'www.example.com')
        os.makedirs(site)
        shutil.copy(fixture_path('sfp_tool_cmseek/wordpress_cms.json'), os.path.join(site, 'cms.json'))
        fake = FakeCmseek([], stdout=fixture_path('sfp_tool_cmseek/detection_failed_stdout.txt').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertEqual(1, len(fake.calls))

    def test_handleEvent_unreachable_site_ignores_stale_report(self):
        site = os.path.join(self.resultdir, 'www.example.com')
        os.makedirs(site)
        shutil.copy(fixture_path('sfp_tool_cmseek/wordpress_cms.json'), os.path.join(site, 'cms.json'))
        fake = FakeCmseek([], stdout=fixture_path('sfp_tool_cmseek/connect_failed_stdout.txt').read_bytes())
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_nonzero_exit_emits_nothing(self):
        fake = FakeCmseek([], returncode=1, report=fixture_text('sfp_tool_cmseek/wordpress_cms.json'),
                          resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())
        self.assertFalse(h.module.errorState)

    def test_handleEvent_malformed_report_emits_nothing(self):
        fake = FakeCmseek([], report='{"cms_name": "WordPress", ', resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_empty_cms_name_emits_nothing(self):
        fake = FakeCmseek([], report='{"url": "http://www.example.com", "cms_id": "", "cms_name": ""}',
                          resultdir=self.resultdir)
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_missing_report_emits_nothing(self):
        fake = FakeCmseek([])
        h = self.run_tool(fake)

        self.assertEqual([], h.emitted())

    def test_handleEvent_scans_each_host_once(self):
        fake = FakeCmseek([], report=fixture_text('sfp_tool_cmseek/drupal_cms.json'), resultdir=self.resultdir)
        with self.harness() as h, mock.patch('modules.sfp_tool_cmseek.Popen', fake):
            h.run('INTERNET_NAME', 'www.example.com')
            h.run('INTERNET_NAME', 'www.example.com')

            self.assertEqual(1, len(fake.calls))
            self.assertEqual(['Drupal 10.3'], h.data('WEBSERVER_TECHNOLOGY'))

    def test_handleEvent_invalid_input_is_not_run(self):
        fake = FakeCmseek([])
        h = self.run_tool(fake, host='-oProxyCommand=id')

        self.assertEqual([], fake.calls)
        self.assertEqual([], h.emitted())

    def test_handleEvent_missing_tool_sets_errorState(self):
        fake = FakeCmseek([])
        h = self.run_tool(fake, cmseekpath=os.path.join(self.tooldir, 'nowhere'))

        self.assertTrue(h.module.errorState)
        self.assertEqual([], fake.calls)

    def test_handleEvent_missing_interpreter_sets_errorState(self):
        def popen(args, **kwargs):
            raise FileNotFoundError(2, 'No such file or directory', args[0])

        h = self.run_tool(popen, pythonpath='/nonexistent/python3')

        self.assertTrue(h.module.errorState)
        self.assertEqual([], h.emitted())
