# Fixtures (test/unit/modules/fixtures/sfp_grep_app/), captured 2026-11-29 from https://mcp.grep.app
# (JSON-RPC tools/call of searchGitHub, text/event-stream replies):
#   search_spiderfoot.net.sse  query "spiderfoot.net", trimmed to 5 of its 10 result blocks
#   search_no_results.sse      a query with no matches
#   tool_error.sse             the -32602 error for a call without the required query argument
import json
import unittest
from unittest import mock

from modules.sfp_grep_app import sfp_grep_app
from sflib import SpiderFoot
from test.unit.modules.harness import ModuleHarness, fixture_text


class TestModuleGrepApp(unittest.TestCase):

    def test_opts(self):
        module = sfp_grep_app()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_grep_app()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_grep_app()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_grep_app()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        patcher = mock.patch('modules.sfp_grep_app.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, **opts):
        return ModuleHarness(sfp_grep_app, self.default_options,
                             opts=dict(self.default_options, _internettlds=['com', 'net', 'org'], **opts),
                             target_value='spiderfoot.net', target_type='INTERNET_NAME')

    def test_links_and_emails_are_extracted_from_snippets(self):
        with self.harness() as h:
            h.route(r'^https://mcp\.grep\.app$', text=fixture_text('sfp_grep_app/search_spiderfoot.net.sse'),
                    headers={'Content-Type': 'text/event-stream'}, method='POST')
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(['RAW_RIR_DATA', 'RAW_RIR_DATA', 'EMAILADDR_GENERIC', 'RAW_RIR_DATA',
                              'LINKED_URL_INTERNAL', 'RAW_RIR_DATA', 'EMAILADDR', 'RAW_RIR_DATA',
                              'LINKED_URL_INTERNAL'], [e.eventType for e in events])
            self.assertEqual(['noreply@spiderfoot.net'], h.data('EMAILADDR_GENERIC'))
            self.assertEqual(['firstname.lastname@spiderfoot.net'], h.data('EMAILADDR'))
            self.assertEqual(['https://spiderfoot.net/', 'https://spiderfoot.net/example.zip'], h.data('LINKED_URL_INTERNAL'))
            self.assertTrue(h.data('RAW_RIR_DATA')[0].startswith('Repository: smicallef/spiderfoot\nPath: test/unit/test_spiderfoot.py\n'))
            # The input domain itself is not re-announced.
            self.assertEqual([], h.data('INTERNET_NAME') + h.data('DOMAIN_NAME'))

            request = h.requests[0]
            self.assertEqual('POST', request['method'])
            self.assertEqual({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                              'params': {'name': 'searchGitHub', 'arguments': {'query': 'spiderfoot.net'}}},
                             json.loads(request['postData']))
            self.assertIn('text/event-stream', request['headers']['Accept'])

    def test_new_hosts_are_resolved(self):
        hit = ("Repository: example/site\nPath: README.md\nURL: https://github.com/example/site/blob/main/README.md\n"
               "License: MIT\n\nSnippets:\n--- Snippet 1 (Line 3) ---\n"
               "See https://docs.spiderfoot.net/install and https://old.spiderfoot.net/x or https://example.org/y\n")
        reply = {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': hit}], 'isError': False}}
        with self.harness() as h:
            h.route(r'mcp\.grep\.app', json=reply)
            h.dns_answer('A', 'docs.spiderfoot.net', ['1.2.3.4'])
            h.run('DOMAIN_NAME', 'spiderfoot.net')

            self.assertEqual(['https://docs.spiderfoot.net/install', 'https://old.spiderfoot.net/x'], h.data('LINKED_URL_INTERNAL'))
            self.assertEqual(['docs.spiderfoot.net'], h.data('INTERNET_NAME'))
            self.assertEqual(['old.spiderfoot.net'], h.data('INTERNET_NAME_UNRESOLVED'))
            self.assertEqual([], h.data('DOMAIN_NAME'))

    def test_no_results_emits_nothing(self):
        with self.harness() as h:
            h.route(r'mcp\.grep\.app', text=fixture_text('sfp_grep_app/search_no_results.sse'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'qzxvkjwplm-nonexistent-sf-9931.example'))

    def test_rpc_error_emits_nothing(self):
        with self.harness() as h:
            h.route(r'mcp\.grep\.app', text=fixture_text('sfp_grep_app/tool_error.sse'))
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertFalse(h.module.errorState)

    def test_rate_limit_sets_errorState(self):
        with self.harness() as h:
            h.route(r'mcp\.grep\.app', text='<title>Vercel Security Checkpoint</title>', code=429)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertTrue(h.module.errorState)
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.org'))
            self.assertEqual(1, len(h.requests))

    def test_malformed_reply_emits_nothing(self):
        with self.harness() as h:
            h.route(r'mcp\.grep\.app', text='event: message\ndata: {"result": ')
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))

    def test_own_domain_events_are_ignored(self):
        with self.harness() as h:
            h.module.handleEvent(h.event('DOMAIN_NAME', 'docs.spiderfoot.net', module='sfp_grep_app'))
            self.assertEqual([], h.requests)
