import json
import re
import socket
import unittest
from unittest import mock

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename
import responses

from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootPlugin
from test.unit.modules import harness
from test.unit.modules.harness import (ModuleHarness, NetworkBlocked, dns_reply, fixture_json, fixture_path,
                                       fixture_text, response)

LIST_URL = 'https://lists.example.com/list.json'
NS1, NS2 = '192.0.2.1', '192.0.2.2'


class sfp_harness_probe(SpiderFootPlugin):
    meta = {'name': 'Harness probe', 'summary': 'test double'}
    opts = {'api_key': ''}
    optdescs = {'api_key': 'key'}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['IP_ADDRESS', 'RAW_RIR_DATA']

    def handleEvent(self, event):
        res = self.sf.fetchUrl(f"https://api.example.com/{event.data}?key={self.opts['api_key']}")
        if res['code'] != '200':
            return
        self.notifyListeners(SpiderFootEvent('RAW_RIR_DATA', res['content'], self.__name__, event))
        for ip in self.sf.resolveHost(event.data):
            self.notifyListeners(SpiderFootEvent('IP_ADDRESS', ip, self.__name__, event))


class sfp_harness_setup_probe(SpiderFootPlugin):
    """Loads a list (from the cache, or fetched) and resolves a host in setup()."""

    meta = {'name': 'Setup probe', 'summary': 'test double'}
    opts = {'listed': ['default'], 'resolve': ''}
    optdescs = {'listed': 'extra entries', 'resolve': 'host to resolve in setup()'}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        self.addresses = []
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]
        content = self.sf.cacheGet('probe_list', 24)
        if content is None:
            res = self.sf.fetchUrl(LIST_URL)
            if res['code'] != '200':
                self.errorState = True
                return
            content = res['content']
            self.sf.cachePut('probe_list', content)
        self.list = json.loads(content)
        self.opts['listed'].extend(self.list)
        if self.opts['resolve']:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [NS1]
            self.addresses = [str(r) for r in res.resolve(self.opts['resolve'], 'A')]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['RAW_RIR_DATA']

    def handleEvent(self, event):
        if not self.errorState and event.data in self.list:
            self.notifyListeners(SpiderFootEvent('RAW_RIR_DATA', event.data, self.__name__, event))


class sfp_harness_dns_probe(SpiderFootPlugin):
    """Asks its own nameservers through dnspython, as the DNS filter modules do."""

    meta = {'name': 'DNS probe', 'summary': 'test double'}
    opts = {}
    optdescs = {}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc

    def watchedEvents(self):
        return ['INTERNET_NAME']

    def producedEvents(self):
        return ['IP_ADDRESS', 'INTERNET_NAME_UNRESOLVED']

    def handleEvent(self, event):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [NS1, NS2]
        try:
            addrs = self.sf.normalizeDNS(res.resolve(event.data, 'A'))
        except dns.resolver.NXDOMAIN:
            self.notifyListeners(SpiderFootEvent('INTERNET_NAME_UNRESOLVED', event.data, self.__name__, event))
            return
        except Exception:
            return
        for addr in addrs:
            self.notifyListeners(SpiderFootEvent('IP_ADDRESS', addr, self.__name__, event))


class sfp_harness_emit_probe(SpiderFootPlugin):
    """Emits two events, optionally after failing, or emits something that is not an event."""

    meta = {'name': 'Emit probe', 'summary': 'test double'}
    opts = {'fail': False, 'bad': False}
    optdescs = {'fail': 'set errorState before emitting', 'bad': 'emit a plain string'}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['RAW_RIR_DATA', 'IP_ADDRESS']

    def handleEvent(self, event):
        if self.opts['bad']:
            self.notifyListeners('192.0.2.1')
            return
        if self.opts['fail']:
            self.errorState = True
        self.notifyListeners(SpiderFootEvent('RAW_RIR_DATA', 'page 1', self.__name__, event))
        self.notifyListeners(SpiderFootEvent('IP_ADDRESS', '192.0.2.1', self.__name__, event))


class sfp_harness_broken_probe(SpiderFootPlugin):
    """Its setup() raises, as a module with a bug in setup() would."""

    meta = {'name': 'Broken probe', 'summary': 'test double'}
    opts = {}
    optdescs = {}

    def setup(self, sfc, userOpts=dict()):
        raise ValueError('broken setup')

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return []

    def handleEvent(self, event):
        return


class TestModuleHarness(unittest.TestCase):

    def test_routed_fetch_and_dns_produce_events(self):
        with ModuleHarness(sfp_harness_probe, self.default_options, opts={'api_key': 'k'}) as h:
            h.route(r'api\.example\.com/spiderfoot\.net', json={'ok': True})
            h.dns_answer('A', 'spiderfoot.net', ['1.2.3.4'])
            events = h.run('DOMAIN_NAME', 'spiderfoot.net')
            self.assertEqual(['RAW_RIR_DATA', 'IP_ADDRESS'], [e.eventType for e in events])
            self.assertEqual(['1.2.3.4'], h.data('IP_ADDRESS'))
            self.assertEqual('{"ok": true}', h.data('RAW_RIR_DATA')[0])
            self.assertIn('key=k', h.urls()[0])
            self.assertEqual([], h.unmatched)

    def test_unrouted_fetch_is_recorded_and_fails_quietly(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            self.assertEqual([], h.run('DOMAIN_NAME', 'spiderfoot.net'))
            self.assertEqual(['https://api.example.com/spiderfoot.net?key='], h.unmatched)
            res = h.sf.fetchUrl('https://elsewhere.example.com/')
            self.assertIsNone(res['code'])
            self.assertIsNone(res['content'])
            self.assertEqual('https://elsewhere.example.com/', res['realurl'])

    def test_strict_harness_raises_on_unrouted_fetch(self):
        with ModuleHarness(sfp_harness_probe, self.default_options, strict=True) as h:
            with self.assertRaisesRegex(AssertionError, 'unexpected fetch: POST https://x.example.com/'):
                h.sf.fetchUrl('https://x.example.com/', postData='a=1')
            self.assertEqual(['https://x.example.com/'], h.unmatched)

    def test_route_method_filter_and_request_log(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'example\.com', text='posted', method='POST')
            h.route(r'example\.com', text='head', method='HEAD')
            h.route(r'example\.com', text='got')
            self.assertEqual('posted', h.sf.fetchUrl('https://example.com/', postData='q=1')['content'])
            self.assertEqual('head', h.sf.fetchUrl('https://example.com/', headOnly=True)['content'])
            self.assertEqual('got', h.sf.fetchUrl('https://example.com/', timeout=5)['content'])
            self.assertEqual(['POST', 'HEAD', 'GET'], [r['method'] for r in h.requests])
            self.assertEqual('q=1', h.requests[0]['postData'])
            self.assertEqual(5, h.requests[2]['timeout'])

    def test_routes_are_tried_in_order(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'example\.com/special', text='special')
            h.route(r'example\.com', text='general')
            self.assertEqual('special', h.sf.fetchUrl('https://example.com/special')['content'])
            self.assertEqual('general', h.sf.fetchUrl('https://example.com/other')['content'])

    def test_route_builds_response_with_code_headers_and_realurl(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'/moved', code=301, headers={'Location': 'https://b.example.com/'},
                    realurl='https://b.example.com/')
            h.route(r'/plain', text='x', code=404)
            moved = h.sf.fetchUrl('https://a.example.com/moved')
            self.assertEqual('301', moved['code'])
            self.assertEqual({'location': 'https://b.example.com/'}, moved['headers'])
            self.assertEqual('https://b.example.com/', moved['realurl'])
            plain = h.sf.fetchUrl('https://a.example.com/plain')
            self.assertEqual(('404', 'x', 'https://a.example.com/plain'),
                             (plain['code'], plain['content'], plain['realurl']))

    def test_route_with_full_response_dict_is_copied(self):
        canned = response(content='body', code=200)
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'example', canned)
            res = h.sf.fetchUrl('https://example.com/')
            res['content'] = 'changed by the module'
            self.assertEqual('body', h.sf.fetchUrl('https://example.com/')['content'])
        self.assertIsNone(canned['realurl'])

    def test_callable_route_and_times(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'example', lambda url, kw: response(content=url), times=1)
            h.run('DOMAIN_NAME', 'a.com')
            h.run('DOMAIN_NAME', 'b.com')
            self.assertEqual(['https://api.example.com/a.com?key='], h.data('RAW_RIR_DATA'))
            self.assertEqual(1, len(h.unmatched))

    def test_dns_answer_backs_sflib_resolvers(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.dns_answer('A', 'a.example.com', ['192.0.2.1'])
            h.dns_answer('AAAA', 'a.example.com', ['2001:db8::1'])
            h.dns_answer('PTR', '192.0.2.1', ['a.example.com'])
            self.assertEqual(['192.0.2.1'], h.sf.resolveHost('a.example.com'))
            self.assertEqual(['2001:db8::1'], h.sf.resolveHost6('a.example.com'))
            self.assertEqual(['a.example.com'], h.sf.resolveIP('192.0.2.1'))
            self.assertEqual([], h.sf.resolveHost('b.example.com'))

    def test_resolvers_take_sflib_options_and_record_them(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.dns_answer('A', '2.0.0.127.key.example.com', ['127.0.0.2'])
            h.dns_answer('AAAA', 'a.example.com', ['2001:db8::1'])
            self.assertEqual(['127.0.0.2'], h.sf.resolveHost('2.0.0.127.key.example.com', quiet=True))
            self.assertEqual(['2001:db8::1'], h.sf.resolveHost6('a.example.com', True))
            self.assertEqual([], h.sf.resolveHost(host='b.example.com'))
            self.assertEqual([], h.sf.resolveIP('192.0.2.1'))
            self.assertEqual([
                {'kind': 'A', 'name': '2.0.0.127.key.example.com', 'quiet': True},
                {'kind': 'AAAA', 'name': 'a.example.com', 'quiet': True},
                {'kind': 'A', 'name': 'b.example.com', 'quiet': False},
                {'kind': 'PTR', 'name': '192.0.2.1'},
            ], h.lookups)

    def test_resolvers_refuse_arguments_sflib_does_not_take(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            with self.assertRaises(TypeError):
                h.sf.resolveHost('a.example.com', verbose=True)
            with self.assertRaises(TypeError):
                h.sf.resolveHost6()
            with self.assertRaises(TypeError):
                h.sf.resolveIP('192.0.2.1', 'extra', 'args')
            self.assertEqual([], h.lookups)

    def test_sflib_resolvers_run_sflibs_code_on_the_answers(self):
        options = dict(self.default_options, _debug=True)
        with ModuleHarness(sfp_harness_probe, options, sflib_resolvers=True) as h:
            h.dns_answer('A', 'a.example.com', ['192.0.2.1', '192.0.2.1', 'not-an-ip'])
            h.dns_answer('AAAA', 'a.example.com', ['2001:db8::1'])
            h.dns_answer('PTR', '192.0.2.1', ['a.example.com.', 'b.example.com'])
            with self.assertLogs('spiderfoot', level='DEBUG') as logs:
                # sflib drops what is not an address and repeats
                self.assertEqual(['192.0.2.1'], h.sf.resolveHost('a.example.com'))
                self.assertEqual(['2001:db8::1'], h.sf.resolveHost6('a.example.com'))
                self.assertEqual(['a.example.com', 'b.example.com'], h.sf.resolveIP('192.0.2.1'))
                self.assertEqual([], h.sf.resolveHost('2.0.0.127.secretkey.zone.example', quiet=True))
                self.assertEqual([], h.sf.resolveIP('192.0.2.9'))
            messages = [r.getMessage() for r in logs.records]
            self.assertTrue(any('Resolved a.example.com to IPv4' in m for m in messages))
            self.assertFalse([m for m in messages if 'secretkey' in m])
            self.assertEqual(5, len(h.lookups))
            self.assertTrue(h.lookups[3]['quiet'])
            # Between lookups the network stays blocked
            with self.assertRaises(NetworkBlocked):
                socket.gethostbyname_ex('a.example.com')
        real = {attr: original for owner, attr, original in harness._REAL if owner is socket}
        self.assertIs(real['gethostbyname_ex'], socket.gethostbyname_ex)

    def test_resolvers_are_used_by_sflib_helpers_built_on_them(self):
        # validateIP() calls self.resolveHost(), so it is answered offline too
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.dns_answer('A', 'a.example.com', ['192.0.2.1'])
            self.assertTrue(h.sf.validateIP('a.example.com', '192.0.2.1'))
            self.assertEqual('A', h.lookups[0]['kind'])
            self.assertEqual('a.example.com', h.lookups[0]['name'])

    def test_cache_get_and_put(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            self.assertIsNone(h.sf.cacheGet('label', 24))
            h.sf.cachePut('label', 'value')
            self.assertEqual('value', h.sf.cacheGet('label', 24))
            self.assertEqual({'label': 'value'}, h.cache)

    def test_events_are_parented_to_root_or_given_source(self):
        with ModuleHarness(sfp_harness_probe, self.default_options, target_value='example.org',
                           target_type='INTERNET_NAME') as h:
            self.assertIs(h.root, h.event('ROOT', 'ignored'))
            self.assertEqual('example.org', h.root.data)
            self.assertEqual('example.org', h.module.getTarget().targetValue)
            child = h.event('DOMAIN_NAME', 'example.org')
            self.assertIs(h.root, child.sourceEvent)
            grandchild = h.event('INTERNET_NAME', 'www.example.org', source=child, module='sfp_other')
            self.assertIs(child, grandchild.sourceEvent)
            self.assertEqual('sfp_other', grandchild.module)

            h.route(r'example', text='raw')
            h.dns_answer('A', 'example.org', ['192.0.2.7'])
            events = h.run('DOMAIN_NAME', 'example.org', source=child)
            self.assertIs(child, events[0].sourceEvent.sourceEvent)

    def test_result_helpers(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'example', text='raw')
            h.dns_answer('A', 'a.com', ['192.0.2.1', '192.0.2.2'])
            h.run('DOMAIN_NAME', 'a.com')
            self.assertEqual(3, len(h.emitted()))
            self.assertEqual(2, len(h.emitted('IP_ADDRESS')))
            self.assertEqual(['192.0.2.1', '192.0.2.2'], h.data('IP_ADDRESS'))
            self.assertEqual({'RAW_RIR_DATA', 'IP_ADDRESS'}, h.types())
            self.assertEqual(['https://api.example.com/a.com?key='], h.urls())

    def test_fixture_and_response_helpers(self):
        name = 'sfp_adguard_dns/responses.json'
        self.assertTrue(fixture_path(name).is_file())
        self.assertEqual(json.loads(fixture_text(name)), fixture_json(name))
        res = response(json_body={'a': 1}, code=201, headers={'Content-Type': 'application/json'})
        self.assertEqual({'code': '201', 'status': None, 'content': '{"a": 1}',
                          'headers': {'content-type': 'application/json'}, 'realurl': None, 'history': []}, res)
        self.assertIsNone(response(code=None)['code'])
        hops = ('https://a.example.com/', 'https://b.example.com/')
        self.assertEqual(['https://a.example.com/', 'https://b.example.com/'], response(history=hops)['history'])

    def test_responses_have_the_keys_of_a_real_fetchurl_result(self):
        # The real fetchUrl, answered by responses (no socket): the harness answers with the same keys.
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, 'https://a.example.com/', body='real')
            real = SpiderFoot(self.default_options).fetchUrl('https://a.example.com/')
        self.assertEqual('real', real['content'])
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            h.route(r'/routed', text='x')
            for res in (response(), h.sf.fetchUrl('https://a.example.com/routed'), h.sf.fetchUrl('https://a.example.com/not-routed')):
                self.assertEqual(set(real), set(res))
                self.assertEqual([], res['history'])

    def test_route_sets_a_redirect_history(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            hops = ['https://a.example.com/start', 'https://elsewhere.example.net/bounce']
            h.route(r'/start', text='landed', realurl='https://a.example.com/landed', history=hops)
            res = h.sf.fetchUrl('https://a.example.com/start')
            self.assertEqual(('landed', 'https://a.example.com/landed'), (res['content'], res['realurl']))
            self.assertEqual(hops, res['history'])
            # Each answer has its own list: a module changing it changes neither the route nor the caller's list.
            res['history'].append('https://changed.example.com/')
            self.assertEqual(hops, h.sf.fetchUrl('https://a.example.com/start')['history'])
            self.assertEqual(['https://a.example.com/start', 'https://elsewhere.example.net/bounce'], hops)

    def test_full_and_callable_responses_get_a_history(self):
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            hop = 'https://a.example.com/old'
            h.route(r'/dict-with$', response(content='a', realurl='https://a.example.com/new', history=[hop]))
            h.route(r'/dict-without$', {'code': '200', 'status': None, 'content': 'b', 'headers': {}})
            h.route(r'/callable', lambda url, kw: {'code': '200', 'content': url, 'headers': {}})
            self.assertEqual([hop], h.sf.fetchUrl('https://a.example.com/dict-with')['history'])
            self.assertEqual([], h.sf.fetchUrl('https://a.example.com/dict-without')['history'])
            self.assertEqual([], h.sf.fetchUrl('https://a.example.com/callable')['history'])
            # history= alongside a full response would be ignored silently, so it is refused.
            with self.assertRaises(TypeError):
                h.route(r'/both', response(content='c'), history=[hop])

    def test_opts_do_not_leak_between_harnesses(self):
        with ModuleHarness(sfp_harness_probe, self.default_options, opts={'api_key': 'secret'}):
            pass
        with ModuleHarness(sfp_harness_probe, self.default_options) as h:
            self.assertEqual('', h.module.opts['api_key'])
        self.assertEqual('', sfp_harness_probe.opts['api_key'])

    def test_sockets_are_blocked_and_restored(self):
        with ModuleHarness(sfp_harness_probe, self.default_options):
            with self.assertRaises(NetworkBlocked):
                socket.create_connection(('127.0.0.1', 9))
            with self.assertRaises(NetworkBlocked):
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 53))
        self.assertNotEqual('_blocked', socket.create_connection.__name__)
        self.assertNotEqual('_blocked', socket.socket.sendto.__name__)

    def test_nested_harnesses_restore_real_sockets(self):
        outer = ModuleHarness(sfp_harness_probe, self.default_options)
        inner = ModuleHarness(sfp_harness_probe, self.default_options)
        outer.close()
        with self.assertRaises(NetworkBlocked):
            socket.getaddrinfo('localhost', 80)
        inner.close()
        inner.close()
        self.assertNotEqual('_blocked', socket.getaddrinfo.__name__)

    def test_failing_constructor_does_not_leave_the_network_blocked(self):
        # Outside test/unit/modules no fixture would close it.
        with self.assertRaisesRegex(ValueError, 'broken setup'):
            ModuleHarness(sfp_harness_broken_probe, self.default_options)
        with self.assertRaises(re.error):
            ModuleHarness(sfp_harness_probe, self.default_options, routes=[('(unbalanced', response())])
        self.assertEqual([], harness.OPEN)
        self.assertNotEqual('_blocked', socket.getaddrinfo.__name__)

    def test_unclosed_harness_is_closed_by_fixture(self):
        h = ModuleHarness(sfp_harness_probe, self.default_options)
        h.dns_server({})
        with self.assertRaises(NetworkBlocked):
            socket.gethostbyname('localhost')
        # The autouse fixture in conftest closes it, restoring sockets and dnspython.


class TestModuleHarnessNotify(unittest.TestCase):

    def test_events_go_through_the_plugins_notifyListeners(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options) as h:
            events = h.run('DOMAIN_NAME', 'a.com')
            self.assertEqual([('RAW_RIR_DATA', 'page 1'), ('IP_ADDRESS', '192.0.2.1')],
                             [(e.eventType, e.data) for e in events])
            self.assertIsInstance(h.module.outgoingEventQueue, harness._EventSink)

    def test_emitting_something_other_than_an_event_fails(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options, opts={'bad': True}) as h:
            with self.assertRaisesRegex(TypeError, 'expected SpiderFootEvent'):
                h.run('DOMAIN_NAME', 'a.com')

    def test_real_notify_false_collects_whatever_is_emitted(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options, opts={'bad': True},
                           real_notify=False) as h:
            self.assertEqual(['192.0.2.1'], h.run('DOMAIN_NAME', 'a.com'))
            self.assertIsNone(h.module.outgoingEventQueue)

    def test_output_filter_applies(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options) as h:
            h.module.setOutputFilter('IP_ADDRESS')
            self.assertEqual(['IP_ADDRESS'], [e.eventType for e in h.run('DOMAIN_NAME', 'a.com')])

    def test_module_in_errorState_still_delivers_what_it_gathered(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options, opts={'fail': True}) as h:
            self.assertEqual(['page 1', '192.0.2.1'], [e.data for e in h.run('DOMAIN_NAME', 'a.com')])
            self.assertTrue(h.module.errorState)

    def test_nothing_is_emitted_once_the_scan_is_stopping(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options) as h:
            h.module._stopScanning = True
            self.assertEqual([], h.run('DOMAIN_NAME', 'a.com'))
            self.assertTrue(h.module.checkForStop())

    def test_setup_again_keeps_collecting(self):
        with ModuleHarness(sfp_harness_emit_probe, self.default_options) as h:
            h.run('DOMAIN_NAME', 'a.com')
            h.setup()
            h.run('DOMAIN_NAME', 'b.com')
            self.assertEqual(4, len(h.emitted()))


class TestModuleHarnessSetup(unittest.TestCase):

    def test_routes_argument_is_in_place_before_setup(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options,
                           routes=[(LIST_URL, response(json_body=['a.com']))]) as h:
            self.assertFalse(h.module.errorState)
            self.assertEqual(['a.com'], h.module.list)
            self.assertEqual('["a.com"]', h.cache['probe_list'])
            self.assertEqual(1, len(h.run('DOMAIN_NAME', 'a.com')))

    def test_routes_argument_accepts_patterns_and_route_keywords(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options,
                           routes=[{'pattern': r'lists\.example\.com', 'json': ['b.com'], 'times': 1},
                                   r'elsewhere\.example\.com']) as h:
            self.assertEqual(['b.com'], h.module.list)
            self.assertEqual('200', h.sf.fetchUrl('https://elsewhere.example.com/')['code'])

    def test_without_routes_setup_fetch_fails(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options) as h:
            self.assertTrue(h.module.errorState)
            self.assertEqual([LIST_URL], h.unmatched)

    def test_cache_argument_seeds_setup(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options, cache={'probe_list': '["c.com"]'}) as h:
            self.assertEqual(['c.com'], h.module.list)
            self.assertEqual([], h.requests)

    def test_deferred_setup_runs_after_routes_and_dns_are_added(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options, opts={'resolve': 'x.example.com'},
                           setup=False) as h:
            self.assertFalse(h.is_setup)
            self.assertEqual([], h.requests)
            h.route(LIST_URL, json=['d.com'])
            h.dns_server({f'{NS1} x.example.com A': dns_reply('x.example.com', answers=['192.0.2.9'])})
            self.assertIs(h, h.setup())
            self.assertEqual(['d.com'], h.module.list)
            self.assertEqual(['192.0.2.9'], h.module.addresses)
            self.assertEqual('spiderfoot.net', h.module.getTarget().targetValue)

    def test_run_sets_up_a_deferred_harness(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options, setup=False) as h:
            h.route(LIST_URL, json=['e.com'])
            self.assertEqual(['RAW_RIR_DATA'], [e.eventType for e in h.run('DOMAIN_NAME', 'e.com')])
            self.assertTrue(h.is_setup)
            self.assertEqual(1, len(h.requests))

    def test_setup_again_starts_from_default_opts(self):
        with ModuleHarness(sfp_harness_setup_probe, self.default_options, routes=[(LIST_URL, response('["f.com"]'))],
                           opts={'resolve': ''}) as h:
            self.assertEqual(['default', 'f.com'], h.module.opts['listed'])
            h.setup()
            self.assertEqual(['default', 'f.com'], h.module.opts['listed'])
            h.setup(opts={'listed': ['other']})
            self.assertEqual(['other', 'f.com'], h.module.opts['listed'])
            self.assertEqual({'listed': ['other']}, h.opts)
        self.assertEqual(['default'], sfp_harness_setup_probe.opts['listed'])


class TestModuleHarnessDnsServer(unittest.TestCase):

    RESPONSES = {
        f'{NS1} a.example.com A': dns_reply('a.example.com', answers=['192.0.2.10', '192.0.2.11']),
        f'{NS2} b.example.com A': dns_reply('b.example.com', answers=['192.0.2.20']),
        f'{NS1} gone.example.com A': dns_reply('gone.example.com', rcode='NXDOMAIN'),
    }

    def resolver(self, *nameservers):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = list(nameservers)
        return res

    def test_module_gets_replayed_answers_and_queries_are_recorded(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            server = h.dns_server(self.RESPONSES)
            self.assertEqual(['192.0.2.10', '192.0.2.11'], [e.data for e in h.run('INTERNET_NAME', 'a.example.com')])
            self.assertEqual(['192.0.2.20'], [e.data for e in h.run('INTERNET_NAME', 'b.example.com')])
            self.assertEqual(['INTERNET_NAME_UNRESOLVED'],
                             [e.eventType for e in h.run('INTERNET_NAME', 'gone.example.com')])
            self.assertEqual([], h.run('INTERNET_NAME', 'nowhere.example.com'))
        self.assertEqual([
            (NS1, 'a.example.com', 'A'),
            (NS1, 'b.example.com', 'A'), (NS2, 'b.example.com', 'A'),
            (NS1, 'gone.example.com', 'A'),
            (NS1, 'nowhere.example.com', 'A'), (NS2, 'nowhere.example.com', 'A'),
        ], server.queries)
        self.assertIs(server.queries, h.dns_queries)
        self.assertEqual([(NS1, 'b.example.com', 'A'), (NS1, 'nowhere.example.com', 'A'),
                          (NS2, 'nowhere.example.com', 'A')], server.unanswered)

    def test_missing_answer_is_a_timeout(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server(self.RESPONSES)
            with self.assertRaises(dns.resolver.LifetimeTimeout) as cm:
                self.resolver(NS1, NS2).resolve('nowhere.example.com')
            self.assertIn(f'Server {NS2} answered', str(cm.exception))
            self.assertIsInstance(cm.exception, dns.exception.Timeout)

    def test_nxdomain_carries_the_captured_reply(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server(self.RESPONSES)
            with self.assertRaises(dns.resolver.NXDOMAIN) as cm:
                self.resolver(NS1).resolve('gone.example.com')
            reply = list(cm.exception.responses().values())[0]
            self.assertEqual(dns.rcode.NXDOMAIN, reply.rcode())

    def test_empty_noerror_reply_raises_noanswer_unless_told_not_to(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({f'{NS1} a.example.com AAAA': dns_reply('a.example.com', 'AAAA')})
            with self.assertRaises(dns.resolver.NoAnswer):
                self.resolver(NS1).resolve('a.example.com', 'AAAA')
            answer = self.resolver(NS1).resolve('a.example.com', 'AAAA', raise_on_no_answer=False)
            self.assertIsNone(answer.rrset)

    def test_servfail_moves_on_and_all_failing_raises_no_nameservers(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({
                f'{NS1} a.example.com A': dns_reply('a.example.com', rcode='SERVFAIL'),
                f'{NS2} a.example.com A': dns_reply('a.example.com', answers=['192.0.2.30']),
                f'{NS1} b.example.com A': dns_reply('b.example.com', rcode='REFUSED'),
            })
            self.assertEqual(['192.0.2.30'], [str(r) for r in self.resolver(NS1, NS2).resolve('a.example.com')])
            with self.assertRaises(dns.resolver.NoNameservers) as cm:
                self.resolver(NS1).resolve('b.example.com')
            self.assertIn('REFUSED', str(cm.exception))
            with self.assertRaises(dns.resolver.NoNameservers):
                self.resolver().resolve('a.example.com')
            # A timeout anywhere makes the overall failure a timeout, as in dnspython.
            with self.assertRaises(dns.resolver.LifetimeTimeout):
                self.resolver(NS1, NS2).resolve('b.example.com')

    def test_exception_reply_is_raised(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({f'{NS1} a.example.com A': dns.resolver.YXDOMAIN,
                          f'{NS1} b.example.com A': OSError('network unreachable')})
            with self.assertRaises(dns.resolver.YXDOMAIN):
                self.resolver(NS1).resolve('a.example.com')
            with self.assertRaisesRegex(OSError, 'unreachable'):
                self.resolver(NS1).resolve('b.example.com')

    def test_keys_wildcards_and_reply_forms(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({
                '* any.example.com A': dns_reply('any.example.com', answers=['192.0.2.40']),
                (NS1, 'tuple.example.com', 'TXT'): dns.message.from_text(
                    dns_reply('tuple.example.com', 'TXT', ['"hello"'])),
            })
            self.assertEqual(['192.0.2.40'], [str(r) for r in self.resolver('203.0.113.1').resolve('Any.Example.com.')])
            self.assertEqual(['"hello"'], [str(r) for r in self.resolver(NS1).resolve('tuple.example.com', 'TXT')])
            self.assertEqual(['"hello"'],
                             [str(r) for r in self.resolver(NS1).resolve('tuple.example.com', dns.rdatatype.TXT)])
            self.assertEqual([('203.0.113.1', 'Any.Example.com.', 'A'), (NS1, 'tuple.example.com', 'TXT'),
                              (NS1, 'tuple.example.com', 'TXT')], h.dns_queries)

    def test_cname_chain_is_followed(self):
        reply = dns_reply('www.example.com', answers=[
            ('www.example.com', 'CNAME', 'edge.example.net.'), ('edge.example.net', 'A', '192.0.2.50')])
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({f'{NS1} www.example.com A': reply})
            answer = self.resolver(NS1).resolve('www.example.com')
            self.assertEqual('edge.example.net.', str(answer.canonical_name))
            self.assertEqual(['192.0.2.50'], [str(r) for r in answer])
            self.assertEqual(['192.0.2.50'], h.sf.normalizeDNS(answer))

    def test_configured_and_default_resolvers_use_system_nameservers(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({'127.0.0.53 a.example.com A': dns_reply('a.example.com', answers=['192.0.2.60'])})
            self.assertEqual(['127.0.0.53'], dns.resolver.Resolver().nameservers)
            self.assertEqual(['192.0.2.60'], [str(r) for r in dns.resolver.resolve('a.example.com')])
            self.assertEqual(['192.0.2.60'], [str(r) for r in dns.resolver.Resolver().query('a.example.com')])
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({'198.51.100.53 a.example.com A': dns_reply('a.example.com', answers=['192.0.2.61'])},
                         system_nameservers=['198.51.100.53'])
            self.assertEqual(['192.0.2.61'], [str(r) for r in dns.resolver.get_default_resolver().resolve('a.example.com')])

    def test_changing_system_nameservers_later_reaches_the_default_resolver(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({})
            self.assertEqual(['127.0.0.53'], dns.resolver.get_default_resolver().nameservers)
            h.dns_server({'198.51.100.54 a.example.com A': dns_reply('a.example.com', answers=['192.0.2.62'])},
                         system_nameservers=['198.51.100.54'])
            self.assertEqual(['192.0.2.62'], [str(r) for r in dns.resolver.resolve('a.example.com')])
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({}, system_nameservers=[])
            self.assertEqual([], dns.resolver.Resolver().nameservers)
            with self.assertRaises(dns.resolver.NoNameservers):
                dns.resolver.resolve('a.example.com')

    def test_resolve_address_asks_for_ptr(self):
        rev = str(dns.reversename.from_address('192.0.2.1')).rstrip('.')
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            h.dns_server({f'{NS1} {rev} PTR': dns_reply(rev, 'PTR', ['host.example.com.'])})
            self.assertEqual(['host.example.com.'], [str(r) for r in self.resolver(NS1).resolve_address('192.0.2.1')])
            self.assertEqual((NS1, f'{rev}.', 'PTR'), h.dns_queries[0])

    def test_calling_dns_server_again_adds_answers(self):
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            first = h.dns_server(self.RESPONSES)
            second = h.dns_server({f'{NS1} c.example.com A': dns_reply('c.example.com', answers=['192.0.2.70'])})
            self.assertIs(first, second)
            self.assertEqual(['192.0.2.10', '192.0.2.11'], [e.data for e in h.run('INTERNET_NAME', 'a.example.com')])
            self.assertEqual(['192.0.2.70'], [e.data for e in h.run('INTERNET_NAME', 'c.example.com')])

    def test_dnspython_is_restored_when_the_harness_closes(self):
        real = harness._REAL_RESOLVER
        default = dns.resolver.default_resolver
        self.assertIs(real, dns.resolver.Resolver)
        with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
            self.assertEqual([], h.dns_queries)
            self.assertIs(real, dns.resolver.Resolver)
            h.dns_server({})
            self.assertIsNot(real, dns.resolver.Resolver)
            self.assertIsInstance(dns.resolver.get_default_resolver(), harness._ReplayResolver)
        self.assertIs(real, dns.resolver.Resolver)
        self.assertIs(default, dns.resolver.default_resolver)

    def test_a_resolver_patched_by_the_test_is_what_comes_back(self):
        class TestsOwnResolver(harness._ReplayResolver):
            pass

        with mock.patch('dns.resolver.Resolver', TestsOwnResolver):
            with ModuleHarness(sfp_harness_dns_probe, self.default_options) as h:
                h.dns_server({})
                self.assertIsNot(TestsOwnResolver, dns.resolver.Resolver)
            self.assertIs(TestsOwnResolver, dns.resolver.Resolver)
        self.assertIs(harness._REAL_RESOLVER, dns.resolver.Resolver)

    def test_dns_server_on_a_closed_harness_is_refused(self):
        h = ModuleHarness(sfp_harness_dns_probe, self.default_options)
        h.close()
        with self.assertRaisesRegex(RuntimeError, 'closed harness'):
            h.dns_server({})
        self.assertIs(harness._REAL_RESOLVER, dns.resolver.Resolver)
        self.assertEqual([], harness._DNS_ACTIVE)

    def test_nested_dns_servers_closed_out_of_order(self):
        real = harness._REAL_RESOLVER
        outer = ModuleHarness(sfp_harness_dns_probe, self.default_options)
        outer_server = outer.dns_server({f'{NS1} a.example.com A': dns_reply('a.example.com', answers=['192.0.2.1'])})
        inner = ModuleHarness(sfp_harness_dns_probe, self.default_options)
        inner_server = inner.dns_server({f'{NS1} a.example.com A': dns_reply('a.example.com', answers=['192.0.2.2'])})
        self.assertEqual(['192.0.2.2'], [str(r) for r in self.resolver(NS1).resolve('a.example.com')])
        outer.close()
        self.assertEqual(['192.0.2.2'], [str(r) for r in self.resolver(NS1).resolve('a.example.com')])
        self.assertEqual([], outer_server.queries)
        self.assertEqual(2, len(inner_server.queries))
        inner.close()
        self.assertIs(real, dns.resolver.Resolver)
