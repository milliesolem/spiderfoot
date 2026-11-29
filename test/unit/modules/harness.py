"""Offline harness for exercising a module's handleEvent().

A module test builds a ModuleHarness, registers canned responses for the
URLs the module will fetch, feeds it an event and inspects what it emitted:

    h = ModuleHarness(sfp_example, self.default_options, opts={'api_key': 'k'})
    h.route(r'api\\.example\\.com/v1/ip/1\\.2\\.3\\.4', json=fixture_json('sfp_example/ip.json'))
    events = h.run('IP_ADDRESS', '1.2.3.4')
    self.assertIn('ASN 1234', h.data('BGP_AS_MEMBER'))

While a harness is alive no real network traffic is possible: fetchUrl and
the DNS helpers on the SpiderFoot object are replaced, and raw sockets
raise NetworkBlocked. Unrouted fetches are recorded in `unmatched` and
answered with an empty failure response, the same shape fetchUrl returns
when a site is unreachable. Every response carries 'realurl' and
'history' as fetchUrl's do; route(realurl=..., history=[...]) stands for
a redirect chain.

resolveHost, resolveHost6 and resolveIP answer from h.dns_answer() and
take the same arguments as sflib's own (quiet=True and so on); every call
is recorded in h.lookups. With sflib_resolvers=True sflib's own resolver
code runs on top of those answers, so what it logs can be checked.

Modules that query their own nameservers through dnspython get captured
answers from h.dns_server(responses), which stands in for
dns.resolver.Resolver until the harness closes.

Modules that fetch or resolve in setup() take their routes and cache as
constructor arguments, or are built with setup=False and set up with
h.setup() once the routes and DNS answers are in place.

Emitted events pass through the module's real notifyListeners() and are
collected from the queue it hands them to, so the output filter and the
stop checks apply as in a scan.
"""

import contextlib
import copy
import inspect
import json
import re
import socket
from pathlib import Path

import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename

from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget

FIXTURES = Path(__file__).parent / "fixtures"


class NetworkBlocked(RuntimeError):
    """Raised when code under test tries to open a real connection."""


def fixture_path(name: str) -> Path:
    return FIXTURES / name


def fixture_text(name: str) -> str:
    return fixture_path(name).read_text(encoding="utf-8")


def fixture_json(name: str):
    return json.loads(fixture_text(name))


def response(content=None, code=200, headers=None, realurl=None, json_body=None, history=None) -> dict:
    """Build a dict shaped like the one SpiderFoot.fetchUrl returns.

    `history` lists the URLs before realurl that answered with a redirect
    or a Refresh header, in order, as fetchUrl reports them (with
    credentials masked); it is empty when the first URL answered.
    """
    if json_body is not None:
        content = json.dumps(json_body)
    return {
        'code': None if code is None else str(code),
        'status': None,
        'content': content,
        'headers': {k.lower(): v for k, v in (headers or {}).items()},
        'realurl': realurl,
        'history': list(history or []),
    }


def dns_reply(qname: str, rdtype: str = 'A', answers=(), rcode: str = 'NOERROR', ttl: int = 60) -> str:
    """Build a DNS reply as dns.message text, the format dns_server() replays.

    Each answer is rdata for `qname` ('192.0.2.1') or an (owner, rdtype,
    rdata) tuple, e.g. for a CNAME chain.
    """
    owner = qname.rstrip('.') + '.'
    lines = [f"id 1\nopcode QUERY\nrcode {rcode}\nflags QR RD RA\n;QUESTION\n{owner} IN {rdtype}\n;ANSWER"]
    for answer in answers:
        name, kind, rdata = answer if isinstance(answer, tuple) else (owner, rdtype, answer)
        lines.append(f"{name.rstrip('.')}. {ttl} IN {kind} {rdata}")
    lines.append(";AUTHORITY\n;ADDITIONAL")
    return "\n".join(lines)


def _blocked(*args, **kwargs):
    raise NetworkBlocked(f"network access attempted in an offline test: {args[1:] if len(args) > 1 else args}")


# Every socket entry point that can reach another host, including UDP DNS.
_SOCKET_ATTRS = [
    (socket.socket, 'connect'), (socket.socket, 'connect_ex'), (socket.socket, 'sendto'),
    (socket, 'create_connection'), (socket, 'getaddrinfo'),
    (socket, 'gethostbyname'), (socket, 'gethostbyname_ex'), (socket, 'gethostbyaddr'),
]

_REAL = [(owner, attr, getattr(owner, attr)) for owner, attr in _SOCKET_ATTRS]

# Harnesses that are still blocking the network; conftest closes them after each test.
OPEN = []


# What a Resolver() built with configure=True asks, standing in for /etc/resolv.conf.
SYSTEM_NAMESERVERS = ('127.0.0.53',)


def _rdtype_text(rdtype) -> str:
    if isinstance(rdtype, str):
        rdtype = dns.rdatatype.from_text(rdtype)
    return dns.rdatatype.to_text(rdtype)


class DnsReplay:
    """Captured DNS answers, served by a stand-in for dns.resolver.Resolver.

    `responses` maps '<nameserver> <qname> <rdtype>' (or a tuple of the
    three) to the nameserver's reply, as dns.message text such as the
    fixtures hold or as a dns.message.Message. The nameserver may be '*' to
    answer the query on any nameserver. A reply can also be an exception
    (class or instance), which resolve() raises as is.

    Resolution follows dnspython: the resolver's nameservers are asked in
    order; NOERROR returns an Answer (following any CNAME chain in the
    reply) or raises NoAnswer, NXDOMAIN raises NXDOMAIN carrying the reply,
    and SERVFAIL or REFUSED moves on to the next nameserver. A nameserver
    with no captured reply for the query is treated as timing out. When no
    nameserver answers, LifetimeTimeout is raised if any timed out, and
    NoNameservers otherwise.

    Every query is recorded in `queries` as (nameserver, qname, rdtype);
    those that timed out are also kept in `unanswered`.

    A Resolver() built with configure=True (as dns.resolver.resolve() and
    get_default_resolver() do) asks `system_nameservers`.
    """

    def __init__(self, responses=None, system_nameservers=SYSTEM_NAMESERVERS):
        self.responses = {}
        self.queries = []
        self.unanswered = []
        self.system_nameservers = list(system_nameservers)
        self.add(responses or {})
        self.resolver_class = type('ReplayResolver', (_ReplayResolver,), {'replay': self})

    @staticmethod
    def key(nameserver, qname, rdtype='A') -> tuple:
        return (str(nameserver), str(qname).rstrip('.').lower(), _rdtype_text(rdtype))

    def add(self, responses) -> 'DnsReplay':
        """Add (or replace) captured replies."""
        for key, reply in dict(responses).items():
            parts = key if isinstance(key, tuple) else key.split()
            self.responses[self.key(*parts)] = reply
        return self

    def reply(self, nameserver, qname, rdtype):
        key = self.key(nameserver, qname, rdtype)
        if key in self.responses:
            return self.responses[key]
        return self.responses.get(('*',) + key[1:])


class _ReplayResolver:
    """dns.resolver.Resolver look-alike; DnsReplay subclasses it per replay."""

    replay = None

    def __init__(self, filename='/etc/resolv.conf', configure=True):
        self.reset()
        if configure:
            self.nameservers = list(self.replay.system_nameservers)

    def reset(self) -> None:
        self.nameservers = []
        self.port = 53
        self.timeout = 2.0
        self.lifetime = 5.0
        self.search = []
        self.domain = dns.name.root
        self.use_search_by_default = False
        self.ndots = None
        self.rotate = False
        self.cache = None
        self.retry_servfail = False

    def read_resolv_conf(self, *args, **kwargs) -> None:
        self.nameservers = list(self.replay.system_nameservers)

    def use_edns(self, *args, **kwargs) -> None:
        pass

    def use_tsig(self, *args, **kwargs) -> None:
        pass

    def set_flags(self, *args, **kwargs) -> None:
        pass

    def resolve(self, qname, rdtype=dns.rdatatype.A, rdclass=dns.rdataclass.IN, tcp=False, source=None,
                raise_on_no_answer=True, source_port=0, lifetime=None, search=None):
        name = qname if isinstance(qname, dns.name.Name) else dns.name.from_text(str(qname))
        rdtype_text = _rdtype_text(rdtype)
        if isinstance(rdclass, str):
            rdclass = dns.rdataclass.from_text(rdclass)
        errors = []
        timed_out = False

        for nameserver in list(self.nameservers):
            ns = str(getattr(nameserver, 'address', nameserver))
            query = (ns, str(qname), rdtype_text)
            self.replay.queries.append(query)
            reply = self.replay.reply(ns, qname, rdtype_text)

            if reply is None:
                self.replay.unanswered.append(query)
                timed_out = True
                errors.append((ns, tcp, self.port, dns.exception.Timeout(timeout=self.timeout), None))
                continue
            if isinstance(reply, BaseException) or (isinstance(reply, type) and issubclass(reply, BaseException)):
                raise reply

            msg = reply if isinstance(reply, dns.message.Message) else dns.message.from_text(reply)
            rcode = msg.rcode()
            if rcode == dns.rcode.NOERROR:
                answer = dns.resolver.Answer(name, dns.rdatatype.from_text(rdtype_text), rdclass, msg, ns, self.port)
                if answer.rrset is None and raise_on_no_answer:
                    raise dns.resolver.NoAnswer(response=msg)
                return answer
            if rcode == dns.rcode.NXDOMAIN:
                raise dns.resolver.NXDOMAIN(qnames=[name], responses={name: msg})
            if rcode == dns.rcode.YXDOMAIN:
                raise dns.resolver.YXDOMAIN()
            errors.append((ns, tcp, self.port, dns.rcode.to_text(rcode), msg))

        if timed_out:
            raise dns.resolver.LifetimeTimeout(timeout=self.lifetime if lifetime is None else lifetime, errors=errors)
        request = dns.message.make_query(name, dns.rdatatype.from_text(rdtype_text), rdclass)
        raise dns.resolver.NoNameservers(request=request, errors=errors)

    def query(self, qname, rdtype=dns.rdatatype.A, rdclass=dns.rdataclass.IN, tcp=False, source=None,
              raise_on_no_answer=True, source_port=0, lifetime=None):
        return self.resolve(qname, rdtype, rdclass, tcp, source, raise_on_no_answer, source_port, lifetime, True)

    def resolve_address(self, ipaddr, *args, **kwargs):
        # As dnspython does, the record type and class are always PTR/IN.
        kwargs.update(rdtype=dns.rdatatype.PTR, rdclass=dns.rdataclass.IN)
        return self.resolve(dns.reversename.from_address(ipaddr), *args, **kwargs)


_REAL_RESOLVER = dns.resolver.Resolver
# Replays patched in (innermost last), and the Resolver class and default
# resolver they displaced (whatever was in place then, e.g. a test's own mock).
_DNS_ACTIVE = []
_DNS_SAVED = {}


def _apply_dns_patch() -> None:
    if _DNS_ACTIVE:
        top = _DNS_ACTIVE[-1]
        dns.resolver.Resolver = top.resolver_class
        dns.resolver.default_resolver = top.resolver_class()
    else:
        dns.resolver.Resolver = _DNS_SAVED.pop('Resolver', _REAL_RESOLVER)
        dns.resolver.default_resolver = _DNS_SAVED.pop('default_resolver', None)


class _EventSink:
    """Stands in for the scanner's outgoing event queue."""

    def __init__(self, events: list):
        self.put = events.append


class ModuleHarness:
    """Run one module against canned HTTP and DNS answers and collect its events."""

    def __init__(self, module_cls, default_options: dict, opts: dict = None,
                 target_value: str = 'spiderfoot.net', target_type: str = 'INTERNET_NAME',
                 strict: bool = False, routes=None, cache: dict = None, setup: bool = True,
                 real_notify: bool = True, sflib_resolvers: bool = False):
        """Build the harness and, unless setup=False, set the module up.

        `routes` is a list of route() argument lists: a (pattern, resp)
        tuple, a pattern string, or a dict of route() keyword arguments.
        `cache` seeds what sf.cacheGet() returns. Both are in place before
        the module's setup() runs; so is anything added to a harness built
        with setup=False before h.setup() is called.

        With real_notify=True (the default), emitted events go through the
        module's own SpiderFootPlugin.notifyListeners(), as in a threaded
        scan, before they are collected: anything that is not a
        SpiderFootEvent raises TypeError, the output filter applies, and
        nothing is emitted once the scan is stopping (a module in errorState
        still delivers what it gathered). With real_notify=False,
        notifyListeners is replaced and whatever is emitted is collected as is.

        With sflib_resolvers=True, resolveHost, resolveHost6 and resolveIP
        run sflib's own code (normalisation, logging) and only the socket
        calls under them are answered from dns_answer(); use it to test what
        sflib logs about a lookup, such as a quiet=True query name. The
        attribute of the same name can be switched at any time.
        """
        self.sf = SpiderFoot(default_options)
        self.routes = []
        self.dns = {}
        self.dns_replay = None
        self.requests = []
        self.unmatched = []
        self.events = []
        self.cache = dict(cache or {})
        self.strict = strict
        self.opts = dict(opts or {})
        self.is_setup = False
        self.real_notify = real_notify
        self.sflib_resolvers = sflib_resolvers

        self.lookups = []

        self.sf.fetchUrl = self._fetch
        self.sf.resolveHost = self._resolver('A', SpiderFoot.resolveHost)
        self.sf.resolveHost6 = self._resolver('AAAA', SpiderFoot.resolveHost6)
        self.sf.resolveIP = self._resolver('PTR', SpiderFoot.resolveIP)
        self.sf.cacheGet = lambda label, hours: self.cache.get(label)
        self.sf.cachePut = self.cache.__setitem__

        if not OPEN:
            for owner, attr in _SOCKET_ATTRS:
                setattr(owner, attr, _blocked)
        OPEN.append(self)

        # A failure here (a bad route, a module whose setup() raises) would
        # otherwise leave the network blocked, and outside test/unit/modules
        # (test/live, test/integration) no fixture closes the harness.
        try:
            for r in routes or []:
                if isinstance(r, dict):
                    self.route(**r)
                elif isinstance(r, str):
                    self.route(r)
                else:
                    self.route(*r)

            self.module_cls = module_cls
            self.module = module_cls()
            self.target = SpiderFootTarget(target_value, target_type)
            self.root = SpiderFootEvent('ROOT', target_value, '', None)
            self._collect_events()
            if setup:
                self.setup()
        except BaseException:
            self.close()
            raise

    def setup(self, opts: dict = None) -> 'ModuleHarness':
        """Run the module's setup() and setTarget(), as the scanner does.

        Runs again with fresh copies of the module's default options each
        time it is called; `opts` replaces the options given to the
        constructor.
        """
        if opts is not None:
            self.opts = dict(opts)
        # Modules declare opts as a class attribute and setup() mutates it in
        # place; copy it so one test's options never leak into the next.
        self.module.opts = copy.deepcopy(self.module_cls.opts)
        self.module.setup(self.sf, copy.deepcopy(self.opts))
        self.module.setTarget(self.target)
        self._collect_events()
        self.is_setup = True
        return self

    def _collect_events(self) -> None:
        if self.real_notify:
            # notifyListeners() hands each event to the scanner's queue when
            # the module has one; this stand-in collects them instead.
            self.module.outgoingEventQueue = _EventSink(self.events)
        else:
            self.module.notifyListeners = self.events.append

    def close(self) -> None:
        if self not in OPEN:
            return
        OPEN.remove(self)
        if self.dns_replay in _DNS_ACTIVE:
            _DNS_ACTIVE.remove(self.dns_replay)
            _apply_dns_patch()
        # The block stays up until the last open harness closes.
        if not OPEN:
            for owner, attr, original in _REAL:
                setattr(owner, attr, original)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def route(self, pattern: str, resp=None, *, json=None, text=None, code=200,
              headers=None, method=None, times=None, realurl=None, history=None) -> 'ModuleHarness':
        """Answer fetches whose URL matches the regular expression `pattern`.

        `resp` may be a full response dict or a callable taking (url, kwargs)
        and returning one. Otherwise `json`/`text`/`code`/`headers` build one.
        `realurl` and `history` stand for a redirect chain: the URL that gave
        the answer, and the URLs before it that redirected, in order (see
        response()). Without realurl the fetched URL answered.
        `method` is 'GET', 'POST' or 'HEAD' to match only that request kind.
        `times` limits how many requests the route answers.
        Routes are tried in the order they were added.
        """
        if resp is None:
            resp = response(content=text, code=code, headers=headers, realurl=realurl, json_body=json, history=history)
        elif history is not None:
            raise TypeError("history goes into the response dict when a full response or a callable is given")
        self.routes.append({'re': re.compile(pattern), 'resp': resp, 'method': method, 'left': times})
        return self

    def dns_answer(self, kind: str, name: str, answers: list) -> 'ModuleHarness':
        """Answer resolveHost ('A'), resolveHost6 ('AAAA') or resolveIP ('PTR')."""
        self.dns[(kind, name)] = list(answers)
        return self

    def _resolver(self, kind: str, real):
        """Stand in for one of sflib's resolvers, answering from dns_answer().

        Arguments are bound against the real method's signature, so a module
        that passes an option sflib does not take (or omits the name) fails
        here as it would in a scan. Each call is recorded in `lookups` as
        {'kind': 'A', 'name': ..., <the method's options with their
        defaults filled in, such as 'quiet'>}.
        """
        signature = inspect.signature(real)

        def resolve(*args, **kwargs):
            bound = signature.bind(self.sf, *args, **kwargs)
            bound.apply_defaults()
            (_, name), *options = list(bound.arguments.items())[1:]
            self.lookups.append({'kind': kind, 'name': name, **dict(options)})
            if not self.sflib_resolvers:
                return list(self.dns.get((kind, name), []))
            with self._socket_dns():
                return real(self.sf, *args, **kwargs)

        resolve.__name__ = real.__name__
        return resolve

    @contextlib.contextmanager
    def _socket_dns(self):
        """Answer the socket resolver calls sflib makes from dns_answer(), for one call.

        A name without an answer fails as a real lookup does, with
        socket.gaierror (socket.herror for an address), whose message does
        not repeat the name. Whatever was in place before (the network
        block) comes back afterwards.
        """
        def unknown():
            return socket.gaierror(socket.EAI_NONAME, 'Name or service not known')

        def gethostbyname_ex(host):
            addrs = self.dns.get(('A', host))
            if not addrs:
                raise unknown()
            return host, [], list(addrs)

        def getaddrinfo(host, port, family=0, *args, **kwargs):
            kinds = {socket.AF_INET: ['A'], socket.AF_INET6: ['AAAA']}.get(family, ['A', 'AAAA'])
            found = [(k, a) for k in kinds for a in self.dns.get((k, host), [])]
            if not found:
                raise unknown()
            return [(socket.AF_INET6 if k == 'AAAA' else socket.AF_INET, socket.SOCK_STREAM, 6, '',
                     (a, port or 0, 0, 0) if k == 'AAAA' else (a, port or 0)) for k, a in found]

        def gethostbyaddr(ip):
            names = self.dns.get(('PTR', ip))
            if not names:
                raise socket.herror(1, 'Unknown host')
            return names[0], list(names[1:]), [ip]

        fakes = {'gethostbyname_ex': gethostbyname_ex, 'getaddrinfo': getaddrinfo, 'gethostbyaddr': gethostbyaddr}
        saved = {attr: getattr(socket, attr) for attr in fakes}
        for attr, fake in fakes.items():
            setattr(socket, attr, fake)
        try:
            yield
        finally:
            for attr, original in saved.items():
                setattr(socket, attr, original)

    def dns_server(self, responses=None, system_nameservers=None) -> DnsReplay:
        """Replay captured answers to dnspython queries until the harness closes.

        dns.resolver.Resolver (and the default resolver behind
        dns.resolver.resolve()) is replaced by a DnsReplay; see DnsReplay for
        the `responses` format and how a missing answer is treated. Calling
        it again adds responses to the same replay. Returns the replay, whose
        `queries` lists every (nameserver, qname, rdtype) asked.

        The dns.resolver module attribute is patched, which covers the usual
        `dns.resolver.Resolver(...)`; a `from dns.resolver import Resolver`
        bound at import time keeps the real class.
        """
        if self not in OPEN:
            # Nothing would ever remove the patch again.
            raise RuntimeError("dns_server() called on a closed harness")
        if self.dns_replay is None:
            self.dns_replay = DnsReplay(
                responses, SYSTEM_NAMESERVERS if system_nameservers is None else system_nameservers)
            if not _DNS_ACTIVE:
                _DNS_SAVED['Resolver'] = dns.resolver.Resolver
                _DNS_SAVED['default_resolver'] = dns.resolver.default_resolver
            _DNS_ACTIVE.append(self.dns_replay)
            _apply_dns_patch()
            return self.dns_replay
        self.dns_replay.add(responses or {})
        if system_nameservers is not None:
            self.dns_replay.system_nameservers = list(system_nameservers)
            if _DNS_ACTIVE[-1] is self.dns_replay:
                # The default resolver was built with the old nameservers.
                _apply_dns_patch()
        return self.dns_replay

    @property
    def dns_queries(self) -> list:
        """Every (nameserver, qname, rdtype) asked of dns_server()."""
        return self.dns_replay.queries if self.dns_replay else []

    def _fetch(self, url, **kwargs):
        if kwargs.get('headOnly'):
            method = 'HEAD'
        elif kwargs.get('postData') is not None:
            method = 'POST'
        else:
            method = 'GET'
        self.requests.append({'url': url, 'method': method, **kwargs})
        for r in self.routes:
            if r['method'] and r['method'] != method:
                continue
            if r['left'] == 0:
                continue
            if not r['re'].search(url):
                continue
            if r['left'] is not None:
                r['left'] -= 1
            resp = r['resp'](url, kwargs) if callable(r['resp']) else dict(r['resp'])
            resp.setdefault('realurl', url)
            if resp.get('realurl') is None:
                resp['realurl'] = url
            # fetchUrl always reports a history; a copy, so that a module
            # changing it never changes the canned response.
            resp['history'] = list(resp.get('history') or [])
            return resp
        self.unmatched.append(url)
        if self.strict:
            raise AssertionError(f"unexpected fetch: {method} {url}")
        return response(code=None, realurl=url)

    def event(self, event_type: str, data: str, source=None, module: str = 'sfp_test') -> SpiderFootEvent:
        """Build an event, parented to the scan's ROOT event unless `source` is given."""
        if event_type == 'ROOT':
            return self.root
        return SpiderFootEvent(event_type, data, module, source or self.root)

    def run(self, event_type: str, data: str, source=None) -> list:
        """Feed one event to handleEvent() and return the events it emitted.

        A harness built with setup=False is set up first if h.setup() has
        not been called.
        """
        if not self.is_setup:
            self.setup()
        before = len(self.events)
        self.module.handleEvent(self.event(event_type, data, source))
        return self.events[before:]

    def emitted(self, event_type: str = None) -> list:
        return [e for e in self.events if event_type is None or e.eventType == event_type]

    def data(self, event_type: str) -> list:
        return [e.data for e in self.emitted(event_type)]

    def types(self) -> set:
        return {e.eventType for e in self.events}

    def urls(self) -> list:
        return [r['url'] for r in self.requests]
