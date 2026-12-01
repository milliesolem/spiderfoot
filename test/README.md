# Tests

SpiderFoot's tests come in layers. The first three run offline and on every
pull request; the live layer talks to the real services and runs weekly.

| Layer | Where | Network | Runs in CI |
|---|---|---|---|
| Unit | `test/unit` (core, MCP, Discord bot, web UI) | loopback only | every push and PR (`tests.yaml`, with `SF_OFFLINE=1`) |
| Module unit tests | `test/unit/modules`, with the offline harness and captured fixtures | blocked | every push and PR (`SF_OFFLINE=1`) |
| Integration | `test/integration` (`sf.py`, `sfcli.py`, `sfwebui.py`, the MCP server and `sfdiscord.py --check` as processes or servers on localhost) | localhost only | every push and PR (`SF_OFFLINE=1`) |
| Module integration (legacy) | `test/integration/modules` | yes | never (mostly `todo` stubs, superseded by the live layer) |
| Live sources | `test/live` | yes | weekly and on demand (`live-sources.yaml`) |
| Acceptance | `test/acceptance` (Robot Framework and Playwright) | localhost | never (run by hand) |


## Setup

Dependencies, including the test and lint tools, come from `pyproject.toml`
and `uv.lock`. The `dev` dependency group (pytest, pytest-xdist, pytest-mock,
pytest-cov, responses, flake8 and its plugins) is installed by default:

```
uv sync
```

There is no `requirements.txt` or `test/requirements.txt` any more. To add a
test or lint tool, run `uv add --dev <package>` and commit both files.
`./test/update-requirements` upgrades every locked package to the newest
version `pyproject.toml` allows (`uv lock --upgrade`, then `uv sync`); pass
`--upgrade-package <name>` to upgrade one. Review `git diff uv.lock` and run
`./test/run` before committing the lock.


## Running the offline layers

`./test/run`, from the SpiderFoot root directory, does what CI does: the
blocking lint check, then unit and integration tests in parallel, without the
module integration and live tests:

```
./test/run                       # lint + tests
./test/run --full-lint           # also print the full flake8 rule set (advisory)
./test/run --no-lint -k harness  # arguments after the flags go to pytest
./test/run --cov --cov-report=html
```

Set `UV=/path/to/uv` if uv is not on your `PATH`. Path arguments add to
`test/unit test/integration` rather than replacing them, so call pytest
directly for one layer or file:

```
uv run pytest -n 4 --dist loadfile test/unit                   # unit, module unit tests included
uv run pytest test/unit/modules/test_sfp_quad9.py               # one module
uv run pytest -n 4 --dist loadfile test/integration --ignore=test/integration/modules   # integration
uv run pytest test/integration/modules/test_sfp_adblock.py      # legacy module integration (network)
```

Integration tests run `sf.py` and `sfcli.py` as processes, the web UI in
CherryPy's test server, and the MCP server against a web UI on localhost
with a temporary data directory. Run them in parallel with `--dist loadfile`,
as CI does (`-n auto --dist loadfile`), so each file's tests stay on one
worker. CherryPy's test helper always listens on port 54583, so
`test/integration/test_sfwebui.py` gives each xdist worker its own free port,
below the kernel's ephemeral range so no outgoing connection can take it
while the class's server restarts.


## Test options

Each test process (the pytest process, or each pytest-xdist worker) gets a
temporary directory of its own, removed when the process exits. When
`test/conftest.py` is imported it points `SPIDERFOOT_DATA`, `SPIDERFOOT_CACHE`
and `SPIDERFOOT_LOGS` at `data/`, `cache/` and `logs/` in that directory, so
a test run never reads or writes `~/.spiderfoot` or the caller's own
`$SPIDERFOOT_*` directories. Processes a test starts inherit those variables
unless the test gives them directories of its own.

A scan starts by reading the TLD list from SpiderFoot's cache and, when the
cached copy is missing or older than `_internettlds_cache` hours, downloads
it from `_internettlds` (`https://publicsuffix.org/list/effective_tld_names.dat`).
Tests never download it: `test/fixtures/public_suffix_list.dat` is a trimmed
copy (every single-label ICANN suffix plus the multi-label ones tests use,
such as `co.uk`, `com.tr` and `in-addr.arpa`; the header records the source
version and the date it was fetched, and
`test/fixtures/trim_public_suffix_list.py` rebuilds it from a fresh download).
The process's cache directory is seeded with it at start-up.

`test/conftest.py` gives every test class, through the autouse
`default_options` fixture:

- `self.default_options`: SpiderFoot's global options, built from
  `spiderfoot.config.default_config()` (the same defaults `sf.py`, the web
  UI and the MCP runner start from, so a new global option or a new default
  User-Agent reaches the tests without a change here). Only three things
  differ: the database is a `spiderfoot.test.db` in the process's temporary
  directory, so one worker's orphan sweep cannot end another worker's
  scans; `_internettlds` is `'@' + test/fixtures/public_suffix_list.dat`
  (`optValueToData` reads an `@path` value from the file), so a scan with a
  cold cache still needs no network; and `__logstdout` is off.
  `default_test_options()` returns a fresh copy for code outside a test class.
- `self.web_default_options` (`{'root': '/'}`) and `self.cli_default_options`
  for the web UI and CLI tests. The latter's `cli.server_baseurl` is
  `http://sfcli.test:5001`, the host the CLI tests mock (see below), not
  `http://127.0.0.1:5001`, where a developer's own SpiderFoot listens.

The fixture is autouse, so test classes need no decorator. A bare
`@pytest.mark.usefixtures` does nothing and raises a `PytestWarning` under
pytest 9; `uv run pytest -W error::pytest.PytestWarning <files>` finds them.

`seed_offline_cache(cache_dir)` (from `test.conftest`) is for a test that
starts `sf.py`, the web UI or the MCP server as a process with a
`SPIDERFOOT_CACHE` of its own. Such a process starts from
`default_config()`, whose `_internettlds` is the download URL, so seed the
directory first and its scans find the list in the cache:

```python
from test.conftest import seed_offline_cache

env = dict(os.environ, SPIDERFOOT_DATA=data, SPIDERFOOT_CACHE=seed_offline_cache(cache))
```

It writes the entry with `SpiderFoot.cachePut` itself, so the file name and
format are SpiderFoot's own, and returns the directory. It changes neither
`SPIDERFOOT_CACHE` nor the cache other threads of the process see, so it is
safe to call while a web UI or scanner runs in the test process.


## Web UI, CLI, MCP and Discord bot tests

- Every `SpiderFootWebUi` starts a log listener thread and attaches a queue
  handler to the `spiderfoot` logger; `close()` stops and detaches them. The
  web UI tests close every instance they build: `setUp` in
  `test/unit/test_spiderfootwebui.py` wraps `__init__` so that each instance
  is closed when its test ends, and `test/integration/test_sfwebui.py` closes
  the one it mounts in `teardown_class` (and any other with `addCleanup`).
  No listener is left running into later tests; the `test_close_*` tests
  check `close()` itself.
- The CLI tests that run commands against a server (`_against_server` in
  `test/unit/test_spiderfootcli.py`) answer `http://sfcli.test:5001` with
  `responses`, which refuses any other URL; the others replace
  `requests.get` or `requests.post` with a mock. `self.cli_default_options` points
  `cli.server_baseurl` there too (`SpiderFootCli`'s own default stays
  `http://127.0.0.1:5001`), so a test that forgets to mock fails to connect
  (a `.test` name never resolves, and `SF_OFFLINE=1` blocks the lookup)
  instead of reaching a SpiderFoot on the developer's machine.
- The web end-to-end tests of `test/integration/test_sfmcp.py` start
  `sf.py -l` on a free loopback port. Their scans target a public IP address
  (`PUBLIC_IP`, example.com's) or a person's name, never a host name, so the
  MCP server's target policy does no DNS lookup, and they run
  `sfp_countryname` or `sfp_names`, which contact nothing, or are stopped
  before their modules start. The web UI inherits the test process's
  environment; the `sfmcp.py` child, whose environment is built from
  scratch, gets `offline_guard_env()` merged in, so both are guarded under
  `SF_OFFLINE=1`.
- The Discord bot tests (`test/unit/discordbot`) never connect to Discord.
  They run the bot's commands with fake interactions
  (`test/unit/discordbot/helpers.py`) that record every reply, over the MCP
  fixture database. `/sf-submit` tests scan IP addresses or usernames, so
  the target policy needs no DNS lookup, and they replace the backend's
  `start_scan`. `/sf-batch` tests (`test_batch.py`) replace the policy's
  resolver, so host names resolve to a public address without DNS. A
  `conftest.py` makes `subprocess.Popen` fail in the direct backend, so no
  bot test can start a real scan, which would query real sources.
  `test/integration/test_sfdiscord.py` runs
  `sfdiscord.py --check`, which stops before connecting.


## Offline guard (`SF_OFFLINE=1`)

With `SF_OFFLINE=1` in the environment (the `tests` job of `tests.yaml` sets
it), `test/conftest.py` fails any test in `test/unit` or `test/integration`
(not `test/integration/modules`) that connects to, sends to, or looks up a
host beyond loopback:

```
SF_OFFLINE=1 uv run pytest -n 4 --dist loadfile test/unit test/integration --ignore=test/integration/modules
```

`./test/run` sets `SF_OFFLINE=1` unless it is already set; `SF_OFFLINE=0 ./test/run` runs without the guard.

- An audit hook (`sys.addaudithook`) sees every `socket.connect`,
  `sendto`/`sendmsg`, `getaddrinfo`, `gethostbyname(_ex)`, `gethostbyaddr`
  and `getnameinfo` of the test process, in every thread. What passes:
  connections to loopback addresses, lookups of `localhost` and of numeric
  addresses (which need no lookup), and reverse lookups of `127.0.0.1` and
  `::1`; the hosts file answers those on every machine. Anything else raises
  as if the network were down (`gaierror`, `herror`, `ENETUNREACH`), and the
  test is failed with a list of what it tried, even when the code under test
  swallowed the error. That includes names such as `app.localhost` or
  `localhost.localdomain` and reverse lookups of other loopback addresses:
  glibc sends those to the DNS server unless the hosts file or a local
  resolver answers them, so they work on some machines and fail offline.
  Port 53 is blocked on loopback too: a DNS query to a local stub resolver
  (127.0.0.53 on Ubuntu) still asks the internet.
- Proxy settings in the caller's environment (`HTTPS_PROXY`, `http_proxy`,
  `ALL_PROXY` and the rest that `requests` reads) are removed at start-up,
  for the test processes and the processes they start: through a proxy on
  loopback, a request would leave the machine while the guard saw only a
  loopback connection.
- Python processes a test starts are guarded too. `test/conftest.py` puts
  `test/fixtures/offline_guard` first on `PYTHONPATH`, so every child
  interpreter (`sf.py`, `sfcli.py` and the MCP server run with
  `subprocess`, scanners the web UI starts with multiprocessing's spawn)
  imports its `sitecustomize.py`, which installs the same check and writes
  what it blocked to a file the test process reports against the running
  test. Use from a process that outlives its test is reported against the
  next test in that worker, marked as such. A child inherits the guard
  through `SF_OFFLINE`, `SF_OFFLINE_REPORT` and `PYTHONPATH`: a test that
  builds a subprocess's environment from scratch (`env={...}` rather than
  `dict(os.environ, ...)`) should merge in `offline_guard_env()` from
  `test.conftest` (`env = {**offline_guard_env(), 'SPIDERFOOT_DATA': ...}`),
  or that child is not guarded. A process started with `python -I` or `-E`
  ignores `PYTHONPATH` and is not guarded either, nor is a program that is
  not Python (a tool binary); the tool wrappers' tests replace `Popen` or
  `subprocess.run` with a fake instead of running the tool.
- It needs no network namespace, so it works on GitHub's runners (which do
  not allow unprivileged user namespaces). Locally, `unshare -rn` gives a
  second opinion, running the suite with only loopback up (call the venv's
  Python directly; `uv run` may want the network to sync):
  `unshare -rn sh -c 'ip link set lo up && .venv/bin/python -m pytest -n 4 --dist loadfile test/unit test/integration --ignore=test/integration/modules'`.
- It does not cover `test/live` and `test/integration/modules`, which need
  the internet; do not set it for them.

When it fails a test, mock what the test reached (`responses` for
`fetchUrl`, `mock.patch('socket.gethostbyname_ex')` and friends for the
resolvers, `ModuleHarness` for modules), seed a subprocess's cache with
`seed_offline_cache`, and move a check of the real service to `test/live`
(as `test/live/test_live_sflib_network.py` does for sflib's `fetchUrl` and
resolvers).


## Module tests and the offline harness

Each module has `test/unit/modules/test_sfp_<module>.py`. Its `handleEvent()`
tests use `ModuleHarness` from `test/unit/modules/harness.py`. While a harness
is open, nothing can reach the network: `fetchUrl`, `resolveHost`,
`resolveHost6`, `resolveIP`, `cacheGet` and `cachePut` on its `SpiderFoot`
object are replaced, and every socket entry point raises `NetworkBlocked`.
The autouse fixture in `test/unit/modules/conftest.py` closes any harness a
test leaves open, and a constructor that raises (a bad route pattern, a module
whose `setup()` fails) closes its harness itself, so the network is never left
blocked for the tests that follow, including in `test/live`.

```python
from test.unit.modules.harness import ModuleHarness, fixture_json

with ModuleHarness(sfp_example, self.default_options, opts={'api_key': 'k'}) as h:
    h.route(r'api\.example\.com/v1/ip/1\.2\.3\.4', json=fixture_json('sfp_example/ip.json'))
    h.dns_answer('A', 'spiderfoot.net', ['192.0.2.1'])
    events = h.run('IP_ADDRESS', '1.2.3.4')
    self.assertIn('ASN 1234', h.data('BGP_AS_MEMBER'))
```

- `h.route(pattern, resp=None, *, json=, text=, code=, headers=, method=, times=, realurl=)`
  answers fetches whose URL matches the regular expression `pattern`. Routes
  are tried in order. `resp` can be a full response dict (see `response()`)
  or a callable `(url, kwargs) -> dict`. `method` is `'GET'`, `'POST'` or
  `'HEAD'`, and `times` limits how often a route answers. An unrouted fetch is
  recorded in `h.unmatched` and answered like an unreachable site
  (`code=None`). With `strict=True` it raises `AssertionError` instead.
- `h.dns_answer(kind, name, answers)` answers SpiderFoot's own resolvers:
  `'A'` (`resolveHost`), `'AAAA'` (`resolveHost6`) and `'PTR'` (`resolveIP`).
  The stand-ins take the same arguments as sflib's (`quiet=True` and so on)
  and record every call in `h.lookups` as `{'kind': 'A', 'name': ...,
  'quiet': False}`. With `sflib_resolvers=True` sflib's own resolver code runs
  on top of those answers, so a test can check what it logs.
- `h.dns_server(responses)` is for modules that query their own nameservers
  with dnspython. Until the harness closes, `dns.resolver.Resolver` and the
  default resolver behind `dns.resolver.resolve()` are replaced by a replay of
  captured answers, keyed `'<nameserver> <qname> <rdtype>'` (`'*'` matches any
  nameserver). NOERROR returns an `Answer`, following CNAME chains, or raises
  `NoAnswer`. NXDOMAIN raises `NXDOMAIN` carrying the reply. SERVFAIL and
  REFUSED move on to the next nameserver. A nameserver with no captured
  answer is treated as timing out, so the next one is tried, and when none
  answers the call raises `LifetimeTimeout` (or `NoNameservers` if every
  nameserver failed outright). It returns the replay: `queries` lists every
  `(nameserver, qname, rdtype)` asked (`h.dns_queries` is the same list) and
  `unanswered` the ones that timed out. `dns_reply(qname, rdtype, answers,
  rcode)` builds a synthetic reply.
- Modules that fetch, read the cache or resolve in `setup()`: pass
  `routes=[(pattern, resp), ...]` and `cache={...}` to the constructor, or
  build the harness with `setup=False`, add routes and DNS answers, then call
  `h.setup()`. `run()` sets up a deferred harness itself, and `h.setup(opts=...)`
  sets the module up again from its default options.
- Results: `h.run()` returns the events one call emitted. `h.emitted(type)`,
  `h.data(type)` and `h.types()` cover everything emitted so far, `h.requests`
  and `h.urls()` every fetch, and `h.cache` the cache. `h.event(type, data,
  source=)` builds an event parented to the scan's ROOT event (`h.root`).
- Emitted events go through the module's real
  `SpiderFootPlugin.notifyListeners()` and are collected from the queue it
  hands them to, as in a threaded scan. Anything that is not a
  `SpiderFootEvent` raises `TypeError`, the output filter applies, and
  nothing is emitted once the scan is stopping. A module in errorState still
  delivers what it has gathered. `real_notify=False` collects whatever the
  module emits without those checks.
- Options never leak: every `setup()` starts from a copy of the module's
  class-level `opts`.

`test/unit/modules/test_harness.py` covers every feature, using small probe
modules defined in that file.


## Fixtures

Captured responses live in `test/unit/modules/fixtures/<module>/` and are
read with `fixture_text()`, `fixture_json()` or `fixture_path()`. Fixtures are
real responses from the service, trimmed but not otherwise edited. Each test
file starts with a comment that says where every fixture came from, how it was
captured and when, e.g.:

```
# Fixtures (sfp_quad9/):
#   responses.json - real answers from Quad9 (9.9.9.9), captured with dnspython
#   dns.query.udp() on 2026-11-29: ...
```

Anything synthesised, such as a response for an error a service cannot be
made to return, is labelled as synthetic there. DNS fixtures for
`h.dns_server()` are JSON files with a `responses` object mapping
`'<nameserver> <qname> <rdtype>'` to the reply as dns.message text. Capture
them with:

```python
import dns.message, dns.query
reply = dns.query.udp(dns.message.make_query('example.com', 'A'), '9.9.9.9', timeout=5)
print(reply.to_text())
```

Never commit an API key, session cookie or personal data in a fixture.
Replace them with placeholders.


## Live source checks

`test/live/test_live_sfp_<module>.py` checks that each source still serves the
response shapes its module parses. The tests are skipped unless `SF_LIVE=1`:

```
SF_LIVE=1 uv run pytest test/live -n 8
SF_LIVE=1 SF_KEY_SHODAN=... uv run pytest test/live/test_live_sfp_shodan.py
```

A failure means a source changed or went away. The offline module test keeps
the parsing logic pinned until the module is updated. Helpers are in
`test/live/conftest.py`:

- `live_key('NAME')` returns `SF_KEY_NAME` from the environment, or skips the test.
- `live_fetch(url, ...)` fetches through `SpiderFoot.fetchUrl` with SpiderFoot's
  default options and its default User-Agent (`UA`, the shipped
  `DEFAULT_USER_AGENT`), so a source that starts refusing what scans send
  fails here.
- An autouse fixture closes any `ModuleHarness` a live test left open, as
  `test/unit/modules/conftest.py` does for the unit tests. The tool wrapper
  checks (`tool_userscanner`, `tool_ghunt`) run their module in a harness.

Checks that drive external tools need the tool's path: `SF_TOOL_USERSCANNER`,
`SF_TOOL_GHUNT`, plus `SF_GHUNT_HOME` and `SF_GHUNT_TEST_EMAIL` for GHunt's
profile check. Those tools are not installed in CI, so these checks skip
there. `SF_SOCIALLINKS_DOMAIN` sets the API domain Social Links issued with
your key when it is not `osint.rest`.

### In CI

`.github/workflows/live-sources.yaml` runs `test/live` every Monday at 05:17
UTC and on demand (Actions, "Live sources", "Run workflow", with optional
extra pytest arguments, split like shell words, e.g. `-k 'shodan or censys'`).
It uploads `live-results.xml` (JUnit) as the `live-results` artifact and lists
failed checks in the job summary. Keys come from repository secrets of the
same name (Settings, Secrets and variables, Actions). A secret that is not set
reaches the tests as an empty string, and the check that needs it skips. The
secrets are only exposed to the pytest step. The log masks secret values but
an artifact does not, so that step replaces every `SF_KEY_*` value (also
URL-encoded), the `SF_FORUM_SOCKS` and `SF_SOCIALLINKS_DOMAIN` values, the
cookie values of `SF_FORUM_COOKIES`, and the SearXNG header value (and its
token), password and basic-auth token on their own, with `***` in
`live-results.xml` before it is uploaded. A setting that is not secret
therefore never gets the `SF_KEY_` prefix: its value (an engine name such as
`google`) would be replaced wherever it appears, test names included. Such
settings come from repository variables (the Variables tab of the same page)
and are listed in their own table below.

The `SF_FORUM_COOKIES` secret holds the contents of the exported cookies.txt.
The step writes it to a private temporary file (mode 0600, deleted
afterwards) and passes that file's path to the tests as `SF_FORUM_COOKIES`,
which is what a local run expects. Clearance cookies are usually bound to the
IP address of the browser that earned them, and GitHub's runners have a
different one, so the forum checks fail on a challenge unless
`SF_FORUM_SOCKS` routes them through that browser's egress.
Without such a proxy, leave `SF_FORUM_COOKIES` unset so they skip, and run
them locally (docs/forum-sessions.md). `SF_FORUM_DELAY` and
`SF_FORUM_KNOWN_<KEY>` are not mapped, so CI uses their defaults.

When a live test starts reading a new key or setting, map it in
`live-sources.yaml` (`secrets.` for a key, `vars.` for a setting that is not
secret) and add it below. The "Live-source secrets and settings are mapped"
step of the lint job in `tests.yaml` reads every `live_key()` name and every
`os.environ` / `os.getenv` read of an `SF_*` name in `test/live` (also
`'SF_X' in os.environ`, and f-string or concatenated names as prefixes). It
fails when an `SF_KEY_*` name is not mapped, and when any other `SF_*`
setting is neither mapped nor in the step's `UNMAPPED` allowlist of settings
CI deliberately leaves at their defaults: `SF_LIVE` (set by the workflow),
`SF_TOOL_*` and `SF_GHUNT_*` (tools not installed in CI) and `SF_FORUM_*`
(`SF_FORUM_COOKIES` is written by the step from the secret, `SF_FORUM_DELAY`
and `SF_FORUM_KNOWN_<KEY>` keep their defaults). To check locally, run that
step's script from the repository root with `uv run python -`.

| Secret | Live checks that use it |
|---|---|
| `SF_FORUM_COOKIES` | sfp_forumaccounts: the contents of cookies.txt exported from the operator's own browser session (see above) |
| `SF_FORUM_UA` | sfp_forumaccounts: the User-Agent of the browser that produced `SF_FORUM_COOKIES` |
| `SF_FORUM_SOCKS` | sfp_forumaccounts, optional: a SOCKS5 proxy (`<host>:<port>`) on the egress the clearance cookies are bound to |
| `SF_KEY_ABSTRACTAPI_COMPANY` | sfp_abstractapi |
| `SF_KEY_ABSTRACTAPI_IPGEO` | sfp_abstractapi |
| `SF_KEY_ABSTRACTAPI_PHONE` | sfp_abstractapi |
| `SF_KEY_ABUSECH` | sfp_abusech, sfp_threatfox |
| `SF_KEY_ABUSEIPDB` | sfp_abuseipdb |
| `SF_KEY_ABUSIX` | sfp_abusix |
| `SF_KEY_BITCOINWHOSWHO` | sfp_bitcoinwhoswho |
| `SF_KEY_BUFFEROVER` | sfp_dnsgrep |
| `SF_KEY_BUILTWITH` | sfp_builtwith |
| `SF_KEY_C99` | sfp_c99 |
| `SF_KEY_CENSYS` | sfp_censys |
| `SF_KEY_CERTSPOTTER` | sfp_certspotter |
| `SF_KEY_CHAINABUSE` | sfp_bitcoinabuse |
| `SF_KEY_CIRCLLU_LOGIN` | sfp_circllu |
| `SF_KEY_CIRCLLU_PASSWORD` | sfp_circllu |
| `SF_KEY_CLEANTALK` | sfp_cleantalk |
| `SF_KEY_CLEARBIT` | sfp_clearbit |
| `SF_KEY_DEHASHED` | sfp_dehashed |
| `SF_KEY_DISCORD_BOT` | sfp_discord |
| `SF_KEY_DNSDB` | sfp_dnsdb |
| `SF_KEY_EMAILABLE` | sfp_trumail |
| `SF_KEY_EMAILREP` | sfp_emailrep |
| `SF_KEY_ETHERSCAN` | sfp_etherscan |
| `SF_KEY_FLICKR` | sfp_flickr |
| `SF_KEY_FOCSEC` | sfp_focsec |
| `SF_KEY_FRAUDGUARD_PASSWORD` | sfp_fraudguard |
| `SF_KEY_FRAUDGUARD_USER` | sfp_fraudguard |
| `SF_KEY_FULLCONTACT` | sfp_fullcontact |
| `SF_KEY_FULLHUNT` | sfp_fullhunt |
| `SF_KEY_GITHUB` | sfp_github |
| `SF_KEY_GOOGLE` | sfp_googlesearch, sfp_pastebin, sfp_socialprofiles |
| `SF_KEY_GOOGLEMAPS` | sfp_googlemaps |
| `SF_KEY_GOOGLESAFEBROWSING` | sfp_googlesafebrowsing |
| `SF_KEY_GOOGLE_CX` | sfp_googlesearch, sfp_pastebin, sfp_socialprofiles |
| `SF_KEY_GRAVATAR` | sfp_gravatar |
| `SF_KEY_GRAYHATWARFARE` | sfp_grayhatwarfare |
| `SF_KEY_GREYNOISE` | sfp_greynoise |
| `SF_KEY_HAVEIBEENPWNED` | sfp_haveibeenpwned |
| `SF_KEY_HOSTIO` | sfp_hostio |
| `SF_KEY_HUNTER` | sfp_hunter |
| `SF_KEY_HYBRID_ANALYSIS` | sfp_hybrid_analysis |
| `SF_KEY_IKNOWWHATYOUDOWNLOAD` | sfp_iknowwhatyoudownload |
| `SF_KEY_INTELX` | sfp_intelx |
| `SF_KEY_IPAPICOM` | sfp_ipapicom |
| `SF_KEY_IPINFO` | sfp_ipinfo |
| `SF_KEY_IPQUALITYSCORE` | sfp_ipqualityscore |
| `SF_KEY_IPREGISTRY` | sfp_ipregistry |
| `SF_KEY_IPSTACK` | sfp_ipstack |
| `SF_KEY_JSONWHOISCOM` | sfp_jsonwhoiscom |
| `SF_KEY_KOODOUS` | sfp_koodous |
| `SF_KEY_LEAKIX` | sfp_leakix |
| `SF_KEY_LEAKLOOKUP` | sfp_citadel |
| `SF_KEY_MALWAREPATROL` | sfp_malwarepatrol |
| `SF_KEY_METADEFENDER` | sfp_metadefender |
| `SF_KEY_MOJEEK` | sfp_mojeek, sfp_pastebin, sfp_socialprofiles: a Mojeek Search API key (storing results needs a Business or Enterprise plan) |
| `SF_KEY_NAMEAPI` | sfp_nameapi |
| `SF_KEY_NETWORKSDB` | sfp_networksdb |
| `SF_KEY_NEUTRINOAPI` | sfp_neutrinoapi |
| `SF_KEY_NEUTRINOAPI_USER` | sfp_neutrinoapi |
| `SF_KEY_NUMVERIFY` | sfp_numverify |
| `SF_KEY_ONYPHE` | sfp_onyphe |
| `SF_KEY_OPENCORPORATES` | sfp_opencorporates |
| `SF_KEY_PHISHSTATS` | sfp_phishstats |
| `SF_KEY_PROJECTDISCOVERY` | sfp_projectdiscovery |
| `SF_KEY_SEARXNG_AUTH_HEADER` | sfp_searxng, optional: an extra header (`Name: value`) for a proxy in front of the instance |
| `SF_KEY_SEARXNG_PASSWORD` | sfp_searxng, optional: the basic-auth password for a proxy in front of the instance |
| `SF_KEY_SEARXNG_URL` | sfp_searxng, sfp_pastebin, sfp_socialprofiles: the base URL of your own SearXNG instance, with json in `search.formats` and the runner's address in `pass_ip` (public instances are never used) |
| `SF_KEY_SEARXNG_USERNAME` | sfp_searxng, optional: the basic-auth user for a proxy in front of the instance |
| `SF_KEY_SECURITYTRAILS` | sfp_securitytrails |
| `SF_KEY_SEON` | sfp_seon |
| `SF_KEY_SHODAN` | sfp_shodan |
| `SF_KEY_SNOV_ID` | sfp_snov |
| `SF_KEY_SNOV_SECRET` | sfp_snov |
| `SF_KEY_SOCIALLINKS` | sfp_sociallinks |
| `SF_KEY_SPAMHAUS_DQS` | sfp_spamhaus |
| `SF_KEY_SPUR` | sfp_spur |
| `SF_KEY_TELEGRAM_BOT` | sfp_telegram |
| `SF_KEY_TEXTMAGIC` | sfp_textmagic |
| `SF_KEY_TEXTMAGIC_USERNAME` | sfp_textmagic |
| `SF_KEY_TWILIO_SID` | sfp_twilio |
| `SF_KEY_TWILIO_TOKEN` | sfp_twilio |
| `SF_KEY_VIEWDNS` | sfp_reversewhois, sfp_viewdns |
| `SF_KEY_VIRUSTOTAL` | sfp_virustotal |
| `SF_KEY_WHATCMS` | sfp_whatcms |
| `SF_KEY_WHOISOLOGY` | sfp_whoisology |
| `SF_KEY_WHOXY` | sfp_whoxy |
| `SF_KEY_WIGLE` | sfp_wigle |
| `SF_KEY_XFORCE` | sfp_xforce |
| `SF_KEY_XFORCE_PASSWORD` | sfp_xforce |
| `SF_KEY_YOUTUBE` | sfp_youtube |
| `SF_KEY_ZETALYTICS` | sfp_zetalytics |
| `SF_SOCIALLINKS_DOMAIN` | sfp_sociallinks, optional: the API domain that came with `SF_KEY_SOCIALLINKS` (default `osint.rest`) |

| Variable | Live checks that use it |
|---|---|
| `SF_SEARXNG_ENGINES` | sfp_searxng, optional: the engines your instance should ask, comma-separated (sfp_searxng's `engines` option; empty asks the instance's defaults) |


## Lint

flake8 is configured in `setup.cfg`. The selected families and the plugins
that provide them are: C (mccabe), E/W (pycodestyle), F (pyflakes),
B/B9 (flake8-bugbear), DAR (darglint), DUO (dlint), R (flake8-return),
A (flake8-builtins), S (flake8-bandit), Q0 (flake8-quotes),
SIM (flake8-simplify) and SFS (flake8-sfs). Policies worth knowing:

- darglint runs with `strictness=long`. A docstring with no sections passes,
  but any `Args`/`Returns`/`Raises` section must be complete and correct.
- `test/*` is exempt from the security linters, bandit (S) and dlint (DUO),
  matching `./test/bandit` (bandit itself, run by hand, not in CI), which
  scans only shipped code: the top-level scripts, `spiderfoot/` and
  `modules/`. Fake credentials,
  `0.0.0.0` block answers, temp paths, `subprocess` launches of `sf.py`,
  seeded `random` data, `ssl.CERT_NONE` in assertions about what a module
  configures and XML parsing of captured fixtures are normal in tests.
- `modules/sfp_tool_*.py` skip S404 and S603: a tool wrapper exists to run
  its tool as a subprocess with an argument list (never a shell), so those
  two fire on every wrapper by design. The other bandit checks still apply.
- flake8 applies only the longest `per-file-ignores` pattern that matches a
  file, so a file entry must repeat the codes of its directory entry.

Lint is blocking for errors only:

- **Blocking:** syntax errors and pyflakes (`--select=E9,F`), which is what
  `./test/run` runs and what the `lint` job fails on. The tree passes this
  (2026-11-29).
- **Advisory:** the full rule set (`./test/run --full-lint`). In CI it is a
  step that may fail without failing the job, and it lists violations per file
  in the job summary. A backlog of a few hundred violations remains, spread
  over `modules/` (the largest share), `spiderfoot/` (about half of that in
  `spiderfoot/mcp/`), the top-level scripts and the tests (mostly the
  database, web UI and MCP tests). The largest groups are bugbear's B036
  (`except BaseException` without re-raise), darglint's DAR101 (an
  incomplete Args section), E721 (type comparison), S105 (strings that look
  like passwords), S608 (SQL built from strings in
  `spiderfoot/mcp/backend.py`) and B908 (more than one statement in an
  `assertRaises` block). For the current numbers, run
  `uv run flake8 . --count --statistics`. When `./test/run --full-lint`
  reports none, make it blocking: remove `continue-on-error` from
  `tests.yaml` and run the full set in `./test/run`.


## Continuous integration

- `.github/workflows/tests.yaml`, on pushes and pull requests to master:
  - `lint` runs the blocking and advisory flake8 steps above, and checks that
    every key and `SF_*` setting the live tests read is mapped in
    `live-sources.yaml` or allowlisted (see "In CI" above).
  - `tests` runs `uv sync --locked` on Python 3.12, then
    `pytest -n auto --dist loadfile test/unit test/integration` with
    `SF_OFFLINE=1` (see "Offline guard" above), skipping
    `test/integration/modules` and `test/live`. It uploads `test-results.xml`
    and `coverage.xml`.
- `.github/workflows/live-sources.yaml` runs the live layer weekly; see above.
- `.github/workflows/codeql-analysis.yml` runs CodeQL (Python, no build) on
  pushes, pull requests and weekly.

uv is pinned in the workflows (`UV_VERSION`). Bump it together with any
`uv.lock` format change.


## Acceptance tests

These check the web interface end to end against a running server, so they
are run by hand.

Their tools (Robot Framework, its Selenium library and Playwright) are
listed in `test/acceptance/requirements.txt`, not in the project's
dependencies. `uv run --with-requirements` layers them over the project
environment for one run and leaves `.venv` as it is.

`test/acceptance/scan.robot` is a Robot Framework suite. Start the web
interface on the default port, then run `test/acceptance/run`, which passes
its arguments to robot (override `BROWSER` if necessary):

```
uv run python ./sf.py -l 127.0.0.1:5001
./test/acceptance/run --variable BROWSER:Firefox
```

The Playwright scripts (`flows.py`, `graph.py`, `screenshots.py`, with
`seed.py` for synthetic data) drive the web UI on a private port and data
directory; `docs/ui.md` describes the seeded data and what each script
checks. `seed.py` stores the large synthetic scan with the whole
configuration a scanner stores (every module's options, about 700 keys) and
made-up secrets (`SEEDED_SECRETS`: a SOCKS password, API keys, a URL with a
password, an auth header). The `scan-settings` and `scan-settings-all`
states of `screenshots.py` (the latter pages through every row) fail if any
part of a seeded secret (`SEEDED_SECRET_PARTS`) reaches the page.
Install the browser once, then run them the same way:

```
uv run --with-requirements test/acceptance/requirements.txt playwright install chromium
uv run --with-requirements test/acceptance/requirements.txt \
  python test/acceptance/flows.py --base http://127.0.0.1:5101
```
