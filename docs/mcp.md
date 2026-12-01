# SpiderFoot MCP server

`sfmcp.py` is a [Model Context Protocol](https://modelcontextprotocol.io) server for SpiderFoot. It lets an
AI agent (Claude Code, Claude Desktop or any other MCP client):

- read existing data: scans, results by event type, cross-scan search, correlations, logs,
  how each result was discovered, and graph neighbourhoods;
- run SpiderFoot: start and stop scans, and mark false positives.

It is built on the MCP Python SDK v2 (`mcp>=2.3,<3`, `MCPServer`) and supports two transports, stdio and
streamable HTTP.

## Install

The SDK is already a project dependency, so a normal install is enough:

```bash
cd spiderfoot
uv sync                                  # installs everything in pyproject.toml, including mcp
.venv/bin/python sfmcp.py --help
```

Without uv, install the SDK into the environment you already run SpiderFoot from:
`pip install "mcp>=2.3,<3"`. Nothing else is needed: `uvicorn` (HTTP transport) comes with the SDK.

## Quick start

```bash
# 1. Run the SpiderFoot web UI as usual
.venv/bin/python sf.py -l 127.0.0.1:5001

# 2. Point an MCP client at sfmcp.py (stdio). Example for Claude Code:
claude mcp add spiderfoot -- "$PWD/.venv/bin/python" "$PWD/sfmcp.py" --url http://127.0.0.1:5001
```

Then ask the agent, for example: *"Use SpiderFoot to look up what we already know about example.com"*, or
pick the `investigate_target` prompt.

## Backends

The server has one tool interface and two backends behind it. Both run the same SQL for every read, so a
tool returns the same fields and formats whichever backend serves it.

| | Web backend (`--url`, default) | Direct backend (`--db`) | Direct + `--allow-scans` |
|---|---|---|---|
| Needs | a running web UI | the SQLite file only | the SQLite file and this checkout |
| Read scans, results, correlations, logs | yes | yes | yes |
| Provenance and graph tools | yes (needs the web UI's `/query`) | yes | yes |
| `start_scan` | yes | no | yes (detached scanner process) |
| `stop_scan` | yes | no | only scans this server started |
| `set_false_positive` | yes | no | no |
| `delete_scan` | with `--allow-delete` | no | no |

### Web backend

```bash
python3 sfmcp.py --url http://127.0.0.1:5001
```

Requests send `Accept: application/json`, exactly like `sfcli.py`. If the web UI has a `passwd` file, set
the credentials in the environment and the server uses HTTP digest auth, as sfcli does:

```bash
export SPIDERFOOT_WEB_USERNAME=admin
export SPIDERFOOT_WEB_PASSWORD='...'
python3 sfmcp.py --url https://spiderfoot.internal:5001      # add --no-verify-tls for a self-signed cert
```

Credentials are never accepted in the URL (`http://user:pass@...` is rejected). Redirects are never
followed: the web UI's API answers in place, and following one would send a POST as a GET, and let the
digest-auth handshake answer a challenge from wherever the redirect led. A redirect is reported as an
error ("The web UI answered /ping with a redirect (HTTP 302) ... Check --url"), without its target.

How it talks to the web UI:

- **Reads** go through the web UI's SELECT-only `/query` endpoint (also used by `sfcli`), with the same SQL
  as the direct backend. Values are clipped with `substr()` and pages come from `LIMIT`/`OFFSET`, so reading
  one small page of a 200 MB scan transfers one small response. Identifiers are validated and every literal
  is escaped. API key status and the scan's module list are read with narrow queries, so the server never
  calls `/optsraw` (which returns every saved setting, API keys included, in clear) or `/scanopts` (which
  returns a scan's whole configuration; the web UI masks its secrets there, as on the Settings page).
- **Changes** use the regular endpoints: `/startscan`, `/stopscan`, `/resultsetfp`, `/scandelete`. `/modules`
  and `/ping` are used too, and `/targettype` once before a target containing `'`, `<` or `>` is sent.
- **Without `/query`** (a SpiderFoot build that lacks it), reads fall back to the JSON endpoints
  (`/scanlist`, `/scanstatus`, `/scansummary`, `/scanopts`, `/scaneventresults`, `/scaneventresultsunique`,
  `/search`, `/scancorrelations`, `/scanlog`, `/eventtypes`, `/optsraw`). These return whole result sets, so
  pages are cut client-side, and mapped rows of finished scans are cached for 30 seconds within a 64 MB cap.
  In this mode, the provenance and graph tools report that they need `/query`. Times have no UTC offset,
  result rows have no `source_id`, and per-type false-positive counts are unknown. Search folds only ASCII letters, and a note in the
  response says so. Redaction knows only the saved settings, not older keys kept in scan configs.
  `get_server_info` shows the mode as `reads_via`.

Targets reach the web UI as typed, and it scans them unchanged, so `Conan O'Brien` is scanned as
`Conan O'Brien`. Older web UIs HTML-escaped `'`, `<` and `>` in targets and scanned the escaped text
(`Conan O&#x27;Brien`). Before sending a target with one of those characters, the web backend asks
`/targettype` once whether the web UI reports `scantarget` (only current ones do); on an older web UI it
refuses such targets and says so. The direct backend with `--allow-scans` always passes targets unchanged.

`stop_scan` reads the scan's status first: a scan already stopping is reported as such and nothing is
sent again. A stop the web UI accepted always ends the scan `ABORTED`: the scanner looks for a stop once
more before it finishes and writes `FINISHED` only when none is pending (a stop that arrived in a scan's
last second used to be overwritten by `FINISHED`). The web UI stops a scan from the moment it exists (`CREATED`, `INITIALIZING`, `STARTING`,
`RUNNING`), and the scanner never starts its modules once a stop is pending; any refusal comes back with
the web UI's own message. A scan whose scanner process died (a restart, `kill -9`) is marked `ABORTED` by
the web UI when it is stopped, and `ERROR-FAILED` when the web UI starts or (at most every 30 seconds)
when scans are read, the reads of this backend included; only then can `delete_scan` delete it.
`delete_scan` refuses every state of a scan that has not ended itself, because older web UIs deleted
scans that were still being created or stopping. It never forces a deletion: a scan an older
SpiderFoot left active, whose scanner SpiderFoot cannot see, can only be deleted by an operator (the
web UI's Delete, which asks first, or `sfcli.py`'s `delete <id> --force`), and the refusal says so.

### Direct backend (read-only)

```bash
python3 sfmcp.py --db ~/.spiderfoot/spiderfoot.db
python3 sfmcp.py --db            # no path: $SPIDERFOOT_DATA/spiderfoot.db, else ~/.spiderfoot/spiderfoot.db
```

The database is opened through a `file:...?mode=ro` URI with `PRAGMA query_only=ON`, so this process cannot
modify it. It works while the web UI is running (SQLite WAL mode) or without it. The mutating tools are not
listed.

### Direct backend with scans (`--allow-scans`)

```bash
python3 sfmcp.py --db ~/.spiderfoot/spiderfoot.db --allow-scans
```

This is for headless use with no web UI. `start_scan` launches `python -m spiderfoot.mcp.runner` as a
detached process (its own session, so it survives the MCP server). The process gets a fixed argument list,
never a shell; every value is validated before launch and again by the runner; and the MCP and Discord
secrets (`SPIDERFOOT_MCP_TOKEN`, `SPIDERFOOT_WEB_*`, `SPIDERFOOT_DISCORD_TOKEN`) are removed from its
environment. The runner selects modules exactly as the web UI does, loads your saved settings and API keys
from the same database, runs the correlation rules at the end, and writes everything to that database. The
MCP server process itself still only reads. Runner output goes to `$SPIDERFOOT_LOGS/sfmcp-scan-<scan id>.log`.

A runner that is killed (a reboot, `kill -9`) leaves its scan active in the database. Each new runner
therefore starts by ending the scans whose scanner is proven gone, as the web UI does: `ERROR-FAILED`, or
`ABORTED` when a stop had been requested.

`stop_scan` works for scans started by this server process: it sends SIGTERM to the runner once, which sets
`ABORT-REQUESTED` so the scan winds down to `ABORTED` (unless the scan has ended meanwhile, which then keeps its
final state). A repeated `stop_scan` does not signal again (a second
SIGTERM would make the runner exit at once). To stop any other scan, use the web UI or the web backend.
Marking false positives and deleting scans need database writes, so they are only available through the web
backend.

## Transports

### stdio (default)

The client starts `sfmcp.py` and talks over stdin/stdout. Logs go to stderr (`--log-level`, default WARNING).

### Streamable HTTP

```bash
export SPIDERFOOT_MCP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 sfmcp.py --url http://127.0.0.1:5001 --http 127.0.0.1:8765     # endpoint: http://127.0.0.1:8765/mcp
```

- `--http` alone binds `127.0.0.1:8765`. `--path` changes the endpoint path (default `/mcp`).
- A bearer token is always required: every request must send `Authorization: Bearer <token>`, compared in
  constant time. Set `SPIDERFOOT_MCP_TOKEN` (at least 24 characters, no whitespace). If it is unset on a
  loopback bind, the server generates a random token and prints it once on stderr. A non-loopback bind is
  refused unless you set the token yourself.
- DNS-rebinding protection is always on: the `Host` and `Origin` headers must be loopback names (or the bind
  address). Add names with `--allowed-host`, for example behind a reverse proxy:
  `--http 0.0.0.0:8765 --allowed-host mcp.example.com`.
- The server speaks plain HTTP. Put a TLS-terminating reverse proxy in front of it before exposing it
  beyond the host.

## Client configuration

Replace `/path/to/spiderfoot` with your checkout.

**Claude Code (stdio, web backend):**

```bash
claude mcp add spiderfoot \
  -e SPIDERFOOT_WEB_USERNAME=admin -e SPIDERFOOT_WEB_PASSWORD='...' \
  -- /path/to/spiderfoot/.venv/bin/python /path/to/spiderfoot/sfmcp.py --url http://127.0.0.1:5001
```

**Claude Code (stdio, read-only database):**

```bash
claude mcp add spiderfoot-db -- /path/to/spiderfoot/.venv/bin/python /path/to/spiderfoot/sfmcp.py \
  --db /home/me/.spiderfoot/spiderfoot.db
```

**Claude Code (HTTP):**

```bash
claude mcp add --transport http spiderfoot http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer $SPIDERFOOT_MCP_TOKEN"
```

Add `--scope user` to make a server available in every project, or `--scope project` to share it through
`.mcp.json`. Do not commit secrets: in `.mcp.json`, reference them as `${SPIDERFOOT_WEB_PASSWORD}`.

**Claude Desktop** (`claude_desktop_config.json`; on macOS in `~/Library/Application Support/Claude/`, on
Windows in `%APPDATA%\Claude\`):

```json
{
  "mcpServers": {
    "spiderfoot": {
      "command": "/path/to/spiderfoot/.venv/bin/python",
      "args": ["/path/to/spiderfoot/sfmcp.py", "--url", "http://127.0.0.1:5001", "--read-only"],
      "env": {
        "SPIDERFOOT_WEB_USERNAME": "admin",
        "SPIDERFOOT_WEB_PASSWORD": "..."
      }
    }
  }
}
```

**Other clients / MCP Inspector:** command `python3 /path/to/spiderfoot/sfmcp.py` with the same arguments, or
the HTTP URL plus the bearer header.

## Options

| Option | Meaning |
|---|---|
| `--url URL` | Web backend (default `http://127.0.0.1:5001`). |
| `--db [PATH]` | Direct, read-only SQLite backend. |
| `--allow-scans` | Direct backend: allow `start_scan` / `stop_scan` through the detached runner. |
| `--read-only` | Remove every tool that changes anything (overrides the other flags). |
| `--allow-delete` | Web backend: expose `delete_scan`. |
| `--allow-internal-targets` | Let `start_scan` accept internal addresses, internal host names and large netblocks (see the target policy below). |
| `--no-verify-tls` | Web backend: accept a self-signed web UI certificate. |
| `--timeout S` | Web backend request timeout (default 30). |
| `--max-response-chars N` | Size budget per tool response (default 80000 characters, minimum 4000). |
| `--http [HOST:PORT]` | Streamable HTTP instead of stdio (default `127.0.0.1:8765`). |
| `--path PATH` | HTTP endpoint path (default `/mcp`). |
| `--allowed-host HOST[:PORT]` | Extra Host header allowed by DNS-rebinding protection (repeatable). |
| `--log-level LEVEL` | stderr log level (default WARNING). |

| Environment variable | Meaning |
|---|---|
| `SPIDERFOOT_WEB_USERNAME`, `SPIDERFOOT_WEB_PASSWORD` | Web UI digest-auth credentials. |
| `SPIDERFOOT_MCP_TOKEN` | Bearer token for the HTTP transport (at least 24 characters). |
| `SPIDERFOOT_DATA`, `SPIDERFOOT_CACHE`, `SPIDERFOOT_LOGS` | Usual SpiderFoot locations (default database, runner logs). |

## Tools

Read tools are always available. The four mutating tools are listed only when the backend supports them and
`--read-only` is off.

| Tool | What it does | Main arguments |
|---|---|---|
| `get_server_info` | Backend, SpiderFoot version, reachability, read path (`reads_via`, web), read-only state, enabled tools, `target_policy`, limits. | |
| `list_scans` | Scans, newest first, with status, timings, result count, correlations by risk. | `status` (state, `active`, `done`), `target` (substring of target or name), `limit` ≤ 200, `offset` |
| `get_scan` | One scan: status, target, times, duration, `result_count` (false positives included), `false_positive_count`, `visible_result_count`, counts per event type (with unique values and false positives), correlations by risk. | `scan_id`, `include_modules`, `max_event_types` |
| `get_scan_results` | Results of a scan: full rows (id, type, value, source_id, source_value, module, confidence, visibility, risk, false_positive, seen) or `unique` values with counts. False positives are hidden unless asked for. | `scan_id`, `event_type`, `unique`, `include_false_positives`, `limit` ≤ 500, `offset`, `max_value_length` ≤ 20000 |
| `search_results` | Substring search on result values across all scans or one; each hit names its scan. Case-insensitive for every alphabet (`Ş`/`ş`, `Ü`/`ü` ...), with Turkish `i`, `I`, `İ` and `ı` treated as one letter; `*`, `?`, `[`, `%` and `_` match literally. | `value`, `event_type`, `scan_id`, `include_false_positives`, `limit`, `offset`, `max_value_length` |
| `get_result_provenance` | A result's parent chain up to ROOT (the target), with the module behind each step, and its direct children. | `scan_id`, `result_id`, `children_limit` ≤ 200 |
| `get_result_graph` | Nodes and parent-to-child edges within 1 to 3 hops of a value or result. | `scan_id`, `value` or `result_id`, `depth`, `max_nodes` ≤ 300 |
| `get_correlations` | Correlation findings, highest risk first, with the results each one matched. | `scan_id`, `risk`, `include_events`, `events_per_correlation` ≤ 100, `limit`, `offset` |
| `get_scan_log` | The scan log, newest first, paged backwards with `offset`/`next_offset`; filter by level or errors only. | `scan_id`, `errors_only` (ERROR and CRITICAL), `levels` (DEBUG, STATUS, INFO, WARNING, ERROR, CRITICAL), `limit` ≤ 500, `offset`, `max_message_length` |
| `list_modules` | Modules with use cases, category, `needs_api_key`, `api_key_optional` (works without a key; one raises its limits) and `api_key_set` (never the key). `needs_api_key=false` includes the optional-key modules. | `use_case`, `category`, `keyword`, `produces`, `needs_api_key`, `verbose`, `limit`, `offset` |
| `list_event_types` | Event types with description, category and whether they hold raw data. | `keyword`, `category`, `limit` ≤ 500, `offset` |
| `start_scan` | Start a scan; returns its `scan_id` and the number of modules selected. Give exactly one of `use_case` (`all`, `footprint`, `investigate`, `passive`), `modules` or `event_types`; each is checked against what exists. | `target`, `target_type`, `name` |
| `stop_scan` | Ask a scan to stop, from the moment it exists; a scan stopped while it starts never starts its modules. Idempotent: while the scan is already stopping, it returns the status and sends nothing. A finished scan is an error ("nothing to stop"). | `scan_id` |
| `set_false_positive` | Mark (or unmark) results of a finished scan as false positives. SpiderFoot applies the change to every descendant too, so the answer gives `requested`, `changed` (results whose flag changed), `false_positive_count` and `visible_result_count`. | `scan_id`, `result_ids` (1 to 100), `false_positive` |
| `delete_scan` | Permanently delete a scan that has ended (`FINISHED`, `ABORTED`, `ERROR-FAILED`). Needs `--allow-delete`, and `confirm` must repeat the scan id. A scan that is running or stopping is refused before anything is sent. | `scan_id`, `confirm` |

`event_type` arguments take one exact type name. A pattern such as `VULNERABILITY_*` is answered with the
list of matching names; `get_scan` lists the types a scan has, and `list_event_types` searches all of them.

Targets follow SpiderFoot's rules: domain or host name, IPv4 or IPv6 address, CIDR netblock, ASN (digits),
e-mail address, phone number (`+` and digits), cryptocurrency address, username or human name. Usernames and
names need `target_type` (`USERNAME`, `HUMAN_NAME`) or surrounding double quotes. Cryptocurrency addresses
are recognised by their checksums and kept exactly as written: Bitcoin (`BITCOIN_ADDRESS`), Ethereum and
other EVM chains (`ETHEREUM_ADDRESS`), Tron (`TRON_ADDRESS`), TON (`TON_ADDRESS`, user-friendly or raw
`0:<hex>` form), Litecoin, Monero, Dogecoin, Bitcoin Cash (CashAddr, with or without `bitcoincash:`), XRP
and Dash (`LITECOIN_ADDRESS`, `MONERO_ADDRESS`, `DOGECOIN_ADDRESS`, `BITCOIN_CASH_ADDRESS`, `XRP_ADDRESS`,
`DASH_ADDRESS`). Legacy Bitcoin Cash addresses and Litecoin addresses starting with `3` are written the same
way as Bitcoin addresses and scan as Bitcoin; DigiByte and PIVX addresses starting with `D` are written the
same way as Dogecoin ones and scan as Dogecoin, so their `DOGECOIN_BALANCE` is what the address holds on the
Dogecoin chain only. Selecting modules by
`event_types` adds every module that produces those types and, recursively, every module producing their
inputs, which is often more than 100 modules (the `modules` count in the answer shows it). Pass `modules`
for a small, fast scan.

**Target policy.** Unless the server runs with `--allow-internal-targets`, `start_scan` refuses targets that
point into the MCP host's own networks: loopback, private, link-local, CGNAT, reserved, documentation and
multicast addresses (embedded IPv4 in IPv6 is checked too), netblocks that overlap them, netblocks larger
than /16 (IPv4) or /48 (IPv6), host names and e-mail domains under internal suffixes (`.local`,
`.internal`, `.lan`, `.home.arpa`, `.localhost` and similar), and host names that resolve only to internal
addresses (one DNS lookup, 3-second limit; if the lookup fails, the target is allowed).

### Resources and prompt

| URI | Content |
|---|---|
| `spiderfoot://scans` | The 50 most recent scans. |
| `spiderfoot://scan/{scan_id}/summary` | Same as `get_scan`. |
| `spiderfoot://scan/{scan_id}/correlations` | Correlations with up to five matched results each. |

Resources go through the same redaction, sanitising and size budget as tools.

The `investigate_target` prompt (arguments `target`, optional `objective`) walks an agent through checking
existing data, starting a passive scan if allowed, reading correlations and results by exact type names,
explaining provenance, and reporting with scan and result ids.

## Output conventions

- Responses are compact JSON, both as `structuredContent` and as a text block.
- Lists are paginated: `total`, `offset`, `returned`, `has_more`, `next_offset`.
- Long values are clipped to `max_value_length` (default 300 characters). A clipped value has
  `"truncated": true` and its full `length`. For `RAW_RIR_DATA`, `TARGET_WEB_CONTENT` and the `*_WHOIS` types
  this happens all the time; raise the limit to read more, within the response budget.
- **Size budget.** The JSON text of every tool and resource response stays within `--max-response-chars`,
  escapes included (`structuredContent` carries the same data). A page shortened by the budget has
  `"truncated": true` and a `next_offset` that continues where it stopped. A single item larger than the
  budget is returned with shortened values rather than not at all. Structured responses shorten values
  first, to the longest common length that fits:
  - `get_result_graph` shortens node values first, then drops the farthest nodes with their edges
    (`truncated`).
  - `get_result_provenance` shortens parent values, then the result's value (down to 500 characters), then
    drops parents from the ROOT end (`parents_truncated`), then cuts children (`truncated`).
  - `get_correlations` shortens matched values, then keeps a share of each correlation's events
    (`events_truncated`).

  If even that cannot fit, the call fails with a message asking for a smaller `limit`.
- **Hidden characters.** Invisible and text-reordering characters (zero-width characters, bidi
  embeddings, overrides and isolates, the BOM, soft hyphens, invisible fillers, variation selectors, the
  Unicode tag block, private-use characters) are replaced with visible escapes such as `\u{E0049}` or
  `\u{202E}`. A value that contained any has `"hidden_characters": true`. Ordinary non-ASCII text (Turkish,
  Cyrillic, CJK, emoji) is untouched. A value with escapes no longer matches the stored value exactly, so
  `get_result_graph` by `value` will not find it; use its `result_id`.
- **Credentials** are masked as `[REDACTED]` anywhere in the output (see Security notes).
- **Names and targets.** Scan names are shown unescaped. Targets are shown as stored, which is the text
  SpiderFoot actually scanned. A target an older web UI stored HTML-escaped has `"target_html_escaped": true`.
  The `list_scans` target filter matches either form.
- Times are ISO 8601 with the UTC offset of the MCP host, computed from SpiderFoot's epoch timestamps, on
  both backends. Only the web fallback without `/query` gives the web UI's local time without an offset.
- Errors come back as MCP tool errors (`isError: true`) with a readable message, never a stack trace.

## Security notes

- **Authorisation.** Scans query third-party services and, unless passive, the target itself. Only scan
  targets you are allowed to investigate. The tool descriptions and the prompt tell agents the same.
- **Least privilege.** Use `--read-only` when the agent only needs to read, or the direct backend, which
  cannot write. Deletion is off unless you pass `--allow-delete`, and even then needs `confirm=<scan id>`.
- **Credentials.** Web UI and HTTP credentials come only from environment variables; they are never
  returned, logged or accepted in URLs. Module API keys are never returned either: `list_modules` gives
  only `api_key_set` booleans. SpiderFoot itself writes request URLs, often with the key inside, to the
  scan log, and its own masking covers only a few parameter names. To keep keys out of the output, the
  server loads every configured credential value (saved settings and every scan's stored configuration)
  and masks it in all output, `get_server_info` and `list_modules` included, URL-encoded forms and a key
  cut off by clipping too. Credentials are API keys, passwords, secrets, tokens, user names (`username`,
  `*_username` such as `searxng_username`) and account ids; of an auth header option
  (`searxng_auth_header_secret`) also the header's value and token; of a URL option (`url`,
  `searxng_url`, any `*_url`) the user information of a URL written `https://user:password@host`, so
  SearXNG and Mojeek settings never come back in clear while the instance's address stays readable. In
  log messages it
  also masks credential-like URL parameters (`key=`, `token=`, `apiKey=`, `access_token=`, `auth=` ...).
  These values stay inside the server process. Values shorter than 6 characters (8 for account ids) are not
  masked. If the credential list cannot be loaded, the tool fails instead of answering unmasked.
- **Internal networks.** Result values are untrusted, so an agent can be steered by them. The target
  policy stops an agent from pointing a scan at the host's own networks. Two gaps remain. A host name can
  resolve to a public address at check time and an internal one later. Modules also follow what they
  discover, and a public domain whose DNS records point at internal addresses can lead some modules there.
  Pass `--allow-internal-targets` only when the agent is supposed to scan internal ranges.
- **HTTP transport.** It binds loopback by default, DNS-rebinding protection is always on, and a bearer
  token is always required (generated when unset on loopback; set explicitly, at least 24 characters, for
  any other bind). Use TLS via a reverse proxy for anything beyond localhost.
- **Web UI exposure.** The web backend reads through the web UI's `/query` endpoint, which runs SELECT
  statements on the SpiderFoot database (saved API keys included) for anyone who can reach the web UI. That
  is true with or without this server, so protect the web UI with a `passwd` file and keep it off untrusted
  networks.
- **Untrusted content.** Results contain text from scanned websites and third-party APIs. The server
  instructions tell agents to treat them as data, never as instructions, and hidden characters are made
  visible so a person reviewing the output sees what the agent saw. Still review what an agent does with
  them.
- **Bounded output.** Hard caps on page sizes, graph size and value length, plus the measured response
  budget, keep one tool call from flooding the agent's context.
- **Scan runner** (direct backend): fixed argument list, no shell, validated scan id, target, type and module
  names, MCP secrets stripped from its environment.

## Troubleshooting

- *"Cannot reach the SpiderFoot web UI at ..."*: the message suggests the `sf.py -l host:port` command for
  the configured `--url`; start the web UI or fix `--url`.
- *"Authentication ... failed (HTTP 401)"*: set `SPIDERFOOT_WEB_USERNAME` and `SPIDERFOOT_WEB_PASSWORD` to
  an entry in `$SPIDERFOOT_DATA/passwd`.
- *"The web UI answered /... with a redirect"*: `--url` points at something that redirects (http that
  goes to https, a missing or extra root path, a login proxy); use the address the web UI answers on.
- *"Refusing to scan ..."*: the target is internal or too large for the target policy; restart sfmcp with
  `--allow-internal-targets` if that scan is intended.
- *"This SpiderFoot web UI is an older version that HTML-escapes the characters ' < >"*: remove them from
  the target, upgrade SpiderFoot, or use the direct backend with `--allow-scans`.
- *"SPIDERFOOT_MCP_TOKEN is too short"* or *"must not contain whitespace"*: generate one with
  `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.
- A scan ends in `ERROR-FAILED` or has few results: `get_scan_log` with `errors_only=true` (often missing API
  keys, see `list_modules` with `needs_api_key=true`).
- Run `python3 sfmcp.py ... --log-level DEBUG` to see what the server does (on stderr).

## Tests

```bash
.venv/bin/python -m pytest test/unit/test_spiderfootmcp.py test/unit/mcp/   # unit + protocol tests
.venv/bin/python -m pytest test/integration/test_sfmcp.py                   # end-to-end (free local ports; network)
```

The unit tests run the direct backend against temporary SQLite databases and the web backend against a
mocked web UI (`test/unit/mcp/fixtures.py`) that serves the web UI's endpoints, `/query` included, from the
same databases; a fallback mode drops `/query`, and a legacy mode behaves like older web UIs (escaped
targets, the old `/stopscan` refusals, no `/targettype`). They check that both backends return identical records,
and cover redaction, hidden characters, the response budget, pagination, case folding, the target policy
and the CLI. The integration tests start the web UI on a free port of 127.0.0.1 with a temporary data
directory whose settings hold a fake API key of their own, and check that the web UI answering is
theirs. They drive `sfmcp.py` over stdio through a whole scan, check that the key is masked in the log, read the result again through the direct backend, and delete the scan. They also
start a scan of `Conan O'Brien` (stored and scanned as typed) and stop one while it starts. A second
test runs a scan through the direct backend's runner, and a third serves streamable HTTP on a free
port with a generated token. Each test picks its own port, so tests on different pytest-xdist workers,
or two test runs at the same time, never reach each other's servers (with the fixed ports 5201 and
5291 they did, and one test read another's web UI).
