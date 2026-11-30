# Web UI

The web UI is CherryPy (`sfwebui.py`, mounted by `start_web_server` in `sf.py`) rendering Mako
templates from `spiderfoot/templates`, with plain JavaScript in `spiderfoot/static/js`. It uses
the owner's Gaia style, from Gaia II: near-black grey, a strawberry red accent, Google Sans,
flat rows split by hairlines, a pill search over a slow dot field. No CSS framework, no jQuery.

## Layout of the code

| Path | What it is |
| --- | --- |
| `templates/HEADER.tmpl` | `<head>`, the icon sprite (`<symbol id="i-…">`), the top navigation, the about dialog |
| `templates/FOOTER.tmpl` | the one-line footer, the toast region (`#toasts`), the hidden download frame (`#exportframe`) |
| `templates/newscan.tmpl` | landing: mark and target pill over the dot field, then modules by use case, required data or module |
| `templates/scanlist.tmpl` | scan list tool bar; the table is drawn by `spiderfoot.scanlist.js` |
| `templates/scaninfo.tmpl` | scan head, scan tabs, the contextual tool bar and `#mainbody`; views are drawn by `spiderfoot.scaninfo.js` |
| `templates/opts.tmpl` | settings: tool bar, module rail, one section per module |
| `templates/error.tmpl` | error and not-found page |
| `static/gaia/` | the Gaia kit, unmodified: `css/gaia.css` (tokens), `fonts/` (Google Sans, Google Sans Code, OFL licences), `js/field.js` (dot field), `js/d3.min.js` (d3 v7, ISC licence) |
| `static/css/spiderfoot.css` | everything SpiderFoot builds on the kit tokens |
| `static/js/spiderfoot.js` | shared core, `window.sf`: DOM builder, fetch, tables, values, menus, dialogs, toasts |
| `static/js/spiderfoot.newscan.js` | target type detection, module selection, form submission |
| `static/js/spiderfoot.scanlist.js` | scan list: filter, status toggles, selection actions, polling while scans run |
| `static/js/spiderfoot.scaninfo.js` | scan views: summary, correlations, browse, graph, scan settings, log |
| `static/js/spiderfoot.graph.js` | the graph tab, `window.sfGraph`: Gaia II's graph view ported to scans (see below) |
| `static/js/spiderfoot.opts.js` | settings: rail, save, import, export, reset, unsaved-change count |
| `static/js/viz.js` | discovery path and bubbles on d3 v7, loaded on demand |
| `static/img/spiderfoot-mark.svg` | favicon: the mark on a dark square |

Bootstrap, jQuery, alertify, tablesorter, d3 v3 and sigma are gone, and with them
`static/node_modules`; `static/package.json` lists no dependencies. d3 v7 comes from the kit.

Every page is one template that includes `HEADER.tmpl` and `FOOTER.tmpl`. Page scripts load with
`defer` after `spiderfoot.js`, read their parameters from `data-` attributes (`data-docroot` on
`body`, `data-id` and `data-status` on the scan view) and never from inline script.

### Pages and their endpoints

- **New scan** posts the form to `startscan` (`scanname`, `scantarget`, `modulelist`, `typelist`,
  `usecase`; lists are comma separated `module_…` or `type_…` IDs, never empty). The line under
  the pill comes from `targettype?target=`, which runs the same validation as `startscan`
  (`parse_scan_target`) and returns `{"target", "type", "descr", "scantarget"}`; `scantarget` is
  what `startscan` would scan, and `type` and `scantarget` are `null` for a target it would refuse.
  Clone opens this page with the scan's modules ticked on the module tab.
- **Scans** reads `scanlist` (polled every 8 s while a scan runs) and uses `stopscan`,
  `scandelete`, `rerunscan`, `rerunscanmulti`, `clonescan` and the exports
  `scaneventresultexportmulti`, `scanexportjsonmulti`, `scanvizmulti`.
- **Scan view** (`scaninfo?id=`): the hash keeps the view, as in `#browse/IP_ADDRESS/unique`.
  - Summary: `scanstatus`, `scansummary`, `scanerrors`; one row per data type with a bar of its
    unique elements; refreshed every 5 s while the scan runs.
  - Correlations: `scancorrelations`, rows expand into their elements via
    `scaneventresults?correlationId=`; export with `scancorrelationsexport`.
  - Browse: `scansummary`, then `scaneventresults`, `scaneventresultsunique`,
    `scanelementtypediscovery`; search with `search`; false positives with `resultsetfp`;
    exports `scaneventresultexport`, `scansearchresultexport`, `scanexportjsonmulti`.
  - Graph: `scangraph`, `scangraphnode`, `scangraphexpand`; see below. Its export menu adds PNG,
    SVG and the GEXF of `scanviz`.
  - Scan settings: `scanopts`, with the scan's secrets masked (see "Secrets in a scan's settings").
    Log: `scanlog`, filtered by type and text; `scanexportlogs`.
- **Settings** posts `allopts` (JSON of every `[data-opt]` field; switches send `"1"`/`"0"`) and
  the CSRF `token` to `savesettings`; `RESET` resets; a `configFile` upload imports;
  `optsexport?pattern=api_key` exports. The token is made when the server starts and stays the same
  for every Settings page (and `optsraw` answer) it serves, so two tabs no longer void each other.

The JSON endpoints are also used by `sfcli.py` and the MCP server, so their URLs, parameters and
response shapes stay as they were. `targettype` and the three graph endpoints are new. `scaneventresults` now honours its
`filterfp` parameter (it used to be passed into the module filter by position, so `filterfp=1`
returned nothing); `"0"`, `"false"` and an empty value still mean off.

Other server-side fixes, all with unchanged response shapes:

- `startscan` validates the name and target and stores them as typed. It used to HTML-escape them
  (`cleanUserInput`), so `"Conan O'Brien"` was stored and scanned as `Conan O&#x27;Brien`. Names
  may not contain control characters; targets may not contain control or invisible characters,
  must be well formed for their type (IPv4 octets up to 255, valid IPv6, AS numbers, e-mail
  addresses and host-name lengths) and are at most 255 characters. Errors keep their wording, and
  a malformed target gets `["ERROR", "Invalid scan target: it is not a valid IPv4 address."]`.
  A name or target sent twice in one request is refused instead of being stored as a list.
- `rerunscan` and `rerunscanmulti` validate the stored target the same way, and scan it again as
  the type the scan seeded it as: the scanner stores its target as the scan's first event (module
  `SpiderFoot UI`, child of `ROOT`), which `SpiderFootDb.scanSeedType` reads, so a username
  `"12345"` is rerun as a `USERNAME`, not an AS number. Scans that never got as far as seeding, and
  older rows, fall back to guessing from the text. Names are stored without quotes, so
  `rerunscanmulti` used to refuse every human name and username; a target an older version stored
  escaped is rerun as it was typed. Clone quotes a seeded name the same way.
- `stopscan` stops a scan from `CREATED` until it ends. The scanner re-reads its status before it
  loads each module, and moves on to each start-up state only when no stop is pending (one
  conditional `UPDATE`), so a scan stopped while it starts goes to `ABORTED` without starting any
  module. The stop itself is written only while the scan can still be stopped
  (`sfscan.requestScanStop`, shared with the MCP runner), so a scan that ends between the check and
  the write keeps its final state. Stopping a scan that is `ABORT-REQUESTED` or `ABORTING` succeeds
  and changes nothing. A stop accepted while the scan runs always ends it `ABORTED`, without
  correlations: the scanner looks for a stop once more before it leaves `waitForThreads`, and its
  final write is `FINISHED` only while no stop is pending, else `ABORTED` (it used to write
  `FINISHED` over a stop that arrived in the scan's last second).
  Any other state gets a plain 400 message ("Scan X has already finished.", "Scan X has failed, so
  it is not running."). The UI offers Stop in every state the server stops (`sf.canStop`, the
  scan view's Stop button: `CREATED`, `INITIALIZING`, `STARTING`, `STARTED`, `RUNNING`).
- `scandelete` refuses every state of a scan that has not ended (those five, `ABORT-REQUESTED` and
  `ABORTING`) unless its scanner process is proven dead ("Scan X is RUNNING. You cannot delete a
  scan that has not ended: stop it first.", "Scan X is stopping. You can delete it once it has
  stopped."). `sf.canDelete` follows it, and so do sfcli's `delete` (it shows the server's message)
  and the MCP `delete_scan`.
- Forced deletion. A scan an older SpiderFoot left active has no lock file, so whether its scanner
  still runs is unknown, and it could never be deleted (older versions let a stop and then a delete
  through). `scandelete?id=X&force=1` deletes such a scan, and only such a scan: force is accepted
  when the scanner's liveness is unknown, never when it is proven alive ("Scan X is RUNNING and its
  scanner process is running, so it cannot be deleted, not even with force: stop it first."). A lock
  somebody holds is alive whatever its file says (a host name that changed while the scan ran, where
  there is no boot ID to compare, or a record that cannot be read), so force never deletes a scan
  whose scanner still holds its lock. Each scan is checked once, however often the request names it,
  and every one is checked before any is deleted. Without
  force the refusal of an unknown scan adds "SpiderFoot cannot tell whether its scanner is still
  running (an older SpiderFoot, or another machine, started it). If you are sure it is not, delete
  it with force." Each forced deletion logs one line ("Scan [X] was ABORT-REQUESTED and SpiderFoot
  could not tell whether its scanner was still running: deleted, forced by the operator."). The
  scan list offers it (below), sfcli has `delete <id> --force`, and the MCP `delete_scan` never
  forces: an agent is told that only an operator can delete such a scan.
- Scans whose scanner died. A scan stayed `RUNNING` (or any other active state) for good once its
  scanner died without writing a final status: a server restart, `kill -9`, a crash. Web UI scans,
  `sf.py -s` scans and MCP runner scans can share one database, so a scan is ended only when its
  scanner is proven dead. Every scanner holds an exclusive `flock(2)` on
  `<database>-scanners/<scan ID>.lock` (`spiderfoot.db.SpiderFootScannerLock`) from before its scan
  exists until its final status is written; the file names its pid, host name and kernel boot ID.
  The kernel drops the lock when the process ends however it ends, so a lock that can be taken,
  in a file written on this host or under this running kernel, is the proof. `sfscan.sweepOrphanedScans`
  then marks the scan `ABORTED` if a stop had been requested, else `ERROR-FAILED`, with its end time,
  through a conditional update, and logs one line to the server log and one to the scan's log
  ("Scan [X] was RUNNING, but its scanner process (pid 4242 on host) is gone: marked ERROR-FAILED.").
  It runs when the web UI starts (every active scan; leftover lock files of ended scans are removed),
  for the scans named in a `stopscan` (after the stop is requested, so a dead scan becomes
  `ABORTED` and the stop succeeds) or a `scandelete`, and from the reads that show scan states:
  `scanlist`, `scanstatus` and `query` (which sfcli and the MCP web backend read through), at most
  once every 30 seconds per web UI process (`ORPHAN_SWEEP_INTERVAL`, `SweepThrottle`), so a scanner
  that dies while the web UI keeps running no longer leaves its scan running, or a dead
  `ABORT-REQUESTED` scan without Stop or Delete, until a restart. Between sweeps a read costs one
  clock check; a failing sweep is logged and never fails the read. `scanlist` rows carry a tenth
  field, the scanner's liveness for a scan that has not ended (`"alive"`, `"dead"`, `"unknown"`;
  `null` once it has ended). Only a proven-dead scan is ever ended. A lock somebody holds means a
  live scanner (`"alive"`), whatever its file says. Liveness is unknown, and the scan is never
  touched, when there is no lock file (scans started by older versions, Windows, a directory that
  cannot be written) or when a free lock's file was written on another machine. A scanner whose lock
  file is removed between its open and its lock (the sweep removes lock files of scans that do not
  exist yet) takes a new one, so it never runs holding a lock nobody can see. There is no schema change,
  and databases without lock files keep working. A scanner removes its lock file only once its scan
  has a final status. When that status cannot be written (a database error), or setting the scan up
  fails in a way the scanner does not expect, the scanner first tries to mark the scan `ERROR-FAILED`
  itself. If that fails too, it leaves the file behind unlocked, so the sweep can still end the scan
  later. A SOCKS port that is not a number from 0 to 65535 fails the scan with "Invalid proxy port"
  (it used to leave the scan `CREATED`). When `sf.py -s` gives up waiting 60 s for a stopped
  scanner, it ends that scanner and then sweeps its scan.
- `scanerrors` turns its `limit` (text from the query string) into a number. It used to pass the
  text to `scanErrors`, which raised, so the answer was always `[]`.
- `rerunscanmulti` answers with a 303 redirect to `/?rerunscans=1` instead of rendering the list
  at its own address, so a reload or a restored tab no longer starts the scans again.
- `savesettings` and `savesettingsraw` store option values as typed. They used to HTML-escape
  them, so `<`, `>` and `'` came back as entities and reached the modules escaped (API keys and
  user agents included). Pages escape them when they render them. JSON booleans count as 1 and 0.
- `targettype` and `startscan` accept `AS15169` as well as `15169`.
- `vacuum` answers `["SUCCESS", ""]` (or `["ERROR", message]`) as JSON. It returned bytes inside
  `json_out`, so every call answered 500.
- The correlations Excel export is named `.xlsx` (it was `.xlxs`); `scanexportlogs` says when a
  scan has no log lines yet instead of "Scan ID not found."
- Downloads named after a scan send `filename="<safe ASCII>"; filename*=UTF-8''<the name>`
  (`content_disposition`), so quotes, semicolons, line breaks and non-ASCII text in a scan name
  stay in the file name. Excel exports keep values that start with `=` as text, not formulas.
  CSV exports (`scaneventresultexport`, `scaneventresultexportmulti`, `scansearchresultexport`,
  `scancorrelationsexport`, `scanexportlogs`, and so `sfcli export -t csv`) put a single quote
  before every cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return, unless the
  cell is a plain number such as `-5` or `+1.5e3` (`SpiderFootHelpers.csvCell`, which
  `sfwebui.csv_cell` names): a scanned site's `=HYPERLINK(...)` then opens as text in Excel,
  LibreOffice or Google Sheets instead of running. The quote is part of the exported text.
  `sf.py -o csv` (`sfp__stor_stdout`) writes its rows with `csv.writer` in the `-D` delimiter
  (one character other than `"` or a line break; anything else falls back to `,`) and the same
  rule, so a comma, quote or line break in a value no longer breaks the row.
- The Content-Security-Policy no longer allows inline script (`script-src 'self'`); the UI has
  none, so an escaping slip cannot become script execution.

Starting a scan (`startscan`, `rerunscan`, `rerunscanmulti`, through `startScanProcess`) hands
the scanner process a copy of the configuration without the live module instances
(`scanConfig`); the scanner imports modules by name and reads only their options. The handlers stop waiting and show an error when the
scanner process dies before creating its scan (`waitForScan`), instead of waiting forever.

### The graph tab

The graph is Gaia II's graph view (`theme/static/js/views/graph.js` with the helpers it takes from
`_lib.js`, and the graph and asset panel rules of `views.css`), ported rather than imitated.
`viewGraph` in `spiderfoot.scaninfo.js` renders `<section id="graph-tab" data-graph="d3">` holding
`#graph-container`, sizes it to the window below the tool bar, and calls `sfGraph.mount`, which
fills `#graph-container` (canvas, rail, panel, overlays) and the scan tool bar's `#graphfind`
(Find in graph, match count, Filters on phones) and `#graphtools` (Depth, Nodes, Labels, Hulls,
Freeze or Resume, Fit). The Export menu holds PNG, SVG and GEXF. `sfGraph.mount` returns
`{destroy, focus, exportPng, exportSvg, reload, state, simulation, frames, zoomLevel, screenOf,
labelBoxes, markRadius}`; the last six are read by the acceptance scripts.

What carries over from Gaia II, unchanged in behaviour: one canvas at every size; zoom, pan and
drag (d3-zoom, d3-drag); labels for the six hubs (common values included) and pinned nodes, and
for everything from zoom 1.9; the rail with type and relation filters (counts, All, None, a line pictogram per type, dashed
lines for associations); cluster hulls with their names; Find in graph with Enter and Shift+Enter
stepping; the docked detail panel; Depth and Nodes selects; Labels, Hulls, Freeze, Fit; PNG and SVG
export; shortest path between two nodes; simplified drawing above 1,500 nodes (dots, no dashes, no
hulls, pinned labels only); the accent ring on the root; keyboard (+, -, F, Escape); reduced motion
(the layout runs once, synchronously, and transitions are instant); the 760 px layout (rail and
tools behind Filters, the panel as a bottom sheet).

Changes from Gaia II, and why:

- **The model.** A node is one distinct (event type, value) of the scan. The root is the scan
  target, and events whose value is the target itself (`INTERNET_NAME` and `DOMAIN_NAME
  spiderfoot.net` under `ROOT spiderfoot.net`) fold into it, so the centre reads as one node. An
  edge runs from a source event's node to the node of what was found from it.
- **Relations are the module that found the edge**, by its display name (`DNS Resolver`, `Web
  Spider`; `sfp_x` becomes `X` when the module is not loaded). In SpiderFoot an edge only says "this
  was found from that by module M", and the module is the one fact on it that the two node types do
  not already say. A phrase derived from the types (`resolves to`, `has open port`) would repeat
  the Types list line for line, making the relation filter a second type filter, and it would be
  invented wording for most of the 170-odd types. With modules the rail filters by provenance
  (hide what the spider found, keep only Certificate Transparency), which is the question SpiderFoot
  users ask, and new modules name themselves. Neighbours in the panel are grouped by type instead,
  with the module beside each, which reads better there.
- **Types** come in about 28 families, each with a line pictogram on Gaia II's 24 unit grid and a
  restrained tint (`--g-<family>` in `spiderfoot.css`): globe for domains, server for hosts, pin for
  IPs, subnet tree for netblocks, hexagon for ASNs, port for open ports, envelope for e-mail, user
  for people and accounts, building for organisations, rosette for certificates, key for hashes and
  keys, folded map for places, struck shield for blacklists, warning for vulnerabilities and
  malicious findings, open padlock for leaks, brackets for raw data, tag for descriptions. Families
  are matched by pattern (`FAMILY_RULES`), so types added later (Discord, Telegram, forum accounts)
  still land in one. No tint is the accent or a blue (the audit checks), which leaves the red ring
  to mean the scan target. The selected element gets a dashed accent ring, so it never reads as
  the target; the current search match and a path are the text colour.
- **Clusters** are registered domains: a node takes the domain its own value names (host, e-mail
  domain, URL host; `example.com.tr` and `example.co.uk` count as one label), otherwise the one
  cluster all its sources share. A value found from several clusters or from six or more elements
  (a banner, a status code, a country) is a common value: dimmed, weakly linked, in no cluster,
  like Gaia II's shared infrastructure. Only clusters with three loaded members get a hull and an
  anchor; when one cluster holds most of the graph, as a scan of one domain does, it takes the
  middle and the others ring it, instead of Gaia II's even ellipse, which threw small clusters off
  screen.
- **Pivot** opens Browse searching for the value (long values by their first 200 characters,
  values with `*` or slashes as an exact regular expression). It is the panel's one primary
  action, light as in Gaia II. **Expand** (also double-click) adds the node's neighbours from
  `scangraphexpand`. **Path** arms a path from the selected node to the next one tapped, so phones
  can do what Shift-click does. **Copy** copies the whole value, with a fallback over plain http.
- **Readability at SpiderFoot's density.** A scan's root can have hundreds of neighbours, which
  Gaia II's data never has, so:
  - Labels go in one greedy pass with collision boxes. Only what the reader points at, the
    target and the current match are forced; hubs, a path, a few matches and the neighbours of
    the hovered or selected element may cover other marks but never another label; the rest
    show from zoom 1.9 where there is room. Each label sits on a knockout of the page colour,
    and hull names reserve their space first.
  - Relation names show on the edges of the hovered or selected element only when it has 12 or
    fewer; otherwise only on the edge to the hovered neighbour of the selection. Highlighted
    edges fade as their number grows, so a hub never lights up as a starburst.
  - Pictograms grow with the zoom up to 1 and far more slowly past it (`markScale`), and a hub's
    extra size is damped (`screenRadius`), so zooming in spreads the drawing out instead of
    blowing the icons up. Fit never zooms past 1.2.
  - Selecting a node by search, link or the panel frames it with its first ring of neighbours,
    at most 1.5x, instead of a fixed close zoom. A click keeps the zoom.
  - The hover card takes the corner around the pointer that covers the fewest labels.
  - The rail folds a long type list to 12 rows ("Show n more"), so Relations stays in view; names
    wrap to two lines instead of clipping into look-alikes; the scrollbar is a thin grey one.
  - One stats line, on a backing, says what is drawn: filtered counts and how many the filters
    hide, or how much of the scan is loaded ("800 of 2,747 nodes ... raise Nodes for more"). It
    replaces Gaia II's banner, which collided with the drawing.
  - An empty graph switches off the tools that act on the drawing and hides the stats.
- **Fixes**: Gaia II's path colour was an undefined constant (`PAPER`), so a path threw; matches
  past 24 no longer force their labels onto the canvas; relation labels skip spots already taken;
  marked nodes are drawn last so the root's ring stays visible in a dense cluster; the first Enter
  selects the first match instead of skipping to the second; big graphs draw their dots in batched
  paths and run one collision pass with a coarser charge, which roughly halves a tick.
- Bidirectional controls in canvas text are drawn as `[RLO]` and the like; in the panel `sf.value`
  and `sf.richText` show them as marks. Text reaches the canvas only through `fillText`, the DOM
  only through `textContent`, and the SVG export only through `textContent`.

The endpoints, for the page and for API clients (MCP, `sfcli.py`):

- `scangraph?id=&maxnodes=800&depth=3[&types=A,B][&filterfp=1]` returns `{scan, root: "ROOT",
  depth, maxNodes, types, nodes, links, clusters, truncated, totals: {nodes, links, events,
  withinDepth}}`. A node is `{id, type, typeLabel, category, value, valueTruncated, length, module,
  modules, firstSeen, lastSeen, fp, risk, events, degree, depth, cluster, shared}`, plus `root` and
  `types` on the root; `value` is the display label (markers removed, white space collapsed, cut to
  160 characters) and `length` the full length. A link is `{source, target, relation, module,
  derived, count}`; `derived` marks associations (affiliates, co-hosted sites, similar domains and
  accounts), drawn dashed. Pruning keeps the nodes nearest the root, then the best connected,
  entities before descriptors before raw data, so a kept node's sources are kept too. With
  `types`, filtered-out nodes are bridged: a kept node links to its nearest kept ancestors, and
  the link says `via` which type. Answers are gzipped when the client accepts it (about 10 times
  smaller). Errors are JSON with a 400 or 404 status.
- `scangraphnode?id=&node=` returns the node with its whole `value` (up to 100,000 characters),
  `label`, `modules: [{id, name, events}]`, `confidence`, `visibility`, `hashes`, `sources` and up
  to 500 `neighbours` (`direction` "in" or "out", `relation`, `module`) with `neighbourTotal`.
- `scangraphexpand?id=&node=&limit=200` returns the node and its best connected neighbours as
  `{node, nodes, links, clusters, total, truncated}`, ready to add to a loaded graph.

The graph is built once per scan from `scanResultEvent` (`ScanGraph` in `sfwebui.py`) and cached
for the four most recent scans; the cache key is the scan's result count, latest timestamp, false
positive count and status, so a running scan's graph follows its results. `scanviz` (JSON and
GEXF) and `scanvizmulti` (GEXF) are unchanged.

## Security rules

Every value from a scan is hostile.

- Templates render with Mako's `h` filter by default (`TEMPLATE_FILTERS` in `sfwebui.py`, on both
  the lookup and each `Template`), so every `${}` is HTML-escaped. Only static markup may use
  `| n`. Pass raw values in; never pre-escape them in Python.
- Scan names and targets are stored as typed. Older versions stored them HTML-escaped, so pages
  decode them once with `unescape_html` in Python or `sf.unescape` in JS, then escape on output.
- In JavaScript, text goes in through `sf.h(tag, {text})`, `textContent` or d3 `.text()`. Never
  `innerHTML` with data and never HTML built from strings.
- `scaneventresults`, `scaneventresultsunique`, `search`, `scanlog` and `scanerrors` HTML-escape on
  the server; the views call `sf.unescape` on those fields before setting text. Exports write the
  values as stored: `scansearchresultexport` reads `searchBase(..., escape=False)`, so `a"b` no
  longer comes out as `a&quot;b`. `/search` itself keeps its escaped shape, which the scan view,
  `sfcli find` and the MCP web backend decode.
- `<SFURL>` markers become links only for `http:` and `https:` URLs (`sf.richText`), with
  `rel="noopener noreferrer nofollow"`.
- Bidirectional control characters (U+202A to U+202E, U+2066 to U+2069) are shown as small marks
  such as `RLO` instead of being obeyed, so `exe.txt` cannot pose as `txt.exe`.
- Long values fold to six lines with a "Show all n characters" control (`sf.value`).

### Requests from other sites

Without a `passwd` file the web UI has no login, so any page the operator opens in the same browser
could send it requests. `sfwebui.py` refuses them:

- **Changes come only from SpiderFoot's own pages.** Every handler that changes something
  (`savesettings`, `savesettingsraw`, `startscan`, `stopscan`, `scandelete` with or without
  `force`, `resultsetfp`, `rerunscan`, `rerunscanmulti`, `vacuum`; each wrapped in
  `same_origin_only`) answers 403 to a request whose `Sec-Fetch-Site` is `cross-site` or
  `same-site`, or whose `Origin` (or, when there is none, `Referer`) names another
  `scheme://host:port` than the request's own: its `Host` header, or a reverse proxy's
  `X-Forwarded-Host` and `X-Forwarded-Proto` (`cross_origin_refusal`). `Origin: null` is refused.
  `Sec-Fetch-Site: same-origin` passes. A request with none of these headers passes too: `sfcli`,
  the MCP web backend and `curl` send none of them. JSON clients (`Accept: application/json`) get
  `{"error": {"http_status": "403", "message": ...}}`, browsers the error page. Reads are not
  refused: the browser's same-origin policy already keeps another site from reading the answers.
- **The settings token** is made with `secrets.token_urlsafe` when the server starts and compared
  with `hmac.compare_digest`. A missing, empty or wrong token is refused, and the error never repeats
  it. It used to be `None` until Settings was first opened, and the text `None` matched it.
- **DNS rebinding.** On a server bound to a loopback address (sf.py's default, `127.0.0.1:5001`)
  every request, reads and static files included, must name this machine: its `Host` must be
  `localhost`, a name under `.localhost` or a loopback address, with any port or none
  (`host_refusal`). Anything else gets 403 (no `Host`, an empty one, another name, or one with
  user information or a path in it), so a page on another site whose name was pointed at
  127.0.0.1 cannot read saved keys through `/optsraw` or `/query`: that page's requests carry
  the attacker's name, whatever port they use. The port is not checked, so an SSH tunnel may use
  another local port: after `ssh -L 9000:127.0.0.1:5001 host`, `http://localhost:9000` works,
  and the origin check passes too, because the browser then sends `Origin: http://localhost:9000`
  with `Host: localhost:9000`. A reverse proxy in front of a loopback-bound SpiderFoot sends its
  public name as `Host` (Caddy always does; nginx with `proxy_set_header Host $host`): allow that
  name with `sf.py --allowed-hosts spiderfoot.example.com` or `SPIDERFOOT_ALLOWED_HOSTS`
  (comma-separated; `*.example.com` for every name under it, `*` to turn the check off). The 403
  names the option and the name to give it. For the origin check, a proxy that does not serve
  HTTPS must also send `X-Forwarded-Host` and `X-Forwarded-Proto`, as browsers send
  `Sec-Fetch-Site` only over HTTPS or to localhost.
- **Redirects behind a proxy.** CherryPy builds a redirect's `Location` from the connection it
  sees, which behind a TLS-terminating proxy is plain HTTP. When a request carries
  `X-Forwarded-Proto` or `X-Forwarded-Host` (`proxied_base`), redirects use the scheme and name
  the proxy serves instead; only `http` and `https` are taken from `X-Forwarded-Proto`.
- **Referrer-Policy: same-origin.** Pages send a `Referer` only to SpiderFoot itself. Under the old
  `no-referrer`, browsers sent `Origin: null` with the UI's own form posts (Settings, New scan),
  which cannot be told apart from another site's.
- **What is not covered.** Bound to any other address (`-l 0.0.0.0:5001`), the server does no Host
  check. Over plain HTTP to an address that is not localhost, browsers send no `Sec-Fetch-Site`, so
  a link or image on another site that also suppresses its `Referer` reaches a GET endpoint
  unrefused. Serve such an instance over HTTPS (`spiderfoot.crt` and `spiderfoot.key` in the data
  directory) and with a `passwd` file.

## Style

Tokens come from `static/gaia/css/gaia.css` and are not redefined:

| Token | Value | Use |
| --- | --- | --- |
| `--bg` | `#0e0e0f` | page |
| `--panel` | `#1c1c1e` | tool bars (`.bar`) and the settings rail: one step lighter, which gives the layout its structure |
| `--surface`, `--surface-2` | `#141416`, `#1a1a1c` | row hover, menus, dialogs |
| `--input`, `--input-hero` | `#18181a`, `#232325` | neutral buttons, the landing pill |
| `--line`, `--line-strong` | `#1f1f21`, `#2e2e32` | hairlines between rows; under table heads and tool bars |
| `--text`, `--muted`, `--faint` | `#ececee`, `#8f8f96`, `#626268` | text levels |
| `--accent` | `#fb3f5f` | strawberry; text on it is `--on-accent` (dark) |
| `--accent-wash` | 14 % accent | the focus wash around the pill |
| `--sans`, `--mono` | Google Sans, Google Sans Code | interface text; machine values only |

`spiderfoot.css` adds `--header` (48 px), `--bar` (44 px) and `--track` (`#5a5a60`, the neutral
bar fill).

The accent appears only on the active tab, the one primary button of a view, icons on hover, the
focus wash, the root of the mark and of the graph, and genuinely high risk (`.risk-high`).
Medium risk is text colour, low and info are muted: words, never dots. `--faint` is kept for
disabled controls and separators; any text that carries information is at least `--muted`. Checkboxes, radios and
switches use `--text` through `accent-color`, so a long list of ticked modules stays quiet.

Type: Google Sans everywhere, tabular figures, sentence case. Google Sans Code (`.mono`) is for
IPs, hostnames, ports, hashes, paths, module IDs, option keys and raw data. `sf.isMachine(type)`
decides per event type; names, places, descriptions and banners stay in the sans face. Event type
labels from the database are title case and are shown through `sentence_case` (Python) and
`sf.sentence` (JS), which agree on every type and keep acronyms (`IP address`, `Raw data from
RIRs/APIs`).

Patterns:

- `.site-head`: mark, tabs with a line icon beside each word, About on the right.
- `.bar`: the lighter tool bar under a page's tabs. Filters keep their magnifying glass, take a
  soft field and the accent wash on focus like the pill, and get a thin clear button
  (`sf.clearable`) in place of the browser's; choices are text toggles (`.toggles`,
  `aria-pressed`), not chips. A view whose bar would hold only Refresh has no bar.
- Phones (under 45 rem): tab strips scroll sideways and fade at the edge with more behind them
  (`sf.scrollFade`), and the active tab scrolls into view; the scan head's actions become icons
  beside the title; Browse's five views become one select; the scan list's selection actions
  appear once something is selected; settings say "2 unsaved" and "Save".
- Touch (`pointer: coarse`): the whole checkbox cell toggles the row and row actions are 38 px.
  Row actions keep fixed slots (stop or rerun, clone, delete), blank where one does not apply.
- Stop and Delete follow the server's rules (`sf.canStop`, `sf.canDelete`): Stop from `CREATED`
  until a scan ends or starts stopping, Delete once it has ended or its scanner is proven dead. A
  scan whose scanner died is ended by the server at start-up, when it is stopped, and while the
  list is read, and can then be deleted. A scan whose scanner's liveness is unknown
  (`sf.canForceDelete`) keeps a Delete button too; it asks first, plainly: "Delete a scan that may
  still be running? SpiderFoot cannot tell whether this scan is still running. An older version of
  SpiderFoot, or another machine, started it and left no sign of its scanner. Delete only if you are
  sure it has stopped." and then sends `force=1` (selecting several works the same way). A scan
  whose scanner is alive has no Delete. The list polls once a minute after two minutes without
  change.
- Secrets on the settings page: every option whose name holds `api_key`, `apikey`, `password`,
  `passwd`, `pwd`, `secret`, `token` or `cookie` (`sfwebui.is_secret_option`; so also
  `auth_header_secret`, `searxng_password`, `searxng_auth_header_secret`, `_socks5pwd`) is a
  password field that never holds the stored value: the page says "Set · type to replace" or "Not
  set", and a set one has Clear (Undo until saved). A secret left empty is left out of what the page
  saves, so the stored value stays; typing replaces it, Clear saves it empty. Switches stay switches.
  A URL option (`url`, `searxng_url`, any `*_url`) whose value carries user information
  (`https://user:password@host`) is such a field too (`sfwebui.is_secret_setting`): it shows only
  the scheme and host ("https://•••@searx.example.org · type to replace", or "•••" when no host can
  be told apart), never the user name or password. A URL without user information stays a plain
  text field.
- Secrets in a scan's settings: `scanopts` masks the scan's stored configuration with the same rules
  (`masked_option`). A secret comes back as `"(set)"` or `"(not set)"`, a URL option with user
  information as the URL without it, and `masked` names each masked option (`set`, `unset` or `url`).
  The Scan settings tab shows "Set · not shown" and "Not set". An option whose current value is a
  switch is shown as it is, and an option of a module that is gone is judged by its name. Reruns and
  clones never read this answer: `rerunscan` and `rerunscanmulti` read the stored modules and
  target on the server and run with the current settings, and `clonescan` ticks the stored modules.
  `sfcli scaninfo -c` prints the masked values. Not masked, on purpose: `optsraw` (what `sfcli set`
  reads and saves back, token included) and `optsexport` (a settings file meant to be imported
  again) return every saved value, API keys included, in clear, as does `/query` on `tbl_config`.
  Exporting is what they are for, so treat them like the database file: when anyone else can reach
  the instance, give it a `passwd` file.
- API keys: a key icon marks modules that take one, in the settings rail and on the new-scan
  module list. Modules flagged `apikey` need it ("Needs an API key"); modules flagged
  `apikey-optional` work without it and draw the key dashed ("API key optional: works without one,
  a key raises its limits") until one is set. The rail filters "Need an API key" and "Key
  optional"; a module's facts list its flags in words.
- `.table` (drawn by `sf.table`): flat rows, a sticky head, sortable columns with an arrow, shift
  click to select a range, "Show n more" paging; `.stack` folds rows into stacked lines under
  45 rem.
- `.facts`: label and value rows for the scan summary and module details.
- Option descriptions wrap anywhere: `.opt-row` labels on Settings and the description and option
  name on the Scan settings tab (`.break`), so a long URL in a description (Digital Ocean Space
  Finder's) never widens the page at 390 px.
- `.btn` neutral, `.btn.primary` the one accent action, `.btn.quiet` for tool bar actions,
  `.icon-btn` for row actions.
- `.menu` pop-ups, `.dialog` (`sf.confirm`), `.toast` (`sf.toast`): flat, bordered, no glow.
- The mark (`.mark`): a sagging web with the scan's root, a red dot and ring, at its centre. On
  the landing it sways a few degrees over 16 s; under `prefers-reduced-motion` it holds still,
  as does the dot field.

Not used, on purpose: KPI tiles and stat rows, view headers that restate the tab, uppercase
micro labels, severity dots, card grids, glows, gradients, taglines, Bootstrap blue anywhere.

## Demo data, screenshots and checks

Run the UI on a private data directory and port:

```sh
export SPIDERFOOT_DATA=/tmp/sf-ui/data SPIDERFOOT_CACHE=/tmp/sf-ui/cache
python test/acceptance/seed.py            # a 3,000 event scan with hostile values, plus small scans in other states
python sf.py -s spiderfoot.net -m sfp_dnsresolve,sfp_crt,sfp_sslcert,sfp_webserver,sfp_countryname -q   # optional real scan
python sf.py -l 127.0.0.1:5101
```

The seeded scan includes `<script>alert(1)</script>`, an `<img onerror>` payload, a 20 kB
`RAW_RIR_DATA` blob, right-to-left and emoji text, false positives, correlations at every risk
and log errors, so escaping and folding are always exercised.

With Playwright and Chromium installed:

```sh
python test/acceptance/screenshots.py --base http://127.0.0.1:5101 --out /tmp/sf-ui/screens
python test/acceptance/flows.py --base http://127.0.0.1:5101
python test/acceptance/graph.py --base http://127.0.0.1:5101 --out /tmp/sf-ui/screens/graph
```

`screenshots.py` renders 49 pages and states at 1440 and 390 px wide (nine of them the graph:
plain, detail, search, filtered, hostile values, 3,000 nodes, an empty running scan, and a real
scan with its root selected when one exists; `--only REGEX` and `--widths` narrow it), saves `<state>-<width>.png`, and fails a state on console or page errors,
failed requests, horizontal overflow, any blue in computed colours, a native control left on
`accent-color: auto`, or an injected script or `onerror` attribute. The seeded scan stores the
whole configuration a real scan stores (about 700 options) with made-up secrets set
(`seed.SEEDED_SECRETS`): `scan-settings` and `scan-settings-all` (every option, paged through)
fail when one of them reaches the page, and `settings-long-description` opens the module with
the longest unbroken URL in a description (Digital Ocean Space Finder). `flows.py` runs a real
one-module scan through the form and walks every tab, false positives, search, clone, export,
settings save and restore, and delete. `graph.py` drives every graph control (zoom, labels,
hulls, freeze, fit, find and stepping, the panel with show more and copy, expand, both kinds of
path, filters, depth and node selects, PNG and SVG export, pivot, a deep link, reduced motion,
touch at 390 px) and measures the frame rate at 3,000 nodes. `scan.robot` covers the same ground
for Selenium.

Unit and integration tests: `test/unit/test_spiderfootwebui.py` and
`test/integration/test_sfwebui.py`.
