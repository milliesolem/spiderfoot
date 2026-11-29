# Web search providers

Five modules find things through a web search engine. They all go through
`spiderfoot/search.py`, which turns every provider's reply into the same
list of results (URL, title, snippet) and the same status values.

| Module | What it searches for | Providers |
|---|---|---|
| `sfp_searxng` | `site:<host>`: pages and sub-domains of each host | your own SearXNG instance |
| `sfp_mojeek` | `site:<host> <domain word>`: the same | Mojeek Search API |
| `sfp_googlesearch` | `site:<host>`: the same | Google Custom Search JSON API, until 2027-01-01 |
| `sfp_socialprofiles` | `"<name>" site:facebook.com` and the like | the first one configured (below) |
| `sfp_pastebin` | `site:pastebin.com "<term>"` | the first one configured (below) |

`sfp_socialprofiles` and `sfp_pastebin` have a `method` option. With
`auto` (the default) they use the first provider configured, in this order:

1. **SearXNG**, when `searxng_url` is set;
2. **Mojeek**, when `mojeek_api_key` is set;
3. **Google**, when its API key is set, until Google shuts the API down on
   2027-01-01. After that date `auto` skips it; the module reports the
   shutdown if no other provider is configured.

`searxng`, `mojeek` or `google` choose one provider and nothing else. Any
other value, such as the retired `bing`, means `auto`. A provider that is set
up wrongly (a SearXNG URL without `https://`, say) is reported once and
skipped.

Some failures would repeat for every query: a bad key, a used-up quota, a
403, or a limiter or bot check that refuses SpiderFoot. With `auto`, the
module reports the failure and moves on to the next provider configured, in
the order above, for that query and the rest of the scan. With a named
method, or when no provider is left, it stops for the rest of the scan
(`sfp_searxng`, `sfp_mojeek` and `sfp_googlesearch` have one provider each
and always stop). A server error or an empty reply only skips that one
query.

## Providers

| | SearXNG | Mojeek | Google |
|---|---|---|---|
| What it is | Self-hosted metasearch: asks the engines you enable and merges their results | Search API over Mojeek's own web index | Programmable Search Engine (Custom Search JSON API) |
| Request | `GET <base>/search?q=…&format=json&pageno=N` | `GET https://api.mojeek.com/search?q=…&fmt=json&s=…&t=…&api_key=…` | `GET https://www.googleapis.com/customsearch/v1?q=…&cx=…&key=…` |
| Credentials | none; optional proxy header or basic auth | `api_key` | `key` and a CSE ID |
| Results per request | what the engines return (about 10 to 30) | 10 (Startup), up to 40 (Business), 100 (Enterprise) | 10, at most 100 per query |
| Cost | your server | Business plan £3 per 1,000 requests | 100 free queries a day, then paid; closed to new customers |
| Keeping results | your instance; see the engines' own terms below | Business or Enterprise plan only | not allowed: the Programmable Search Engine terms forbid caching results (below) |

## Pointing SpiderFoot at your SearXNG instance

SpiderFoot has no default instance and never uses a public one. Public
instances mostly turn the JSON format off, and their limiter allows a
client four API requests an hour (below). Run your own: see
<https://docs.searxng.org/admin/installation.html>.

### 1. Allow the JSON format

SearXNG answers `format=json` with **HTTP 403** unless `json` is in
`search.formats` of its `settings.yml` (`searx/webapp.py`, `search()`:
`if output_format not in settings['search']['formats']: flask.abort(403)`).
The shipped default lists only `html`:

```yaml
# /etc/searxng/settings.yml
search:
  formats:
    - html
    - json
```

Restart SearXNG after the change. SpiderFoot reports the 403 as
*"the instance at … does not allow format=json. Add json to search.formats
in its settings.yml"* and stops using the instance for the scan.

### 2. Let SpiderFoot past the limiter

The limiter (`server.limiter: true`, always on with
`server.public_instance: true`) is meant to keep bots off the instance, and
SpiderFoot looks like one to it. At SearXNG commit
`254cb81591b13db0814f1dd2f38e20143839681a` (2026-11-29), `searx/limiter.py`
runs these checks on every `/search` request (`searx/botdetection/`):

- `http_accept`: the `Accept` header must contain `text/html`. SpiderFoot
  sends `Accept: application/json` and does not pretend otherwise;
- `http_accept_encoding`, `http_accept_language`: gzip or deflate, and some
  `Accept-Language`;
- `http_user_agent`: no `curl`, `python-requests`, `Go-http-client` and
  so on;
- `http_sec_fetch`: over HTTPS, a browser user agent must send browser
  `Sec-Fetch-*` headers, or it is redirected to the start page;
- `ip_limit`: requests for any format other than HTML are capped at
  `API_MAX = 4` per `API_WINDOW = 3600` seconds per address. Other requests
  get 15 per 20 seconds and 150 per 10 minutes, or far fewer once
  `link_token` marks a client as suspicious.

A failed check answers **HTTP 429** with the 17-byte body
`Too Many Requests`, or `IP is on BLOCKLIST - …`. SpiderFoot does not retry
these. It reports *"the SearXNG limiter refuses SpiderFoot's requests"* and
stops using the instance for the scan.

On a private instance, either turn the limiter off:

```yaml
# /etc/searxng/settings.yml
server:
  limiter: false
  public_instance: false
```

or keep it and exempt the SpiderFoot host. `pass_ip` matches are let through
before any other check:

```toml
# /etc/searxng/limiter.toml
[botdetection.ip_lists]
pass_ip = [
  '192.0.2.10',      # the SpiderFoot host
  '127.0.0.1',       # SpiderFoot on the same machine
]
```

The limiter works out the client address from `X-Forwarded-For` and
`X-Real-IP`, so a reverse proxy in front of SearXNG must set them and be
listed in `[botdetection] trusted_proxies`. Otherwise every client, the
SpiderFoot host included, looks like the proxy.

### 3. Bot checks and proxies in front of the instance

A challenge page in front of the instance (Anubis, Cloudflare and the like)
answers with **HTTP 200 and an HTML page**. In a probe on 2026-11-29, two of
six public instances did this: "Making sure you're not a bot!" and
"Security check". SpiderFoot reports the page title and stops using the
instance for the scan. Exempt the SpiderFoot address, or the `/search` path
with `format=json`, from the challenge. A login page in front of the
instance looks the same; give SpiderFoot the proxy credentials (below).

If the instance sits behind an authenticating reverse proxy, give SpiderFoot
its credentials:

| Option (`sfp_searxng` / the other modules) | Sent as |
|---|---|
| `auth_header_secret` / `searxng_auth_header_secret` | one extra header, written `Name: value`, e.g. `Authorization: Bearer <token>` or `X-Auth-Token: <token>` |
| `username`, `password` / `searxng_username`, `searxng_password` | `Authorization: Basic …` (an `Authorization` extra header replaces it) |

`https://user:password@searx.example.org` in the URL works too: the
credentials are moved into the `Authorization` header. The web UI and the
MCP server treat such a URL as a credential. The Settings page shows it as
`https://•••@searx.example.org` in a password field and never writes the
user name or password into the page, a scan's Scan settings tab shows the
same masked form, and the MCP server masks the user information in
everything it returns ([ui.md](ui.md), [mcp.md](mcp.md)). The username and
password options are still the easier choice: with them the URL stays a
plain text field you can read and edit, whereas a URL with credentials in it
can only be replaced as a whole. A settings export (`optsexport`) writes
either form in clear, as it writes every key.

The header and basic-auth credentials travel only as request headers.
SpiderFoot does not log headers, its session drops them on a redirect to
another origin, and they are masked (`XXX`) in every error message; they
never appear in events. A URL with a query string is refused, so that no
secret ends up in a logged URL.

### 4. Choose the engines

SearXNG passes the query, operators included, to every engine it asks.
Whether `site:` and `"quoted phrases"` are honoured depends on the engine
([SearXNG's Search API docs](https://docs.searxng.org/dev/search_api.html)
say so for `site:`). Results that ignore `site:` are thrown away by
the modules (`sfp_searxng` keeps only the searched host and its
sub-domains), but they cost an engine query. Use the `engines` option
(`searxng_engines` in the other modules) to ask only the engines that suit
you. Unknown engine names are ignored by the instance.

Remember where the results come from. Each SearXNG engine declares in its
`about` block whether it uses an official API. At the commit above,
`duckduckgo` and `google cse` are on by default in the general category.
Most general web engines read the upstream engine's result pages:

| `use_official_api: False` | `use_official_api: True` |
|---|---|
| `duckduckgo`, `brave`, `bing`, `google`, `google_cse` (the CSE ID of a third-party site, blackle.com, through Google's embeddable search element, not the JSON API), `mojeek` (its website, not the Search API), `startpage` | `braveapi`, `kagi`, `exaapi`, `yandex_api` (API keys; their terms are below), `marginalia` (API key), `yacy` (a YaCy peer you run), `mwmbl` (an open index whose data is licensed CC BY-NC-SA 4.0, so for non-commercial use only: [terms](https://mwmbl.org/terms), effective 10 May 2025), `qwant` (flagged so by SearXNG, but its `about` block names no API documentation: it calls the endpoint Qwant's own site uses) |

SpiderFoot itself only talks to your instance, and the modules' examples
only name `yacy`. Engines in the left column read another search
engine's result pages, which is what SpiderFoot refuses to do itself or pay
a service to do (SerpApi and DataForSEO, below), and which the search
engines concerned may not allow (their terms were not reviewed here; Google's
Programmable Search terms, below, forbid caching results even through its
API). Pointing SpiderFoot at an instance that
uses them is the operator's decision and responsibility; to keep to
official APIs and open indexes, set `engines` (or `searxng_engines`) to
engines from the right column whose terms allow keeping results.
Routing an API through SearXNG does not change its terms either: results
from `braveapi`, `kagi` or `exaapi` still end up stored in SpiderFoot's scan
database, which those providers' terms forbid (below).

### 5. Other settings and what SpiderFoot reports

| Option | Effect |
|---|---|
| `url` / `searxng_url` | Base URL, e.g. `https://searx.example.org` or `http://127.0.0.1:8888/searxng`; a trailing `/search` is dropped |
| `categories` | e.g. `general`; blank uses the instance default |
| `language` | `en`, `en-US`, `all`, `auto` (`searx/webutils.py` `VALID_LANGUAGE_CODE`); blank uses the instance default |
| `safesearch` | `0`, `1` or `2`; blank uses the instance default |
| `max_results` | `sfp_searxng` only: results per host. Pages are fetched while they hold at least 10 results and bring new ones, at most 5 pages; each page is another round of queries to the engines |

| Reply | Meaning | SpiderFoot |
|---|---|---|
| 200 JSON with `results` | normal | uses the results |
| 200 JSON, `results` empty, `unresponsive_engines` empty | nothing found | moves on |
| 200 JSON, `results` empty, `unresponsive_engines` set | every engine failed (CAPTCHA, timeout, suspended) | reports the engines and skips this query |
| 200 JSON with results and `unresponsive_engines` | some engines failed | reports each failed engine once per scan, at info level |
| 200 HTML | bot check or login page, or the limiter's redirect to the start page | stops using the instance* |
| 400 `{"error": "Invalid value … for parameter …"}` | rejected parameter | skips the query |
| 401 / 403 | proxy credentials wrong, or `json` not in `search.formats` | stops using the instance* |
| 404 | wrong base URL | stops using the instance* |
| 429 `Too Many Requests` | the limiter | stops using the instance* |
| other 429 | a proxy's rate limit | waits (`Retry-After`, at most 10 s), retries once, then skips the query |
| 500 `{"error": "search error"}`, 502–504 | instance or proxy failure | skips the query |

\* For the rest of the scan. `sfp_searxng` stops; `sfp_socialprofiles` and
`sfp_pastebin` with `method` `auto` move on to Mojeek or Google if one is
configured.

Check an instance by hand:

```sh
curl -s -H 'Accept: application/json' \
  'https://searx.example.org/search?q=site%3Aspiderfoot.net&format=json' | head -c 400
```

## Mojeek Search API

`sfp_mojeek`, and the Mojeek choice of the other two modules, use the
official Search API (<https://www.mojeek.com/services/search/web-search-api/>).
Use a **Business or Enterprise** plan key. Mojeek's API terms allow keeping
results only on a plan with storage rights, and the Startup plan has none
(below).

- Mojeek's `site:` needs a word beside it
  (<https://blog.mojeek.com/2023/08/mojeek-operators-a-guide.html>,
  3 August 2023: it "requires a query in order to work"; its example is
  `site:example.com example`). `sfp_mojeek` therefore searches
  `site:www.spiderfoot.net spiderfoot`, the host plus the domain word.
  The other two modules' queries already carry words.
- Documented operators: `site:`, `inanchor:`, `intext:`, `intitle:`,
  `inurl:`, the `all…` forms, `since:` and `before:`
  (<https://www.mojeek.com/support/search-operators.html>). Quoted phrases
  are not documented.
- Errors come back as HTTP 200 with another status:
  `Access Denied: invalid key/password` (live, 2026-11-29), or
  `ERROR: Daily Limit Reached` (documented). Without a key the endpoint
  answers 403 with an empty body. All of these stop `sfp_mojeek`; the
  other two modules move on to Google under `auto` if a Google key is set.
- Mojeek processes the queries as your processor under the UK and EU GDPR,
  and its terms (1(ix)) leave "a lawful basis for the queries you submit"
  to you. `sfp_socialprofiles` sends the names of people it finds.

## Google Custom Search JSON API

Google closed the API to new customers and discontinues it on **1 January
2027** (<https://developers.google.com/custom-search/v1/overview>). Engines
created since 20 January 2026 can search only up to 50 listed domains.
SpiderFoot's public engine predates that. After the shutdown, errors carry
*"(Google discontinued the Custom Search JSON API on 2027-01-01)"*, and
`auto` in `sfp_socialprofiles` and `sfp_pastebin` no longer picks Google.

Google is kept, last in `auto`, only so that existing users keep the
behaviour they had until the API goes away. Its terms do not fit
SpiderFoot's storage any better than the rejected providers': the
[Programmable Search Engine Terms of Service](https://support.google.com/programmable-search/answer/1714300)
(read 2026-11-29) say in 1.3 "You may not in any way frame, cache or modify
the Results produced by Google, except as otherwise agreed to between You
and Google", and in 1.4(a) that you shall not "edit, modify, truncate,
filter or change the order of the information contained in any Results".
Prefer your SearXNG instance or a Mojeek Business key.

## Which official search APIs a self-hosted OSINT tool may use

SpiderFoot keeps every event it emits, raw search results included, in
its scan database until the scan is deleted. A provider fits only if its
terms let a customer **store results indefinitely**. Searching the web with
a tool that reads a search engine's result pages is out of bounds for
SpiderFoot, and that includes paying someone else to do it.

Read on **2026-11-29** from each provider's own documentation and terms
(copies kept with the task notes):

| Provider | Endpoint and auth | Price, free tier | Operators | Storage clause | Decision |
|---|---|---|---|---|---|
| **Mojeek Search API** | `GET https://api.mojeek.com/search?q=…&fmt=json`, `api_key` parameter (Quickstart) | Startup £2 / 1k requests (5 qps, 100k/day, ≤10 results), Business £3 / 1k (10 qps, 400k/day, ≤40), Enterprise by quote. A free credit on Startup sign-up (card needed) | `site:` (needs a word), `in*:`, `since:`, `before:` | [API Terms of Service](https://www.mojeek.com/about/legal/api-terms.html) 1(vi)(f): "You may retain Data indefinitely only if you subscribe to a plan with storage rights." 1(vi)(h)(1): "Do not compile, copy or store any Data unless you subscribe to a plan with storage rights. Without storage rights, do not cache any Data except temporarily, to serve the same user, for up to 1 hour." 1(vi)(h)(3): "Do not use Data as part of any search index." 1(vi)(b): "You may reorder the ranking of search results." [Pricing FAQ](https://www.mojeek.com/services/search/web-search-api/): "our Business Plan and Enterprise Plan have storage rights which permit indefinite data retention. The Startup Plan enables you to cache results for one hour". The terms page carries no date | **Implemented** (`MojeekSearch`, `sfp_mojeek`). Business or Enterprise plan only |
| **Kagi Search API** | `POST https://kagi.com/api/v1/search`, `{"query": …}`, `Authorization: Bearer` | $12 / 1k requests, pay as you go, invoiced at $100 | `site:`, quotes, `filetype:`, `inurl:`, `intitle:` ([operators](https://help.kagi.com/kagi/features/search-operators.html)) | [Kagi API Terms of Service](https://kagi.com/privacy/api), effective 2026-09-22, "What you may not do": "Store, cache, or build a database of Results beyond the transient caching needed to operate your application. You may not create a persistent copy of, or a derivative index from, the Kagi search index or other Results". On termination you "must ... delete any cached Results" | Rejected: storage forbidden. Exceptions only by a written agreement with developers@kagi.com |
| **Exa** | `POST https://api.exa.ai/search`, `x-api-key` or `Authorization: Bearer` | $7 / 1k (`auto`, `fast`), $4 / 1k (`lite`), 10 results included. $10 free credit a month (Starter) | `includeDomains` / `excludeDomains` instead of `site:`; no exact-phrase operator | [Terms of Service](https://exa.ai/assets/Exa_Labs_Terms_of_Service.pdf) (linked from exa.ai/terms; no date in the text) 4.2(a): you may not "download, modify, copy, distribute, transmit, display, perform, reproduce, duplicate, publish, license, create derivative works from, or offer for sale any information contained on, or obtained from or through, the Services, except for temporary files that are automatically cached by your web browser for display purposes". 1.2(c): a "perpetual and irrevocable license to ... cache, store ... any User Input and Output" for Exa | Rejected: copying results is forbidden, and every query (a target's name or address) is licensed to Exa |
| **Tavily** | `POST https://api.tavily.com/search`, `Authorization: Bearer tvly-…` | 1,000 free credits a month, then $0.008 a credit | `include_domains` / `exclude_domains`; `exact_match` for quoted phrases | [Platform Terms of Service](https://www.tavily.com/terms), last updated May 4, 2026. No clause grants any right to keep Output ("Services" expressly excludes Output). 9.2: a "perpetual, and irrevocable license to collect, host, use, access, view, store, copy ... Customer Input" to "improve the Services". 3.2(xiv): no use "in connection with any products, services, or materials that constitute, promote, or are used primarily for the purpose of dealing in ... hacking, surveillance, interception" | Rejected: no clear permission to store, every query licensed to Tavily, and a surveillance clause an OSINT tool cannot rule out |
| **SerpApi** | `GET https://serpapi.com/search.json?engine=google&q=…&api_key=…` | Free 250 searches a month; Starter $25 for 1,000 a month | whatever the scraped engine supports | [Terms](https://serpapi.com/legal), last updated August 27, 2026, Section 13: "SerpApi will assume the liabilities of scraping and parsing search engine results ... (U.S. Legal Shield)"; Section 2: "You agree not to reproduce, duplicate, copy, sell, resell or exploit any portion of the Service ... without express written permission". Google sued SerpApi on 19 December 2025 under the DMCA over circumventing its SearchGuard protection (N.D. Cal., 4:25-cv-10826-YGR). The court dismissed the claims on 20 July 2026, partly with leave to amend, and dismissed the amended complaint on 9 November 2026, with 21 days to amend once more ([SerpApi](https://serpapi.com/blog/court-dismisses-googles-amended-complaint-against-serpapi/), [PPC Land](https://ppc.land/google-faces-21-day-deadline-to-save-its-dmca-case-against-serpapi/)). The decision below does not rest on the suit | Rejected: the service is scraping search engines' result pages, which SpiderFoot does not do, directly or by proxy |
| **Yandex Search API** (Yandex Cloud) | `POST https://searchapi.api.cloud.yandex.net/v2/web/search` (and a deferred mode), a Yandex Cloud API key or IAM token. Results come as base64 XML or HTML (`rawData`) | $4.00 / 1k synchronous (daytime), $0.25 / 1k deferred; no free tier listed | Yandex query language | [Terms of Use of Yandex Search API](https://yandex.com/legal/cloud_terms_search_api/en/), effective 7 September 2026, 3.2: "It is allowed to send requests and use search results for the purpose of their use on the Customer's product. The placement of search results is allowed in any design (design), but without alteration of results order." Nothing on storing. The docs also warn the API runs "outside the information system certified under 152-FZ" | Rejected: no clear permission to keep results, and SpiderFoot filters and reorders them |
| **DataForSEO** | `POST https://api.dataforseo.com/v3/serp/google/organic/live/regular`, HTTP Basic (login:password) | from $0.0006 per SERP of 10 results (standard queue); live mode costs more | whatever Google supports | [Terms of Service](https://dataforseo.com/terms-of-service), updated 12 June 2026, 7.1: SERP data "shall not be used to compete with or adversely affect the business interests of the search engine providers"; 7.2: you indemnify DataForSEO against "any use of SERP data that violates the terms of service or legal rights of the search engine providers" | Rejected: it resells scraped result pages, and the risk of breaking the search engines' terms is put on the operator |
| **Brave Search API** (checked earlier the same day) | `GET https://api.search.brave.com/res/v1/web/search`, `X-Subscription-Token` | self-serve plans | `site:`, quotes | [Search API Terms of Use](https://api-dashboard.search.brave.com/terms-of-service), 1 Sep 2026, 3(b)(i): no "store, cache, or create a database of Search Results, in whole or in part, other than transient storage". [FAQ](https://brave.com/search/api/): storing is "Yes, with a custom plan" | Rejected for the self-serve plans; a plan with storage rights goes through Brave's sales |
| **Google Custom Search JSON API** | `GET https://www.googleapis.com/customsearch/v1?q=…&cx=…&key=…` | 100 free queries a day, then paid; closed to new customers, discontinued 2027-01-01 ([overview](https://developers.google.com/custom-search/v1/overview)) | Google's | [Programmable Search Engine Terms of Service](https://support.google.com/programmable-search/answer/1714300), no date in the text, 1.3: "You may not in any way frame, cache or modify the Results produced by Google, except as otherwise agreed to between You and Google." 1.4(a): you shall not "edit, modify, truncate, filter or change the order of the information contained in any Results" | Not chosen on its terms, which rule storage out. Kept as the legacy provider, last in `auto`, until the shutdown, so that existing setups keep working; the owner decides whether to keep it until then |
| **Bing Web Search API** | — | — | — | — | Retired 2025-08-11 |

If a provider later offers storage rights on a plan an operator can buy,
it fits the same layer. A `SearchProvider` subclass needs `_url()`,
`_parse()` and `problem`. The Brave notes in `spiderfoot/search.py` list
what such a subclass would need.

## Tests

Offline: `test/unit/modules/test_spiderfoot_search.py` covers the providers;
`test_sfp_searxng.py`, `test_sfp_mojeek.py`, `test_sfp_googlesearch.py`,
`test_sfp_socialprofiles.py` and `test_sfp_pastebin.py` cover the modules.

- **SearXNG fixtures** (`fixtures/sfp_searxng/`) were built with SearXNG's
  own serialisation at commit `254cb81591b13db0814f1dd2f38e20143839681a`.
  The generator copies the `Result` / `MainResult` msgspec structs from
  `searx/result_types/_base.py` and SearXNG's `calculate_score()` and
  `get_ordered_results()` from `searx/results.py`. It serialises with
  `get_json_response()` and `JSONEncoder` from `searx/webutils.py`, under
  msgspec 0.22.0 as pinned there. Regenerate them with
  `uv run --no-project --with msgspec==0.22.0 python test/unit/modules/fixtures/sfp_searxng/make_fixtures.py`.
  The failure fixtures are werkzeug 3.1.9's
  Forbidden page, the limiter's `Too Many Requests` (seen live on 4 of 6
  public instances, one request each, 2026-11-29), and a trimmed Anubis
  page.
- **Mojeek fixtures** (`fixtures/sfp_mojeek/`) follow the documented JSON
  Response Format. The bad-key reply is a live capture.

Live (`SF_LIVE=1`, see `test/README.md`): `test/live/test_live_sfp_searxng.py`
runs against **your** instance only, never a public one. It needs
`SF_KEY_SEARXNG_URL`; `SF_KEY_SEARXNG_AUTH_HEADER`, `SF_KEY_SEARXNG_USERNAME`
and `SF_KEY_SEARXNG_PASSWORD` are optional, and so is `SF_SEARXNG_ENGINES`
(the engines to ask, comma-separated). The engines are not a secret, so they
carry no `SF_KEY_` prefix and CI takes them from a repository variable: the
workflow scrubs every `SF_KEY_*` value from the uploaded results, which for
an engine name such as `google` would mangle test names.
`test/live/test_live_sfp_mojeek.py` reads `SF_KEY_MOJEEK`; its two unkeyed
tests send one request each with a missing and a bad key. The live tests of
`sfp_socialprofiles` and `sfp_pastebin` use the same variables, plus
`SF_KEY_GOOGLE` and `SF_KEY_GOOGLE_CX`.
