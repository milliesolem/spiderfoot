# test_output_safety.py
"""Regression tests for the review findings, through a real in-process MCP client session.

Covers: credential redaction, invisible characters, the response size budget,
pagination of logs and event types, non-ASCII case folding, the investigation
prompt, the start_scan target policy and the list_scans target filter.
"""
import json
import time

import pytest
import responses

from spiderfoot import SpiderFootDb, SpiderFootEvent
from spiderfoot.mcp import DirectBackend, ServerSettings, WebBackend, build_server, validate
from spiderfoot.mcp.errors import BackendError
from test.unit.mcp.fixtures import (
    EDGE_CHILDREN,
    EDGE_ID,
    EDGE_OLD_SECRET,
    EDGE_SECRET,
    SCAN_ID,
    SECRET_KEY,
    TAG_TEXT,
    FakeWebUI,
    edge_db,
    fixture_db,
)
from test.unit.mcp.test_protocol import call, error_text, payload, run_session

EDGE_URL = "http://edge.test:5001"
SECRETS = (EDGE_SECRET, EDGE_OLD_SECRET, "tok-UNLISTED-123456")


def _no_secret(text):
    for s in SECRETS:
        assert s not in text, s
        # Nor a recognisable start of it left by clipping.
        assert s[:8] not in text, s[:8]


@pytest.fixture
def edge(tmp_path):
    return edge_db(tmp_path)


@pytest.fixture(params=["direct", "web", "web-read-only"])
def edge_server(request, edge):
    """The edge database served by each backend (and a --read-only web server)."""
    path, ids = edge
    if request.param == "direct":
        yield build_server(DirectBackend(path)), ids
        return
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        FakeWebUI(path, EDGE_URL).install(rsps)
        settings = ServerSettings(read_only=request.param.endswith("read-only"))
        yield build_server(WebBackend(EDGE_URL), settings), ids


class TestRedaction:
    """Saved API keys used to reach the client through get_scan_log (security finding, high)."""

    def test_scan_log_never_contains_keys(self, edge_server):
        server, _ = edge_server
        full = call(server, "get_scan_log", {"scan_id": EDGE_ID, "limit": 500})
        text = full.content[0].text
        _no_secret(text)
        lines = payload(full)["lines"]
        fetching = [line["message"] for line in lines if line["message"].startswith("Fetching (GET)")]
        assert fetching == ["Fetching (GET): https://www.ipqualityscore.com/api/json/ip/[REDACTED]/8.8.8.8"
                            "?strictness=0 (proxy=None)"]
        # A key that is not configured anywhere is still masked when it sits in a credential URL parameter.
        assert any("access_token=[REDACTED]&q=1" in line["message"] for line in lines)
        errors = call(server, "get_scan_log", {"scan_id": EDGE_ID, "errors_only": True})
        _no_secret(errors.content[0].text)
        # The old key (only in the scan's stored config) is masked too.
        assert "apiKey=[REDACTED]" in payload(errors)["lines"][0]["message"]

    def test_clipping_does_not_leave_part_of_a_key(self, edge_server):
        server, _ = edge_server
        cut = len("Fetching (GET): https://www.ipqualityscore.com/api/json/ip/") + 12
        out = call(server, "get_scan_log", {"scan_id": EDGE_ID, "limit": 500, "max_message_length": cut})
        _no_secret(out.content[0].text)
        assert any(line["message"].endswith("/ip/[REDACTED]") for line in payload(out)["lines"])

    def test_results_search_and_resources_are_redacted(self, edge_server):
        server, ids = edge_server
        rows = call(server, "get_scan_results", {"scan_id": EDGE_ID, "event_type": "RAW_RIR_DATA", "limit": 50})
        _no_secret(rows.content[0].text)
        assert "request https://api.example/v1/[REDACTED]/lookup" in [r["value"] for r in payload(rows)["results"]]
        hits = call(server, "search_results", {"value": EDGE_SECRET[:12]})
        _no_secret(hits.content[0].text)
        assert payload(hits)["total"] == 1
        prov = call(server, "get_result_provenance", {"scan_id": EDGE_ID, "result_id": ids["leaked"]})
        _no_secret(prov.content[0].text)

        async def read(client):
            return (await client.read_resource(f"spiderfoot://scan/{EDGE_ID}/summary")).contents[0].text
        _no_secret(run_session(server, read))

    def test_list_modules_reports_key_status_only(self, edge_server):
        server, _ = edge_server
        mods = call(server, "list_modules", {"keyword": "ipqualityscore", "verbose": True})
        _no_secret(mods.content[0].text)


class TestHiddenCharacters:
    """Tag characters and bidi overrides used to reach the agent verbatim (security finding, low)."""

    def test_values_show_escapes_and_a_flag(self, edge_server):
        server, ids = edge_server
        out = call(server, "get_scan_results", {"scan_id": EDGE_ID, "event_type": "EMAILADDR", "limit": 50})
        text = out.content[0].text
        assert not any(0xE0000 <= ord(c) <= 0xE0FFF or c == "‮" for c in text)
        row = [r for r in payload(out)["results"] if r["id"] == ids["smuggled"]][0]
        assert row["hidden_characters"] is True
        # Nothing is lost: each hidden character becomes a visible escape of its code point.
        expected = "admin@example.com" + "".join("\\u{%04X}" % (0xE0000 + ord(c)) for c in TAG_TEXT) + "\\u{202E}gnp.exe"
        assert row["value"] == expected and "truncated" not in row
        plain = [r for r in payload(out)["results"] if r["id"] == ids["email"]][0]
        assert "hidden_characters" not in plain and plain["value"] == "şükrü@örnek.com.tr"

    def test_escapes_do_not_break_max_value_length(self, edge_server):
        server, ids = edge_server
        out = payload(call(server, "get_scan_results", {"scan_id": EDGE_ID, "event_type": "EMAILADDR",
                                                        "max_value_length": 40, "limit": 50}))
        row = [r for r in out["results"] if r["id"] == ids["smuggled"]][0]
        assert len(row["value"]) == 40 and row["truncated"] is True and row["hidden_characters"] is True


class TestResponseBudget:
    """Graph, provenance and correlations used to exceed --max-response-chars (findings, medium and low)."""

    def _server(self, path, budget):
        return build_server(DirectBackend(path), ServerSettings(max_response_chars=budget))

    def test_graph_fits_by_measuring_real_sizes(self, edge):
        path, ids = edge
        for budget in (80000, 20000, 6000):
            out = call(self._server(path, budget), "get_result_graph",
                       {"scan_id": EDGE_ID, "result_id": ids["email"], "depth": 2, "max_nodes": 300,
                        "max_value_length": 2000})
            graph = payload(out)
            assert len(out.content[0].text) <= budget
            node_ids = {n["id"] for n in graph["nodes"]}
            assert graph["node_count"] == len(graph["nodes"]) and graph["edge_count"] == len(graph["edges"])
            assert all(e["from"] in node_ids and e["to"] in node_ids for e in graph["edges"])
            # Regression: a 20000-character budget used to leave only the centre node.
            assert graph["node_count"] > 10, budget
        full = payload(call(self._server(path, 200000), "get_result_graph",
                            {"scan_id": EDGE_ID, "result_id": ids["email"], "max_nodes": 300}))
        assert full["node_count"] == EDGE_CHILDREN + 2 and full["truncated"] is False

    def test_provenance_budgets_parents_and_result(self, edge):
        path, ids = edge
        for budget in (80000, 20000, 4000):
            out = call(self._server(path, budget), "get_result_provenance",
                       {"scan_id": EDGE_ID, "result_id": ids["leaf"], "max_value_length": 20000})
            body = payload(out)
            assert len(out.content[0].text) <= budget
            assert body["result"]["value"] == "leaf@example.com"
        roomy = payload(call(self._server(path, 80000), "get_result_provenance",
                             {"scan_id": EDGE_ID, "result_id": ids["leaf"], "max_value_length": 20000}))
        assert len(roomy["parents"]) == 10 and roomy["parents_truncated"] is False and roomy["truncated"] is False
        tight = payload(call(self._server(path, 4000), "get_result_provenance",
                             {"scan_id": EDGE_ID, "result_id": ids["leaf"], "max_value_length": 20000}))
        assert tight["parents"] and all(p.get("truncated") for p in tight["parents"] if p["type"] == "RAW_RIR_DATA")

    def test_correlations_budget_their_events(self, edge):
        path, _ = edge
        for budget in (80000, 8000):
            out = call(self._server(path, budget), "get_correlations",
                       {"scan_id": EDGE_ID, "events_per_correlation": 100, "max_value_length": 20000})
            body = payload(out)
            assert len(out.content[0].text) <= budget
            assert body["returned"] == 1 and body["correlations"][0]["events"]
        roomy = payload(call(self._server(path, 80000), "get_correlations",
                             {"scan_id": EDGE_ID, "events_per_correlation": 100, "max_value_length": 20000}))
        assert len(roomy["correlations"][0]["events"]) == 40  # values shortened rather than events dropped

    def test_single_oversized_row_and_json_escapes(self, tmp_path):
        """A row of control characters is 6x longer as JSON; one such row used to exceed the budget."""
        path = str(tmp_path / "ctl.db")
        dbh = SpiderFootDb({"__database": path}, init=True)
        dbh.scanInstanceCreate("CTRL0001", "ctl", "example.com")
        dbh.scanInstanceSet("CTRL0001", started=time.time() * 1000, ended=time.time() * 1000, status="FINISHED")
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        dbh.scanEventStore("CTRL0001", root)
        parent = root
        for i in range(55):
            evt = SpiderFootEvent("RAW_RIR_DATA", f"{i:03d}" + "\x01" * 19997, "sfp_x", parent)
            dbh.scanEventStore("CTRL0001", evt)
            parent = evt
        dbh.close()
        server = self._server(path, 80000)
        rows = call(server, "get_scan_results", {"scan_id": "CTRL0001", "limit": 500, "max_value_length": 20000})
        assert len(rows.content[0].text) <= 80000 and payload(rows)["results"][0]["truncated"] is True
        prov = call(server, "get_result_provenance", {"scan_id": "CTRL0001", "result_id": parent.hash,
                                                       "max_value_length": 20000})
        body = payload(prov)
        assert len(prov.content[0].text) <= 80000 and body["parents"]

    @pytest.mark.parametrize("name,args", [
        ("list_scans", {}),
        ("get_scan", {"scan_id": EDGE_ID, "include_modules": True}),
        ("get_scan_results", {"scan_id": EDGE_ID, "limit": 500, "max_value_length": 20000}),
        ("get_scan_results", {"scan_id": EDGE_ID, "unique": True, "limit": 500, "max_value_length": 20000}),
        ("search_results", {"value": "example", "limit": 500, "max_value_length": 20000}),
        ("get_correlations", {"scan_id": EDGE_ID, "events_per_correlation": 100, "max_value_length": 20000}),
        ("get_scan_log", {"scan_id": EDGE_ID, "limit": 500, "max_message_length": 5000}),
        ("list_modules", {"verbose": True, "limit": 400}),
        ("list_event_types", {"limit": 500}),
    ])
    def test_every_tool_stays_under_a_small_budget(self, edge, name, args):
        path, _ = edge
        out = call(self._server(path, 4000), name, args)
        assert len(out.content[0].text) <= 4000
        payload(out)


class TestPaginationAndSearch:

    def test_event_types_offset(self, edge):
        """Regression: next_offset was offered but offset was ignored."""
        path, _ = edge
        server = build_server(DirectBackend(path), ServerSettings(max_response_chars=4000))
        first = payload(call(server, "list_event_types", {}))
        assert first["has_more"] and first["next_offset"]
        second = payload(call(server, "list_event_types", {"offset": first["next_offset"]}))
        assert second["offset"] == first["next_offset"]
        assert not {t["event"] for t in first["event_types"]} & {t["event"] for t in second["event_types"]}
        small = payload(call(server, "list_event_types", {"limit": 5, "offset": 5}))
        assert small["returned"] == 5 and small["offset"] == 5

    def test_scan_log_continues_and_filters_levels(self, edge_server):
        """Regression: a truncated log could not be continued, and DEBUG could not be skipped."""
        server, _ = edge_server
        page1 = payload(call(server, "get_scan_log", {"scan_id": EDGE_ID, "limit": 10}))
        assert page1["total"] == 34 and page1["has_more"] and page1["next_offset"] == 10
        page2 = payload(call(server, "get_scan_log", {"scan_id": EDGE_ID, "limit": 10, "offset": 10}))
        assert page2["offset"] == 10 and page2["lines"][0]["message"] != page1["lines"][0]["message"]
        status = payload(call(server, "get_scan_log", {"scan_id": EDGE_ID, "levels": ["STATUS", "ERROR"]}))
        assert status["total"] == 3 and {line["level"] for line in status["lines"]} == {"STATUS", "ERROR"}
        assert "errors_only=true conflicts" in error_text(
            call(server, "get_scan_log", {"scan_id": EDGE_ID, "errors_only": True, "levels": ["DEBUG"]}))

    @pytest.mark.parametrize("needle", ["ŞÜKRÜ", "şükrü", "çılgın", "ÇILGIN", "istanbul"])
    def test_search_is_case_insensitive_for_turkish(self, edge_server, needle):
        server, _ = edge_server
        assert payload(call(server, "search_results", {"value": needle, "scan_id": EDGE_ID}))["total"] >= 1

    def test_list_scans_filter_finds_escaped_targets(self, edge_server):
        server, _ = edge_server
        scans = payload(call(server, "list_scans", {"target": "o'brien"}))["scans"]
        assert [s["id"] for s in scans] == [EDGE_ID]
        assert scans[0]["target"] == "Conan O&#x27;Brien" and scans[0]["target_html_escaped"] is True


class TestPromptAndEventTypes:

    def test_prompt_names_exact_types(self, tmp_path):
        path, _ = fixture_db(tmp_path)

        async def fn(client):
            return await client.get_prompt("investigate_target", {"target": "example.com"})
        text = run_session(build_server(DirectBackend(path)), fn).messages[0].content.text
        assert "VULNERABILITY_*" not in text and "MALICIOUS_*" not in text
        assert "list_event_types" in text and "exact" in text

    def test_wildcard_event_type_lists_matches(self, tmp_path):
        path, _ = fixture_db(tmp_path)
        text = error_text(call(build_server(DirectBackend(path)), "get_scan_results",
                               {"scan_id": SCAN_ID, "event_type": "VULNERABILITY_*", "unique": True}))
        assert "not a pattern" in text and "VULNERABILITY_CVE_CRITICAL" in text and "VULNERABILITY_GENERAL" in text


class TestTargetPolicy:
    """start_scan used to accept loopback, link-local, private and /0 targets (security finding, medium)."""

    @pytest.fixture(autouse=True)
    def _web(self, tmp_path, monkeypatch):
        self.resolved = {"intranet.example.com": ["10.1.2.3"], "mixed.example.com": ["10.1.2.3", "93.184.216.34"],
                         "rebind.example.org": ["127.0.0.1", "::1"]}
        monkeypatch.setattr(validate, "_resolve", lambda name: self.resolved.get(name, ["93.184.216.34"]))
        self.path, _ = fixture_db(tmp_path)
        self.fake = FakeWebUI(self.path, "http://sf.test:5001")
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            self.fake.install(rsps)
            yield

    @pytest.mark.parametrize("target", ["127.0.0.1", "::1", "169.254.169.254", "10.0.0.0/24", "fd00::/120",
                                        "0.0.0.0/0", "127.0.0.1/8", "100.64.1.1", "192.168.1.1", "224.0.0.1",
                                        "8.0.0.0/8", "2001:4860::/32", "intranet.example.com",
                                        "rebind.example.org", "printer.local", "metadata.google.internal",
                                        "admin@corp.internal"])
    def test_internal_targets_refused(self, target):
        server = build_server(WebBackend("http://sf.test:5001"))
        text = error_text(call(server, "start_scan", {"target": target, "modules": ["sfp_dnsresolve"]}))
        assert "Refusing to scan" in text and "--allow-internal-targets" in text
        assert not self.fake.started

    @pytest.mark.parametrize("target,problem", [
        ("999.1.1.1", "'999.1.1.1' is not a valid IPv4 address."),
        ("1.2.3.4/99", "'1.2.3.4/99' is not a valid IPv4 netblock."),
        ("dead::beef::1", "'dead::beef::1' is not a valid IPv6 address."),
        ("cafe", "Could not recognise 'cafe' as a SpiderFoot target."),  # SpiderFoot alone: an IPv6 address
    ])
    def test_malformed_addresses_are_explained(self, target, problem):
        """These used to reach the policy's ipaddress calls and end as "Internal error (ValueError)"."""
        server = build_server(WebBackend("http://sf.test:5001"))
        text = error_text(call(server, "start_scan", {"target": target, "modules": ["sfp_dnsresolve"]}))
        assert problem in text and "Internal error" not in text
        assert not self.fake.started

    @pytest.mark.parametrize("target", ["8.8.8.8", "2001:4860:4860::8888", "93.184.216.0/24", "example.com",
                                        "mixed.example.com", "bob@example.com"])
    def test_public_targets_accepted(self, target):
        server = build_server(WebBackend("http://sf.test:5001"))
        assert payload(call(server, "start_scan", {"target": target, "modules": ["sfp_dnsresolve"]}))["scan_id"]

    def test_operator_can_allow_internal_targets(self):
        server = build_server(WebBackend("http://sf.test:5001"), ServerSettings(allow_internal_targets=True))
        assert payload(call(server, "start_scan", {"target": "127.0.0.1", "modules": ["sfp_dnsresolve"]}))["scan_id"]
        assert "--allow-internal-targets" in payload(call(server, "get_server_info"))["target_policy"]
        default = payload(call(build_server(WebBackend("http://sf.test:5001")), "get_server_info"))
        assert default["target_policy"].startswith("public targets only")
        read_only = build_server(WebBackend("http://sf.test:5001"), ServerSettings(read_only=True))
        assert "target_policy" not in payload(call(read_only, "get_server_info"))

    def test_start_scan_reports_module_count_on_web(self):
        server = build_server(WebBackend("http://sf.test:5001"))
        out = payload(call(server, "start_scan", {"target": "example.org", "modules": ["sfp_dnsresolve"]}))
        assert out["modules"] == 2
        assert "Conan" not in json.dumps(self.fake.started)
        # the web UI scans targets as typed, so an apostrophe is fine
        out = payload(call(server, "start_scan", {"target": "Conan O'Brien", "target_type": "HUMAN_NAME",
                                                  "modules": ["sfp_dnsresolve"]}))
        assert out["target"] == "Conan O'Brien" and out["target_type"] == "HUMAN_NAME"
        assert self.fake.started_targets[-1] == "Conan O'Brien"

    def test_start_scan_refuses_apostrophes_on_an_older_web_ui(self):
        legacy = FakeWebUI(self.path, "http://old.test:5001", legacy=True)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            legacy.install(rsps)
            server = build_server(WebBackend("http://old.test:5001"))
            refused = error_text(call(server, "start_scan", {"target": "Conan O'Brien", "target_type": "HUMAN_NAME",
                                                             "modules": ["sfp_dnsresolve"]}))
        assert "HTML-escapes" in refused and not legacy.started


class TestMainFixtureWeb:

    def test_secret_key_absent_from_web_outputs(self, tmp_path):
        """The main fixture's saved key never appears in web-backend output either."""
        path, _ = fixture_db(tmp_path)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            FakeWebUI(path, "http://sf.test:5001").install(rsps)
            server = build_server(WebBackend("http://sf.test:5001"))
            texts = [call(server, name, args).content[0].text for name, args in (
                ("get_scan_log", {"scan_id": SCAN_ID}), ("list_modules", {"verbose": True, "limit": 400}),
                ("get_scan", {"scan_id": SCAN_ID, "include_modules": True}))]
        assert SECRET_KEY not in "".join(texts)


# Search provider credentials (spiderfoot/search.py: SearXNG behind a proxy, Mojeek).
SEARX_USER = "searx-operator"
SEARX_PASS = "pw-SEARX@998877"
SEARX_URL = f"https://{SEARX_USER}:pw-SEARX%40998877@searx.example.org"
SEARX_TOKEN_URL = "https://tok-SEARXTOKEN-42@searx2.example.org"
PASTEBIN_USER = "pbuser-0077-x"
PASTEBIN_PASS = "pb-pass-123456"
HEADER_TOKEN = "hdr-TOKEN-5566"
MOJEEK_KEY = "MOJEEK-KEY-31415926"
SEARCH_SECRETS = (SEARX_USER, SEARX_PASS, "pw-SEARX%40998877", "tok-SEARXTOKEN-42", PASTEBIN_USER, PASTEBIN_PASS,
                  HEADER_TOKEN, MOJEEK_KEY)
WEB_URL = "http://sf.test:5001"


def search_db(tmp_path):
    """The main fixture plus saved SearXNG and Mojeek settings, and a scan that logged and found them."""
    path, ids = fixture_db(tmp_path)
    dbh = SpiderFootDb({"__database": path})
    dbh.configSet({
        "sfp_searxng:url": SEARX_URL, "sfp_searxng:username": SEARX_USER, "sfp_searxng:password": SEARX_PASS,
        "sfp_searxng:engines": "yacy",
        "sfp_pastebin:searxng_url": SEARX_TOKEN_URL, "sfp_pastebin:searxng_username": PASTEBIN_USER,
        "sfp_pastebin:searxng_password": PASTEBIN_PASS,
        "sfp_pastebin:searxng_auth_header_secret": f"X-Proxy-Auth: Bearer {HEADER_TOKEN}",
        "sfp_mojeek:api_key": MOJEEK_KEY, "sfp_customfeed:url": "https://feeds.example.org/list.txt",
    })
    dbh.scanLogEvent(SCAN_ID, "STATUS", f"Fetching (GET): {SEARX_URL}/search?q=site%3Aexample.com&format=json", "sflib")
    dbh.scanLogEvent(SCAN_ID, "ERROR", f"SearXNG refused user {PASTEBIN_USER} with header token {HEADER_TOKEN}",
                     "sfp_pastebin")
    dbh.scanLogEvent(SCAN_ID, "ERROR", f"Mojeek rejected {MOJEEK_KEY}; SearXNG {SEARX_USER}:{SEARX_PASS} failed too",
                     "sfp_mojeek")
    dbh.scanLogEvent(SCAN_ID, "STATUS", "Loaded https://feeds.example.org/list.txt", "sfp_customfeed")
    dbh.scanEventStore(SCAN_ID, SpiderFootEvent("RAW_RIR_DATA", f"seen at {SEARX_TOKEN_URL}/search?q=x", "sfp_pastebin",
                                                SpiderFootEvent("ROOT", "example.com", "", None)))
    dbh.close()
    return path, ids


class TestSearchProviderCredentials:
    """User names, user:password@ in URL options, auth headers and SearXNG/Mojeek keys never leave in clear."""

    @pytest.fixture(params=["direct", "web"])
    def search(self, request, tmp_path):
        path, _ = search_db(tmp_path)
        if request.param == "direct":
            backend = DirectBackend(path)
            yield build_server(backend), backend
            return
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            FakeWebUI(path, WEB_URL).install(rsps)
            backend = WebBackend(WEB_URL)
            yield build_server(backend), backend

    @staticmethod
    def _clear(text):
        for secret in SEARCH_SECRETS:
            assert secret not in text, secret

    def test_scan_log_and_results(self, search):
        server, _ = search
        log = call(server, "get_scan_log", {"scan_id": SCAN_ID, "limit": 500})
        self._clear(log.content[0].text)
        lines = [line["message"] for line in payload(log)["lines"]]
        assert "Fetching (GET): https://[REDACTED]@searx.example.org/search?q=site%3Aexample.com&format=json" in lines
        assert "SearXNG refused user [REDACTED] with header token [REDACTED]" in lines
        assert "Mojeek rejected [REDACTED]; SearXNG [REDACTED] failed too" in lines
        # a URL option without user information is no secret: it stays readable
        assert "Loaded https://feeds.example.org/list.txt" in lines
        results = call(server, "get_scan_results", {"scan_id": SCAN_ID, "event_type": "RAW_RIR_DATA", "limit": 50})
        self._clear(results.content[0].text)
        assert "seen at https://[REDACTED]@searx2.example.org/search?q=x" in [r["value"] for r in payload(results)["results"]]
        hits = call(server, "search_results", {"value": "searx2.example.org"})
        self._clear(hits.content[0].text)
        assert payload(hits)["total"] == 1

    def test_list_modules(self, search):
        server, backend = search
        for keyword in ("searx", "pastebin", "mojeek", "social", ""):
            out = call(server, "list_modules", {"keyword": keyword or None, "verbose": True, "limit": 400})
            self._clear(out.content[0].text)
        if isinstance(backend, DirectBackend):  # (the fake web UI lists only a few modules)
            modules = payload(call(server, "list_modules", {"keyword": "pastebin", "verbose": True}))["modules"]
            pastebin = next(m for m in modules if m["name"] == "sfp_pastebin")
            assert "searxng_username" in pastebin["key_options"] and "searxng_url" not in pastebin["key_options"]
            assert "url_options" not in pastebin

    def test_server_info_while_the_backend_answers(self, search, monkeypatch):
        server, backend = search
        assert payload(call(server, "get_server_info"))["reachable"] is True
        monkeypatch.setattr(backend, "health", lambda: {"reads_via": f"proxy {SEARX_URL} for {PASTEBIN_USER}"})
        out = call(server, "get_server_info")
        self._clear(out.content[0].text)
        assert payload(out)["reads_via"] == "proxy https://[REDACTED]@searx.example.org for [REDACTED]"

    def test_server_info_while_the_backend_is_down(self, search, monkeypatch):
        server, backend = search
        payload(call(server, "list_modules", {"keyword": "searx"}))  # the credentials are loaded by now

        def down():
            raise BackendError(f"could not reach SearXNG at {SEARX_URL} with key {MOJEEK_KEY}")
        monkeypatch.setattr(backend, "version", down)
        monkeypatch.setattr(backend, "credential_values", lambda: [])  # nothing new can be loaded
        out = call(server, "get_server_info")
        self._clear(out.content[0].text)
        info = payload(out)
        assert info["reachable"] is False
        assert info["error"] == "could not reach SearXNG at https://[REDACTED]@searx.example.org with key [REDACTED]"
