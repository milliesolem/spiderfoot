# test_web_backend.py
"""WebBackend against a mocked SpiderFoot web UI (responses library)."""
import json

import pytest
import requests
import responses

from spiderfoot.mcp.direct import DirectBackend
from spiderfoot.mcp.errors import (
    BackendError,
    BackendUnavailableError,
    InvalidInputError,
    NotFoundError,
    OperationNotAllowedError,
)
from spiderfoot.mcp.web import WebBackend
from test.unit.mcp.fixtures import (
    BIG_SIZE,
    EDGE_ID,
    SCAN2_ID,
    SCAN_ID,
    SECRET_KEY,
    TARGET,
    FakeWebUI,
    edge_db,
    fixture_db,
)

BASE = "http://sf.test:5001"


class TestWebBackend:
    """Default mode: the web UI has /query, so reads use the same SQL as the direct backend."""

    @pytest.fixture(autouse=True)
    def _web(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)
        self.fake = FakeWebUI(self.path, BASE)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            self.fake.install(rsps)
            self.backend = WebBackend(BASE)
            yield

    def _paths(self):
        return [c[1] for c in self.fake.calls]

    def _queries(self):
        return [c[2]["query"] for c in self.fake.calls if c[1] == "query"]

    def test_requests_ask_for_json(self):
        assert self.backend.version() == "4.0.0"
        headers = self.fake.calls[-1][3]
        assert headers["Accept"] == "application/json"
        assert headers["User-Agent"].startswith("SpiderFoot-MCP")
        assert self.backend.health() == {"reads_via": "/query"}

    def test_list_scans(self):
        scans = self.backend.list_scans()
        assert [s["id"] for s in scans] == [SCAN2_ID, SCAN_ID]
        done = scans[1]
        assert done["status"] == "FINISHED" and done["result_count"] == 10 and done["target"] == TARGET
        assert done["correlations"]["HIGH"] == 1 and done["duration_seconds"] == 540
        assert scans[0]["ended"] is None
        assert "scanlist" not in self._paths()

    def test_scan_meta(self):
        meta = self.backend.scan_meta(SCAN_ID)
        assert meta["name"] == "example.com scan" and meta["status"] == "FINISHED"
        with pytest.raises(NotFoundError):
            self.backend.scan_meta("NOSUCH")

    def test_type_counts_and_modules_never_fetch_the_scan_config(self):
        counts = {t["type"]: t for t in self.backend.scan_type_counts(SCAN_ID)}
        assert counts["IP_ADDRESS"]["count"] == 3 and counts["IP_ADDRESS"]["false_positives"] == 1 and "ROOT" not in counts
        mods = self.backend.scan_modules(SCAN_ID)
        assert "sfp_dnsresolve" in mods
        # /scanopts would return the whole scan config, API keys included; the SQL reads one option.
        assert "scanopts" not in self._paths()
        assert any("_modulesenabled" in q for q in self._queries())

    def test_results_are_paged_and_clipped_in_sql(self):
        rows, total = self.backend.results(SCAN_ID, "IP_ADDRESS", False, 50, 0, 300)
        assert total == 2 and all(not r["false_positive"] for r in rows)
        rows, total = self.backend.results(SCAN_ID, None, True, 3, 0, 300)
        assert total == 10 and len(rows) == 3
        page2, _ = self.backend.results(SCAN_ID, None, True, 3, 3, 300)
        assert not {r["id"] for r in rows} & {r["id"] for r in page2}
        raw, _ = self.backend.results(SCAN_ID, "RAW_RIR_DATA", False, 5, 0, 64)
        assert raw[0]["truncated"] is True and raw[0]["length"] == BIG_SIZE and len(raw[0]["value"]) == 64
        banner, _ = self.backend.results(SCAN_ID, "WEBSERVER_BANNER", False, 5, 0, 300)
        assert banner[0]["value"] == "<b>nginx</b> & co" and banner[0]["source_value"] == "www.example.com"
        assert banner[0]["source_id"] == self.ids["www"]
        assert banner[0]["seen"][19] in "+-"  # epoch-derived time with its UTC offset, as in the direct backend
        assert "scaneventresults" not in self._paths()

    def test_one_small_page_costs_one_small_response(self):
        """Regression: a 1-row page used to download and sort the whole scan on every call."""
        self.fake.response_sizes.clear()
        rows, total = self.backend.results(SCAN_ID, None, True, 1, 0, 16)
        assert len(rows) == 1 and total == 10
        page_query = [q for q in self._queries() if "LIMIT 1 OFFSET 0" in q]
        assert page_query and "substr(c.data, 1, 16)" in page_query[-1]
        assert max(size for path, size in self.fake.response_sizes) < 2000
        self.backend.unique_results(SCAN_ID, None, True, 1, 0, 16)
        self.backend.search("example", None, None, True, 1, 0, 16)
        assert max(size for path, size in self.fake.response_sizes) < 2000
        assert not {"scaneventresults", "scaneventresultsunique", "search"} & set(self._paths())

    def test_unique_results(self):
        rows, total = self.backend.unique_results(SCAN_ID, "IP_ADDRESS", True, 10, 0, 300)
        assert total == 2 and rows[0] == {"type": "IP_ADDRESS", "value": "93.184.216.34", "count": 2}
        rows, total = self.backend.unique_results(SCAN_ID, "IP_ADDRESS", False, 10, 0, 300)
        assert total == 1

    def test_search_is_one_query_across_scans(self):
        rows, total, extra = self.backend.search("admin@EXAMPLE", None, None, False, 10, 0, 300)
        assert total == 2 and {r["scan_id"] for r in rows} == {SCAN_ID, SCAN2_ID} and extra == {}
        assert "search" not in self._paths()
        rows, total, _ = self.backend.search("www.example.com", "INTERNET_NAME", SCAN_ID, False, 10, 0, 300)
        assert total == 1 and rows[0]["id"] == self.ids["www"]
        _, total, _ = self.backend.search("93.184.216.35", None, SCAN_ID, False, 10, 0, 300)
        assert total == 0

    def test_correlations(self):
        corr = self.backend.correlations(SCAN_ID)
        assert corr[0]["risk"] == "HIGH" and corr[0]["event_count"] == 1
        events, total = self.backend.correlation_events(SCAN_ID, corr[0]["id"], 5, 300)
        assert total == 1 and events[0]["id"] == self.ids["email"]

    def test_logs_page_and_filter_levels(self):
        lines, total = self.backend.logs(SCAN_ID, 2, 0, [], 500)
        assert len(lines) == 2 and total == 3
        older, _ = self.backend.logs(SCAN_ID, 2, 2, [], 500)
        assert len(older) == 1 and older[0]["message"].startswith("Scan [ABCD1234] for")
        errors, total = self.backend.logs(SCAN_ID, 5, 0, ["ERROR", "CRITICAL"], 500)
        assert total == 1 and errors[0]["message"] == "sfp_ripe: RIPE API returned HTTP 500 <html>"

    def test_event_types_cached(self):
        types = {t["event"]: t for t in self.backend.event_types()}
        assert types["RAW_RIR_DATA"]["raw"] is True and types["IP_ADDRESS"]["category"] == "ENTITY"
        count = len(self._queries())
        self.backend.event_types()
        assert len(self._queries()) == count

    def test_modules_merge_remote_list_with_local_metadata(self):
        mods = {m["name"]: m for m in self.backend.module_list()}
        assert set(mods) == {"sfp_countryname", "sfp_dnsresolve", "sfp_shodan", "sfp_remoteonly"}
        assert mods["sfp_remoteonly"]["metadata_available"] is False
        assert "COUNTRY_NAME" in mods["sfp_countryname"]["provides"]
        if "key_options" in mods["sfp_shodan"] and mods["sfp_shodan"]["key_options"]:
            assert mods["sfp_shodan"]["api_key_set"] is True
        assert SECRET_KEY not in json.dumps(mods)
        # Key status comes from tbl_config via /query; /optsraw (which rotates the Settings form token) is not used.
        assert "optsraw" not in self._paths()

    def test_credentials_are_collected_for_redaction(self):
        assert SECRET_KEY in self.backend.credential_values()
        assert self.backend.redactor().redact(f"https://x/{SECRET_KEY}/y") == "https://x/[REDACTED]/y"

    def test_provenance_and_graph_use_query_endpoint(self):
        out = self.backend.provenance(SCAN_ID, self.ids["raw"], 5, 50)
        assert [p["type"] for p in out["parents"]] == ["IP_ADDRESS", "INTERNET_NAME", "ROOT"]
        assert all(q.startswith("SELECT") for q in self._queries())
        g = self.backend.graph(SCAN_ID, "93.184.216.34", None, 1, 50, 40)
        assert {n["id"] for n in g["nodes"] if n["start"]} == {self.ids["ip1"], self.ids["dup"]}

    def test_graph_value_with_quotes_is_escaped(self):
        with pytest.raises(NotFoundError):
            self.backend.graph(SCAN_ID, "x' OR '1'='1", None, 1, 50, 40)
        assert "'x'' OR ''1''=''1'" in self._queries()[-1]

    def test_start_scan_posts_form_and_reports_module_count(self):
        out = self.backend.start_scan("n", "example.org", "INTERNET_NAME", "example.org", [], [], "passive")
        assert out["scan_id"] == "NEWSCAN1" and out["status"] == "STARTING" and out["modules"] > 5
        method, path, params, _ = self.fake.calls[-1]
        assert method == "POST" and path == "startscan"
        assert params == {"scanname": "n", "scantarget": "example.org", "modulelist": "", "typelist": "", "usecase": "Passive"}
        out = self.backend.start_scan("n", "jsmith", "USERNAME", '"jsmith"', ["sfp_accounts"], [], None)
        assert self.fake.calls[-1][2]["scantarget"] == '"jsmith"' and self.fake.calls[-1][2]["modulelist"] == "sfp_accounts"
        assert out["modules"] == 2  # sfp_accounts plus the storage module
        self.backend.start_scan("n", "example.org", "INTERNET_NAME", "example.org", [], ["IP_ADDRESS", "EMAILADDR"], "all")
        assert self.fake.calls[-1][2]["typelist"] == "IP_ADDRESS,EMAILADDR"

    def test_start_scan_sends_apostrophes_to_a_web_ui_that_scans_targets_as_typed(self):
        """The web UI validates targets and stores them unchanged: "Conan O'Brien" is scanned as typed."""
        out = self.backend.start_scan("n", "Conan O'Brien", "HUMAN_NAME", '"Conan O\'Brien"', ["sfp_names"], [], None)
        assert out["scan_id"] == "NEWSCAN1"
        assert self.fake.started_targets == ["Conan O'Brien"]
        assert self._paths().count("targettype") == 1
        self.backend.start_scan("n", "a<b>c", "USERNAME", '"a<b>c"', ["sfp_accounts"], [], None)
        assert self.fake.started_targets[-1] == "a<b>c"
        assert self._paths().count("targettype") == 1  # asked once
        # targets without those characters never need the question
        fresh = WebBackend(BASE)
        fresh.start_scan("n", "example.org", "INTERNET_NAME", "example.org", [], [], "passive")
        assert fresh._targets_as_typed is None

    def test_start_scan_refuses_targets_an_older_web_ui_would_escape(self):
        """Older web UIs HTML-escaped ' < > and would scan "Conan O&#x27;Brien"; they have no /targettype."""
        legacy = FakeWebUI(self.path, "http://old.test:5001", legacy=True)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            legacy.install(rsps)
            backend = WebBackend("http://old.test:5001")
            for target in ("Conan O'Brien", "a<b>c"):
                with pytest.raises(InvalidInputError, match="older version that HTML-escapes") as e:
                    backend.start_scan("n", target, "HUMAN_NAME", f'"{target}"', ["sfp_names"], [], None)
                assert "--db --allow-scans" in str(e.value)
            assert "&lt;b&gt;" in str(e.value)
            assert not legacy.started
            # & and " were restored by older web UIs, so they are fine there.
            backend.start_scan("n", "AT&T Labs", "HUMAN_NAME", '"AT&T Labs"', ["sfp_names"], [], None)
            assert legacy.started_targets == ['"AT&T Labs"']

    def test_stop_scan_on_an_older_web_ui_passes_its_refusal_on(self):
        from spiderfoot import SpiderFootDb
        dbh = SpiderFootDb({"__database": self.path})
        dbh.scanInstanceSet(SCAN2_ID, status="INITIALIZING")
        dbh.close()
        legacy = FakeWebUI(self.path, "http://old.test:5001", legacy=True)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            legacy.install(rsps)
            with pytest.raises(OperationNotAllowedError, match="INITIALIZING"):
                WebBackend("http://old.test:5001").stop_scan(SCAN2_ID)

    def test_start_scan_error_is_reported(self):
        with pytest.raises(InvalidInputError, match="refused"):
            self.backend.start_scan("", "example.org", "INTERNET_NAME", "example.org", [], [], "all")

    def test_stop_scan_is_idempotent(self):
        """Regression: a second stop used to relay "please try again later or restart SpiderFoot"."""
        first = self.backend.stop_scan(SCAN2_ID)
        assert first["status"] == "ABORT-REQUESTED" and first["stop_requested"] is True
        assert self.fake.calls[-1][:2] == ("POST", "stopscan")
        posts = self._paths().count("stopscan")
        again = self.backend.stop_scan(SCAN2_ID)
        assert again["status"] == "ABORT-REQUESTED" and "already stopping" in again["note"]
        assert self._paths().count("stopscan") == posts  # nothing sent the second time
        with pytest.raises(OperationNotAllowedError, match="already FINISHED; there is nothing to stop"):
            self.backend.stop_scan(SCAN_ID)
        with pytest.raises(NotFoundError):
            self.backend.stop_scan("NOSUCH")

    def test_stop_scan_while_the_scan_is_still_initialising(self):
        """The web UI stops a scan from creation on; the scanner never starts its modules then."""
        from spiderfoot import SpiderFootDb
        dbh = SpiderFootDb({"__database": self.path})
        dbh.scanInstanceSet(SCAN2_ID, status="INITIALIZING")
        dbh.close()
        out = self.backend.stop_scan(SCAN2_ID)
        assert out["status"] == "ABORT-REQUESTED" and out["stop_requested"] is True
        assert SpiderFootDb({"__database": self.path}).scanInstanceGet(SCAN2_ID)[5] == "ABORT-REQUESTED"

    def test_stop_scan_passes_the_web_uis_refusal_on(self):
        from spiderfoot import SpiderFootDb
        dbh = SpiderFootDb({"__database": self.path})
        dbh.scanInstanceSet(SCAN2_ID, status="PAUSED")
        dbh.close()
        with pytest.raises(OperationNotAllowedError, match=f"Scan {SCAN2_ID} is PAUSED, so it cannot be stopped."):
            self.backend.stop_scan(SCAN2_ID)

    def test_set_false_positive_reports_descendants(self):
        """Regression: marking a seed used to report updated=1 although its descendants were hidden too."""
        out = self.backend.set_false_positive(SCAN_ID, [self.ids["www"]], True)
        # www.example.com plus its 4 children (one was already a false positive).
        assert out["requested"] == 1 and out["changed"] == 4 and out["false_positive_count"] == 5
        assert out["visible_result_count"] == 5 and "descendant" in out["note"]
        rows, _ = self.backend.results(SCAN_ID, "EMAILADDR", True, 5, 0, 50)
        assert rows[0]["false_positive"] is True
        with pytest.raises(OperationNotAllowedError, match="parent"):
            self.backend.set_false_positive(SCAN_ID, [self.ids["email"]], False)
        back = self.backend.set_false_positive(SCAN_ID, [self.ids["www"]], False)
        assert back["false_positive"] is False and back["false_positive_count"] == 0 and back["changed"] == 5

    def test_set_false_positive_checks_scan_and_ids(self):
        with pytest.raises(OperationNotAllowedError, match="finished scans"):
            self.backend.set_false_positive(SCAN2_ID, [self.ids["scan2_email"]], True)
        with pytest.raises(NotFoundError, match="No result"):
            self.backend.set_false_positive(SCAN_ID, ["ab" * 32], True)

    def test_delete_scan(self):
        assert self.backend.delete_scan(SCAN_ID) == {"scan_id": SCAN_ID, "deleted": True}
        with pytest.raises(NotFoundError):
            self.backend.scan_meta(SCAN_ID)
        with pytest.raises(OperationNotAllowedError, match="has not ended"):
            self.backend.delete_scan(SCAN2_ID)

    def test_delete_scan_refuses_every_state_of_a_scan_that_has_not_ended(self):
        """Checked before asking: older web UIs deleted scans still being created or stopping."""
        from spiderfoot import SpiderFootDb
        for status in ("CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING", "ABORT-REQUESTED", "ABORTING"):
            dbh = SpiderFootDb({"__database": self.path})
            dbh.scanInstanceSet(SCAN2_ID, status=status)
            dbh.close()
            posts = self._paths().count("scandelete")
            with pytest.raises(OperationNotAllowedError, match=f"Scan {SCAN2_ID} is {status}: a scan that has not ended") as e:
                self.backend.delete_scan(SCAN2_ID)
            assert ("Wait until it is ABORTED" if status in ("ABORT-REQUESTED", "ABORTING") else "stop_scan") in str(e.value)
            # a scan whose scanner SpiderFoot cannot see is the operator's to force, never the agent's
            assert "only an operator can delete such a scan" in str(e.value) and "delete --force" in str(e.value)
            assert self._paths().count("scandelete") == posts  # nothing sent
        dbh = SpiderFootDb({"__database": self.path})
        dbh.scanInstanceSet(SCAN2_ID, status="ABORTED")
        dbh.close()
        assert self.backend.delete_scan(SCAN2_ID)["deleted"] is True
        sent = [c[2] for c in self.fake.calls if c[1] == "scandelete"]
        assert sent and all(set(params) == {"id"} for params in sent)  # never force


class TestWebDirectParity:
    """Regression: both backends now return the same fields and formats for the same data."""

    @pytest.fixture(autouse=True)
    def _both(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)
        self.edge_path, self.edge_ids = edge_db(tmp_path)
        self.direct = DirectBackend(self.path)
        self.direct_edge = DirectBackend(self.edge_path)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            FakeWebUI(self.path, BASE).install(rsps)
            FakeWebUI(self.edge_path, "http://edge.test:5001").install(rsps)
            self.web = WebBackend(BASE)
            self.web_edge = WebBackend("http://edge.test:5001")
            yield

    @pytest.mark.parametrize("call", [
        lambda b: b.list_scans(),
        lambda b: b.scan_meta(SCAN_ID),
        lambda b: b.scan_type_counts(SCAN_ID),
        lambda b: b.results(SCAN_ID, None, True, 50, 0, 300),
        lambda b: b.unique_results(SCAN_ID, None, False, 50, 0, 300),
        lambda b: b.search("example", None, None, True, 50, 0, 300),
        lambda b: b.correlations(SCAN_ID),
        lambda b: b.logs(SCAN_ID, 10, 0, [], 500),
        lambda b: b.event_types(),
    ])
    def test_same_records(self, call):
        assert call(self.web) == call(self.direct)

    def test_same_records_for_edge_cases(self):
        for call in (lambda b: b.list_scans(), lambda b: b.search("ŞÜKRÜ", None, None, True, 50, 0, 300),
                     lambda b: b.results(EDGE_ID, "EMAILADDR", True, 50, 0, 300),
                     lambda b: b.logs(EDGE_ID, 50, 0, [], 500)):
            assert call(self.web_edge) == call(self.direct_edge)


class TestWebBackendFallback:
    """A web UI without /query: reads fall back to the JSON endpoints."""

    @pytest.fixture(autouse=True)
    def _web(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)
        self.fake = FakeWebUI(self.path, BASE, has_query=False)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            self.fake.install(rsps)
            self.backend = WebBackend(BASE)
            yield

    def _paths(self):
        return [c[1] for c in self.fake.calls]

    def test_health_reports_fallback(self):
        assert "no /query" in self.backend.health()["reads_via"]

    def test_scans_and_counts(self):
        scans = self.backend.list_scans()
        assert {s["id"] for s in scans} == {SCAN_ID, SCAN2_ID}
        assert self.backend.scan_meta(SCAN_ID)["status"] == "FINISHED"
        counts = {t["type"]: t for t in self.backend.scan_type_counts(SCAN_ID)}
        assert counts["IP_ADDRESS"]["count"] == 3 and counts["IP_ADDRESS"]["false_positives"] is None
        assert self.backend.false_positive_count(SCAN_ID) is None
        assert "sfp_dnsresolve" in self.backend.scan_modules(SCAN_ID)

    def test_results_unescape_and_filter_fp_client_side(self):
        rows, total = self.backend.results(SCAN_ID, "IP_ADDRESS", False, 50, 0, 300)
        assert total == 2 and all(not r["false_positive"] for r in rows)
        # sfwebui passes filterfp into the wrong parameter, so it must never be sent.
        sent = [c[2] for c in self.fake.calls if c[1] == "scaneventresults"]
        assert sent and all("filterfp" not in p for p in sent)
        rows, total = self.backend.results(SCAN_ID, "IP_ADDRESS", True, 50, 0, 300)
        assert total == 3
        banner, _ = self.backend.results(SCAN_ID, "WEBSERVER_BANNER", False, 5, 0, 300)
        assert banner[0]["value"] == "<b>nginx</b> & co" and banner[0]["source_value"] == "www.example.com"

    def test_results_cache_mapped_rows_of_finished_scans(self):
        self.backend.results(SCAN_ID, None, True, 3, 0, 300)
        self.backend.results(SCAN_ID, None, True, 3, 3, 300)
        assert self._paths().count("scaneventresults") == 1
        key = ("results", SCAN_ID, "ALL")
        assert isinstance(self.backend._rows_cache[key][2][0], dict)  # mapped and sorted, not raw rows

    def test_cache_is_bounded_by_bytes(self, monkeypatch):
        import spiderfoot.mcp.web as web
        monkeypatch.setattr(web, "CACHE_MAX_ENTRY_BYTES", 10)
        self.backend.results(SCAN_ID, None, True, 3, 0, 300)
        self.backend.results(SCAN_ID, None, True, 3, 3, 300)
        assert self._paths().count("scaneventresults") == 2 and not self.backend._rows_cache

    def test_set_false_positive_invalidates_cached_rows(self):
        _, before = self.backend.results(SCAN_ID, "INTERNET_NAME", False, 50, 0, 50)
        out = self.backend.set_false_positive(SCAN_ID, [self.ids["www"]], True)
        assert out["changed"] is None  # unknown without /query
        _, after = self.backend.results(SCAN_ID, "INTERNET_NAME", False, 50, 0, 50)
        assert after == before - 1

    def test_unique_results(self):
        rows, total = self.backend.unique_results(SCAN_ID, "IP_ADDRESS", False, 10, 0, 300)
        assert total == 1
        assert [c[2].get("filterfp") for c in self.fake.calls if c[1] == "scaneventresultsunique"][-1] == "1"

    def test_search_loops_over_scans(self):
        rows, total, extra = self.backend.search("admin@EXAMPLE", None, None, False, 10, 0, 300)
        assert total == 2 and {r["scan_id"] for r in rows} == {SCAN_ID, SCAN2_ID}
        assert "ASCII" in extra["note"]
        searches = [c[2] for c in self.fake.calls if c[1] == "search"]
        assert {p["id"] for p in searches} == {SCAN_ID, SCAN2_ID}

    def test_logs(self):
        lines, total = self.backend.logs(SCAN_ID, 2, 0, [], 500)
        assert len(lines) == 2 and total is None
        assert [c[2].get("limit") for c in self.fake.calls if c[1] == "scanlog"][-1] == "2"
        older, _ = self.backend.logs(SCAN_ID, 2, 2, [], 500)
        assert len(older) == 1
        errors, total = self.backend.logs(SCAN_ID, 5, 0, ["ERROR"], 500)
        assert total == 1 and errors[0]["message"] == "sfp_ripe: RIPE API returned HTTP 500 <html>"

    def test_event_types_and_keys_from_endpoints(self):
        types = {t["event"]: t for t in self.backend.event_types()}
        assert types["RAW_RIR_DATA"]["raw"] is True
        assert SECRET_KEY in self.backend.credential_values()
        mods = {m["name"]: m for m in self.backend.module_list()}
        assert SECRET_KEY not in json.dumps(mods)

    def test_provenance_needs_query(self):
        with pytest.raises(BackendError, match="no /query endpoint"):
            self.backend.provenance(SCAN_ID, self.ids["raw"], 5, 50)


class TestWebBackendAuthAndErrors:

    def test_digest_auth_like_sfcli(self, tmp_path):
        path, _ = fixture_db(tmp_path)
        fake = FakeWebUI(path, BASE, username="admin", password="hunter2")
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            fake.install(rsps)
            assert WebBackend(BASE, username="admin", password="hunter2").version() == "4.0.0"
            assert any(c[3].get("Authorization", "").startswith("Digest ") for c in fake.calls)
            assert all("hunter2" not in json.dumps(c[3]) for c in fake.calls)
            with pytest.raises(BackendUnavailableError, match="HTTP 401") as e:
                WebBackend(BASE).version()
            assert "SPIDERFOOT_WEB_USERNAME" in str(e.value)
            with pytest.raises(BackendUnavailableError, match="check SPIDERFOOT_WEB_USERNAME") as e:
                WebBackend(BASE, username="mallory", password="wrong").version()
            assert "wrong" not in str(e.value)

    def test_a_redirect_is_reported_and_never_followed(self):
        """The web UI's API never redirects; following one would send a POST as a GET to wherever it leads."""
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.GET, f"{BASE}/ping", status=302, headers={"Location": "http://elsewhere.test/ping?k=v"})
            rsps.add(responses.POST, f"{BASE}/query", status=307, headers={"Location": "http://elsewhere.test/query"})
            rsps.add(responses.POST, f"{BASE}/scandelete", status=303, headers={"Location": f"{BASE}/"})
            away_get = rsps.add(responses.GET, "http://elsewhere.test/ping", json=["SUCCESS", "4.0.0"])
            away_post = rsps.add(responses.POST, "http://elsewhere.test/query", json=[{"ok": 1}])
            home = rsps.add(responses.GET, f"{BASE}/", body="<html></html>")
            b = WebBackend(BASE)
            with pytest.raises(BackendUnavailableError, match=r"answered /ping with a redirect \(HTTP 302\)") as e:
                b.version()
            assert "elsewhere" not in str(e.value) and "k=v" not in str(e.value)
            assert "--url (http://sf.test:5001)" in str(e.value)
            # the /query probe passes it on instead of taking it for a web UI without /query
            with pytest.raises(BackendUnavailableError, match=r"HTTP 307"):
                b.list_scans()
            assert b._query_state is None
            with pytest.raises(BackendUnavailableError, match=r"HTTP 303"):
                b._request("scandelete", data={"id": "X"})
            assert (away_get.call_count, away_post.call_count, home.call_count) == (0, 0, 0)

    def test_digest_auth_never_answers_a_challenge_from_a_redirect(self):
        challenge = {"WWW-Authenticate": 'Digest realm="sf.test", nonce="abc123", qop="auth", algorithm="MD5"'}
        seen = []

        def ping(request):
            seen.append(("home", request.headers.get("Authorization", "")))
            if not request.headers.get("Authorization", "").startswith("Digest "):
                return 401, challenge, ""
            return 302, {"Location": "http://elsewhere.test/ping"}, ""

        def away(request):
            seen.append(("away", request.headers.get("Authorization", "")))
            return 401, dict(challenge, **{"WWW-Authenticate": challenge["WWW-Authenticate"].replace("sf.test", "x")}), ""

        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add_callback(responses.GET, f"{BASE}/ping", callback=ping)
            rsps.add_callback(responses.GET, "http://elsewhere.test/ping", callback=away)
            with pytest.raises(BackendUnavailableError, match="redirect"):
                WebBackend(BASE, username="admin", password="hunter2").version()
        assert [where for where, _ in seen] == ["home", "home"]
        assert seen[1][1].startswith("Digest ") and "hunter2" not in seen[1][1]

    def test_connection_refused_hint_uses_the_configured_address(self):
        """Regression: the hint always suggested 127.0.0.1:5001."""
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, "http://127.0.0.1:5209/ping", body=requests.exceptions.ConnectionError("refused"))
            with pytest.raises(BackendUnavailableError, match="Cannot reach the SpiderFoot web UI") as e:
                WebBackend("http://127.0.0.1:5209").version()
        assert "sf.py -l 127.0.0.1:5209" in str(e.value) and "5001" not in str(e.value)
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, "https://sf.example/root/ping", body=requests.exceptions.ConnectionError("refused"))
            with pytest.raises(BackendUnavailableError) as e:
                WebBackend("https://sf.example/root").version()
        assert "sf.py" not in str(e.value) and "--url" in str(e.value)

    def test_timeout_and_tls(self):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, f"{BASE}/ping", body=requests.exceptions.ReadTimeout("slow"))
            rsps.add(responses.POST, f"{BASE}/query", body=requests.exceptions.SSLError("bad cert"))
            with pytest.raises(BackendUnavailableError, match="in time"):
                WebBackend(BASE).version()
            with pytest.raises(BackendUnavailableError, match="--no-verify-tls"):
                WebBackend(BASE).list_scans()

    def test_non_json_and_http_errors(self):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, f"{BASE}/query", body="<html>Not Found</html>", status=404)
            rsps.add(responses.GET, f"{BASE}/scanlist", body="<html>oops</html>", status=200)
            rsps.add(responses.GET, f"{BASE}/eventtypes", body="Error", status=500)
            b = WebBackend(BASE)
            with pytest.raises(BackendError, match="non-JSON"):
                b.list_scans()
            with pytest.raises(BackendError, match="HTTP 500"):
                b.event_types()
            with pytest.raises(BackendError, match="direct backend"):
                b._select("SELECT 1", [])

    def test_web_error_payloads(self):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, f"{BASE}/stopscan", status=404,
                     json={"error": {"http_status": "404", "message": "Scan X does not exist"}})
            rsps.add(responses.POST, f"{BASE}/scandelete", status=500,
                     json={"error": {"http_status": "500", "message": "boom"}})
            b = WebBackend(BASE)
            with pytest.raises(NotFoundError, match="does not exist"):
                b._request("stopscan", data={"id": "X"})
            with pytest.raises(BackendError, match="boom"):
                b._request("scandelete", data={"id": "X"})

    def test_only_select_statements(self):
        with pytest.raises(BackendError):
            WebBackend(BASE)._select("DELETE FROM tbl_scan_instance", [])


class TestQueryProbe:

    def test_transient_server_error_is_not_cached_as_missing_query(self):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, f"{BASE}/query", status=500,
                     json={"error": {"http_status": "500", "message": "database is locked"}})
            rsps.add(responses.POST, f"{BASE}/query", json=[{"ok": 1}])
            b = WebBackend(BASE)
            with pytest.raises(BackendError, match="database is locked"):
                b.health()
            assert b._query_state is None
            assert b.health() == {"reads_via": "/query"}

    def test_missing_query_is_cached(self):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, f"{BASE}/query", status=404, body="<html>Not Found</html>")
            b = WebBackend(BASE)
            assert "no /query" in b.health()["reads_via"]
            assert "no /query" in b.health()["reads_via"]
            assert len(rsps.calls) == 1
