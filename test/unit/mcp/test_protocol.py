# test_protocol.py
"""Protocol-level tests: a real MCP client session connected to the server in-process."""
import json

import anyio
import pytest
import responses
from mcp import Client

from spiderfoot import SpiderFootTarget
from spiderfoot.mcp import DirectBackend, ServerSettings, WebBackend, build_server, validate
from spiderfoot.mcp.server import MUTATING_TOOLS
from test.unit.mcp.fixtures import SCAN2_ID, SCAN_ID, SECRET_KEY, FakeWebUI, fixture_db

BASE = "http://sf.test:5001"
READ_TOOLS = {"get_server_info", "list_scans", "get_scan", "get_scan_results", "search_results",
              "get_result_provenance", "get_result_graph", "get_correlations", "get_scan_log", "list_modules",
              "list_event_types"}


def run_session(server, fn, mode="auto"):
    """Open a client session to ``server`` and run ``await fn(client)``."""
    out = {}

    async def main():
        async with Client(server, mode=mode) as client:
            out["value"] = await fn(client)

    anyio.run(main)
    return out["value"]


def call(server, name, args=None, mode="auto"):
    async def fn(client):
        return await client.call_tool(name, args or {})
    return run_session(server, fn, mode)


def payload(result):
    """Structured content of a successful call, checked against its JSON text twin."""
    assert not result.is_error, result.content[0].text
    text = result.content[0].text
    assert json.loads(text) == result.structured_content
    assert "\n" not in text and not text.startswith("{\n")  # compact JSON
    return result.structured_content


def error_text(result):
    assert result.is_error
    return result.content[0].text


class TestToolListing:

    @pytest.fixture(autouse=True)
    def _db(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)

    def _tools(self, server):
        async def fn(client):
            return (await client.list_tools()).tools
        return {t.name: t for t in run_session(server, fn)}

    def test_direct_backend_is_read_only_by_default(self):
        tools = self._tools(build_server(DirectBackend(self.path)))
        assert set(tools) == READ_TOOLS
        for t in tools.values():
            assert t.annotations.read_only_hint is True
            assert t.description and len(t.description) > 40
            assert t.input_schema["type"] == "object"

    def test_direct_backend_with_scans(self):
        tools = self._tools(build_server(DirectBackend(self.path, allow_scans=True)))
        assert set(tools) == READ_TOOLS | {"start_scan", "stop_scan"}
        assert tools["start_scan"].annotations.read_only_hint is False
        assert tools["start_scan"].annotations.open_world_hint is True

    def test_read_only_flag_removes_every_mutating_tool(self):
        server = build_server(DirectBackend(self.path, allow_scans=True), ServerSettings(read_only=True, allow_delete=True))
        tools = self._tools(server)
        assert set(tools) == READ_TOOLS
        result = call(server, "start_scan", {"target": "example.org", "use_case": "passive"})
        assert "Unknown tool" in error_text(result)
        info = payload(call(server, "get_server_info"))
        assert info["read_only"] is True and not set(MUTATING_TOOLS) & set(info["tools"])

    def test_web_backend_tools_and_delete_flag(self):
        web = WebBackend(BASE)
        assert set(self._tools(build_server(web))) == READ_TOOLS | {"start_scan", "stop_scan", "set_false_positive"}
        tools = self._tools(build_server(web, ServerSettings(allow_delete=True)))
        assert "delete_scan" in tools
        assert tools["delete_scan"].annotations.destructive_hint is True
        assert "confirm" in tools["delete_scan"].input_schema["required"]

    def test_schemas_carry_hard_caps(self):
        tools = self._tools(build_server(DirectBackend(self.path)))
        props = tools["get_scan_results"].input_schema["properties"]
        assert props["limit"]["maximum"] == 500 and props["limit"]["minimum"] == 1
        assert props["max_value_length"]["maximum"] == 20000
        assert props["scan_id"]["pattern"] == "^[A-Za-z0-9]+$"
        assert tools["get_result_graph"].input_schema["properties"]["max_nodes"]["maximum"] == 300
        assert tools["list_scans"].input_schema["properties"]["status"]["anyOf"][0]["enum"][0] == "active"

    def test_start_scan_takes_every_scan_target_type(self):
        tools = self._tools(build_server(WebBackend(BASE)))
        props = tools["start_scan"].input_schema["properties"]
        assert props["target_type"]["anyOf"][0]["enum"] == list(validate.TARGET_TYPES)
        assert set(validate.TARGET_TYPES) == set(SpiderFootTarget._validTypes)
        assert {"TRON_ADDRESS", "TON_ADDRESS", "LITECOIN_ADDRESS", "MONERO_ADDRESS"} <= set(validate.TARGET_TYPES)
        assert "cryptocurrency address (Bitcoin, Ethereum, Tron, TON, Litecoin, Monero" in props["target"]["description"]


class TestDirectTools:

    @pytest.fixture(autouse=True)
    def _db(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)
        self.server = build_server(DirectBackend(self.path))

    def test_list_and_get_scan(self):
        scans = payload(call(self.server, "list_scans", {"status": "done"}))
        assert [s["id"] for s in scans["scans"]] == [SCAN_ID]
        scans = payload(call(self.server, "list_scans", {"target": "SPIDERFOOT"}))
        assert [s["id"] for s in scans["scans"]] == [SCAN2_ID]
        scan = payload(call(self.server, "get_scan", {"scan_id": SCAN_ID, "include_modules": True}))
        assert scan["result_count"] == 10 and scan["correlations"]["HIGH"] == 1
        assert scan["event_types"][0]["type"] == "IP_ADDRESS"
        assert "sfp_dnsresolve" in scan["modules_enabled"]

    def test_results_pagination_envelope(self):
        page1 = payload(call(self.server, "get_scan_results", {"scan_id": SCAN_ID, "limit": 4}))
        assert page1["total"] == 9 and page1["returned"] == 4 and page1["next_offset"] == 4 and page1["has_more"]
        page3 = payload(call(self.server, "get_scan_results", {"scan_id": SCAN_ID, "limit": 4, "offset": 8}))
        assert page3["returned"] == 1 and page3["has_more"] is False and page3["next_offset"] is None
        uniq = payload(call(self.server, "get_scan_results",
                            {"scan_id": SCAN_ID, "event_type": "ip_address", "unique": True, "include_false_positives": True}))
        assert uniq["event_type"] == "IP_ADDRESS" and uniq["total"] == 2 and uniq["results"][0]["count"] == 2

    def test_value_truncation_and_response_budget(self):
        raw = payload(call(self.server, "get_scan_results",
                           {"scan_id": SCAN_ID, "event_type": "RAW_RIR_DATA", "max_value_length": 32}))
        assert raw["results"][0]["truncated"] is True and len(raw["results"][0]["value"]) == 32
        small = build_server(DirectBackend(self.path), ServerSettings(max_response_chars=4000))
        full = call(small, "get_scan_results", {"scan_id": SCAN_ID, "include_false_positives": True,
                                                "max_value_length": 20000})
        body = payload(full)
        assert body["truncated"] is True and body["returned"] < body["total"]
        assert body["next_offset"] == body["returned"]
        assert len(full.content[0].text) <= 4000
        # A single row larger than the budget is still returned, shortened to fit, so pages never stall.
        raw_only = payload(call(small, "get_scan_results", {"scan_id": SCAN_ID, "event_type": "RAW_RIR_DATA",
                                                            "max_value_length": 20000}))
        assert raw_only["returned"] == 1 and raw_only["truncated"] is False

    def test_caps_are_enforced_by_schema_validation(self):
        for args in ({"scan_id": SCAN_ID, "limit": 501}, {"scan_id": SCAN_ID, "limit": 0},
                     {"scan_id": SCAN_ID, "max_value_length": 20001}, {"scan_id": SCAN_ID, "offset": -1},
                     {"scan_id": "../etc/passwd"}, {}):
            text = error_text(call(self.server, "get_scan_results", args))
            assert "validation error" in text and "Traceback" not in text
        text = error_text(call(self.server, "get_result_graph", {"scan_id": SCAN_ID, "value": "x", "max_nodes": 1000}))
        assert "validation error" in text

    def test_input_errors_are_clear(self):
        assert "Unknown event type 'IP_ADRESS'. Did you mean: IP_ADDRESS" in error_text(
            call(self.server, "get_scan_results", {"scan_id": SCAN_ID, "event_type": "IP_ADRESS"}))
        assert "does not exist" in error_text(call(self.server, "get_scan", {"scan_id": "NOSUCH"}))
        assert "exactly one of value or result_id" in error_text(
            call(self.server, "get_result_graph", {"scan_id": SCAN_ID}))
        assert "validation error" in error_text(
            call(self.server, "get_result_graph", {"scan_id": SCAN_ID, "result_id": "ROOT' OR 1=1"}))
        assert "at least 2" in error_text(call(self.server, "search_results", {"value": " a "}))

    def test_search_provenance_graph(self):
        hits = payload(call(self.server, "search_results", {"value": "admin@example.com"}))
        assert hits["total"] == 2 and {h["scan_id"] for h in hits["results"]} == {SCAN_ID, SCAN2_ID}
        prov = payload(call(self.server, "get_result_provenance", {"scan_id": SCAN_ID, "result_id": self.ids["email"]}))
        assert [p["type"] for p in prov["parents"]] == ["INTERNET_NAME", "DOMAIN_NAME", "ROOT"]
        assert prov["truncated"] is False
        graph = payload(call(self.server, "get_result_graph", {"scan_id": SCAN_ID, "value": "www.example.com", "depth": 1}))
        assert graph["node_count"] >= 5 and graph["edge_count"] == graph["node_count"] - 1
        small = build_server(DirectBackend(self.path), ServerSettings(max_response_chars=4000))
        capped = payload(call(small, "get_result_graph", {"scan_id": SCAN_ID, "result_id": "ROOT", "depth": 3,
                                                          "max_value_length": 2000}))
        ids = {n["id"] for n in capped["nodes"]}
        assert all(e["from"] in ids and e["to"] in ids for e in capped["edges"])

    def test_correlations_log_modules_types(self):
        corr = payload(call(self.server, "get_correlations", {"scan_id": SCAN_ID}))
        assert corr["by_risk"]["HIGH"] == 1 and corr["correlations"][0]["events"][0]["value"] == "admin@example.com"
        none = payload(call(self.server, "get_correlations", {"scan_id": SCAN_ID, "risk": "LOW"}))
        assert none["total"] == 0 and none["correlations"] == []
        log = payload(call(self.server, "get_scan_log", {"scan_id": SCAN_ID, "errors_only": True}))
        assert log["total"] == 1 and log["lines"][0]["component"] == "sfp_ripe"
        mods = payload(call(self.server, "list_modules", {"category": "dns", "needs_api_key": False}))
        assert mods["total"] > 0 and all(m["needs_api_key"] is False for m in mods["modules"])
        assert all(m["api_key_optional"] in (True, False) for m in mods["modules"])
        optional = payload(call(self.server, "list_modules", {"keyword": "youtube", "needs_api_key": False}))
        youtube = [m for m in optional["modules"] if m["name"] == "sfp_youtube"]
        assert not youtube or (youtube[0]["api_key_optional"] is True and youtube[0]["needs_api_key"] is False)
        required = payload(call(self.server, "list_modules", {"needs_api_key": True, "limit": 400}))
        assert required["total"] > 0 and all(m["api_key_optional"] is False for m in required["modules"])
        assert "DNS" in mods["available_categories"]
        produces = payload(call(self.server, "list_modules", {"produces": "COUNTRY_NAME", "verbose": True}))
        assert "sfp_countryname" in [m["name"] for m in produces["modules"]]
        assert all("COUNTRY_NAME" in m["provides"] for m in produces["modules"])
        types = payload(call(self.server, "list_event_types", {"category": "DATA", "keyword": "raw"}))
        assert "RAW_RIR_DATA" in [t["event"] for t in types["event_types"]]

    def test_secret_never_returned(self):
        async def fn(client):
            texts = []
            for name, args in [("get_server_info", {}), ("list_modules", {"verbose": True, "limit": 400}),
                               ("get_scan", {"scan_id": SCAN_ID, "include_modules": True}),
                               ("get_scan_results", {"scan_id": SCAN_ID, "include_false_positives": True}),
                               ("get_scan_log", {"scan_id": SCAN_ID})]:
                texts.append((await client.call_tool(name, args)).content[0].text)
            texts.append((await client.read_resource(f"spiderfoot://scan/{SCAN_ID}/summary")).contents[0].text)
            return texts
        assert SECRET_KEY not in "".join(run_session(self.server, fn))

    def test_unexpected_errors_do_not_leak_details(self, monkeypatch):
        backend = DirectBackend(self.path)

        def boom():
            raise RuntimeError("password=hunter2 at /secret/path")

        monkeypatch.setattr(backend, "list_scans", boom)
        text = error_text(call(build_server(backend), "list_scans"))
        assert "Internal error while running list_scans (RuntimeError)" in text
        assert "hunter2" not in text and "Traceback" not in text and "/secret/path" not in text

    def test_resources(self):
        async def fn(client):
            templates = (await client.list_resource_templates()).resource_templates
            static = (await client.list_resources()).resources
            summary = await client.read_resource(f"spiderfoot://scan/{SCAN_ID}/summary")
            corr = await client.read_resource(f"spiderfoot://scan/{SCAN_ID}/correlations")
            scans = await client.read_resource("spiderfoot://scans")
            try:
                await client.read_resource("spiderfoot://scan/NOSUCH/summary")
                missing = None
            except Exception as e:  # the SDK raises MCPError for resource errors
                missing = str(e)
            return templates, static, summary, corr, scans, missing
        templates, static, summary, corr, scans, missing = run_session(self.server, fn)
        assert {t.uri_template for t in templates} == {"spiderfoot://scan/{scan_id}/summary",
                                                        "spiderfoot://scan/{scan_id}/correlations"}
        assert [str(r.uri) for r in static] == ["spiderfoot://scans"]
        assert json.loads(summary.contents[0].text)["id"] == SCAN_ID
        assert summary.contents[0].mime_type == "application/json"
        assert json.loads(corr.contents[0].text)["by_risk"]["HIGH"] == 1
        assert json.loads(scans.contents[0].text)["total"] == 2
        assert missing and "does not exist" in missing

    def test_prompt(self):
        async def fn(client):
            listed = (await client.list_prompts()).prompts
            got = await client.get_prompt("investigate_target", {"target": "example.com", "objective": "exposure"})
            return listed, got
        listed, got = run_session(self.server, fn)
        assert [p.name for p in listed] == ["investigate_target"]
        assert {a.name for a in listed[0].arguments} == {"target", "objective"}
        text = got.messages[0].content.text
        assert "example.com" in text and "exposure" in text and "read-only" in text and "untrusted" in text

    def test_legacy_jsonrpc_session(self):
        async def fn(client):
            tools = (await client.list_tools()).tools
            result = await client.call_tool("list_scans", {"limit": 1})
            bad = await client.call_tool("list_scans", {"limit": 1000})
            return tools, result, bad
        tools, result, bad = run_session(self.server, fn, mode="legacy")
        assert {t.name for t in tools} == READ_TOOLS
        assert payload(result)["returned"] == 1
        assert bad.is_error


class TestWebTools:

    # check_target_policy() resolves a host name target; these tests answer from
    # this table instead of the network (198.51.100.0/24 would count as internal)
    RESOLVED = {"example.org": ["93.184.215.14"], "intranet.example.com": ["10.20.30.40"]}

    @pytest.fixture(autouse=True)
    def _web(self, tmp_path, monkeypatch):
        self.lookups = []

        def resolve(name):
            self.lookups.append(name)
            return self.RESOLVED.get(name)

        monkeypatch.setattr(validate, "_resolve", resolve)
        self.path, self.ids = fixture_db(tmp_path)
        self.fake = FakeWebUI(self.path, BASE)
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            self.fake.install(rsps)
            self.server = build_server(WebBackend(BASE), ServerSettings(allow_delete=True))
            yield

    def test_read_tools(self):
        info = payload(call(self.server, "get_server_info"))
        assert info["backend"] == "web" and info["reachable"] is True and info["spiderfoot_version"] == "4.0.0"
        scan = payload(call(self.server, "get_scan", {"scan_id": SCAN_ID}))
        assert scan["result_count"] == 10 and scan["status"] == "FINISHED"
        rows = payload(call(self.server, "get_scan_results", {"scan_id": SCAN_ID, "event_type": "EMAILADDR"}))
        assert rows["results"][0]["value"] == "admin@example.com"
        prov = payload(call(self.server, "get_result_provenance", {"scan_id": SCAN_ID, "result_id": rows["results"][0]["id"]}))
        assert prov["parents"][-1]["type"] == "ROOT"

    def test_start_scan_validation(self):
        assert "exactly one of" in error_text(call(self.server, "start_scan", {"target": "example.org"}))
        assert "exactly one of" in error_text(
            call(self.server, "start_scan", {"target": "example.org", "use_case": "all", "modules": ["sfp_dnsresolve"]}))
        assert "Unknown module" in error_text(
            call(self.server, "start_scan", {"target": "example.org", "modules": ["sfp_nosuch"]}))
        assert "Unknown event type" in error_text(
            call(self.server, "start_scan", {"target": "example.org", "event_types": ["NOPE"]}))
        assert "Could not recognise" in error_text(
            call(self.server, "start_scan", {"target": "jsmith", "use_case": "passive"}))
        assert not self.fake.started

    def test_start_scan(self):
        out = payload(call(self.server, "start_scan", {"target": "Example.ORG", "use_case": "passive"}))
        assert out["scan_id"] == "NEWSCAN1" and out["target"] == "example.org" and out["target_type"] == "INTERNET_NAME"
        assert out["selected_by"] == "use_case" and "get_scan" in out["next"]
        assert self.lookups == ["example.org"]  # the target policy asked the stub, not the network
        out = payload(call(self.server, "start_scan", {"target": "jsmith", "target_type": "USERNAME",
                                                        "modules": ["dnsresolve"], "name": "user hunt"}))
        assert self.fake.started[-1]["scantarget"] == '"jsmith"'
        assert self.fake.started[-1]["modulelist"] == "sfp_dnsresolve"
        assert self.fake.started[-1]["scanname"] == "user hunt"

    def test_start_scan_keeps_the_case_of_a_cryptocurrency_address(self):
        address = "Uf_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXGYv"  # TEP-2's root DNS contract
        out = payload(call(self.server, "start_scan", {"target": address, "use_case": "passive"}))
        assert out["target"] == address and out["target_type"] == "TON_ADDRESS"
        assert self.fake.started[-1]["scantarget"] == address
        assert self.lookups == []
        out = payload(call(self.server, "start_scan", {"target": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                                                        "target_type": "TRON_ADDRESS", "use_case": "passive"}))
        assert out["target"] == "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" and out["target_type"] == "TRON_ADDRESS"

    def test_start_scan_refuses_a_name_that_resolves_only_to_internal_addresses(self):
        text = error_text(call(self.server, "start_scan", {"target": "intranet.example.com", "use_case": "passive"}))
        assert "resolves only to non-public addresses (10.20.30.40)" in text
        assert self.lookups == ["intranet.example.com"] and not self.fake.started

    def test_stop_fp_delete(self):
        assert payload(call(self.server, "stop_scan", {"scan_id": SCAN2_ID}))["status"] == "ABORT-REQUESTED"
        again = payload(call(self.server, "stop_scan", {"scan_id": SCAN2_ID}))
        assert again["status"] == "ABORT-REQUESTED" and "already stopping" in again["note"]
        assert "already FINISHED" in error_text(call(self.server, "stop_scan", {"scan_id": SCAN_ID}))
        fp = payload(call(self.server, "set_false_positive", {"scan_id": SCAN_ID, "result_ids": [self.ids["country"]]}))
        assert fp["requested"] == 1 and fp["changed"] == 1 and fp["false_positive_count"] == 2
        scan = payload(call(self.server, "get_scan", {"scan_id": SCAN_ID}))
        assert scan["result_count"] == 10 and scan["false_positive_count"] == 2 and scan["visible_result_count"] == 8
        assert "ROOT" in error_text(call(self.server, "set_false_positive", {"scan_id": SCAN_ID, "result_ids": ["ROOT"]}))
        assert "validation error" in error_text(call(self.server, "set_false_positive", {"scan_id": SCAN_ID, "result_ids": []}))
        assert "confirm must repeat" in error_text(call(self.server, "delete_scan", {"scan_id": SCAN_ID, "confirm": "yes"}))
        assert payload(call(self.server, "delete_scan", {"scan_id": SCAN_ID, "confirm": SCAN_ID}))["deleted"] is True

    def test_unreachable_web_ui_is_a_clean_error(self):
        server = build_server(WebBackend("http://127.0.0.1:9"))
        with responses.RequestsMock() as rsps:
            import requests
            rsps.add(responses.POST, "http://127.0.0.1:9/query", body=requests.exceptions.ConnectionError("refused"))
            rsps.add(responses.GET, "http://127.0.0.1:9/ping", body=requests.exceptions.ConnectionError("refused"))
            text = error_text(call(server, "list_scans"))
            info = payload(call(server, "get_server_info"))
        assert "Cannot reach the SpiderFoot web UI at http://127.0.0.1:9" in text and "Traceback" not in text
        assert "sf.py -l 127.0.0.1:9)" in text
        assert info["reachable"] is False and "Cannot reach" in info["error"]
