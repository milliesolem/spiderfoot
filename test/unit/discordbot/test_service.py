# test_service.py
"""The bot's view of SpiderFoot: the MCP tools called in-process, with readable errors."""
import pytest

from spiderfoot import SpiderFootDb, SpiderFootEvent
from spiderfoot.discordbot import CommandError, SpiderFootService
from spiderfoot.discordbot.service import friendly
from spiderfoot.mcp import DirectBackend, ServerSettings
from test.unit.discordbot.helpers import run
from test.unit.mcp.fixtures import SCAN_ID, SECRET_KEY, fixture_db

READ_TOOLS = {"get_server_info", "list_scans", "get_scan", "get_scan_results", "search_results",
              "get_result_provenance", "get_result_graph", "get_correlations", "get_scan_log", "list_modules",
              "list_event_types"}


@pytest.fixture
def db(tmp_path):
    return fixture_db(tmp_path)[0]


def service(db_path, allow_scans=False, **settings):
    svc = SpiderFootService(DirectBackend(db_path, allow_scans=allow_scans), ServerSettings(**settings))
    run(svc.load())
    return svc


class TestTools:

    def test_tools_follow_the_backend_and_read_only(self, db):
        assert service(db).tools == READ_TOOLS
        scans = service(db, allow_scans=True)
        assert scans.can("start_scan") and scans.can("stop_scan")
        assert service(db, allow_scans=True, read_only=True).tools == READ_TOOLS

    def test_call_returns_the_structured_answer(self, db):
        out = run(service(db).call("search_results", value="ADMIN@example.com"))
        assert out["total"] == 2
        assert {hit["scan_id"] for hit in out["results"]} == {SCAN_ID, "EFGH5678"}

    def test_arguments_left_as_none_take_the_tool_defaults(self, db):
        out = run(service(db).call("list_scans", status=None, target=None))
        assert out["total"] == 2

    def test_a_missing_scan_names_the_command_to_use(self, db):
        with pytest.raises(CommandError) as e:
            run(service(db).call("get_scan", scan_id="NOPE1234"))
        assert str(e.value) == "Scan NOPE1234 does not exist. Use /sf-scans to see available scans."

    def test_argument_errors_read_as_one_sentence(self, db):
        with pytest.raises(CommandError) as e:
            run(service(db).call("search_results", value="a"))
        assert str(e.value) == "Invalid value: String should have at least 2 characters."

    def test_unknown_tool(self, db):
        with pytest.raises(CommandError, match="Unknown tool: start_scan"):
            run(service(db).call("start_scan", target="8.8.8.8", use_case="passive"))

    def test_unexpected_failures_do_not_show_their_detail(self, db, monkeypatch):
        svc = service(db)

        def boom():
            raise RuntimeError("secret detail")
        monkeypatch.setattr(svc.backend, "list_scans", boom)
        with pytest.raises(CommandError) as e:
            run(svc.call("list_scans"))
        assert "secret detail" not in str(e.value)
        assert str(e.value) == "Internal error while running /sf-scans (RuntimeError); see the sfdiscord log."

    def test_configured_keys_are_masked_in_answers(self, db):
        dbh = SpiderFootDb({"__database": db})
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        leak = SpiderFootEvent("LINKED_URL_EXTERNAL", f"https://api.example/v1?key={SECRET_KEY}", "sfp_spider", root)
        dbh.scanEventStore(SCAN_ID, leak)
        dbh.close()
        out = run(service(db).call("search_results", value="api.example"))
        assert out["total"] == 1
        assert SECRET_KEY not in str(out) and "[REDACTED]" in out["results"][0]["value"]


class TestFriendly:

    @pytest.mark.parametrize("message,text", [
        ("Error executing tool get_scan: Scan X1 does not exist. Use list_scans to see available scans.",
         "Scan X1 does not exist. Use /sf-scans to see available scans."),
        ("Invalid scan_id 'x y': expected the alphanumeric ID shown by list_scans.",
         "Invalid scan ID 'x y': expected the alphanumeric ID shown by /sf-scans."),
        ("Refusing to scan 10.0.0.1. Internal targets need an operator to restart sfmcp with --allow-internal-targets.",
         "Refusing to scan 10.0.0.1. Internal targets need an operator to restart sfdiscord with "
         "--allow-internal-targets."),
        ("Error executing tool search_results: Unknown event type 'IP'. Did you mean IP_ADDRESS? Use "
         "list_event_types to see valid types.", "Unknown event type 'IP'. Did you mean IP_ADDRESS? Pick a type "
                                                 "from the suggestions."),
        ("Internal error while running get_scan_results (OSError); see the sfmcp server log.",
         "Internal error while running /sf-results (OSError); see the sfdiscord log."),
        ("Error executing tool search_results: 1 validation error for search_resultsArguments\nevent_type\n  "
         "String should have at most 80 characters [type=string_too_long, input_value='x']",
         "Invalid type: String should have at most 80 characters."),
        ("", "SpiderFoot did not say what went wrong."),
    ])
    def test_messages(self, message, text):
        assert friendly(message) == text


class TestValuesAreQuotedAsTyped:
    """Only the MCP layer's own phrases are reworded, never a value a message quotes."""

    def test_an_event_type_named_like_a_tool(self, db):
        with pytest.raises(CommandError) as e:
            run(service(db).call("search_results", value="example", event_type="get_scan"))
        assert str(e.value).startswith("Unknown event type 'get_scan'.")

    def test_a_target_named_like_the_mcp_server(self, db):
        with pytest.raises(CommandError) as e:
            run(service(db, allow_scans=True).call("start_scan", target="sfmcp.local", use_case="passive"))
        assert str(e.value).startswith("Refusing to scan sfmcp.local: sfmcp.local is")
        assert "restart sfdiscord with --allow-internal-targets" in str(e.value)
