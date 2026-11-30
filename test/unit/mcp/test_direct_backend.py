# test_direct_backend.py
"""DirectBackend against a temporary SQLite database populated through SpiderFootDb."""
import hashlib
import os
import subprocess  # nosec B404

import pytest

from spiderfoot import SpiderFootDb
from spiderfoot.mcp import shaping
from spiderfoot.mcp.direct import DirectBackend
from spiderfoot.mcp.errors import (
    BackendError,
    BackendUnavailableError,
    InvalidInputError,
    NotFoundError,
    OperationNotAllowedError,
)
from test.unit.mcp.fixtures import (
    BIG_SIZE,
    EDGE_ID,
    EDGE_OLD_SECRET,
    EDGE_SECRET,
    SCAN2_ID,
    SCAN_ID,
    SECRET_KEY,
    TARGET,
    edge_db,
    fixture_db,
)


def _digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class TestDirectBackend:

    @pytest.fixture(autouse=True)
    def _db(self, tmp_path):
        self.path, self.ids = fixture_db(tmp_path)
        self.backend = DirectBackend(self.path)

    def test_missing_or_invalid_database(self, tmp_path):
        with pytest.raises(BackendUnavailableError, match="not found"):
            DirectBackend(str(tmp_path / "nope.db"))
        junk = tmp_path / "junk.db"
        junk.write_bytes(b"not a database at all" * 100)
        with pytest.raises(BackendUnavailableError):
            DirectBackend(str(junk))

    def test_capabilities_default_read_only(self):
        b = self.backend
        assert (b.can_start_scans, b.can_stop_scans, b.can_set_false_positive, b.can_delete_scans) == (False,) * 4
        assert b.describe()["database_access"] == "read-only"

    def test_database_is_opened_read_only(self):
        before = _digest(self.path)
        with pytest.raises(BackendError):
            self.backend._select("DELETE FROM tbl_scan_instance", [])
        conn = self.backend._connect()
        try:
            with pytest.raises(Exception):
                conn.execute("DELETE FROM tbl_scan_instance")
        finally:
            conn.close()
        # Exercise every read path; the file must not change.
        self.backend.list_scans()
        self.backend.results(SCAN_ID, None, True, 100, 0, 100)
        self.backend.graph(SCAN_ID, None, self.ids["www"], 3, 100, 50)
        assert _digest(self.path) == before

    def test_list_scans_newest_first_with_counts(self):
        scans = self.backend.list_scans()
        assert [s["id"] for s in scans] == [SCAN2_ID, SCAN_ID]
        done = scans[1]
        assert done["status"] == "FINISHED" and done["target"] == TARGET
        assert done["result_count"] == 10
        assert done["correlations"] == {"HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        assert done["started"] and done["ended"] and done["duration_seconds"] == 540
        assert scans[0]["ended"] is None and scans[0]["duration_seconds"] is None

    def test_scan_meta_not_found(self):
        with pytest.raises(NotFoundError, match="does not exist"):
            self.backend.scan_meta("NOSUCH")

    def test_type_counts_and_modules(self):
        counts = {t["type"]: t for t in self.backend.scan_type_counts(SCAN_ID)}
        assert "ROOT" not in counts
        assert counts["IP_ADDRESS"]["count"] == 3 and counts["IP_ADDRESS"]["unique_values"] == 2
        assert counts["IP_ADDRESS"]["false_positives"] == 1
        assert self.backend.scan_modules(SCAN_ID) == ["sfp__stor_db", "sfp_countryname", "sfp_dnsresolve",
                                                       "sfp_email", "sfp_ripe"]
        assert self.backend.scan_modules(SCAN2_ID) is None

    def test_results_rows_and_false_positive_filter(self):
        rows, total = self.backend.results(SCAN_ID, "IP_ADDRESS", False, 50, 0, 300)
        assert total == 2
        assert {r["value"] for r in rows} == {"93.184.216.34"}
        assert all(r["false_positive"] is False for r in rows)
        rows, total = self.backend.results(SCAN_ID, "IP_ADDRESS", True, 50, 0, 300)
        assert total == 3
        fp = [r for r in rows if r["id"] == self.ids["ip2_fp"]][0]
        assert fp["false_positive"] is True
        assert fp["source_id"] == self.ids["www"] and fp["source_value"] == "www.example.com"
        assert fp["module"] == "sfp_dnsresolve" and fp["confidence"] == 100 and fp["seen"]

    def test_results_exclude_root_and_paginate(self):
        rows, total = self.backend.results(SCAN_ID, None, True, 4, 0, 300)
        assert total == 10 and len(rows) == 4
        assert all(r["type"] != "ROOT" for r in rows)
        rest, _ = self.backend.results(SCAN_ID, None, True, 100, 4, 300)
        assert len(rest) == 6
        assert not {r["id"] for r in rows} & {r["id"] for r in rest}

    def test_results_truncate_large_values_in_sql(self):
        rows, _ = self.backend.results(SCAN_ID, "RAW_RIR_DATA", False, 5, 0, 100)
        assert rows[0]["value"] == "{" + "x" * 99
        assert rows[0]["truncated"] is True and rows[0]["length"] == BIG_SIZE
        rows, _ = self.backend.results(SCAN_ID, "RAW_RIR_DATA", False, 5, 0, shaping.MAX_VALUE_LENGTH)
        assert len(rows[0]["value"]) == BIG_SIZE and "truncated" not in rows[0]

    def test_unique_results(self):
        rows, total = self.backend.unique_results(SCAN_ID, "IP_ADDRESS", True, 10, 0, 300)
        assert total == 2
        assert rows[0] == {"type": "IP_ADDRESS", "value": "93.184.216.34", "count": 2}
        rows, total = self.backend.unique_results(SCAN_ID, "IP_ADDRESS", False, 10, 0, 300)
        assert total == 1

    def test_search_across_and_within_scans(self):
        rows, total, _ = self.backend.search("ADMIN@example", None, None, False, 10, 0, 300)
        assert total == 2 and {r["scan_id"] for r in rows} == {SCAN_ID, SCAN2_ID}
        rows, total, _ = self.backend.search("admin@example", "EMAILADDR", SCAN_ID, False, 10, 0, 300)
        assert total == 1 and rows[0]["id"] == self.ids["email"] and rows[0]["scan_name"] == "example.com scan"
        rows, total, _ = self.backend.search("93.184.216.35", None, None, False, 10, 0, 300)
        assert total == 0
        rows, total, _ = self.backend.search("93.184.216.35", None, None, True, 10, 0, 300)
        assert total == 1

    def test_search_wildcards_are_literal(self):
        for needle in ("%", "_", "*", "?", "[", "]"):
            _, total, _ = self.backend.search(needle, None, None, True, 10, 0, 300)
            assert total == 0, needle

    def test_correlations_and_events(self):
        corr = self.backend.correlations(SCAN_ID)
        assert len(corr) == 1 and corr[0]["risk"] == "HIGH" and corr[0]["event_count"] == 1
        events, total = self.backend.correlation_events(SCAN_ID, corr[0]["id"], 10, 300)
        assert total == 1 and events[0]["value"] == "admin@example.com"
        events, total = self.backend.correlation_events(SCAN_ID, corr[0]["id"], 0, 300)
        assert events == [] and total == 1

    def test_logs_tail_and_errors(self):
        lines, total = self.backend.logs(SCAN_ID, 2, 0, [], 500)
        assert total == 3 and len(lines) == 2
        assert lines[0]["message"] == "Scan [ABCD1234] completed."
        errors, total = self.backend.logs(SCAN_ID, 10, 0, ["ERROR", "CRITICAL"], 15)
        assert total == 1 and errors[0]["level"] == "ERROR" and errors[0]["component"] == "sfp_ripe"
        assert errors[0]["truncated"] is True and len(errors[0]["message"]) == 15

    def test_logs_continue_with_offset(self):
        first, total = self.backend.logs(SCAN_ID, 2, 0, [], 500)
        rest, _ = self.backend.logs(SCAN_ID, 2, 2, [], 500)
        assert total == 3 and len(rest) == 1 and rest[0]["message"].startswith("Scan [ABCD1234] for")
        status, total = self.backend.logs(SCAN_ID, 10, 0, ["STATUS"], 500)
        assert total == 2 and {line["level"] for line in status} == {"STATUS"}

    def test_event_types(self):
        types = {t["event"]: t for t in self.backend.event_types()}
        assert types["RAW_RIR_DATA"]["raw"] is True and types["IP_ADDRESS"]["category"] == "ENTITY"

    def test_modules_report_key_status_but_never_values(self):
        modules = {m["name"]: m for m in self.backend.module_list()}
        assert "sfp__stor_db" not in modules
        if "sfp_shodan" in modules:
            assert modules["sfp_shodan"]["api_key_set"] is True
        assert modules["sfp_dnsresolve"]["api_key_set"] is None
        keyed = [m for m in modules.values() if m["needs_api_key"] and m["name"] != "sfp_shodan"]
        assert keyed and all(m["api_key_set"] is False for m in keyed)
        assert SECRET_KEY not in repr(modules)

    def test_provenance_chain_to_root(self):
        out = self.backend.provenance(SCAN_ID, self.ids["raw"], 10, 50)
        assert out["result"]["type"] == "RAW_RIR_DATA" and out["result"]["truncated"] is True
        assert [p["type"] for p in out["parents"]] == ["IP_ADDRESS", "INTERNET_NAME", "ROOT"]
        assert out["parents"][-1]["value"] == TARGET
        assert out["parent_chain_complete"] is True
        assert out["children_total"] == 0

    def test_provenance_children(self):
        out = self.backend.provenance(SCAN_ID, self.ids["www"], 2, 50)
        assert out["children_total"] == 4 and out["children_returned"] == 2
        assert [p["type"] for p in out["parents"]] == ["DOMAIN_NAME", "ROOT"]

    def test_provenance_root_and_missing(self):
        out = self.backend.provenance(SCAN_ID, "ROOT", 50, 50)
        assert out["parents"] == [] and out["children_total"] == 2
        with pytest.raises(NotFoundError):
            self.backend.provenance(SCAN_ID, "ab" * 32, 5, 50)

    def test_graph_from_value_and_id(self):
        g = self.backend.graph(SCAN_ID, "93.184.216.34", None, 1, 100, 40)
        ids = {n["id"] for n in g["nodes"]}
        starts = {n["id"] for n in g["nodes"] if n["start"]}
        assert starts == {self.ids["ip1"], self.ids["dup"]}
        assert {self.ids["seed"], self.ids["www"], self.ids["raw"], self.ids["country"]} <= ids
        assert {"from": self.ids["ip1"], "to": self.ids["raw"]} in g["edges"]
        assert {"from": self.ids["seed"], "to": self.ids["ip1"]} in g["edges"]
        assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])
        g2 = self.backend.graph(SCAN_ID, None, self.ids["email"], 3, 100, 40)
        assert "ROOT" in {n["id"] for n in g2["nodes"]}

    def test_graph_caps_nodes(self):
        g = self.backend.graph(SCAN_ID, None, "ROOT", 3, 3, 40)
        assert g["node_count"] == 3 and g["truncated"] is True

    def test_graph_unknown_value(self):
        with pytest.raises(NotFoundError, match="match exactly"):
            self.backend.graph(SCAN_ID, "nothing-here", None, 1, 10, 40)

    def test_mutations_unavailable(self):
        with pytest.raises(OperationNotAllowedError, match="--allow-scans"):
            self.backend.start_scan("n", "example.org", "INTERNET_NAME", "example.org", ["sfp_dnsresolve"], [], None)
        with pytest.raises(OperationNotAllowedError):
            self.backend.stop_scan(SCAN2_ID)
        with pytest.raises(OperationNotAllowedError):
            self.backend.set_false_positive(SCAN_ID, [self.ids["ip1"]], True)
        with pytest.raises(OperationNotAllowedError):
            self.backend.delete_scan(SCAN_ID)


class _FakeProcess:
    """Stands in for the runner: records argv and creates the scan instance like the real runner would."""

    launched = []

    def __init__(self, argv, **kwargs):
        self.argv = argv
        self.kwargs = kwargs
        self.signals = []
        self.returncode = None
        _FakeProcess.launched.append(self)
        args = dict(a[2:].split("=", 1) for a in argv if a.startswith("--"))
        dbh = SpiderFootDb({"__database": args["db"]})
        dbh.scanInstanceCreate(args["scan-id"], args["name"], args["target"])
        dbh.scanInstanceSet(args["scan-id"], status="RUNNING")
        dbh.close()

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)


class TestDirectBackendScans:

    @pytest.fixture(autouse=True)
    def _db(self, tmp_path, monkeypatch):
        self.path, self.ids = fixture_db(tmp_path)
        monkeypatch.setenv("SPIDERFOOT_LOGS", str(tmp_path / "logs"))
        monkeypatch.setenv("SPIDERFOOT_MCP_TOKEN", "do-not-leak")
        monkeypatch.setattr(subprocess, "Popen", _FakeProcess)
        _FakeProcess.launched = []
        self.backend = DirectBackend(self.path, allow_scans=True)

    def test_start_scan_launches_runner_with_argument_list(self):
        out = self.backend.start_scan("my scan", "example.org", "INTERNET_NAME", "example.org",
                                      ["sfp_dnsresolve"], [], None)
        assert out["status"] == "RUNNING" and out["modules"] == 2
        proc = _FakeProcess.launched[-1]
        assert isinstance(proc.argv, list) and proc.kwargs.get("shell") is not True
        assert proc.argv[1:3] == ["-m", "spiderfoot.mcp.runner"]
        assert f"--scan-id={out['scan_id']}" in proc.argv
        assert "--modules=sfp__stor_db,sfp_dnsresolve" in proc.argv
        assert proc.kwargs["start_new_session"] is True
        assert "SPIDERFOOT_MCP_TOKEN" not in proc.kwargs["env"]
        assert self.backend.scan_meta(out["scan_id"])["name"] == "my scan"

    def test_start_scan_by_use_case_and_types(self):
        out = self.backend.start_scan("u", "example.org", "INTERNET_NAME", "example.org", [], [], "passive")
        assert out["modules"] > 5
        out = self.backend.start_scan("t", "example.org", "INTERNET_NAME", "example.org", [], ["COUNTRY_NAME"], None)
        argv = _FakeProcess.launched[-1].argv
        assert any(a.startswith("--modules=") and "sfp_countryname" in a for a in argv)

    def test_start_scan_needs_modules(self):
        with pytest.raises(InvalidInputError, match="no modules"):
            self.backend.start_scan("t", "example.org", "INTERNET_NAME", "example.org", [], ["NO_SUCH_TYPE"], None)

    def test_stop_only_own_scans(self):
        out = self.backend.start_scan("s", "example.org", "INTERNET_NAME", "example.org", ["sfp_dnsresolve"], [], None)
        stopped = self.backend.stop_scan(out["scan_id"])
        assert stopped["status"] == "ABORT-REQUESTED" and stopped["stop_requested"] is True
        assert _FakeProcess.launched[-1].signals
        with pytest.raises(OperationNotAllowedError, match="not started by this MCP server"):
            self.backend.stop_scan(SCAN2_ID)
        with pytest.raises(OperationNotAllowedError, match="already FINISHED"):
            self.backend.stop_scan(SCAN_ID)

    def test_stop_twice_signals_once(self):
        """The runner treats a second SIGTERM as "exit now", so a repeated stop must not send another."""
        out = self.backend.start_scan("s", "example.org", "INTERNET_NAME", "example.org", ["sfp_dnsresolve"], [], None)
        self.backend.stop_scan(out["scan_id"])
        again = self.backend.stop_scan(out["scan_id"])
        assert again["stop_requested"] is True and "already stopping" in again["note"]
        assert len(_FakeProcess.launched[-1].signals) == 1

    def test_scan_that_never_initialises(self, monkeypatch):
        class Dead(_FakeProcess):
            def __init__(self, argv, **kwargs):
                self.argv, self.kwargs, self.returncode = argv, kwargs, 3

        monkeypatch.setattr(subprocess, "Popen", Dead)
        with pytest.raises(BackendError, match="exited with code 3"):
            self.backend.start_scan("s", "example.org", "INTERNET_NAME", "example.org", ["sfp_dnsresolve"], [], None)


class TestRunnerArguments:

    def test_runner_validates_arguments(self, tmp_path):
        from spiderfoot.mcp import runner
        db = tmp_path / "sf.db"
        db.write_bytes(b"")
        good = [f"--db={db}", "--scan-id=ABCD1234", "--name=x", "--target=example.com",
                "--target-type=INTERNET_NAME", "--modules=sfp_dnsresolve"]
        args = runner.parse_args(good)
        assert args.module_list == ["sfp_dnsresolve"]
        assert runner.parse_args(good[:3] + ["--target=jsmith", "--target-type=USERNAME", good[5]]).target == "jsmith"
        for bad in (["--scan-id=AB;CD"], ["--target=1.2.3.4"], ["--modules=sfp_x,rm -rf"], ["--name=a\nb"],
                    [f"--db={tmp_path / 'missing.db'}"]):
            argv = list(good)
            key = bad[0].split("=")[0]
            argv = [a for a in argv if not a.startswith(key + "=")] + bad
            with pytest.raises(SystemExit):
                runner.parse_args(argv)

    def test_runner_default_config_matches_database_path(self, tmp_path):
        from spiderfoot import config as spiderfoot_config
        from spiderfoot.mcp import runner
        cfg = runner.default_config(str(tmp_path / "x.db"))
        assert cfg["__database"] == str(tmp_path / "x.db")
        assert cfg["_maxthreads"] == 3 and cfg["__logging"] is True
        assert os.path.basename(cfg["__database"]) == "x.db"
        # the same defaults as sf.py, a new dict each time
        assert cfg == spiderfoot_config.default_config(str(tmp_path / "x.db"))
        assert cfg["_useragent"] == spiderfoot_config.DEFAULT_USER_AGENT and "Firefox/62" not in cfg["_useragent"]
        cfg["_maxthreads"] = 99
        assert runner.default_config(str(tmp_path / "x.db"))["_maxthreads"] == 3

    def test_runner_signal_stops_only_a_scan_that_has_not_ended(self, tmp_path):
        """SIGTERM after the scan finished (its correlations still running) must not leave it ABORT-REQUESTED."""
        from spiderfoot.mcp import runner
        cfg = runner.default_config(str(tmp_path / "x.db"))
        dbh = SpiderFootDb(cfg, init=True)
        dbh.scanInstanceCreate("ABCD1234", "x", "example.com")

        dbh.scanInstanceSet("ABCD1234", status="FINISHED")
        runner.abort_handler(cfg, "ABCD1234")(15, None)
        assert dbh.scanInstanceGet("ABCD1234")[5] == "FINISHED"

        dbh.scanInstanceSet("ABCD1234", status="RUNNING")
        handler = runner.abort_handler(cfg, "ABCD1234")
        handler(15, None)
        assert dbh.scanInstanceGet("ABCD1234")[5] == "ABORT-REQUESTED"
        with pytest.raises(KeyboardInterrupt):  # a second signal: exit now
            handler(2, None)

    def test_runner_ends_scans_whose_scanner_is_gone(self, tmp_path):
        """The direct backend only reads, so the runner ends scans a killed runner left active."""
        from unittest import mock

        from spiderfoot.db import SpiderFootScannerLock
        from spiderfoot.mcp import runner
        db = str(tmp_path / "x.db")
        dbh = SpiderFootDb(runner.default_config(db), init=True)
        for scan_id in ("DEAD0001", "LIVE0001"):
            dbh.scanInstanceCreate(scan_id, scan_id, "example.com")
            dbh.scanInstanceSet(scan_id, status="RUNNING")
        SpiderFootScannerLock.claim(db, "DEAD0001").release(remove=False)  # its scanner was killed
        live = SpiderFootScannerLock.claim(db, "LIVE0001")
        argv = [f"--db={db}", "--scan-id=NEW00001", "--name=x", "--target=example.com",
                "--target-type=INTERNET_NAME", "--modules=sfp_countryname"]
        try:
            with mock.patch.object(runner, "SpiderFootScanner") as scanner, \
                    mock.patch.object(runner, "logListenerSetup"), mock.patch.object(runner, "logWorkerSetup"), \
                    mock.patch.object(runner.signal, "signal"):
                assert runner.main(argv) == 0
        finally:
            live.release()
        scanner.assert_called_once()
        assert dbh.scanInstanceGet("DEAD0001")[5] == "ERROR-FAILED"
        assert dbh.scanInstanceGet("LIVE0001")[5] == "RUNNING"


class TestDirectBackendEdgeCases:

    @pytest.fixture(autouse=True)
    def _db(self, tmp_path):
        self.path, self.ids = edge_db(tmp_path)
        self.backend = DirectBackend(self.path)

    @pytest.mark.parametrize("needle,expected", [
        ("şükrü", "şükrü@örnek.com.tr"), ("ŞÜKRÜ", "şükrü@örnek.com.tr"), ("Şükrü Ç", "Şükrü Çelik"),
        ("ÇILGIN", "ÇILGINOYUNCU"), ("çılgın", "ÇILGINOYUNCU"), ("Çilgin", "ÇILGINOYUNCU"),
        ("istanbul", "İSTANBUL"), ("ıstanbul", "İSTANBUL"),
    ])
    def test_search_folds_case_beyond_ascii(self, needle, expected):
        """Regression: SQLite LIKE only folds ASCII, so ŞÜKRÜ and çılgın found nothing."""
        rows, total, _ = self.backend.search(needle, None, EDGE_ID, True, 10, 0, 300)
        assert expected in [r["value"] for r in rows], (needle, rows)

    def test_search_glob_characters_match_literally(self):
        for needle in ("glob*chars", "chars?[here]", "100% a_b", "[HERE]"):
            rows, total, _ = self.backend.search(needle, None, EDGE_ID, True, 10, 0, 300)
            assert total == 1 and rows[0]["id"] == self.ids["literal"], needle
        _, total, _ = self.backend.search("glob?chars", None, EDGE_ID, True, 10, 0, 300)
        assert total == 0

    def test_search_scan_name_is_unescaped_like_list_scans(self):
        """Regression: search hits carried the HTML-escaped scan name."""
        rows, _, _ = self.backend.search("leaf@", None, None, True, 10, 0, 300)
        listed = self.backend.scan_meta(EDGE_ID)["name"]
        assert rows[0]["scan_name"] == listed == "Şükrü <edge> scan"

    def test_escaped_target_is_shown_as_scanned(self, tmp_path):
        """The web UI stored the target HTML-escaped and SpiderFoot scanned that text: say so, do not hide it."""
        meta = self.backend.scan_meta(EDGE_ID)
        assert meta["target"] == "Conan O&#x27;Brien" and meta["target_html_escaped"] is True
        plain_dir = tmp_path / "plain"
        plain_dir.mkdir()
        plain, _ = fixture_db(plain_dir)
        assert "target_html_escaped" not in DirectBackend(plain).scan_meta(SCAN_ID)

    def test_credentials_from_settings_and_scan_configs(self):
        secrets = self.backend.credential_values()
        assert EDGE_SECRET in secrets and EDGE_OLD_SECRET in secrets
        assert "85" not in secrets  # not a credential option
        redactor = self.backend.redactor()
        assert redactor.redact(f"x/{EDGE_SECRET}/y") == "x/[REDACTED]/y"

    def test_type_counts_report_false_positives(self):
        counts = {t["type"]: t for t in self.backend.scan_type_counts(EDGE_ID)}
        assert counts["EMAILADDR"]["false_positives"] == 0
        assert self.backend.false_positive_count(EDGE_ID) == 0
