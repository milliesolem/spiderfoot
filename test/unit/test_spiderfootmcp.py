# test_spiderfootmcp.py
"""Unit tests for the SpiderFoot MCP server helpers, validation, transport security and CLI.

Backend and protocol tests live in test/unit/mcp/.
"""
import asyncio
import json
import logging
import os

import pytest

from spiderfoot.mcp import cli, redact, shaping, validate
from spiderfoot.mcp.catalog import ModuleCatalog, credential_options, url_options
from spiderfoot.mcp.errors import InvalidInputError
from spiderfoot.mcp.http import BearerTokenMiddleware, is_loopback, transport_security
from spiderfoot.mcp.web import inline_sql, sql_literal, validate_base_url


class TestShaping:

    def test_clip_short_value_has_no_flags(self):
        assert shaping.clip("abc", 10) == {"value": "abc"}

    def test_clip_long_value_reports_length(self):
        out = shaping.clip("x" * 50, 10)
        assert out == {"value": "x" * 10, "truncated": True, "length": 50}

    def test_clip_uses_known_full_length_of_sql_clipped_value(self):
        out = shaping.clip("x" * 11, 10, full_length=5000)
        assert out["truncated"] is True and out["length"] == 5000 and len(out["value"]) == 10

    def test_clip_none(self):
        assert shaping.clip(None, 10) == {"value": None}

    def test_epoch_to_iso(self):
        assert shaping.epoch_to_iso(0) is None
        assert shaping.epoch_to_iso(None) is None
        assert shaping.epoch_to_iso("bad") is None
        iso = shaping.epoch_to_iso(1700000000)
        assert iso.startswith("2023-11-") and ("+" in iso or "-" in iso[10:])
        # Milliseconds are tolerated.
        assert shaping.epoch_to_iso(1700000000000)[:10] == iso[:10]

    def test_web_time_to_iso(self):
        assert shaping.web_time_to_iso("2026-11-29 05:56:55") == "2026-11-29T05:56:55"
        assert shaping.web_time_to_iso("Not yet") is None
        assert shaping.web_time_to_iso("1970-01-01 00:00:00") is None
        assert shaping.web_time_to_iso("1969-12-31 19:00:00") is None
        assert shaping.web_time_to_iso(None) is None

    def test_iso_duration(self):
        assert shaping.iso_duration("2026-01-01T00:00:00", "2026-01-01T00:01:30") == 90
        assert shaping.iso_duration(None, "2026-01-01T00:01:30") is None
        assert shaping.iso_duration("2026-01-01T00:00:00+00:00", "2026-01-01T00:01:30") is None

    def test_fit_to_budget_drops_items_over_budget(self):
        items = [{"v": "x" * 100} for _ in range(100)]
        kept, cut = shaping.fit_to_budget(items, 2000, reserve=0)
        assert cut is True
        assert 0 < len(kept) < 100
        assert len(shaping.compact_json(kept)) <= 2000

    def test_fit_to_budget_never_returns_empty_page(self):
        kept, cut = shaping.fit_to_budget([{"v": "x" * 5000}, {"v": 1}], 1000, reserve=0)
        assert len(kept) == 1 and cut is True
        # ...but the one item is shortened to fit instead of being returned whole.
        assert len(shaping.compact_json(kept)) <= 1000

    def test_fit_to_budget_counts_json_escapes(self):
        item = {"id": "a" * 64, "value": "\x01" * 3000}
        assert shaping.json_size(item) > 6 * 3000
        kept, _ = shaping.fit_to_budget([item], 4000, reserve=0)
        assert len(shaping.compact_json(kept)) <= 4000
        assert kept[0]["truncated"] is True and kept[0]["length"] == 3000 and kept[0]["id"] == "a" * 64

    def test_shrink_to_fit_keeps_identifiers(self):
        obj = {"scan_id": "S" * 50, "rows": [{"id": "f" * 64, "type": "RAW_RIR_DATA", "value": "v" * 9000,
                                               "source_value": "s" * 3000}]}
        small, changed = shaping.shrink_to_fit(obj, 1500)
        assert changed and shaping.json_size(small) <= 1500
        row = small["rows"][0]
        assert row["id"] == "f" * 64 and small["scan_id"] == "S" * 50 and row["truncated"] is True
        assert row["length"] == 9000 and row["source_value"].endswith("...")
        assert obj["rows"][0]["value"] == "v" * 9000  # the input is not modified
        assert shaping.shrink_to_fit({"a": 1}, 100) == ({"a": 1}, False)

    def test_sanitize_and_clip_make_hidden_characters_visible(self):
        assert shaping.sanitize("plain Şükrü 東京 😀") == ("plain Şükrü 東京 😀", False)
        text, changed = shaping.sanitize("a\u200bb\u202ec\U000E0041\ufeff")
        assert changed and text == "a\\u{200B}b\\u{202E}c\\u{E0041}\\u{FEFF}"
        out = shaping.clip("x\U000E0041" * 10, 12)
        assert len(out["value"]) == 12 and out["truncated"] is True and out["length"] == 20
        assert out["hidden_characters"] is True
        assert shaping.clip_str("t\u2066itle", 100) == "t\\u{2066}itle"

    def test_fit_graph_drops_far_nodes_with_their_edges(self):
        nodes = [{"id": f"{i:064x}", "type": "X", "value": "v" * 50, "start": i == 0} for i in range(200)]
        edges = [{"from": f"{0:064x}", "to": f"{i:064x}"} for i in range(1, 200)]
        graph = {"scan_id": "S", "depth": 1, "node_count": 200, "edge_count": 199, "truncated": False,
                 "nodes": nodes, "edges": edges}
        assert shaping.fit_graph(graph, 10 ** 6) is graph
        out = shaping.fit_graph(graph, 9000)
        assert shaping.json_size(out) <= 9000 and out["truncated"] is True
        ids = {n["id"] for n in out["nodes"]}
        assert out["nodes"][0]["start"] and len(out["edges"]) == len(ids) - 1
        assert all(e["from"] in ids and e["to"] in ids for e in out["edges"])

    def test_fit_provenance_priorities(self):
        def rec(i, size):
            return {"id": f"{i:064x}", "type": "RAW_RIR_DATA", "value": "p" * size}
        def prov(parents):
            return {"scan_id": "S", "target": "t", "result": rec(0, 3000), "parents": [rec(i, 3000) for i in range(1, parents)],
                    "parent_chain_complete": True, "children_total": 50, "children_returned": 50,
                    "children": [rec(i, 100) for i in range(100, 150)]}
        # Parent values shrink first, so the result keeps its value and the chain stays whole.
        out = shaping.fit_provenance(prov(11), 6000)
        assert shaping.json_size(out) <= 6000 and out["result"]["value"] == "p" * 3000
        lengths = {len(p["value"]) for p in out["parents"]}
        assert len(out["parents"]) == 10 and len(lengths) == 1 and 40 <= lengths.pop() < 3000
        assert all(p["truncated"] and p["length"] == 3000 for p in out["parents"])
        assert shaping.json_size(out) > 5500  # the longest common length that fits: the budget is used, not wasted
        assert out["parents_truncated"] is False and out["truncated"] is True  # children were cut
        # Then the result's value, then parents from the ROOT end.
        out = shaping.fit_provenance(prov(30), 3000)
        assert shaping.json_size(out) <= 3000 and len(out["result"]["value"]) == 500
        assert out["parents_truncated"] is True and 0 < len(out["parents"]) < 29 and out["children"] == []
        assert out["parents"][0]["id"] == f"{1:064x}"  # the nearest parent is kept

    def test_fit_correlation_events(self):
        items = [{"id": str(i), "title": "t", "events": [{"id": f"{j:064x}", "value": "e" * 5000} for j in range(30)]}
                 for i in range(3)]
        out = shaping.fit_correlation_events(items, 20000)
        assert shaping.json_size(out) <= 20000 and all(i["events"] for i in out)
        assert items[0]["events"][0]["value"] == "e" * 5000  # the input is not modified

    def test_page_envelope(self):
        out = shaping.page([1, 2, 3], total=10, offset=3, budget=10000)
        assert out["returned"] == 3 and out["has_more"] is True and out["next_offset"] == 6
        assert out["truncated"] is False and out["items"] == [1, 2, 3]
        last = shaping.page([9], total=10, offset=9, budget=10000)
        assert last["has_more"] is False and last["next_offset"] is None

    def test_page_budget_cut_sets_truncated_and_next_offset(self):
        items = [{"v": "y" * 1000} for _ in range(20)]
        out = shaping.page(items, total=20, offset=0, budget=5000, key="results")
        assert out["truncated"] is True
        assert out["next_offset"] == out["returned"] < 20
        assert len(shaping.compact_json(out)) <= 5000

    def test_compact_json(self):
        assert shaping.compact_json({"a": [1, 2], "b": "é"}) == '{"a":[1,2],"b":"é"}'


class TestValidate:

    def test_scan_id(self):
        assert validate.scan_id(" ABCD1234 ") == "ABCD1234"
        for bad in ("", "ABC-123", "x" * 65, "1; DROP TABLE", None):
            with pytest.raises(InvalidInputError):
                validate.scan_id(bad)

    def test_event_id(self):
        assert validate.event_id("ROOT") == "ROOT"
        assert validate.event_id("a" * 64) == "a" * 64
        for bad in ("root", "zz" * 32, "' OR 1=1 --", "abc"):
            with pytest.raises(InvalidInputError):
                validate.event_id(bad)

    def test_event_type_normalises_and_suggests(self):
        known = ["IP_ADDRESS", "INTERNET_NAME", "EMAILADDR"]
        assert validate.event_type("ip_address", known) == "IP_ADDRESS"
        assert validate.event_type("ALL", known) is None
        assert validate.event_type(None, known) is None
        with pytest.raises(InvalidInputError, match="Did you mean: IP_ADDRESS"):
            validate.event_type("IP_ADDRES", known)

    def test_module_names(self):
        known = ["sfp_dnsresolve", "sfp_whois"]
        assert validate.module_names(["dnsresolve", "sfp_whois", "sfp_whois"], known) == ["sfp_dnsresolve", "sfp_whois"]
        with pytest.raises(InvalidInputError, match="internal"):
            validate.module_names(["sfp__stor_db"], known)
        with pytest.raises(InvalidInputError, match="Unknown module"):
            validate.module_names(["sfp_nosuch"], known)
        with pytest.raises(InvalidInputError, match="Invalid module name"):
            validate.module_names(["sfp_x; rm -rf /"], known)

    @pytest.mark.parametrize("target,ttype,expected", [
        ("Example.COM", None, ("Example.COM", "example.com", "INTERNET_NAME")),
        ("1.2.3.4", None, ("1.2.3.4", "1.2.3.4", "IP_ADDRESS")),
        ("10.0.0.0/24", None, ("10.0.0.0/24", "10.0.0.0/24", "NETBLOCK_OWNER")),
        ("2001:db8::1", None, ("2001:db8::1", "2001:db8::1", "IPV6_ADDRESS")),
        ("12345", None, ("12345", "12345", "BGP_AS_OWNER")),
        ("bob@example.com", None, ("bob@example.com", "bob@example.com", "EMAILADDR")),
        ("+4412345678", None, ("+4412345678", "+4412345678", "PHONE_NUMBER")),
        ("John Smith", None, ('"John Smith"', "John Smith", "HUMAN_NAME")),
        ('"jsmith"', None, ('"jsmith"', "jsmith", "USERNAME")),
        ("jsmith", "USERNAME", ('"jsmith"', "jsmith", "USERNAME")),
        ("john.doe", "USERNAME", ('"john.doe"', "john.doe", "USERNAME")),
        # cryptocurrency addresses keep their case
        ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", None,
         ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "BITCOIN_ADDRESS")),
        ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS",
         ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS")),
        ("Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq", None,
         ("Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq", "Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq",
          "TON_ADDRESS")),
        ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", None,
         ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
          "ETHEREUM_ADDRESS")),
        ("MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "LITECOIN_ADDRESS",
         ("MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "LITECOIN_ADDRESS")),
    ])
    def test_scan_target(self, target, ttype, expected):
        assert validate.scan_target(target, ttype) == expected

    @pytest.mark.parametrize("target,ttype,message", [
        ("", None, "must not be empty"),
        ("not a target!!", "INTERNET_NAME", "Could not recognise"),
        ("John Smith", "USERNAME", "looks like HUMAN_NAME"),
        ("jsmith", None, "Could not recognise"),
        ("example.com\nrm -rf /", None, "control characters"),
        ("x" * 300, None, "too long"),
        ("example.com", "BOGUS", "Unsupported target_type"),
        ("1.2.3.4", "INTERNET_NAME", "looks like IP_ADDRESS"),
        ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "LITECOIN_ADDRESS", "looks like TRON_ADDRESS"),
        ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6T", None, "Could not recognise.*cryptocurrency address .*Tron"),
    ])
    def test_scan_target_rejects(self, target, ttype, message):
        with pytest.raises(InvalidInputError, match=message):
            validate.scan_target(target, ttype)

    def test_like_escape(self):
        assert validate.sql_like_escape("50%_a\\b") == "50\\%\\_a\\\\b"

    def test_casefold_glob(self):
        assert validate.casefold_glob("şÜ1") == "*[Şş][Üü]1*"
        assert validate.casefold_glob("a*?[]") == "*[Aa][*][?][[]]*"
        assert validate.casefold_glob("ı") == "*[IiİıI]*".replace("IiİıI", "".join(sorted("iIİı")))
        import sqlite3
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (d TEXT)")
        conn.executemany("INSERT INTO t VALUES (?)", [("ŞÜKRÜ",), ("çılgın oyuncu",), ("x*y",), ("Straße",)])
        for needle, hit in (("şükrü", "ŞÜKRÜ"), ("ÇILGIN", "çılgın oyuncu"), ("*", "x*y"), ("STRASSE", None),
                            ("straße", "Straße")):
            rows = [r[0] for r in conn.execute("SELECT d FROM t WHERE d GLOB ?", (validate.casefold_glob(needle),))]
            assert rows == ([hit] if hit else []), needle

    def test_casefold_match(self):
        assert validate.casefold_match("ÇILGIN", "çılgın oyuncu")
        assert validate.casefold_match("istanbul", "İSTANBUL")
        assert not validate.casefold_match("x", None)

    def test_wildcard_event_type_lists_matches(self):
        known = ["VULNERABILITY_CVE_HIGH", "VULNERABILITY_GENERAL", "IP_ADDRESS"]
        with pytest.raises(InvalidInputError, match="not a pattern.*VULNERABILITY_CVE_HIGH, VULNERABILITY_GENERAL"):
            validate.event_type("vulnerability_*", known)
        with pytest.raises(InvalidInputError, match="none"):
            validate.event_type("NOPE_*", known)


class TestTargetPolicy:

    @pytest.mark.parametrize("target,ttype", [
        ("127.0.0.1", "IP_ADDRESS"), ("10.1.2.3", "IP_ADDRESS"), ("169.254.169.254", "IP_ADDRESS"),
        ("100.64.0.1", "IP_ADDRESS"), ("224.0.0.251", "IP_ADDRESS"), ("0.0.0.0", "IP_ADDRESS"),
        ("::1", "IPV6_ADDRESS"), ("fe80::1", "IPV6_ADDRESS"), ("fd12::1", "IPV6_ADDRESS"),
        ("::ffff:7f00:1", "IPV6_ADDRESS"), ("2002:7f00:1::1", "IPV6_ADDRESS"), ("2001:db8::1", "IPV6_ADDRESS"),
        ("10.0.0.0/24", "NETBLOCK_OWNER"), ("0.0.0.0/0", "NETBLOCK_OWNER"), ("8.0.0.0/8", "NETBLOCK_OWNER"),
        ("172.0.0.0/11", "NETBLOCK_OWNER"), ("2001:4860::/32", "NETBLOCKV6_OWNER"), ("fd00::/120", "NETBLOCKV6_OWNER"),
        ("printer.local", "INTERNET_NAME"), ("db.corp", "INTERNET_NAME"), ("x.home.arpa", "INTERNET_NAME"),
        ("internal-only.example.com", "INTERNET_NAME"), ("root@box.localdomain", "EMAILADDR"),
    ])
    def test_refused(self, target, ttype):
        resolver = {"internal-only.example.com": ["10.0.0.5", "fd00::5"]}.get
        with pytest.raises(InvalidInputError, match="Refusing to scan"):
            validate.check_target_policy(target, ttype, resolver=resolver)

    @pytest.mark.parametrize("target,ttype", [
        ("8.8.8.8", "IP_ADDRESS"), ("2606:4700::6810:84e5", "IPV6_ADDRESS"), ("93.184.216.0/24", "NETBLOCK_OWNER"),
        ("8.8.0.0/16", "NETBLOCK_OWNER"), ("2001:4860:4860::/48", "NETBLOCKV6_OWNER"), ("example.com", "INTERNET_NAME"),
        ("unresolvable.example.net", "INTERNET_NAME"), ("bob@example.com", "EMAILADDR"), ("John Smith", "HUMAN_NAME"),
        ("jsmith", "USERNAME"), ("+4412345678", "PHONE_NUMBER"), ("12345", "BGP_AS_OWNER"),
    ])
    def test_accepted(self, target, ttype):
        resolver = {"example.com": ["93.184.216.34"], "unresolvable.example.net": None}.get
        validate.check_target_policy(target, ttype, resolver=resolver)

    def test_resolver_timeout_allows(self, monkeypatch):
        import socket
        import time as _time

        def slow(*args, **kwargs):
            _time.sleep(2)
            return [(None, None, None, None, ("10.0.0.1", 0))]

        monkeypatch.setattr(validate, "RESOLVE_TIMEOUT", 0.2)
        monkeypatch.setattr(socket, "getaddrinfo", slow)
        assert validate._resolve("slow.example.com") is None


class TestRedactor:

    def test_exact_encoded_and_partial(self):
        r = redact.Redactor(["s3cr3t+key/value=", "short", "ABCDEFGH12345678"])
        assert len(r) == 3  # the URL-encoded form is added; values under 6 characters are ignored
        assert r.redact("u=https://x/?k=s3cr3t+key/value=&z") == "u=https://x/?k=[REDACTED]&z"
        assert r.redact("u=https://x/?k=s3cr3t%2Bkey%2Fvalue%3D") == "u=https://x/?k=[REDACTED]"
        assert r.redact("short stays") == "short stays"
        assert r.redact("clipped at .../ABCDEFGH12") == "clipped at .../[REDACTED]"
        assert r.redact("clipped ABCDEFGH1234...") == "clipped [REDACTED]..."
        assert r.redact("ends with ABCDE") == "ends with ABCDE"  # under 6 characters of the key: not masked

    def test_parameter_pass_only_for_messages(self):
        r = redact.Redactor()
        url = "GET https://x/?apiKey=abc123&token=t0k3n&q=1 auth=zzz; monkey=banana"
        assert r.redact(url, message=True) == "GET https://x/?apiKey=[REDACTED]&token=[REDACTED]&q=1 auth=[REDACTED]; monkey=banana"
        assert r.redact(url) == url
        assert r.scrub({"message": url, "value": url})["value"] == url

    def test_scrub_walks_structures(self):
        r = redact.Redactor(["TOPSECRET99"])
        out = r.scrub({"a": ["x TOPSECRET99 y", {"b": "TOPSECRET99"}], "n": 3, "t": "\u202e"})
        assert out == {"a": ["x [REDACTED] y", {"b": "[REDACTED]"}], "n": 3, "t": "\\u{202E}"}

    def test_candidate_lengths(self):
        assert redact.candidate("abcdef", "api_key") == "abcdef"
        assert redact.candidate("abcdef", "username") is None  # identifiers need 8 characters
        assert redact.candidate("True", "passwordpages") is None
        assert redact.candidate(5, "api_key") is None


class TestSqlInlining:

    def test_literals(self):
        assert sql_literal(None) == "NULL"
        assert sql_literal(True) == "1"
        assert sql_literal(42) == "42"
        assert sql_literal(1.5) == "1.5"
        assert sql_literal("it's") == "'it''s'"
        with pytest.raises(InvalidInputError):
            sql_literal("a\x00b")
        with pytest.raises(InvalidInputError):
            sql_literal(float("nan"))
        with pytest.raises(TypeError):
            sql_literal([1])

    def test_inline_sql_quotes_injection_attempts(self):
        sql = inline_sql("SELECT * FROM t WHERE a = ? AND b = ? LIMIT ?", ["x' OR '1'='1", "y", 5])
        assert sql == "SELECT * FROM t WHERE a = 'x'' OR ''1''=''1' AND b = 'y' LIMIT 5"

    def test_inline_sql_parameter_count(self):
        with pytest.raises(ValueError):
            inline_sql("SELECT ?", [])

    def test_inlined_sql_is_safe_in_sqlite(self):
        import sqlite3
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE t (a TEXT)")
        conn.execute("INSERT INTO t VALUES ('x'), ('y')")
        evil = "x'; DROP TABLE t; --"
        rows = conn.execute(inline_sql("SELECT a FROM t WHERE a = ?", [evil])).fetchall()
        assert rows == []
        assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 2

    def test_validate_base_url(self):
        assert validate_base_url("http://127.0.0.1:5001/") == "http://127.0.0.1:5001"
        assert validate_base_url("https://sf.example/root/") == "https://sf.example/root"
        for bad in ("ftp://x", "http://user:pw@host:5001", "http://host/?a=1", "127.0.0.1:5001", ""):
            with pytest.raises(ValueError):
                validate_base_url(bad)


class TestCatalog:

    def test_credential_options(self):
        opts = {"api_key": "", "_private": "", "censys_api_key_uid": "", "username": "", "max_pages": 10,
                "verify": True, "checkaffiliates": True, "cse_id": "x", "password": ""}
        assert credential_options(opts) == ["api_key", "censys_api_key_uid", "cse_id", "password", "username"]

    def test_user_names_and_urls_with_credentials_count_as_credentials(self):
        opts = {"searxng_username": "", "api_key_username": "", "play_games_username": False, "url": "",
                "searxng_url": "", "blocklist_url": "x", "searxng_engines": "", "curl_timeout": ""}
        assert credential_options(opts) == ["api_key_username", "searxng_username"]
        assert url_options(opts) == ["blocklist_url", "searxng_url", "url"]
        cat = ModuleCatalog()
        for module, opt in (("sfp_searxng", "url"), ("sfp_searxng", "username"), ("sfp_searxng", "password"),
                            ("sfp_searxng", "auth_header_secret"), ("sfp_pastebin", "searxng_url"),
                            ("sfp_pastebin", "searxng_username"), ("sfp_socialprofiles", "searxng_username"),
                            ("sfp_mojeek", "api_key"), ("sfp_not_installed", "searxng_url"),
                            ("sfp_not_installed", "proxy_username")):
            if module != "sfp_not_installed" and cat.get(module) is None:
                continue  # being edited elsewhere: the catalog skips modules that fail to load
            assert cat.is_credential_option(module, opt), (module, opt)
        for module, opt in (("sfp_searxng", "engines"), ("sfp_pastebin", "searxng_engines"),
                            ("sfp_mojeek", "max_results")):
            if cat.get(module) is not None:
                assert not cat.is_credential_option(module, opt), (module, opt)
        searxng = cat.get("sfp_searxng")
        if searxng:
            assert searxng["url_options"] == ["url"] and "url" not in searxng["key_options"]

    def test_secrets_picked_out_of_option_values(self):
        assert redact.candidates("https://alice-op:p%40ss-w0rd@searx.example.org/root", "searxng_url") == [
            "alice-op", "alice-op:p%40ss-w0rd", "alice-op:p@ss-w0rd", "p%40ss-w0rd", "p@ss-w0rd"]
        # a lone user name in a URL is usually a token; a short one is not masked
        assert redact.candidates("https://ghp-TOKEN-1234@git.example/x", "url") == ["ghp-TOKEN-1234"]
        assert redact.candidates("https://bob:pw@host.example", "url") == ["bob:pw"]  # the pair, not "pw" or "bob"
        assert redact.candidates("https://a:b@host.example", "url") == []
        for clean in ("https://searx.example.org", "", "searx.example.org", "mailto:a@b.example", None, 5):
            assert redact.candidates(clean, "searxng_url") == [], clean
        assert redact.candidates("Authorization: Bearer tok-ABC-123456", "searxng_auth_header_secret") == [
            "Authorization: Bearer tok-ABC-123456", "Bearer tok-ABC-123456", "tok-ABC-123456"]
        assert redact.candidates("X-Api-Key: k-998877", "auth_header_secret") == ["X-Api-Key: k-998877", "k-998877"]
        assert redact.candidates("searx-user-01", "searxng_username") == ["searx-user-01"]
        assert redact.candidates("bob", "searxng_username") == []  # too short to mask safely
        assert redact.candidates("MOJEEK-KEY-1", "mojeek_api_key") == ["MOJEEK-KEY-1"]

    def test_catalog_loads_real_modules_without_option_values(self):
        cat = ModuleCatalog()
        modules = cat.modules()
        assert "sfp_dnsresolve" in modules
        info = modules["sfp_dnsresolve"]
        assert "INTERNET_NAME" in info["consumes"] and "IP_ADDRESS" in info["provides"]
        assert "opts" not in info and "object" not in info
        shodan = cat.get("sfp_shodan")
        if shodan:
            assert shodan["needs_api_key"] is True and "api_key" in shodan["key_options"]
            assert shodan["api_key_optional"] is False

    def test_catalog_says_when_a_modules_api_key_is_optional(self):
        cat = ModuleCatalog()
        for name in ("sfp_youtube", "sfp_telegram", "sfp_discord"):
            info = cat.get(name)
            if info is None:  # being edited elsewhere: the catalog skips modules that fail to load
                continue
            assert info["needs_api_key"] is False and info["api_key_optional"] is True, name
            assert "api_key" in info["key_options"] and "apikey-optional" in info["flags"]
        dns = cat.get("sfp_dnsresolve")
        assert dns["needs_api_key"] is False and dns["api_key_optional"] is False

    def test_catalog_tolerates_broken_module(self, tmp_path):
        moddir = tmp_path / "modules"
        moddir.mkdir()
        (moddir / "__init__.py").write_text("")
        (moddir / "sfp_broken.py").write_text("this is not python(")
        cat = ModuleCatalog(str(moddir))
        assert cat.modules() == {}
        assert "sfp_broken" in cat.load_errors

    def test_select_modules_mirrors_web_ui(self):
        cat = ModuleCatalog()
        by_mod = cat.select_modules(modules=["sfp_dnsresolve"])
        assert by_mod == ["sfp__stor_db", "sfp_dnsresolve"]
        passive = cat.select_modules(use_case="passive")
        assert "sfp__stor_db" in passive and "sfp__stor_stdout" not in passive
        assert all("Passive" in cat.get(m)["use_cases"] for m in passive if m != "sfp__stor_db")
        by_type = cat.select_modules(event_types=["COUNTRY_NAME"])
        assert "sfp_countryname" in by_type and "sfp__stor_db" in by_type
        assert cat.select_modules() == []


class TestHttpTransport:

    def test_is_loopback(self):
        assert is_loopback("127.0.0.1") and is_loopback("localhost") and is_loopback("::1") and is_loopback("[::1]")
        assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.5") and not is_loopback("example.com")

    def test_transport_security_loopback(self):
        ts = transport_security("127.0.0.1")
        assert ts.enable_dns_rebinding_protection is True
        assert "127.0.0.1:*" in ts.allowed_hosts and "localhost:*" in ts.allowed_hosts
        assert "evil.example:*" not in ts.allowed_hosts

    def test_transport_security_extra_hosts(self):
        ts = transport_security("10.0.0.5", ["mcp.example.com", "proxy:8443", "::1"])
        assert "10.0.0.5:*" in ts.allowed_hosts
        assert "mcp.example.com" in ts.allowed_hosts and "mcp.example.com:*" in ts.allowed_hosts
        assert "proxy:8443" in ts.allowed_hosts and "proxy:*" not in ts.allowed_hosts
        assert "[::1]:*" in ts.allowed_hosts
        assert "https://mcp.example.com" in ts.allowed_origins
        assert "127.0.0.1:*" not in ts.allowed_hosts

    def _call(self, app, headers):
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": headers}
        asyncio.run(app(scope, receive, send))
        return sent

    def test_bearer_middleware(self):
        calls = []

        async def inner(scope, receive, send):
            calls.append(scope["path"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        app = BearerTokenMiddleware(inner, "s3cret-token")
        denied = self._call(app, [])
        assert denied[0]["status"] == 401 and not calls
        assert (b"www-authenticate", b'Bearer realm="spiderfoot-mcp"') in denied[0]["headers"]
        assert b"s3cret" not in denied[1]["body"]
        assert self._call(app, [(b"authorization", b"Bearer wrong")])[0]["status"] == 401
        assert self._call(app, [(b"authorization", b"Basic s3cret-token")])[0]["status"] == 401
        assert self._call(app, [(b"authorization", b"Bearer s3cret-token")])[0]["status"] == 200
        assert self._call(app, [(b"Authorization", b"bearer s3cret-token")])[0]["status"] == 200
        assert calls == ["/mcp", "/mcp"]

    def test_bearer_middleware_passes_lifespan(self):
        seen = []

        async def inner(scope, receive, send):
            seen.append(scope["type"])

        asyncio.run(BearerTokenMiddleware(inner, "t")({"type": "lifespan"}, None, None))
        assert seen == ["lifespan"]

    def test_bearer_middleware_requires_token(self):
        for bad in ("", "   ", " padded-token "):
            with pytest.raises(ValueError):
                BearerTokenMiddleware(lambda *a: None, bad)


class TestCli:

    @pytest.fixture(autouse=True)
    def _restore_logging(self):
        """cli.main() configures the process's logging (cli.configure_logging): it replaces the root
        logger's handlers and sets urllib3 and the other QUIET_LOGGERS to WARNING. Put all of it back,
        so tests that run later (the urllib3 scrubber tests in test_spiderfoot.py) see what they set up."""
        root = logging.getLogger()
        handlers, level = list(root.handlers), root.level
        levels = {name: logging.getLogger(name).level for name in cli.QUIET_LOGGERS}
        try:
            yield
        finally:
            for handler in list(root.handlers):
                if handler not in handlers:
                    root.removeHandler(handler)
            for handler in handlers:
                if handler not in root.handlers:
                    root.addHandler(handler)
            root.setLevel(level)
            for name, saved in levels.items():
                logging.getLogger(name).setLevel(saved)

    def test_main_configures_process_logging(self, tmp_path):
        cli.main(["--db", str(tmp_path / "missing.db")], environ={})
        assert logging.getLogger("urllib3").level == logging.WARNING
        assert [type(h) for h in logging.getLogger().handlers] == [logging.StreamHandler]

    def test_parse_hostport(self):
        assert cli.parse_hostport("127.0.0.1:8765") == ("127.0.0.1", 8765)
        assert cli.parse_hostport("[::1]:9000") == ("::1", 9000)
        assert cli.parse_hostport("9000") == ("127.0.0.1", 9000)
        for bad in ("host", "host:0", "host:99999", "a:b:c"):
            with pytest.raises(ValueError):
                cli.parse_hostport(bad)

    def _args(self, *argv):
        return cli.build_parser().parse_args(list(argv))

    def test_create_backend_web_defaults_and_env_credentials(self):
        backend = cli.create_backend(self._args(), {cli.ENV_WEB_USERNAME: "admin", cli.ENV_WEB_PASSWORD: "pw"})
        assert backend.kind == "web" and backend.base_url == "http://127.0.0.1:5001"
        assert backend.describe() == {"backend": "web", "url": "http://127.0.0.1:5001", "authenticated": True}
        assert "pw" not in json.dumps(backend.describe())

    def test_create_backend_rejects_conflicts(self, tmp_path):
        db = str(tmp_path / "x.db")
        with pytest.raises(ValueError, match="not both"):
            cli.create_backend(self._args("--url", "http://h:1", "--db", db), {})
        with pytest.raises(ValueError, match="direct backend"):
            cli.create_backend(self._args("--allow-scans"), {})
        with pytest.raises(ValueError, match="web backend"):
            cli.create_backend(self._args("--db", db, "--allow-delete"), {})
        with pytest.raises(ValueError, match="credentials in the URL"):
            cli.create_backend(self._args("--url", "http://u:p@h:1"), {})

    def test_main_reports_missing_database(self, tmp_path, capsys):
        rc = cli.main(["--db", str(tmp_path / "missing.db")], environ={})
        assert rc == 2
        assert "not found" in capsys.readouterr().err

    def test_main_refuses_public_http_without_token(self, tmp_path, capsys):
        from test.unit.mcp.fixtures import build_scan_db
        db = str(tmp_path / "sf.db")
        build_scan_db(db)
        rc = cli.main(["--db", db, "--http", "0.0.0.0:8765"], environ={})  # nosec B104
        assert rc == 2
        assert cli.ENV_HTTP_TOKEN in capsys.readouterr().err

    def _serve(self, tmp_path, monkeypatch, argv, environ):
        from spiderfoot.mcp import http as mcp_http
        from test.unit.mcp.fixtures import build_scan_db
        db = str(tmp_path / "sf.db")
        build_scan_db(db)
        served = []
        monkeypatch.setattr(mcp_http, "run_http", lambda app, host, port, log_level="warning": served.append(app))
        return cli.main(["--db", db, *argv], environ=environ), served

    def test_http_without_token_generates_and_requires_one(self, tmp_path, monkeypatch, capsys):
        """Regression: a loopback HTTP server without a token served every tool to any local process."""
        rc, served = self._serve(tmp_path, monkeypatch, ["--allow-scans", "--http", "127.0.0.1:8765"], {})
        err = capsys.readouterr().err
        assert rc == 0 and isinstance(served[0], BearerTokenMiddleware)
        token = err.split("Bearer <token>): ")[1].split()[0]
        assert len(token) >= cli.MIN_TOKEN_LENGTH and served[0]._token == token.encode()

    @pytest.mark.parametrize("token,message", [("a", "too short"), ("x" * 23, "too short"),
                                               (" " + "x" * 30, "whitespace"), ("x" * 15 + " " + "x" * 15, "whitespace"),
                                               ("   ", "whitespace")])
    def test_weak_tokens_refused(self, tmp_path, monkeypatch, capsys, token, message):
        rc, served = self._serve(tmp_path, monkeypatch, ["--http", "0.0.0.0:8765"],  # nosec B104
                                 {cli.ENV_HTTP_TOKEN: token})
        assert rc == 2 and not served and message in capsys.readouterr().err

    def test_good_token_accepted(self, tmp_path, monkeypatch):
        rc, served = self._serve(tmp_path, monkeypatch, ["--http", "0.0.0.0:8765"],  # nosec B104
                                 {cli.ENV_HTTP_TOKEN: "x" * 24})
        assert rc == 0 and served[0]._token == b"x" * 24

    def test_allow_internal_targets_flag(self, tmp_path, monkeypatch):
        from spiderfoot.mcp import server as mcp_server
        seen = []
        real = mcp_server.build_server
        monkeypatch.setattr(mcp_server, "build_server", lambda b, s: seen.append(s) or real(b, s))
        self._serve(tmp_path, monkeypatch, ["--allow-scans", "--allow-internal-targets", "--http", "127.0.0.1:8765"], {})
        assert seen[0].allow_internal_targets is True

    def test_entry_point_help(self):
        import subprocess  # nosec B404
        import sys
        repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        out = subprocess.run([sys.executable, os.path.join(repo, "sfmcp.py"), "--help"],  # nosec B603
                             capture_output=True, text=True, timeout=60, cwd=repo)
        assert out.returncode == 0
        assert "--read-only" in out.stdout and "--allow-delete" in out.stdout
