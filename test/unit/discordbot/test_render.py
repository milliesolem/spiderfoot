# test_render.py
"""Discord messages: untrusted values cannot format, link or mention, and every embed fits Discord's limits."""
import datetime
import re

import pytest

from spiderfoot.discordbot import render

NASTY = "**bold** `tick` <@123> <@&456> @everyone [click](https://evil.example) # head\n> quote\r\n- item ||spoiler|| :x:"


def unescape(text):
    return re.sub(r"\\(.)", r"\1", text)


def unescaped(text, needle):
    """Where ``needle`` occurs without a backslash before it, outside code spans."""
    return re.search(r"(?<!\\)" + re.escape(needle), re.sub(r"`[^`]*`", "", text))


def text_of(message):
    return message.attachment[1].decode("utf-8") if message.attachment else None


def assert_message_fits(message):
    assert 1 <= len(message.embeds) <= 10
    for e in message.embeds:
        assert_fits(e)
    assert sum(len(e) for e in message.embeds) <= render.TOTAL_LIMIT
    assert len(message.content or "") <= 2000
    if message.attachment:
        assert len(message.attachment[1]) <= render.FILE_LIMIT
        assert re.match(r"^[A-Za-z0-9_.-]+$", message.attachment[0])


def assert_fits(embed):
    data = embed.to_dict()
    assert len(embed) <= render.TOTAL_LIMIT
    assert len(data.get("title") or "") <= render.TITLE_LIMIT
    assert len(data.get("description") or "") <= render.DESCRIPTION_LIMIT
    assert len(data.get("fields") or []) <= 25
    for field in data.get("fields") or []:
        assert 0 < len(field["value"]) <= render.FIELD_VALUE_LIMIT
        assert len(field["name"]) <= 256
    assert len((data.get("footer") or {}).get("text") or "") <= render.FOOTER_LIMIT


class TestText:

    def test_code_keeps_a_value_inside_one_code_span(self):
        out = render.code(NASTY, 500)
        assert out.startswith("`") and out.endswith("`") and out.count("`") == 2
        assert "\n" not in out and "\r" not in out
        assert "ˋtickˋ" in out and " ↵ " in out

    def test_code_clips_with_an_ellipsis(self):
        out = render.code("x" * 500, 100)
        assert out == "`" + "x" * 99 + "…`"

    def test_code_of_nothing(self):
        assert render.code(None) == render.code("") == render.code("  ") == "*(empty)*"

    def test_code_replaces_control_characters(self):
        assert render.code("a\x00b\x1bc\x7fd") == "`a b c d`"

    def test_label_escapes_everything_that_formats_links_or_mentions(self):
        out = render.label(NASTY, 500)
        assert "\n" not in out
        # each special character carries a backslash, and dropping them gives the text back
        assert "`" not in out and "ˋtickˋ" in out
        for ch in "*<@[]()#>-|:":
            assert re.search(r"(?<!\\)" + re.escape(ch), out.replace("\\\\", "")) is None, ch
        assert unescape(out) == NASTY.replace("\r\n", " ↵ ").replace("\n", " ↵ ").replace("`", "ˋ")

    def test_label_breaks_links_and_mentions(self):
        out = render.label("see https://evil.example and <@123> @everyone")
        assert out == "see https\\://evil.example and \\<\\@123\\> \\@everyone"
        assert unescaped(out, "https://") is None and unescaped(out, "<@") is None and unescaped(out, "@everyone") is None

    def test_plain_has_no_line_breaks_or_runs_of_spaces(self):
        assert render.plain("a\n\n b\tc", 50) == "a ↵ ↵ b c"
        assert len(render.plain("y" * 300, 100)) == 100

    def test_plural(self):
        assert render.plural(1, "result") == "1 result"
        assert render.plural(0, "result") == "0 results"
        assert render.plural(None, "result") == "0 results"
        assert render.plural(1234, "scan is", "scans are") == "1,234 scans are"

    def test_when_gives_a_discord_timestamp(self):
        iso = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc).isoformat()
        assert render.when(iso) == "<t:1767323045:R>"
        assert render.when(iso, "f") == "<t:1767323045:f>"
        assert render.when(None) == render.when("garbage") == "–"

    @pytest.mark.parametrize("seconds,text", [(None, "–"), (-1, "–"), (42, "42 s"), (540, "9 min"),
                                              (3600, "1 h"), (3720, "1 h 2 min"), (3 * 86400 + 7200, "3 d 2 h")])
    def test_duration(self, seconds, text):
        assert render.duration(seconds) == text

    def test_status_labels_are_sentence_case(self):
        assert render.status_label("ERROR-FAILED") == "Failed"
        assert render.status_label("ABORT-REQUESTED") == "Stopping"
        assert render.status_label("SOMETHING-NEW") == "Something-new"
        assert render.status_label(None) == "Unknown"

    def test_findings(self):
        assert render.findings({"HIGH": 2, "MEDIUM": 0, "LOW": 1, "INFO": 0}) == "2 high · 1 low"
        assert render.findings({}) == render.findings(None) == "None"


class TestJoined:

    def more(self, n):
        return f"… and {n} more"

    def test_everything_that_fits(self):
        assert render.joined(["a", "b"], 100, self.more) == "a\nb"

    def test_never_exceeds_the_limit_and_counts_what_it_left_out(self):
        lines = [f"line {i} " + "x" * 40 for i in range(100)]
        for limit in (60, 61, 200, 1000, 1024):
            out = render.joined(lines, limit, self.more)
            assert len(out) <= limit
            kept = out.split("\n")
            left = int(re.search(r"and (\d+) more", kept[-1])[1])
            assert len(kept) - 1 + left == len(lines)

    def test_hidden_items_are_counted(self):
        assert render.joined(["a"], 100, self.more, hidden=4) == "a\n… and 4 more"
        out = render.joined(["a" * 30] * 5, 70, self.more, hidden=10)
        assert out == "a" * 30 + "\n… and 14 more"


def scan(i=0, **extra):
    record = {"id": f"SCAN{i:04d}", "name": f"scan {i}", "target": "example.com", "status": "FINISHED",
              "created": "2026-11-30T10:00:00+00:00", "started": "2026-11-30T10:00:00+00:00",
              "ended": "2026-11-30T10:09:00+00:00", "duration_seconds": 540, "result_count": 10,
              "correlations": {"HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0}}
    record.update(extra)
    return record


class TestEmbeds:

    HUGE = ("`x`\n<@1> " * 3000)

    def test_scan_started(self):
        e = render.scan_started({"scan_id": "ABCD1234", "target": "8.8.8.8", "target_type": "IP_ADDRESS",
                                 "name": "8.8.8.8", "modules": 87}, "passive", "https://sf.example", "I'll post here.")
        data = e.to_dict()
        assert data["title"] == "Scan started" and data["url"] == "https://sf.example/scaninfo?id=ABCD1234"
        assert data["description"] == "`8.8.8.8` · IPv4 address"
        assert {"name": "Scan", "value": "`ABCD1234`", "inline": True} in data["fields"]
        assert {"name": "Modules", "value": "Passive · 87 modules", "inline": True} in data["fields"]
        assert "Name" not in [f["name"] for f in data["fields"]]
        assert data["footer"]["text"] == "I'll post here."
        assert data["color"] == render.ACCENT

    def test_scan_started_shows_a_name_given(self):
        e = render.scan_started({"scan_id": "A1", "target": "bob", "target_type": "USERNAME", "name": "**bob** <@1>"},
                                "all")
        fields = {f["name"]: f["value"] for f in e.to_dict()["fields"]}
        assert fields["Modules"] == "All modules"
        assert unescape(fields["Name"]) == "**bob** <@1>" and "<@" not in fields["Name"]
        assert "url" not in e.to_dict()

    def test_scan_list(self):
        e = render.scan_list({"scans": [scan(1), scan(2, status="RUNNING", ended=None, correlations={})],
                              "total": 2, "returned": 2, "has_more": False})
        text = e.to_dict()["description"]
        assert "**scan 1** · `SCAN0001`\nFinished · 10 results · 1 high-risk" in text
        assert "Running · 10 results · <t:" in text
        assert "footer" not in e.to_dict()

    def test_empty_scan_lists(self):
        assert render.scan_list({"scans": []}).description == "No scans yet."
        assert render.scan_list({"scans": []}, filtered=True).description == "No scans match."

    def test_lookup(self):
        out = {"value": "admin@example.com", "total": 40, "returned": 1, "has_more": True,
               "results": [{"scan_id": "ABCD1234", "scan_name": "example", "type": "EMAILADDR",
                            "value": "admin@example.com", "seen": "2026-11-30T10:00:00+00:00"}]}
        message = render.lookup(out, {"EMAILADDR": "Email Address"})
        e = message.embeds[0]
        assert e.description.startswith("`admin@example.com` · 40 results\n\n`admin@example.com` · Email Address\n")
        assert "example · `ABCD1234` · <t:" in e.description
        assert e.description.endswith("\n… and 39 more")
        # the one hit read is in the file; the lookup read only the first of 40
        assert e.footer.text == ("40 results; 1 of them is in the attached file; narrow the lookup with a type or "
                                 "a scan.")
        assert message.attachment[0] == "spiderfoot-lookup.txt"

    def test_lookup_without_hits(self):
        out = {"value": "nobody", "results": [], "total": 0}
        assert render.lookup(out, {}).embeds[0].description == "`nobody` isn't in any scan yet."
        assert render.lookup(out, {}, can_submit=True).embeds[0].description.endswith("Start one with `/sf-submit`.")

    def test_scan_summary(self):
        info = scan(1, visible_result_count=9, false_positive_count=1,
                    event_types=[{"type": "IP_ADDRESS", "description": "IP Address", "count": 3}])
        correlations = {"total": 7, "correlations": [{"risk": "HIGH", "title": "Exposed [creds](https://x)"}]}
        e = render.scan_summary(info, correlations, None)
        fields = {f["name"]: f["value"] for f in e.to_dict()["fields"]}
        assert e.title == "scan 1" and e.description == "`example.com` · Finished"
        assert fields["Results"] == "9 · 1 false positive"
        assert fields["Findings"] == "1 high" and fields["Took"] == "9 min"
        assert "Most common" not in fields  # the results follow in their own embed
        assert fields["Top findings"].startswith("**High** · Exposed \\[creds\\]\\(https\\:")
        assert fields["Top findings"].endswith("… and 6 more")
        assert e.footer.text == "Scan SCAN0001"

    def test_running_scan_summary_shows_when_it_started(self):
        e = render.scan_summary(scan(1, status="RUNNING", ended=None), None)
        fields = {f["name"]: f["value"] for f in e.to_dict()["fields"]}
        assert "Took" not in fields and fields["Started"].startswith("<t:")

    def test_scan_ended(self):
        e = render.scan_ended(scan(1, status="ERROR-FAILED"), None, "https://sf.example")
        assert e.title == "Scan failed" and e.url == "https://sf.example/scaninfo?id=SCAN0001"
        assert e.description == "**scan 1** · `example.com`"

    def test_result_list(self):
        out = {"total": 30, "returned": 2, "has_more": True, "event_type": "IP_ADDRESS",
               "results": [{"value": "1.2.3.4", "count": 3}, {"value": "5.6.7.8", "count": 1}]}
        message = render.result_list(out, scan(1), "IP Address")
        e = message.embeds[0]
        assert e.title == "IP Address"
        assert e.description == "**scan 1** · `SCAN0001` · 30 distinct values\n\n`1.2.3.4` ×3\n`5.6.7.8`\n… and 28 more"
        assert e.footer.text == "2 of them are in the attached file; the web UI has the rest."
        assert message.attachment[0] == "spiderfoot-SCAN0001-IP_ADDRESS.txt"
        empty = render.result_list({"results": []}, scan(1), "IP Address")
        assert empty.embeds[0].description.endswith("No results of this type.") and empty.attachment is None

    def test_one_count_of_what_is_not_shown_when_rows_are_dropped_to_fit(self):
        rows = [{"value": f"https://example.com/{i}/" + "p" * 140, "count": 1} for i in range(30)]
        message = render.result_list({"results": rows, "total": 40, "returned": 30, "has_more": True}, scan(1), "URL")
        e = message.embeds[0]
        shown = e.description.count("`https://example.com/")
        assert shown < 30
        assert e.description.endswith(f"\n… and {40 - shown} more")
        assert text_of(message).count("https://example.com/") == 30

    def test_scan_list_counts_scans_beyond_the_page(self):
        e = render.scan_list({"scans": [scan(1)], "total": 12, "returned": 1, "has_more": True})
        assert e.description.endswith("\n… and 11 more")

    def test_stopping(self):
        assert render.stopping({"scan_id": "ABCD1234"}).startswith("Stopping scan `ABCD1234`.")

    def test_every_message_fits_with_huge_and_hostile_values(self):
        many_scans = [scan(i, name=self.HUGE, target=self.HUGE) for i in range(200)]
        hits = [{"scan_id": f"S{i}", "scan_name": self.HUGE, "type": "RAW_RIR_DATA", "value": self.HUGE,
                 "seen": None} for i in range(500)]
        types = {f"T{i}": {"description": self.HUGE, "category": "ENTITY", "raw": False} for i in range(300)}
        rows = [{"type": f"T{i % 300}", "value": f"{i} {self.HUGE[:2000]}", "count": i} for i in range(3000)]
        findings = [{"risk": "HIGH", "title": self.HUGE} for _ in range(200)]
        big = scan(1, name=self.HUGE, target=self.HUGE)
        correlations = {"total": 999, "correlations": findings}
        items = [{"target": f"{i}{self.HUGE[:200]}", "type": "USERNAME", "state": "started", "scan_id": f"S{i}",
                  "error": self.HUGE} for i in range(50)]
        reports = {f"S{i}": {"scan": scan(i, name=self.HUGE), "rows": rows[i::50], "total": 10 ** 6} for i in range(50)}
        failed = [dict(i, state="failed") for i in items]
        messages = [
            render.Message(embeds=[render.scan_list({"scans": many_scans, "total": 5000, "returned": 200,
                                                     "has_more": True})]),
            render.lookup({"value": self.HUGE, "results": hits, "total": 10 ** 9, "returned": 500, "has_more": True},
                          {"RAW_RIR_DATA": self.HUGE}),
            render.scan_report(big, correlations, rows, 10 ** 6, types, "https://sf.example"),
            render.scan_report(big, correlations, rows, len(rows), types, ended=True),
            render.result_list({"results": [{"value": self.HUGE, "count": 9}] * 500, "total": 10 ** 6,
                                "returned": 500, "has_more": True}, big, self.HUGE),
            render.Message(embeds=[render.scan_started({"scan_id": "A1", "target": self.HUGE, "target_type": "USERNAME",
                                                        "name": self.HUGE}, "passive", None, self.HUGE)]),
            render.batch_queued("0A1B2C3D", {"use_case": "passive", "items": failed}, self.HUGE),
            render.batch_ended("0A1B2C3D", {"use_case": "all", "items": items}, reports, types),
            render.batch_ended("0A1B2C3D", {"use_case": "all", "items": failed}, {}, types),
        ]
        for message in messages:
            assert_message_fits(message)
            for e in message.embeds:
                # descriptions and field values render markdown and mentions (titles and footers do not)
                for text in filter(None, [e.description] + [f.value for f in e.fields]):
                    assert unescaped(text, "<@") is None, text[:200]  # in code spans or escaped, never a mention

    def test_choices_fit_and_keep_the_id(self):
        choice = render.scan_choice(scan(1, name="n" * 500))
        assert len(choice.name) <= render.CHOICE_LIMIT and choice.name.endswith(" · Finished · SCAN0001")
        assert choice.value == "SCAN0001"
        assert render.scan_choice(scan(2, name="", target="")).name == "(no name) · Finished · SCAN0002"
        typed = render.type_choice("EMAILADDR", "Email\nAddress " * 50, 12345)
        assert len(typed.name) <= render.CHOICE_LIMIT and typed.name.endswith(" · EMAILADDR · 12,345")
        assert "\n" not in typed.name


TYPES = {
    "EMAILADDR": {"description": "Email Address", "category": "ENTITY", "raw": False},
    "ACCOUNT_EXTERNAL_OWNED": {"description": "Account on External Site", "category": "ENTITY", "raw": False},
    "USERNAME": {"description": "Username", "category": "ENTITY", "raw": False},
    "GEOINFO": {"description": "Physical Location", "category": "DESCRIPTOR", "raw": False},
    "RAW_RIR_DATA": {"description": "Raw Data from RIRs/APIs", "category": "DATA", "raw": True},
}


def row(event_type, value, count=1, **extra):
    return dict({"type": event_type, "value": value, "count": count}, **extra)


class TestSections:

    def test_everything_shown_when_it_fits(self):
        fields, complete, dropped = render.fit_sections([render.Section("A", ["a1", "a2"]),
                                                         render.Section("B", ["b1"])], 1000)
        assert fields == [("A", "a1\na2"), ("B", "b1")] and complete and dropped == 0

    def test_each_section_gets_lines_in_turn(self):
        many = [f"line {i:03d}" for i in range(200)]
        fields, complete, _ = render.fit_sections([render.Section("A", many), render.Section("B", many[:3]),
                                                   render.Section("C", many)], 600)
        assert not complete
        values = dict(fields)
        assert values["B"] == "line 000\nline 001\nline 002"  # the small one is shown whole
        assert values["A"].count("line") == values["C"].count("line") > 10
        assert values["A"].endswith("more") and sum(len(n) + len(v) for n, v in fields) <= 600

    def test_counts_items_beyond_the_lines(self):
        fields, complete, _ = render.fit_sections([render.Section("A", ["a1"], total=5)], 1000)
        assert fields == [("A", "a1\n… and 4 more")] and not complete

    def test_sections_that_do_not_fit_are_left_out(self):
        sections = [render.Section(f"S{i}", ["x"]) for i in range(40)]
        fields, complete, dropped = render.fit_sections(sections, 10_000)
        assert len(fields) == 25 and not complete and dropped == 15
        assert render.fit_sections(sections, 10_000, max_fields=100) == ([(f"S{i}", "x") for i in range(40)], True, 0)
        fields, complete, dropped = render.fit_sections(sections, 30)
        assert fields == [("S0", "x")] and not complete and dropped == 39
        fields, complete, _ = render.fit_sections([render.Section("S0", ["y" * 50])], 30)
        assert fields == [("S0", "In the attached file")] and not complete

    def test_field_values_stay_within_discords_limit(self):
        fields, _, _ = render.fit_sections([render.Section("A", ["y" * 150] * 100)], 6000)
        assert len(fields[0][1]) <= render.FIELD_VALUE_LIMIT


class TestScanReport:

    def rows(self):
        return [
            row("USERNAME", "jdoe"),
            row("ACCOUNT_EXTERNAL_OWNED", "GitHub (Category: coding)\n<SFURL>https://github.com/jdoe</SFURL>", 2),
            row("EMAILADDR", "jdoe@example.com"),
            row("GEOINFO", "Istanbul, Türkiye"),
            row("RAW_RIR_DATA", "{" + "x" * 1998, truncated=True, length=12000),
        ]

    def test_values_by_type_and_all_of_them_in_a_file(self):
        message = render.scan_report(scan(1, target="jdoe", result_count=6), None, self.rows(), 5, TYPES,
                                     ended=True)
        head, results = message.embeds
        assert head.title == "Scan finished"
        fields = [(f.name, f.value) for f in results.fields]
        # things first, then facts about them; raw data only in the file
        assert fields == [("Account on External Site · 1", "`GitHub (Category: coding) https://github.com/jdoe` ×2"),
                          ("Email Address · 1", "`jdoe@example.com`"), ("Username · 1", "`jdoe`"),
                          ("Physical Location · 1", "`Istanbul, Türkiye`")]
        assert results.description == "5 distinct values; all of them are in the attached file."
        assert message.attachment[0] == "spiderfoot-SCAN0001.txt"
        text = text_of(message)
        assert text.startswith("SpiderFoot scan: scan 1\nTarget: jdoe\nStatus: Finished\n")
        assert "Account on External Site (1)\n  GitHub (Category: coding)\n      https://github.com/jdoe  ×2\n" in text
        assert "Username (1)\n  jdoe\n" in text
        assert text.index("Username (1)") < text.index("Physical Location") < text.index("Raw Data")
        assert "[cut at 1,999 of 12,000 characters]" in text

    def test_no_file_when_the_message_shows_everything(self):
        rows = [row("EMAILADDR", "a@example.com"), row("EMAILADDR", "b@example.com")]
        message = render.scan_report(scan(1), None, rows, 2, TYPES)
        assert message.attachment is None
        assert message.embeds[1].description == "2 distinct values."

    def test_a_scan_without_results(self):
        message = render.scan_report(scan(1, status="RUNNING"), None, [], 0, TYPES)
        assert len(message.embeds) == 1 and message.attachment is None

    def test_only_raw_data(self):
        message = render.scan_report(scan(1), None, [row("RAW_RIR_DATA", "{}")], 1, TYPES)
        assert len(message.embeds) == 1
        assert message.embeds[0].footer.text == "Scan SCAN0001 · 1 distinct value; it is in the attached file."

    def test_more_results_than_were_read(self):
        message = render.scan_report(scan(1), None, [row("EMAILADDR", "a@example.com")], 30_000, TYPES)
        assert message.embeds[1].description == ("30,000 distinct values; 1 of them is in the attached file; the web "
                                                 "UI has the rest.")
        # only part of the scan was read, so the types are not counted
        assert [f.name for f in message.embeds[1].fields] == ["Email Address"]
        assert "… 29,999 more not listed here; the web UI has them all." in text_of(message)

    def test_files_stop_at_the_size_limit(self, monkeypatch):
        monkeypatch.setattr(render, "FILE_LIMIT", 4000)
        rows = [row("EMAILADDR", f"user{i}@example.com") for i in range(1000)]
        message = render.scan_report(scan(1), None, rows, 1000, TYPES)
        data = message.attachment[1]
        assert len(data) <= 4000
        listed = data.decode().count("@example.com")
        assert 50 < listed < 1000
        assert data.decode().endswith(f"… {1000 - listed:,} more not listed here; the web UI has them all.\n")
        # the message says how many the file holds, not how many were read
        assert message.embeds[1].description == (f"1,000 distinct values; {listed} of them are in the attached file; "
                                                 "the web UI has the rest.")

    def test_files_show_control_characters(self):
        rows = [row("EMAILADDR", "evil\x1b[31m\x07@example.com\r\nnext\x85")]
        text = text_of(render.scan_report(scan(1), None, rows * 2, 3, TYPES))
        assert "  evil\\x1b[31m\\x07@example.com\n      next\\x85\n" in text
        assert "\x1b" not in text and "\x07" not in text and "\r" not in text

    def test_lookup_file(self):
        hits = [{"scan_id": "ABCD1234", "scan_name": "example.com", "type": "EMAILADDR", "value": "a@example.com",
                 "seen": "2026-11-30T10:00:00+00:00"}]
        message = render.lookup({"value": "example", "results": hits * 300, "total": 300}, {"EMAILADDR": "Email Address"})
        assert message.embeds[0].footer.text == "300 results; all of them are in the attached file."
        text = text_of(message)
        assert text.startswith("SpiderFoot lookup: example\nResults: 300, newest first\n\na@example.com\n"
                               "    Email Address · example.com (ABCD1234) · 2026-11-30 10:00 UTC\n")
        assert text.count("a@example.com") == 300


def batch_item(target, state="started", scan_id=None, **extra):
    return dict({"target": target, "type": "USERNAME", "state": state, "scan_id": scan_id, "error": None}, **extra)


class TestBatches:

    def test_queued(self):
        record = {"use_case": "passive", "items": [
            batch_item("alice", scan_id="S1"), batch_item("bob", "waiting"),
            {"target": "10.0.0.1", "type": "IP_ADDRESS", "state": "skipped", "error": "Refusing to scan 10.0.0.1"}]}
        message = render.batch_queued("0A1B2C3D", record, "I'll post here when they have all ended.")
        e = message.embeds[0]
        assert e.title == "Batch started"
        assert e.description == ("3 targets · Passive · 1 started · 1 waiting · 1 skipped\n\n"
                                 "`alice` · username · started, `S1`\n`bob` · username · waiting\n"
                                 "`10.0.0.1` · IPv4 address · skipped: Refusing to scan 10.0.0.1")
        assert e.footer.text == "Batch 0A1B2C3D · I'll post here when they have all ended."

    def test_ended(self):
        record = {"use_case": "passive", "items": [
            batch_item("alice", scan_id="S1"), batch_item("bob", scan_id="S2"), batch_item("carol", "cancelled")]}
        reports = {
            "S1": {"scan": scan(1, id="S1", target="alice", visible_result_count=3),
                   "rows": [row("USERNAME", "alice"), row("EMAILADDR", "alice@example.com"),
                            row("ACCOUNT_EXTERNAL_OWNED", "GitHub <SFURL>https://github.com/alice</SFURL>"),
                            row("RAW_RIR_DATA", '{"login": "alice"}')],
                   "total": 4},
            "S2": {"scan": scan(2, id="S2", target="bob", visible_result_count=0, correlations={}),
                   "rows": [], "total": 0},
        }
        message = render.batch_ended("0A1B2C3D", record, reports, TYPES)
        head, results = message.embeds
        assert head.title == "Batch stopped" and head.footer.text == "Batch 0A1B2C3D"
        assert head.description == ("3 targets · Passive\n\n**alice** · Finished · 3 results · 1 high · `S1`\n"
                                    "**bob** · Finished · 0 results · `S2`\n**carol** · Cancelled")
        assert [(f.name, f.value) for f in results.fields] == [
            ("alice · 3 values", "`GitHub https://github.com/alice`\n`alice@example.com`\n`alice`")]
        text = text_of(message)
        assert message.attachment[0] == "spiderfoot-batch-0A1B2C3D.txt"
        assert "== alice (username) · Finished · 4 distinct values · scan S1 ==\n\n  Account on External Site (1)" in text
        assert results.description == "4 distinct values; all of them are in the attached file."
        assert "== carol (username) · Cancelled ==" in text

    def test_no_file_when_the_message_shows_everything(self):
        record = {"use_case": "passive", "items": [batch_item("alice", scan_id="S1")]}
        reports = {"S1": {"scan": scan(1, id="S1", target="alice"),
                          "rows": [row("USERNAME", "alice"), row("EMAILADDR", "alice@example.com")], "total": 2}}
        message = render.batch_ended("0A1B2C3D", record, reports, TYPES)
        assert message.attachment is None and message.embeds[1].description == "2 distinct values."
        assert message.embeds[1].fields[0].value == "`alice@example.com`\n`alice`"

    def test_ended_without_results(self):
        record = {"use_case": "passive", "items": [batch_item("x", "failed", error="SpiderFoot is down")]}
        message = render.batch_ended("0A1B2C3D", record, {}, TYPES)
        assert message.embeds[0].title == "Batch finished" and message.attachment is None
        assert message.embeds[0].description.endswith("**x** · Couldn't start: SpiderFoot is down")

    def test_choice(self):
        record = {"items": [batch_item("a" * 90), batch_item("b", "waiting"), batch_item("c", "waiting"),
                            batch_item("d", "waiting")]}
        choice = render.batch_choice("0A1B2C3D", record)
        assert choice.value == "batch:0A1B2C3D"
        assert len(choice.name) <= render.CHOICE_LIMIT and choice.name.endswith(" · 3 waiting · 0A1B2C3D")
        assert choice.name.startswith("Batch: aaaa")


class TestNothingLost:
    """Whatever the message cannot show whole is in the attached file, and the message says so truthfully."""

    def test_values_cut_inline_come_in_a_file(self):
        url = "https://example.com/" + "p" * 200
        message = render.scan_report(scan(1), None, [row("EMAILADDR", "a@example.com"), row("EMAILADDR", url)], 2,
                                     TYPES)
        assert message.attachment is not None and url in text_of(message)
        hits = [{"scan_id": "S1", "type": "EMAILADDR", "value": url, "seen": None}]
        assert render.lookup({"value": "example", "results": hits, "total": 1}, {}).attachment is not None
        out = {"results": [row("EMAILADDR", url)], "total": 1, "event_type": "EMAILADDR"}
        assert render.result_list(out, scan(1), "Email Address").attachment is not None

    def test_multi_line_values_come_in_a_file(self):
        key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF\n-----END PGP PUBLIC KEY BLOCK-----"
        message = render.scan_report(scan(1), None, [row("EMAILADDR", key)], 1, TYPES)
        assert "mQENBF\n" in text_of(message)

    def test_account_links_are_no_reason_for_a_file(self):
        rows = [row("ACCOUNT_EXTERNAL_OWNED", "GitHub (Category: coding)\n<SFURL>https://github.com/jdoe</SFURL>")]
        assert render.scan_report(scan(1), None, rows, 1, TYPES).attachment is None

    def test_values_that_equal_the_target_are_shown(self):
        rows = [row("EMAILADDR", "example.com"), row("USERNAME", "example.com")]
        message = render.scan_report(scan(1, target="example.com"), None, rows, 2, TYPES)
        assert [f.name for f in message.embeds[1].fields] == ["Email Address · 1", "Username · 1"]
        assert message.attachment is None

    def test_types_beyond_one_embed_go_in_more_embeds(self):
        types = {f"T{i:02d}": {"description": f"Type {i:02d}", "category": "ENTITY"} for i in range(40)}
        rows = [row(f"T{i:02d}", f"v{i}") for i in range(40)]
        message = render.scan_report(scan(1), None, rows, 40, types)
        assert len(message.embeds) == 3
        assert [len(e.fields) for e in message.embeds[1:]] == [25, 15]
        assert message.embeds[2].title is None and message.attachment is None
        assert_message_fits(message)

    def test_types_that_get_no_field_are_counted(self):
        types = {f"T{i:03d}": {"description": f"Type {i:03d} " + "d" * 80, "category": "ENTITY"} for i in range(200)}
        rows = [row(f"T{i:03d}", f"v{i}") for i in range(200)]
        message = render.scan_report(scan(1), None, rows, 200, types)
        results = message.embeds[1]
        shown = sum(len(e.fields) for e in message.embeds[1:])
        assert results.description.endswith(f" {200 - shown} more types are only in the file.")
        assert message.attachment is not None
        assert_message_fits(message)

    def test_each_batch_target_gets_its_share_of_the_file(self, monkeypatch):
        monkeypatch.setattr(render, "FILE_LIMIT", 20_000)
        items = [batch_item(t, scan_id=f"S{n}") for n, t in enumerate(["big", "small"])]
        reports = {"S0": {"scan": scan(0, id="S0"), "rows": [row("RAW_RIR_DATA", "x" * 1500 + str(i)) for i in range(50)],
                          "total": 50},
                   "S1": {"scan": scan(1, id="S1"), "rows": [row("EMAILADDR", "a@example.com")], "total": 1}}
        message = render.batch_ended("0A1B2C3D", {"use_case": "passive", "items": items}, reports, TYPES)
        text = text_of(message)
        assert len(message.attachment[1]) <= 20_000
        assert "== small (username)" in text and "  a@example.com" in text
        written = text.count("x" * 1500) + 1
        assert f"… {51 - written} more not listed here" in text
        assert message.embeds[1].description.startswith(f"51 distinct values; {written} of them are in the attached file")

    def test_a_long_batch_comes_with_every_outcome_in_a_file(self):
        items = [batch_item(f"user{i:02d}", "failed", error="SpiderFoot is down; " + "e" * 150) for i in range(50)]
        message = render.batch_ended("0A1B2C3D", {"use_case": "passive", "items": items}, {}, TYPES)
        assert message.embeds[0].description.endswith(" more in the attached file")
        assert text_of(message).count("Couldn't start: SpiderFoot is down") == 50
        queued = render.batch_queued("0A1B2C3D", {"use_case": "passive", "items": items})
        assert queued.attachment is not None and text_of(queued).count("== user") == 50
