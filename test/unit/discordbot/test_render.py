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
        e = render.lookup(out, {"EMAILADDR": "Email Address"})
        assert e.description.startswith("`admin@example.com` · 40 results\n\n`admin@example.com` · Email Address\n")
        assert "example · `ABCD1234` · <t:" in e.description
        assert e.description.endswith("\n… and 39 more")
        assert e.footer.text is None

    def test_lookup_without_hits(self):
        out = {"value": "nobody", "results": [], "total": 0}
        assert render.lookup(out, {}).description == "`nobody` isn't in any scan yet."
        assert render.lookup(out, {}, can_submit=True).description.endswith("Start one with `/sf-submit`.")

    def test_scan_summary(self):
        info = scan(1, visible_result_count=9, false_positive_count=1,
                    event_types=[{"type": "IP_ADDRESS", "description": "IP Address", "count": 3}])
        correlations = {"total": 7, "correlations": [{"risk": "HIGH", "title": "Exposed [creds](https://x)"}]}
        e = render.scan_summary(info, correlations, None)
        fields = {f["name"]: f["value"] for f in e.to_dict()["fields"]}
        assert e.title == "scan 1" and e.description == "`example.com` · Finished"
        assert fields["Results"] == "9 · 1 false positive"
        assert fields["Findings"] == "1 high" and fields["Took"] == "9 min"
        assert fields["Most common"] == "IP Address · 3"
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
        e = render.result_list(out, scan(1), "IP Address")
        assert e.title == "IP Address"
        assert e.description == "**scan 1** · `SCAN0001` · 30 distinct values\n\n`1.2.3.4` ×3\n`5.6.7.8`\n… and 28 more"
        assert render.result_list({"results": []}, scan(1), "IP Address").description.endswith("No results of this type.")

    def test_one_count_of_what_is_not_shown_when_rows_are_dropped_to_fit(self):
        rows = [{"value": f"https://example.com/{i}/" + "p" * 140, "count": 1} for i in range(30)]
        e = render.result_list({"results": rows, "total": 40, "returned": 30, "has_more": True}, scan(1), "URL")
        shown = e.description.count("`https://example.com/")
        assert shown < 30
        assert e.description.endswith(f"\n… and {40 - shown} more")
        assert e.footer.text is None

    def test_scan_list_counts_scans_beyond_the_page(self):
        e = render.scan_list({"scans": [scan(1)], "total": 12, "returned": 1, "has_more": True})
        assert e.description.endswith("\n… and 11 more")

    def test_stopping(self):
        assert render.stopping({"scan_id": "ABCD1234"}).startswith("Stopping scan `ABCD1234`.")

    def test_every_embed_fits_with_huge_and_hostile_values(self):
        many_scans = [scan(i, name=self.HUGE, target=self.HUGE) for i in range(200)]
        hits = [{"scan_id": f"S{i}", "scan_name": self.HUGE, "type": "RAW_RIR_DATA", "value": self.HUGE,
                 "seen": None} for i in range(500)]
        types = [{"type": f"T{i}", "description": self.HUGE, "count": i} for i in range(300)]
        findings = [{"risk": "HIGH", "title": self.HUGE} for _ in range(200)]
        big = scan(1, name=self.HUGE, target=self.HUGE, event_types=types)
        embeds = [
            render.scan_list({"scans": many_scans, "total": 5000, "returned": 200, "has_more": True}),
            render.lookup({"value": self.HUGE, "results": hits, "total": 10 ** 9, "returned": 500, "has_more": True},
                          {"RAW_RIR_DATA": self.HUGE}),
            render.scan_summary(big, {"total": 999, "correlations": findings}, "https://sf.example"),
            render.scan_ended(big, {"total": 999, "correlations": findings}),
            render.result_list({"results": [{"value": self.HUGE, "count": 9}] * 500, "total": 10 ** 6,
                                "returned": 500, "has_more": True}, big, self.HUGE),
            render.scan_started({"scan_id": "A1", "target": self.HUGE, "target_type": "USERNAME", "name": self.HUGE},
                                "passive", None, self.HUGE),
        ]
        for e in embeds:
            assert_fits(e)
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
