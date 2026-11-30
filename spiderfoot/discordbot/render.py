# -*- coding: utf-8 -*-
"""Discord messages built from the MCP tools' structured answers.

Values come from scanned websites and third-party sources, so they are
untrusted text. They go into inline code spans, where Discord renders no
markdown, links, mentions or timestamps. Names and titles shown as text are
escaped, and every message is also sent with mentions disabled. Each embed stays
inside Discord's limits, however long or numerous the values are.
"""

import datetime
import re
import typing

import discord
from discord import app_commands

ACCENT = 0xFB3F5F

# Discord's limits (characters), https://discord.com/developers/docs/resources/message#embed-object-embed-limits
TITLE_LIMIT = 256
DESCRIPTION_LIMIT = 4096
FIELD_VALUE_LIMIT = 1024
FOOTER_LIMIT = 2048
TOTAL_LIMIT = 6000
CHOICE_LIMIT = 100

STATUS_LABELS = {
    "CREATED": "Starting",
    "INITIALIZING": "Starting",
    "STARTING": "Starting",
    "STARTED": "Starting",
    "RUNNING": "Running",
    "ABORT-REQUESTED": "Stopping",
    "ABORTING": "Stopping",
    "ABORTED": "Stopped",
    "FINISHED": "Finished",
    "ERROR-FAILED": "Failed",
}
USE_CASE_LABELS = {"passive": "Passive", "footprint": "Footprint", "investigate": "Investigate", "all": "All modules"}
TARGET_TYPE_LABELS = {
    "INTERNET_NAME": "domain or host name",
    "IP_ADDRESS": "IPv4 address",
    "IPV6_ADDRESS": "IPv6 address",
    "NETBLOCK_OWNER": "netblock",
    "NETBLOCKV6_OWNER": "IPv6 netblock",
    "BGP_AS_OWNER": "AS number",
    "EMAILADDR": "e-mail address",
    "PHONE_NUMBER": "phone number",
    "HUMAN_NAME": "person's name",
    "USERNAME": "username",
    "BITCOIN_ADDRESS": "Bitcoin address",
}
RISK_ORDER = ("HIGH", "MEDIUM", "LOW", "INFO")

_LINE_BREAKS = re.compile(r"\r\n|[\r\n\u0085  ]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Markdown, links (: [ ] ( )), mentions, emoji and timestamps (< @), headings, lists and quotes (# - >).
# Backticks are replaced rather than escaped, so no text can open or close a code span.
_MARKDOWN = re.compile(r"([\\*_~|>#\-\[\]()<@:])")


def clip(text: str, limit: int) -> str:
    """``text`` cut to ``limit`` characters, ending in an ellipsis when cut."""
    return text if len(text) <= limit else text[:max(limit - 1, 0)] + "…"


def _flat(value: typing.Any) -> str:
    text = "" if value is None else str(value)
    return _CONTROL.sub(" ", _LINE_BREAKS.sub(" ↵ ", text))


def code(value: typing.Any, limit: int = 100) -> str:
    """An untrusted value as inline code: on one line, without backticks, at most ``limit`` characters."""
    text = clip(_flat(value).replace("`", "ˋ"), limit)
    if not text.strip():
        return "*(empty)*"
    return f"`{text}`"


def label(value: typing.Any, limit: int = 100) -> str:
    """Untrusted text (a scan name, a finding) as plain text: on one line, markdown escaped."""
    return _MARKDOWN.sub(r"\\\1", clip(_flat(value).replace("`", "ˋ").strip(), limit))


def plain(value: typing.Any, limit: int) -> str:
    """Untrusted text for places that render no markdown (choice names, footers)."""
    return clip(" ".join(_flat(value).split()), limit)


def plural(n: typing.Optional[int], word: str, many: typing.Optional[str] = None) -> str:
    n = n or 0
    return f"{n:,} {word if n == 1 else (many or word + 's')}"


def when(iso: typing.Optional[str], style: str = "R") -> str:
    """A Discord timestamp, shown in each reader's own time zone."""
    if not iso:
        return "–"
    try:
        stamp = datetime.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return "–"
    if stamp.tzinfo is None:
        stamp = stamp.astimezone()
    return f"<t:{int(stamp.timestamp())}:{style}>"


def duration(seconds: typing.Optional[int]) -> str:
    if seconds is None or seconds < 0:
        return "–"
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    return f"{hours // 24} d {hours % 24} h"


def status_label(status: typing.Optional[str]) -> str:
    return STATUS_LABELS.get(status or "", plain(status or "Unknown", 40).capitalize())


def findings(by_risk: typing.Optional[dict]) -> str:
    """Correlation counts by risk, such as "2 high · 1 medium", or "None"."""
    parts = [f"{(by_risk or {}).get(level)} {level.lower()}" for level in RISK_ORDER if (by_risk or {}).get(level)]
    return " · ".join(parts) or "None"


def joined(lines: typing.Sequence[str], limit: int, more: typing.Callable[[int], str], hidden: int = 0) -> str:
    """``lines`` joined by line breaks, as many as fit in ``limit``, then ``more(n)`` for the n left out
    (``hidden`` counts items that were never in ``lines``)."""
    out: typing.List[str] = []
    size = 0
    for i, line in enumerate(lines):
        left_after = len(lines) - i - 1 + hidden
        cost = len(line) + (1 if out else 0)
        # this line, plus room for the "more" line that would follow it
        if size + cost + (len(more(left_after)) + 1 if left_after else 0) > limit:
            out.append(more(len(lines) - i + hidden))
            break
        out.append(line)
        size += cost
    else:
        if hidden:
            out.append(more(hidden))
    return "\n".join(out)


def _more(n: int) -> str:
    return f"… and {n:,} more"


def scan_url(link_base: typing.Optional[str], scan_id: str) -> typing.Optional[str]:
    """The web UI's page for a scan, when the operator gave a public address for it."""
    return f"{link_base}/scaninfo?id={scan_id}" if link_base else None


def embed(title: typing.Optional[str] = None, description: typing.Optional[str] = None,
          url: typing.Optional[str] = None) -> discord.Embed:
    return discord.Embed(title=clip(title, TITLE_LIMIT) if title else None, description=description, url=url,
                         colour=ACCENT)


def _footer(e: discord.Embed, text: typing.Optional[str]) -> discord.Embed:
    if text:
        e.set_footer(text=clip(text, FOOTER_LIMIT))
    return e


def _hidden(out: dict, rows: typing.Sized) -> int:
    """Items of a page envelope's total that are not among ``rows``."""
    return max(int(out.get("total") or 0) - len(rows), 0)


# ---------------------------------------------------------------- replies

def scan_started(out: dict, use_case: str, link_base: typing.Optional[str] = None,
                 notice: typing.Optional[str] = None) -> discord.Embed:
    """Answer to /sf-submit: start_scan's result."""
    target_type = TARGET_TYPE_LABELS.get(out.get("target_type") or "", plain(out.get("target_type") or "", 40))
    e = embed("Scan started", f"{code(out.get('target'), 300)} · {target_type}",
              url=scan_url(link_base, out["scan_id"]))
    e.add_field(name="Scan", value=f"`{out['scan_id']}`")
    modules = out.get("modules")
    selection = USE_CASE_LABELS.get(use_case, plain(use_case, 40))
    e.add_field(name="Modules", value=f"{selection} · {plural(modules, 'module')}" if modules else selection)
    if out.get("name") and out.get("name") != out.get("target"):
        e.add_field(name="Name", value=label(out["name"], 100))
    return _footer(e, notice)


def scan_list(out: dict, filtered: bool = False) -> discord.Embed:
    """Answer to /sf-scans: list_scans' result."""
    scans = out.get("scans") or []
    if not scans:
        return embed("Scans", "No scans match." if filtered else "No scans yet.")
    lines = []
    for s in scans:
        title = label(s.get("name") or s.get("target"), 80)
        line = f"**{title}** · `{s['id']}`\n{status_label(s.get('status'))} · {plural(s.get('result_count'), 'result')}"
        risky = (s.get("correlations") or {}).get("HIGH")
        if risky:
            line += f" · {risky:,} high-risk"
        line += f" · {when(s.get('created'))}"
        lines.append(line)
    return embed("Scans", joined(lines, DESCRIPTION_LIMIT - 200, _more, _hidden(out, scans)))


def lookup(out: dict, type_labels: typing.Mapping[str, str], can_submit: bool = False) -> discord.Embed:
    """Answer to /sf-lookup: search_results' result."""
    query = out.get("value") or ""
    hits = out.get("results") or []
    if not hits:
        text = f"{code(query, 200)} isn't in any scan yet."
        if can_submit:
            text += " Start one with `/sf-submit`."
        return embed("Lookup", text)
    head = f"{code(query, 200)} · {plural(out.get('total'), 'result')}"
    lines = []
    for h in hits:
        kind = label(type_labels.get(h.get("type") or "") or h.get("type"), 60)
        scan = label(h.get("scan_name") or h.get("scan_id"), 60)
        lines.append(f"{code(h.get('value'), 120)} · {kind}\n{scan} · `{h.get('scan_id')}` · {when(h.get('seen'))}")
    return embed("Lookup", head + "\n\n" + joined(lines, DESCRIPTION_LIMIT - len(head) - 200, _more,
                                                  _hidden(out, hits)))


def _risk_line(c: dict) -> str:
    risk = str(c.get("risk") or "").capitalize() or "Unknown"
    return f"**{label(risk, 10)}** · {label(c.get('title'), 160)}"


def _scan_fields(e: discord.Embed, scan: dict, correlations: typing.Optional[dict]) -> None:
    visible = scan.get("visible_result_count")
    results = f"{visible if visible is not None else scan.get('result_count') or 0:,}"
    if scan.get("false_positive_count"):
        results += f" · {plural(scan['false_positive_count'], 'false positive')}"
    e.add_field(name="Results", value=results)
    e.add_field(name="Findings", value=findings(scan.get("correlations")))
    if scan.get("ended"):
        e.add_field(name="Took", value=duration(scan.get("duration_seconds")))
    elif scan.get("started"):
        e.add_field(name="Started", value=when(scan.get("started")))
    types = scan.get("event_types") or []
    if types:
        lines = [f"{label(t.get('description') or t.get('type'), 60)} · {t.get('count') or 0:,}" for t in types]
        e.add_field(name="Most common", value=joined(lines, FIELD_VALUE_LIMIT, _more), inline=False)
    items = (correlations or {}).get("correlations") or []
    if items:
        text = joined([_risk_line(c) for c in items], FIELD_VALUE_LIMIT, _more, _hidden(correlations or {}, items))
        e.add_field(name="Top findings", value=text, inline=False)


def scan_summary(scan: dict, correlations: typing.Optional[dict], link_base: typing.Optional[str] = None) -> discord.Embed:
    """Answer to /sf-scan: get_scan's and get_correlations' results."""
    e = embed(plain(scan.get("name") or scan.get("target") or scan["id"], 200),
              f"{code(scan.get('target'), 300)} · {status_label(scan.get('status'))}",
              url=scan_url(link_base, scan["id"]))
    _scan_fields(e, scan, correlations)
    return _footer(e, f"Scan {scan['id']}")


def scan_ended(scan: dict, correlations: typing.Optional[dict], link_base: typing.Optional[str] = None) -> discord.Embed:
    """The message sent when a scan started from Discord has ended."""
    e = embed(f"Scan {status_label(scan.get('status')).lower()}",
              f"**{label(scan.get('name') or scan.get('target'), 200)}** · {code(scan.get('target'), 300)}",
              url=scan_url(link_base, scan["id"]))
    _scan_fields(e, scan, correlations)
    return _footer(e, f"Scan {scan['id']}")


def result_list(out: dict, scan: dict, type_label: str) -> discord.Embed:
    """Answer to /sf-results: get_scan_results' distinct values of one type."""
    head = f"**{label(scan.get('name') or scan.get('target'), 120)}** · `{scan['id']}`"
    rows = out.get("results") or []
    if not rows:
        return embed(plain(type_label, 200), f"{head}\nNo results of this type.")
    head += f" · {plural(out.get('total'), 'distinct value')}"
    lines = [code(r.get("value"), 150) + (f" ×{r['count']:,}" if (r.get("count") or 0) > 1 else "") for r in rows]
    return embed(plain(type_label, 200),
                 head + "\n\n" + joined(lines, DESCRIPTION_LIMIT - len(head) - 200, _more, _hidden(out, rows)))


def stopping(out: dict) -> str:
    """Answer to /sf-stop: stop_scan's result."""
    return (f"Stopping scan `{out['scan_id']}`. It ends as stopped once its modules finish their current work; "
            "the results so far are kept.")


def scan_choice(scan: dict) -> app_commands.Choice:
    """An autocomplete choice for a scan: its name and status, with the ID as the value."""
    suffix = f" · {status_label(scan.get('status'))} · {scan['id']}"
    name = plain(scan.get("name") or scan.get("target") or "", CHOICE_LIMIT - len(suffix)) or "(no name)"
    return app_commands.Choice(name=clip(name + suffix, CHOICE_LIMIT), value=scan["id"])


def type_choice(event_type: str, description: typing.Optional[str], count: typing.Optional[int] = None) -> app_commands.Choice:
    suffix = f" · {event_type}" + (f" · {count:,}" if count else "")
    name = plain(description or event_type, CHOICE_LIMIT - len(suffix))
    return app_commands.Choice(name=clip(name + suffix, CHOICE_LIMIT), value=event_type)
