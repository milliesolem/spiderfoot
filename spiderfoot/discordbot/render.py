# -*- coding: utf-8 -*-
"""Discord messages built from the MCP tools' structured answers.

Values come from scanned websites and third-party sources, so they are
untrusted text. They go into inline code spans, where Discord renders no
markdown, links, mentions or timestamps. Names and titles shown as text are
escaped, and every message is also sent with mentions disabled. Each embed stays
inside Discord's limits, however long or numerous the values are.
"""

import dataclasses
import datetime
import io
import re
import typing

import discord
from discord import app_commands

from spiderfoot.cryptocurrency import COINS

ACCENT = 0xFB3F5F

# Discord's limits (characters), https://discord.com/developers/docs/resources/message#embed-object-embed-limits
TITLE_LIMIT = 256
DESCRIPTION_LIMIT = 4096
FIELD_VALUE_LIMIT = 1024
FOOTER_LIMIT = 2048
FIELD_NAME_LIMIT = 256
FIELDS_LIMIT = 25
TOTAL_LIMIT = 6000
CHOICE_LIMIT = 100
FOOTER_SEPARATOR = " · "
EMBEDS_LIMIT = 10
# Characters of a value shown inline; the attached file has the rest.
VALUE_LIMIT = 150
LOOKUP_VALUE_LIMIT = 120
# Result files stay well under the 10 MiB Discord accepts from bots in any server.
FILE_LIMIT = 8_000_000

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
    **{event_type: coin.label for event_type, coin in COINS.items()},
}
RISK_ORDER = ("HIGH", "MEDIUM", "LOW", "INFO")
# Things (hosts, e-mails, accounts) first, then their parts, then facts about them.
CATEGORY_ORDER = {"ENTITY": 0, "SUBENTITY": 1, "DESCRIPTOR": 2, "DATA": 3, "INTERNAL": 4}

_LINE_BREAKS = re.compile(r"\r\n|[\r\n\u0085  ]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Markdown, links (: [ ] ( )), mentions, emoji and timestamps (< @), headings, lists and quotes (# - >).
# Backticks are replaced rather than escaped, so no text can open or close a code span.
_MARKDOWN = re.compile(r"([\\*_~|>#\-\[\]()<@:])")
_SFURL = re.compile(r"<SFURL>(.*?)</SFURL>", re.S)
_BREAKS = re.compile(r"\s*(?:\r\n|[\r\n])\s*")
# The line break SpiderFoot puts between an account's name and its <SFURL> link
_LINK_BREAK = re.compile(r"\s*(?:\r\n|[\r\n])\s*(?=<SFURL>)")
# C0 and C1 control characters except tab and line feed: terminal escapes in a downloaded file stay inert.
_FILE_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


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


def fit_lines(lines: typing.Sequence[str], limit: int, more: typing.Callable[[int], str],
              hidden: int = 0) -> typing.Tuple[str, int]:
    """``lines`` joined by line breaks, as many as fit in ``limit``, then ``more(n)`` for the n left out
    (``hidden`` counts items that were never in ``lines``); and how many lines were kept."""
    out: typing.List[str] = []
    size = 0
    for i, line in enumerate(lines):
        left_after = len(lines) - i - 1 + hidden
        cost = len(line) + (1 if out else 0)
        # this line, plus room for the "more" line that would follow it
        if size + cost + (len(more(left_after)) + 1 if left_after else 0) > limit:
            kept = len(out)
            out.append(more(len(lines) - i + hidden))
            return "\n".join(out), kept
        out.append(line)
        size += cost
    kept = len(out)
    if hidden:
        out.append(more(hidden))
    return "\n".join(out), kept


def joined(lines: typing.Sequence[str], limit: int, more: typing.Callable[[int], str], hidden: int = 0) -> str:
    """``lines`` joined by line breaks, as many as fit in ``limit``, then ``more(n)`` for the n left out."""
    return fit_lines(lines, limit, more, hidden)[0]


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


# ---------------------------------------------------------------- messages

@dataclasses.dataclass
class Message:
    """One Discord message: text, embeds and an optional text file.

    ``attachment`` holds the file's name and bytes, and ``kwargs()`` makes a new
    file object each time, so a message can be sent again (for example by
    direct message after a channel refused it).
    """

    content: typing.Optional[str] = None
    embeds: typing.List[discord.Embed] = dataclasses.field(default_factory=list)
    attachment: typing.Optional[typing.Tuple[str, bytes]] = None

    def kwargs(self, attach: bool = True) -> dict:
        out: dict = {}
        if self.content is not None:
            out["content"] = self.content
        if self.embeds:
            out["embeds"] = self.embeds
        if attach and self.attachment:
            out["file"] = discord.File(io.BytesIO(self.attachment[1]), filename=self.attachment[0])
        return out


def readable(value: typing.Any) -> str:
    """A result value without SpiderFoot's <SFURL> markup around links."""
    return _SFURL.sub(r"\1", "" if value is None else str(value))


def type_key(types: typing.Mapping[str, dict]) -> typing.Callable[[str], tuple]:
    """Sort key for event types: things (hosts, e-mails, accounts) first, facts about them next, raw data last."""
    def key(event_type: str) -> tuple:
        info = types.get(event_type) or {}
        return (bool(info.get("raw")), CATEGORY_ORDER.get(info.get("category"), len(CATEGORY_ORDER)),
                str(info.get("description") or event_type).casefold(), event_type)
    return key


def by_type(rows: typing.Iterable[dict], types: typing.Mapping[str, dict]) -> typing.List[typing.Tuple[str, list]]:
    """Distinct values grouped by event type, in type_key() order; values keep their order (most frequent first)."""
    groups: typing.Dict[str, list] = {}
    for row in rows:
        groups.setdefault(str(row.get("type") or ""), []).append(row)
    key = type_key(types)
    return sorted(groups.items(), key=lambda group: key(group[0]))


def value_line(row: dict, limit: int = VALUE_LIMIT) -> str:
    """A value on one line, as inline code; a value's own line breaks become spaces (the file keeps them)."""
    count = row.get("count") or 0
    return code(_BREAKS.sub(" ", readable(row.get("value"))), limit) + (f" ×{count:,}" if count > 1 else "")


def whole(row: dict, limit: int = VALUE_LIMIT) -> bool:
    """Whether value_line() shows all of a value: it was not cut, here or by the tool, and has one line.

    The line break SpiderFoot puts before a <SFURL> link (an account's name, then its address) is no loss.
    """
    text = readable(_LINK_BREAK.sub(" ", "" if row.get("value") is None else str(row["value"])))
    return not row.get("truncated") and not _BREAKS.search(text) and len(_flat(text)) <= limit


@dataclasses.dataclass
class Section:
    """A titled list of lines for one embed field; ``total`` counts items beyond ``lines`` too."""

    name: str
    lines: typing.List[str]
    total: int = 0


def _rest(left: int, shown: int) -> str:
    return _more(left) if shown else "In the attached file"


def fit_sections(sections: typing.Sequence[Section], room: int, max_fields: int = FIELDS_LIMIT
                 ) -> typing.Tuple[typing.List[typing.Tuple[str, str]], bool, int]:
    """Embed fields for ``sections`` within ``room`` characters (names and values together).

    When not everything fits, each section gets lines in turn, so every section
    with a field shows some, and the rest of each is counted. Returns the
    (name, value) pairs, whether nothing was left out, and how many sections got
    no field at all (they come last).
    """
    names: typing.List[str] = []
    lines: typing.List[typing.List[str]] = []
    totals: typing.List[int] = []
    used = 0
    sections = [s for s in sections if max(s.total, len(s.lines))]
    for s in sections:
        total = max(s.total, len(s.lines))
        name = clip(s.name, FIELD_NAME_LIMIT)
        cost = len(name) + len(_rest(total, 0))
        if len(names) >= max_fields or used + cost > room:
            break
        names.append(name)
        lines.append(s.lines)
        totals.append(total)
        used += cost
    dropped = len(sections) - len(names)

    shown = [0] * len(names)
    text = [0] * len(names)  # characters of the lines shown, with their line breaks
    size = [len(_rest(t, 0)) for t in totals]

    def value_size(i: int, kept: int, chars: int) -> int:
        left = totals[i] - kept
        return chars + ((len(_rest(left, kept)) + (1 if kept else 0)) if left else 0)

    progress = True
    while progress:
        progress = False
        for i in range(len(names)):
            kept = shown[i]
            if kept >= len(lines[i]):
                continue
            chars = text[i] + len(lines[i][kept]) + (1 if kept else 0)
            new = value_size(i, kept + 1, chars)
            if new > FIELD_VALUE_LIMIT or used - size[i] + new > room:
                continue
            used += new - size[i]
            shown[i], text[i], size[i] = kept + 1, chars, new
            progress = True

    fields = []
    complete = not dropped
    for i, name in enumerate(names):
        parts = lines[i][:shown[i]]
        if totals[i] > shown[i]:
            parts = parts + [_rest(totals[i] - shown[i], shown[i])]
            complete = False
        fields.append((name, "\n".join(parts)))
    return fields, complete, dropped


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _file_note(written: int, total: int, rest: str = "the web UI has the rest") -> str:
    """What the attached file holds, as a clause: "all of them are in the attached file"."""
    if written < total:
        return f"{plural(written, 'of them is', 'of them are')} in the attached file; {rest}"
    return "all of them are in the attached file" if total != 1 else "it is in the attached file"


def _compose(head: discord.Embed, sections: typing.Sequence[Section], total: int, note: str, footer: str,
             noun: str, left_out: bool) -> typing.Tuple[typing.List[discord.Embed], bool]:
    """``head``, then results embeds with ``sections`` as fields, all within the message's limits.

    Returns the embeds and whether a file must go with them: when ``left_out``
    (something is only in the file) or the fields could not show everything.
    ``note`` says what the file holds; it goes in the results' description, or
    with no results embed, in the head's footer after ``footer``.
    """
    base = f"{plural(total, 'distinct value')}."
    if not sections:
        if total:
            _footer(head, f"{footer}{FOOTER_SEPARATOR}{note}.")
        return [head], bool(total)
    room = TOTAL_LIMIT - len(head) - len("Results") - max(len(base), len(note) + 1) - 64
    fields, complete, dropped = fit_sections(sections, room, FIELDS_LIMIT * (EMBEDS_LIMIT - 1))
    attach = left_out or not complete
    description = f"{_sentence(note)}." if attach else base
    if dropped:
        description += f" {plural(dropped, f'more {noun} is', f'more {noun}s are')} only in the file."
    embeds = [head]
    for start in range(0, max(len(fields), 1), FIELDS_LIMIT):
        e = embed("Results", description) if start == 0 else embed()
        for name, value in fields[start:start + FIELDS_LIMIT]:
            e.add_field(name=name, value=value, inline=False)
        embeds.append(e)
    return embeds, attach


# ------------------------------------------------------------------- files

class _Text:
    """A text file that stops growing at ``limit`` bytes; ``add`` says whether the line went in."""

    def __init__(self, limit: typing.Optional[int] = None) -> None:
        self.parts: typing.List[str] = []
        self.size = 0
        limit = FILE_LIMIT if limit is None else limit
        # the end is kept for headings and closing notes, which are always written
        self.limit = limit - min(65536, limit // 8)

    def add(self, line: str = "", force: bool = False, until: typing.Optional[int] = None) -> bool:
        data = line + "\n"
        n = len(data.encode("utf-8"))
        if not force and self.size + n > min(self.limit, until if until is not None else self.limit):
            return False
        self.parts.append(data)
        self.size += n
        return True

    def data(self) -> bytes:
        return "".join(self.parts).encode("utf-8")


def _write_blocks(out: _Text, blocks: typing.Iterable[typing.List[str]], until: typing.Optional[int] = None) -> int:
    """Each block of lines, whole, while there is room; returns how many went in."""
    count = 0
    for count, lines in enumerate(blocks, 1):
        if not all(out.add(line, until=until) for line in lines):
            return count - 1
    return count


def _file_lines(value: typing.Any) -> typing.List[str]:
    """A value's lines for a text file: control characters (terminal escapes included) shown as \\xNN."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _FILE_CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text).split("\n")


def _file_line(value: typing.Any) -> str:
    return " ↵ ".join(_file_lines(value))


def utc(iso: typing.Optional[str]) -> str:
    """A timestamp for a file, in UTC."""
    try:
        stamp = datetime.datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return "–"
    if stamp.tzinfo is None:
        stamp = stamp.astimezone()
    return stamp.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _row_lines(row: dict, indent: str) -> typing.List[str]:
    parts = _file_lines(readable(row.get("value")))
    out = [indent + parts[0]] + [indent + "    " + p for p in parts[1:]]
    count = row.get("count") or 0
    if count > 1:
        out[-1] += f"  ×{count:,}"
    if row.get("truncated") and row.get("length"):
        out[-1] += f"  [cut at {len(str(row.get('value') or '')):,} of {row['length']:,} characters]"
    return out


def _write_rows(out: _Text, rows: typing.Sequence[dict], types: typing.Mapping[str, dict], indent: str = "",
                until: typing.Optional[int] = None) -> int:
    """Rows grouped by type, as in the web UI's Browse tab; returns how many went in."""
    written = 0
    for event_type, items in by_type(rows, types):
        description = (types.get(event_type) or {}).get("description") or event_type
        if not out.add(f"{indent}{description} ({len(items):,})", until=until):
            return written
        done = _write_blocks(out, (_row_lines(row, indent + "  ") for row in items), until)
        written += done
        if done < len(items):
            return written
        out.add()
    return written


def _scan_header(out: _Text, scan: dict, link_base: typing.Optional[str]) -> None:
    out.add(f"Target: {_file_line(scan.get('target'))}")
    out.add(f"Status: {status_label(scan.get('status'))}")
    if scan.get("started"):
        out.add(f"Started: {utc(scan.get('started'))}")
    if scan.get("ended"):
        out.add(f"Ended: {utc(scan.get('ended'))}")
    out.add(f"Scan ID: {scan['id']}")
    if link_base:
        out.add(f"Web UI: {scan_url(link_base, scan['id'])}")


def scan_file(scan: dict, rows: typing.Sequence[dict], total: int, types: typing.Mapping[str, dict],
              link_base: typing.Optional[str] = None) -> typing.Tuple[str, bytes, int]:
    """Every distinct value a scan found, grouped by type, as a text file; and how many went in."""
    out = _Text()
    out.add(f"SpiderFoot scan: {_file_line(scan.get('name') or scan.get('target'))}")
    _scan_header(out, scan, link_base)
    out.add(f"Results: {plural(total, 'distinct value')}, false positives left out")
    out.add()
    written = _write_rows(out, rows, types)
    if written < total:
        out.add(f"… {total - written:,} more not listed here; the web UI has them all.", force=True)
    return f"spiderfoot-{scan['id']}.txt", out.data(), written


def _hit_place(hit: dict, type_labels: typing.Mapping[str, str]) -> str:
    return (f"    {type_labels.get(hit.get('type') or '') or hit.get('type')} · "
            f"{_file_line(hit.get('scan_name') or hit.get('scan_id'))} ({hit.get('scan_id')}) · {utc(hit.get('seen'))}")


def lookup_file(out: dict, hits: typing.Sequence[dict],
                type_labels: typing.Mapping[str, str]) -> typing.Tuple[str, bytes, int]:
    text = _Text()
    text.add(f"SpiderFoot lookup: {_file_line(out.get('value'))}")
    text.add(f"Results: {int(out.get('total') or 0):,}, newest first")
    text.add()
    written = _write_blocks(text, ([*_row_lines(h, ""), _hit_place(h, type_labels), ""] for h in hits))
    total = int(out.get("total") or 0)
    if written < total:
        text.add(f"… {total - written:,} more not listed here; narrow the lookup with a type or a scan.", force=True)
    return "spiderfoot-lookup.txt", text.data(), written


def results_file(out: dict, scan: dict, type_label: str) -> typing.Tuple[str, bytes, int]:
    text = _Text()
    text.add(f"SpiderFoot scan: {_file_line(scan.get('name') or scan.get('target'))}")
    text.add(f"Type: {_file_line(type_label)}")
    _scan_header(text, scan, None)
    total = int(out.get("total") or 0)
    text.add(f"Results: {plural(total, 'distinct value')}, most frequent first")
    text.add()
    written = _write_blocks(text, (_row_lines(row, "") for row in out.get("results") or []))
    if written < total:
        text.add(f"… {total - written:,} more not listed here; the web UI has them all.", force=True)
    event_type = re.sub(r"[^A-Za-z0-9_]", "", str(out.get("event_type") or "")) or "results"
    return f"spiderfoot-{scan['id']}-{event_type}.txt", text.data(), written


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


def lookup(out: dict, type_labels: typing.Mapping[str, str], can_submit: bool = False) -> Message:
    """Answer to /sf-lookup: every hit search_results gave, as many as fit in the embed and all in a file."""
    query = out.get("value") or ""
    hits = out.get("results") or []
    if not hits:
        text = f"{code(query, 200)} isn't in any scan yet."
        if can_submit:
            text += " Start one with `/sf-submit`."
        return Message(embeds=[embed("Lookup", text)])
    total = int(out.get("total") or 0)
    head = f"{code(query, 200)} · {plural(total, 'result')}"
    lines = []
    for h in hits:
        kind = label(type_labels.get(h.get("type") or "") or h.get("type"), 60)
        scan = label(h.get("scan_name") or h.get("scan_id"), 60)
        lines.append(f"{value_line(dict(h, count=0), LOOKUP_VALUE_LIMIT)} · {kind}\n"
                     f"{scan} · `{h.get('scan_id')}` · {when(h.get('seen'))}")
    name, data, written = lookup_file(out, hits, type_labels)
    note = f"{plural(total, 'result')}; {_file_note(written, total, 'narrow the lookup with a type or a scan')}."
    text, kept = fit_lines(lines, min(DESCRIPTION_LIMIT, TOTAL_LIMIT - len("Lookup") - len(note)) - len(head) - 4,
                           _more, _hidden(out, hits))
    e = embed("Lookup", head + "\n\n" + text)
    if kept >= total and all(whole(h, LOOKUP_VALUE_LIMIT) for h in hits):
        return Message(embeds=[e])
    return Message(embeds=[_footer(e, note)], attachment=(name, data))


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
    items = (correlations or {}).get("correlations") or []
    if items:
        text = joined([_risk_line(c) for c in items], FIELD_VALUE_LIMIT, _more, _hidden(correlations or {}, items))
        e.add_field(name="Top findings", value=text, inline=False)


def scan_summary(scan: dict, correlations: typing.Optional[dict], link_base: typing.Optional[str] = None) -> discord.Embed:
    """The head of /sf-scan's answer: get_scan's and get_correlations' results."""
    e = embed(plain(scan.get("name") or scan.get("target") or scan["id"], 200),
              f"{code(scan.get('target'), 300)} · {status_label(scan.get('status'))}",
              url=scan_url(link_base, scan["id"]))
    _scan_fields(e, scan, correlations)
    return _footer(e, f"Scan {scan['id']}")


def scan_ended(scan: dict, correlations: typing.Optional[dict], link_base: typing.Optional[str] = None) -> discord.Embed:
    """The head of the message sent when a scan started from Discord has ended."""
    e = embed(f"Scan {status_label(scan.get('status')).lower()}",
              f"**{label(scan.get('name') or scan.get('target'), 200)}** · {code(scan.get('target'), 300)}",
              url=scan_url(link_base, scan["id"]))
    _scan_fields(e, scan, correlations)
    return _footer(e, f"Scan {scan['id']}")


def _sections(rows: typing.Sequence[dict], types: typing.Mapping[str, dict],
              counted: bool = True) -> typing.Tuple[typing.List[Section], bool]:
    """One section per type worth reading inline, and whether anything is only in the file.

    Raw data (API answers, page content) is left to the file, and so is the
    full text of a value cut or flattened inline. Without ``counted`` (only
    part of the scan was read), section names carry no count.
    """
    sections, left_out = [], False
    for event_type, items in by_type(rows, types):
        info = types.get(event_type) or {}
        if info.get("raw"):
            left_out = True
            continue
        left_out = left_out or not all(whole(r) for r in items)
        name = label(info.get("description") or event_type, 100)
        sections.append(Section(f"{name} · {len(items):,}" if counted else name, [value_line(r) for r in items]))
    return sections, left_out


def scan_report(scan: dict, correlations: typing.Optional[dict], rows: typing.Sequence[dict], total: int,
                types: typing.Mapping[str, dict], link_base: typing.Optional[str] = None,
                ended: bool = False) -> Message:
    """A scan and every distinct value it found: by type in the message, as many as fit, and all in a file.

    ``rows`` are get_scan_results' unique rows (possibly only the first part of
    ``total``); ``ended`` picks the end-of-scan heading.
    """
    head = (scan_ended if ended else scan_summary)(scan, correlations, link_base)
    if not rows:
        return Message(embeds=[head])
    name, data, written = scan_file(scan, rows, total, types, link_base)
    note = f"{plural(total, 'distinct value')}; {_file_note(written, total)}"
    sections, left_out = _sections(rows, types, counted=len(rows) >= total)
    embeds, attach = _compose(head, sections, total, note, f"Scan {scan['id']}", "type",
                              left_out or len(rows) < total)
    return Message(embeds=embeds, attachment=(name, data) if attach else None)


def result_list(out: dict, scan: dict, type_label: str) -> Message:
    """Answer to /sf-results: the distinct values of one type, as many as fit and all in a file."""
    head = f"**{label(scan.get('name') or scan.get('target'), 120)}** · `{scan['id']}`"
    rows = out.get("results") or []
    if not rows:
        return Message(embeds=[embed(plain(type_label, 200), f"{head}\nNo results of this type.")])
    total = int(out.get("total") or 0)
    head += f" · {plural(total, 'distinct value')}"
    name, data, written = results_file(out, scan, type_label)
    note = _sentence(_file_note(written, total)) + "."
    title = plain(type_label, 200)
    text, kept = fit_lines([value_line(r) for r in rows],
                           min(DESCRIPTION_LIMIT, TOTAL_LIMIT - len(title) - len(note)) - len(head) - 4,
                           _more, _hidden(out, rows))
    e = embed(title, head + "\n\n" + text)
    if kept >= total and all(whole(r) for r in rows):
        return Message(embeds=[e])
    return Message(embeds=[_footer(e, note)], attachment=(name, data))


def stopping(out: dict) -> str:
    """Answer to /sf-stop: stop_scan's result."""
    return (f"Stopping scan `{out['scan_id']}`. It ends as stopped once its modules finish their current work; "
            "the results so far are kept.")


# ---------------------------------------------------------------- batches

BATCH_STATES = {"started": "Started", "starting": "Starting", "waiting": "Waiting", "skipped": "Skipped",
                "failed": "Couldn't start", "cancelled": "Cancelled"}


def _target_type(item: dict) -> str:
    return TARGET_TYPE_LABELS.get(item.get("type") or "", plain(item.get("type") or "", 40))


def batch_counts(batch: dict) -> str:
    """Such as "3 started · 9 waiting · 1 skipped"."""
    counts: typing.Dict[str, int] = {}
    for item in batch.get("items") or []:
        counts[item.get("state")] = counts.get(item.get("state"), 0) + 1
    return " · ".join(f"{counts[s]:,} {BATCH_STATES[s].lower()}" for s in BATCH_STATES if counts.get(s))


def _batch_line(item: dict) -> str:
    line = f"{code(item.get('target'), 80)} · {_target_type(item)} · "
    state = item.get("state")
    if state == "started":
        return line + f"started, `{item.get('scan_id')}`"
    if item.get("error"):
        return line + f"{BATCH_STATES.get(state, 'Waiting').lower()}: {label(item.get('error'), 300)}"
    return line + BATCH_STATES.get(state, "Waiting").lower()


def batch_queued(batch_id: str, batch: dict, notice: typing.Optional[str] = None) -> Message:
    """Answer to /sf-batch: what started, what waits for a free slot, what was skipped and why.

    When the list is too long for the message, all of it is in an attached file.
    """
    items = batch.get("items") or []
    title = "Batch started" if any(i.get("state") == "started" for i in items) else "Batch queued"
    selection = USE_CASE_LABELS.get(batch.get("use_case") or "", plain(batch.get("use_case") or "", 40))
    head = f"{plural(len(items), 'target')} · {selection} · {batch_counts(batch)}"
    lines = [_batch_line(i) for i in items]
    footer = clip(f"Batch {batch_id}" + (f"{FOOTER_SEPARATOR}{notice}" if notice else ""), FOOTER_LIMIT)
    room = min(DESCRIPTION_LIMIT, TOTAL_LIMIT - len(title) - len(footer)) - len(head) - 2
    text, kept = fit_lines(lines, room, lambda n: f"… and {n:,} more in the attached file")
    e = _footer(embed(title, head + "\n\n" + text), footer)
    if kept >= len(lines):
        return Message(embeds=[e])
    name, data, _ = batch_file(batch_id, batch, {}, {})
    return Message(embeds=[e], attachment=(name, data))


def _batch_summary(item: dict, report: typing.Optional[dict]) -> str:
    line = f"**{label(item.get('target'), 80)}** · "
    state = item.get("state")
    if state != "started":
        detail = f": {label(item.get('error'), 200)}" if item.get("error") else ""
        return line + BATCH_STATES.get(state, "Waiting") + detail
    if report is None:
        return line + f"{status_label(item.get('status'))} · `{item.get('scan_id')}`"
    scan = report["scan"]
    visible = scan.get("visible_result_count")
    line += f"{status_label(scan.get('status'))} · {plural(visible if visible is not None else scan.get('result_count'), 'result')}"
    found = findings(scan.get("correlations"))
    if found != "None":
        line += f" · {found}"
    return line + f" · `{scan['id']}`"


def batch_ended(batch_id: str, batch: dict, reports: typing.Mapping[str, dict],
                types: typing.Mapping[str, dict]) -> Message:
    """The message sent when every scan of a batch has ended.

    ``reports`` maps scan IDs to {"scan": get_scan, "rows": unique rows, "total": n}.
    The heading lists each target's outcome, one field per target shows what
    fits of its values, and the file has every target's outcome and values.
    """
    items = batch.get("items") or []
    stopped = any(i.get("state") == "cancelled" for i in items)
    selection = USE_CASE_LABELS.get(batch.get("use_case") or "", plain(batch.get("use_case") or "", 40))
    head_text = f"{plural(len(items), 'target')} · {selection}"
    lines = [_batch_summary(i, reports.get(i.get("scan_id") or "")) for i in items]
    footer = f"Batch {batch_id}"
    title = "Batch stopped" if stopped else "Batch finished"
    text, kept = fit_lines(lines, DESCRIPTION_LIMIT - len(head_text) - 2,
                           lambda n: f"… and {n:,} more in the attached file")
    head = _footer(embed(title, head_text + "\n\n" + text), footer)

    sections, left_out, total = [], kept < len(lines), 0
    for item in items:
        report = reports.get(item.get("scan_id") or "")
        if not report:
            continue
        total += report["total"]
        capped = len(report["rows"]) < report["total"]
        own, raw = _sections(report["rows"], types)
        left_out = left_out or raw or capped
        values = [line for s in own for line in s.lines]
        if values:
            name = label(item.get("target"), 80)
            sections.append(Section(name if capped else f"{name} · {plural(len(values), 'value')}", values))
    name, data, written = batch_file(batch_id, batch, reports, types)
    if not total:
        if not left_out:
            return Message(embeds=[head])
        return Message(embeds=[head], attachment=(name, data))
    note = f"{plural(total, 'distinct value')}; {_file_note(written, total)}"
    embeds, attach = _compose(head, sections, total, note, footer, "target", left_out)
    return Message(embeds=embeds, attachment=(name, data) if attach else None)


def batch_file(batch_id: str, batch: dict, reports: typing.Mapping[str, dict],
               types: typing.Mapping[str, dict]) -> typing.Tuple[str, bytes, int]:
    """Every target's outcome and values, by target and type; and how many values went in.

    Each target with results gets an equal share of the file, so one target's
    raw data cannot push the others out.
    """
    out = _Text()
    items = batch.get("items") or []
    selection = USE_CASE_LABELS.get(batch.get("use_case") or "", plain(batch.get("use_case") or "", 40))
    out.add(f"SpiderFoot batch {batch_id}: {plural(len(items), 'target')}, {selection}", force=True)
    out.add(force=True)
    with_results = sum(1 for i in items if (reports.get(i.get("scan_id") or "") or {}).get("rows"))
    share = max(out.limit - 2048 * len(items), 0) // max(with_results, 1)
    written = 0
    for item in items:
        report = reports.get(item.get("scan_id") or "")
        heading = f"== {_file_line(item.get('target'))} ({_target_type(item)})"
        if not report:
            detail = f": {_file_line(item.get('error'))}" if item.get("error") else ""
            out.add(f"{heading} · {BATCH_STATES.get(item.get('state'), 'Waiting')}{detail} ==", force=True)
            out.add(force=True)
            continue
        scan, rows = report["scan"], report["rows"]
        out.add(f"{heading} · {status_label(scan.get('status'))} · {plural(report['total'], 'distinct value')} "
                f"· scan {scan['id']} ==", force=True)
        out.add(force=True)
        done = _write_rows(out, rows, types, "  ", until=out.size + share) if rows else 0
        written += done
        if done < report["total"]:
            out.add(f"  … {report['total'] - done:,} more not listed here; the web UI has them all.", force=True)
            out.add(force=True)
    return f"spiderfoot-batch-{batch_id}.txt", out.data(), written


def batch_choice(batch_id: str, batch: dict) -> app_commands.Choice:
    """An autocomplete choice for /sf-stop: a batch, by its first targets and what is left of it."""
    items = batch.get("items") or []
    waiting = sum(1 for i in items if i.get("state") == "waiting")
    suffix = f" · {waiting:,} waiting · {batch_id}"
    targets = ", ".join(plain(i.get("target"), 40) for i in items[:3]) + (" …" if len(items) > 3 else "")
    name = plain(f"Batch: {targets}", CHOICE_LIMIT - len(suffix))
    return app_commands.Choice(name=clip(name + suffix, CHOICE_LIMIT), value=f"batch:{batch_id}")


def scan_choice(scan: dict) -> app_commands.Choice:
    """An autocomplete choice for a scan: its name and status, with the ID as the value."""
    suffix = f" · {status_label(scan.get('status'))} · {scan['id']}"
    name = plain(scan.get("name") or scan.get("target") or "", CHOICE_LIMIT - len(suffix)) or "(no name)"
    return app_commands.Choice(name=clip(name + suffix, CHOICE_LIMIT), value=scan["id"])


def type_choice(event_type: str, description: typing.Optional[str], count: typing.Optional[int] = None) -> app_commands.Choice:
    suffix = f" · {event_type}" + (f" · {count:,}" if count else "")
    name = plain(description or event_type, CHOICE_LIMIT - len(suffix))
    return app_commands.Choice(name=clip(name + suffix, CHOICE_LIMIT), value=event_type)
