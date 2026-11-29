# -*- coding: utf-8 -*-
"""Output shaping shared by every backend: limits, truncation, timestamps, JSON.

SpiderFoot results can be very large (RAW_RIR_DATA, TARGET_WEB_CONTENT, whois
records). Everything returned to an MCP client goes through these helpers so
that values are clipped per item, pages are bounded, and every response stays
under a total size budget, with explicit flags whenever something was cut.
"""

import copy
import datetime
import json
import re
import typing

# Page sizes. ``MAX_*`` values are hard caps enforced by the tool schemas.
DEFAULT_LIMIT = 50
MAX_RESULTS_LIMIT = 500
MAX_SCANS_LIMIT = 200
MAX_LOG_LIMIT = 500
MAX_CORRELATIONS_LIMIT = 200
MAX_CORRELATION_EVENTS = 100
MAX_CHILDREN = 200
MAX_GRAPH_NODES = 300
MAX_GRAPH_DEPTH = 3
MAX_PARENT_CHAIN = 50
MAX_MODULES_LIMIT = 400
MAX_SEARCH_SCANS = 200
MAX_EVENT_TYPES_LIMIT = 500

# Per-value truncation (characters).
DEFAULT_VALUE_LENGTH = 300
MIN_VALUE_LENGTH = 16
MAX_VALUE_LENGTH = 20000
DEFAULT_LOG_MESSAGE_LENGTH = 500

# Total size budget for one tool response, in characters of compact JSON.
DEFAULT_RESPONSE_BUDGET = 80000
MIN_RESPONSE_BUDGET = 4000

SCAN_STATUSES = (
    "CREATED",
    "INITIALIZING",
    "STARTING",
    "STARTED",
    "RUNNING",
    "ABORT-REQUESTED",
    "ABORTING",
    "ABORTED",
    "FINISHED",
    "ERROR-FAILED",
)
ACTIVE_STATUSES = frozenset({"CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING", "ABORT-REQUESTED", "ABORTING"})
DONE_STATUSES = frozenset({"ABORTED", "FINISHED", "ERROR-FAILED"})
RISK_LEVELS = ("HIGH", "MEDIUM", "LOW", "INFO")
USE_CASES = ("all", "footprint", "investigate", "passive")
# Levels SpiderFoot writes to tbl_scan_log (INFO records are stored as STATUS).
LOG_LEVELS = ("DEBUG", "STATUS", "INFO", "WARNING", "ERROR", "CRITICAL")
ERROR_LEVELS = ("ERROR", "CRITICAL")

# Characters that render invisibly or reorder text: format characters (zero-width
# characters, bidi embeddings, overrides and isolates, the BOM, soft hyphen),
# invisible fillers, variation selectors, the whole Unicode tag plane and the
# private-use areas. Third-party values can use them to hide text from a human
# reviewer while a language model still reads it ("ASCII smuggling"), so every
# value leaving the server has them replaced with a visible \u{XXXX} escape.
_HIDDEN_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xE000, 0xF8FF), (0xFE00, 0xFE0E), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF), (0xF0000, 0x10FFFF),
)
_HIDDEN_RE = re.compile("[" + "".join(
    re.escape(chr(a)) if a == b else f"{re.escape(chr(a))}-{re.escape(chr(b))}" for a, b in _HIDDEN_RANGES) + "]")

# Keys never shortened by shrink_to_fit(): identifiers the agent passes back to other tools.
_PROTECTED_KEYS = frozenset({"id", "scan_id", "source_id", "from", "to", "type", "event", "status", "risk",
                             "level", "rule_id", "module", "name", "target", "next_offset"})
_SHRINK_MIN = 40


def compact_json(obj: typing.Any) -> str:
    """Serialise to compact JSON (no whitespace, UTF-8 kept readable)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, default=str)


def json_size(obj: typing.Any) -> int:
    """Length of ``obj`` as compact JSON, escapes included."""
    return len(compact_json(obj))


def sanitize(text: str) -> typing.Tuple[str, bool]:
    """Replace invisible and bidi-control characters with visible ``\\u{XXXX}`` escapes.

    Returns:
        tuple: (the text, whether anything was replaced)
    """
    if not _HIDDEN_RE.search(text):
        return text, False
    return _HIDDEN_RE.sub(lambda m: "\\u{%04X}" % ord(m.group()), text), True


def clip(text: typing.Optional[str], max_len: int, full_length: typing.Optional[int] = None) -> dict:
    """Clip one value and describe the truncation.

    Hidden characters are made visible first (see sanitize()); the value is
    then clipped to ``max_len`` characters, so the escapes cannot grow it.

    Args:
        text: the value (possibly already clipped by SQL ``substr``).
        max_len: maximum characters to keep.
        full_length: length of the original value, if known (for SQL-clipped values).

    Returns:
        dict: ``{"value": ...}`` plus ``"truncated": true`` and ``"length": n``
        only when the value was shortened, and ``"hidden_characters": true``
        when invisible characters were replaced.
    """
    if text is None:
        return {"value": None}
    if not isinstance(text, str):
        text = str(text)
    length = full_length if isinstance(full_length, int) and full_length >= len(text) else len(text)
    text, hidden = sanitize(text)
    if length <= max_len and len(text) <= max_len:
        out = {"value": text}
    else:
        out = {"value": text[:max_len], "truncated": True, "length": length}
    if hidden:
        out["hidden_characters"] = True
    return out


def clip_str(text: typing.Optional[str], max_len: int) -> typing.Optional[str]:
    """Clip a secondary string (source value, title) without metadata."""
    if text is None:
        return None
    if not isinstance(text, str):
        text = str(text)
    text, _ = sanitize(text)
    if len(text) <= max_len:
        return text
    return text[:max_len] + "..."


def reclip(item: dict, max_len: int) -> dict:
    """Shorten an already clipped record's ``value`` to ``max_len``, keeping its full length."""
    value = item.get("value")
    if not isinstance(value, str) or len(value) <= max_len:
        return item
    out = dict(item)
    out["value"] = value[:max_len]
    out["truncated"] = True
    out["length"] = item.get("length") or len(value)
    if isinstance(item.get("source_value"), str) and len(item["source_value"]) > max_len:
        out["source_value"] = item["source_value"][:max_len] + "..."
    return out


def _longest_string(obj: typing.Any) -> typing.Optional[typing.Tuple[typing.Any, typing.Any, str]]:
    """The longest shrinkable string in ``obj``, as (container, key, value)."""
    best: typing.Optional[typing.Tuple[typing.Any, typing.Any, str]] = None
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            pairs: typing.Iterable = node.items()
        elif isinstance(node, list):
            pairs = enumerate(node)
        else:
            continue
        for key, value in pairs:
            if isinstance(value, str):
                if key in _PROTECTED_KEYS or len(value) <= _SHRINK_MIN:
                    continue
                if best is None or len(value) > len(best[2]):
                    best = (node, key, value)
            elif isinstance(value, (dict, list)):
                stack.append(value)
    return best


def shrink_to_fit(obj: typing.Any, room: int) -> typing.Tuple[typing.Any, bool]:
    """Shorten the longest strings in ``obj`` until its compact JSON fits in ``room``.

    A shortened ``value`` field gets ``truncated: true`` and keeps its original
    ``length``; other strings end in "...". Identifiers are never touched.

    Returns:
        tuple: (the possibly shortened copy, whether anything was shortened)
    """
    size = json_size(obj)
    if size <= room:
        return obj, False
    obj = copy.deepcopy(obj)
    for _ in range(200):
        excess = size - room
        if excess <= 0:
            break
        slot = _longest_string(obj)
        if slot is None:
            break
        container, key, text = slot
        encoded = max(json_size(text) - 2, 1)
        # Characters to keep, scaled by how much the JSON encoding inflates this string.
        keep = int(len(text) * max(encoded - excess - 16, 0) / encoded)
        keep = max(min(keep, len(text) - 8), _SHRINK_MIN // 2)
        if isinstance(container, dict) and key == "value":
            container["truncated"] = True
            container["length"] = container.get("length") or len(text)
            container[key] = text[:keep]
        else:
            container[key] = text[:keep] + "..."
        size = json_size(obj)
    return obj, True


def epoch_to_iso(value: typing.Any) -> typing.Optional[str]:
    """Convert epoch seconds to an ISO 8601 timestamp in the host's timezone.

    Zero, negative, empty or unparsable values mean "not yet" and map to None.
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if seconds <= 0:
        return None
    # Values in milliseconds (tbl_scan_instance, tbl_scan_log) are normalised by callers,
    # but guard against them anyway: anything past year 5000 is treated as ms.
    if seconds > 95617584000:
        seconds = seconds / 1000.0
    try:
        return datetime.datetime.fromtimestamp(seconds).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def web_time_to_iso(value: typing.Any) -> typing.Optional[str]:
    """Convert the web UI's ``%Y-%m-%d %H:%M:%S`` local-time strings to ISO 8601.

    The web UI renders unset times as "Not yet" or as the epoch (1970/1969);
    both map to None. The result has no UTC offset because the web UI does not
    say which timezone it rendered in.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.datetime.strptime(value.strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    if parsed.year <= 1970:
        return None
    return parsed.isoformat(timespec="seconds")


def iso_duration(start: typing.Optional[str], end: typing.Optional[str]) -> typing.Optional[int]:
    """Whole seconds between two ISO timestamps produced by this module."""
    if not start or not end:
        return None
    try:
        a = datetime.datetime.fromisoformat(start)
        b = datetime.datetime.fromisoformat(end)
        if (a.tzinfo is None) != (b.tzinfo is None):
            return None
        return max(0, int((b - a).total_seconds()))
    except ValueError:
        return None


def fit_to_budget(items: typing.List[typing.Any], budget: int, reserve: int = 600,
                  keep_one: bool = True) -> typing.Tuple[list, bool]:
    """Keep as many leading items as fit in ``budget`` characters of compact JSON.

    Args:
        items: items in output order.
        budget: total characters allowed for the response.
        reserve: characters set aside for the envelope around the items.
        keep_one: return at least one (shortened) item, so a page never stalls.

    Returns:
        tuple: (kept items, whether items were dropped)
    """
    room = max(budget - reserve, 0)
    kept = []
    used = 2
    for item in items:
        size = json_size(item) + 1
        if kept and used + size > room:
            return kept, True
        if not kept and size > room:
            if not keep_one:
                return kept, True
            # Never return an empty page because of one large item: shorten its
            # values instead (they keep truncated=true and their full length).
            small, _ = shrink_to_fit(item, max(room - 3, 0))
            kept.append(small)
            return kept, len(items) > 1
        kept.append(item)
        used += size
    return kept, False


def page(items: list, total: int, offset: int, budget: int, key: str = "items", **extra: typing.Any) -> dict:
    """Build a paginated response envelope that respects the size budget.

    Args:
        items: the requested page (already limited to ``limit`` items).
        total: total number of matching items.
        offset: offset of the first item in ``items``.
        budget: response size budget in characters.
        key: name of the list field in the envelope.
        **extra: additional top-level fields (added before the list).

    Returns:
        dict: envelope with ``total``, ``offset``, ``returned``, ``has_more``,
        ``next_offset`` and ``truncated`` (true when the size budget cut the page short).
    """
    envelope = dict(extra)
    extra_size = json_size(envelope)
    kept, cut = fit_to_budget(items, budget - extra_size)
    returned = len(kept)
    next_offset = offset + returned if offset + returned < total else None
    envelope.update({
        "total": total,
        "offset": offset,
        "returned": returned,
        "has_more": next_offset is not None,
        "next_offset": next_offset,
        "truncated": cut,
    })
    envelope[key] = kept
    return envelope


# Shortest value length the budget fitters shorten values to before dropping items.
_MIN_FIT_LENGTH = 40


def _value_length(items: typing.Iterable[dict]) -> int:
    return max((len(i["value"]) for i in items if isinstance(i, dict) and isinstance(i.get("value"), str)), default=0)


def largest_fit(make: typing.Callable[[int], typing.Any], budget: int, hi: int,
                lo: int = _MIN_FIT_LENGTH) -> typing.Optional[int]:
    """Largest value length L in [lo, hi] for which ``make(L)`` fits in ``budget``, or None (binary search)."""
    if hi < lo or json_size(make(lo)) > budget:
        return None
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if json_size(make(mid)) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return lo


def fit_graph(out: dict, budget: int) -> dict:
    """Fit a graph response into ``budget`` characters.

    Node values are shortened first, to the longest common length that fits,
    so the structure survives; only if even 40 characters is too much are
    nodes dropped from the end of the discovery order (farthest first)
    together with their edges, and ``truncated`` is set.
    """
    if json_size(out) <= budget:
        return out
    out = dict(out)
    nodes = out["nodes"]

    def with_length(n: int) -> dict:
        return dict(out, nodes=[reclip(x, n) for x in nodes])

    length = largest_fit(with_length, budget, _value_length(nodes))
    if length is not None:
        return with_length(length)
    out["nodes"] = [reclip(n, _MIN_FIT_LENGTH) for n in nodes]
    ordered = sorted(out["nodes"], key=lambda n: not n.get("start"))
    touching: typing.Dict[str, list] = {}
    for edge in out["edges"]:
        touching.setdefault(edge["from"], []).append(edge)
        touching.setdefault(edge["to"], []).append(edge)
    room = budget - json_size(dict(out, nodes=[], edges=[], node_count=0, edge_count=0, truncated=True)) - 8
    kept_ids: typing.Set[str] = set()
    kept_nodes: list = []
    edges: list = []
    used = 0
    for node in ordered:
        new_edges = [e for e in touching.get(node["id"], []) if (e["to"] if e["from"] == node["id"] else e["from"]) in kept_ids]
        cost = json_size(node) + 1 + sum(json_size(e) + 1 for e in new_edges)
        if used + cost > room:
            if not kept_nodes:
                small, _ = shrink_to_fit(node, max(room - 2, 0))
                kept_nodes.append(small)
            break
        kept_nodes.append(node)
        edges.extend(new_edges)
        kept_ids.add(node["id"])
        used += cost
    out.update({"nodes": kept_nodes, "edges": edges, "node_count": len(kept_nodes), "edge_count": len(edges),
                "truncated": True})
    return out


def fit_provenance(out: dict, budget: int) -> dict:
    """Fit a provenance response into ``budget`` characters.

    The parent chain is what this tool is for, so it is kept longest: parent
    values are shortened first (to the longest common length that fits, at
    least 40 characters), then the result's value (down to 500 characters),
    then parents are dropped from the ROOT end (``parents_truncated``), then
    the result's value is shortened further. Children get the room left.
    """
    out = dict(out)
    children = out.get("children") or []
    out["children"] = []
    out["parents_truncated"] = False
    out["truncated"] = False
    parents = out["parents"]

    def with_parents(n: int) -> dict:
        return dict(out, parents=[p if p.get("missing") else reclip(p, n) for p in parents])

    if json_size(out) > budget:
        length = largest_fit(with_parents, budget, _value_length(parents))
        out = with_parents(length if length is not None else _MIN_FIT_LENGTH)
    if json_size(out) > budget:
        result = out["result"]
        length = largest_fit(lambda n: dict(out, result=reclip(result, n)), budget, _value_length([result]), lo=500)
        out["result"] = reclip(result, length if length is not None else 500)
    while json_size(out) > budget and out["parents"]:
        out["parents"] = out["parents"][:-1]
        out["parents_truncated"] = True
    if json_size(out) > budget:
        rest = json_size(dict(out, result={}))
        out["result"], _ = shrink_to_fit(out["result"], max(budget - rest, 0))
    parents_cut = out["parents_truncated"]
    kept, cut = fit_to_budget(children, budget - json_size(out), reserve=40, keep_one=False)
    out["children"] = kept
    out["children_returned"] = len(kept)
    out["truncated"] = cut or parents_cut
    return out


def fit_correlation_events(items: typing.List[dict], room: int) -> typing.List[dict]:
    """Fit the matched events of a page of correlations into ``room`` characters.

    Event values are shortened first, to the longest common length that fits
    (at least 40 characters); if that is not enough, each correlation keeps
    its fair share of events and is marked ``events_truncated``. The
    correlations themselves are cut by page().
    """
    if json_size(items) <= room:
        return items

    def with_length(n: int) -> typing.List[dict]:
        return [dict(i, events=[reclip(e, n) for e in i["events"]]) if i.get("events") else dict(i) for i in items]

    longest = _value_length(e for i in items for e in i.get("events") or [])
    length = largest_fit(with_length, room, longest)
    if length is not None:
        return with_length(length)
    items = with_length(_MIN_FIT_LENGTH)
    with_events = [i for i in items if i.get("events")]
    bases = sum(json_size(dict(i, events=[])) + 1 for i in items)
    share = max(room - bases - 2, 0) // max(len(with_events), 1)
    for item in with_events:
        if share < 300:
            kept, cut = [], True
        else:
            kept, cut = fit_to_budget(item["events"], share, reserve=0)
        if cut:
            item["events"] = kept
            item["events_truncated"] = True
    return items
