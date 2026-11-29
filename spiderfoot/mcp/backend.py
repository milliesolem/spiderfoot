# -*- coding: utf-8 -*-
"""Backend interface shared by the web and direct (SQLite) backends.

Both backends answer the same questions with the same SQL, so a tool returns
the same fields and formats whichever backend serves it. Every read is a
SELECT with ``?`` placeholders run through ``_select()``: the direct backend
binds it against SQLite opened read-only, and the web backend runs it through
the web UI's SELECT-only ``/query`` endpoint with safely inlined literals
(falling back to the web UI's JSON endpoints when ``/query`` is missing).
Values are clipped in SQL with ``substr()``/``length()`` and lists are paged
with ``LIMIT``/``OFFSET``, so large blobs and large scans never reach Python.

Records come back already clipped (per-value truncation). Pagination
envelopes, the response size budget and credential redaction are applied by
the tool layer.
"""

import abc
import html
import threading
import time
import typing

from spiderfoot.db import SpiderFootDb

from . import redact, shaping, validate
from .catalog import GLOBAL_CREDENTIAL_OPTIONS, ModuleCatalog
from .errors import NotFoundError, OperationNotAllowedError

# Columns describing one result, aliased so both backends return the same keys.
EVENT_COLUMNS = (
    "c.hash AS id, c.type AS type, substr(c.data, 1, ?) AS value, length(c.data) AS value_length, "
    "c.module AS module, c.confidence AS confidence, c.visibility AS visibility, c.risk AS risk, "
    "c.false_positive AS fp, c.source_event_hash AS source_id, c.generated AS generated"
)

# Option rows that may hold credentials; the exact choice is made by ModuleCatalog.is_credential_option()
# and redact.candidates(). A URL option counts only when its value may carry user:password@.
_CREDENTIAL_SQL = ("(opt LIKE '%key%' OR opt LIKE '%pass%' OR opt LIKE '%secret%' OR opt LIKE '%token%' "
                   "OR opt LIKE '%pwd%' OR opt LIKE '%user%' OR opt LIKE '%cse%' OR opt LIKE '%client%' "
                   "OR opt LIKE '%account%' OR opt LIKE '%login%' OR (opt LIKE '%url' AND val LIKE '%@%'))")
SECRETS_TTL = 30.0


def event_record(row: dict, max_len: int, source_len: typing.Optional[int] = None) -> dict:
    """Normalise one result row (SQL dict or web row mapped to the same keys)."""
    out = {"id": row.get("id"), "type": row.get("type")}
    out.update(shaping.clip(row.get("value"), max_len, row.get("value_length")))
    out.update({
        "module": row.get("module") or None,
        "confidence": _int(row.get("confidence")),
        "visibility": _int(row.get("visibility")),
        "risk": _int(row.get("risk")),
        "false_positive": bool(_int(row.get("fp"))),
    })
    if row.get("source_id") is not None:
        out["source_id"] = row.get("source_id")
    if "source_value" in row:
        out["source_value"] = shaping.clip_str(row.get("source_value"), source_len or max_len)
    seen = row.get("seen")
    if seen is None and row.get("generated") is not None:
        seen = shaping.epoch_to_iso(row.get("generated"))
    out["seen"] = seen
    return out


def _int(value: typing.Any) -> typing.Optional[int]:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def ms_to_iso(value: typing.Any) -> typing.Optional[str]:
    """Epoch milliseconds (tbl_scan_instance, tbl_scan_log) to ISO 8601 with offset."""
    try:
        return shaping.epoch_to_iso(float(value) / 1000.0)
    except (TypeError, ValueError):
        return None


class Backend(abc.ABC):
    """Common interface and the shared SQL reads. Subclasses set the capability flags."""

    kind = "abstract"
    can_start_scans = False
    can_stop_scans = False
    can_set_false_positive = False
    can_delete_scans = False

    def __init__(self, catalog: typing.Optional[ModuleCatalog] = None) -> None:
        self.catalog = catalog or ModuleCatalog()
        self._cache_lock = threading.Lock()
        self._event_types_cache: typing.Optional[typing.Tuple[float, typing.List[dict]]] = None
        self._redactor_cache: typing.Optional[typing.Tuple[float, redact.Redactor]] = None

    # ------------------------------------------------------------------ info

    @abc.abstractmethod
    def describe(self) -> dict:
        """Backend details safe to show to the client (no credentials)."""

    @abc.abstractmethod
    def version(self) -> typing.Optional[str]:
        """SpiderFoot version, if known."""

    def health(self) -> dict:
        """Extra reachability details for get_server_info (may contact the backend)."""
        return {}

    @abc.abstractmethod
    def _select(self, sql: str, params: typing.Sequence[typing.Any]) -> typing.List[dict]:
        """Run one read-only SELECT with ``?`` placeholders; rows as dicts."""

    # ----------------------------------------------------------------- scans

    def _risk_counts(self, scan_id: typing.Optional[str] = None) -> typing.Dict[str, dict]:
        sql = "SELECT scan_instance_id AS sid, rule_risk AS risk, COUNT(*) AS n FROM tbl_scan_correlation_results"
        params: list = []
        if scan_id:
            sql += " WHERE scan_instance_id = ?"
            params.append(scan_id)
        sql += " GROUP BY scan_instance_id, rule_risk"
        out: typing.Dict[str, dict] = {}
        for row in self._select(sql, params):
            out.setdefault(row["sid"], {})[row["risk"]] = row["n"]
        return out

    def _scan_rows(self, scan_id: typing.Optional[str] = None) -> typing.List[dict]:
        sql = ("SELECT i.guid AS id, i.name AS name, i.seed_target AS target, i.created AS created, "
               "i.started AS started, i.ended AS ended, i.status AS status, "
               "(SELECT COUNT(*) FROM tbl_scan_results r WHERE r.scan_instance_id = i.guid AND r.type <> 'ROOT') AS n "
               "FROM tbl_scan_instance i")
        params: list = []
        if scan_id:
            sql += " WHERE i.guid = ?"
            params.append(scan_id)
        sql += " ORDER BY i.created DESC"
        rows = self._select(sql, params)
        risks = self._risk_counts(scan_id)
        # Older web UIs stored names HTML-escaped; names are labels, so undo that.
        # Targets are returned as stored, because that is the exact text SpiderFoot scanned.
        return [
            scan_record(r["id"], html.unescape(r["name"] or ""), r["target"] or "", r["status"],
                        ms_to_iso(r["created"]), ms_to_iso(r["started"]), ms_to_iso(r["ended"]),
                        _int(r["n"]), risks.get(r["id"]))
            for r in rows
        ]

    def list_scans(self) -> typing.List[dict]:
        """All scans, newest first, as normalised scan records."""
        return self._scan_rows()

    def scan_meta(self, scan_id: str) -> dict:
        """One normalised scan record; raises NotFoundError."""
        rows = self._scan_rows(scan_id)
        if not rows:
            raise NotFoundError(f"Scan {scan_id} does not exist. Use list_scans to see available scans.")
        return rows[0]

    def scan_type_counts(self, scan_id: str) -> typing.List[dict]:
        """Per event type: type, description, count, unique_values, false_positives, last_seen."""
        rows = self._select(
            "SELECT r.type AS type, e.event_descr AS description, COUNT(*) AS count, "
            "COUNT(DISTINCT r.data) AS unique_values, MAX(r.generated) AS last, "
            "SUM(CASE WHEN r.false_positive = 1 THEN 1 ELSE 0 END) AS fp "
            "FROM tbl_scan_results r LEFT JOIN tbl_event_types e ON e.event = r.type "
            "WHERE r.scan_instance_id = ? AND r.type <> 'ROOT' GROUP BY r.type ORDER BY count DESC, r.type",
            [scan_id],
        )
        return [{
            "type": r["type"],
            "description": r["description"],
            "count": _int(r["count"]),
            "unique_values": _int(r["unique_values"]),
            "false_positives": _int(r["fp"]) or 0,
            "last_seen": shaping.epoch_to_iso(r["last"]),
        } for r in rows]

    def scan_modules(self, scan_id: str) -> typing.Optional[typing.List[str]]:
        """Modules enabled for a scan, if recorded (only this option is read: scan configs hold API keys)."""
        rows = self._select(
            "SELECT val FROM tbl_scan_config WHERE scan_instance_id = ? AND component = 'GLOBAL' "
            "AND opt = '_modulesenabled'", [scan_id])
        if not rows or not rows[0]["val"]:
            return None
        return sorted(m for m in str(rows[0]["val"]).split(",") if m)

    def false_positive_count(self, scan_id: str) -> typing.Optional[int]:
        """Number of results of a scan currently flagged as false positives."""
        rows = self._select("SELECT COUNT(*) AS n FROM tbl_scan_results WHERE scan_instance_id = ? "
                            "AND false_positive = 1", [scan_id])
        return _int(rows[0]["n"]) if rows else None

    # --------------------------------------------------------------- results

    @staticmethod
    def _filters(scan_id: str, event_type: typing.Optional[str], include_fp: bool) -> typing.Tuple[str, list]:
        where = "c.scan_instance_id = ? AND c.type <> 'ROOT'"
        params: list = [scan_id]
        if event_type:
            where += " AND c.type = ?"
            params.append(event_type)
        if not include_fp:
            where += " AND c.false_positive <> 1"
        return where, params

    def results(self, scan_id: str, event_type: typing.Optional[str], include_fp: bool,
                limit: int, offset: int, max_len: int) -> typing.Tuple[typing.List[dict], int]:
        """One page of full result rows (ordered by type, value) and the total count."""
        where, params = self._filters(scan_id, event_type, include_fp)
        total = self._select(f"SELECT COUNT(*) AS n FROM tbl_scan_results c WHERE {where}", params)[0]["n"]
        source_len = min(max_len, 200)
        rows = self._select(
            f"SELECT {EVENT_COLUMNS}, substr(s.data, 1, ?) AS source_value FROM tbl_scan_results c "
            "LEFT JOIN tbl_scan_results s ON s.scan_instance_id = c.scan_instance_id AND s.hash = c.source_event_hash "
            f"WHERE {where} ORDER BY c.type, c.data, c.hash LIMIT ? OFFSET ?",
            [max_len, source_len + 1, *params, int(limit), int(offset)],
        )
        return [event_record(r, max_len, source_len=source_len) for r in rows], int(total)

    def unique_results(self, scan_id: str, event_type: typing.Optional[str], include_fp: bool,
                       limit: int, offset: int, max_len: int) -> typing.Tuple[typing.List[dict], int]:
        """One page of distinct (type, value) pairs with occurrence counts, and the total."""
        where, params = self._filters(scan_id, event_type, include_fp)
        total = self._select(
            f"SELECT COUNT(*) AS n FROM (SELECT 1 FROM tbl_scan_results c WHERE {where} GROUP BY c.type, c.data)",
            params)[0]["n"]
        rows = self._select(
            "SELECT c.type AS type, substr(c.data, 1, ?) AS value, length(c.data) AS value_length, COUNT(*) AS count "
            f"FROM tbl_scan_results c WHERE {where} GROUP BY c.type, c.data "
            "ORDER BY count DESC, c.type, c.data LIMIT ? OFFSET ?",
            [max_len, *params, int(limit), int(offset)],
        )
        out = []
        for r in rows:
            item = {"type": r["type"]}
            item.update(shaping.clip(r["value"], max_len, r["value_length"]))
            item["count"] = _int(r["count"])
            out.append(item)
        return out, int(total)

    def search(self, value: str, event_type: typing.Optional[str], scan_id: typing.Optional[str],
               include_fp: bool, limit: int, offset: int, max_len: int) -> typing.Tuple[typing.List[dict], int, dict]:
        """Case-insensitive substring search on result values, newest first; rows, total, extra fields."""
        where = "c.type <> 'ROOT' AND c.data GLOB ?"
        params: list = [validate.casefold_glob(value)]
        if scan_id:
            where += " AND c.scan_instance_id = ?"
            params.append(scan_id)
        if event_type:
            where += " AND c.type = ?"
            params.append(event_type)
        if not include_fp:
            where += " AND c.false_positive <> 1"
        total = self._select(f"SELECT COUNT(*) AS n FROM tbl_scan_results c WHERE {where}", params)[0]["n"]
        rows = self._select(
            f"SELECT {EVENT_COLUMNS}, c.scan_instance_id AS scan_id, i.name AS scan_name "
            "FROM tbl_scan_results c LEFT JOIN tbl_scan_instance i ON i.guid = c.scan_instance_id "
            f"WHERE {where} ORDER BY c.generated DESC, c.hash LIMIT ? OFFSET ?",
            [max_len, *params, int(limit), int(offset)],
        )
        out = []
        for r in rows:
            item = {"scan_id": r["scan_id"], "scan_name": shaping.clip_str(html.unescape(r["scan_name"] or ""), 120)}
            item.update(event_record(r, max_len))
            out.append(item)
        return out, int(total), {}

    def correlations(self, scan_id: str) -> typing.List[dict]:
        """Correlation results of a scan, highest risk first."""
        return self._select(
            "SELECT c.id AS id, c.title AS title, c.rule_id AS rule_id, c.rule_name AS rule_name, "
            "c.rule_risk AS risk, c.rule_descr AS description, "
            "(SELECT COUNT(*) FROM tbl_scan_correlation_results_events e WHERE e.correlation_id = c.id) AS event_count "
            "FROM tbl_scan_correlation_results c WHERE c.scan_instance_id = ? "
            "ORDER BY CASE c.rule_risk WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 WHEN 'LOW' THEN 2 ELSE 3 END, c.title",
            [scan_id],
        )

    def correlation_events(self, scan_id: str, correlation_id: str, limit: int,
                           max_len: int) -> typing.Tuple[typing.List[dict], int]:
        """Results matched by one correlation, and their total."""
        base = ("FROM tbl_scan_results c JOIN tbl_scan_correlation_results_events ce ON ce.event_hash = c.hash "
                "WHERE ce.correlation_id = ? AND c.scan_instance_id = ?")
        total = self._select(f"SELECT COUNT(*) AS n {base}", [correlation_id, scan_id])[0]["n"]
        if limit <= 0:
            return [], int(total)
        rows = self._select(f"SELECT {EVENT_COLUMNS} {base} ORDER BY c.type, c.data LIMIT ?",
                            [max_len, correlation_id, scan_id, int(limit)])
        return [event_record(r, max_len) for r in rows], int(total)

    def logs(self, scan_id: str, limit: int, offset: int, levels: typing.Sequence[str],
             max_len: int) -> typing.Tuple[typing.List[dict], typing.Optional[int]]:
        """Log lines newest first, skipping ``offset`` newer lines, optionally only some levels; and the total."""
        where = "scan_instance_id = ?"
        params: list = [scan_id]
        if levels:
            where += f" AND type IN ({','.join('?' * len(levels))})"
            params.extend(levels)
        total = self._select(f"SELECT COUNT(*) AS n FROM tbl_scan_log WHERE {where}", params)[0]["n"]
        rows = self._select(
            "SELECT generated, component, type, substr(message, 1, ?) AS message, length(message) AS message_length "
            f"FROM tbl_scan_log WHERE {where} ORDER BY generated DESC, rowid DESC LIMIT ? OFFSET ?",
            [max_len, *params, int(limit), int(offset)],
        )
        out = []
        for r in rows:
            item = {"time": ms_to_iso(r["generated"]), "level": r["type"], "component": r["component"]}
            clipped = shaping.clip(r["message"], max_len, r["message_length"])
            item["message"] = clipped.pop("value")
            item.update(clipped)
            out.append(item)
        return out, int(total)

    def _event_types(self) -> typing.List[dict]:
        """Event types: event, description, raw, category."""
        rows = self._select("SELECT event, event_descr, event_raw, event_type FROM tbl_event_types ORDER BY event", [])
        types = {r["event"]: {"event": r["event"], "description": r["event_descr"], "raw": bool(_int(r["event_raw"])),
                              "category": r["event_type"]} for r in rows}
        # A database created by an older SpiderFoot lacks types added since; the code knows them.
        for event, descr, raw, category in SpiderFootDb.eventDetails:
            types.setdefault(event, {"event": event, "description": descr, "raw": bool(raw), "category": category})
        return [types[k] for k in sorted(types)]

    # ------------------------------------------------------- settings, keys

    def configured_options(self) -> typing.Dict[str, str]:
        """Saved module settings as {'sfp_x:opt': value} (used only for api_key_set and redaction)."""
        rows = self._select("SELECT scope, opt, val FROM tbl_config WHERE scope <> 'GLOBAL'", [])
        return {f"{r['scope']}:{r['opt']}": r["val"] for r in rows}

    def credential_values(self) -> typing.List[str]:
        """Every configured credential value: saved settings plus every scan's stored configuration."""
        globals_in = ",".join("?" * len(GLOBAL_CREDENTIAL_OPTIONS))
        rows = self._select(
            f"SELECT scope, opt, val FROM tbl_config WHERE val <> '' AND ({_CREDENTIAL_SQL} OR "
            f"(scope = 'GLOBAL' AND opt IN ({globals_in})))", list(GLOBAL_CREDENTIAL_OPTIONS))
        rows += self._select(
            f"SELECT DISTINCT component AS scope, opt, val FROM tbl_scan_config WHERE val <> '' AND "
            f"({_CREDENTIAL_SQL} OR (component = 'GLOBAL' AND opt IN ({globals_in})))", list(GLOBAL_CREDENTIAL_OPTIONS))
        return self._pick_secrets((r["scope"], r["opt"], r["val"]) for r in rows)

    def _pick_secrets(self, triples: typing.Iterable[typing.Tuple[str, str, typing.Any]]) -> typing.List[str]:
        out = set()
        for scope, opt, val in triples:
            if not scope or not opt or not self.catalog.is_credential_option(str(scope), str(opt)):
                continue
            out.update(redact.candidates(val, str(opt)))
        return sorted(out)

    def redactor(self) -> redact.Redactor:
        """Redactor for the configured credentials, cached for SECRETS_TTL seconds."""
        with self._cache_lock:
            cached = self._redactor_cache
            if cached and time.monotonic() - cached[0] < SECRETS_TTL:
                return cached[1]
        built = redact.Redactor(self.credential_values())
        with self._cache_lock:
            self._redactor_cache = (time.monotonic(), built)
        return built

    def forget_secrets(self) -> None:
        """Reload credentials on the next redaction (after a scan starts with possibly new keys)."""
        with self._cache_lock:
            self._redactor_cache = None

    def module_list(self) -> typing.List[dict]:
        """Modules with metadata and api_key_set booleans (never key values)."""
        configured = self.configured_options()
        out = []
        for name, info in sorted(self.catalog.modules().items()):
            if info["internal"]:
                continue
            item = dict(info)
            item.pop("internal", None)
            item["api_key_set"] = keys_set(name, info["key_options"], configured,
                                          self.catalog.default_options(name)) if info["key_options"] else None
            out.append(item)
        return out

    def event_types(self) -> typing.List[dict]:
        """Event types, cached for five minutes."""
        with self._cache_lock:
            cached = self._event_types_cache
            if cached and time.monotonic() - cached[0] < 300:
                return cached[1]
        types = self._event_types()
        with self._cache_lock:
            self._event_types_cache = (time.monotonic(), types)
        return types

    def event_type_names(self) -> typing.List[str]:
        return [t["event"] for t in self.event_types()]

    def module_names(self) -> typing.List[str]:
        """Names of the scan modules this backend can run (internal storage modules excluded)."""
        return self.catalog.names()

    # ------------------------------------------------------------- linkage

    def _events_by_ids(self, scan_id: str, ids: typing.Iterable[str], max_len: int) -> typing.List[dict]:
        ids = [i for i in dict.fromkeys(ids) if i]
        rows: typing.List[dict] = []
        for start in range(0, len(ids), 200):
            chunk = ids[start:start + 200]
            marks = ",".join("?" * len(chunk))
            rows.extend(self._select(
                f"SELECT {EVENT_COLUMNS} FROM tbl_scan_results c "
                f"WHERE c.scan_instance_id = ? AND c.hash IN ({marks})",
                [max_len, scan_id, *chunk],
            ))
        return rows

    def get_event(self, scan_id: str, event_id: str, max_len: int) -> typing.Optional[dict]:
        rows = self._events_by_ids(scan_id, [event_id], max_len)
        return rows[0] if rows else None

    def _children(self, scan_id: str, parent_ids: typing.List[str], limit: int, offset: int,
                  max_len: int) -> typing.Tuple[typing.List[dict], int]:
        if not parent_ids:
            return [], 0
        marks = ",".join("?" * len(parent_ids))
        where = (f"FROM tbl_scan_results c WHERE c.scan_instance_id = ? AND c.source_event_hash IN ({marks}) "
                 "AND c.hash <> c.source_event_hash")
        total_rows = self._select(f"SELECT COUNT(*) AS n {where}", [scan_id, *parent_ids])
        total = int(total_rows[0]["n"]) if total_rows else 0
        if limit <= 0 or total == 0:
            return [], total
        rows = self._select(
            f"SELECT {EVENT_COLUMNS} {where} ORDER BY c.type, c.data, c.hash LIMIT ? OFFSET ?",
            [max_len, scan_id, *parent_ids, int(limit), int(offset)],
        )
        return rows, total

    def provenance(self, scan_id: str, event_id: str, children_limit: int, max_len: int) -> dict:
        """The result, its parent chain up to ROOT, and its direct children."""
        meta = self.scan_meta(scan_id)
        event = self.get_event(scan_id, event_id, max_len)
        if event is None:
            raise NotFoundError(f"No result with id {event_id} in scan {scan_id}.")
        chain: typing.List[dict] = []
        seen = {event["id"]}
        current = event
        reached_root = event["id"] == "ROOT"
        while not reached_root and len(chain) < shaping.MAX_PARENT_CHAIN:
            parent_id = current.get("source_id")
            if not parent_id or parent_id == current["id"]:
                break
            parent = self.get_event(scan_id, parent_id, max_len)
            if parent is None:
                chain.append({"id": parent_id, "missing": True})
                break
            chain.append(parent)
            if parent["id"] == "ROOT" or parent["id"] in seen:
                reached_root = parent["id"] == "ROOT"
                break
            seen.add(parent["id"])
            current = parent
        children, children_total = self._children(scan_id, [event["id"]], children_limit, 0, max_len)
        return {
            "scan_id": scan_id,
            "target": meta.get("target"),
            "result": self._linked(event, max_len),
            "parents": [self._linked(p, max_len) if not p.get("missing") else p for p in chain],
            "parent_chain_complete": reached_root,
            "children_total": children_total,
            "children_returned": len(children),
            "children": [self._linked(c, max_len) for c in children],
        }

    @staticmethod
    def _linked(row: dict, max_len: int) -> dict:
        out = event_record(row, max_len)
        if row.get("type") == "ROOT":
            out = {"id": "ROOT", "type": "ROOT", "value": out.get("value"), "note": "scan target (root of the result tree)"}
        return out

    def graph(self, scan_id: str, value: typing.Optional[str], event_id: typing.Optional[str], depth: int,
              max_nodes: int, max_len: int) -> dict:
        """Nodes and parent->child edges within ``depth`` hops of a value or result.

        Nodes are listed in discovery order: the start nodes, then each hop's
        parents and children, so trimming from the end keeps the nearest nodes.
        """
        self.scan_meta(scan_id)
        if event_id:
            starts = self._events_by_ids(scan_id, [event_id], max_len)
        else:
            starts = self._select(
                f"SELECT {EVENT_COLUMNS} FROM tbl_scan_results c WHERE c.scan_instance_id = ? AND c.data = ? "
                "AND c.type <> 'ROOT' ORDER BY c.generated LIMIT ?",
                [max_len, scan_id, value, int(max_nodes) + 1],
            )
        if not starts:
            what = f"result id {event_id}" if event_id else f"value {value!r}"
            raise NotFoundError(f"No result with {what} in scan {scan_id}. Values must match exactly; use search_results to find them.")

        nodes: typing.Dict[str, dict] = {}
        truncated = False

        def add(rows: typing.List[dict]) -> typing.List[str]:
            nonlocal truncated
            added = []
            for row in rows:
                if row["id"] in nodes:
                    continue
                if len(nodes) >= max_nodes:
                    truncated = True
                    break
                nodes[row["id"]] = row
                added.append(row["id"])
            return added

        frontier = add(starts)
        start_ids = list(frontier)
        for _ in range(depth):
            if not frontier or truncated:
                break
            parent_ids = [nodes[i].get("source_id") for i in frontier]
            parent_ids = [p for p in parent_ids if p and p not in nodes]
            parents = self._events_by_ids(scan_id, parent_ids, max_len)
            remaining = max_nodes - len(nodes) - len(parents)
            children, total = self._children(scan_id, frontier[:300], max(remaining, 0) + 1, 0, max_len)
            if total > len(children):
                truncated = True
            frontier = add(parents) + add(children)

        out_nodes = []
        edges = []
        for row in nodes.values():
            node = self._linked(row, max_len)
            node.pop("source_id", None)
            node.pop("seen", None)
            node.pop("visibility", None)
            node["start"] = row["id"] in start_ids
            out_nodes.append(node)
            src = row.get("source_id")
            if src and src != row["id"] and src in nodes:
                edges.append({"from": src, "to": row["id"]})
        return {
            "scan_id": scan_id,
            "depth": depth,
            "node_count": len(out_nodes),
            "edge_count": len(edges),
            "truncated": truncated,
            "nodes": out_nodes,
            "edges": edges,
        }

    # ------------------------------------------------------------ mutations

    def start_scan(self, name: str, target: str, target_type: str, quoted_target: str,
                   modules: typing.List[str], event_types: typing.List[str],
                   use_case: typing.Optional[str]) -> dict:
        raise OperationNotAllowedError("This backend cannot start scans.")

    def stop_scan(self, scan_id: str) -> dict:
        raise OperationNotAllowedError("This backend cannot stop scans.")

    def set_false_positive(self, scan_id: str, result_ids: typing.List[str], false_positive: bool) -> dict:
        raise OperationNotAllowedError("This backend cannot change false-positive flags.")

    def delete_scan(self, scan_id: str) -> dict:
        raise OperationNotAllowedError("This backend cannot delete scans.")

    def close(self) -> None:
        """Release resources (processes are left running; they are detached)."""


STOPPING_STATUSES = frozenset({"ABORT-REQUESTED", "ABORTING"})


def already_stopping(scan_id: str, status: str) -> dict:
    """stop_scan answer for a scan that is already winding down (stop is idempotent)."""
    return {"scan_id": scan_id, "status": status, "stop_requested": True,
            "note": "This scan is already stopping; it ends ABORTED once its modules finish their current work. "
                    "Poll get_scan until it has ended. Nothing was sent again."}


def keys_set(module: str, key_options: typing.List[str], configured: typing.Dict[str, str],
             defaults: typing.Dict[str, typing.Any]) -> bool:
    """True when every credential option of a module has a non-empty value."""
    for opt in key_options:
        value = configured.get(f"{module}:{opt}", defaults.get(opt, ""))
        if not str(value or "").strip():
            return False
    return True


def scan_record(scan_id: str, name: str, target: str, status: str, created: typing.Optional[str],
                started: typing.Optional[str], ended: typing.Optional[str],
                result_count: typing.Optional[int], risk: typing.Optional[dict]) -> dict:
    """Build a normalised scan record."""
    risks = {level: 0 for level in shaping.RISK_LEVELS}
    for k, v in (risk or {}).items():
        if k in risks:
            risks[k] = _int(v) or 0
    name, _ = shaping.sanitize(name or "")
    clean_target, _ = shaping.sanitize(target or "")
    record = {
        "id": scan_id,
        "name": name,
        "target": clean_target,
        "status": status,
        "created": created,
        "started": started,
        "ended": ended,
        "duration_seconds": shaping.iso_duration(started, ended),
        "result_count": result_count,
        "correlations": risks,
    }
    if target and html.unescape(target) != target:
        # Older web UIs HTML-escaped ' < > in targets, and SpiderFoot then scanned that
        # escaped text. Say so instead of silently showing the unescaped form.
        record["target_html_escaped"] = True
    return record
