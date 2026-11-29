# -*- coding: utf-8 -*-
"""Web backend: talks to a running SpiderFoot web UI over HTTP.

Requests send ``Accept: application/json`` (which is how the web UI decides to
answer /startscan in JSON) and authenticate with HTTP digest auth when a
username is configured, exactly like sfcli.py does.

Reads use the web UI's SELECT-only ``/query`` endpoint (also used by sfcli)
with the same SQL as the direct backend (see backend.py): values are clipped
with ``substr()`` and pages come from ``LIMIT``/``OFFSET``, so one small page
costs one small response whatever the size of the scan, and both backends
return identical records. Literals are inlined safely by ``inline_sql()``.

If the web UI has no ``/query`` endpoint, reads fall back to its JSON
endpoints (/scanlist, /scanstatus, /scansummary, /scanopts, /scaneventresults,
/scaneventresultsunique, /search, /scancorrelations, /scanlog, /eventtypes,
/optsraw); those return whole result sets, so pages are cut client-side from
a byte-capped cache, and the provenance and graph tools are unavailable.

Changes always go through the regular endpoints: /startscan, /stopscan,
/resultsetfp and /scandelete. /modules and /ping are used in both modes, and
/targettype once, before a target with ' < > is sent, to tell a web UI that
scans targets as typed from an older one that HTML-escaped them.
"""

import html
import json
import math
import threading
import time
import typing
import urllib.parse

import requests

from spiderfoot.db import SpiderFootDb

from . import shaping, validate
from .backend import STOPPING_STATUSES, Backend, already_stopping, event_record, keys_set, scan_record
from .catalog import GLOBAL_CREDENTIAL_OPTIONS, ModuleCatalog
from .errors import (
    BackendError,
    BackendUnavailableError,
    InvalidInputError,
    NotFoundError,
    OperationNotAllowedError,
    SpiderFootMCPError,
)


USER_AGENT = "SpiderFoot-MCP"
_EVENT_DETAILS = {row[0]: (bool(row[2]), row[3]) for row in SpiderFootDb.eventDetails}
QUERY_PROBE_TTL = 300.0
# Fallback mode only: total size of cached result lists, and the largest one cached.
CACHE_MAX_BYTES = 64 * 1024 * 1024
CACHE_MAX_ENTRY_BYTES = 16 * 1024 * 1024
# Characters older web UIs' /startscan HTML-escaped in targets before scanning them.
_ESCAPED_BY_OLDER_WEB_UI = ("'", "<", ">")
# Asked of /targettype once: a web UI that scans targets as typed reports "scantarget".
_PROBE_TARGET = "\"Conan O'Brien\""


def _unescape(value: typing.Any) -> typing.Any:
    return html.unescape(value) if isinstance(value, str) else value


def sql_literal(value: typing.Any) -> str:
    """Render a Python value as a SQLite literal for the /query endpoint."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise InvalidInputError("Numeric query parameters must be finite.")
        return repr(value)
    if isinstance(value, str):
        if "\x00" in value:
            raise InvalidInputError("Values must not contain NUL characters.")
        return "'" + value.replace("'", "''") + "'"
    raise TypeError(f"Unsupported SQL parameter type: {type(value).__name__}")


def inline_sql(sql: str, params: typing.Sequence[typing.Any]) -> str:
    """Replace each ``?`` placeholder with a safely quoted literal."""
    parts = sql.split("?")
    if len(parts) - 1 != len(params):
        raise ValueError(f"SQL has {len(parts) - 1} placeholders but {len(params)} parameters were given")
    out = [parts[0]]
    for literal, rest in zip((sql_literal(p) for p in params), parts[1:]):
        out.append(literal)
        out.append(rest)
    return "".join(out)


def validate_base_url(url: str) -> str:
    """Accept http(s)://host[:port][/root] without credentials, query or fragment."""
    parsed = urllib.parse.urlsplit(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid SpiderFoot URL {url!r}: expected http://host:port")
    if parsed.username or parsed.password:
        raise ValueError("Do not put credentials in the URL; set SPIDERFOOT_WEB_USERNAME and SPIDERFOOT_WEB_PASSWORD.")
    if parsed.query or parsed.fragment:
        raise ValueError(f"Invalid SpiderFoot URL {url!r}: query strings and fragments are not allowed")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def _start_hint(base_url: str) -> str:
    """How to start a web UI at ``base_url`` (only for plain http://host:port URLs)."""
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "http" or parsed.path:
        return "Is it running, and is --url correct?"
    host = parsed.hostname or "127.0.0.1"
    if ":" in host:
        host = f"[{host}]"
    return f"Is it running (python3 sf.py -l {host}:{parsed.port or 80}), and is --url correct?"


class WebBackend(Backend):
    """Backend for a running SpiderFoot web UI."""

    kind = "web"
    can_start_scans = True
    can_stop_scans = True
    can_set_false_positive = True
    can_delete_scans = True

    def __init__(self, base_url: str = "http://127.0.0.1:5001", username: typing.Optional[str] = None,
                 password: typing.Optional[str] = None, verify_tls: bool = True, timeout: float = 30.0,
                 catalog: typing.Optional[ModuleCatalog] = None, cache_ttl: float = 30.0) -> None:
        super().__init__(catalog)
        self.base_url = validate_base_url(base_url)
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
        self._session.verify = verify_tls
        self._authenticated = bool(username)
        if username:
            self._session.auth = requests.auth.HTTPDigestAuth(username, password or "")
        self._cache_ttl = cache_ttl
        self._rows_cache: typing.Dict[tuple, typing.Tuple[float, int, typing.Any]] = {}
        self._rows_lock = threading.Lock()
        self._keys_cache: typing.Optional[typing.Tuple[float, dict]] = None
        self._query_state: typing.Optional[typing.Tuple[float, bool]] = None
        self._targets_as_typed: typing.Optional[bool] = None

    # ------------------------------------------------------------ plumbing

    def _request(self, path: str, params: typing.Optional[dict] = None, data: typing.Optional[dict] = None,
                 timeout: typing.Optional[float] = None) -> typing.Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        method = "POST" if data is not None else "GET"
        try:
            # Never follow a redirect: the web UI's API answers in place, and
            # the digest-auth hook would otherwise answer a challenge from
            # wherever the redirect leads (and a POST would turn into a GET).
            r = self._session.request(method, url, params=params, data=data, timeout=timeout or self.timeout,
                                      allow_redirects=False)
        except requests.exceptions.SSLError:
            raise BackendUnavailableError(
                f"TLS verification failed for {self.base_url}; use --no-verify-tls for a self-signed certificate.") from None
        except requests.exceptions.Timeout:
            raise BackendUnavailableError(f"The SpiderFoot web UI at {self.base_url} did not answer /{path} in time.") from None
        except requests.exceptions.RequestException as e:
            raise BackendUnavailableError(
                f"Cannot reach the SpiderFoot web UI at {self.base_url} ({type(e).__name__}). "
                f"{_start_hint(self.base_url)}") from None

        if 300 <= r.status_code < 400:
            # Where it points is left out (a redirect target is not ours to
            # repeat); the configured URL does not reach the API, so say so.
            raise BackendUnavailableError(
                f"The web UI answered /{path} with a redirect (HTTP {r.status_code}), which its API never sends; "
                f"nothing was followed. Check --url ({self.base_url}): the scheme (http or https), host, port "
                "and the web UI's root path must match what SpiderFoot serves.")
        if r.status_code == 401:
            hint = "check SPIDERFOOT_WEB_USERNAME / SPIDERFOOT_WEB_PASSWORD" if self._authenticated else \
                "the web UI requires a login: set SPIDERFOOT_WEB_USERNAME and SPIDERFOOT_WEB_PASSWORD"
            raise BackendUnavailableError(f"Authentication to the SpiderFoot web UI failed (HTTP 401); {hint}.")

        payload: typing.Any = None
        parsed = False
        try:
            payload = r.json()
            parsed = True
        except ValueError:
            pass

        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            message = str(payload["error"].get("message") or "request failed")[:300]
            status = str(payload["error"].get("http_status") or r.status_code)
            if status.startswith("404"):
                raise NotFoundError(message)
            if status.startswith("400"):
                raise OperationNotAllowedError(message)
            raise BackendError(f"The web UI reported an error for /{path}: {message}")
        if r.status_code == 404:
            raise BackendError(f"The web UI has no /{path} endpoint (HTTP 404); it may be an incompatible SpiderFoot version.")
        if r.status_code >= 400:
            raise BackendError(f"The web UI returned HTTP {r.status_code} for /{path}.")
        if not parsed:
            raise BackendError(f"The web UI returned a non-JSON response for /{path}.")
        return payload

    def _query_available(self) -> bool:
        """Whether the web UI answers SELECTs on /query (probed, then cached for five minutes)."""
        now = time.monotonic()
        state = self._query_state
        if state and now - state[0] < QUERY_PROBE_TTL:
            return state[1]
        try:
            rows = self._request("query", data={"query": "SELECT 1 AS ok"})
            ok = isinstance(rows, list) and bool(rows) and isinstance(rows[0], dict) and rows[0].get("ok") == 1
        except BackendUnavailableError:
            raise
        except BackendError as e:
            if "HTTP 5" in str(e) or "reported an error" in str(e):
                raise  # a server-side failure (database locked ...) is not a missing endpoint; probe again next time
            ok = False
        except SpiderFootMCPError:
            ok = False
        self._query_state = (now, ok)
        return ok

    def _select(self, sql: str, params: typing.Sequence[typing.Any]) -> typing.List[dict]:
        if not sql.startswith("SELECT"):
            raise BackendError("Only SELECT statements are allowed.")
        try:
            rows = self._request("query", data={"query": inline_sql(sql, params)})
        except BackendError as e:
            if "no /query endpoint" in str(e):
                self._query_state = (time.monotonic(), False)
                raise BackendError(
                    "This SpiderFoot web UI has no /query endpoint, which result provenance and graph walks need; "
                    "use the direct backend (--db) for those tools.") from None
            raise
        except (NotFoundError, OperationNotAllowedError) as e:
            raise BackendError(f"The web UI rejected a read query: {e}") from None
        if not isinstance(rows, list):
            raise BackendError("Unexpected /query response from the web UI.")
        return [r for r in rows if isinstance(r, dict)]

    def _cached(self, key: tuple, cacheable: bool, build: typing.Callable[[], typing.Tuple[typing.Any, int]]) -> typing.Any:
        """Fallback mode: cache a mapped list (with its approximate size) for finished scans."""
        now = time.monotonic()
        if cacheable:
            with self._rows_lock:
                hit = self._rows_cache.get(key)
                if hit and now - hit[0] < self._cache_ttl:
                    return hit[2]
        value, size = build()
        if cacheable and size <= CACHE_MAX_ENTRY_BYTES:
            with self._rows_lock:
                while self._rows_cache and sum(e[1] for e in self._rows_cache.values()) + size > CACHE_MAX_BYTES:
                    oldest = min(self._rows_cache, key=lambda k: self._rows_cache[k][0])
                    del self._rows_cache[oldest]
                self._rows_cache[key] = (now, size, value)
        return value

    def _invalidate(self) -> None:
        """Forget cached result rows (after anything that changes them)."""
        with self._rows_lock:
            self._rows_cache.clear()

    # ---------------------------------------------------------------- info

    def describe(self) -> dict:
        return {"backend": "web", "url": self.base_url, "authenticated": self._authenticated}

    def health(self) -> dict:
        via = "/query" if self._query_available() else "JSON endpoints (this web UI has no /query endpoint)"
        return {"reads_via": via}

    def version(self) -> typing.Optional[str]:
        data = self._request("ping")
        if isinstance(data, list) and len(data) > 1 and data[0] == "SUCCESS":
            return str(data[1])
        raise BackendError("Unexpected /ping response from the web UI.")

    # --------------------------------------------------------------- scans

    def list_scans(self):
        if self._query_available():
            return super().list_scans()
        rows = self._request("scanlist")
        if not isinstance(rows, list):
            raise BackendError("Unexpected /scanlist response from the web UI.")
        scans = []
        for r in rows:
            if not isinstance(r, list) or len(r) < 9:
                continue
            scans.append(scan_record(r[0], _unescape(r[1]), r[2], r[6], shaping.web_time_to_iso(r[3]),
                                     shaping.web_time_to_iso(r[4]), shaping.web_time_to_iso(r[5]),
                                     _safe_int(r[7]), r[8] if isinstance(r[8], dict) else None))
        scans.sort(key=lambda s: s["created"] or "", reverse=True)
        return scans

    def scan_meta(self, scan_id):
        if self._query_available():
            return super().scan_meta(scan_id)
        r = self._request("scanstatus", params={"id": scan_id})
        if not isinstance(r, list) or len(r) < 6:
            raise NotFoundError(f"Scan {scan_id} does not exist. Use list_scans to see available scans.")
        risk = r[6] if len(r) > 6 and isinstance(r[6], dict) else None
        return scan_record(scan_id, _unescape(r[0]), r[1], r[5], shaping.web_time_to_iso(r[2]),
                           shaping.web_time_to_iso(r[3]), shaping.web_time_to_iso(r[4]), None, risk)

    def scan_type_counts(self, scan_id):
        if self._query_available():
            return super().scan_type_counts(scan_id)
        rows = self._request("scansummary", params={"id": scan_id, "by": "type"})
        out = []
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, list) or len(r) < 5 or r[0] == "ROOT":
                continue
            out.append({"type": r[0], "description": r[1], "count": _safe_int(r[3]),
                        "unique_values": _safe_int(r[4]), "false_positives": None,
                        "last_seen": shaping.web_time_to_iso(r[2])})
        out.sort(key=lambda t: (-(t["count"] or 0), t["type"]))
        return out

    def scan_modules(self, scan_id):
        if self._query_available():
            return super().scan_modules(scan_id)
        data = self._request("scanopts", params={"id": scan_id})
        config = data.get("config") if isinstance(data, dict) else None
        if not isinstance(config, dict):
            return None
        mods = config.get("_modulesenabled")  # read only this key: the scan config also holds API keys
        if isinstance(mods, list):
            return sorted(str(m) for m in mods if m)
        if isinstance(mods, str) and mods:
            return sorted(m for m in mods.split(",") if m)
        return None

    def false_positive_count(self, scan_id):
        if self._query_available():
            return super().false_positive_count(scan_id)
        return None

    # ------------------------------------------------------------- results

    def _scan_done(self, scan_id: str) -> bool:
        return self.scan_meta(scan_id)["status"] in shaping.DONE_STATUSES

    @staticmethod
    def _result_row(r: list) -> dict:
        # /scaneventresults: lastseen, data, source data, module, confidence, visibility, risk, hash, fp, parent fp, type
        return {"id": r[7], "type": r[10], "value": _unescape(r[1]), "module": r[3], "confidence": r[4],
                "visibility": r[5], "risk": r[6], "fp": r[8], "source_value": _unescape(r[2]),
                "seen": shaping.web_time_to_iso(r[0])}

    def _all_results(self, scan_id: str, event_type: typing.Optional[str]) -> typing.List[dict]:
        """Fallback: every result row of a scan, mapped and sorted (cached for finished scans)."""
        params = {"id": scan_id, "eventType": event_type or "ALL"}

        def build():
            # Never send filterfp: sfwebui.scaneventresults() passes it positionally into
            # SpiderFootDb.scanResultEvent()'s srcModule parameter, which then matches nothing.
            rows = self._request("scaneventresults", params=params)
            mapped = [self._result_row(r) for r in rows if isinstance(r, list) and len(r) >= 11 and r[10] != "ROOT"]
            mapped.sort(key=lambda m: (m["type"] or "", m["value"] or "", m["id"] or ""))
            return mapped, sum(len(m["value"] or "") + len(m["source_value"] or "") + 200 for m in mapped)

        return self._cached(("results", scan_id, params["eventType"]), self._scan_done(scan_id), build)

    def results(self, scan_id, event_type, include_fp, limit, offset, max_len):
        if self._query_available():
            return super().results(scan_id, event_type, include_fp, limit, offset, max_len)
        mapped = self._all_results(scan_id, event_type)
        if not include_fp:
            mapped = [m for m in mapped if not _safe_int(m["fp"])]
        page = mapped[offset:offset + limit]
        return [event_record(m, max_len, source_len=min(max_len, 200)) for m in page], len(mapped)

    def unique_results(self, scan_id, event_type, include_fp, limit, offset, max_len):
        if self._query_available():
            return super().unique_results(scan_id, event_type, include_fp, limit, offset, max_len)
        params = {"id": scan_id, "eventType": event_type or "ALL"}
        if not include_fp:
            params["filterfp"] = "1"

        def build():
            rows = self._request("scaneventresultsunique", params=params)
            items = []
            for r in rows if isinstance(rows, list) else []:
                if not isinstance(r, list) or len(r) < 3 or r[1] == "ROOT":
                    continue
                items.append({"type": r[1], "value": _unescape(r[0]), "count": _safe_int(r[2]) or 0})
            items.sort(key=lambda i: (-i["count"], i["type"], i["value"] or ""))
            return items, sum(len(i["value"] or "") + 80 for i in items)

        items = self._cached(("unique",) + tuple(sorted(params.items())), self._scan_done(scan_id), build)
        out = []
        for i in items[offset:offset + limit]:
            item = {"type": i["type"]}
            item.update(shaping.clip(i["value"], max_len))
            item["count"] = i["count"]
            out.append(item)
        return out, len(items)

    def search(self, value, event_type, scan_id, include_fp, limit, offset, max_len):
        if self._query_available():
            return super().search(value, event_type, scan_id, include_fp, limit, offset, max_len)
        scans = [self.scan_meta(scan_id)] if scan_id else self.list_scans()
        searched = scans[:shaping.MAX_SEARCH_SCANS]
        hits = []
        for scan in searched:
            params = {"id": scan["id"], "value": f"*{value}*"}
            if event_type:
                params["eventType"] = event_type
            rows = self._request("search", params=params)
            for r in rows if isinstance(rows, list) else []:
                # /search: lastseen, data, source data, module, confidence, visibility, risk, hash,
                #          type description, type category, type, fp, parent fp
                if not isinstance(r, list) or len(r) < 13 or r[10] == "ROOT":
                    continue
                data = _unescape(r[1])
                if not validate.casefold_match(value, data):
                    continue  # the web UI also matches on the source value; we match the result itself
                if not include_fp and _safe_int(r[11]):
                    continue
                hits.append({"scan_id": scan["id"], "scan_name": scan.get("name"), "id": r[7], "type": r[10],
                             "value": data, "module": r[3], "confidence": r[4], "visibility": r[5], "risk": r[6],
                             "fp": r[11], "seen": shaping.web_time_to_iso(r[0])})
        hits.sort(key=lambda h: (h["seen"] or "", h["id"] or ""), reverse=True)
        out = []
        for h in hits[offset:offset + limit]:
            item = {"scan_id": h["scan_id"], "scan_name": shaping.clip_str(h["scan_name"], 120)}
            item.update(event_record(h, max_len))
            out.append(item)
        extra: dict = {"note": "This web UI has no /query endpoint: its /search folds only ASCII letters, so a "
                               "different case in non-ASCII letters (for example Ş/ş) is not matched."}
        if len(scans) > len(searched):
            extra.update({"scans_searched": len(searched), "scans_not_searched": len(scans) - len(searched)})
        return out, len(hits), extra

    def correlations(self, scan_id):
        if self._query_available():
            return super().correlations(scan_id)
        rows = self._request("scancorrelations", params={"id": scan_id})
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        out = []
        for r in rows if isinstance(rows, list) else []:
            # id, title, rule id, rule risk, rule name, rule description, rule logic, event count
            if not isinstance(r, list) or len(r) < 8:
                continue
            out.append({"id": r[0], "title": _unescape(r[1]), "rule_id": r[2], "rule_name": r[4], "risk": r[3],
                        "description": r[5], "event_count": _safe_int(r[7])})
        out.sort(key=lambda c: (order.get(c["risk"], 4), c["title"] or ""))
        return out

    def correlation_events(self, scan_id, correlation_id, limit, max_len):
        if self._query_available():
            return super().correlation_events(scan_id, correlation_id, limit, max_len)
        rows = self._request("scaneventresults", params={"id": scan_id, "correlationId": correlation_id})
        mapped = [self._result_row(r) for r in rows if isinstance(r, list) and len(r) >= 11]
        mapped.sort(key=lambda m: (m["type"] or "", m["value"] or ""))
        out = []
        for m in mapped[:max(limit, 0)]:
            m.pop("source_value", None)
            out.append(event_record(m, max_len))
        return out, len(mapped)

    def logs(self, scan_id, limit, offset, levels, max_len):
        if self._query_available():
            return super().logs(scan_id, limit, offset, levels, max_len)
        # Levels are filtered from /scanlog, which carries every level and row ids.
        # /scanerrors returns ERROR rows only (no CRITICAL), and the web UIs this
        # fallback serves (those without /query, i.e. older ones) answer it with [].
        params = {"id": scan_id}
        if not levels:
            params["limit"] = str(int(limit) + int(offset))
        rows = self._request("scanlog", params=params)
        matching = [r for r in rows if isinstance(r, list) and len(r) >= 4 and (not levels or r[2] in levels)] \
            if isinstance(rows, list) else []
        out = []
        for r in matching[offset:offset + limit]:
            # generated, component, type, message (HTML-escaped), rowid; newest first
            item = {"time": shaping.web_time_to_iso(r[0]), "level": r[2], "component": r[1]}
            clipped = shaping.clip(_unescape(r[3]), max_len)
            item["message"] = clipped.pop("value")
            item.update(clipped)
            out.append(item)
        return out, (len(matching) if levels else None)

    def _event_types(self):
        if self._query_available():
            return super()._event_types()
        rows = self._request("eventtypes")
        out = []
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, list) or len(r) < 2:
                continue
            raw, category = _EVENT_DETAILS.get(r[0], (None, None))
            out.append({"event": r[0], "description": r[1], "raw": raw, "category": category})
        out.sort(key=lambda t: t["event"])
        return out

    # ------------------------------------------------------- settings, keys

    def _optsraw_values(self) -> typing.Optional[dict]:
        """Fallback: settings from /optsraw, cached for five minutes.

        It is only used when /query is unavailable, that is with an older web
        UI, whose /optsraw also renews the token of its Settings form (a
        Settings page already open in a browser must then be reloaded before
        saving). This web UI keeps one token for the life of the server.
        """
        now = time.monotonic()
        if self._keys_cache and now - self._keys_cache[0] < 300:
            return self._keys_cache[1]
        try:
            data = self._request("optsraw")
        except BackendError:
            return None
        values = data[1].get("data") if isinstance(data, list) and len(data) > 1 and isinstance(data[1], dict) else None
        if not isinstance(values, dict):
            return None
        self._keys_cache = (now, values)
        return values

    def configured_options(self):
        if self._query_available():
            return super().configured_options()
        out = {}
        for key, value in (self._optsraw_values() or {}).items():
            # module.sfp_x.option -> sfp_x:option
            parts = str(key).split(".", 2)
            if len(parts) == 3 and parts[0] == "module":
                out[f"{parts[1]}:{parts[2]}"] = value
        return out

    def credential_values(self):
        if self._query_available():
            return super().credential_values()
        values = self._optsraw_values()
        if values is None:
            raise BackendUnavailableError("Could not read the web UI's settings, which are needed to keep API keys "
                                          "out of the output; check that /optsraw is reachable.")
        triples = []
        for key, value in values.items():
            parts = str(key).split(".", 2)
            if len(parts) == 3 and parts[0] == "module":
                triples.append((parts[1], parts[2], value))
            elif len(parts) == 2 and parts[0] == "global" and parts[1] in GLOBAL_CREDENTIAL_OPTIONS:
                triples.append(("GLOBAL", parts[1], value))
        return self._pick_secrets(triples)

    def module_list(self):
        remote = self._request("modules")
        configured = self.configured_options() if self._query_available() or self._optsraw_values() is not None else None
        local = self.catalog.modules()
        out = []
        for m in remote if isinstance(remote, list) else []:
            if not isinstance(m, dict) or not m.get("name"):
                continue
            name = m["name"]
            info = local.get(name)
            if info is None:
                out.append({"name": name, "title": name, "description": m.get("descr") or "",
                            "metadata_available": False, "api_key_set": None})
                continue
            item = dict(info)
            item.pop("internal", None)
            item["description"] = m.get("descr") or item["description"]
            if not info["key_options"] or configured is None:
                item["api_key_set"] = None
            else:
                item["api_key_set"] = keys_set(name, info["key_options"], configured, self.catalog.default_options(name))
            out.append(item)
        out.sort(key=lambda i: i["name"])
        return out

    # ------------------------------------------------------------ mutations

    def module_names(self) -> typing.List[str]:
        remote = self._request("modules")
        return [m["name"] for m in remote if isinstance(m, dict) and m.get("name")] if isinstance(remote, list) else []

    def _scans_targets_as_typed(self) -> bool:
        """Whether the web UI scans targets as typed (asked of /targettype once).

        Current web UIs validate targets and store them unchanged, and say so by
        reporting "scantarget" on /targettype. Older ones have no /targettype or
        no "scantarget", and HTML-escape ' < > in a target before scanning it.
        """
        if self._targets_as_typed is None:
            try:
                info = self._request("targettype", params={"target": _PROBE_TARGET})
            except (NotFoundError, OperationNotAllowedError):
                info = None
            except BackendError as e:
                if "no /targettype endpoint" not in str(e):
                    raise
                info = None
            self._targets_as_typed = isinstance(info, dict) and info.get("scantarget") == _PROBE_TARGET.strip('"')
        return self._targets_as_typed

    def start_scan(self, name, target, target_type, quoted_target, modules, event_types, use_case):
        if any(ch in target for ch in _ESCAPED_BY_OLDER_WEB_UI) and not self._scans_targets_as_typed():
            escaped = html.escape(target, quote=True).replace("&amp;", "&").replace("&quot;", '"')
            raise InvalidInputError(
                f"This SpiderFoot web UI is an older version that HTML-escapes the characters ' < > in scan targets, "
                f"so it would scan {escaped!r} instead of {target!r} and find nothing useful. Remove those "
                "characters from the target (for example search without the apostrophe), upgrade SpiderFoot, or "
                "use sfmcp's direct backend (--db --allow-scans), which passes the target to SpiderFoot unchanged.")
        selected = self.catalog.select_modules(modules=modules, event_types=event_types, use_case=use_case)
        data = {
            "scanname": name,
            "scantarget": quoted_target,
            "modulelist": ",".join(modules or []),
            "typelist": ",".join(event_types or []),
            "usecase": "" if not use_case else ("all" if use_case == "all" else use_case.capitalize()),
        }
        r = self._request("startscan", data=data, timeout=max(self.timeout, 90))
        if isinstance(r, list) and len(r) > 1:
            if r[0] == "SUCCESS":
                self.forget_secrets()
                return {"scan_id": str(r[1]), "status": "STARTING", "modules": len(selected) or None}
            raise InvalidInputError(f"The web UI refused to start the scan: {str(r[1])[:300]}")
        raise BackendError("Unexpected /startscan response from the web UI.")

    def stop_scan(self, scan_id):
        status = self.scan_meta(scan_id)["status"]
        if status in shaping.DONE_STATUSES:
            raise OperationNotAllowedError(f"Scan {scan_id} is already {status}; there is nothing to stop.")
        if status in STOPPING_STATUSES:
            return already_stopping(scan_id, status)  # say so, rather than "stop requested" again
        # The web UI stops a scan from creation until it ends, treats a stopping
        # scan as a no-op and explains any refusal (older ones only stopped
        # RUNNING and STARTING scans; their message is passed on as it is).
        self._request("stopscan", data={"id": scan_id})
        return {"scan_id": scan_id, "status": "ABORT-REQUESTED", "stop_requested": True,
                "note": "Stop requested: the scan ends ABORTED once its modules finish their current work; "
                        "poll get_scan until it has ended."}

    def set_false_positive(self, scan_id, result_ids, false_positive):
        meta = self.scan_meta(scan_id)
        if meta["status"] not in shaping.DONE_STATUSES:
            raise OperationNotAllowedError(
                f"Scan {scan_id} is {meta['status']}; false positives can only be set on finished scans.")
        before = None
        try:
            found = {r["id"] for r in self._events_by_ids(scan_id, result_ids, 16)}
            before = self.false_positive_count(scan_id)
        except BackendError:
            found = None  # /query unavailable: let the web UI apply the change unchecked
        if found is not None:
            missing = [i for i in result_ids if i not in found]
            if missing:
                raise NotFoundError(f"No result with id {missing[0]} in scan {scan_id}.")
        try:
            r = self._request("resultsetfp", data={"id": scan_id, "resultids": json.dumps(result_ids),
                                                    "fp": "1" if false_positive else "0"})
        finally:
            self._invalidate()
        if isinstance(r, list) and r:
            if r[0] == "SUCCESS":
                out = {"scan_id": scan_id, "false_positive": bool(false_positive), "requested": len(result_ids)}
                after = self.false_positive_count(scan_id) if before is not None else None
                if before is not None and after is not None:
                    total = sum(t.get("count") or 0 for t in self.scan_type_counts(scan_id))
                    out.update({"changed": abs(after - before), "false_positive_count": after,
                                "visible_result_count": total - after})
                else:
                    out["changed"] = None
                out["note"] = ("SpiderFoot applies the change to every descendant of the given results too, so "
                               "'changed' can be larger than 'requested'.")
                return out
            raise OperationNotAllowedError(f"The web UI did not apply the change: {str(r[1] if len(r) > 1 else r[0])[:300]}")
        raise BackendError("Unexpected /resultsetfp response from the web UI.")

    def delete_scan(self, scan_id):
        status = self.scan_meta(scan_id)["status"]
        if status in shaping.ACTIVE_STATUSES:
            # Checked here as well: older web UIs deleted scans that were
            # still being created or stopping. The web UI ends a scan whose
            # scanner process died when it is stopped (or at its start-up).
            raise OperationNotAllowedError(
                f"Scan {scan_id} is {status}: a scan that has not ended cannot be deleted. "
                + ("Wait until it is ABORTED, then delete it." if status in STOPPING_STATUSES else
                   "Stop it with stop_scan, wait until it has ended, then delete it.")
                + " If it never ends, SpiderFoot may be unable to tell whether its scanner is still running "
                  "(an older SpiderFoot started it); only an operator can delete such a scan, from the web UI "
                  "or with sfcli's delete --force.")
        # Never with force: forcing the deletion of a scan that may still be running is the operator's call.
        self._request("scandelete", data={"id": scan_id})
        self._invalidate()
        return {"scan_id": scan_id, "deleted": True}

    def close(self) -> None:
        self._session.close()


def _safe_int(value: typing.Any) -> typing.Optional[int]:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None
