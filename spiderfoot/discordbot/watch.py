# -*- coding: utf-8 -*-
"""Scans and batches started from Discord whose end someone is waiting to hear about.

The list is kept in a small JSON file (by default
$SPIDERFOOT_DATA/discord-watch.json), so a restart of the bot during a long
scan does not lose the message, nor the targets of a batch still waiting for
a free slot. It holds scan IDs, Discord channel and user IDs, and a batch's
targets with their state, nothing else.
"""

import copy
import json
import logging
import os
import re
import threading
import typing

log = logging.getLogger("sfdiscord.watch")

_SCAN_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
BATCH_ID = re.compile(r"^[0-9A-F]{8}$")
ITEM_STATES = ("waiting", "starting", "started", "skipped", "failed", "cancelled")
FORMAT = 2


def _snowflake(value: typing.Any) -> typing.Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2 ** 64 else None


def _text(value: typing.Any, limit: int) -> typing.Optional[str]:
    return value[:limit] if isinstance(value, str) and value else None


def _number(value: typing.Any) -> float:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else 0


def _item(raw: typing.Any) -> typing.Optional[dict]:
    """One batch target from the file, or None when it is malformed."""
    if not isinstance(raw, dict) or raw.get("state") not in ITEM_STATES or not _text(raw.get("target"), 255):
        return None
    scan_id = raw.get("scan_id")
    if raw["state"] == "started" and not (isinstance(scan_id, str) and _SCAN_ID.match(scan_id)):
        return None
    if raw["state"] == "starting" and not _text(raw.get("name"), 100):
        return None
    return {"target": raw["target"][:255], "type": _text(raw.get("type"), 40), "state": raw["state"],
            "scan_id": scan_id if raw["state"] == "started" else None, "error": _text(raw.get("error"), 2000),
            "ended": raw.get("ended") is True, "status": _text(raw.get("status"), 40),
            "name": _text(raw.get("name"), 100), "since": _number(raw.get("since")),
            "attempts": int(_number(raw.get("attempts")))}


def _batch(raw: typing.Any) -> typing.Optional[dict]:
    if not isinstance(raw, dict) or not _snowflake(raw.get("user_id")) or not isinstance(raw.get("items"), list):
        return None
    items = [_item(i) for i in raw["items"]]
    if not items or None in items:
        return None
    return {"user_id": raw["user_id"], "channel_id": _snowflake(raw.get("channel_id")),
            "guild_id": _snowflake(raw.get("guild_id")), "use_case": _text(raw.get("use_case"), 20) or "passive",
            "items": items, "created": _number(raw.get("created")), "cancelled": raw.get("cancelled") is True}


class Watchlist:
    """Who to tell when a scan or a batch ends.

    Scans: scan ID -> channel_id, user_id and guild_id. Batches: batch ID ->
    user_id, channel_id, guild_id, use_case, created (epoch seconds), cancelled
    and items, each a target with its type, state (waiting, starting, started,
    skipped, failed or cancelled), scan_id once started, error, whether its scan
    has ended (ended, status), and while starting, the scan name it was given,
    since when, and how many attempts it took (name, since, attempts).
    """

    def __init__(self, path: typing.Optional[str] = None) -> None:
        self.path = path
        self._items: typing.Dict[str, dict] = {}
        self._batches: typing.Dict[str, dict] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            log.warning("Could not read %s (%s); scans started before this restart will not be announced.",
                        self.path, type(e).__name__)
            return
        if not isinstance(data, dict):
            return
        # The first format was the scans mapping alone.
        scans = data.get("scans") if data.get("format") == FORMAT else data
        batches = data.get("batches") if data.get("format") == FORMAT else None
        for scan_id, entry in (scans.items() if isinstance(scans, dict) else ()):
            if not isinstance(entry, dict) or not _SCAN_ID.match(str(scan_id)):
                continue
            user_id, channel_id = _snowflake(entry.get("user_id")), _snowflake(entry.get("channel_id"))
            if user_id:
                self._items[scan_id] = {"channel_id": channel_id, "user_id": user_id,
                                        "guild_id": _snowflake(entry.get("guild_id"))}
        for batch_id, raw in (batches.items() if isinstance(batches, dict) else ()):
            batch = _batch(raw) if BATCH_ID.match(str(batch_id)) else None
            if batch:
                self._batches[batch_id] = batch
            else:
                log.warning("Skipped a malformed batch %r in %s.", str(batch_id)[:20], self.path)

    def _save(self) -> None:
        if not self.path:
            return
        tmp = f"{self.path}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"format": FORMAT, "scans": self._items, "batches": self._batches}, f, sort_keys=True)
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("Could not save %s (%s); end-of-scan messages will not survive a restart.",
                        self.path, type(e).__name__)

    def add(self, scan_id: str, user_id: int, channel_id: typing.Optional[int],
            guild_id: typing.Optional[int] = None) -> None:
        with self._lock:
            self._items[scan_id] = {"channel_id": channel_id, "user_id": user_id, "guild_id": guild_id}
            self._save()

    def remove(self, scan_id: str) -> None:
        with self._lock:
            if self._items.pop(scan_id, None) is not None:
                self._save()

    def items(self) -> typing.List[typing.Tuple[str, dict]]:
        with self._lock:
            return [(k, dict(v)) for k, v in self._items.items()]

    def put_batch(self, batch_id: str, batch: dict) -> None:
        """Add a batch or replace it with an updated copy."""
        with self._lock:
            self._batches[batch_id] = copy.deepcopy(batch)
            self._save()

    def remove_batch(self, batch_id: str) -> None:
        with self._lock:
            if self._batches.pop(batch_id, None) is not None:
                self._save()

    def batch(self, batch_id: str) -> typing.Optional[dict]:
        with self._lock:
            found = self._batches.get(batch_id)
            return copy.deepcopy(found) if found is not None else None

    def batches(self) -> typing.List[typing.Tuple[str, dict]]:
        """Copies, oldest first: a batch is changed through put_batch."""
        with self._lock:
            ordered = sorted(self._batches.items(), key=lambda kv: (kv[1].get("created") or 0, kv[0]))
            return [(k, copy.deepcopy(v)) for k, v in ordered]

    def __contains__(self, scan_id: object) -> bool:
        return scan_id in self._items

    def __len__(self) -> int:
        return len(self._items)
