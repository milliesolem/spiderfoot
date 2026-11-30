# -*- coding: utf-8 -*-
"""Scans started from Discord whose end someone is waiting to hear about.

The list is kept in a small JSON file (by default
$SPIDERFOOT_DATA/discord-watch.json), so a restart of the bot during a long
scan does not lose the message. It holds scan IDs and Discord channel and user
IDs, nothing else.
"""

import json
import logging
import os
import re
import threading
import typing

log = logging.getLogger("sfdiscord.watch")

_SCAN_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")


def _snowflake(value: typing.Any) -> typing.Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2 ** 64 else None


class Watchlist:
    """Scan ID -> where to send the end-of-scan message: channel_id, user_id and private (DM)."""

    def __init__(self, path: typing.Optional[str] = None) -> None:
        self.path = path
        self._items: typing.Dict[str, dict] = {}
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
        for scan_id, entry in (data.items() if isinstance(data, dict) else ()):
            if not isinstance(entry, dict) or not _SCAN_ID.match(str(scan_id)):
                continue
            user_id, channel_id = _snowflake(entry.get("user_id")), _snowflake(entry.get("channel_id"))
            if user_id:
                self._items[scan_id] = {"channel_id": channel_id, "user_id": user_id,
                                        "private": entry.get("private") is not False}

    def _save(self) -> None:
        if not self.path:
            return
        tmp = f"{self.path}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._items, f, sort_keys=True)
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("Could not save %s (%s); end-of-scan messages will not survive a restart.",
                        self.path, type(e).__name__)

    def add(self, scan_id: str, user_id: int, channel_id: typing.Optional[int], private: bool) -> None:
        with self._lock:
            self._items[scan_id] = {"channel_id": channel_id, "user_id": user_id, "private": bool(private)}
            self._save()

    def remove(self, scan_id: str) -> None:
        with self._lock:
            if self._items.pop(scan_id, None) is not None:
                self._save()

    def items(self) -> typing.List[typing.Tuple[str, dict]]:
        with self._lock:
            return [(k, dict(v)) for k, v in self._items.items()]

    def __contains__(self, scan_id: object) -> bool:
        return scan_id in self._items

    def __len__(self) -> int:
        return len(self._items)
