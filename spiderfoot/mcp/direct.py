# -*- coding: utf-8 -*-
"""Direct backend: reads a SpiderFoot SQLite database without the web UI.

The database is always opened read-only (``file:...?mode=ro`` URI plus
``PRAGMA query_only``), so this process can never modify it.

Starting scans is optional (``--allow-scans``): the backend then launches
``python -m spiderfoot.mcp.runner`` as a detached process with an argument
list (no shell). That separate scanner process is the only writer; it uses
the same module selection rules as the web UI and records its results in the
same database. Stopping is possible only for scans started by this server
process, by signalling its runner, which then sets ABORT-REQUESTED itself.
False-positive flags and scan deletion need database writes and are therefore
only available through the web backend.
"""

import os
import pathlib
import signal
import sqlite3
import subprocess  # nosec B404 - argument lists only, never a shell
import sys
import threading
import time
import typing

from spiderfoot.helpers import SpiderFootHelpers

from . import shaping
from .backend import STOPPING_STATUSES, Backend, already_stopping
from .catalog import REPO_ROOT, ModuleCatalog
from .errors import (
    BackendError,
    BackendUnavailableError,
    InvalidInputError,
    OperationNotAllowedError,
)


# Environment variables never passed on to scanner processes.
_SECRET_ENV = ("SPIDERFOOT_MCP_TOKEN", "SPIDERFOOT_WEB_USERNAME", "SPIDERFOOT_WEB_PASSWORD", "SPIDERFOOT_DISCORD_TOKEN")


class DirectBackend(Backend):
    """Read-only SQLite access, optionally able to launch scans."""

    kind = "direct"

    def __init__(self, db_path: str, catalog: typing.Optional[ModuleCatalog] = None,
                 allow_scans: bool = False, python: str = sys.executable,
                 repo_root: str = REPO_ROOT, start_timeout: float = 30.0) -> None:
        super().__init__(catalog)
        self.db_path = os.path.abspath(os.path.expanduser(db_path))
        if not os.path.isfile(self.db_path):
            raise BackendUnavailableError(f"SpiderFoot database not found: {self.db_path}")
        self._uri = pathlib.Path(self.db_path).as_uri() + "?mode=ro"
        self.can_start_scans = bool(allow_scans)
        self.can_stop_scans = bool(allow_scans)
        self._python = python
        self._repo_root = repo_root
        self._start_timeout = start_timeout
        self._procs: typing.Dict[str, subprocess.Popen] = {}
        self._stopping: typing.Set[str] = set()
        self._procs_lock = threading.Lock()
        # Fail fast on an unreadable or non-SpiderFoot database.
        try:
            self._select("SELECT COUNT(*) AS n FROM tbl_scan_instance", [])
        except BackendError as e:
            raise BackendUnavailableError(f"{self.db_path} is not a readable SpiderFoot database ({e}).") from None

    # ------------------------------------------------------------ plumbing

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(self._uri, uri=True, timeout=10, check_same_thread=False)
        except sqlite3.Error as e:
            raise BackendUnavailableError(f"Cannot open SpiderFoot database read-only: {e}") from None
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn

    def _select(self, sql: str, params: typing.Sequence[typing.Any]) -> typing.List[dict]:
        if not sql.lstrip().upper().startswith("SELECT"):
            raise BackendError("Only SELECT statements are allowed.")
        conn = self._connect()
        try:
            return [dict(r) for r in conn.execute(sql, list(params)).fetchall()]
        except sqlite3.Error as e:
            raise BackendError(f"Database query failed: {e}") from None
        finally:
            conn.close()

    # ---------------------------------------------------------------- info

    def describe(self) -> dict:
        return {
            "backend": "direct",
            "database": self.db_path,
            "database_access": "read-only",
            "scans_launched_by": "detached scanner process (python -m spiderfoot.mcp.runner)" if self.can_start_scans else None,
        }

    def version(self) -> typing.Optional[str]:
        try:
            from spiderfoot import __version__
            return __version__
        except Exception:  # pragma: no cover
            return None

    # ------------------------------------------------------------ mutations

    def _reap(self) -> None:
        with self._procs_lock:
            for sid, proc in list(self._procs.items()):
                if proc.poll() is not None:
                    del self._procs[sid]
                    self._stopping.discard(sid)

    def start_scan(self, name, target, target_type, quoted_target, modules, event_types, use_case):
        if not self.can_start_scans:
            raise OperationNotAllowedError("Starting scans is disabled for the direct backend; restart sfmcp with --allow-scans.")
        modlist = self.catalog.select_modules(modules=modules, event_types=event_types, use_case=use_case)
        if not [m for m in modlist if not m.startswith("sfp__")]:
            raise InvalidInputError("Based on your criteria, no modules were selected.")
        for m in modlist:
            if self.catalog.get(m) is None:
                raise InvalidInputError(f"Module {m} is not available in this SpiderFoot checkout.")

        scan_id = SpiderFootHelpers.genScanInstanceId()
        log_dir = SpiderFootHelpers.logPath()
        log_file = os.path.join(log_dir, f"sfmcp-scan-{scan_id}.log")
        argv = [
            self._python, "-m", "spiderfoot.mcp.runner",
            f"--db={self.db_path}",
            f"--scan-id={scan_id}",
            f"--name={name}",
            f"--target={target}",
            f"--target-type={target_type}",
            f"--modules={','.join(modlist)}",
        ]
        env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV}
        try:
            with open(log_file, "ab") as errlog:
                proc = subprocess.Popen(  # nosec B603 - fixed argv list, validated values, no shell
                    argv, cwd=self._repo_root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=errlog, start_new_session=True, close_fds=True,
                )
        except OSError as e:
            raise BackendError(f"Could not launch the scanner process: {e.strerror or e}") from None
        with self._procs_lock:
            self._procs[scan_id] = proc

        deadline = time.monotonic() + self._start_timeout
        while time.monotonic() < deadline:
            rows = self._select("SELECT status FROM tbl_scan_instance WHERE guid = ?", [scan_id])
            if rows:
                self.forget_secrets()
                return {"scan_id": scan_id, "status": rows[0]["status"], "modules": len(modlist), "log_file": log_file}
            code = proc.poll()
            if code is not None:
                raise BackendError(f"The scanner process exited with code {code} before creating the scan; see {log_file}.")
            time.sleep(0.25)
        raise BackendError(f"The scan did not initialise within {int(self._start_timeout)}s; see {log_file}.")

    def stop_scan(self, scan_id):
        if not self.can_stop_scans:
            raise OperationNotAllowedError("Stopping scans is disabled for the direct backend; restart sfmcp with --allow-scans.")
        meta = self.scan_meta(scan_id)
        if meta["status"] in shaping.DONE_STATUSES:
            raise OperationNotAllowedError(f"Scan {scan_id} is already {meta['status']}; there is nothing to stop.")
        with self._procs_lock:
            # Signal the runner only once: its second SIGTERM means "exit now", not "stop".
            if scan_id in self._stopping or meta["status"] in STOPPING_STATUSES:
                return already_stopping(scan_id, meta["status"])
        self._reap()
        with self._procs_lock:
            proc = self._procs.get(scan_id)
        if proc is None:
            raise OperationNotAllowedError(
                f"Scan {scan_id} was not started by this MCP server process, so it cannot be stopped here; "
                "stop it from the SpiderFoot web UI or run sfmcp with the web backend (--url).")
        try:
            proc.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            raise OperationNotAllowedError(f"The scanner process for {scan_id} has already exited.") from None
        with self._procs_lock:
            self._stopping.add(scan_id)
        return {"scan_id": scan_id, "status": "ABORT-REQUESTED", "stop_requested": True,
                "note": "Stop sent to the scanner: the scan ends ABORTED once its modules finish their current "
                        "work (FINISHED if it had finished already); poll get_scan until it has ended."}

    def close(self) -> None:
        self._reap()

