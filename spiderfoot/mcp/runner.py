# -*- coding: utf-8 -*-
"""Detached scan runner used by the direct backend (``sfmcp.py --db ... --allow-scans``).

Usage (normally only invoked by spiderfoot.mcp.direct)::

    python -m spiderfoot.mcp.runner --db=/path/spiderfoot.db --scan-id=ABCD1234 \
        --name="example.com" --target=example.com --target-type=INTERNET_NAME \
        --modules=sfp__stor_db,sfp_dnsresolve

It runs one scan in this process the same way the web UI does (same default
options, the user's saved settings and API keys from the database, the same
correlation rules) and writes everything to the given database. Every argument
is validated again here. SIGTERM or SIGINT sets the scan to ABORT-REQUESTED
(unless it has already ended), which the scanner picks up and turns into
ABORTED; a second signal exits immediately.
"""

import argparse
import logging
import os
import queue
import re
import signal
import sys
import typing

from sflib import SpiderFoot
from sfscan import SpiderFootScanner, requestScanStop, sweepOrphanedScans
from spiderfoot import SpiderFootCorrelator, SpiderFootDb, SpiderFootHelpers
from spiderfoot import config as spiderfoot_config
from spiderfoot.logger import logListenerSetup, logWorkerSetup

from .catalog import DEFAULT_CORRELATIONS_DIR, ModuleCatalog
from .validate import MODULE_NAME_RE, SCAN_ID_RE, TARGET_TYPES

_NAME_TYPES = ("HUMAN_NAME", "USERNAME")


def default_config(db_path: str) -> dict:
    """Global SpiderFoot options for a scan writing to ``db_path`` (spiderfoot.config, as sf.py uses)."""
    return spiderfoot_config.default_config(db_path)


def abort_handler(config: dict, scan_id: str) -> typing.Callable[[int, typing.Any], None]:
    """The SIGTERM/SIGINT handler: the first signal asks the scan to stop, a second exits now.

    The stop is requested only while the scan can still be stopped
    (sfscan.requestScanStop), so a signal arriving after the scan finished,
    while its correlations run, cannot leave it ABORT-REQUESTED for good.
    """
    aborting = {"requested": False}

    def request_abort(signum: int, frame: typing.Any) -> None:
        if aborting["requested"]:
            raise KeyboardInterrupt()
        aborting["requested"] = True
        try:
            requestScanStop(SpiderFootDb(config), scan_id)
        except Exception:  # noqa: BLE001
            raise KeyboardInterrupt() from None

    return request_abort


def parse_args(argv: typing.Optional[typing.List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="spiderfoot.mcp.runner", description="Run one SpiderFoot scan (used by sfmcp).")
    p.add_argument("--db", required=True)
    p.add_argument("--scan-id", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--target-type", required=True, choices=TARGET_TYPES)
    p.add_argument("--modules", required=True)
    args = p.parse_args(argv)

    if not SCAN_ID_RE.match(args.scan_id):
        p.error("invalid --scan-id")
    if not os.path.isfile(args.db):
        p.error("--db does not exist")
    if re.search(r"[\x00-\x1f\x7f]", args.name + args.target) or len(args.name) > 200 or len(args.target) > 255:
        p.error("invalid --name or --target")
    check = f'"{args.target}"' if args.target_type in _NAME_TYPES else args.target
    if SpiderFootHelpers.targetTypeFromString(check) != args.target_type:
        p.error("--target does not match --target-type")
    mods = [m for m in args.modules.split(",") if m]
    if not mods or any(not MODULE_NAME_RE.match(m) and m != "sfp__stor_db" for m in mods):
        p.error("invalid --modules")
    args.module_list = mods
    return args


def main(argv: typing.Optional[typing.List[str]] = None) -> int:
    args = parse_args(argv)

    catalog = ModuleCatalog()
    modules = catalog.raw_modules()
    missing = [m for m in args.module_list if m not in modules]
    if missing:
        print(f"Unknown or unloadable modules: {', '.join(missing)}", file=sys.stderr)
        return 2

    config = default_config(os.path.abspath(args.db))
    config["__modules__"] = modules

    log_queue: "queue.Queue[logging.LogRecord]" = queue.Queue()
    logListenerSetup(log_queue, config)
    logWorkerSetup(log_queue)
    log = logging.getLogger("spiderfoot.mcp.runner")

    dbh = SpiderFootDb(config, init=True)
    try:
        # Scans whose scanner died (a reboot, kill -9) would stay active for good: the direct backend
        # opens the database read-only, so its scanners end them, as the web UI does for its own.
        sweepOrphanedScans(dbh, log=log)
    except Exception as e:  # noqa: BLE001 - never stops this scan
        log.warning(f"Could not end scans whose scanner is gone: {e}")
    try:
        rules_raw = SpiderFootHelpers.loadCorrelationRulesRaw(DEFAULT_CORRELATIONS_DIR + "/", ["template.yaml"])
        config["__correlationrules__"] = SpiderFootCorrelator(dbh, rules_raw).get_ruleset() if rules_raw else []
    except Exception as e:  # noqa: BLE001 - correlations are optional for a scan
        log.error(f"Failed to load correlation rules, continuing without them: {e}")
        config["__correlationrules__"] = []

    config = SpiderFoot(config).configUnserialize(spiderfoot_config.saved_settings(dbh.configGet()), config)

    on_signal = abort_handler(config, args.scan_id)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    modlist = sorted(set(args.module_list) | {"sfp__stor_db"})
    try:
        SpiderFootScanner(args.name, args.scan_id, args.target, args.target_type, modlist, config)
    except Exception as e:  # noqa: BLE001
        log.error(f"Scan [{args.scan_id}] failed to start: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
