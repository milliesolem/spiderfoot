import atexit
import importlib.util
import os
import re
import shutil
import sys
import tempfile
import threading

import pytest

from spiderfoot.config import default_config

# A trimmed copy of the public suffix list (source and date in its header;
# rebuild it with test/fixtures/trim_public_suffix_list.py). Tests read it
# instead of downloading https://publicsuffix.org/list/effective_tld_names.dat,
# SpiderFoot's '_internettlds' default.
PUBLIC_SUFFIX_LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "public_suffix_list.dat")


def _test_folder() -> str:
    """This test process's own directory, made once per process.

    Every pytest-xdist worker (PYTEST_XDIST_WORKER: gw0, gw1, ...) is its own
    process and gets its own empty directory, so no worker sees another's
    scans: every SpiderFootWebUi start-up sweeps its database for scans whose
    scanner is proven dead, and with one shared file (it used to be
    spiderfoot.test.db in the data directory) one worker's start-up could end
    the scans another worker's test was still checking. A second test run at
    the same time (another checkout, another agent) gets directories of its
    own too. The directory, and the scanner lock files SpiderFoot keeps
    beside the database, are removed when the process exits.

    Returns:
        str: path of this process's directory
    """
    worker = os.environ.get("PYTEST_XDIST_WORKER", "")
    label = worker if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", worker) else "main"
    folder = tempfile.mkdtemp(prefix=f"spiderfoot-test-{label}-")
    atexit.register(shutil.rmtree, folder, True)
    return folder


TEST_FOLDER = _test_folder()
TEST_DATABASE = os.path.join(TEST_FOLDER, "spiderfoot.test.db")

# SpiderFoot keeps its data, cache (the TLD list, module caches) and logs in
# $SPIDERFOOT_DATA, $SPIDERFOOT_CACHE and $SPIDERFOOT_LOGS, by default under
# ~/.spiderfoot. Tests use folders beside their database instead, so a run
# never reads or writes the user's own ~/.spiderfoot (a warm TLD cache there
# used to hide a download from publicsuffix.org). Subprocesses a test starts
# inherit these, unless the test gives them folders of their own. The cache
# is seeded with the bundled TLD list below (seed_offline_cache).
for _name, _sub in (("SPIDERFOOT_DATA", "data"), ("SPIDERFOOT_CACHE", "cache"), ("SPIDERFOOT_LOGS", "logs")):
    os.environ[_name] = os.path.join(TEST_FOLDER, _sub)
    os.makedirs(os.environ[_name], exist_ok=True)


def pytest_unconfigure(config):
    # atexit covers a process that ends without pytest's own clean-up
    shutil.rmtree(TEST_FOLDER, True)


def default_test_options() -> dict:
    """SpiderFoot's global options as tests see them.

    Built from spiderfoot.config.default_config(), so every global option an
    entry point gets (and the current default User-Agent) reaches the tests
    too. Only what tests need differently is overridden: their own database
    file (one per test process, see _test_folder), no logging to stdout, and
    the bundled public suffix list in place of the download ('@path' is read
    by SpiderFoot.optValueToData).

    Returns:
        dict: a new dict on every call
    """
    opts = default_config(TEST_DATABASE)
    opts['__logstdout'] = False
    opts['_internettlds'] = '@' + PUBLIC_SUFFIX_LIST
    return opts


def seed_offline_cache(cache_dir: str) -> str:
    """Pre-seed a SpiderFoot cache directory with the bundled TLD list.

    A SpiderFoot process (sf.py, the web UI, the MCP server) that a test
    starts as a subprocess reads its global options from default_config(),
    so it would download '_internettlds' from publicsuffix.org on its first
    scan. Point the subprocess's SPIDERFOOT_CACHE at a directory seeded here
    and the scanner's cacheGet("internet_tlds") finds the list instead. The
    entry is written by SpiderFoot.cachePut itself, so its file name and
    format are SpiderFoot's own and cannot drift from what cacheGet reads.

    The entry is fresh (now) and SpiderFoot keeps it for '_internettlds_cache'
    hours (72 by default), far longer than a test run.

    cachePut finds its directory through SpiderFootHelpers.cachePath(). For
    the call, cachePath() answers cache_dir in this thread only; every other
    thread (a web UI or scanner a test runs in this process) still gets its
    own, and SPIDERFOOT_CACHE is never changed, so it is safe to call while
    such threads run.

    Args:
        cache_dir (str): directory to seed; made if missing

    Returns:
        str: cache_dir
    """
    from unittest import mock

    from sflib import SpiderFoot
    from spiderfoot import SpiderFootHelpers

    os.makedirs(cache_dir, exist_ok=True)
    with open(PUBLIC_SUFFIX_LIST, encoding="utf-8") as fp:
        tld_data = fp.read()
    seeder = threading.get_ident()
    with _SEED_LOCK:
        cachePath = SpiderFootHelpers.cachePath

        def seedPath() -> str:
            return cache_dir if threading.get_ident() == seeder else cachePath()

        with mock.patch.object(SpiderFootHelpers, "cachePath", staticmethod(seedPath)):
            SpiderFoot({}).cachePut("internet_tlds", tld_data)
    return cache_dir


_SEED_LOCK = threading.Lock()


# This process's own cache starts with the TLD list too, so a scan run here,
# or in a subprocess that inherits SPIDERFOOT_CACHE (a scanner the web UI
# spawns, sf.py run with os.environ), finds it whatever ran before it. A test
# that gives a subprocess a cache of its own seeds that with seed_offline_cache.
seed_offline_cache(os.environ["SPIDERFOOT_CACHE"])


# --- SF_OFFLINE=1: fail any test that leaves the machine --------------------
#
# The unit and integration layers are offline: tests may use loopback (a
# local server, 127.0.0.1) and nothing else. With SF_OFFLINE=1 (CI sets it)
# an audit hook sees every socket connect, sendto and name lookup, blocks
# those that would leave the machine (they raise as if the network were down)
# and fails the test that made them, even when the code under test swallowed
# the error. It needs no network namespace, so it works on GitHub's runners.
# Python processes a test starts (sf.py, the MCP server, the web UI's spawned
# scanners) are guarded too, through test/fixtures/offline_guard on
# PYTHONPATH; see sf_offline_guard.py there. test/integration/modules and
# test/live need the internet and are not guarded.

OFFLINE = os.environ.get("SF_OFFLINE") == "1"
OFFLINE_GUARD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "offline_guard")


def _load_offline_guard():
    """sf_offline_guard, shared with sitecustomize.py when that already imported it."""
    module = sys.modules.get("sf_offline_guard")
    if module is None:
        spec = importlib.util.spec_from_file_location("sf_offline_guard", os.path.join(OFFLINE_GUARD_DIR, "sf_offline_guard.py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules["sf_offline_guard"] = module
        spec.loader.exec_module(module)
    return module


offline_guard = _load_offline_guard()
_CHILD_REPORTS = os.path.join(TEST_FOLDER, "offline-guard")


class _OfflineState:
    lock = threading.Lock()
    nodeid = None  # the guarded test running now, or None
    violations = []
    reported = 0
    child_offsets = {}
    previous_guarded = False


def _offline_layer(path) -> bool:
    """True for a test file under test/unit or test/integration, but not test/integration/modules."""
    parts = os.path.normpath(str(path)).split(os.sep)
    for i in range(len(parts) - 1):
        if parts[i] != "test":
            continue
        if parts[i + 1] == "unit":
            return True
        if parts[i + 1] == "integration":
            return parts[i + 2:i + 3] != ["modules"]
    return False


def _offline_audit(event: str, args: tuple) -> None:
    if not event.startswith("socket.") or _OfflineState.nodeid is None:
        return
    found = offline_guard.check(event, args)
    if found is None:
        return
    description, exc = found
    with _OfflineState.lock:
        if _OfflineState.nodeid is not None:
            _OfflineState.violations.append(f"{description} (thread {threading.current_thread().name})")
    raise exc


def _child_violations() -> list:
    """New lines the guarded child processes of this process wrote since the last call."""
    found = []
    try:
        names = sorted(os.listdir(_CHILD_REPORTS))
    except OSError:
        return found
    for name in names:
        offset = _OfflineState.child_offsets.get(name, 0)
        try:
            with open(os.path.join(_CHILD_REPORTS, name), "rb") as fp:
                fp.seek(offset)
                data = fp.read()
        except OSError:
            continue
        complete = data.rfind(b"\n") + 1
        if complete:
            _OfflineState.child_offsets[name] = offset + complete
            found += data[:complete].decode("utf-8", "replace").splitlines()
    return found


def offline_guard_env() -> dict:
    """The environment a child process needs to be guarded under SF_OFFLINE=1.

    A child inherits the guard through SF_OFFLINE, SF_OFFLINE_REPORT and
    PYTHONPATH. A test that builds a subprocess's environment from scratch
    (env={...} instead of dict(os.environ, ...)) drops them, and that child
    is not guarded; merge this in: env = {**offline_guard_env(), ...}.

    Returns:
        dict: those variables as this process has them (empty without SF_OFFLINE=1)
    """
    if not OFFLINE:
        return {}
    return {name: os.environ[name] for name in ("SF_OFFLINE", offline_guard.REPORT_ENV, "PYTHONPATH") if name in os.environ}


def _proxy_variables() -> list:
    """The proxy settings in the environment, as urllib.request.getproxies() (and so requests) reads them."""
    return sorted(name for name in os.environ if name.lower().endswith("_proxy") and name.lower() != "no_proxy")


if OFFLINE:
    # A proxy from the caller's environment (HTTPS_PROXY=http://127.0.0.1:3128)
    # would carry requests out while the guard saw only a loopback connect.
    # Without one, the lookup of the real host is what the guard sees.
    # Children inherit the environment without them too.
    for _name in _proxy_variables():
        del os.environ[_name]
    offline_guard.managed = True
    os.makedirs(_CHILD_REPORTS, exist_ok=True)
    os.environ[offline_guard.REPORT_ENV] = _CHILD_REPORTS
    os.environ["PYTHONPATH"] = os.pathsep.join(p for p in (OFFLINE_GUARD_DIR, os.environ.get("PYTHONPATH")) if p)
    sys.addaudithook(_offline_audit)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    guarded = OFFLINE and _offline_layer(item.path)
    if guarded:
        # A process an earlier guarded test started may have gone online
        # after that test ended: report it here rather than lose it. What a
        # process from an unguarded test (test/live) did is not reported.
        late = _child_violations()
        late = [f"{line} [from a process an earlier test in this worker started]"
                for line in late] if _OfflineState.previous_guarded else []
        with _OfflineState.lock:
            _OfflineState.violations = late
            _OfflineState.reported = 0
            _OfflineState.nodeid = item.nodeid
    try:
        yield
    finally:
        with _OfflineState.lock:
            _OfflineState.nodeid = None
        _OfflineState.previous_guarded = guarded


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if not OFFLINE or call.when not in ("setup", "call", "teardown"):
        return
    with _OfflineState.lock:
        if _OfflineState.nodeid != item.nodeid:
            return
        new = _OfflineState.violations[_OfflineState.reported:]
        _OfflineState.reported = len(_OfflineState.violations)
    new += _child_violations()
    if not new:
        return
    report = outcome.get_result()
    shown = new[:20] + ([f"... and {len(new) - 20} more"] if len(new) > 20 else [])
    text = ("SF_OFFLINE=1: this test used the network beyond loopback "
            "(test/unit and test/integration must stay offline):\n  " + "\n  ".join(shown))
    if report.failed:
        report.sections.append(("SF_OFFLINE network use", text))
    else:
        report.outcome = "failed"
        report.longrepr = text


@pytest.fixture(autouse=True)
def default_options(request):
    if request.cls is None:
        return

    request.cls.default_options = default_test_options()

    request.cls.web_default_options = {
        'root': '/'
    }

    # cli.server_baseurl names the host the CLI tests mock with responses
    # (test_spiderfootcli.py), never 127.0.0.1:5001, where a developer's own
    # SpiderFoot listens: a test that forgets to mock fails instead of reaching it.
    request.cls.cli_default_options = {
        "cli.debug": False,
        "cli.silent": False,
        "cli.color": True,
        "cli.output": "pretty",
        "cli.history": True,
        "cli.history_file": "",
        "cli.spool": False,
        "cli.spool_file": "",
        "cli.ssl_verify": True,
        "cli.username": "",
        "cli.password": "",
        "cli.server_baseurl": "http://sfcli.test:5001"
    }
