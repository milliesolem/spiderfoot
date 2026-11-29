# test_spiderfootdb_lifecycle.py
"""Scan lifecycle support in SpiderFootDb: conditional status updates, the
seed type of a scan, and SpiderFootScannerLock (a scanner's proof of life)."""
import json
import os
import signal
import subprocess
import sys
import textwrap
import time

import pytest

from spiderfoot import SpiderFootDb, SpiderFootEvent
from spiderfoot.db import SpiderFootScannerLock

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="flock(2) is POSIX only")

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


@pytest.fixture
def db(tmp_path):
    dbh = SpiderFootDb({'__database': str(tmp_path / "spiderfoot.db")}, init=True)
    yield dbh
    dbh.close()


def _scan(dbh, scan_id="SCAN0001", status=None):
    dbh.scanInstanceCreate(scan_id, "a scan", "example.com")
    if status:
        dbh.scanInstanceSet(scan_id, status=status)
    return scan_id


def _status(dbh, scan_id):
    row = dbh.scanInstanceGet(scan_id)
    return row[5] if row else None


# ---------------------------------------------------------------- conditional status updates

def test_scanInstanceSet_says_whether_it_changed_a_scan(db):
    scan_id = _scan(db)
    assert db.scanInstanceSet(scan_id, status="RUNNING") is True
    assert _status(db, scan_id) == "RUNNING"
    assert db.scanInstanceSet("NOSUCHID", status="RUNNING") is False


def test_scanInstanceSet_whenStatusIn_updates_only_a_matching_scan(db):
    scan_id = _scan(db, status="RUNNING")
    assert db.scanInstanceSet(scan_id, status="ABORT-REQUESTED", whenStatusIn=["CREATED", "RUNNING"]) is True
    assert _status(db, scan_id) == "ABORT-REQUESTED"
    assert db.scanInstanceSet(scan_id, ended=1234000, status="ERROR-FAILED", whenStatusIn=("RUNNING",)) is False
    row = db.scanInstanceGet(scan_id)
    assert (row[4], row[5]) == (0, "ABORT-REQUESTED")  # neither the end time nor the status was written


def test_scanInstanceSet_whenStatusNotIn_leaves_those_statuses_alone(db):
    scan_id = _scan(db, status="ABORT-REQUESTED")
    assert db.scanInstanceSet(scan_id, started=5000, status="RUNNING", whenStatusNotIn={"ABORT-REQUESTED", "ABORTING"}) is False
    row = db.scanInstanceGet(scan_id)
    assert (row[3], row[5]) == (0, "ABORT-REQUESTED")
    db.scanInstanceSet(scan_id, status="STARTING")
    assert db.scanInstanceSet(scan_id, started=5000, status="RUNNING", whenStatusNotIn={"ABORT-REQUESTED", "ABORTING"}) is True
    row = db.scanInstanceGet(scan_id)
    assert (row[3], row[5]) == (5, "RUNNING")


def test_scanInstanceSet_both_conditions_and_empty_sets(db):
    scan_id = _scan(db, status="RUNNING")
    assert db.scanInstanceSet(scan_id, status="X", whenStatusIn=["RUNNING", "STARTED"], whenStatusNotIn=["RUNNING"]) is False
    assert db.scanInstanceSet(scan_id, status="X", whenStatusIn=[]) is False  # nothing qualifies
    assert db.scanInstanceSet(scan_id, status="FINISHED", whenStatusNotIn=[]) is True  # no restriction
    assert _status(db, scan_id) == "FINISHED"


def test_scanInstanceSet_conditions_must_be_collections_of_str(db):
    scan_id = _scan(db)
    for bad in ["RUNNING", [1], {"RUNNING": None, 2: None}]:
        with pytest.raises(TypeError):
            db.scanInstanceSet(scan_id, status="X", whenStatusIn=bad)
        with pytest.raises(TypeError):
            db.scanInstanceSet(scan_id, status="X", whenStatusNotIn=bad)
    assert _status(db, scan_id) == "CREATED"


def test_scanInstancesWithStatus(db):
    _scan(db, "SCANA", "RUNNING")
    _scan(db, "SCANB", "FINISHED")
    _scan(db, "SCANC", "ABORT-REQUESTED")
    assert db.scanInstancesWithStatus(["RUNNING", "ABORT-REQUESTED"]) == [["SCANA", "RUNNING"], ["SCANC", "ABORT-REQUESTED"]]
    assert db.scanInstancesWithStatus(()) == []
    with pytest.raises(TypeError):
        db.scanInstancesWithStatus("RUNNING")


# ---------------------------------------------------------------- the seed of a scan

def _seed(db, scan_id, target, etype):
    """Store what the scanner stores when it starts: ROOT, then the target as typed."""
    root = SpiderFootEvent("ROOT", target, "", None)
    db.scanEventStore(scan_id, root)
    seed = SpiderFootEvent(etype, target, "SpiderFoot UI", root)
    db.scanEventStore(scan_id, seed)
    return root


def test_scanSeedType_reads_the_type_the_scan_seeded(db):
    scan_id = _scan(db, "USERSCAN")
    _seed(db, scan_id, "12345", "USERNAME")
    assert db.scanSeedType(scan_id) == "USERNAME"


def test_scanSeedType_skips_the_domain_name_seed_of_a_host_name(db):
    scan_id = _scan(db, "HOSTSCAN")
    root = _seed(db, scan_id, "example.com", "INTERNET_NAME")
    db.scanEventStore(scan_id, SpiderFootEvent("DOMAIN_NAME", "example.com", "SpiderFoot UI", root))
    assert db.scanSeedType(scan_id) == "INTERNET_NAME"


def test_scanSeedType_is_None_without_a_seed(db):
    scan_id = _scan(db, "EMPTY")
    assert db.scanSeedType(scan_id) is None
    # results of modules do not count, nor does ROOT
    root = SpiderFootEvent("ROOT", "12345", "", None)
    db.scanEventStore(scan_id, root)
    db.scanEventStore(scan_id, SpiderFootEvent("USERNAME", "12345", "sfp_accounts", root))
    assert db.scanSeedType(scan_id) is None
    assert db.scanSeedType("NOSUCHID") is None
    with pytest.raises(TypeError):
        db.scanSeedType(None)


# ---------------------------------------------------------------- the scanner lock

def test_lock_files_live_beside_the_database(db):
    assert SpiderFootScannerLock.directory(db.path) == db.path + "-scanners"
    assert SpiderFootScannerLock.lockPath(db.path, "ABCD1234") == os.path.join(db.path + "-scanners", "ABCD1234.lock")
    for unsafe in ["../evil", "a/b", "", "x" * 65, "two words", None]:
        assert SpiderFootScannerLock.lockPath(db.path, unsafe) is None
        assert SpiderFootScannerLock.claim(db.path, unsafe) is None
        assert SpiderFootScannerLock.probe(db.path, unsafe) == (SpiderFootScannerLock.UNKNOWN, None)


def test_a_held_lock_proves_the_scanner_alive(db):
    lock = SpiderFootScannerLock.claim(db.path, "LIVE0001")
    assert lock is not None
    try:
        verdict, record = SpiderFootScannerLock.probe(db.path, "LIVE0001")
        assert verdict == SpiderFootScannerLock.ALIVE
        assert record["pid"] == os.getpid() and record["scan"] == "LIVE0001"
        # a second claim (the same scan ID twice) gets nothing
        assert SpiderFootScannerLock.claim(db.path, "LIVE0001") is None
        assert SpiderFootScannerLock.discard(db.path, "LIVE0001") is False
        assert os.path.exists(lock.path)
    finally:
        lock.release()
    assert not os.path.exists(lock.path)
    assert SpiderFootScannerLock.probe(db.path, "LIVE0001") == (SpiderFootScannerLock.UNKNOWN, None)
    lock.release()  # twice is harmless


def test_a_lock_nobody_holds_proves_the_scanner_dead(db):
    lock = SpiderFootScannerLock.claim(db.path, "DEAD0001")
    os.close(lock._fd)  # what the kernel does when the process dies: the file stays, the lock goes
    lock._fd = None
    verdict, record = SpiderFootScannerLock.probe(db.path, "DEAD0001")
    assert verdict == SpiderFootScannerLock.DEAD and record["pid"] == os.getpid()
    assert SpiderFootScannerLock.lockedScanIds(db.path) == ["DEAD0001"]
    assert SpiderFootScannerLock.discard(db.path, "DEAD0001") is True
    assert SpiderFootScannerLock.lockedScanIds(db.path) == []


def test_a_killed_scanner_process_is_proven_dead(db):
    code = textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {REPO!r})
        from spiderfoot.db import SpiderFootScannerLock
        lock = SpiderFootScannerLock.claim({db.path!r}, "KILLED01")
        print("ready" if lock else "no lock", flush=True)
        time.sleep(60)
    """)
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        assert SpiderFootScannerLock.probe(db.path, "KILLED01")[0] == SpiderFootScannerLock.ALIVE
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(10)
        verdict, record = SpiderFootScannerLock.probe(db.path, "KILLED01")
        assert verdict == SpiderFootScannerLock.DEAD
        assert record["pid"] == proc.pid
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
        proc.stdout.close()


def test_a_lock_written_on_another_machine_proves_nothing(db):
    lock = SpiderFootScannerLock.claim(db.path, "REMOTE01")
    path = lock.path
    os.close(lock._fd)
    lock._fd = None
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"scan": "REMOTE01", "pid": 1, "host": "elsewhere.invalid", "boot": "another-kernel"}, f)
    assert SpiderFootScannerLock.probe(db.path, "REMOTE01") == (
        SpiderFootScannerLock.UNKNOWN, {"scan": "REMOTE01", "pid": 1, "host": "elsewhere.invalid", "boot": "another-kernel"})
    # nor does a file that is not a record
    with open(path, "w", encoding="utf-8") as f:
        f.write("not json")
    assert SpiderFootScannerLock.probe(db.path, "REMOTE01") == (SpiderFootScannerLock.UNKNOWN, None)


def test_a_held_lock_proves_the_scanner_alive_whatever_its_file_says(db):
    # a live scanner whose record names another host (its host name changed
    # while it ran, with no boot ID to compare) or cannot be read: never
    # "unknown", which the web UI lets an operator delete with force
    code = textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {REPO!r})
        from spiderfoot.db import SpiderFootScannerLock
        lock = SpiderFootScannerLock.claim({db.path!r}, "MOVED001")
        print("ready" if lock else "no lock", flush=True)
        sys.stdin.readline()
        with open(lock.path, "w", encoding="utf-8") as f:
            f.write(sys.stdin.readline())
        print("written", flush=True)
        time.sleep(60)
    """)
    proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "ready"
        foreign = {"scan": "MOVED001", "pid": proc.pid, "host": "elsewhere.invalid", "boot": "another-kernel"}
        proc.stdin.write("go\n" + json.dumps(foreign) + "\n")
        proc.stdin.flush()
        assert proc.stdout.readline().strip() == "written"
        assert SpiderFootScannerLock.probe(db.path, "MOVED001") == (SpiderFootScannerLock.ALIVE, foreign)
        with open(SpiderFootScannerLock.lockPath(db.path, "MOVED001"), "w", encoding="utf-8") as f:
            f.write("not json")
        assert SpiderFootScannerLock.probe(db.path, "MOVED001") == (SpiderFootScannerLock.ALIVE, None)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(10)
        # gone, but nothing proves it here: unknown, as before
        assert SpiderFootScannerLock.probe(db.path, "MOVED001") == (SpiderFootScannerLock.UNKNOWN, None)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
        proc.stdin.close()
        proc.stdout.close()


def test_claim_never_keeps_a_lock_on_a_file_removed_under_it(db, monkeypatch):
    # discard() (the orphan sweep) may remove the file between claim()'s
    # open() and flock(): the lock taken must be on the file probe() sees
    import spiderfoot.db as sfdb
    real_flock = sfdb.fcntl.flock
    removed = []

    def flock(fd, op):
        if not removed:
            removed.append(True)
            os.unlink(SpiderFootScannerLock.lockPath(db.path, "RACED001"))
        return real_flock(fd, op)

    monkeypatch.setattr(sfdb.fcntl, "flock", flock)
    lock = SpiderFootScannerLock.claim(db.path, "RACED001")
    monkeypatch.setattr(sfdb.fcntl, "flock", real_flock)
    assert lock is not None and removed == [True]
    try:
        assert os.path.samestat(os.stat(lock.path), os.fstat(lock._fd))
        assert SpiderFootScannerLock.probe(db.path, "RACED001")[0] == SpiderFootScannerLock.ALIVE
    finally:
        lock.release()


def test_scanInstanceDelete_removes_a_dead_scanners_lock_file_only(db):
    scan_id = _scan(db, "GONE0001", "FINISHED")
    lock = SpiderFootScannerLock.claim(db.path, scan_id)
    os.close(lock._fd)
    lock._fd = None
    db.scanInstanceDelete(scan_id)
    assert not os.path.exists(lock.path)

    scan_id = _scan(db, "HELD0001", "FINISHED")
    held = SpiderFootScannerLock.claim(db.path, scan_id)
    try:
        db.scanInstanceDelete(scan_id)
        assert os.path.exists(held.path)  # a live process keeps its file
    finally:
        held.release()


def test_a_database_without_lock_files_works_as_before(db):
    assert SpiderFootScannerLock.lockedScanIds(db.path) == []
    scan_id = _scan(db, "OLDSCAN1", "RUNNING")
    assert SpiderFootScannerLock.probe(db.path, scan_id) == (SpiderFootScannerLock.UNKNOWN, None)
    assert db.scanInstanceDelete(scan_id) is True
    assert not os.path.exists(SpiderFootScannerLock.directory(db.path))


def test_lock_record_names_the_scanner(db):
    lock = SpiderFootScannerLock.claim(db.path, "NAMED001")
    try:
        with open(lock.path, encoding="utf-8") as f:
            record = json.load(f)
        assert set(record) == {"scan", "pid", "host", "boot", "since"}
        assert record["since"] <= time.time()
        assert oct(os.stat(lock.path).st_mode & 0o777) == oct(0o600)
    finally:
        lock.release()


def test_release_can_keep_the_file_as_proof_the_scanner_is_gone(db):
    # what a scanner does when it could not write its final status
    lock = SpiderFootScannerLock.claim(db.path, "KEPT0001")
    lock.release(remove=False)
    assert os.path.exists(lock.path)
    verdict, record = SpiderFootScannerLock.probe(db.path, "KEPT0001")
    assert verdict == SpiderFootScannerLock.DEAD and record["pid"] == os.getpid()
    lock.release()  # released already: the file stays
    assert os.path.exists(lock.path)
