"""Start-up hook for the Python processes a test starts while SF_OFFLINE=1.

test/conftest.py puts this directory first on PYTHONPATH when SF_OFFLINE=1,
so Python imports this module when any child interpreter starts (sf.py,
sfcli.py and the MCP server run with subprocess, scanners the web UI starts
with multiprocessing's "spawn"). It installs the same network guard as the
test process; see sf_offline_guard.py. It does nothing without SF_OFFLINE=1,
and a process started with -I or -E ignores PYTHONPATH and is not guarded.
"""

try:
    import sf_offline_guard
except ImportError:  # pragma: no cover - this directory is always on the path with us
    pass
else:
    sf_offline_guard.install_child_guard()
