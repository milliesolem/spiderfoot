# conftest.py
"""No Discord bot test may start a real scan: a scanner process would query real sources."""
import pytest


@pytest.fixture(autouse=True)
def _no_scanner_processes(monkeypatch):
    """The direct backend launches scanner processes with subprocess.Popen; here that fails at once.

    Tests that start scans replace the backend's start_scan, or Popen itself.
    """
    def refuse(*args, **kwargs):
        raise AssertionError("a Discord bot test tried to launch a scanner process")
    monkeypatch.setattr("spiderfoot.mcp.direct.subprocess.Popen", refuse)
