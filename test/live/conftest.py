"""Live source checks.

These tests talk to the real third-party services that modules depend on and
assert that the response shapes each module parses are still served. They
are skipped unless SF_LIVE=1, so the default test run stays offline:

    SF_LIVE=1 uv run pytest test/live -n 8

A failure here means a source changed or went away; the matching offline
test in test/unit/modules keeps the module's parsing logic pinned meanwhile.
Tests that need an API key read it from the environment (for example
SF_KEY_SHODAN) and skip when it is absent.
"""

import os

import pytest

from sflib import SpiderFoot
from spiderfoot.config import DEFAULT_USER_AGENT, default_config
from test.unit.modules import harness

LIVE = os.environ.get('SF_LIVE') == '1'
# The User-Agent scans send by default, so a source that starts refusing it
# shows up here.
UA = DEFAULT_USER_AGENT


def pytest_collection_modifyitems(config, items):
    if LIVE:
        return
    skip = pytest.mark.skip(reason='live source checks run only with SF_LIVE=1')
    for item in items:
        if 'test/live' in str(item.fspath).replace(os.sep, '/'):
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _close_module_harnesses():
    """Lift the network block of any ModuleHarness a live test left open.

    Live checks of tool wrappers (tool_userscanner, tool_ghunt) run the module
    in a ModuleHarness, which blocks sockets while it is open. A harness a test
    forgot to close would otherwise fail every live check that runs after it
    in the same worker.
    """
    yield
    while harness.OPEN:
        harness.OPEN[-1].close()


def live_key(name: str) -> str:
    """Return the API key in SF_KEY_<NAME>, or skip the test."""
    key = os.environ.get(f'SF_KEY_{name.upper()}', '')
    if not key:
        pytest.skip(f'SF_KEY_{name.upper()} not set')
    return key


def live_fetch(url: str, **kwargs) -> dict:
    """Fetch through SpiderFoot.fetchUrl with SpiderFoot's default options and user agent."""
    sf = SpiderFoot({**default_config(), '_fetchtimeout': 20, '__logging': False})
    kwargs.setdefault('timeout', 20)
    kwargs.setdefault('useragent', UA)
    return sf.fetchUrl(url, **kwargs)
