import pytest

from test.unit.modules import harness


@pytest.fixture(autouse=True)
def _close_module_harnesses():
    """Lift the network block of any harness a test forgot to close."""
    yield
    while harness.OPEN:
        harness.OPEN[-1].close()
