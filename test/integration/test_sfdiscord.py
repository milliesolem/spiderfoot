# test_sfdiscord.py
"""sfdiscord.py as a process: help, configuration errors and --check, without connecting to Discord.

Each run gets a private SPIDERFOOT_DATA and the MCP fixture database, and runs
under the offline guard; --check never contacts Discord.
"""
import os
import subprocess  # nosec B404
import sys

import pytest

from test.conftest import offline_guard_env
from test.unit.mcp.fixtures import build_scan_db

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUILD = "123456789012345678"
TOKEN = "MTIzNDU2Nzg5MDEyMzQ1Njc4.GabcDE.integration-token-0123456789"


@pytest.fixture
def env(tmp_path):
    environ = {k: v for k, v in os.environ.items() if not k.startswith("SPIDERFOOT_")}
    environ.update(offline_guard_env())
    environ["SPIDERFOOT_DATA"] = str(tmp_path)
    return environ


def sfdiscord(*args, env):
    proc = subprocess.run([sys.executable, os.path.join(REPO, "sfdiscord.py"), *args], capture_output=True,
                          text=True, env=env, timeout=120, cwd=REPO)  # nosec B603
    return proc.returncode, proc.stdout, proc.stderr


def test_help(env):
    code, out, _ = sfdiscord("--help", env=env)
    assert code == 0
    assert "SPIDERFOOT_DISCORD_TOKEN" in out and "--guild" in out and "--check" in out


def test_without_a_token_it_says_where_to_get_one(env):
    code, out, err = sfdiscord("--guild", GUILD, env=env)
    assert code == 2 and "set SPIDERFOOT_DISCORD_TOKEN" in err and out == ""


def test_check_against_a_database(env, tmp_path):
    db = str(tmp_path / "spiderfoot.db")
    build_scan_db(db)
    env.update(SPIDERFOOT_DISCORD_TOKEN=TOKEN, SPIDERFOOT_DISCORD_GUILDS=GUILD)
    code, out, err = sfdiscord("--db", db, "--allow-scans", "--public", "--check", env=env)
    assert code == 0, out + err
    assert "SpiderFoot        SpiderFoot " in out and ", reachable" in out
    assert "/sf-lookup /sf-results /sf-scan /sf-scans /sf-stop /sf-submit" in out
    assert "public, in the channel" in out
    assert TOKEN not in out + err
    assert "voice will NOT be supported" not in err
    assert not os.path.exists(tmp_path / "discord-watch.json")  # --check writes nothing
