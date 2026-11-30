# test_cli.py
"""sfdiscord's command line: configuration errors, --check, and the token kept out of every output."""
import logging
import os
from unittest import mock

import discord
import pytest

from spiderfoot.discordbot import cli
from test.unit.discordbot.helpers import GUILD, ROLE, USER
from test.unit.mcp.fixtures import fixture_db

TOKEN = "MTIzNDU2Nzg5MDEyMzQ1Njc4.GabcDE.fake-token-for-tests_0123456789"


@pytest.fixture(autouse=True)
def _restore_logging():
    """main() configures the process's logging; put it back for the tests that run later."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    names = (*cli.QUIET_LOGGERS, "discord")
    levels = {name: logging.getLogger(name).level for name in names}
    try:
        yield
    finally:
        for handler in list(root.handlers):
            if handler not in handlers:
                root.removeHandler(handler)
        for handler in handlers:
            if handler not in root.handlers:
                root.addHandler(handler)
        root.setLevel(level)
        for name, saved in levels.items():
            logging.getLogger(name).setLevel(saved)


@pytest.fixture
def db(tmp_path):
    return fixture_db(tmp_path)[0]


def main(args, capsys, **environ):
    code = cli.main(args, environ=environ)
    out, err = capsys.readouterr()
    return code, out, err


class TestConfiguration:

    def test_a_server_is_required(self, capsys):
        code, _, err = main([], capsys, SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert code == 2 and "--guild <server ID>" in err and "Copy ID" in err

    @pytest.mark.parametrize("args,env,problem", [
        (["--guild", "my server"], {}, "Invalid --guild value 'my server'"),
        (["--guild", "12"], {}, "Invalid --guild value '12'"),
        ([], {"SPIDERFOOT_DISCORD_GUILDS": f"{GUILD},x"}, "Invalid --guild value 'x'"),
        (["--guild", str(GUILD), "--allow-role", "admins"], {}, "Invalid --allow-role value 'admins'"),
        (["--guild", str(GUILD), "--allow-user", "@me"], {}, "Invalid --allow-user value '@me'"),
        (["--guild", str(GUILD), "--link-base", "https://u:p@sf.example"], {}, "Do not put credentials in the URL"),
        (["--guild", str(GUILD), "--link-base", "ftp://sf.example"], {}, "Invalid SpiderFoot URL"),
        (["--guild", str(GUILD), "--max-active-scans", "-1"], {}, "--max-active-scans must be 0"),
        (["--guild", str(GUILD), "--url", "http://127.0.0.1:5001", "--db", "x.db"], {}, "either --url"),
        (["--guild", str(GUILD), "--allow-scans"], {}, "--allow-scans only applies"),
        (["--guild", str(GUILD), "--timeout", "0"], {}, "--timeout must be a number of seconds greater than 0"),
        (["--guild", str(GUILD), "--timeout", "nan"], {}, "--timeout must be a number of seconds greater than 0"),
    ])
    def test_errors(self, capsys, args, env, problem):
        code, _, err = main(args, capsys, SPIDERFOOT_DISCORD_TOKEN=TOKEN, **env)
        assert code == 2 and problem in err, err

    def test_the_token_is_required_and_never_taken_from_the_command_line(self, capsys):
        code, _, err = main(["--guild", str(GUILD)], capsys)
        assert code == 2 and "set SPIDERFOOT_DISCORD_TOKEN" in err
        with pytest.raises(SystemExit):
            cli.build_parser().parse_args(["--guild", str(GUILD), "--token", TOKEN])

    def test_a_token_with_spaces(self, capsys):
        code, _, err = main(["--guild", str(GUILD)], capsys, SPIDERFOOT_DISCORD_TOKEN="abc def")
        assert code == 2 and "must not contain spaces" in err and "abc def" not in err

    def test_settings_from_options_and_environment(self, tmp_path):
        args = cli.build_parser().parse_args(["--guild", f"{GUILD}", "--allow-role", str(ROLE), "--public",
                                              "--max-active-scans", "0", "--state", str(tmp_path / "w.json")])
        settings = cli.settings_from(args, {"SPIDERFOOT_DISCORD_GUILDS": f" {GUILD + 1}, ,{GUILD}",
                                            "SPIDERFOOT_DISCORD_USERS": str(USER),
                                            "SPIDERFOOT_PUBLIC_URL": "https://sf.example/"})
        assert settings.guilds == {GUILD, GUILD + 1}
        assert settings.roles == {ROLE} and settings.users == {USER}
        assert settings.public is True and settings.max_active_scans == 0
        assert settings.link_base == "https://sf.example"
        assert settings.state_path == str(tmp_path / "w.json")

    def test_the_state_file_defaults_to_the_data_directory(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SPIDERFOOT_DATA", str(tmp_path))
        settings = cli.settings_from(cli.build_parser().parse_args(["--guild", str(GUILD)]), {})
        assert settings.state_path == str(tmp_path / "discord-watch.json")
        assert settings.public is False and settings.max_active_scans == 3 and settings.link_base is None


class TestCheck:

    def test_check_lists_the_setup_without_the_token(self, capsys, db, tmp_path):
        code, out, err = main(["--guild", str(GUILD), "--db", db, "--allow-scans", "--allow-role", str(ROLE),
                               "--state", str(tmp_path / "w.json"), "--check"], capsys, SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert code == 0, out + err
        assert "/sf-lookup /sf-results /sf-scan /sf-scans /sf-stop /sf-submit" in out
        assert f"members with role {ROLE}" in out
        assert "private, to the person who ran the command" in out
        assert "Bot token         set" in out
        assert TOKEN not in out + err

    def test_check_fails_without_a_token_or_without_spiderfoot(self, capsys, db, tmp_path):
        code, out, _ = main(["--guild", str(GUILD), "--db", db, "--read-only", "--check"], capsys)
        assert code == 1 and "missing: set SPIDERFOOT_DISCORD_TOKEN" in out
        assert "/sf-lookup /sf-results /sf-scan /sf-scans\n" in out
        code, _, err = main(["--guild", str(GUILD), "--db", str(tmp_path / "none.db"), "--check"], capsys,
                            SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert code == 2 and "SpiderFoot database not found" in err

    def test_check_reports_a_web_ui_that_does_not_answer(self, capsys, tmp_path, monkeypatch):
        monkeypatch.setenv("SPIDERFOOT_DATA", str(tmp_path))
        # port 9 on loopback: nothing listens there, and the connection is refused at once
        code, out, _ = main(["--guild", str(GUILD), "--url", "http://127.0.0.1:9", "--check"], capsys,
                            SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert code == 1 and "SpiderFoot        unreachable: Cannot reach the SpiderFoot web UI" in out


class TestRun:

    def test_a_refused_token(self, capsys, db):
        with mock.patch("spiderfoot.discordbot.bot.SpiderFootBot.run", side_effect=discord.LoginFailure("bad")) as run:
            code, _, err = main(["--guild", str(GUILD), "--db", db], capsys, SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert code == 1 and "Discord refused the token" in err and TOKEN not in err
        assert run.call_args.args == (TOKEN,) and run.call_args.kwargs == {"log_handler": None}

    def test_the_token_leaves_the_process_environment(self, capsys, db, monkeypatch):
        monkeypatch.setenv("SPIDERFOOT_DISCORD_TOKEN", TOKEN)
        monkeypatch.setenv("SPIDERFOOT_DISCORD_GUILDS", str(GUILD))
        with mock.patch("spiderfoot.discordbot.bot.SpiderFootBot.run") as run:
            assert cli.main(["--db", db]) == 0
        assert run.call_args.args == (TOKEN,)
        assert "SPIDERFOOT_DISCORD_TOKEN" not in os.environ

    def test_discord_never_logs_below_info(self, capsys, db):
        with mock.patch("spiderfoot.discordbot.bot.SpiderFootBot.run"):
            main(["--guild", str(GUILD), "--db", db, "--log-level", "DEBUG"], capsys, SPIDERFOOT_DISCORD_TOKEN=TOKEN)
        assert logging.getLogger("discord").level == logging.INFO
        assert logging.getLogger("discord.http").getEffectiveLevel() == logging.INFO
        assert logging.getLogger().level == logging.DEBUG
