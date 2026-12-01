# test_watch.py
"""End-of-scan messages: the watchlist survives restarts, and each ended scan is announced once."""
import json
import logging
import os
import stat
from unittest import mock

import discord
import pytest

from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.discordbot import Watchlist
from spiderfoot.mcp.errors import BackendUnavailableError
from test.unit.discordbot.helpers import CHANNEL, GUILD, USER, attached, http_error, make_bot, run
from test.unit.mcp.fixtures import SCAN2_ID, SCAN_ID, fixture_db


BATCH = {"user_id": USER, "channel_id": CHANNEL, "guild_id": GUILD, "use_case": "passive", "created": 1.5,
         "cancelled": False, "items": [
             {"target": "jdoe", "type": "USERNAME", "state": "starting", "scan_id": None, "error": None,
              "ended": False, "status": None, "name": "jdoe · batch 0A1B2C3D/1", "since": 1.5, "attempts": 1},
             {"target": "x", "type": None, "state": "skipped", "scan_id": None, "error": "not a target", "ended": False,
              "status": None, "name": None, "since": 0, "attempts": 0},
         ]}


class TestWatchlist:

    def test_survives_a_restart(self, tmp_path):
        path = str(tmp_path / "watch.json")
        first = Watchlist(path)
        first.add("ABCD1234", user_id=USER, channel_id=CHANNEL)
        first.add("EFGH5678", user_id=USER, channel_id=None)
        first.remove("EFGH5678")
        first.remove("NEVER123")
        first.put_batch("0A1B2C3D", BATCH)
        again = Watchlist(path)
        assert again.items() == [("ABCD1234", {"channel_id": CHANNEL, "user_id": USER, "guild_id": None})]
        assert "ABCD1234" in again and len(again) == 1
        assert again.batches() == [("0A1B2C3D", BATCH)]
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert not os.path.exists(path + ".tmp")

    def test_batches_are_copies_kept_in_the_order_they_came(self, tmp_path):
        watchlist = Watchlist(str(tmp_path / "watch.json"))
        watchlist.put_batch("FFFFFFFF", dict(BATCH, created=1.0))
        watchlist.put_batch("00000000", dict(BATCH, created=2.0))
        batches = watchlist.batches()
        assert [b for b, _ in batches] == ["FFFFFFFF", "00000000"]
        batches[0][1]["items"][0]["state"] = "cancelled"
        assert watchlist.batch("FFFFFFFF")["items"][0]["state"] == "starting"
        assert [b for b, _ in Watchlist(watchlist.path).batches()] == ["FFFFFFFF", "00000000"]
        watchlist.remove_batch("FFFFFFFF")
        assert watchlist.batch("FFFFFFFF") is None and len(watchlist.batches()) == 1

    def test_reads_the_first_format(self, tmp_path):
        path = tmp_path / "watch.json"
        path.write_text(json.dumps({"ABCD1234": {"user_id": USER, "channel_id": CHANNEL, "private": True}}))
        watchlist = Watchlist(str(path))
        assert watchlist.items() == [("ABCD1234", {"channel_id": CHANNEL, "user_id": USER, "guild_id": None})]
        assert watchlist.batches() == []

    def test_without_a_file(self):
        watchlist = Watchlist(None)
        watchlist.add("ABCD1234", user_id=USER, channel_id=CHANNEL)
        watchlist.put_batch("0A1B2C3D", BATCH)
        assert len(watchlist) == 1 and len(watchlist.batches()) == 1

    @pytest.mark.parametrize("content", ["not json", "[1, 2]", '{"x": 1}'])
    def test_an_unreadable_file_starts_empty(self, tmp_path, content):
        path = tmp_path / "watch.json"
        path.write_text(content)
        assert Watchlist(str(path)).items() == []

    def test_bad_entries_are_skipped(self, tmp_path):
        path = tmp_path / "watch.json"
        path.write_text(json.dumps({
            "GOOD0001": {"user_id": USER, "channel_id": CHANNEL, "private": False},
            "bad id!": {"user_id": USER, "channel_id": CHANNEL},
            "NOUSER01": {"user_id": "123", "channel_id": CHANNEL},
            "BOOL0001": {"user_id": True, "channel_id": CHANNEL},
            "DM000001": {"user_id": USER, "channel_id": "x"},
        }))
        items = dict(Watchlist(str(path)).items())
        assert set(items) == {"GOOD0001", "DM000001"}
        assert items["DM000001"] == {"channel_id": None, "user_id": USER, "guild_id": None}

    def test_bad_batches_are_skipped(self, tmp_path):
        path = tmp_path / "watch.json"
        started_without_scan = dict(BATCH, items=[dict(BATCH["items"][0], state="started")])
        path.write_text(json.dumps({"format": 2, "scans": {}, "batches": {
            "0A1B2C3D": BATCH,
            "not-an-id": BATCH,
            "11111111": dict(BATCH, user_id="me"),
            "22222222": dict(BATCH, items=[]),
            "33333333": dict(BATCH, items=[dict(BATCH["items"][0], state="exploded")]),
            "44444444": started_without_scan,
            "66666666": dict(BATCH, items=[dict(BATCH["items"][0], name=None)]),  # starting under no name
            "55555555": dict(BATCH, items="all of them"),
        }}))
        assert [b for b, _ in Watchlist(str(path)).batches()] == ["0A1B2C3D"]

    def test_a_failed_save_keeps_the_list_in_memory(self, tmp_path):
        watchlist = Watchlist(str(tmp_path / "missing-dir" / "watch.json"))
        watchlist.add("ABCD1234", user_id=USER, channel_id=CHANNEL)
        assert len(watchlist) == 1


def wire(bot):
    """Fake Discord: a user to message and a channel to post in."""
    bot.fetch_user = mock.AsyncMock(return_value=mock.Mock(send=mock.AsyncMock()))
    channel = mock.Mock(send=mock.AsyncMock())
    bot.get_partial_messageable = mock.Mock(return_value=channel)
    return bot


@pytest.fixture
def bot(tmp_path):
    db = fixture_db(tmp_path)[0]
    return wire(run(make_bot(db, state_path=str(tmp_path / "watch.json"))))


@pytest.fixture
def public_bot(tmp_path):
    folder = tmp_path / "public"
    folder.mkdir()
    db = fixture_db(folder)[0]
    return wire(run(make_bot(db, state_path=str(folder / "watch.json"), public=True)))


def dm(bot):
    return bot.fetch_user.return_value.send.await_args.kwargs


def posted(bot):
    return bot.get_partial_messageable.return_value.send.await_args.kwargs


class TestAnnouncements:

    def test_an_ended_scan_is_announced_by_direct_message_once(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        bot.watchlist.add(SCAN2_ID, user_id=USER, channel_id=CHANNEL)  # still running
        run(bot.check_watched())
        bot.fetch_user.assert_awaited_once_with(USER)
        head, results = dm(bot)["embeds"]
        assert head.title == "Scan finished" and head.footer.text == f"Scan {SCAN_ID}"
        assert "Email Address · 1" in [f.name for f in results.fields]
        assert "admin@example.com" in attached(dm(bot))
        assert [scan_id for scan_id, _ in bot.watchlist.items()] == [SCAN2_ID]
        bot.get_partial_messageable.assert_not_called()
        run(bot.check_watched())
        bot.fetch_user.assert_awaited_once()

    def test_with_public_answers_it_goes_to_the_channel_mentioning_only_the_submitter(self, public_bot):
        public_bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        run(public_bot.check_watched())
        public_bot.get_partial_messageable.assert_called_once_with(CHANNEL)
        kwargs = posted(public_bot)
        assert kwargs["content"] == f"<@{USER}>"
        assert kwargs["allowed_mentions"].to_dict() == {"parse": [], "users": [USER]}
        assert kwargs["embeds"][0].title == "Scan finished" and "admin@example.com" in attached(kwargs)
        public_bot.fetch_user.assert_not_awaited()
        assert len(public_bot.watchlist) == 0

    def test_the_current_mode_decides_where_it_goes(self, public_bot):
        """A scan started before a restart with --public is announced in its channel too."""
        path = public_bot.settings.state_path
        with open(path, "w") as f:
            json.dump({SCAN_ID: {"user_id": USER, "channel_id": CHANNEL, "private": True}}, f)
        restarted = wire(run(make_bot(public_bot.service.backend.db_path, state_path=path, public=True)))
        run(restarted.check_watched())
        restarted.get_partial_messageable.assert_called_once_with(CHANNEL)
        restarted.fetch_user.assert_not_awaited()

    def test_a_channel_the_bot_cannot_post_in_falls_back_to_a_direct_message_saying_why(self, public_bot, caplog):
        public_bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        public_bot.get_partial_messageable.return_value.send.side_effect = http_error(discord.Forbidden, 403)
        with caplog.at_level(logging.WARNING, logger="sfdiscord"):
            run(public_bot.check_watched())
        kwargs = dm(public_bot)
        assert kwargs["content"] == f"I couldn't post this in <#{CHANNEL}>: the bot lacks permissions there."
        assert kwargs["allowed_mentions"].to_dict() == {"parse": []}
        assert kwargs["embeds"][0].title == "Scan finished" and "admin@example.com" in attached(kwargs)
        assert "Attach Files" in caplog.text
        assert len(public_bot.watchlist) == 0

    def test_a_file_too_large_for_discord_is_left_out(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        bot.fetch_user.return_value.send.side_effect = [http_error(status=413), None]
        run(bot.check_watched())
        first, second = bot.fetch_user.return_value.send.await_args_list
        assert "file" in first.kwargs and "file" not in second.kwargs
        assert second.kwargs["content"] == "The results file was too large for Discord; the web UI has every result."
        assert len(bot.watchlist) == 0

    def test_closed_direct_messages_drop_the_announcement(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        bot.fetch_user.return_value.send.side_effect = http_error(discord.Forbidden, 403)
        run(bot.check_watched())
        assert len(bot.watchlist) == 0

    @pytest.mark.parametrize("public", [True, False])
    def test_discord_errors_are_retried(self, bot, public_bot, public):
        bot = public_bot if public else bot
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        bot.fetch_user.return_value.send.side_effect = http_error(status=503)
        bot.get_partial_messageable.return_value.send.side_effect = http_error(status=503)
        run(bot.check_watched())
        assert len(bot.watchlist) == 1

    def test_a_scan_whose_scanner_died_is_announced_as_failed(self, bot):
        bot.watchlist.add(SCAN2_ID, user_id=USER, channel_id=CHANNEL)
        with mock.patch.object(SpiderFootScannerLock, "probe", return_value=(SpiderFootScannerLock.DEAD, None)):
            run(bot.check_watched())
        embed = dm(bot)["embeds"][0]
        assert embed.title == "Scan failed" and embed.footer.text == f"Scan {SCAN2_ID}"
        assert len(bot.watchlist) == 0

    def test_a_deleted_scan_is_forgotten_silently(self, bot):
        bot.watchlist.add("GONE1234", user_id=USER, channel_id=CHANNEL)
        run(bot.check_watched())
        assert len(bot.watchlist) == 0
        bot.fetch_user.assert_not_awaited()

    def test_an_unreachable_spiderfoot_is_retried(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        with mock.patch.object(bot.service.backend, "scan_meta", side_effect=BackendUnavailableError("down")):
            run(bot.check_watched())
        assert len(bot.watchlist) == 1
        bot.fetch_user.assert_not_awaited()

    def test_announcements_survive_a_restart_of_the_bot(self, bot, tmp_path):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL)
        restarted = run(make_bot(bot.service.backend.db_path, state_path=bot.settings.state_path))
        restarted.fetch_user = bot.fetch_user
        run(restarted.check_watched())
        bot.fetch_user.assert_awaited_once_with(USER)
        assert len(Watchlist(bot.settings.state_path)) == 0
