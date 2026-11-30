# test_watch.py
"""End-of-scan messages: the watchlist survives restarts, and each ended scan is announced once."""
import json
import os
import stat
from unittest import mock

import discord
import pytest

from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.discordbot import Watchlist
from spiderfoot.mcp.errors import BackendUnavailableError
from test.unit.discordbot.helpers import CHANNEL, USER, http_error, make_bot, run
from test.unit.mcp.fixtures import SCAN2_ID, SCAN_ID, fixture_db


class TestWatchlist:

    def test_survives_a_restart(self, tmp_path):
        path = str(tmp_path / "watch.json")
        first = Watchlist(path)
        first.add("ABCD1234", user_id=USER, channel_id=CHANNEL, private=False)
        first.add("EFGH5678", user_id=USER, channel_id=None, private=True)
        first.remove("EFGH5678")
        first.remove("NEVER123")
        again = Watchlist(path)
        assert again.items() == [("ABCD1234", {"channel_id": CHANNEL, "user_id": USER, "private": False})]
        assert "ABCD1234" in again and len(again) == 1
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert not os.path.exists(path + ".tmp")

    def test_without_a_file(self):
        watchlist = Watchlist(None)
        watchlist.add("ABCD1234", user_id=USER, channel_id=CHANNEL, private=True)
        assert len(watchlist) == 1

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
        assert items["DM000001"] == {"channel_id": None, "user_id": USER, "private": True}

    def test_a_failed_save_keeps_the_list_in_memory(self, tmp_path):
        watchlist = Watchlist(str(tmp_path / "missing-dir" / "watch.json"))
        watchlist.add("ABCD1234", user_id=USER, channel_id=CHANNEL, private=True)
        assert len(watchlist) == 1


@pytest.fixture
def bot(tmp_path):
    db = fixture_db(tmp_path)[0]
    bot = run(make_bot(db, state_path=str(tmp_path / "watch.json")))
    bot.fetch_user = mock.AsyncMock(return_value=mock.Mock(send=mock.AsyncMock()))
    channel = mock.Mock(send=mock.AsyncMock())
    bot.get_partial_messageable = mock.Mock(return_value=channel)
    return bot


class TestAnnouncements:

    def test_an_ended_scan_is_announced_by_direct_message_once(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=True)
        bot.watchlist.add(SCAN2_ID, user_id=USER, channel_id=CHANNEL, private=True)  # still running
        run(bot.check_watched())
        bot.fetch_user.assert_awaited_once_with(USER)
        embed = bot.fetch_user.return_value.send.await_args.kwargs["embed"]
        assert embed.title == "Scan finished" and embed.footer.text == f"Scan {SCAN_ID}"
        assert [scan_id for scan_id, _ in bot.watchlist.items()] == [SCAN2_ID]
        bot.get_partial_messageable.assert_not_called()
        run(bot.check_watched())
        bot.fetch_user.assert_awaited_once()

    def test_public_scans_are_announced_in_their_channel_mentioning_only_the_submitter(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=False)
        run(bot.check_watched())
        bot.get_partial_messageable.assert_called_once_with(CHANNEL)
        kwargs = bot.get_partial_messageable.return_value.send.await_args.kwargs
        assert kwargs["content"] == f"<@{USER}>"
        assert kwargs["allowed_mentions"].to_dict() == {"parse": [], "users": [USER]}
        bot.fetch_user.assert_not_awaited()
        assert len(bot.watchlist) == 0

    def test_a_channel_the_bot_cannot_post_in_falls_back_to_a_direct_message(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=False)
        bot.get_partial_messageable.return_value.send.side_effect = http_error(discord.Forbidden, 403)
        run(bot.check_watched())
        bot.fetch_user.return_value.send.assert_awaited_once()
        assert len(bot.watchlist) == 0

    def test_closed_direct_messages_drop_the_announcement(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=True)
        bot.fetch_user.return_value.send.side_effect = http_error(discord.Forbidden, 403)
        run(bot.check_watched())
        assert len(bot.watchlist) == 0

    @pytest.mark.parametrize("private", [True, False])
    def test_discord_errors_are_retried(self, bot, private):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=private)
        bot.fetch_user.return_value.send.side_effect = http_error(status=503)
        bot.get_partial_messageable.return_value.send.side_effect = http_error(status=503)
        run(bot.check_watched())
        assert len(bot.watchlist) == 1

    def test_a_scan_whose_scanner_died_is_announced_as_failed(self, bot):
        bot.watchlist.add(SCAN2_ID, user_id=USER, channel_id=CHANNEL, private=True)
        with mock.patch.object(SpiderFootScannerLock, "probe", return_value=(SpiderFootScannerLock.DEAD, None)):
            run(bot.check_watched())
        embed = bot.fetch_user.return_value.send.await_args.kwargs["embed"]
        assert embed.title == "Scan failed" and embed.footer.text == f"Scan {SCAN2_ID}"
        assert len(bot.watchlist) == 0

    def test_a_deleted_scan_is_forgotten_silently(self, bot):
        bot.watchlist.add("GONE1234", user_id=USER, channel_id=CHANNEL, private=True)
        run(bot.check_watched())
        assert len(bot.watchlist) == 0
        bot.fetch_user.assert_not_awaited()

    def test_an_unreachable_spiderfoot_is_retried(self, bot):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=True)
        with mock.patch.object(bot.service.backend, "scan_meta", side_effect=BackendUnavailableError("down")):
            run(bot.check_watched())
        assert len(bot.watchlist) == 1
        bot.fetch_user.assert_not_awaited()

    def test_announcements_survive_a_restart_of_the_bot(self, bot, tmp_path):
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, private=True)
        restarted = run(make_bot(bot.service.backend.db_path, state_path=bot.settings.state_path))
        restarted.fetch_user = bot.fetch_user
        run(restarted.check_watched())
        bot.fetch_user.assert_awaited_once_with(USER)
        assert len(Watchlist(bot.settings.state_path)) == 0
