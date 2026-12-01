# test_batch.py
"""/sf-batch: reading a list of targets, starting scans as slots free up, stopping, and the one closing message."""
import asyncio
import dataclasses
import time
from unittest import mock

import discord
import pytest

from spiderfoot import SpiderFootDb
from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.discordbot import CommandError, Watchlist
from spiderfoot.discordbot import batch as batches
from spiderfoot.mcp import validate
from spiderfoot.discordbot import bot as bot_module
from spiderfoot.mcp.errors import BackendError, BackendUnavailableError, InvalidInputError, OperationNotAllowedError
from test.unit.discordbot.helpers import (CHANNEL, OTHER_GUILD, USER, FakeInteraction, attached, command,
                                          http_error, make_bot, run)
from test.unit.mcp.fixtures import SCAN2_ID, SCAN_ID, fixture_db

NAME = discord.app_commands.Choice(name="Person's name", value="HUMAN_NAME")


@pytest.fixture(autouse=True)
def _public_names(monkeypatch):
    """The target policy resolves host names: here every name resolves to a public address."""
    monkeypatch.setattr(validate, "_resolve", lambda name: ["93.184.216.34"])


class TestReading:

    @pytest.mark.parametrize("text,kind,tokens", [
        ("alice, bob;carol  dave\nerin", None, ["alice", "bob", "carol", "dave", "erin"]),
        ('alice "John Smith" , "bob"', None, ["alice", '"John Smith"', '"bob"']),
        ('"unclosed alice', None, ["unclosed", "alice"]),
        ("John Smith, Jane Q. Public;\n Ayşe Yılmaz", "HUMAN_NAME", ["John Smith", "Jane Q. Public", "Ayşe Yılmaz"]),
        ('"John Smith"', "HUMAN_NAME", ["John Smith"]),
        (" , ;; ", None, []),
    ])
    def test_split(self, text, kind, tokens):
        assert batches.split_targets(text, kind) == tokens

    @pytest.mark.parametrize("token,kind,expected", [
        ("alice", None, ("alice", "USERNAME")),
        ("@alice", None, ("alice", "USERNAME")),
        ("cafe", None, ("cafe", "USERNAME")),  # SpiderFoot alone would call it an IPv6 address
        ("deadbeef", None, ("deadbeef", "USERNAME")),
        ("evil@example.com", None, ("evil@example.com", "EMAILADDR")),
        ("Example.COM", None, ("example.com", "INTERNET_NAME")),
        ("8.8.8.8", None, ("8.8.8.8", "IP_ADDRESS")),
        ("2001:4860::8888", None, ("2001:4860::8888", "IPV6_ADDRESS")),
        ("+905551234567", None, ("+905551234567", "PHONE_NUMBER")),
        ('"John Smith"', None, ("John Smith", "HUMAN_NAME")),
        ('"j.doe"', None, ("j.doe", "USERNAME")),
        ("j.doe", "USERNAME", ("j.doe", "USERNAME")),
        ("@j.doe", "USERNAME", ("j.doe", "USERNAME")),
        ("John Smith", "HUMAN_NAME", ("John Smith", "HUMAN_NAME")),
    ])
    def test_classify(self, token, kind, expected):
        assert batches.classify(token, kind) == expected

    @pytest.mark.parametrize("token,kind", [("999.1.1.1", None), ("1.2.3.4/99", None), ("John", "HUMAN_NAME")])
    def test_not_targets(self, token, kind):
        with pytest.raises(InvalidInputError):
            batches.classify(token, kind)

    def test_parse_skips_what_is_no_target_and_drops_duplicates(self):
        items = batches.parse('alice, ALICE, @alice, bob, 999.1.1.1, "a b c d"')
        assert [(i["target"], i["type"], i["state"]) for i in items] == [
            ("alice", "USERNAME", "waiting"), ("bob", "USERNAME", "waiting"), ("999.1.1.1", None, "skipped"),
            ("a b c d", "HUMAN_NAME", "waiting")]
        assert items[2]["error"] == "'999.1.1.1' is not a valid IPv4 address."

    def test_policy(self):
        items = batches.parse("10.0.0.1, 8.8.8.8, router.local, 10.0.0.0/8")
        batches.apply_policy(items)
        assert [i["state"] for i in items] == ["skipped", "waiting", "skipped", "skipped"]
        assert items[0]["error"].startswith("Refusing to scan 10.0.0.1")
        assert "restart sfdiscord with --allow-internal-targets" in items[0]["error"]


@pytest.fixture
def db(tmp_path):
    return fixture_db(tmp_path)[0]


def bot_for(db, tmp_path, **kw):
    kw.setdefault("allow_scans", True)
    bot = run(make_bot(db, state_path=str(tmp_path / "watch.json"), **kw))
    bot.fetch_user = mock.AsyncMock(return_value=mock.Mock(send=mock.AsyncMock()))
    bot.get_partial_messageable = mock.Mock(return_value=mock.Mock(send=mock.AsyncMock()))
    return bot


def batch_call(bot, targets, **arguments):
    interaction = FakeInteraction()
    run(command(bot, "sf-batch").callback(interaction, targets=targets, **arguments))
    return interaction


def only_batch(bot):
    (batch_id, record), = bot.watchlist.batches()
    return batch_id, record


def creating(db, *scan_ids):
    """A start_scan stand-in that, like the real backends, creates the scan before it answers."""
    ids = iter(scan_ids)

    def start(name, target, *args):
        scan_id = next(ids)
        dbh = SpiderFootDb({"__database": db})
        dbh.scanInstanceCreate(scan_id, name, target)
        dbh.scanInstanceSet(scan_id, started=time.time() * 1000, status="RUNNING")
        dbh.close()
        return {"scan_id": scan_id, "status": "RUNNING"}
    return start


def finish(db, scan_id, status="FINISHED"):
    """End a scan of the fixture database."""
    dbh = SpiderFootDb({"__database": db})
    dbh.scanInstanceSet(scan_id, ended=time.time() * 1000, status=status)
    dbh.close()


class TestBatchCommand:

    def test_starts_what_the_limit_allows_and_queues_the_rest(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=3)  # the fixture already runs one scan
        with mock.patch.object(bot.service.backend, "start_scan",
                               side_effect=creating(db, "NEW00001", "NEW00002", "NEW00003")) as start:
            interaction = batch_call(bot, "alice, @bob, carol evil@example.com, 10.0.0.1")
        assert [c.args[1:3] for c in start.call_args_list] == [("alice", "USERNAME"), ("bob", "USERNAME")]
        assert start.call_args.args[-1] == "passive"
        batch_id, record = only_batch(bot)
        # each scan is named after its target and the batch, so a start cut short is found again
        assert [c.args[0] for c in start.call_args_list] == [f"alice · batch {batch_id}/1", f"bob · batch {batch_id}/2"]
        assert [(i["target"], i["state"], i["scan_id"]) for i in record["items"]] == [
            ("alice", "started", "NEW00001"), ("bob", "started", "NEW00002"), ("carol", "waiting", None),
            ("evil@example.com", "waiting", None), ("10.0.0.1", "skipped", None)]
        assert record["user_id"] == USER and record["channel_id"] == CHANNEL and record["use_case"] == "passive"
        e = interaction.embed
        assert e.title == "Batch started"
        assert e.description.startswith("5 targets · Passive · 2 started · 2 waiting · 1 skipped\n\n")
        assert "`carol` · username · waiting" in e.description
        assert e.footer.text == (f"Batch {batch_id} · I'll send you a direct message when they have all ended. At most "
                                 "3 scans run at once; the rest start as others end.")
        assert Watchlist(bot.settings.state_path).batches() == bot.watchlist.batches()

    def test_type_and_use_case(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=0)
        use_case = discord.app_commands.Choice(name="All", value="all")
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=[
                {"scan_id": "NEW00001", "status": "STARTING"}, {"scan_id": "NEW00002", "status": "STARTING"}]) as start:
            batch_call(bot, "John Smith, Ayşe Yılmaz", kind=NAME, use_case=use_case)
        assert [c.args[1:4] for c in start.call_args_list] == [
            ("John Smith", "HUMAN_NAME", '"John Smith"'), ("Ayşe Yılmaz", "HUMAN_NAME", '"Ayşe Yılmaz"')]
        assert start.call_args.args[-1] == "all"

    def test_too_many_targets(self, db, tmp_path):
        bot = bot_for(db, tmp_path)
        text = batch_call(bot, " ".join(f"user{i}" for i in range(51))).sent[0]
        assert text == "That's 51 different targets; a batch takes at most 50. Split it into smaller batches."
        assert bot.watchlist.batches() == []
        # duplicates do not count
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, *[f"N{i:07d}" for i in range(9)])):
            interaction = batch_call(bot, " ".join(f"user{i % 3}" for i in range(120)))
        assert interaction.embed.description.startswith("3 targets")

    def test_nothing_to_scan(self, db, tmp_path):
        bot = bot_for(db, tmp_path)
        text = batch_call(bot, "10.0.0.1 999.9.9.9").sent[0]
        assert text.startswith("None of these can be scanned.\n`10.0.0.1`: Refusing to scan 10.0.0.1")
        assert "`999.9.9.9`: '999.9.9.9' is not a valid IPv4 address." in text
        assert bot.watchlist.batches() == []
        assert batch_call(bot, " ,, ").sent[0].startswith("No targets there.")

    def test_internal_targets_when_the_operator_allows_them(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=0, allow_internal_targets=True)
        with mock.patch.object(bot.service.backend, "start_scan", return_value={"scan_id": "NEW00001"}):
            batch_call(bot, "10.0.0.1")
        assert only_batch(bot)[1]["items"][0]["state"] == "started"

    def test_a_target_that_fails_to_start(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=0)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=[OSError("boom"), {"scan_id": "NEW00002"}]):
            interaction = batch_call(bot, "alice bob")
        items = only_batch(bot)[1]["items"]
        assert [i["state"] for i in items] == ["failed", "started"]
        assert items[0]["error"] == "Internal error while running /sf-submit (OSError); see the sfdiscord log."
        assert "`alice` · username · couldn't start: Internal error" in interaction.embed.description

    def test_spiderfoot_down_leaves_every_target_waiting(self, db, tmp_path):
        bot = bot_for(db, tmp_path)
        with mock.patch.object(bot, "running_scans", side_effect=CommandError("Cannot reach SpiderFoot")):
            interaction = batch_call(bot, "alice bob")
        assert [i["state"] for i in only_batch(bot)[1]["items"]] == ["waiting", "waiting"]
        assert interaction.embed.title == "Batch queued"


class TestQueue:

    def test_waiting_targets_start_as_slots_free_up(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=2)  # one running: room for one
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00001")):
            batch_call(bot, "alice bob carol")
        assert [i["state"] for i in only_batch(bot)[1]["items"]] == ["started", "waiting", "waiting"]
        run(bot.pump())  # still full
        finish(db, SCAN2_ID)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00002")) as start:
            run(bot.pump())
        assert start.call_count == 1
        finish(db, "NEW00001")
        finish(db, "NEW00002")
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00003")):
            run(bot.pump())
        assert [i["scan_id"] for i in only_batch(bot)[1]["items"]] == ["NEW00001", "NEW00002", "NEW00003"]

    def test_older_batches_go_first_and_a_restart_keeps_the_queue(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=1)  # full: the fixture's running scan
        batch_call(bot, "alice")
        batch_call(bot, "bob")
        restarted = bot_for(db, tmp_path, max_active_scans=1)
        finish(db, SCAN2_ID)
        with mock.patch.object(restarted.service.backend, "start_scan", side_effect=creating(db, "NEW00001")) as start:
            run(restarted.pump())
        start.assert_called_once()
        assert start.call_args.args[1] == "alice"


class TestEnd:

    def started_batch(self, db, tmp_path, **kw):
        bot = bot_for(db, tmp_path, max_active_scans=0, **kw)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=[
                {"scan_id": SCAN_ID}, {"scan_id": SCAN2_ID}]):
            batch_call(bot, "example.com spiderfoot.net 10.0.0.1")
        return bot

    def test_one_message_when_every_scan_has_ended(self, db, tmp_path):
        bot = self.started_batch(db, tmp_path)
        run(bot.check_batches())  # SCAN2_ID is still running
        bot.fetch_user.assert_not_awaited()
        batch_id, record = only_batch(bot)
        assert [i["ended"] for i in record["items"]] == [True, False, False]
        finish(db, SCAN2_ID)
        run(bot.check_batches())
        kwargs = bot.fetch_user.return_value.send.await_args.kwargs
        head, results = kwargs["embeds"]
        assert head.title == "Batch finished" and head.footer.text == f"Batch {batch_id}"
        assert f"**example.com** · Finished · 9 results · 1 high · `{SCAN_ID}`" in head.description
        assert "**10.0.0.1** · Skipped: Refusing to scan 10.0.0.1" in head.description
        assert [f.name for f in results.fields] == ["example.com · 7 values", "spiderfoot.net · 2 values"]
        text = attached(kwargs)
        assert f"== example.com (domain or host name) · Finished · 8 distinct values · scan {SCAN_ID} ==" in text
        assert bot.watchlist.batches() == []

    def test_public_batches_end_in_their_channel(self, db, tmp_path):
        bot = self.started_batch(db, tmp_path, public=True)
        finish(db, SCAN2_ID)
        run(bot.check_batches())
        bot.get_partial_messageable.assert_called_once_with(CHANNEL)
        kwargs = bot.get_partial_messageable.return_value.send.await_args.kwargs
        assert kwargs["content"] == f"<@{USER}>" and kwargs["embeds"][0].title == "Batch finished"
        bot.fetch_user.assert_not_awaited()

    def test_a_scan_whose_scanner_died_ends_as_failed(self, db, tmp_path):
        bot = self.started_batch(db, tmp_path)
        with mock.patch.object(SpiderFootScannerLock, "probe", return_value=(SpiderFootScannerLock.DEAD, None)):
            run(bot.check_batches())
        head = bot.fetch_user.return_value.send.await_args.kwargs["embeds"][0]
        assert f"**spiderfoot.net** · Failed · 2 results · `{SCAN2_ID}`" in head.description

    def test_retried_when_discord_fails(self, db, tmp_path):
        bot = self.started_batch(db, tmp_path)
        finish(db, SCAN2_ID)
        bot.fetch_user.return_value.send.side_effect = http_error(status=503)
        run(bot.check_batches())
        assert len(bot.watchlist.batches()) == 1
        bot.fetch_user.return_value.send.side_effect = None
        run(bot.check_batches())
        assert bot.watchlist.batches() == []


class TestStop:

    def test_stop_cancels_waiting_targets_and_stops_running_scans(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=2)  # room for one
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00001")):
            batch_call(bot, "alice bob carol")
        batch_id, _ = only_batch(bot)
        choices = run(bot.complete_running_scan(FakeInteraction(autocomplete=True), "bob"))
        assert [c.value for c in choices] == [f"batch:{batch_id}"]
        assert choices[0].name == f"Batch: alice, bob, carol · 2 waiting · {batch_id}"
        stopped = {"scan_id": "NEW00001", "status": "ABORT-REQUESTED", "stop_requested": True}
        with mock.patch.object(bot.service.backend, "stop_scan", return_value=stopped) as stop:
            interaction = FakeInteraction()
            run(command(bot, "sf-stop").callback(interaction, scan=f"batch:{batch_id}"))
        stop.assert_called_once_with("NEW00001")
        assert interaction.sent[0] == (f"Batch `{batch_id}`: cancelled 2 waiting targets and asked 1 running scan to "
                                       "stop. The batch's results follow once its scans have ended.")
        assert [i["state"] for i in only_batch(bot)[1]["items"]] == ["started", "cancelled", "cancelled"]
        with mock.patch.object(bot, "running_scans", return_value=0), \
                mock.patch.object(bot.service.backend, "start_scan") as start:
            run(bot.pump())
        start.assert_not_called()

    def test_stopping_a_batch_that_has_ended(self, db, tmp_path):
        bot = bot_for(db, tmp_path)
        interaction = FakeInteraction()
        run(command(bot, "sf-stop").callback(interaction, scan="batch:0A1B2C3D"))
        assert interaction.sent[0] == "Batch 0A1B2C3D has ended already, or never existed."

    def test_running_scans_are_still_suggested(self, db, tmp_path):
        bot = bot_for(db, tmp_path)
        assert [c.value for c in run(bot.complete_running_scan(FakeInteraction(autocomplete=True), ""))] == [SCAN2_ID]


class TestReadingWhatPeopleType:

    @pytest.mark.parametrize("text,expected", [
        ("+44 20 7946 0958, alice", [("+442079460958", "PHONE_NUMBER"), ("alice", "USERNAME")]),
        ("+90 (555) 123-45-67", [("+905551234567", "PHONE_NUMBER")]),
        ("AS13335 as15169", [("13335", "BGP_AS_OWNER"), ("15169", "BGP_AS_OWNER")]),
        ("1337 007", [("1337", "USERNAME"), ("007", "USERNAME")]),  # numbers are usernames; ASNs say AS
        ("@alice@mastodon.social", [("alice", "USERNAME")]),
        ("\u201cAy\u015fe Y\u0131lmaz\u201d", [("Ay\u015fe Y\u0131lmaz", "HUMAN_NAME")]),
        ("ali\u200bce bo\u00adb", [("alice", "USERNAME"), ("bob", "USERNAME")]),  # copy-paste leftovers
        ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs",
         [("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS"), ("MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "LITECOIN_ADDRESS")]),
    ])
    def test_read(self, text, expected):
        assert [(i["target"], i["type"]) for i in batches.parse(text)] == expected

    @pytest.mark.parametrize("token,reason", [
        ("<@423456789012345678>", "a Discord mention; type the username instead"),
        ("<#523456789012345678>", "a Discord mention; type the username instead"),
        ("https://github.com/alice", "a link; give the username, or the site's domain"),
        ("\u202eecila", "it contains invisible or text-direction characters"),
        ("1BoatSLRHtKNngkdXEeobR76b53LETtpyX", "looks like a cryptocurrency address, but its checksum is wrong; check "
                                               "it for typos"),
    ])
    def test_refused_with_a_reason(self, token, reason):
        (item,) = batches.parse(token)
        assert item["state"] == "skipped" and item["error"] == reason
        assert "\u202e" not in item["target"]  # shown as a visible escape


@pytest.mark.parametrize("target,problem", [("cafe", "Could not recognise 'cafe'"),
                                            ("999.1.1.1", "'999.1.1.1' is not a valid IPv4 address."),
                                            ("1.2.3.4/99", "'1.2.3.4/99' is not a valid IPv4 netblock.")])
def test_submit_explains_malformed_addresses(db, tmp_path, target, problem):
    """These used to reach the target policy and end as "Internal error (ValueError)"."""
    bot = bot_for(db, tmp_path, max_active_scans=0)
    interaction = FakeInteraction()
    with mock.patch.object(bot.service.backend, "start_scan") as start:
        run(command(bot, "sf-submit").callback(interaction, target=target))
    start.assert_not_called()
    assert interaction.sent[0].startswith(problem)


class TestStartsThatGoWrong:

    def queued(self, db, tmp_path, targets="alice bob carol", max_active_scans=1, **kw):
        """A batch whose targets all wait (the fixture's running scan fills the one slot), then room for
        ``max_active_scans``."""
        bot = bot_for(db, tmp_path, max_active_scans=1, **kw)
        batch_call(bot, targets)
        assert {i["state"] for i in only_batch(bot)[1]["items"]} == {"waiting"}
        bot.settings = dataclasses.replace(bot.settings, max_active_scans=max_active_scans)
        finish(db, SCAN2_ID)
        return bot

    def states(self, bot):
        return [i["state"] for i in only_batch(bot)[1]["items"]]

    def test_spiderfoot_going_away_mid_start_leaves_the_rest_waiting(self, db, tmp_path):
        bot = self.queued(db, tmp_path, max_active_scans=3)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=BackendUnavailableError("down")) as start:
            run(bot.pump())
        start.assert_called_once()  # the pass ends at the first outage
        assert self.states(bot) == ["starting", "waiting", "waiting"]

    def test_a_refused_target_fails_and_the_next_one_starts(self, db, tmp_path):
        bot = self.queued(db, tmp_path, max_active_scans=1)
        start_bob = creating(db, "NEW00001")

        def refuse_alice(name, target, *args):
            if target == "alice":
                raise OperationNotAllowedError("no")
            return start_bob(name, target, *args)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=refuse_alice) as start:
            run(bot.pump())
        assert self.states(bot)[:2] == ["failed", "started"]
        assert start.call_count == 2  # no more than the one free slot was used

    def test_a_start_cut_short_is_found_again_not_started_twice(self, db, tmp_path):
        bot = self.queued(db, tmp_path, targets="alice")
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00001")):
            task_bot = bot

            async def cut_short():
                pump = asyncio.ensure_future(task_bot.pump())
                while only_batch(task_bot)[1]["items"][0]["state"] != "starting":
                    await asyncio.sleep(0)
                # the scan comes up, but the bot is gone before it hears so
                creating(db, "NEW00001")(only_batch(task_bot)[1]["items"][0]["name"], "alice")
                pump.cancel()
            run(cut_short())
        assert self.states(bot) == ["starting"]
        restarted = bot_for(db, tmp_path, max_active_scans=1)
        with mock.patch.object(restarted.service.backend, "start_scan") as start:
            run(restarted.pump())
        start.assert_not_called()
        assert only_batch(restarted)[1]["items"][0]["scan_id"] == "NEW00001"

    def test_a_start_that_never_came_up_is_tried_again_then_given_up(self, db, tmp_path, monkeypatch):
        bot = self.queued(db, tmp_path, targets="alice", max_active_scans=2)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=BackendError("did not initialise")):
            run(bot.pump())
        assert self.states(bot) == ["starting"]
        with mock.patch.object(bot.service.backend, "start_scan") as start:
            run(bot.pump())  # still within the grace period: it may yet come up
        start.assert_not_called()
        monkeypatch.setattr(bot_module, "STARTING_GRACE", -1)
        for attempt in range(2, 4):
            with mock.patch.object(bot.service.backend, "start_scan", side_effect=BackendError("did not initialise")):
                run(bot.pump())
            assert only_batch(bot)[1]["items"][0]["attempts"] == attempt
        run(bot.pump())
        item = only_batch(bot)[1]["items"][0]
        assert item["state"] == "failed" and item["error"] == "Its scan did not start; see the sfdiscord log."

    def test_starts_in_flight_use_up_slots(self, db, tmp_path):
        bot = self.queued(db, tmp_path, max_active_scans=2)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=BackendUnavailableError("down")):
            run(bot.pump())
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00001")) as start:
            run(bot.pump())
        start.assert_called_once()  # alice may still come up: one of the two slots is hers
        assert self.states(bot) == ["starting", "started", "waiting"]

    def test_a_batch_stopped_while_a_scan_starts_stops_that_scan(self, db, tmp_path):
        bot = self.queued(db, tmp_path, targets="alice bob")
        batch_id = only_batch(bot)[0]
        stopped = {"scan_id": "NEW00001", "status": "ABORT-REQUESTED", "stop_requested": True}
        call = bot.service.call
        answers = []

        async def stop_meanwhile(tool, **arguments):
            if tool == "start_scan":  # /sf-stop arrives while the start is under way
                interaction = FakeInteraction()
                await command(bot, "sf-stop").callback(interaction, scan=f"batch:{batch_id}")
                answers.append(interaction.sent[0])
                return {"scan_id": "NEW00001"}
            return await call(tool, **arguments)

        with mock.patch.object(bot.service, "call", side_effect=stop_meanwhile), \
                mock.patch.object(bot.service.backend, "stop_scan", return_value=stopped) as stop:
            run(bot.pump())
        stop.assert_called_once_with("NEW00001")
        assert self.states(bot) == ["started", "cancelled"]
        assert answers == [f"Batch `{batch_id}`: cancelled 1 waiting target and will stop 1 scan still starting "
                           "once it has started. The batch's results follow once its scans have ended."]


class TestAccessLater:

    def test_a_server_no_longer_served_starts_nothing_more(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=1)
        batch_call(bot, "alice bob")
        finish(db, SCAN2_ID)
        restarted = bot_for(db, tmp_path, max_active_scans=1, guilds=frozenset({OTHER_GUILD}))
        with mock.patch.object(restarted.service.backend, "start_scan") as start:
            run(restarted.pump())
        start.assert_not_called()
        items = only_batch(restarted)[1]["items"]
        assert [i["state"] for i in items] == ["cancelled", "cancelled"]
        assert items[0]["error"] == "SpiderFoot is no longer enabled for this server."

    def test_a_user_taken_off_the_list_starts_nothing_more(self, db, tmp_path):
        bot = bot_for(db, tmp_path, max_active_scans=1, users=frozenset({USER}))
        batch_call(bot, "alice")
        finish(db, SCAN2_ID)
        restarted = bot_for(db, tmp_path, max_active_scans=1, users=frozenset({USER + 1}))
        with mock.patch.object(restarted.service.backend, "start_scan") as start:
            run(restarted.pump())
        start.assert_not_called()

    def test_results_for_a_server_no_longer_served_go_by_direct_message(self, db, tmp_path):
        bot = bot_for(db, tmp_path, public=True)
        bot.watchlist.add(SCAN_ID, user_id=USER, channel_id=CHANNEL, guild_id=OTHER_GUILD)
        run(bot.check_watched())
        bot.get_partial_messageable.assert_not_called()
        bot.fetch_user.return_value.send.assert_awaited_once()


def test_stop_says_which_scans_it_could_not_stop(db, tmp_path):
    bot = bot_for(db, tmp_path, max_active_scans=0)
    with mock.patch.object(bot.service.backend, "start_scan", side_effect=creating(db, "NEW00001")):
        batch_call(bot, "alice")
    batch_id = only_batch(bot)[0]
    restarted = bot_for(db, tmp_path)  # the direct backend stops only the scans this process started
    interaction = FakeInteraction()
    run(command(restarted, "sf-stop").callback(interaction, scan=f"batch:{batch_id}"))
    text = interaction.sent[0]
    assert text.startswith(f"Batch `{batch_id}`: nothing was left to stop. 1 running scan could not be stopped "
                           "from here: Scan NEW00001 was not started by this sfdiscord process")
    assert "Stop it from the SpiderFoot web UI." in text
