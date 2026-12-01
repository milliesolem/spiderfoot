# test_bot.py
"""Slash commands: what Discord is told, who may use them, and what each one answers."""
import logging
import re
import time
from unittest import mock

import discord
import pytest

from spiderfoot import SpiderFootDb, SpiderFootEvent
from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.discordbot import Access, CommandError
from spiderfoot.discordbot import bot as bot_module
from spiderfoot.discordbot.bot import role_ids
from spiderfoot.mcp import shaping
from test.unit.discordbot.helpers import (CHANNEL, GUILD, OTHER_GUILD, ROLE, USER, FakeInteraction, attached, command,
                                          http_error, make_bot, run)
from test.unit.mcp.fixtures import SCAN2_ID, SCAN_ID, fixture_db

READ_COMMANDS = {"sf-lookup", "sf-scans", "sf-scan", "sf-results"}
ALL_COMMANDS = READ_COMMANDS | {"sf-submit", "sf-batch", "sf-stop"}
NAME = re.compile(r"^[-_a-z0-9]{1,32}$")
MANAGE_GUILD = 1 << 5


@pytest.fixture
def db(tmp_path):
    return fixture_db(tmp_path)[0]


def bot_for(db, **kw):
    return run(make_bot(db, **kw))


def call(bot, command_name, **arguments):
    """Run /command_name as a permitted member; returns the fake interaction."""
    interaction = FakeInteraction()
    run(command(bot, command_name).callback(interaction, **arguments))
    return interaction


def started(scan_id="NEW12345", modules=42):
    return {"scan_id": scan_id, "status": "STARTING", "modules": modules}


class TestRegistration:

    def names(self, bot, guild=GUILD):
        return {c.name for c in bot.tree.get_commands(guild=discord.Object(guild))}

    def test_read_commands_only_without_a_backend_that_can_scan(self, db):
        assert self.names(bot_for(db)) == READ_COMMANDS
        assert self.names(bot_for(db, allow_scans=True)) == ALL_COMMANDS
        assert self.names(bot_for(db, allow_scans=True, read_only=True)) == READ_COMMANDS

    def test_commands_exist_only_in_the_configured_servers(self, db):
        bot = bot_for(db, allow_scans=True)
        assert self.names(bot, OTHER_GUILD) == set()
        assert bot.tree.get_commands() == []

    def test_payloads_respect_discords_rules(self, db):
        bot = bot_for(db, allow_scans=True)
        for c in bot.tree.get_commands(guild=discord.Object(GUILD)):
            data = c.to_dict(bot.tree)
            assert NAME.match(data["name"]) and 1 <= len(data["description"]) <= 100
            assert data["dm_permission"] is False
            assert len(data["options"]) <= 25
            required = [o["required"] for o in data["options"]]
            assert required == sorted(required, reverse=True), "required options come first"
            for option in data["options"]:
                assert NAME.match(option["name"]) and 1 <= len(option["description"]) <= 100
                for choice in option.get("choices", []):
                    assert 1 <= len(choice["name"]) <= 100

    def test_by_default_only_server_managers_see_the_commands(self, db):
        bot = bot_for(db, allow_scans=True)
        for c in bot.tree.get_commands(guild=discord.Object(GUILD)):
            assert c.to_dict(bot.tree)["default_member_permissions"] == MANAGE_GUILD

    def test_with_an_allow_list_everyone_sees_them_and_the_bot_checks(self, db):
        bot = bot_for(db, allow_scans=True, roles=frozenset({ROLE}))
        for c in bot.tree.get_commands(guild=discord.Object(GUILD)):
            assert c.to_dict(bot.tree)["default_member_permissions"] is None

    def test_options(self, db):
        bot = bot_for(db, allow_scans=True)
        submit = command(bot, "sf-submit").to_dict(bot.tree)["options"]
        assert [o["name"] for o in submit] == ["target", "use_case", "type", "name"]
        assert [c["value"] for c in submit[1]["choices"]] == ["passive", "footprint", "investigate", "all"]
        assert [c["value"] for c in submit[2]["choices"]] == ["USERNAME", "HUMAN_NAME"]
        lookup = command(bot, "sf-lookup").to_dict(bot.tree)["options"]
        assert [(o["name"], o.get("autocomplete", False), o["min_length"]) for o in lookup] == [
            ("value", False, 2), ("type", True, 1), ("scan", True, 1)]
        batch = command(bot, "sf-batch").to_dict(bot.tree)["options"]
        assert [(o["name"], o["required"]) for o in batch] == [("targets", True), ("type", False), ("use_case", False)]
        assert batch[0]["max_length"] == 6000


class TestAccess:

    def test_rules(self):
        open_access = Access(frozenset({GUILD}))
        assert open_access.refusal(GUILD, USER, []) is None
        assert "only work in a server" in open_access.refusal(None, USER, [])
        assert "isn't enabled for this server" in open_access.refusal(OTHER_GUILD, USER, [])
        listed = Access(frozenset({GUILD}), roles=frozenset({ROLE}), users=frozenset({USER}))
        assert listed.refusal(GUILD, USER, []) is None
        assert listed.refusal(GUILD, 1, [ROLE]) is None
        assert "not on this bot's list" in listed.refusal(GUILD, 1, [2, 3])
        assert "isn't enabled" in listed.refusal(OTHER_GUILD, USER, [ROLE])

    def test_role_ids_read_the_cache_and_the_raw_list(self):
        member = mock.Mock(roles=[mock.Mock(id=1)], _roles=[2, 3])
        assert role_ids(member) == {1, 2, 3}
        assert role_ids(object()) == set()

    @pytest.mark.parametrize("guild,roles,allowed", [(GUILD, [ROLE], True), (GUILD, [], False),
                                                     (OTHER_GUILD, [ROLE], False), (None, [ROLE], False)])
    def test_every_interaction_is_checked(self, db, guild, roles, allowed):
        bot = bot_for(db, roles=frozenset({ROLE}))
        interaction = FakeInteraction(guild_id=guild, roles=roles)
        assert run(bot.tree.interaction_check(interaction)) is allowed
        if allowed:
            interaction.response.send_message.assert_not_awaited()
        else:
            text = interaction.response.send_message.await_args.args[0]
            assert interaction.response.send_message.await_args.kwargs["ephemeral"] is True
            assert "server" in text or "list" in text

    def test_refused_autocomplete_suggests_nothing(self, db):
        bot = bot_for(db, roles=frozenset({ROLE}))
        interaction = FakeInteraction(autocomplete=True)
        assert run(bot.tree.interaction_check(interaction)) is False
        interaction.response.autocomplete.assert_awaited_once_with([])
        interaction.response.send_message.assert_not_awaited()


class TestReplies:

    def test_answers_are_private_by_default_and_never_mention(self, db):
        interaction = call(bot_for(db), "sf-scans")
        interaction.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        _, kwargs = interaction.sent
        assert kwargs["ephemeral"] is True
        assert kwargs["allowed_mentions"].to_dict() == {"parse": []}
        assert "`" + SCAN_ID + "`" in kwargs["embeds"][0].description

    def test_public_answers(self, db):
        interaction = call(bot_for(db, public=True), "sf-scans")
        interaction.response.defer.assert_awaited_once_with(ephemeral=False, thinking=True)
        assert interaction.sent[1]["ephemeral"] is False

    def test_errors_are_private_even_when_answers_are_public(self, db):
        interaction = call(bot_for(db, public=True), "sf-scan", scan="NOPE1234")
        interaction.delete_original_response.assert_awaited_once()
        text, kwargs = interaction.sent
        assert text == "Scan NOPE1234 does not exist. Use /sf-scans to see available scans."
        assert kwargs["ephemeral"] is True

    def test_private_errors_keep_the_original_response(self, db):
        interaction = call(bot_for(db), "sf-scan", scan="NOPE1234")
        interaction.delete_original_response.assert_not_awaited()
        assert interaction.sent[1]["ephemeral"] is True

    def test_unexpected_errors_are_logged_not_shown(self, db, caplog):
        bot = bot_for(db)
        with mock.patch.object(bot.service, "call", side_effect=ValueError("internal detail")), \
                caplog.at_level(logging.ERROR, logger="sfdiscord"):
            interaction = call(bot, "sf-scans")
        assert interaction.sent[0] == "Something went wrong; the sfdiscord log has the details."
        assert "internal detail" in caplog.text

    def test_an_expired_interaction_is_left_alone(self, db):
        bot = bot_for(db)
        interaction = FakeInteraction()
        interaction.response.defer.side_effect = http_error(discord.NotFound, 404)
        run(command(bot, "sf-scans").callback(interaction))
        interaction.followup.send.assert_not_awaited()

    def test_lookup(self, db):
        interaction = call(bot_for(db), "sf-lookup", value="admin@EXAMPLE.com")
        embed = interaction.embed
        assert embed.description.startswith("`admin@EXAMPLE.com` · 2 results")
        assert "· Email Address\n" in embed.description

    def test_lookup_in_one_scan_by_its_name_and_a_type_by_its_description(self, db):
        bot = bot_for(db)
        with mock.patch.object(bot.service, "call", wraps=bot.service.call) as spy:
            interaction = call(bot, "sf-lookup", value="example.com", kind="email address", scan="example.com scan")
        args = [c.kwargs for c in spy.await_args_list if c.args[0] == "search_results"][0]
        assert args["scan_id"] == SCAN_ID and args["event_type"] == "EMAILADDR"
        assert "1 result" in interaction.embed.description

    def test_scans(self, db):
        embed = call(bot_for(db), "sf-scans", status=None, target=None).embed
        assert embed.description.index(SCAN2_ID) < embed.description.index(SCAN_ID)  # newest first

    def test_scan_by_name(self, db):
        embed = call(bot_for(db), "sf-scan", scan="EXAMPLE.COM SCAN").embed
        assert embed.title == "example.com scan" and embed.footer.text == f"Scan {SCAN_ID}"
        fields = {f.name: f.value for f in embed.fields}
        assert fields["Findings"] == "1 high"
        assert "E\\-mail address admin\\@example.com exposed" in fields["Top findings"]

    def test_the_newest_scan_of_a_name_wins(self, db):
        add_scan(db, "NEWER001", "spiderfoot.net", "spiderfoot.net", "FINISHED", age=-60)
        add_scan(db, "OLDER001", "spiderfoot.net", "spiderfoot.net", "FINISHED", age=86400)
        embed = call(bot_for(db), "sf-scan", scan="spiderfoot.net").embed
        assert embed.footer.text == "Scan NEWER001"

    def test_an_unknown_scan_name(self, db):
        text = call(bot_for(db), "sf-scan", scan="no such scan").sent[0]
        assert text == "No scan is called `no such scan`. Pick one from the suggestions, or see /sf-scans."

    def test_results(self, db):
        embed = call(bot_for(db), "sf-results", scan=SCAN_ID, kind="IP Address").embed
        assert embed.title == "IP Address"
        assert "`93.184.216.34` ×2" in embed.description  # the false positive is left out
        assert "93.184.216.35" not in embed.description

    def test_results_of_an_unknown_type(self, db):
        text = call(bot_for(db), "sf-results", scan=SCAN_ID, kind="IP_ADRESS").sent[0]
        assert "IP_ADRESS" in text and "IP_ADDRESS" in text


class TestSubmit:

    def submit(self, bot, **arguments):
        arguments.setdefault("target", "8.8.8.8")
        return call(bot, "sf-submit", **arguments)

    def test_starts_a_passive_scan_and_remembers_whom_to_tell(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, link_base="https://sf.example")
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()) as start:
            interaction = self.submit(bot)
        assert start.call_args.args[:3] == ("8.8.8.8", "8.8.8.8", "IP_ADDRESS")
        assert start.call_args.args[-1] == "passive"
        embed = interaction.embed
        assert embed.title == "Scan started" and embed.url == "https://sf.example/scaninfo?id=NEW12345"
        assert embed.footer.text == "I'll send you a direct message when it ends."
        assert bot.watchlist.items() == [("NEW12345", {"channel_id": CHANNEL, "user_id": USER, "guild_id": GUILD})]

    def test_public_scans_are_announced_in_the_channel(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, public=True)
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()):
            interaction = self.submit(bot)
        assert interaction.embed.footer.text == "I'll post here when it ends."
        assert bot.watchlist.items() == [("NEW12345", {"channel_id": CHANNEL, "user_id": USER, "guild_id": GUILD})]

    def test_use_case_type_and_name(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0)
        use_case = discord.app_commands.Choice(name="All", value="all")
        kind = discord.app_commands.Choice(name="Username", value="USERNAME")
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()) as start:
            interaction = self.submit(bot, target="jdoe", use_case=use_case, kind=kind, name="Case 7")
        name, target, target_type, quoted = start.call_args.args[:4]
        assert (name, target, target_type, quoted) == ("Case 7", "jdoe", "USERNAME", '"jdoe"')
        assert start.call_args.args[-1] == "all"
        fields = {f.name: f.value for f in interaction.embed.fields}
        assert fields["Modules"] == "All modules · 42 modules" and fields["Name"] == "Case 7"

    def test_internal_targets_are_refused(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0)
        with mock.patch.object(bot.service.backend, "start_scan") as start:
            text = self.submit(bot, target="10.0.0.1").sent[0]
        start.assert_not_called()
        assert text.startswith("Refusing to scan 10.0.0.1") and "restart sfdiscord with --allow-internal-targets" in text
        assert len(bot.watchlist) == 0

    def test_internal_targets_when_the_operator_allows_them(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, allow_internal_targets=True)
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()) as start:
            self.submit(bot, target="10.0.0.1")
        start.assert_called_once()

    @pytest.mark.parametrize("limit,refused", [(1, True), (2, False), (0, False)])
    def test_running_scans_limit(self, db, limit, refused):
        bot = bot_for(db, allow_scans=True, max_active_scans=limit)  # the fixture has one running scan
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()) as start:
            interaction = self.submit(bot)
        assert start.called is not refused
        if refused:
            assert interaction.sent[0].startswith("1 scan is already running, and this bot starts new ones only "
                                                  "while fewer than 1 are.")

    def test_scans_whose_scanner_is_gone_do_not_count_as_running(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=1)  # the fixture's running scan has a dead scanner
        dead = (SpiderFootScannerLock.DEAD, None)
        with mock.patch.object(SpiderFootScannerLock, "probe", return_value=dead) as probe, \
                mock.patch.object(bot.service.backend, "start_scan", return_value=started()) as start:
            self.submit(bot)
        probe.assert_called_with(bot.service.backend.db_path, SCAN2_ID)
        start.assert_called_once()

    def test_only_the_database_backend_probes_scanners(self, db):
        bot = bot_for(db)
        with mock.patch.object(SpiderFootScannerLock, "probe") as probe:
            bot.service.backend.kind = "web"
            assert bot.scanner_gone(SCAN2_ID) is False
        probe.assert_not_called()

    def test_the_token_never_reaches_the_scanner_process(self, db, tmp_path, monkeypatch):
        monkeypatch.setenv("SPIDERFOOT_DISCORD_TOKEN", "MTIz.FAKE.token")
        monkeypatch.setenv("SPIDERFOOT_LOGS", str(tmp_path))
        bot = bot_for(db, allow_scans=True, max_active_scans=0)
        with mock.patch("spiderfoot.mcp.direct.subprocess.Popen", side_effect=OSError("stop here")) as popen:
            text = self.submit(bot).sent[0]
        assert "Could not launch the scanner process" in text
        assert "SPIDERFOOT_DISCORD_TOKEN" not in popen.call_args.kwargs["env"]

    def test_a_backend_crash_is_reported_without_its_detail(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0)
        with mock.patch.object(bot.service.backend, "start_scan", side_effect=OSError("/secret/path")):
            text = self.submit(bot).sent[0]
        assert text == "Internal error while running /sf-submit (OSError); see the sfdiscord log."
        assert len(bot.watchlist) == 0


def add_scan(db, scan_id, name, target, status, age):
    """Another scan in the fixture database, created ``age`` seconds ago."""
    dbh = SpiderFootDb({"__database": db})
    dbh.scanInstanceCreate(scan_id, name, target)
    dbh.conn.execute("UPDATE tbl_scan_instance SET created = ? WHERE guid = ?", ((time.time() - age) * 1000, scan_id))
    dbh.conn.commit()
    dbh.scanInstanceSet(scan_id, started=(time.time() - age) * 1000, status=status,
                        ended=time.time() * 1000 if status == "FINISHED" else None)
    dbh.close()


class TestStop:

    def test_stop_by_name_prefers_the_running_scan(self, db):
        add_scan(db, "NEWER001", "spiderfoot.net", "spiderfoot.net", "FINISHED", age=-60)  # newest, ended
        bot = bot_for(db, allow_scans=True)
        answer = {"scan_id": SCAN2_ID, "status": "ABORT-REQUESTED", "stop_requested": True}
        with mock.patch.object(bot.service.backend, "stop_scan", return_value=answer) as stop:
            interaction = call(bot, "sf-stop", scan="spiderfoot.net")
        stop.assert_called_once_with(SCAN2_ID)
        assert interaction.sent[0].startswith(f"Stopping scan `{SCAN2_ID}`.")

    def test_stopping_an_ended_scan(self, db):
        text = call(bot_for(db, allow_scans=True), "sf-stop", scan=SCAN_ID).sent[0]
        assert text == f"Scan {SCAN_ID} is already FINISHED; there is nothing to stop."

    def test_a_scan_the_direct_backend_did_not_start(self, db):
        text = call(bot_for(db, allow_scans=True), "sf-stop", scan=SCAN2_ID).sent[0]
        assert text.startswith(f"Scan {SCAN2_ID} was not started by this sfdiscord process")
        assert "run sfdiscord with the web backend (--url)" in text


class TestAutocomplete:

    def test_scans_match_id_name_or_target(self, db):
        bot = bot_for(db)
        choices = run(bot.complete_scan(FakeInteraction(autocomplete=True), "EXAMPLE"))
        assert [(c.name, c.value) for c in choices] == [("example.com scan · Finished · ABCD1234", SCAN_ID)]
        assert len(run(bot.complete_scan(FakeInteraction(autocomplete=True), ""))) == 2
        assert [c.value for c in run(bot.complete_scan(FakeInteraction(autocomplete=True), "efgh"))] == [SCAN2_ID]

    def test_stop_suggests_running_scans_only(self, db):
        bot = bot_for(db, allow_scans=True)
        assert [c.value for c in run(bot.complete_running_scan(FakeInteraction(autocomplete=True), ""))] == [SCAN2_ID]

    def test_types_of_the_chosen_scan_most_frequent_first(self, db):
        bot = bot_for(db)
        choices = run(bot.complete_type(FakeInteraction(autocomplete=True, scan=SCAN_ID), ""))
        assert choices[0].value == "IP_ADDRESS" and choices[0].name == "IP Address · IP_ADDRESS · 3"
        assert [c.value for c in run(bot.complete_type(FakeInteraction(autocomplete=True, scan=SCAN_ID), "mail"))] == [
            "EMAILADDR"]

    def test_types_without_a_scan(self, db):
        bot = bot_for(db)
        choices = run(bot.complete_type(FakeInteraction(autocomplete=True, scan=None), "bitcoin"))
        assert "BITCOIN_ADDRESS" in [c.value for c in choices] and len(choices) <= 25

    def test_failures_suggest_nothing(self, db):
        bot = bot_for(db)
        with mock.patch.object(bot.service, "call", side_effect=CommandError("down")):
            assert run(bot.complete_scan(FakeInteraction(autocomplete=True), "x")) == []
            assert run(bot.complete_type(FakeInteraction(autocomplete=True, scan=SCAN_ID), "x")) == []

    def test_autocomplete_goes_through_discordpy(self, db):
        """The callbacks have the signature discord.py requires, and it sends their choices."""
        bot = bot_for(db)
        interaction = FakeInteraction(autocomplete=True)
        interaction.response.is_done = mock.Mock(return_value=False)
        namespace = discord.app_commands.Namespace.__new__(discord.app_commands.Namespace)
        namespace.__dict__.update({"scan": "exa"})
        run(command(bot, "sf-scan")._invoke_autocomplete(interaction, "scan", namespace))
        sent = interaction.response.autocomplete.await_args.args[0]
        assert [c.value for c in sent] == [SCAN_ID]


class TestEveryResult:

    def test_scan_shows_values_by_type_and_attaches_them_all(self, db):
        interaction = call(bot_for(db), "sf-scan", scan=SCAN_ID)
        head, results = interaction.sent[1]["embeds"]
        assert head.title == "example.com scan"
        assert [f.name for f in results.fields] == ["Country Name · 1", "Domain Name · 1", "Email Address · 1",
                                                    "Internet Name · 2", "IP Address · 1", "Web Server · 1"]
        text = attached(interaction.sent[1])
        assert text.startswith("SpiderFoot scan: example.com scan\n")
        assert "Raw Data from RIRs/APIs (1)\n  {xxx" in text and "93.184.216.35" not in text  # no false positives

    def test_every_page_is_read(self, db, monkeypatch):
        monkeypatch.setattr(shaping, "MAX_RESULTS_LIMIT", 2)
        bot = bot_for(db)
        with mock.patch.object(bot.service, "call", wraps=bot.service.call) as spy:
            interaction = call(bot, "sf-lookup", value="example")
        pages = [c.kwargs["offset"] for c in spy.await_args_list if c.args[0] == "search_results"]
        assert pages == [0, 2, 4]
        assert interaction.embed.description.startswith("`example` · 5 results")
        assert interaction.embed.description.count("`ABCD1234`") == 4 and interaction.sent[1].get("file") is None

    def test_a_lookup_beyond_what_is_read(self, db, monkeypatch):
        monkeypatch.setattr(bot_module, "LOOKUP_CAP", 3)
        interaction = call(bot_for(db), "sf-lookup", value="example")
        assert interaction.embed.footer.text == ("5 results; 3 of them are in the attached file; narrow the "
                                                 "lookup with a type or a scan.")
        assert attached(interaction.sent[1]).count("\n    ") == 3

    def test_results_of_one_type_in_a_file_when_they_do_not_fit(self, db):
        add_values(db, SCAN_ID, "INTERNET_NAME", [f"host-{i:03d}." + "a" * 120 + ".example.com" for i in range(60)])
        interaction = call(bot_for(db), "sf-results", scan=SCAN_ID, kind="INTERNET_NAME")
        assert interaction.embed.footer.text == "All of them are in the attached file."
        assert attached(interaction.sent[1]).count(".example.com\n") == 61


def add_values(db, scan_id, event_type, values):
    dbh = SpiderFootDb({"__database": db})
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    for value in values:
        dbh.scanEventStore(scan_id, SpiderFootEvent(event_type, value, "sfp_test", root))
    dbh.close()


class TestChannelPermissions:

    def submit(self, bot, **interaction):
        i = FakeInteraction(**interaction)
        with mock.patch.object(bot.service.backend, "start_scan", return_value=started()):
            run(command(bot, "sf-submit").callback(i, target="8.8.8.8"))
        return i

    def test_the_invite_asks_for_what_channel_messages_need(self):
        perms = bot_module.INVITE_PERMISSIONS
        assert perms.view_channel and perms.send_messages and perms.send_messages_in_threads
        assert perms.embed_links and perms.attach_files and not perms.administrator

    def test_public_answers_say_when_the_bot_cannot_post_in_the_channel(self, db, caplog):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, public=True)
        lacking = discord.Permissions(view_channel=True, send_messages=True)
        with caplog.at_level(logging.WARNING, logger="sfdiscord"):
            i = self.submit(bot, app_permissions=lacking)
        assert i.embed.footer.text == ("I can't post in this channel (missing Embed Links, Attach Files), so I'll send "
                                       "you a direct message when it ends. Give the bot those permissions here to get "
                                       "it in the channel.")
        assert f"channel {CHANNEL} (missing Embed Links, Attach Files)" in caplog.text

    def test_threads_need_their_own_permission(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, public=True)
        perms = discord.Permissions(view_channel=True, send_messages=True, embed_links=True, attach_files=True)
        i = self.submit(bot, app_permissions=perms, channel_type=discord.ChannelType.public_thread)
        assert "missing Send Messages in Threads" in i.embed.footer.text

    def test_administrators_and_full_permissions(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0, public=True)
        assert self.submit(bot, app_permissions=discord.Permissions(administrator=True)).embed.footer.text == (
            "I'll post here when it ends.")
        assert self.submit(bot).embed.footer.text == "I'll post here when it ends."

    def test_private_answers_do_not_care(self, db):
        bot = bot_for(db, allow_scans=True, max_active_scans=0)
        i = self.submit(bot, app_permissions=discord.Permissions.none())
        assert i.embed.footer.text == "I'll send you a direct message when it ends."
