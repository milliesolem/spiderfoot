# -*- coding: utf-8 -*-
"""The Discord bot: slash commands over the SpiderFoot MCP tools, access checks and end-of-scan messages.

Commands are registered per server (``--guild``), so they appear at once and
nowhere else. Every interaction passes the access check first, autocomplete
included, because suggestions show scan names and targets.

Answers list every result: as many as fit in the message, and all of them in
an attached text file when they do not.
"""

import asyncio
import contextlib
import dataclasses
import logging
import re
import secrets
import time
import typing
from typing import Optional

import discord
from discord import app_commands

from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.mcp import shaping, validate
from spiderfoot.mcp.errors import NotFoundError, SpiderFootMCPError

from . import batch as batches
from . import render
from .service import CommandError, SpiderFootService
from .watch import Watchlist

log = logging.getLogger("sfdiscord")

# Only needed for end-of-scan messages posted in a channel (--public), which carry a results
# file. Replies to slash commands need no permissions at all.
INVITE_PERMISSIONS = discord.Permissions(view_channel=True, send_messages=True, send_messages_in_threads=True,
                                         embed_links=True, attach_files=True)
THREAD_TYPES = frozenset({discord.ChannelType.public_thread, discord.ChannelType.private_thread,
                          discord.ChannelType.news_thread})
NO_MENTIONS = discord.AllowedMentions.none()
MESSAGE_LIMIT = 2000

SCANS_LIMIT = 10
SUMMARY_FINDINGS = 5
# How many rows the answers read at most: they list all of them, in a file when needed.
LOOKUP_CAP = 5_000
RESULTS_CAP = 20_000
BATCH_RESULTS_CAP = 50_000
# Characters of each value in the files; raw data can be far longer, and the web UI has all of it.
FILE_VALUE_LENGTH = 2_000
# How long a batch target may stay "starting" before the bot stops looking for its scan, and how
# often it is tried (a start cut short by a restart, or SpiderFoot going away mid-way).
STARTING_GRACE = 180.0
START_ATTEMPTS = 3
CHOICES_LIMIT = 25
SCANS_TTL = 10.0
TYPES_TTL = 30.0
LABELS_TTL = 3600.0

USE_CASE_CHOICES = [
    app_commands.Choice(name="Passive: never contacts the target (default)", value="passive"),
    app_commands.Choice(name="Footprint: what the target exposes to the Internet", value="footprint"),
    app_commands.Choice(name="Investigate: signs that the target is malicious", value="investigate"),
    app_commands.Choice(name="All modules: everything, slowest", value="all"),
]
TARGET_TYPE_CHOICES = [
    app_commands.Choice(name="Username", value="USERNAME"),
    app_commands.Choice(name="Person's name", value="HUMAN_NAME"),
]
_BATCH_VALUE = re.compile(r"^batch[:\s]\s*([0-9A-Fa-f]{8})$", re.IGNORECASE)
STATUS_CHOICES = [
    app_commands.Choice(name="Running", value="active"),
    app_commands.Choice(name="Ended", value="done"),
]


@dataclasses.dataclass(frozen=True)
class BotSettings:
    """What the operator configured on the command line or in the environment."""

    guilds: typing.FrozenSet[int]
    roles: typing.FrozenSet[int] = frozenset()
    users: typing.FrozenSet[int] = frozenset()
    public: bool = False
    link_base: Optional[str] = None
    max_active_scans: int = 3
    notify_interval: float = 30.0
    state_path: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class Access:
    """Who may use the commands: members of the listed servers and, when given, of the listed roles or users."""

    guilds: typing.FrozenSet[int]
    roles: typing.FrozenSet[int] = frozenset()
    users: typing.FrozenSet[int] = frozenset()

    @property
    def restricted(self) -> bool:
        return bool(self.roles or self.users)

    def refusal(self, guild_id: Optional[int], user_id: int, role_ids: typing.Iterable[int]) -> Optional[str]:
        """Why this user may not run a command here, or None."""
        if guild_id is None:
            return "SpiderFoot commands only work in a server."
        if guild_id not in self.guilds:
            return "SpiderFoot isn't enabled for this server."
        if self.restricted and user_id not in self.users and not self.roles.intersection(role_ids):
            return ("You're not on this bot's list of SpiderFoot users. Ask whoever runs it to add you or one of "
                    "your roles.")
        return None


def role_ids(user: typing.Any) -> typing.Set[int]:
    """IDs of a member's roles. The raw list is read too, in case a role is missing from the cache."""
    ids = {getattr(role, "id", None) for role in getattr(user, "roles", None) or ()}
    ids.update(getattr(user, "_roles", None) or ())
    ids.discard(None)
    return ids


def who(interaction: discord.Interaction) -> str:
    return f"user {interaction.user.id} in server {interaction.guild_id}"


def final_status(status: Optional[str]) -> str:
    """The status SpiderFoot gives a scan whose scanner died when it ends it (sfscan.sweepOrphanedScans)."""
    return "ABORTED" if status in ("ABORT-REQUESTED", "ABORTING") else "ERROR-FAILED"


class CommandTree(app_commands.CommandTree):
    """Refuses every interaction, autocomplete included, that the access rules do not allow."""

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        refusal = self.client.access.refusal(interaction.guild_id, interaction.user.id, role_ids(interaction.user))
        if refusal is None:
            return True
        log.info("Refused an interaction from %s: %s", who(interaction), refusal)
        with contextlib.suppress(discord.HTTPException):
            if interaction.type is discord.InteractionType.autocomplete:
                await interaction.response.autocomplete([])
            else:
                await interaction.response.send_message(refusal, ephemeral=True, allowed_mentions=NO_MENTIONS)
        return False


class SpiderFootBot(discord.Client):
    """A Discord client that answers SpiderFoot slash commands."""

    def __init__(self, service: SpiderFootService, settings: BotSettings) -> None:
        # The bot never joins voice channels, so discord.py need not warn that voice is unsupported.
        discord.VoiceClient.warn_nacl = discord.VoiceClient.warn_dave = False
        # Guilds (not privileged) keeps servers and their roles in the cache, for the role check.
        super().__init__(intents=discord.Intents(guilds=True), allowed_mentions=NO_MENTIONS)
        self.service = service
        self.settings = settings
        self.access = Access(settings.guilds, settings.roles, settings.users)
        self.watchlist = Watchlist(settings.state_path)
        self.tree = CommandTree(self)
        self._submit_lock = asyncio.Lock()
        self._watcher: Optional[asyncio.Task] = None
        self._scans: typing.Tuple[float, typing.List[dict]] = (0.0, [])
        self._types: typing.Tuple[float, typing.Dict[str, dict]] = (0.0, {})
        self._scan_types: typing.Dict[str, typing.Tuple[float, list]] = {}

    @property
    def private(self) -> bool:
        return not self.settings.public

    # ------------------------------------------------------------ lifecycle

    async def setup_hook(self) -> None:
        await self.service.load()
        self.add_commands()
        await self.sync_commands(self.settings.guilds)
        self._watcher = asyncio.create_task(self.watch_scans(), name="sfdiscord-watch")

    async def close(self) -> None:
        if self._watcher:
            self._watcher.cancel()
        await super().close()

    def invite_url(self, guild_id: Optional[int] = None) -> str:
        return discord.utils.oauth_url(
            self.application_id or 0, permissions=INVITE_PERMISSIONS, scopes=("bot", "applications.commands"),
            guild=discord.Object(guild_id) if guild_id else discord.utils.MISSING,
            disable_guild_select=bool(guild_id))

    async def sync_commands(self, guild_ids: typing.Iterable[int]) -> None:
        for guild_id in sorted(guild_ids):
            try:
                synced = await self.tree.sync(guild=discord.Object(guild_id))
                log.info("Registered %d commands in server %s", len(synced), guild_id)
            except discord.Forbidden:
                log.warning("Could not register the commands in server %s: the bot is not in it, or was invited "
                            "without the applications.commands scope. Invite it with %s",
                            guild_id, self.invite_url(guild_id))
            except discord.HTTPException as e:
                log.warning("Could not register the commands in server %s (HTTP %s)", guild_id, e.status)

    async def on_ready(self) -> None:
        log.info("Connected to Discord as %s (%s)", self.user, getattr(self.user, "id", None))
        joined = {guild.id for guild in self.guilds}
        for guild_id in sorted(self.settings.guilds - joined):
            log.warning("The bot is not in server %s yet. Invite it with %s", guild_id, self.invite_url(guild_id))

    async def on_guild_join(self, guild: discord.Guild) -> None:
        if guild.id in self.settings.guilds:
            await self.sync_commands([guild.id])
        else:
            log.warning("Added to server %s, which --guild does not list; its members cannot use the commands.",
                        guild.id)

    # ------------------------------------------------------------- commands

    def add_commands(self) -> None:
        """Define the slash commands; those that change something only when the backend allows it."""
        commands: typing.List[app_commands.Command] = []

        if self.service.can("start_scan"):
            @app_commands.command(name="sf-submit", description="Start a SpiderFoot scan")
            @app_commands.describe(
                target="Domain, IP, netblock, ASN, e-mail, phone (+ digits), crypto address, username or name",
                use_case="Which modules run (default: passive, which never contacts the target)",
                kind="Needed for a username or a person's name, unless you wrap it in double quotes",
                name="Scan name (default: the target)")
            @app_commands.rename(kind="type")
            @app_commands.choices(use_case=USE_CASE_CHOICES, kind=TARGET_TYPE_CHOICES)
            async def sf_submit(interaction: discord.Interaction, target: app_commands.Range[str, 1, 255],
                                use_case: Optional[app_commands.Choice[str]] = None,
                                kind: Optional[app_commands.Choice[str]] = None,
                                name: Optional[app_commands.Range[str, 1, 100]] = None) -> None:
                await self.submit(interaction, target, use_case.value if use_case else "passive",
                                  kind.value if kind else None, name)
            commands.append(sf_submit)

            @app_commands.command(name="sf-batch", description="Start one scan per target, such as a list of usernames")
            @app_commands.describe(
                targets="Separated by commas or spaces; plain words are usernames, names with spaces go in quotes",
                kind="Take every target as this type (default: detect each one)",
                use_case="Which modules run (default: passive, which never contacts the targets)")
            @app_commands.rename(kind="type")
            @app_commands.choices(use_case=USE_CASE_CHOICES, kind=TARGET_TYPE_CHOICES)
            async def sf_batch(interaction: discord.Interaction, targets: app_commands.Range[str, 1, 6000],
                               kind: Optional[app_commands.Choice[str]] = None,
                               use_case: Optional[app_commands.Choice[str]] = None) -> None:
                await self.batch(interaction, targets, kind.value if kind else None,
                                 use_case.value if use_case else "passive")
            commands.append(sf_batch)

        @app_commands.command(name="sf-lookup", description="Search the results of existing scans for a value")
        @app_commands.describe(value="Text to look for: an e-mail, host name, IP, username ... (2+ characters)",
                               kind="Only results of this type", scan="Only this scan (name or ID)")
        @app_commands.rename(kind="type")
        async def sf_lookup(interaction: discord.Interaction, value: app_commands.Range[str, 2, 500],
                            kind: Optional[app_commands.Range[str, 1, 80]] = None,
                            scan: Optional[app_commands.Range[str, 1, 255]] = None) -> None:
            await self.lookup(interaction, value, kind, scan)

        @app_commands.command(name="sf-scans", description="List recent scans")
        @app_commands.describe(status="Only running or only ended scans",
                               target="Only scans whose target or name contains this")
        @app_commands.choices(status=STATUS_CHOICES)
        async def sf_scans(interaction: discord.Interaction, status: Optional[app_commands.Choice[str]] = None,
                           target: Optional[app_commands.Range[str, 1, 255]] = None) -> None:
            await self.scans(interaction, status.value if status else None, target)

        @app_commands.command(name="sf-scan", description="Show a scan: status, top findings and every result")
        @app_commands.describe(scan="Scan name or ID")
        async def sf_scan(interaction: discord.Interaction, scan: app_commands.Range[str, 1, 255]) -> None:
            await self.scan(interaction, scan)

        @app_commands.command(name="sf-results", description="List the distinct values of one result type in a scan")
        @app_commands.describe(scan="Scan name or ID", kind="Result type, such as Email Address or Internet Name")
        @app_commands.rename(kind="type")
        async def sf_results(interaction: discord.Interaction, scan: app_commands.Range[str, 1, 255],
                             kind: app_commands.Range[str, 1, 80]) -> None:
            await self.results(interaction, scan, kind)

        for command in (sf_lookup, sf_scan, sf_results):
            command.autocomplete("scan")(self.complete_scan)
        for command in (sf_lookup, sf_results):
            command.autocomplete("kind")(self.complete_type)
        commands += [sf_lookup, sf_scans, sf_scan, sf_results]

        if self.service.can("stop_scan"):
            @app_commands.command(name="sf-stop", description="Stop a running scan, or a batch")
            @app_commands.describe(scan="Scan name or ID, or a batch from the suggestions")
            async def sf_stop(interaction: discord.Interaction, scan: app_commands.Range[str, 1, 255]) -> None:
                await self.stop(interaction, scan)

            sf_stop.autocomplete("scan")(self.complete_running_scan)
            commands.append(sf_stop)

        # Without an allow-list, Discord shows the commands only to members who can manage the
        # server, until an admin grants them to roles (Server Settings > Integrations). With
        # one, everyone sees them and the bot checks the list itself.
        permissions = None if self.access.restricted else discord.Permissions(manage_guild=True)
        guilds = [discord.Object(guild_id) for guild_id in sorted(self.settings.guilds)]
        for command in commands:
            command.default_permissions = permissions
            command.guild_only = True
            self.tree.add_command(command, guilds=guilds, override=True)

    async def respond(self, interaction: discord.Interaction,
                      work: typing.Callable[[], typing.Awaitable[render.Message]]) -> None:
        """Acknowledge at once (Discord allows 3 seconds), then send what ``work`` returns, or its error."""
        try:
            await interaction.response.defer(ephemeral=self.private, thinking=True)
        except discord.HTTPException as e:
            log.warning("Could not acknowledge a command from %s (HTTP %s)", who(interaction), e.status)
            return
        try:
            message = await work()
        except CommandError as e:
            await self.fail(interaction, str(e))
            return
        except Exception:  # noqa: BLE001 - the person gets a short message, the log gets the detail
            log.exception("A command from %s failed", who(interaction))
            await self.fail(interaction, "Something went wrong; the sfdiscord log has the details.")
            return
        try:
            await self.send(interaction.followup.send, message, ephemeral=self.private, allowed_mentions=NO_MENTIONS)
        except discord.HTTPException as e:
            log.warning("Could not send the answer to %s (HTTP %s)", who(interaction), e.status)

    @staticmethod
    async def send(send: typing.Callable[..., typing.Awaitable], message: render.Message, **kwargs: typing.Any) -> None:
        """Send ``message``. When Discord refuses its file as too large, send it without, saying so."""
        try:
            await send(**message.kwargs(), **kwargs)
        except discord.HTTPException as e:
            if e.status != 413 or not message.attachment:
                raise
            log.warning("Discord refused a %d-byte results file as too large; sending the message without it.",
                        len(message.attachment[1]))
            note = "The results file was too large for Discord; the web UI has every result."
            content = f"{message.content}\n{note}" if message.content else note
            await send(**dict(message.kwargs(attach=False), content=content), **kwargs)

    async def fail(self, interaction: discord.Interaction, text: str) -> None:
        """Errors are only shown to the person who ran the command, even with --public."""
        if not self.private:
            with contextlib.suppress(discord.HTTPException):
                await interaction.delete_original_response()
        try:
            await interaction.followup.send(render.clip(text, MESSAGE_LIMIT), ephemeral=True,
                                            allowed_mentions=NO_MENTIONS)
        except discord.HTTPException as e:
            log.warning("Could not send an error to %s (HTTP %s)", who(interaction), e.status)

    async def submit(self, interaction: discord.Interaction, target: str, use_case: str,
                     target_type: Optional[str], name: Optional[str]) -> None:
        async def work() -> render.Message:
            async with self._submit_lock:
                limit = self.settings.max_active_scans
                if limit:
                    running = await self.running_scans()
                    if running >= limit:
                        raise CommandError(
                            f"{render.plural(running, 'scan is', 'scans are')} already running, and this bot "
                            f"starts new ones only while fewer than {limit} are. Wait for one to end, or stop one "
                            "with /sf-stop.")
                out = await self.service.call("start_scan", target=target, use_case=use_case,
                                              target_type=target_type, name=name)
            self._scans = (0.0, [])
            self.watchlist.add(out["scan_id"], user_id=interaction.user.id, channel_id=interaction.channel_id,
                               guild_id=interaction.guild_id)
            log.info("%s started scan %s of %r (%s)", who(interaction), out["scan_id"], out.get("target"), use_case)
            notice = self.end_notice(interaction, "it ends")
            return render.Message(embeds=[render.scan_started(out, use_case, self.settings.link_base, notice)])
        await self.respond(interaction, work)

    async def batch(self, interaction: discord.Interaction, text: str, target_type: Optional[str],
                    use_case: str) -> None:
        async def work() -> render.Message:
            found = batches.split_targets(text, target_type)
            if not found:
                raise CommandError("No targets there. Separate them with commas or spaces, and put a name with "
                                   "spaces in double quotes.")
            if len(found) > batches.TOKEN_LIMIT:
                raise CommandError(f"That's {len(found)} targets; a batch takes at most {batches.BATCH_LIMIT}. "
                                   "Split it into smaller batches.")
            items = batches.parse(text, target_type)
            if len(items) > batches.BATCH_LIMIT:
                raise CommandError(f"That's {len(items)} different targets; a batch takes at most "
                                   f"{batches.BATCH_LIMIT}. Split it into smaller batches.")
            if not self.service.settings.allow_internal_targets:
                await asyncio.to_thread(batches.apply_policy, items)
            if not any(i["state"] == "waiting" for i in items):
                reasons = "\n".join(f"{render.code(i['target'], 80)}: {i['error']}" for i in items)
                raise CommandError(render.clip(f"None of these can be scanned.\n{reasons}", MESSAGE_LIMIT))
            batch_id = secrets.token_hex(4).upper()
            self.watchlist.put_batch(batch_id, {"user_id": interaction.user.id, "channel_id": interaction.channel_id,
                                                "guild_id": interaction.guild_id, "use_case": use_case,
                                                "created": time.time(), "cancelled": False, "items": items})
            log.info("%s queued batch %s of %d targets (%s)", who(interaction), batch_id,
                     sum(1 for i in items if i["state"] == "waiting"), use_case)
            await self.pump()
            record = self.watchlist.batch(batch_id) or {"items": items, "use_case": use_case}
            notice = self.end_notice(interaction, "they have all ended")
            if any(i["state"] == "waiting" for i in record["items"]):
                notice += (f" At most {self.settings.max_active_scans} scans run at once; the rest start as others "
                           "end.")
            return render.batch_queued(batch_id, record, notice)
        await self.respond(interaction, work)

    async def lookup(self, interaction: discord.Interaction, value: str, event_type: Optional[str],
                     scan: Optional[str]) -> None:
        async def work() -> render.Message:
            log.info("%s looked up %r", who(interaction), value)
            scan_id = await self.resolve_scan(scan) if scan else None
            out = await self.pages("search_results", LOOKUP_CAP, value=value,
                                   event_type=await self.resolve_type(event_type), scan_id=scan_id,
                                   max_value_length=FILE_VALUE_LENGTH)
            return render.lookup(out, await self.type_labels(), self.service.can("start_scan"))
        await self.respond(interaction, work)

    async def scans(self, interaction: discord.Interaction, status: Optional[str], target: Optional[str]) -> None:
        async def work() -> render.Message:
            out = await self.service.call("list_scans", status=status, target=target, limit=SCANS_LIMIT)
            return render.Message(embeds=[render.scan_list(out, filtered=bool(status or target))])
        await self.respond(interaction, work)

    async def scan(self, interaction: discord.Interaction, scan: str) -> None:
        async def work() -> render.Message:
            scan_id = await self.resolve_scan(scan)
            report = await self.report(scan_id)
            correlations = await self.service.call("get_correlations", scan_id=scan_id, include_events=False,
                                                   limit=SUMMARY_FINDINGS)
            return render.scan_report(report["scan"], correlations, report["rows"], report["total"],
                                      await self.type_info(), self.settings.link_base)
        await self.respond(interaction, work)

    async def results(self, interaction: discord.Interaction, scan: str, event_type: str) -> None:
        async def work() -> render.Message:
            scan_id = await self.resolve_scan(scan)
            info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=1)
            out = await self.pages("get_scan_results", RESULTS_CAP, scan_id=scan_id,
                                   event_type=await self.resolve_type(event_type), unique=True,
                                   max_value_length=FILE_VALUE_LENGTH)
            labels = await self.type_labels()
            return render.result_list(out, info, labels.get(out.get("event_type"), out.get("event_type")))
        await self.respond(interaction, work)

    async def stop(self, interaction: discord.Interaction, scan: str) -> None:
        async def work() -> render.Message:
            found = _BATCH_VALUE.match(scan.strip())
            if found:
                return await self.stop_batch(interaction, found[1].upper())
            out = await self.service.call("stop_scan", scan_id=await self.resolve_scan(scan, running=True))
            self._scans = (0.0, [])
            log.info("%s stopped scan %s", who(interaction), out.get("scan_id"))
            return render.Message(content=render.stopping(out))
        await self.respond(interaction, work)

    async def stop_batch(self, interaction: discord.Interaction, batch_id: str) -> render.Message:
        """Cancel a batch's waiting targets and ask its running scans to stop; scans still starting are
        stopped as soon as they have started (see pump)."""
        async with self._submit_lock:
            record = self.watchlist.batch(batch_id)
            if record is None:
                raise CommandError(f"Batch {batch_id} has ended already, or never existed.")
            cancelled = 0
            for item in record["items"]:
                if item["state"] == "waiting":
                    item.update(state="cancelled")
                    cancelled += 1
            record["cancelled"] = True
            self.watchlist.put_batch(batch_id, record)
        stopping, refused = 0, []
        for item in record["items"]:
            if item["state"] != "started" or item.get("ended"):
                continue
            try:
                await self.service.call("stop_scan", scan_id=item["scan_id"])
                stopping += 1
            except CommandError as e:
                if "already" not in str(e):  # "already FINISHED", "already exited": nothing left to stop
                    log.info("Could not stop scan %s of batch %s: %s", item["scan_id"], batch_id, e)
                    refused.append(str(e))
        starting = sum(1 for i in record["items"] if i["state"] == "starting")
        self._scans = (0.0, [])
        log.info("%s stopped batch %s", who(interaction), batch_id)
        done = [f"cancelled {render.plural(cancelled, 'waiting target')}" if cancelled else "",
                f"asked {render.plural(stopping, 'running scan')} to stop" if stopping else "",
                f"will stop {render.plural(starting, 'scan')} still starting once {'it has' if starting == 1 else 'they have'} "
                "started" if starting else ""]
        done = [d for d in done if d]
        text = f"Batch `{batch_id}`: " + (" and ".join([", ".join(done[:-1]), done[-1]] if len(done) > 1 else done)
                                          or "nothing was left to stop") + "."
        if refused:
            text += (f" {render.plural(len(refused), 'running scan')} could not be stopped from here: "
                     f"{refused[0]} Stop {'it' if len(refused) == 1 else 'them'} from the SpiderFoot web UI.")
        return render.Message(content=render.clip(text + " The batch's results follow once its scans have ended.",
                                                  MESSAGE_LIMIT))

    def end_notice(self, interaction: discord.Interaction, what: str) -> str:
        """Where the end-of-scan message will go, and why not here when the bot cannot post in this channel."""
        if self.private:
            return f"I'll send you a direct message when {what}."
        missing = self.channel_gaps(interaction)
        if not missing:
            return f"I'll post here when {what}."
        log.warning("The bot cannot post in channel %s (missing %s); end-of-scan messages for %s go by direct "
                    "message.", interaction.channel_id, ", ".join(missing), who(interaction))
        return (f"I can't post in this channel (missing {', '.join(missing)}), so I'll send you a direct message "
                f"when {what}. Give the bot those permissions here to get it in the channel.")

    @staticmethod
    def channel_gaps(interaction: discord.Interaction) -> typing.List[str]:
        """The permissions the bot lacks in the interaction's channel to post an end-of-scan message there."""
        perms = getattr(interaction, "app_permissions", None)
        if perms is None or perms.administrator:
            return []
        thread = getattr(getattr(interaction, "channel", None), "type", None) in THREAD_TYPES
        needed = [("view_channel", "View Channel"),
                  ("send_messages_in_threads", "Send Messages in Threads") if thread else ("send_messages", "Send Messages"),
                  ("embed_links", "Embed Links"), ("attach_files", "Attach Files")]
        return [name for attr, name in needed if not getattr(perms, attr)]

    async def running_scans(self) -> int:
        """Scans running now, wherever they were started; those whose scanner died do not count."""
        active = await self.service.call("list_scans", status="active", limit=shaping.MAX_SCANS_LIMIT)
        listed = active.get("scans") or []
        running = sum(1 for s in listed if not self.scanner_gone(s["id"]))
        return running + max(int(active.get("total") or 0) - len(listed), 0)

    async def pump(self) -> None:
        """Start waiting batch targets, oldest batch first, while fewer than --max-active-scans scans run.

        A target is saved as "starting", under a scan name that identifies it, before its scan is
        started. When a start is cut short (a restart, SpiderFoot going away mid-way), a later round
        finds the scan by that name rather than starting it twice. The lock is let go during each
        start, so /sf-stop and /sf-submit need not wait for the whole queue. When SpiderFoot cannot be
        reached, the rest waits for the next round.
        """
        while True:
            async with self._submit_lock:
                picked = await self._next_start()
            if picked is None:
                return
            batch_id, index, item, use_case = picked
            out, error = None, None
            try:
                out = await self.service.call(
                    "start_scan", target=item["target"], use_case=use_case, name=item["name"],
                    target_type=item["type"] if item["type"] in ("USERNAME", "HUMAN_NAME") else None)
            except CommandError as e:
                error = e
            async with self._submit_lock:
                record = self.watchlist.batch(batch_id)
                if record is None:
                    return
                target = record["items"][index]
                if out is not None:
                    target.update(state="started", scan_id=out["scan_id"])
                    log.info("Batch %s started scan %s of %r", batch_id, out["scan_id"], target["target"])
                elif error.transient:
                    # it may still come up: found by its name next round (see _settle)
                    log.info("Batch %s could not start %r yet: %s", batch_id, target["target"], error)
                else:
                    target.update(state="failed", error=str(error))
                self.watchlist.put_batch(batch_id, record)
            self._scans = (0.0, [])
            if out is not None and record.get("cancelled"):
                await self._stop_quietly(out["scan_id"], batch_id)
            if error is not None and error.transient:
                return

    async def _next_start(self) -> Optional[typing.Tuple[str, int, dict, str]]:
        """With the lock held: settle starting targets, then mark the next waiting one starting.

        Returns (batch ID, item index, item, use case), or None when nothing may start now.
        """
        queue = [(b, r) for b, r in self.watchlist.batches()
                 if any(i["state"] in ("waiting", "starting") for i in r["items"])]
        if not queue:
            return None
        limit = self.settings.max_active_scans
        try:
            starting = 0
            for batch_id, record in queue:
                starting += await self._settle(batch_id, record)
            room = limit - await self.running_scans() - starting if limit else None
        except CommandError as e:
            log.info("Cannot start waiting batch targets yet: %s", e)
            return None
        if room is not None and room <= 0:
            return None
        for batch_id, record in queue:
            for index, item in enumerate(record["items"]):
                if item["state"] != "waiting":
                    continue
                suffix = f" · batch {batch_id}/{index + 1}"
                item.update(state="starting", since=time.time(), attempts=item.get("attempts", 0) + 1,
                            name=render.plain(item["target"], 100 - len(suffix)) + suffix)
                self.watchlist.put_batch(batch_id, record)
                return batch_id, index, item, record["use_case"]
        return None

    async def _settle(self, batch_id: str, record: dict) -> int:
        """Starting targets: adopt the scan that appeared under the target's name, or give the target back
        to the queue when none came within STARTING_GRACE. Also cancels the waiting targets of a batch
        whose server or user is no longer allowed. Returns how many targets are still starting."""
        changed, in_flight = False, 0
        revoked = self.revoked(record)
        if revoked and not record.get("cancelled"):
            log.info("Cancelling the waiting targets of batch %s: %s", batch_id, revoked)
            for item in record["items"]:
                if item["state"] == "waiting":
                    item.update(state="cancelled", error=revoked)
            record["cancelled"] = changed = True
        for item in record["items"]:
            if item["state"] != "starting":
                continue
            found = await self.service.call("list_scans", target=item["name"], limit=10)
            scan_id = next((s["id"] for s in found.get("scans") or [] if s.get("name") == item["name"]), None)
            if not scan_id and time.time() - (item.get("since") or 0) <= STARTING_GRACE:
                in_flight += 1
                continue
            changed = True
            if scan_id:
                item.update(state="started", scan_id=scan_id)
                log.info("Batch %s found scan %s of %r", batch_id, scan_id, item["target"])
                if record.get("cancelled"):
                    await self._stop_quietly(scan_id, batch_id)
            elif record.get("cancelled"):
                item.update(state="cancelled")
            elif item.get("attempts", 0) >= START_ATTEMPTS:
                item.update(state="failed", error="Its scan did not start; see the sfdiscord log.")
            else:
                item.update(state="waiting")
        if changed:
            self.watchlist.put_batch(batch_id, record)
        return in_flight

    def revoked(self, record: dict) -> Optional[str]:
        """Why a batch's targets may no longer start: its server is no longer served, or (with an allow-list of
        users only) its user was taken off it. Roles cannot be checked without the member."""
        if record.get("guild_id") and record["guild_id"] not in self.settings.guilds:
            return "SpiderFoot is no longer enabled for this server."
        if self.settings.users and not self.settings.roles and record["user_id"] not in self.settings.users:
            return "Its user is no longer on this bot's list."
        return None

    async def _stop_quietly(self, scan_id: str, batch_id: str) -> None:
        try:
            await self.service.call("stop_scan", scan_id=scan_id)
        except CommandError as e:
            log.info("Could not stop scan %s of stopped batch %s: %s", scan_id, batch_id, e)

    async def pages(self, tool: str, cap: int, **arguments: typing.Any) -> dict:
        """Every row of a paged tool, up to ``cap``: its first page's envelope with all the rows in "results"."""
        rows: list = []
        envelope: dict = {}
        offset = 0
        while True:
            out = await self.service.call(tool, offset=offset, limit=min(shaping.MAX_RESULTS_LIMIT, cap - len(rows)),
                                          **arguments)
            envelope = envelope or out
            page = out.get("results") or []
            rows.extend(page)
            if not page or out.get("next_offset") is None or len(rows) >= cap:
                break
            offset = out["next_offset"]
        return dict(envelope, results=rows, total=int(out.get("total") or 0))

    async def report(self, scan_id: str, cap: int = RESULTS_CAP) -> dict:
        """A scan's record and its distinct values (false positives left out): {"scan", "rows", "total"}."""
        info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=1)
        out = await self.pages("get_scan_results", cap, scan_id=scan_id, unique=True, max_value_length=FILE_VALUE_LENGTH)
        return {"scan": info, "rows": out["results"], "total": out["total"]}

    def scanner_gone(self, scan_id: str) -> bool:
        """Whether a scan's scanner process is proven gone (a reboot, kill -9) while its status says active.

        Only the database backend needs to ask: the web UI ends such scans itself, while the database
        backend only reads, and its scanner processes end them when the next scan starts.
        """
        backend = self.service.backend
        if backend.kind != "direct":
            return False
        verdict, _ = SpiderFootScannerLock.probe(backend.db_path, scan_id)
        return verdict == SpiderFootScannerLock.DEAD

    # ---------------------------------------------------------- lookups

    async def recent_scans(self) -> typing.List[dict]:
        """The newest scans, cached for a few seconds: autocomplete asks on every keystroke."""
        stamp, scans = self._scans
        if time.monotonic() - stamp > SCANS_TTL or not stamp:
            out = await self.service.call("list_scans", limit=shaping.MAX_SCANS_LIMIT)
            scans = out.get("scans") or []
            self._scans = (time.monotonic(), scans)
        return scans

    async def resolve_scan(self, value: str, running: bool = False) -> str:
        """A scan ID from what was typed: an ID, or a scan's exact name or target (the newest such scan)."""
        value = value.strip()
        scans = await self.recent_scans()
        if any(s["id"] == value for s in scans):
            return value
        folded = value.casefold()
        matches = [s for s in scans
                   if folded in (s["id"].casefold(), (s.get("name") or "").casefold(), (s.get("target") or "").casefold())]
        if running:
            matches = [s for s in matches if s.get("status") in shaping.ACTIVE_STATUSES] or matches
        if matches:
            return matches[0]["id"]
        if not validate.SCAN_ID_RE.match(value):
            raise CommandError(f"No scan is called {render.code(value, 100)}. Pick one from the suggestions, "
                               "or see /sf-scans.")
        return value  # an ID beyond the newest scans, or one that does not exist (the tool says so)

    async def type_info(self) -> typing.Dict[str, dict]:
        """Event type -> {event, description, raw, category}."""
        stamp, info = self._types
        if time.monotonic() - stamp > LABELS_TTL or not info:
            out = await self.service.call("list_event_types", limit=shaping.MAX_EVENT_TYPES_LIMIT)
            info = {t["event"]: t for t in out.get("event_types") or []}
            self._types = (time.monotonic(), info)
        return info

    async def type_labels(self) -> typing.Dict[str, str]:
        """Event type -> description, such as EMAILADDR -> Email Address."""
        return {event: t.get("description") or event for event, t in (await self.type_info()).items()}

    async def resolve_type(self, value: Optional[str]) -> Optional[str]:
        """An event type from what was typed: its name, in any case, or its description."""
        if not value:
            return None
        value = value.strip()
        labels = await self.type_labels()
        if value in labels:
            return value
        folded = value.casefold()
        for event_type, description in labels.items():
            if folded in (event_type.casefold(), description.casefold()):
                return event_type
        return value

    async def complete_scan(self, interaction: discord.Interaction,
                            current: str) -> typing.List[app_commands.Choice[str]]:
        return await self._scan_choices(current, running=False)

    async def complete_running_scan(self, interaction: discord.Interaction,
                                    current: str) -> typing.List[app_commands.Choice[str]]:
        """Running scans, and the batches still waiting or running."""
        needle = (current or "").strip()
        choices = [render.batch_choice(batch_id, record) for batch_id, record in self.watchlist.batches()
                   if any(i["state"] in ("waiting", "starting") or i["state"] == "started" and not i.get("ended")
                          for i in record["items"])
                   and (not needle or validate.casefold_match(needle, batch_id)
                        or any(validate.casefold_match(needle, i["target"]) for i in record["items"]))]
        return (choices + await self._scan_choices(current, running=True))[:CHOICES_LIMIT]

    async def _scan_choices(self, current: str, running: bool) -> typing.List[app_commands.Choice[str]]:
        try:
            scans = await self.recent_scans()
        except CommandError:
            return []
        if running:
            scans = [s for s in scans if s.get("status") in shaping.ACTIVE_STATUSES]
        needle = (current or "").strip()
        if needle:
            scans = [s for s in scans if any(validate.casefold_match(needle, s.get(k)) for k in ("id", "name", "target"))]
        return [render.scan_choice(s) for s in scans[:CHOICES_LIMIT]]

    async def complete_type(self, interaction: discord.Interaction,
                            current: str) -> typing.List[app_commands.Choice[str]]:
        """Result types of the chosen scan, most frequent first; without a scan, every type."""
        scan = getattr(interaction.namespace, "scan", None)
        try:
            if scan:
                options = await self._types_of(await self.resolve_scan(str(scan)))
            else:
                labels = await self.type_labels()
                options = sorted(((t, d, None) for t, d in labels.items()), key=lambda o: o[1].casefold())
        except CommandError:
            return []
        needle = (current or "").strip()
        if needle:
            options = [o for o in options if validate.casefold_match(needle, o[0]) or validate.casefold_match(needle, o[1])]
        return [render.type_choice(*o) for o in options[:CHOICES_LIMIT]]

    async def _types_of(self, scan_id: str) -> list:
        stamp, options = self._scan_types.get(scan_id, (0.0, []))
        if time.monotonic() - stamp > TYPES_TTL or not stamp:
            info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=300)
            options = [(t["type"], t.get("description") or t["type"], t.get("count"))
                       for t in info.get("event_types") or []]
            if len(self._scan_types) > 50:
                self._scan_types.clear()
            self._scan_types[scan_id] = (time.monotonic(), options)
        return options

    # ---------------------------------------------------- end-of-scan messages

    async def watch_scans(self) -> None:
        await self.wait_until_ready()
        while not self.is_closed():
            for step in (self.check_watched, self.check_batches, self.pump):
                try:
                    await step()
                except Exception:  # noqa: BLE001 - keep watching
                    log.exception("Checking watched scans failed")
            await asyncio.sleep(self.settings.notify_interval)

    async def check_watched(self) -> None:
        """Announce every watched scan that has ended, then forget it."""
        watched = self.watchlist.items()  # a copy: entries are removed along the way
        for scan_id, entry in watched:
            try:
                meta = await asyncio.to_thread(self.service.backend.scan_meta, scan_id)
            except NotFoundError:
                self.watchlist.remove(scan_id)  # deleted meanwhile
                continue
            except SpiderFootMCPError as e:
                log.debug("Cannot check scan %s yet: %s", scan_id, e)
                return  # the backend is down; try again next round
            status = meta.get("status")
            gone = status in shaping.ACTIVE_STATUSES and self.scanner_gone(scan_id)
            if status not in shaping.DONE_STATUSES and not gone:
                continue
            try:
                report = await self.report(scan_id)
                correlations = await self.service.call("get_correlations", scan_id=scan_id, include_events=False,
                                                       limit=SUMMARY_FINDINGS)
                types = await self.type_info()
            except CommandError as e:
                log.debug("Cannot summarise scan %s yet: %s", scan_id, e)
                continue
            if gone:
                report["scan"]["status"] = final_status(status)
            message = render.scan_report(report["scan"], correlations, report["rows"], report["total"], types,
                                         self.settings.link_base, ended=True)
            if await self.notify(entry, message):
                self.watchlist.remove(scan_id)

    async def check_batches(self) -> None:
        """Note which scans of each batch have ended; announce each batch whose scans have all ended."""
        finished = []
        async with self._submit_lock:
            for batch_id, record in self.watchlist.batches():
                changed = pending = False
                for item in record["items"]:
                    if item["state"] in ("waiting", "starting"):
                        pending = True
                    if item["state"] != "started" or item.get("ended"):
                        continue
                    try:
                        meta = await asyncio.to_thread(self.service.backend.scan_meta, item["scan_id"])
                    except NotFoundError:
                        item.update(ended=True, status="DELETED")
                        changed = True
                        continue
                    except SpiderFootMCPError as e:
                        log.debug("Cannot check batch %s yet: %s", batch_id, e)
                        return
                    status = meta.get("status")
                    if status in shaping.DONE_STATUSES:
                        item.update(ended=True, status=status)
                        changed = True
                    elif self.scanner_gone(item["scan_id"]):
                        item.update(ended=True, status=final_status(status))
                        changed = True
                    else:
                        pending = True
                if changed:
                    self.watchlist.put_batch(batch_id, record)
                if not pending:
                    finished.append((batch_id, record))
        for batch_id, record in finished:
            try:
                message = await self.batch_message(batch_id, record)
            except (CommandError, SpiderFootMCPError) as e:
                log.debug("Cannot summarise batch %s yet: %s", batch_id, e)
                continue
            if await self.notify(record, message):
                self.watchlist.remove_batch(batch_id)

    async def batch_message(self, batch_id: str, record: dict) -> render.Message:
        started = [i for i in record["items"] if i["state"] == "started" and i.get("status") != "DELETED"]
        cap = max(BATCH_RESULTS_CAP // max(len(started), 1), 1_000)
        reports = {}
        for item in started:
            try:
                await asyncio.to_thread(self.service.backend.scan_meta, item["scan_id"])
            except NotFoundError:
                continue  # deleted since
            report = await self.report(item["scan_id"], cap)
            if report["scan"].get("status") in shaping.ACTIVE_STATUSES and item.get("status"):
                report["scan"]["status"] = item["status"]  # its scanner died (see check_batches)
            reports[item["scan_id"]] = report
        return render.batch_ended(batch_id, record, reports, await self.type_info())

    async def notify(self, entry: dict, message: render.Message) -> bool:
        """Send an end-of-scan message: in the scan's channel with --public, else by direct message.
        False means try again later."""
        user_id, channel_id = entry["user_id"], entry.get("channel_id")
        served = not entry.get("guild_id") or entry["guild_id"] in self.settings.guilds
        if self.settings.public and channel_id and served:
            channel = self.get_partial_messageable(channel_id)
            ping = discord.AllowedMentions(everyone=False, roles=False, replied_user=False,
                                           users=[discord.Object(user_id)])
            try:
                await self.send(channel.send, dataclasses.replace(message, content=f"<@{user_id}>"),
                                allowed_mentions=ping)
                return True
            except (discord.Forbidden, discord.NotFound) as e:
                log.warning("Cannot post in channel %s (%s); sending user %s a direct message instead. Give the bot "
                            "View Channel, Send Messages, Embed Links and Attach Files there.",
                            channel_id, e.text or f"HTTP {e.status}", user_id)
                message = dataclasses.replace(message, content=f"I couldn't post this in <#{channel_id}>: the bot "
                                                               "lacks permissions there.")
            except discord.HTTPException as e:
                log.warning("Posting an end-of-scan message failed (HTTP %s); will retry.", e.status)
                return False
        try:
            user = await self.fetch_user(user_id)
            await self.send(user.send, message, allowed_mentions=NO_MENTIONS)
        except (discord.Forbidden, discord.NotFound):
            log.warning("Cannot send user %s a direct message (closed DMs?); dropping their end-of-scan message.",
                        user_id)
        except discord.HTTPException as e:
            log.warning("Sending an end-of-scan message failed (HTTP %s); will retry.", e.status)
            return False
        return True
