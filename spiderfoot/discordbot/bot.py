# -*- coding: utf-8 -*-
"""The Discord bot: slash commands over the SpiderFoot MCP tools, access checks and end-of-scan messages.

Commands are registered per server (``--guild``), so they appear at once and
nowhere else. Every interaction passes the access check first, autocomplete
included, because suggestions show scan names and targets.
"""

import asyncio
import contextlib
import dataclasses
import logging
import time
import typing
from typing import Optional

import discord
from discord import app_commands

from spiderfoot.db import SpiderFootScannerLock
from spiderfoot.mcp import shaping, validate
from spiderfoot.mcp.errors import NotFoundError, SpiderFootMCPError

from . import render
from .service import CommandError, SpiderFootService
from .watch import Watchlist

log = logging.getLogger("sfdiscord")

# Send Messages and Embed Links: only needed for end-of-scan messages posted in a channel
# (--public). Replies to slash commands need no permissions at all.
INVITE_PERMISSIONS = discord.Permissions(send_messages=True, embed_links=True)
NO_MENTIONS = discord.AllowedMentions.none()
MESSAGE_LIMIT = 2000

LOOKUP_LIMIT = 15
SCANS_LIMIT = 10
RESULTS_LIMIT = 25
SUMMARY_TYPES = 8
SUMMARY_FINDINGS = 5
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
        self._labels: typing.Tuple[float, typing.Dict[str, str]] = (0.0, {})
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
                target="Domain, IP, netblock, ASN, e-mail, phone (+ digits), Bitcoin address, username or name",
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

        @app_commands.command(name="sf-scan", description="Show a scan: status, result counts and top findings")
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
            @app_commands.command(name="sf-stop", description="Stop a running scan")
            @app_commands.describe(scan="Scan name or ID")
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

    async def respond(self, interaction: discord.Interaction, work: typing.Callable[[], typing.Awaitable[dict]]) -> None:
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
            await interaction.followup.send(**message, ephemeral=self.private, allowed_mentions=NO_MENTIONS)
        except discord.HTTPException as e:
            log.warning("Could not send the answer to %s (HTTP %s)", who(interaction), e.status)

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
        async def work() -> dict:
            async with self._submit_lock:
                limit = self.settings.max_active_scans
                if limit:
                    active = await self.service.call("list_scans", status="active", limit=shaping.MAX_SCANS_LIMIT)
                    listed = active.get("scans") or []
                    running = sum(1 for s in listed if not self.scanner_gone(s["id"]))
                    running += max(int(active.get("total") or 0) - len(listed), 0)
                    if running >= limit:
                        raise CommandError(
                            f"{render.plural(running, 'scan is', 'scans are')} already running, and this bot "
                            f"starts new ones only while fewer than {limit} are. Wait for one to end, or stop one "
                            "with /sf-stop.")
                out = await self.service.call("start_scan", target=target, use_case=use_case,
                                              target_type=target_type, name=name)
            self._scans = (0.0, [])
            self.watchlist.add(out["scan_id"], user_id=interaction.user.id, channel_id=interaction.channel_id,
                               private=self.private)
            log.info("%s started scan %s of %r (%s)", who(interaction), out["scan_id"], out.get("target"), use_case)
            notice = ("I'll send you a direct message when it ends." if self.private
                      else "I'll post here when it ends.")
            return {"embed": render.scan_started(out, use_case, self.settings.link_base, notice)}
        await self.respond(interaction, work)

    async def lookup(self, interaction: discord.Interaction, value: str, event_type: Optional[str],
                     scan: Optional[str]) -> None:
        async def work() -> dict:
            log.info("%s looked up %r", who(interaction), value)
            scan_id = await self.resolve_scan(scan) if scan else None
            out = await self.service.call("search_results", value=value, event_type=await self.resolve_type(event_type),
                                          scan_id=scan_id, limit=LOOKUP_LIMIT, max_value_length=200)
            return {"embed": render.lookup(out, await self.type_labels(), self.service.can("start_scan"))}
        await self.respond(interaction, work)

    async def scans(self, interaction: discord.Interaction, status: Optional[str], target: Optional[str]) -> None:
        async def work() -> dict:
            out = await self.service.call("list_scans", status=status, target=target, limit=SCANS_LIMIT)
            return {"embed": render.scan_list(out, filtered=bool(status or target))}
        await self.respond(interaction, work)

    async def scan(self, interaction: discord.Interaction, scan: str) -> None:
        async def work() -> dict:
            scan_id = await self.resolve_scan(scan)
            info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=SUMMARY_TYPES)
            correlations = await self.service.call("get_correlations", scan_id=scan_id, include_events=False,
                                                   limit=SUMMARY_FINDINGS)
            return {"embed": render.scan_summary(info, correlations, self.settings.link_base)}
        await self.respond(interaction, work)

    async def results(self, interaction: discord.Interaction, scan: str, event_type: str) -> None:
        async def work() -> dict:
            scan_id = await self.resolve_scan(scan)
            info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=1)
            out = await self.service.call("get_scan_results", scan_id=scan_id,
                                          event_type=await self.resolve_type(event_type), unique=True,
                                          limit=RESULTS_LIMIT, max_value_length=200)
            labels = await self.type_labels()
            return {"embed": render.result_list(out, info, labels.get(out.get("event_type"), out.get("event_type")))}
        await self.respond(interaction, work)

    async def stop(self, interaction: discord.Interaction, scan: str) -> None:
        async def work() -> dict:
            out = await self.service.call("stop_scan", scan_id=await self.resolve_scan(scan, running=True))
            self._scans = (0.0, [])
            log.info("%s stopped scan %s", who(interaction), out.get("scan_id"))
            return {"content": render.stopping(out)}
        await self.respond(interaction, work)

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

    async def type_labels(self) -> typing.Dict[str, str]:
        """Event type -> description, such as EMAILADDR -> Email Address."""
        stamp, labels = self._labels
        if time.monotonic() - stamp > LABELS_TTL or not labels:
            out = await self.service.call("list_event_types", limit=shaping.MAX_EVENT_TYPES_LIMIT)
            labels = {t["event"]: t.get("description") or t["event"] for t in out.get("event_types") or []}
            self._labels = (time.monotonic(), labels)
        return labels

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
        return await self._scan_choices(current, running=True)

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
            try:
                await self.check_watched()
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
                info = await self.service.call("get_scan", scan_id=scan_id, max_event_types=SUMMARY_TYPES)
                correlations = await self.service.call("get_correlations", scan_id=scan_id, include_events=False,
                                                       limit=SUMMARY_FINDINGS)
            except CommandError as e:
                log.debug("Cannot summarise scan %s yet: %s", scan_id, e)
                continue
            if gone:
                # the status SpiderFoot gives such a scan when it ends it (sfscan.sweepOrphanedScans)
                info["status"] = "ABORTED" if status in ("ABORT-REQUESTED", "ABORTING") else "ERROR-FAILED"
            if await self.notify(entry, render.scan_ended(info, correlations, self.settings.link_base)):
                self.watchlist.remove(scan_id)

    async def notify(self, entry: dict, embed: discord.Embed) -> bool:
        """Send an end-of-scan message; False means try again later."""
        user_id = entry["user_id"]
        if not entry.get("private") and entry.get("channel_id"):
            channel = self.get_partial_messageable(entry["channel_id"])
            try:
                ping = discord.AllowedMentions(everyone=False, roles=False, replied_user=False,
                                               users=[discord.Object(user_id)])
                await channel.send(content=f"<@{user_id}>", embed=embed, allowed_mentions=ping)
                return True
            except (discord.Forbidden, discord.NotFound):
                log.warning("Cannot post in channel %s (missing Send Messages or Embed Links?); sending a direct "
                            "message instead.", entry["channel_id"])
            except discord.HTTPException as e:
                log.warning("Posting an end-of-scan message failed (HTTP %s); will retry.", e.status)
                return False
        try:
            user = await self.fetch_user(user_id)
            await user.send(embed=embed, allowed_mentions=NO_MENTIONS)
        except (discord.Forbidden, discord.NotFound):
            log.warning("Cannot send user %s a direct message (closed DMs?); dropping their end-of-scan message.",
                        user_id)
        except discord.HTTPException as e:
            log.warning("Sending an end-of-scan message failed (HTTP %s); will retry.", e.status)
            return False
        return True
