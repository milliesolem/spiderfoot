# -*- coding: utf-8 -*-
"""Command line entry point for the SpiderFoot Discord bot (see sfdiscord.py and docs/discord.md)."""

import argparse
import asyncio
import logging
import os
import re
import sys
import typing

ENV_TOKEN = "SPIDERFOOT_DISCORD_TOKEN"  # nosec B105 - environment variable name, not a secret
ENV_GUILDS = "SPIDERFOOT_DISCORD_GUILDS"
ENV_ROLES = "SPIDERFOOT_DISCORD_ROLES"
ENV_USERS = "SPIDERFOOT_DISCORD_USERS"
ENV_PUBLIC_URL = "SPIDERFOOT_PUBLIC_URL"

# Discord IDs ("snowflakes") are 64-bit integers, 17 to 20 digits today.
_SNOWFLAKE = re.compile(r"^[0-9]{15,21}$")
COPY_ID_HINT = "In Discord, turn on Developer Mode (Settings > Advanced), then right-click it and choose Copy ID."

# The SDKs and HTTP libraries, kept quiet unless debugging.
QUIET_LOGGERS = ("mcp", "httpx", "httpx2", "urllib3")

log = logging.getLogger("sfdiscord")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sfdiscord.py",
        description="SpiderFoot Discord bot: slash commands to start scans and look up what scans found.",
        epilog=f"The bot token comes from the environment only: {ENV_TOKEN}. Web UI credentials, as for sfmcp.py: "
               "SPIDERFOOT_WEB_USERNAME / SPIDERFOOT_WEB_PASSWORD.",
    )
    chat = p.add_argument_group("discord")
    chat.add_argument("--guild", action="append", default=[], metavar="ID",
                      help=f"Server (guild) ID where the commands are registered and allowed; repeatable. Required, "
                           f"here or in {ENV_GUILDS} (comma-separated).")
    chat.add_argument("--allow-role", action="append", default=[], metavar="ID",
                      help=f"Only members with this role may use the commands; repeatable (or {ENV_ROLES}). Without "
                           "--allow-role or --allow-user, Discord shows the commands to members who can manage the "
                           "server, and admins grant them to others under Server Settings > Integrations.")
    chat.add_argument("--allow-user", action="append", default=[], metavar="ID",
                      help=f"Only this user may use the commands (besides --allow-role); repeatable (or {ENV_USERS}).")
    chat.add_argument("--public", action="store_true",
                      help="Post answers in the channel for everyone there to see, and announce finished scans there. "
                           "By default only the person who ran a command sees the answer, and finished scans are "
                           "announced by direct message.")
    chat.add_argument("--link-base", metavar="URL",
                      help=f"Public address of the SpiderFoot web UI, to link scans to their page (or {ENV_PUBLIC_URL}), "
                           "for example https://spiderfoot.example.com.")
    chat.add_argument("--max-active-scans", type=int, default=3, metavar="N",
                      help="Refuse /sf-submit while N scans are running (default 3; 0 for no limit).")
    chat.add_argument("--state", metavar="PATH",
                      help="File that remembers which finished scans to announce, across restarts "
                           "(default $SPIDERFOOT_DATA/discord-watch.json).")

    backend = p.add_argument_group("backend (as for sfmcp.py; choose one)")
    backend.add_argument("--url", metavar="URL",
                         help="SpiderFoot web UI to talk to (default http://127.0.0.1:5001).")
    backend.add_argument("--db", metavar="PATH", nargs="?", const="",
                         help="Read a SpiderFoot SQLite database directly, read-only, without the web UI. "
                              "With no PATH, uses $SPIDERFOOT_DATA/spiderfoot.db.")
    backend.add_argument("--allow-scans", action="store_true",
                         help="Direct backend only: allow /sf-submit and /sf-stop by launching a detached scanner process.")
    backend.add_argument("--no-verify-tls", action="store_true",
                         help="Web backend only: do not verify the web UI's TLS certificate.")
    backend.add_argument("--timeout", type=float, default=30.0, metavar="SECONDS",
                         help="Web backend request timeout (default 30).")

    safety = p.add_argument_group("safety")
    safety.add_argument("--read-only", action="store_true", help="Leave out /sf-submit and /sf-stop.")
    safety.add_argument("--allow-internal-targets", action="store_true",
                        help="Let /sf-submit scan loopback, private, link-local and reserved addresses, internal host "
                             "names and netblocks larger than /16 (IPv4) or /48 (IPv6).")

    p.add_argument("--check", action="store_true",
                   help="Check the configuration and the connection to SpiderFoot, list the commands, and exit "
                        "without connecting to Discord.")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Log level for messages on stderr (default INFO, which logs who ran which command).")
    return p


def parse_ids(values: typing.Iterable[str], env_value: typing.Optional[str], option: str,
              what: str) -> typing.FrozenSet[int]:
    """Discord IDs from repeated options and a comma-separated environment variable."""
    ids = set()
    for chunk in [*values, env_value or ""]:
        for item in str(chunk).split(","):
            item = item.strip()
            if not item:
                continue
            if not _SNOWFLAKE.match(item):
                raise ValueError(f"Invalid {option} value {item!r}: expected the numeric ID of a {what}. {COPY_ID_HINT}")
            ids.add(int(item))
    return frozenset(ids)


def settings_from(args: argparse.Namespace, environ: typing.Mapping[str, str]) -> typing.Any:
    """BotSettings from the command line and the environment; ValueError says what is wrong."""
    from spiderfoot.helpers import SpiderFootHelpers
    from spiderfoot.mcp.web import validate_base_url

    from .bot import BotSettings

    guilds = parse_ids(args.guild, environ.get(ENV_GUILDS), "--guild", "server")
    if not guilds:
        raise ValueError(f"Name the Discord server the bot serves: --guild <server ID>, or {ENV_GUILDS}. "
                         f"{COPY_ID_HINT}")
    roles = parse_ids(args.allow_role, environ.get(ENV_ROLES), "--allow-role", "role")
    users = parse_ids(args.allow_user, environ.get(ENV_USERS), "--allow-user", "user")
    link_base = args.link_base or environ.get(ENV_PUBLIC_URL) or None
    if link_base:
        link_base = validate_base_url(link_base.strip())
    if args.max_active_scans < 0:
        raise ValueError("--max-active-scans must be 0 (no limit) or more.")
    state = args.state or os.path.join(SpiderFootHelpers.dataPath(), "discord-watch.json")
    return BotSettings(guilds=guilds, roles=roles, users=users, public=args.public, link_base=link_base,
                       max_active_scans=args.max_active_scans, state_path=state)


def configure_logging(level: str) -> None:
    """Plain stderr logging for the sfdiscord process.

    discord.py stays at INFO even when debugging: its DEBUG lines include
    gateway payloads and webhook URLs, which carry interaction tokens.
    """
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(level)
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(level if level == "DEBUG" else "WARNING")
    logging.getLogger("discord").setLevel("INFO" if level == "DEBUG" else level)


def check(service: typing.Any, settings: typing.Any, token: str, out: typing.TextIO) -> int:
    """--check: what the bot would do, without connecting to Discord. 0 when everything is in place."""
    import discord

    from spiderfoot.mcp.errors import SpiderFootMCPError

    from .bot import SpiderFootBot

    async def commands() -> typing.List[str]:
        await service.load()
        bot = SpiderFootBot(service, settings)
        bot.add_commands()
        guild = discord.Object(min(settings.guilds))
        return sorted(f"/{c.name}" for c in bot.tree.get_commands(guild=guild))

    names = asyncio.run(commands())
    ok = bool(token)
    try:
        version = f"SpiderFoot {service.backend.version()}, reachable"
    except SpiderFootMCPError as e:
        version = f"unreachable: {e}"
        ok = False
    backend = ", ".join(f"{k} {v}" for k, v in service.backend.describe().items() if v is not None)
    if settings.roles or settings.users:
        access = "members with role " + ", ".join(map(str, sorted(settings.roles))) if settings.roles else ""
        if settings.users:
            access += ("; " if access else "") + "users " + ", ".join(map(str, sorted(settings.users)))
    else:
        access = "members who can manage the server; grant others under Server Settings > Integrations"
    rows = [
        ("Backend", backend),
        ("SpiderFoot", version),
        ("Commands", " ".join(names)),
        ("Servers", ", ".join(map(str, sorted(settings.guilds)))),
        ("Who can use them", access),
        ("Answers", "public, in the channel" if settings.public else "private, to the person who ran the command"),
        ("Scan links", settings.link_base or "none (set --link-base)"),
        ("Running scans", f"at most {settings.max_active_scans}" if settings.max_active_scans else "no limit"),
        ("Bot token", "set" if token else f"missing: set {ENV_TOKEN}"),
    ]
    width = max(len(k) for k, _ in rows)
    for key, value in rows:
        print(f"{key.ljust(width)}  {value}", file=out)
    return 0 if ok else 1


def main(argv: typing.Optional[typing.List[str]] = None, environ: typing.Optional[typing.Mapping[str, str]] = None) -> int:
    args = build_parser().parse_args(argv)
    environ = os.environ if environ is None else environ
    configure_logging(args.log_level)

    try:
        settings = settings_from(args, environ)
    except ValueError as e:
        print(f"sfdiscord: {e}", file=sys.stderr)
        return 2
    token = (environ.get(ENV_TOKEN) or "").strip()
    if any(c.isspace() for c in token):
        print(f"sfdiscord: {ENV_TOKEN} must not contain spaces or line breaks.", file=sys.stderr)
        return 2
    if not token and not args.check:
        print(f"sfdiscord: set {ENV_TOKEN} to the bot's token (Discord Developer Portal > your application > Bot > "
              "Reset Token).", file=sys.stderr)
        return 2
    if environ is os.environ:
        # Kept only in this variable from here on: scanner processes (--db --allow-scans) and the tools
        # their modules run inherit the environment.
        os.environ.pop(ENV_TOKEN, None)

    from spiderfoot.mcp import ServerSettings
    from spiderfoot.mcp.cli import create_backend
    from spiderfoot.mcp.errors import SpiderFootMCPError

    from .service import SpiderFootService

    backend_args = argparse.Namespace(url=args.url, db=args.db, allow_scans=args.allow_scans, allow_delete=False,
                                      read_only=args.read_only, no_verify_tls=args.no_verify_tls, timeout=args.timeout)
    try:
        backend = create_backend(backend_args, environ)
    except (ValueError, SpiderFootMCPError) as e:
        print(f"sfdiscord: {e}", file=sys.stderr)
        return 2

    try:
        service = SpiderFootService(backend, ServerSettings(read_only=args.read_only,
                                                            allow_internal_targets=args.allow_internal_targets))
        if args.check:
            return check(service, settings, token, sys.stdout)

        import discord

        from .bot import SpiderFootBot

        if backend.kind == "web":
            try:
                log.info("Using SpiderFoot %s at %s", backend.version(), backend.base_url)
            except SpiderFootMCPError as e:
                log.warning("%s Commands will report this until the web UI is reachable.", e)
        bot = SpiderFootBot(service, settings)
        try:
            bot.run(token, log_handler=None)
        except discord.LoginFailure:
            print(f"sfdiscord: Discord refused the token in {ENV_TOKEN}. Copy it again from the Developer Portal "
                  "(Bot > Reset Token).", file=sys.stderr)
            return 1
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        backend.close()
