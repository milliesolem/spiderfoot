# -*- coding: utf-8 -*-
"""Command line entry point for the SpiderFoot MCP server (see sfmcp.py and docs/mcp.md)."""

import argparse
import logging
import math
import os
import secrets
import sys
import typing

from . import shaping

ENV_WEB_USERNAME = "SPIDERFOOT_WEB_USERNAME"
ENV_WEB_PASSWORD = "SPIDERFOOT_WEB_PASSWORD"  # nosec B105 - environment variable name, not a secret
ENV_HTTP_TOKEN = "SPIDERFOOT_MCP_TOKEN"  # nosec B105 - environment variable name, not a secret

MIN_TOKEN_LENGTH = 24

log = logging.getLogger("sfmcp")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sfmcp.py",
        description="SpiderFoot MCP server: lets AI agents query SpiderFoot scans and launch new ones.",
        epilog=f"Credentials come from the environment only: {ENV_WEB_USERNAME} / {ENV_WEB_PASSWORD} for the "
               f"web UI's digest auth, {ENV_HTTP_TOKEN} for the HTTP transport's bearer token.",
    )
    backend = p.add_argument_group("backend (choose one)")
    backend.add_argument("--url", metavar="URL",
                         help="SpiderFoot web UI to talk to (default http://127.0.0.1:5001). Supports reading, "
                              "starting/stopping scans and false-positive flags.")
    backend.add_argument("--db", metavar="PATH", nargs="?", const="",
                         help="Read a SpiderFoot SQLite database directly, read-only, without the web UI. "
                              "With no PATH, uses $SPIDERFOOT_DATA/spiderfoot.db (or ~/.spiderfoot/spiderfoot.db).")
    backend.add_argument("--allow-scans", action="store_true",
                         help="Direct backend only: allow start_scan/stop_scan by launching a detached SpiderFoot "
                              "scanner process that writes to the same database.")
    backend.add_argument("--no-verify-tls", action="store_true",
                         help="Web backend only: do not verify the web UI's TLS certificate (self-signed setups).")
    backend.add_argument("--timeout", type=float, default=30.0, metavar="SECONDS",
                         help="Web backend request timeout (default 30).")

    safety = p.add_argument_group("safety")
    safety.add_argument("--read-only", action="store_true",
                        help="Remove every tool that changes anything (start/stop scans, false positives, delete).")
    safety.add_argument("--allow-delete", action="store_true",
                        help="Web backend only: expose delete_scan (it still requires a confirm argument).")
    safety.add_argument("--allow-internal-targets", action="store_true",
                        help="Let start_scan accept loopback, private, link-local and reserved addresses, internal "
                             "host names and netblocks larger than /16 (IPv4) or /48 (IPv6). Off by default, because "
                             "an agent reading untrusted results could be steered into scanning the host's networks.")
    safety.add_argument("--max-response-chars", type=int, default=shaping.DEFAULT_RESPONSE_BUDGET, metavar="N",
                        help=f"Size budget per tool response in characters (default {shaping.DEFAULT_RESPONSE_BUDGET}).")

    transport = p.add_argument_group("transport")
    transport.add_argument("--http", metavar="HOST:PORT", nargs="?", const="127.0.0.1:8765",
                           help="Serve streamable HTTP instead of stdio (default bind 127.0.0.1:8765). A bearer "
                                f"token is always required: {ENV_HTTP_TOKEN}, or a random one printed at startup.")
    transport.add_argument("--path", default="/mcp", help="HTTP endpoint path (default /mcp).")
    transport.add_argument("--allowed-host", action="append", default=[], metavar="HOST[:PORT]",
                           help="Extra Host header value accepted by DNS-rebinding protection (repeatable), "
                                "e.g. the name of a reverse proxy.")
    transport.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                           help="Log level for messages on stderr (default WARNING).")
    return p


def parse_hostport(value: str) -> typing.Tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
    elif value.count(":") == 1:
        host, port = value.split(":")
    elif value.isdigit():
        host, port = "127.0.0.1", value
    else:
        raise ValueError(f"Invalid --http value {value!r}: expected HOST:PORT")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"Invalid port in --http value {value!r}")
    return host or "127.0.0.1", int(port)


def check_token(token: typing.Optional[str]) -> typing.Optional[str]:
    """Why ``token`` is unusable as the HTTP bearer token, or None (an unset token is handled by the caller)."""
    if token is None or token == "":
        return None
    if token != token.strip() or any(c.isspace() for c in token):
        return f"{ENV_HTTP_TOKEN} must not contain whitespace (clients could never send it back exactly)."
    if len(token) < MIN_TOKEN_LENGTH:
        return (f"{ENV_HTTP_TOKEN} is too short ({len(token)} characters, minimum {MIN_TOKEN_LENGTH}); generate one "
                "with: python3 -c 'import secrets; print(secrets.token_urlsafe(32))'")
    return None


# The SDK and HTTP libraries, kept quiet unless debugging.
QUIET_LOGGERS = ("mcp", "httpx", "httpx2", "urllib3", "uvicorn", "uvicorn.error", "uvicorn.access")


def configure_logging(level: str) -> None:
    """Plain stderr logging; stdout belongs to the stdio transport.

    This sets process-wide state (the root logger's handlers and level, and
    the QUIET_LOGGERS' levels) for the sfmcp process; a test that calls
    main() puts it back afterwards.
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


def create_backend(args: argparse.Namespace, environ: typing.Mapping[str, str]) -> typing.Any:
    """Instantiate the backend selected by the command line."""
    from .catalog import ModuleCatalog

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError("--timeout must be a number of seconds greater than 0.")

    catalog = ModuleCatalog()
    if args.db is not None:
        if args.url:
            raise ValueError("Use either --url (web backend) or --db (direct backend), not both.")
        if args.allow_delete:
            raise ValueError("--allow-delete needs the web backend: the direct backend opens the database read-only.")
        from .direct import DirectBackend
        from spiderfoot.helpers import SpiderFootHelpers

        path = args.db or os.path.join(SpiderFootHelpers.dataPath(), "spiderfoot.db")
        return DirectBackend(path, catalog=catalog, allow_scans=args.allow_scans and not args.read_only)

    if args.allow_scans:
        raise ValueError("--allow-scans only applies to the direct backend (--db); the web backend can always start scans.")
    from .web import WebBackend

    return WebBackend(
        args.url or "http://127.0.0.1:5001",
        username=environ.get(ENV_WEB_USERNAME) or None,
        password=environ.get(ENV_WEB_PASSWORD) or None,
        verify_tls=not args.no_verify_tls,
        timeout=args.timeout,
        catalog=catalog,
    )


def main(argv: typing.Optional[typing.List[str]] = None, environ: typing.Optional[typing.Mapping[str, str]] = None) -> int:
    args = build_parser().parse_args(argv)
    environ = os.environ if environ is None else environ
    configure_logging(args.log_level)

    from .errors import SpiderFootMCPError
    from .http import build_http_app, is_loopback, run_http
    from .server import ServerSettings, build_server

    try:
        backend = create_backend(args, environ)
    except (ValueError, SpiderFootMCPError) as e:
        print(f"sfmcp: {e}", file=sys.stderr)
        return 2

    settings = ServerSettings(read_only=args.read_only, allow_delete=args.allow_delete,
                              max_response_chars=args.max_response_chars,
                              allow_internal_targets=args.allow_internal_targets)
    server = build_server(backend, settings)

    if backend.kind == "web":
        try:
            version = backend.version()
            log.info("Connected to SpiderFoot %s at %s", version, backend.base_url)
        except SpiderFootMCPError as e:
            log.warning("%s Tools will report this until the web UI is reachable.", e)

    try:
        if args.http is None:
            server.run("stdio")
            return 0

        try:
            host, port = parse_hostport(args.http)
        except ValueError as e:
            print(f"sfmcp: {e}", file=sys.stderr)
            return 2
        token = environ.get(ENV_HTTP_TOKEN)
        problem = check_token(token)
        if problem:
            print(f"sfmcp: {problem}", file=sys.stderr)
            return 2
        if not token:
            if not is_loopback(host):
                print(f"sfmcp: refusing to serve HTTP on non-loopback address {host} without a bearer token "
                      f"you chose; set {ENV_HTTP_TOKEN} (at least {MIN_TOKEN_LENGTH} characters).", file=sys.stderr)
                return 2
            token = secrets.token_urlsafe(32)
            print(f"sfmcp: {ENV_HTTP_TOKEN} is not set; this run requires the generated bearer token "
                  f"(Authorization: Bearer <token>): {token}", file=sys.stderr)
        app = build_http_app(server, host, token=token, allowed_hosts=args.allowed_host, path=args.path)
        print(f"sfmcp: serving MCP over streamable HTTP at http://{host}:{port}{args.path}", file=sys.stderr)
        run_http(app, host, port, log_level=args.log_level)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        backend.close()
