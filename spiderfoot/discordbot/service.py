# -*- coding: utf-8 -*-
"""SpiderFoot as the Discord bot sees it: the MCP server's tools, called in-process.

The bot builds the same MCP server sfmcp.py serves and calls its tools
directly, without a transport. Every command therefore gets the MCP layer's
argument checks, credential masking, hidden-character escapes, size limits and
target policy, and reads the same SQL through the same backends.
"""

import logging
import re
import typing

from mcp.server.mcpserver.exceptions import ToolError

from spiderfoot.mcp import Backend, ServerSettings, build_server
from spiderfoot.mcp.errors import BackendError, BackendUnavailableError

log = logging.getLogger("sfdiscord.service")

_TOOL_PREFIX = re.compile(r"^Error executing tool [\w-]+: ")
# pydantic: "1 validation error for search_resultsArguments\nvalue\n  String should have ... [type=...]"
_VALIDATION = re.compile(r"validation errors? for \w+\n(?P<field>[^\n]+)\n\s+(?P<message>[^\[\n]+)")
# The MCP layer's own wording names its tools and sfmcp; in Discord, name the commands and sfdiscord,
# which takes the same options. Only these fixed phrases change, never the values a message quotes.
_PHRASES = {
    "Use list_scans": "Use /sf-scans",
    "shown by list_scans": "shown by /sf-scans",
    "Invalid scan_id": "Invalid scan ID",
    " Use list_event_types to see valid types.": " Pick a type from the suggestions.",
    "Call the tool once per type, or use get_scan to see which types the scan has.":
        "Pick one type from the suggestions.",
    "restart sfmcp with": "restart sfdiscord with",
    "use sfmcp's direct backend": "use sfdiscord's direct backend",
    "run sfmcp with the web backend": "run sfdiscord with the web backend",
    "this MCP server process": "this sfdiscord process",
    "see the sfmcp server log": "see the sfdiscord log",
}
_PHRASE = re.compile("|".join(re.escape(k) for k in sorted(_PHRASES, key=len, reverse=True)))
_INTERNAL = re.compile(r"^Internal error while running (\w+) ")
# Tool names and argument names, as the commands and their options call them
_COMMANDS = {"list_scans": "/sf-scans", "get_scan": "/sf-scan", "get_scan_results": "/sf-results",
             "search_results": "/sf-lookup", "start_scan": "/sf-submit", "stop_scan": "/sf-stop",
             "get_correlations": "/sf-scan", "list_event_types": "type suggestions"}
_OPTIONS = {"event_type": "type", "scan_id": "scan", "target_type": "type"}


class CommandError(Exception):
    """A problem to tell the person who ran the command, in words they can act on.

    ``error_type`` is the SpiderFoot error behind it (spiderfoot.mcp.errors), when there is one.
    """

    error_type: typing.Optional[typing.Type[Exception]] = None

    @classmethod
    def of(cls, message: str, error_type: typing.Optional[typing.Type[Exception]]) -> "CommandError":
        error = cls(message)
        error.error_type = error_type
        return error

    @property
    def transient(self) -> bool:
        """SpiderFoot was unreachable, or answered with something unusable: trying again later may work."""
        return self.error_type is not None and issubclass(self.error_type, (BackendUnavailableError, BackendError))


def friendly(message: str) -> str:
    """A tool error as one readable sentence, without the SDK's wrapping."""
    message = _TOOL_PREFIX.sub("", str(message or "").strip())
    found = _VALIDATION.search(message)
    if found:
        field = found["field"].strip()
        return f"Invalid {_OPTIONS.get(field, field)}: {found['message'].strip()}."
    message = _INTERNAL.sub(lambda m: f"Internal error while running {_COMMANDS.get(m[1], m[1])} ", message)
    return _PHRASE.sub(lambda m: _PHRASES[m[0]], message) or "SpiderFoot did not say what went wrong."


class SpiderFootService:
    """Runs the MCP tools of one backend and returns their structured answers."""

    def __init__(self, backend: Backend, settings: typing.Optional[ServerSettings] = None) -> None:
        self.backend = backend
        self.settings = settings or ServerSettings()
        self.server = build_server(backend, self.settings)
        self.tools: typing.FrozenSet[str] = frozenset()

    async def load(self) -> None:
        """Learn which tools exist: the mutating ones depend on the backend and --read-only."""
        self.tools = frozenset(tool.name for tool in await self.server.list_tools())

    def can(self, tool: str) -> bool:
        return tool in self.tools

    async def call(self, tool: str, **arguments: typing.Any) -> dict:
        """Run one tool. Arguments left as None are omitted, so the tool's defaults apply."""
        arguments = {k: v for k, v in arguments.items() if v is not None}
        try:
            result = await self.server.call_tool(tool, arguments)
        except ToolError as e:
            error_type = getattr(e, "error_type", None) or getattr(e.__cause__, "error_type", None)
            raise CommandError.of(friendly(str(e)), error_type) from None
        except Exception as e:  # noqa: BLE001 - never show a stack trace in Discord
            log.warning("Tool %s failed with %s", tool, type(e).__name__)
            log.debug("Tool %s failure detail", tool, exc_info=True)
            raise CommandError(f"Internal error while running {_COMMANDS.get(tool, tool)} ({type(e).__name__}); "
                               "see the sfdiscord log.") from None
        if getattr(result, "is_error", False):
            content = getattr(result, "content", None) or []
            raise CommandError(friendly(getattr(content[0], "text", "") if content else ""))
        return getattr(result, "structured_content", None) or {}
