# -*- coding: utf-8 -*-
"""SpiderFoot Discord bot: slash commands to start scans and look up what scans found.

Run it with ``python3 sfdiscord.py`` (see docs/discord.md). It calls the MCP
server's tools in-process, so it reads and writes SpiderFoot exactly as
sfmcp.py does, through the web UI or the database.
"""

from .bot import Access, BotSettings, SpiderFootBot
from .service import CommandError, SpiderFootService
from .watch import Watchlist

__all__ = [
    "Access",
    "BotSettings",
    "CommandError",
    "SpiderFootBot",
    "SpiderFootService",
    "Watchlist",
]
