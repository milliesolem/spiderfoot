# -*- coding: utf-8 -*-
"""SpiderFoot MCP server: lets AI agents query SpiderFoot scans and launch new ones.

Run it with ``python3 sfmcp.py`` (see docs/mcp.md). Programmatic use::

    from spiderfoot.mcp import ServerSettings, WebBackend, build_server
    server = build_server(WebBackend("http://127.0.0.1:5001"), ServerSettings(read_only=True))
"""

from .backend import Backend
from .catalog import ModuleCatalog
from .direct import DirectBackend
from .errors import SpiderFootMCPError
from .server import ServerSettings, build_server
from .web import WebBackend

__all__ = [
    "Backend",
    "DirectBackend",
    "ModuleCatalog",
    "ServerSettings",
    "SpiderFootMCPError",
    "WebBackend",
    "build_server",
]
