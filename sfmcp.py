#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfmcp
# Purpose:      Model Context Protocol (MCP) server for SpiderFoot, so AI agents
#               can query scan data and launch scans. See docs/mcp.md.
#
# Licence:      MIT
# -------------------------------------------------------------------------------
"""SpiderFoot MCP server entry point.

Examples:
    python3 sfmcp.py                                  # stdio, web UI at http://127.0.0.1:5001
    python3 sfmcp.py --url https://sf.example:5001    # stdio, another web UI
    python3 sfmcp.py --db ~/.spiderfoot/spiderfoot.db  # stdio, read-only database access
    python3 sfmcp.py --http 127.0.0.1:8765            # streamable HTTP
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from spiderfoot.mcp.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
