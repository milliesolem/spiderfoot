#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfdiscord
# Purpose:      Discord bot for SpiderFoot: slash commands to start scans and
#               look up results. See docs/discord.md.
#
# Licence:      MIT
# -------------------------------------------------------------------------------
"""SpiderFoot Discord bot entry point.

Examples:
    SPIDERFOOT_DISCORD_TOKEN=... python3 sfdiscord.py --guild 123456789012345678
    python3 sfdiscord.py --guild 123456789012345678 --public --link-base https://spiderfoot.example.com
    python3 sfdiscord.py --guild 123456789012345678 --check     # check the setup, without connecting to Discord
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from spiderfoot.discordbot.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
