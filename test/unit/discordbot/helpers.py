# -*- coding: utf-8 -*-
"""Shared pieces for the Discord bot tests: Discord IDs, fake interactions, a bot on a fixture database.

Nothing here talks to Discord. A fake interaction records what the bot sends
through ``response`` and ``followup``, and the bot reads the MCP fixture
database (test/unit/mcp/fixtures.py) through the direct backend.
"""

import asyncio
import types
from unittest import mock

import discord

from spiderfoot.discordbot import BotSettings, SpiderFootBot, SpiderFootService
from spiderfoot.discordbot.bot import INVITE_PERMISSIONS as INVITE
from spiderfoot.mcp import DirectBackend, ServerSettings

GUILD = 123456789012345678
OTHER_GUILD = 223456789012345678
ROLE = 323456789012345678
USER = 423456789012345678
CHANNEL = 523456789012345678


def run(coro):
    return asyncio.run(coro)


def http_error(cls=discord.HTTPException, status=500):
    """A discord.py HTTP exception without a real response."""
    return cls(types.SimpleNamespace(status=status, reason="test"), "test")


class FakeInteraction:
    """What the bot uses of a discord.Interaction, recording every reply."""

    def __init__(self, guild_id=GUILD, user_id=USER, roles=(), channel_id=CHANNEL, autocomplete=False,
                 app_permissions=None, channel_type=discord.ChannelType.text, **namespace):
        self.guild_id = guild_id
        self.user = types.SimpleNamespace(id=user_id, roles=[types.SimpleNamespace(id=r) for r in roles])
        self.channel_id = channel_id
        self.channel = types.SimpleNamespace(id=channel_id, type=channel_type)
        # what the bot may do in this channel: by default what its invite asks for
        self.app_permissions = INVITE if app_permissions is None else app_permissions
        self.type = discord.InteractionType.autocomplete if autocomplete else discord.InteractionType.application_command
        self.namespace = types.SimpleNamespace(**namespace)
        self.response = types.SimpleNamespace(defer=mock.AsyncMock(), send_message=mock.AsyncMock(),
                                              autocomplete=mock.AsyncMock())
        self.followup = types.SimpleNamespace(send=mock.AsyncMock())
        self.delete_original_response = mock.AsyncMock()

    @property
    def sent(self):
        """The one follow-up message: (text or None, keyword arguments)."""
        assert self.followup.send.await_count == 1, self.followup.send.await_args_list
        call = self.followup.send.await_args
        return (call.args[0] if call.args else call.kwargs.get("content")), call.kwargs

    @property
    def embed(self):
        """The first embed of the one follow-up message."""
        return self.sent[1]["embeds"][0]


def attached(kwargs):
    """The text of the file a message carries, or None."""
    file = kwargs.get("file")
    if file is None:
        return None
    file.fp.seek(0)
    return file.fp.read().decode("utf-8")


def settings(**overrides):
    values = {"guilds": frozenset({GUILD}), "state_path": None}
    values.update(overrides)
    return BotSettings(**values)


async def make_bot(db_path, allow_scans=False, read_only=False, allow_internal_targets=False, **overrides):
    """A bot with its commands defined (not connected), over the direct backend."""
    backend = DirectBackend(db_path, allow_scans=allow_scans)
    service = SpiderFootService(backend, ServerSettings(read_only=read_only,
                                                        allow_internal_targets=allow_internal_targets))
    await service.load()
    bot = SpiderFootBot(service, settings(**overrides))
    bot.add_commands()
    return bot


def command(bot, name, guild=GUILD):
    found = bot.tree.get_command(name, guild=discord.Object(guild))
    assert found is not None, f"/{name} is not registered"
    return found
