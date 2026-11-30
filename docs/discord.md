# SpiderFoot Discord bot

`sfdiscord.py` brings SpiderFoot into a Discord server. Members start scans and look up what earlier scans
found with slash commands:

```
/sf-submit target: evil@example.com
/sf-lookup value: evil@example.com
```

The bot runs the MCP server's tools in-process (see [mcp.md](mcp.md)). It therefore reads and writes
SpiderFoot exactly as `sfmcp.py` does, through the web UI or the database file. It applies the same
argument checks, credential masking and target policy.

## Commands

| Command | What it does |
|---|---|
| `/sf-submit target [use_case] [type] [name]` | Starts a scan. `use_case` is `Passive` by default, which never contacts the target; `Footprint`, `Investigate` and `All modules` are the others. Set `type` to `Username` or `Person's name` for those targets, or wrap the target in double quotes. You get a message when the scan ends. |
| `/sf-lookup value [type] [scan]` | Searches the results of every scan, or of one, for a value: a case-insensitive substring, with Turkish `i`, `I`, `İ` and `ı` treated as one letter. Shows the 15 newest hits and the total. |
| `/sf-scans [status] [target]` | The 10 newest scans with status, result count and high-risk findings. |
| `/sf-scan scan` | One scan: status, results (false positives left out), findings by risk, most common result types and top findings. |
| `/sf-results scan type` | The distinct values of one result type in a scan, most frequent first (25 shown). |
| `/sf-stop scan` | Asks a running scan to stop. The results collected so far are kept. |

Options named `scan` suggest scans by name, target or ID as you type, and `type` suggests result types by
their description, such as *Email Address*. Typing a scan's exact name or target also works; when several
scans share it, the newest is used, and `/sf-stop` prefers the one still running.

`/sf-submit` and `/sf-stop` only exist when the backend can start scans and the bot is not `--read-only`.

## Set up

1. **Create the application.** In the [Discord Developer Portal](https://discord.com/developers/applications),
   choose *New Application*, then *Bot*, then *Reset Token*, and copy the token. The bot needs no privileged
   intents. So that only you can add it to servers, set *Installation*, *Install Link* to *None*, then turn
   off *Bot*, *Public Bot*.
2. **Find the server ID.** In Discord, turn on *Developer Mode* (*Settings*, *Advanced*), then right-click the
   server and choose *Copy Server ID*.
3. **Check the setup** without connecting to Discord:

   ```bash
   export SPIDERFOOT_DISCORD_TOKEN='...'
   uv run python ./sf.py -l 127.0.0.1:5001 &          # the web UI, as usual
   uv run python ./sfdiscord.py --guild 123456789012345678 --check
   ```

   This prints the backend, whether SpiderFoot answers, the commands, who can use them and where answers
   go. It exits non-zero if something is missing.
4. **Run it:** `uv run python ./sfdiscord.py --guild 123456789012345678`. At startup the bot logs an invite
   link for each listed server it has not joined yet. Open the link to add the bot. The link asks for the
   `bot` and `applications.commands` scopes, plus *Send Messages* and *Embed Links*; those two permissions
   are only used for end-of-scan messages in a channel. Commands are registered per server, so they appear
   at once.

A systemd unit for a server, with the token in an environment file readable only by its user:

```ini
# /etc/systemd/system/spiderfoot-discord.service
[Unit]
Description=SpiderFoot Discord bot
After=network-online.target spiderfoot.service

[Service]
User=spiderfoot
WorkingDirectory=/opt/spiderfoot
# SPIDERFOOT_DISCORD_TOKEN=... and SPIDERFOOT_DISCORD_GUILDS=..., one per line
EnvironmentFile=/etc/spiderfoot/discord.env
ExecStart=/opt/spiderfoot/.venv/bin/python sfdiscord.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Who can use it

- **Only the servers you list.** The commands are registered in the `--guild` servers only, and any
  interaction from another server or a DM is refused.
- **By default, members who can manage the server.** Discord shows the commands only to members with the
  *Manage Server* permission. An admin can open them to others under *Server Settings*, *Integrations*,
  then the bot. Access can be set per command, role and channel, for example `/sf-lookup` for every analyst
  and `/sf-submit` for a few.
- **Or an allow-list the bot checks itself.** With `--allow-role` or `--allow-user`, Discord shows the commands
  to everyone, and the bot refuses anyone who has none of the listed roles and is not a listed user.
  Discord's per-command settings still apply on top.

Every interaction is checked, including the suggestions shown while typing, since they contain scan names
and targets.

## Where answers go

By default, answers are **private**: only the person who ran the command sees them. When a scan they started
ends, the bot sends them a **direct message** with its summary.

With `--public`, answers are posted in the channel for everyone there. The end-of-scan message is posted in
the same channel and mentions only the person who started the scan. If the bot cannot post there (it lacks
*Send Messages* or *Embed Links*), it sends a direct message instead.

Errors are always private, even with `--public`.

Scans waiting for their end-of-scan message are kept in `$SPIDERFOOT_DATA/discord-watch.json` (`--state`),
so a restart of the bot does not lose them. The file holds scan IDs and Discord channel and user IDs only.
The bot checks these scans every 30 seconds. If a scan is deleted first, its message is dropped. If the
person's direct messages are closed, the message is dropped and the log says so.

With `--link-base https://spiderfoot.example.com` (or `SPIDERFOOT_PUBLIC_URL`), scan titles link to the
scan's page in the web UI. Use the address people open in their browser, such as your reverse proxy's
address.

## Backends

The bot uses the same backends as `sfmcp.py`, with the same options:

| | Web UI (`--url`, default `http://127.0.0.1:5001`) | Database (`--db`) | Database + `--allow-scans` |
|---|---|---|---|
| `/sf-lookup`, `/sf-scans`, `/sf-scan`, `/sf-results` | yes | yes | yes |
| `/sf-submit` | yes | no | yes (detached scanner process) |
| `/sf-stop` | yes | no | only scans this bot started |

If the web UI has a `passwd` file, set `SPIDERFOOT_WEB_USERNAME` and `SPIDERFOOT_WEB_PASSWORD`. The web UI can
stay on `127.0.0.1`: the bot connects out to Discord and needs no inbound port or public address.

With `--db --allow-scans`, the bot only reads the database, and scans run in detached scanner processes.
If one is killed (a reboot, `kill -9`), its scan stays *Running* in the database. The bot does not count
such a scan toward `--max-active-scans`, and it announces the scan as failed. The next scan started marks
it `ERROR-FAILED`. The bot removes its token from its own environment at startup, so scanner processes and
the tools they run never see it.

## Options

| Option | Meaning |
|---|---|
| `--guild ID` | Server where the commands are registered and allowed (repeatable). Required, here or in `SPIDERFOOT_DISCORD_GUILDS`. |
| `--allow-role ID`, `--allow-user ID` | Only these roles and users may use the commands (repeatable). |
| `--public` | Answers and end-of-scan messages in the channel instead of private. |
| `--link-base URL` | Public address of the web UI, for links to scans. |
| `--max-active-scans N` | Refuse `/sf-submit` while N scans are running, counting scans started anywhere (default 3; 0 for no limit). |
| `--state PATH` | The end-of-scan watchlist file (default `$SPIDERFOOT_DATA/discord-watch.json`). |
| `--url URL`, `--db [PATH]`, `--allow-scans`, `--no-verify-tls`, `--timeout S` | The backend, as for `sfmcp.py`. |
| `--read-only` | Leave out `/sf-submit` and `/sf-stop`. |
| `--allow-internal-targets` | Let `/sf-submit` scan internal addresses, internal host names and large netblocks. |
| `--check` | Check the setup and exit, without connecting to Discord. |
| `--log-level LEVEL` | stderr log level (default INFO). |

| Environment variable | Meaning |
|---|---|
| `SPIDERFOOT_DISCORD_TOKEN` | The bot token. Required; it is never accepted on the command line. |
| `SPIDERFOOT_DISCORD_GUILDS`, `SPIDERFOOT_DISCORD_ROLES`, `SPIDERFOOT_DISCORD_USERS` | Comma-separated IDs, added to `--guild`, `--allow-role` and `--allow-user`. |
| `SPIDERFOOT_PUBLIC_URL` | Same as `--link-base`. |
| `SPIDERFOOT_WEB_USERNAME`, `SPIDERFOOT_WEB_PASSWORD` | Web UI digest-auth credentials. |
| `SPIDERFOOT_DATA` | Default database and watchlist location. |

## Security notes

- **Scans reach out.** Scans query third-party services with your API keys and, unless passive, contact the
  target. Only let people you trust start scans, and only scan targets you are allowed to investigate.
  `/sf-submit` defaults to passive.
- **Internal networks.** As with the MCP server, `/sf-submit` refuses loopback, private, link-local and
  reserved addresses, internal host names and netblocks larger than /16 (IPv4) or /48 (IPv6), unless you
  pass `--allow-internal-targets`. `--max-active-scans` limits how many scans run at once.
- **Untrusted values.** Results come from scanned websites and third-party sources. The bot shows them in
  code spans, where Discord renders no formatting, links or mentions. It escapes formatting in scan names
  and findings, sends every message with mentions turned off, and shows hidden and bidi-control characters
  as visible escapes. Configured API keys are masked as `[REDACTED]`.
- **Secrets.** The token comes from the environment only and is never logged. discord.py's own logs stay at
  INFO even with `--log-level DEBUG`, because its debug lines carry interaction tokens.
- **Audit trail.** At INFO, the log records who started, stopped or looked up what, by Discord user ID and
  server ID.
- **Least access.** The bot reads no messages (no message content intent) and needs no channel permissions
  except for end-of-scan messages in a channel. Use `--read-only` or the database backend when the server
  should only look things up.

## Troubleshooting

- **The commands do not appear.** The bot is not in the server yet, or was invited without the
  `applications.commands` scope; the log has an invite link. Without an allow-list, they only appear to members
  with *Manage Server* until an admin grants them.
- *"SpiderFoot isn't enabled for this server"*: add the server with `--guild`.
- *"Cannot reach the SpiderFoot web UI at ..."*: start `sf.py -l 127.0.0.1:5001`, or fix `--url`.
- *"Refusing to scan ..."*: the target is internal or too large for the target policy (see above).
- *"N scans are already running"*: wait for one to end, stop one, or raise `--max-active-scans`.
- **No message when a scan ended.** Direct messages from server members are off for that person (the log
  says so). Use `--public`, or turn them on in the server's privacy settings.
- **"The application did not respond."** The bot is not running or lost its connection; see its log.

## Tests

```bash
.venv/bin/python -m pytest test/unit/discordbot test/integration/test_sfdiscord.py
```

The unit tests run the bot against the MCP fixture database with fake interactions, without connecting to
Discord. They check:

- the command payloads against Discord's rules;
- access checks, autocomplete included;
- every command's answer;
- that hostile values cannot format, link or mention;
- that every embed stays within Discord's limits;
- the end-of-scan messages and their persistence across restarts;
- the command line.

The integration test runs `sfdiscord.py --check` as a process.
