# SpiderFoot Discord bot

`sfdiscord.py` brings SpiderFoot into a Discord server. Members start scans and look up what earlier scans
found with slash commands:

```
/sf-submit target: evil@example.com
/sf-batch targets: alice, bob, @carol
/sf-lookup value: evil@example.com
```

The bot runs the MCP server's tools in-process (see [mcp.md](mcp.md)). It therefore reads and writes
SpiderFoot exactly as `sfmcp.py` does, through the web UI or the database file. It applies the same
argument checks, credential masking and target policy.

## Commands

| Command | What it does |
|---|---|
| `/sf-submit target [use_case] [type] [name]` | Starts a scan. `use_case` is `Passive` by default, which never contacts the target; `Footprint`, `Investigate` and `All modules` are the others. Set `type` to `Username` or `Person's name` for those targets, or wrap the target in double quotes. Cryptocurrency addresses (Bitcoin, Ethereum, Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP, Dash) are targets too. When the scan ends you get a message with every result. |
| `/sf-batch targets [type] [use_case]` | Starts one scan per target, up to 50 different targets, and sends one message with every result once all of them have ended. See [Batches](#batches). |
| `/sf-lookup value [type] [scan]` | Searches the results of every scan, or of one, for a value: a case-insensitive substring, with Turkish `i`, `I`, `İ` and `ı` treated as one letter. Lists every hit, newest first. |
| `/sf-scans [status] [target]` | The 10 newest scans with status, result count and high-risk findings. |
| `/sf-scan scan` | One scan: status, findings by risk, top findings and every result so far, by type. False positives are left out. |
| `/sf-results scan type` | Every distinct value of one result type in a scan, most frequent first. |
| `/sf-stop scan` | Asks a running scan to stop. The results collected so far are kept. Pick a batch from the suggestions to stop all of its scans and drop its waiting targets. |

Answers list every result. A message holds about 6,000 characters, so when the results do not fit, the
message shows as many of each type as it can and the full list comes as an attached text file, grouped by
type as in the web UI's *Browse* tab. In the message, a value is shown on one line and cut at 150
characters; whenever that loses anything, the file has the value whole. Raw data, such as API responses and
page content, is only in the file, cut at 2,000 characters per value. A single answer reads at most 20,000
distinct values of a scan (5,000 hits for `/sf-lookup`), and a file holds at most 8 MB. The message says how
many values the file holds when that is not all of them; the web UI has the rest.

Options named `scan` suggest scans by name, target or ID as you type, and `type` suggests result types by
their description, such as *Email Address*. Typing a scan's exact name or target also works; when several
scans share it, the newest is used, and `/sf-stop` prefers the one still running.

`/sf-submit`, `/sf-batch` and `/sf-stop` only exist when the backend can start scans and the bot is not
`--read-only`.

## Batches

`/sf-batch` takes a list of targets separated by commas, spaces or line breaks:

```
/sf-batch targets: alice, @bob, carol evil@example.com "Ayşe Yılmaz"
```

- Each target's type is detected as for `/sf-submit`, with these differences, since a batch is usually a
  list of people:
  - A plain word that is nothing else is a username, and so is a number, `@name`, or `@name@instance`
    (a Fediverse handle; the name part is used). Write an AS number as `AS13335`.
  - A phone number may be written in groups, as in `+44 20 7946 0958` or `+90 (555) 123-45-67`.
  - A name with spaces goes in double quotes, as in SpiderFoot; curly quotes work too.
- Set `type` to `Username` to take every target as a username, for example `j.doe`, which would otherwise be
  a domain. Set it to `Person's name` to give names without quotes, separated by commas.
- Duplicates are dropped, and the 50-target limit counts different targets. Targets that are not valid, or
  that the target policy refuses, are listed as skipped in the reply, with the reason. So are Discord mentions
  (`<@…>`, picked from Discord's suggestions instead of typed), links, and targets containing invisible or
  text-direction characters. Zero-width spaces and soft hyphens, which copying text often brings along, are
  removed. Something shaped like a cryptocurrency address whose checksum is wrong is skipped too, so a typo
  does not turn into a username search.
- Scans start as `--max-active-scans` allows, counting scans started anywhere; the rest wait and start as
  others end. The reply lists what started, what waits and what was skipped; for a long list, all of it is in
  an attached file.
- Each scan is named after its target and the batch, as in `alice · batch 1A2B3C4D/1`. If the bot is
  restarted, or SpiderFoot stops answering, while a scan is starting, the bot finds the scan by that name
  later instead of starting it twice. A start that never shows up is tried again after three minutes, three
  times at most. While SpiderFoot cannot be reached, the waiting targets wait.
- When every scan has ended, one message lists each target's outcome and every result, by target in the
  message and by target and type in the attached file. It goes where end-of-scan messages go (see below).
- To stop a batch, run `/sf-stop` and pick it from the suggestions, or type `batch:` and its ID. Waiting
  targets are dropped, running scans are asked to stop, and scans still starting are stopped as soon as they
  have started. The reply says which running scans could not be stopped from Discord: with the database
  backend, scans started before the bot was restarted; stop those from the web UI. The closing message still
  comes, with what was found so far.
- If the bot is restarted without the batch's server in `--guild`, or with `--allow-user` and without the
  batch's user, its waiting targets are cancelled.

Waiting targets survive a restart of the bot, like end-of-scan messages.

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
   `bot` and `applications.commands` scopes, plus *View Channel*, *Send Messages*, *Send Messages in
   Threads*, *Embed Links* and *Attach Files*. These permissions are only used for end-of-scan messages in a
   channel (`--public`). Commands are registered per server, so they appear at once.

   A bot invited before *View Channel* and *Attach Files* were added to the link lacks them. Open the new
   link to update its role, or grant them in the channel's settings.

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
ends, the bot sends them a **direct message** with every result.

With `--public`, answers are posted in the channel for everyone there. The end-of-scan message is posted in
the channel where the scan was started and mentions only the person who started it. The setting in effect
when a scan ends decides, so after a restart with `--public`, scans started before it are announced in their
channel too. A scan or batch started in a server the bot no longer serves (not in `--guild`) is announced by
direct message.

In a channel where the bot cannot post (it lacks *View Channel*, *Send Messages*, *Embed Links* or *Attach
Files* there, or *Send Messages in Threads* in a thread), the reply to `/sf-submit` or `/sf-batch` says which
permissions are missing, and the end-of-scan message comes by direct message, saying why. The log names the
channel.

Errors are always private, even with `--public`.

Scans waiting for their end-of-scan message, and batches with their targets, are kept in
`$SPIDERFOOT_DATA/discord-watch.json` (`--state`), so a restart of the bot does not lose them. The file holds
scan IDs, Discord channel and user IDs, and each batch's targets and their state. The bot checks these scans
every 30 seconds. If a scan is deleted first, its message is dropped. If the person's direct messages are
closed, the message is dropped and the log says so.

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
| `--max-active-scans N` | Refuse `/sf-submit` while N scans are running, and start a batch's targets only while fewer run, counting scans started anywhere (default 3; 0 for no limit). |
| `--state PATH` | The file of scans and batches waiting for their end-of-scan message (default `$SPIDERFOOT_DATA/discord-watch.json`). |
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
  as visible escapes. In attached files, control characters, terminal escape sequences included, are written
  as `\xNN`. Configured API keys are masked as `[REDACTED]`.
- **Secrets.** The token comes from the environment only and is never logged. discord.py's own logs stay at
  INFO even with `--log-level DEBUG`, because its debug lines carry interaction tokens.
- **Audit trail.** At INFO, the log records who started, stopped or looked up what, by Discord user ID and
  server ID.
- **Least access.** The bot reads no messages (no message content intent) and needs no channel permissions
  except for end-of-scan messages in a channel. Use `--read-only` or the database backend when the server
  should only look things up.
- **Batches add up.** A batch of 50 targets is 50 scans. They never run more than `--max-active-scans` at
  once, but `--max-active-scans 0` starts them all together.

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
- **End-of-scan messages come by direct message despite `--public`.** The bot cannot post in that channel:
  the reply to `/sf-submit` and the log name the missing permissions. A bot invited with an older link lacks
  *View Channel* and *Attach Files*; open the invite link from the log again, or grant them in the channel.
- *"The results file was too large for Discord"*: the server's upload limit is below the file's size. The
  web UI has every result.
- **"The application did not respond."** The bot is not running or lost its connection; see its log.

## Tests

```bash
.venv/bin/python -m pytest test/unit/discordbot test/integration/test_sfdiscord.py
```

The unit tests run the bot against the MCP fixture database with fake interactions, without connecting to
Discord. They check:

- the command payloads against Discord's rules;
- access checks, autocomplete included;
- every command's answer, with every result read page by page and the attached files;
- batches: reading target lists, the queue, stopping, and the closing message;
- that hostile values cannot format, link or mention, and that files show control characters;
- that every message stays within Discord's limits;
- where end-of-scan messages go, with and without channel permissions, and their persistence across restarts;
- the command line.

The integration test runs `sfdiscord.py --check` as a process.
