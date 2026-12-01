![Spider Foot](https://raw.githubusercontent.com/milliesolem/spiderfoot/refs/heads/master/logo.png)
![SLOPSIGN](https://raw.githubusercontent.com/milliesolem/spiderfoot/refs/heads/master/slop.png)

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://raw.githubusercontent.com/smicallef/spiderfoot/master/LICENSE)
[![Python Version](https://img.shields.io/badge/python-3.12+-green)](https://www.python.org)
[![Upstream Release](https://img.shields.io/badge/upstream-4.0-blue.svg)](https://github.com/smicallef/spiderfoot/releases/tag/v4.0)
[![AI Slop Inside](https://sladge.net/badge.svg)](https://sladge.net)

**SpiderFoot** is an open source intelligence (OSINT) automation tool. It integrates with just about every data source available and utilises a range of methods for data analysis, making that data easy to navigate.

SpiderFoot has an embedded web-server for providing a clean and intuitive web-based interface but can also be used completely via the command-line, or driven by an AI agent through its MCP server. It's written in **Python 3** and **MIT-licensed**.

This is a modernised fork of [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot). See [What this fork changes](#what-this-fork-changes).

### FEATURES

- Web based UI, CLI, an [MCP server](docs/mcp.md) for AI agents, or a [Discord bot](docs/discord.md)
- Over 200 modules (see below)
- Python 3.12+, managed with [uv](https://docs.astral.sh/uv/)
- YAML-configurable [correlation engine](/correlations/README.md) with [37 pre-defined rules](/correlations)
- CSV/JSON/GEXF/Excel export
- API key export/import
- SQLite back-end for custom querying
- Highly configurable
- Interactive force-directed graph of every scan's results
- TOR integration for dark web searching
- Account lookups on login-walled and bot-protected forums through your own browser session
- Can call other tools like DNSTwist, Whatweb, Nmap, CMSeeK, user-scanner and GHunt
- Offline unit tests for every module plus opt-in live checks against the real sources

### USES

SpiderFoot can be used offensively (e.g. in a red team exercise or penetration test) for reconnaissance of your target or defensively to gather information about what you or your organisation might have exposed over the Internet.

You can target the following entities in a SpiderFoot scan:

 - IP address
 - Domain/sub-domain name
 - Hostname
 - Network subnet (CIDR)
 - ASN
 - E-mail address
 - Phone number
 - Username
 - Person's name
 - Cryptocurrency address: Bitcoin, Ethereum (and other EVM chains), Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP or Dash

SpiderFoot's 200+ modules feed each other in a publisher/subscriber model to ensure maximum data extraction to do things like:

- Host/sub-domain/TLD enumeration/extraction
- Email address, phone number and human name extraction
- Cryptocurrency address extraction (Bitcoin, Ethereum, Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP and Dash), checked against each address format's checksum
- Check for susceptibility to sub-domain hijacking
- DNS zone transfers
- Threat intelligence and Blacklist queries
- API integration with SHODAN, HaveIBeenPwned, GreyNoise, AlienVault, SecurityTrails, etc.
- Social media, gaming and forum account enumeration, including Discord, Telegram, YouTube, Steam, Roblox, game-cheat and account-trading communities and Turkish sites
- S3/Azure/Digitalocean bucket enumeration/scraping
- IP geo-location
- Web scraping, web content analysis
- Image, document and binary file meta data analysis
- Dark web searches
- Port scanning and banner grabbing
- Data breach searches
- So much more...

### INSTALLING & RUNNING

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```
 git clone <this repository>
 cd spiderfoot
 uv sync
 uv run python ./sf.py -l 127.0.0.1:5001
```

Then open http://127.0.0.1:5001. `uv run python ./sf.py --help` lists the command-line options, and `uv run python ./sfcli.py -s http://127.0.0.1:5001` connects the interactive CLI to a running web UI.

The default User-Agent is a current Firefox release; change it under Settings if a site refuses it.

#### Behind a reverse proxy

Keep SpiderFoot on a loopback address and tell it the name the proxy serves, or it answers 403 (it refuses other host names to stop DNS rebinding):

```
 uv run python ./sf.py -l 127.0.0.1:5001 --allowed-hosts spiderfoot.example.com
```

`SPIDERFOOT_ALLOWED_HOSTS` does the same for a service file; `*.example.com` allows every name under it and `*` turns the check off. With Caddy, `reverse_proxy 127.0.0.1:5001` needs nothing else. SpiderFoot has no login of its own unless you add a `passwd` file, so put the proxy's authentication in front of it. An SSH tunnel (`ssh -L 9000:127.0.0.1:5001 host`) works on any local port without the option.

#### Optional tools

Tool modules run separately installed programs and stay idle until you set their path in Settings:

- **user-scanner** (`sfp_tool_userscanner`): `pipx install user-scanner==1.5.2.6`, then set the path to the `user-scanner` executable.
- **GHunt** (`sfp_tool_ghunt`): `pipx install git+https://github.com/mxrch/GHunt@5ee893929c51c7a8a665b199bbae04ce85a662b4` (the PyPI release has a broken `--json`), run `ghunt login` once with your own Google account, then set the path to the `ghunt` executable.
- DNSTwist, WhatWeb, Nmap, CMSeeK, Wappalyzer and the other `sfp_tool_*` modules: install the tool and set its path as before.

### AI AGENTS (MCP)

`sfmcp.py` is a [Model Context Protocol](https://modelcontextprotocol.io) server. An agent can read scans, results, correlations, logs, provenance and graph neighbourhoods, and (unless you pass `--read-only`) start and stop scans and mark false positives.

```
 # with the web UI running on 127.0.0.1:5001
 claude mcp add spiderfoot -- "$PWD/.venv/bin/python" "$PWD/sfmcp.py" --url http://127.0.0.1:5001

 # or straight from the database file, read-only
 uv run python ./sfmcp.py --db ~/.spiderfoot/spiderfoot.db
```

Both stdio and streamable HTTP (`--http`, token required) are supported. Credentials are redacted from every answer, and internal or private targets are refused unless you allow them. See [docs/mcp.md](docs/mcp.md).

### DISCORD

`sfdiscord.py` adds slash commands to your Discord server: `/sf-submit evil@example.com` starts a scan and sends you every result when it ends, `/sf-batch alice, bob, carol` scans a list of usernames (or other targets) and sends one message when all have ended, `/sf-lookup evil@example.com` searches what earlier scans found, and `/sf-scans`, `/sf-scan`, `/sf-results` and `/sf-stop` cover the rest. Results that do not fit in a message come as an attached text file.

```
 export SPIDERFOOT_DISCORD_TOKEN='...'          # Developer Portal > your application > Bot
 uv run python ./sfdiscord.py --guild <server ID> --check    # check the setup first
 uv run python ./sfdiscord.py --guild <server ID>
```

It talks to the web UI (or the database) like the MCP server, and needs no inbound port. Commands exist only in the servers you list and, by default, only for members who can manage the server. Answers are private unless you pass `--public`. See [docs/discord.md](docs/discord.md).

### FORUMS BEHIND A LOGIN OR BOT CHECK

`sfp_forumaccounts` looks up usernames on game-cheat, account-trading, hacking and Turkish forums (UnknownCheats, MPGH, OGU, Hack Forums, BlastHack, Ekşi Sözlük, Technopat, TurkHackTeam and more) using **your own** browser session: log in and pass the site's check in your browser, export its cookies (cookies.txt or JSON) and give SpiderFoot that file plus the browser's exact User-Agent. SpiderFoot only sends read-only GETs with each site's own cookies, never logs in, never solves a challenge, and stops a site when the session has expired, is challenged or belongs to a staff account. See [docs/forum-sessions.md](docs/forum-sessions.md).

Discord and Telegram lookups can also use an official bot token, and YouTube a Data API key; all three work without one.

### WEB SEARCH

Google's Custom Search JSON API is discontinued on 2027-01-01. The search modules (`sfp_searxng`, `sfp_mojeek`, `sfp_googlesearch`, and the search step of `sfp_socialprofiles` and `sfp_pastebin`) use, in order: your own [SearXNG](https://docs.searxng.org/) instance, the [Mojeek Search API](https://www.mojeek.com/services/search/web-search-api/) (Business or Enterprise plan, which allows storing results), then Google until its shutdown. [docs/search.md](docs/search.md) explains how to set up SearXNG and why other search APIs were left out.

### WHAT THIS FORK CHANGES

- **Modules work with their sources as they are today.** Every module was reviewed against its source as it stood in November 2026: 14 moved to the API that replaced theirs (for example Censys Platform, VirusTotal v3, Gravatar v3, Spur v2, DeHashed v2, Chainabuse for BitcoinAbuse, Emailable for Trumail), 23 whose services are gone were removed (below), and the rest were repaired or confirmed working. Modules that need a paid key follow the provider's current documentation and are checked live once you supply a key.
- **New sources:** Discord, Telegram, YouTube, gaming profiles (Steam, Roblox, Minecraft, Twitch, Kick), user-scanner, GHunt, forum accounts behind a login or bot check, SearXNG and Mojeek search, more account sites for game-cheat, account-trading and Turkish communities, Turkish word and first-name lists, and balance lookups for Tron (TRX and USDT), TON (with the Telegram usernames a wallet owns), Litecoin, Dogecoin, Dash, Bitcoin Cash and XRP addresses, with Chainabuse scam reports for Ethereum, Tron, TON and Litecoin too.
- **MCP server** for AI agents ([docs/mcp.md](docs/mcp.md)).
- **Discord bot** with slash commands to start scans, one at a time or in batches, and look up results, with every result in the reply ([docs/discord.md](docs/discord.md)).
- **New web UI**: dark, quiet layout with an interactive D3 force graph; no inline scripts and a strict Content Security Policy ([docs/ui.md](docs/ui.md)).
- **Tests**: an offline harness that blocks the network and replays canned HTTP and DNS answers, unit tests for every module, and live drift checks you can run on a schedule ([test/README.md](test/README.md)).
- **Safety**: API keys, passwords, cookies and proxy credentials are kept out of logs, URLs in error messages, redirects to other hosts, the Scan settings tab and MCP answers. The web UI refuses changes sent from other sites (settings token, `Origin` and `Sec-Fetch-Site` checks) and, on a loopback address, any request not addressed to localhost (DNS rebinding); CSV exports never contain live spreadsheet formulas. A stop is never overwritten by a scan finishing, and orphaned scans are cleaned up.
- **Name matches are not proof**: accounts found only because a name matches are reported without the profile's real name, location and links unless you turn on `username_details`, and checks that ask a site's sign-up form whether a name is taken (Discord, X, Roblox and others) only run when you turn them on.

Removed because the service is gone or no longer offers the data: AlienVault IP Reputation, BGPView, BinaryEdge, Bing, Bing (Shared IPs), CallerName, CoinBlocker Lists, Crobat API, CRXcavator, EmailCrawlr, F-Secure Riddler.io, multiproxy.org Open Proxies, Onion.link, Psbdmp, PunkSpider, RiskIQ, SORBS, SpyOnWeb, Sublist3r PassiveDNS, Threat Jammer, ThreatCrowd, Trashpanda and ZoneFile.io.

### TESTING

```
 uv run pytest -n auto test/unit test/integration --ignore=test/integration/modules
 SF_LIVE=1 uv run pytest test/live        # live checks; keys come from SF_KEY_<NAME>
```

See [test/README.md](test/README.md) for the harness, fixtures, live checks and the secrets they read.

### WRITING CORRELATION RULES

There is a comprehensive write-up and reference of the correlation rule-set introduced in SpiderFoot 4.0 [here](/correlations/README.md).

Also take a look at the [template.yaml](/correlations/template.yaml) file for a walk through. The existing [37 rules](/correlations) are also quite readable and good as starting points for additional rules.

### MODULES / INTEGRATIONS

SpiderFoot has over 200 modules, most of which *don't require API keys*, and many of those that do require API keys *have a free tier*.

| Name     | Description | Type   |
|:---------| :-----------|:-------|
[AbstractAPI](https://www.abstractapi.com/)|Look up domain, phone and IP address information from AbstractAPI.|Tiered API
[abuse.ch](https://www.abuse.ch)|Check if a host/domain, IP address or netblock is malicious according to Abuse.ch.|Free API
[AbuseIPDB](https://www.abuseipdb.com)|Check if an IP address is malicious according to AbuseIPDB.com blacklist.|Tiered API
[Abusix Mail Intelligence](https://abusix.com/)|Check if a netblock, IP address or domain is in the Abusix Mail Intelligence blacklists.|Tiered API
Account Finder|Look for possible associated accounts on about 700 social and other websites such as GitHub, osu!, Modrinth and Turkish forums.|Internal
[AdBlock Check](https://adblockplus.org/)|Check if linked pages would be blocked by AdBlock Plus.|Tiered API
[AdGuard DNS](https://adguard-dns.io/)|Check if a host would be blocked by AdGuard DNS.|Free API
[Ahmia](https://ahmia.fi/)|Search Tor 'Ahmia' search engine for mentions of the target.|Free API
[AlienVault OTX](https://otx.alienvault.com/)|Obtain information from AlienVault Open Threat Exchange (OTX)|Tiered API
[Amazon S3 Bucket Finder](https://aws.amazon.com/s3/)|Search for potential Amazon S3 buckets associated with the target and attempt to list their contents.|Free API
[Apple iTunes](https://apps.apple.com/)|Search Apple iTunes for mobile apps.|Free API
[Archive.org](https://archive.org/)|Identifies historic versions of interesting files/pages from the Wayback Machine.|Free API
[ARIN](https://www.arin.net/)|Queries ARIN registry for contact information.|Free API
[Azure Blob Finder](https://azure.microsoft.com/en-us/products/storage/blobs/)|Search for potential Azure blobs associated with the target and attempt to list their contents.|Free API
Base64 Decoder|Identify Base64-encoded strings in URLs, often revealing interesting hidden information.|Internal
Binary String Extractor|Attempt to identify strings in binary content.|Internal
Bitcoin Finder|Identify bitcoin addresses in scraped webpages.|Internal
[Bitcoin Who's Who](https://www.bitcoinwhoswho.com/)|Check for Bitcoin addresses against the Bitcoin Who's Who database of suspect/malicious addresses.|Tiered API
[Blockchain](https://www.blockchain.com/explorer)|Queries blockchain.info to find the balance of identified bitcoin and bitcoin cash wallet addresses.|Free API
[BlockCypher](https://www.blockcypher.com/)|Queries BlockCypher to find the balance of identified Litecoin, Dogecoin and Dash addresses.|Free API
[blocklist.de](https://www.blocklist.de/en/index.html)|Check if a netblock or IP is malicious according to blocklist.de.|Free API
[BotScout](https://botscout.com/)|Searches BotScout.com's database of spam-bot IP addresses and e-mail addresses.|Tiered API
[botvrij.eu](https://www.botvrij.eu/)|Check if a domain or IP address is malicious according to botvrij.eu.|Free API
[BufferOver (DNSGrep)](https://tls.bufferover.run/)|Obtain host names under a domain from TLS certificates seen in IPv4 scans, using the bufferover.run DNS API.|Tiered API
[BuiltWith](https://builtwith.com/)|Query BuiltWith.com's Domain API for information about your target's web technology stack, e-mail addresses and more.|Tiered API
[C99](https://api.c99.nl/)|Queries the C99 API which offers various data (geo location, proxy detection, phone lookup, etc).|Commercial API
[Censys](https://censys.com/)|Obtain host information from the Censys Platform.|Tiered API
[Certificate Transparency](https://crt.sh/)|Gather hostnames from historical certificates in crt.sh.|Free API
[CertSpotter](https://sslmate.com/certspotter/)|Gather information about SSL certificates from SSLMate CertSpotter API.|Tiered API
[Chainabuse (formerly BitcoinAbuse)](https://chainabuse.com/)|Check Bitcoin, Ethereum, Tron, TON and Litecoin addresses against the Chainabuse (formerly BitcoinAbuse) database of reported scam addresses.|Tiered API
[CINS Army List](https://cinsscore.com/)|Check if a netblock or IP address is malicious according to Collective Intelligence Network Security (CINS) Army list.|Free API
[CIRCL.LU](https://www.circl.lu/)|Obtain information from CIRCL.LU's Passive DNS and Passive SSL databases.|Free API
[CleanBrowsing.org](https://cleanbrowsing.org/)|Check if a host would be blocked by CleanBrowsing.org DNS content filters.|Free API
[CleanTalk Spam List](https://cleantalk.org)|Check if a netblock, IP address or e-mail address is on CleanTalk.org's spam blacklists.|Commercial API
[Clearbit](https://clearbit.com/)|Check for names, addresses, domains and more based on lookups of e-mail addresses on clearbit.com.|Tiered API
[CloudFlare DNS](https://www.cloudflare.com/)|Check if a host would be blocked by CloudFlare DNS.|Free API
[CommonCrawl](https://commoncrawl.org/)|Searches for URLs found through CommonCrawl.org.|Free API
[Comodo Secure DNS](https://www.comodo.com/secure-dns/)|Check if a host would be blocked by Comodo Secure DNS.|Tiered API
Company Name Extractor|Identify company names in any obtained data.|Internal
Cookie Extractor|Extract Cookies from HTTP headers.|Internal
Country Name Extractor|Identify country names in any obtained data.|Internal
Credit Card Number Extractor|Identify Credit Card Numbers in any data|Internal
Cross-Referencer|Identify whether other domains are associated ('Affiliates') of the target by looking for links back to the target site(s).|Internal
Cryptocurrency Address Finder|Identify Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP and Dash addresses in web pages, profile descriptions and pastes, and Bitcoin and Ethereum addresses in profile descriptions and pastes.|Internal
Custom Threat Feed|Check if a host/domain, netblock, ASN or IP is malicious according to your custom feed.|Internal
[CyberCrime-Tracker.net](https://cybercrime-tracker.net/)|Check if a host/domain or IP address is malicious according to CyberCrime-Tracker.net.|Free API
[Debounce](https://debounce.com/)|Check whether an email is disposable|Free API
[Dehashed](https://www.dehashed.com/)|Gather breach data from Dehashed API.|Commercial API
[Digital Ocean Space Finder](https://www.digitalocean.com/products/spaces)|Search for potential Digital Ocean Spaces associated with the target and attempt to list their contents.|Free API
[Discord](https://discord.com/)|Resolve Discord invites found on target sites and, optionally, check Discord username registration and resolve Discord user ids with a bot token.|Free API
DNS Brute-forcer|Attempts to identify hostnames through brute-forcing common names and iterations.|Internal
DNS Common SRV|Attempts to identify hostnames through brute-forcing common DNS SRV records.|Internal
[DNS for Family](https://dnsforfamily.com/)|Check if a host would be blocked by DNS for Family.|Free API
DNS Look-aside|Attempt to reverse-resolve the IP addresses next to your target to see if they are related.|Internal
DNS Raw Records|Retrieves raw DNS records such as MX, TXT and others.|Internal
DNS Resolver|Resolves hosts and IP addresses identified, also extracted from raw content.|Internal
DNS Zone Transfer|Attempts to perform a full DNS zone transfer.|Internal
[DNSDB](https://www.domaintools.com/)|Query DomainTools Farsight DNSDB for historical and passive DNS data.|Tiered API
[DNSDumpster](https://dnsdumpster.com/)|Passive subdomain enumeration using HackerTarget's DNSDumpster|Free API
[DroneBL](https://dronebl.org/)|Query the DroneBL database for open relays, open proxies, vulnerable servers, etc.|Free API
[DuckDuckGo](https://duckduckgo.com/)|Query DuckDuckGo's API for descriptive information about your target.|Free API
E-Mail Address Extractor|Identify e-mail addresses in any obtained data.|Internal
[Emailable (formerly Trumail)](https://emailable.com/)|Check whether an email is disposable or deliverable using the Emailable API, which replaced Trumail.|Tiered API
[EmailFormat](https://www.email-format.com/)|Look up e-mail addresses on email-format.com.|Free API
[EmailRep](https://emailrep.io/)|Search EmailRep.io for email address reputation.|Tiered API
[Emerging Threats](https://rules.emergingthreats.net/)|Check if a netblock or IP address is malicious according to EmergingThreats.net.|Free API
Error String Extractor|Identify common error messages in content like SQL errors, etc.|Internal
Ethereum Address Extractor|Identify ethereum addresses in scraped webpages.|Internal
[Etherscan](https://etherscan.io)|Queries etherscan.io to find the balance of identified ethereum wallet addresses.|Free API
File Metadata Extractor|Extracts meta data from documents and images.|Internal
[Flickr](https://www.flickr.com/)|Search Flickr for domains, URLs and emails related to the specified domain.|Free API
[Focsec](https://focsec.com/)|Look up IP address information from Focsec.|Tiered API
[FortiGuard Antispam](https://www.fortiguard.com/)|Check if an IP address is malicious according to FortiGuard Antispam.|Free API
[Forum Accounts (operator session)](docs/forum-sessions.md)|Find accounts on game-cheat, account-trading, hacking and Turkish forums that sit behind bot challenges or login walls, using cookies exported from your own logged-in browser.|Operator session
[Fraudguard](https://fraudguard.io/)|Obtain threat information from Fraudguard.io|Tiered API
[FullContact](https://www.fullcontact.com)|Gather domain and e-mail information from FullContact.com API.|Tiered API
[FullHunt](https://fullhunt.io/)|Identify domain attack surface using FullHunt API.|Tiered API
[Gaming Profiles](https://steamcommunity.com/)|Find and enrich Steam, Roblox, Minecraft, Twitch and Kick accounts for usernames and profile links.|Free API
[Github](https://github.com/)|Identify associated public code repositories on Github.|Free API
[GLEIF](https://search.gleif.org/)|Look up company information from Global Legal Entity Identifier Foundation (GLEIF).|Tiered API
[Google](https://developers.google.com/custom-search)|Obtain information from the Google Custom Search API to identify sub-domains and links. Google discontinues this API on 2027-01-01; sfp_searxng and sfp_mojeek do the same search without it.|Tiered API
[Google Maps](https://mapsplatform.google.com/)|Identifies potential physical addresses and latitude/longitude coordinates.|Tiered API
[Google Object Storage Finder](https://cloud.google.com/storage)|Search for potential Google Object Storage buckets associated with the target and attempt to list their contents.|Free API
[Google SafeBrowsing](https://developers.google.com/safe-browsing/v4/lookup-api)|Check if the URL is included on any of the Safe Browsing lists.|Free API
[Google Tag Manager](https://tagmanager.google.com)|Search Google Tag Manager (GTM) for hosts sharing the same GTM code.|Free API
[Gravatar](https://gravatar.com/)|Retrieve user information from Gravatar API.|Free API
[Grayhat Warfare](https://buckets.grayhatwarfare.com/)|Find bucket names matching the keyword extracted from a domain from Grayhat API.|Tiered API
[Greensnow](https://greensnow.co/)|Check if a netblock or IP address is malicious according to greensnow.co.|Free API
[grep.app](https://grep.app/)|Search grep.app for links and emails related to the specified domain.|Free API
[GreyNoise](https://greynoise.io/)|Obtain IP enrichment data from GreyNoise|Tiered API
[GreyNoise Community](https://greynoise.io/)|Obtain IP enrichment data from GreyNoise Community API|Tiered API
[HackerOne (Unofficial)](http://www.nobbd.de/)|Check external vulnerability scanning/reporting service h1.nobbd.de to see if the target is listed.|Free API
[HackerTarget](https://hackertarget.com/)|Search HackerTarget.com for hosts sharing the same IP.|Free API
Hash Extractor|Identify MD5 and SHA hashes in web content, files and more.|Internal
[HaveIBeenPwned](https://haveibeenpwned.com/)|Check HaveIBeenPwned.com for hacked e-mail addresses identified in breaches.|Commercial API
[Host.io](https://host.io)|Obtain information about domain names from host.io.|Tiered API
Hosting Provider Identifier|Find out if any IP addresses identified fall within known 3rd party hosting ranges, e.g. Amazon, Azure, etc.|Internal
Human Name Extractor|Attempt to identify human names in fetched content.|Internal
[Hunter.io](https://hunter.io/)|Check for e-mail addresses and names on hunter.io.|Tiered API
[Hybrid Analysis](https://hybrid-analysis.com)|Search Hybrid Analysis for domains and URLs related to the target.|Free API
IBAN Number Extractor|Identify International Bank Account Numbers (IBANs) in any data.|Internal
[Iknowwhatyoudownload.com](https://iknowwhatyoudownload.com/en/peer/)|Check iknowwhatyoudownload.com for IP addresses that have been using torrents.|Tiered API
[IntelligenceX](https://intelx.io/)|Obtain information from IntelligenceX about identified IP addresses, domains, e-mail addresses and phone numbers.|Tiered API
Interesting File Finder|Identifies potential files of interest, e.g. office documents, zip files.|Internal
[Internet Storm Center](https://isc.sans.edu)|Check if an IP address is malicious according to SANS ISC.|Free API
[ipapi.co](https://ipapi.co/)|Queries ipapi.co to identify geolocation of IP Addresses using ipapi.co API|Tiered API
[ipapi.com](https://ipapi.com/)|Queries ipapi.com to identify geolocation of IP Addresses using ipapi.com API|Tiered API
[IPInfo.io](https://ipinfo.io)|Identifies the physical location of IP addresses identified using ipinfo.io.|Tiered API
[IPQualityScore](https://www.ipqualityscore.com/)|Determine if target is malicious using IPQualityScore API|Tiered API
[ipregistry](https://ipregistry.co/)|Query the ipregistry.co database for reputation and geo-location.|Tiered API
[ipstack](https://ipstack.com/)|Identifies the physical location of IP addresses identified using ipstack.com.|Tiered API
[JsonWHOIS.com](https://jsonwhois.com)|Search JsonWHOIS.com for WHOIS records associated with a domain.|Tiered API
Junk File Finder|Looks for old/temporary and other similar files.|Internal
[Keybase](https://keybase.io/)|Obtain additional information about domain names and identified usernames.|Free API
[Koodous](https://koodous.com/apks/)|Search Koodous for mobile apps.|Tiered API
[Leak-Lookup](https://leak-lookup.com/)|Searches Leak-Lookup.com's database of breaches.|Free API
[LeakIX](https://leakix.net/)|Search LeakIX for host data leaks, open ports, software and geoip.|Free API
[Maltiverse](https://maltiverse.com)|Obtain information about any malicious activities involving IP addresses|Free API
[MalwarePatrol](https://www.malwarepatrol.net/)|Searches malwarepatrol.net's database of malicious URLs/IPs.|Tiered API
[MetaDefender](https://metadefender.com/)|Search MetaDefender API for IP address and domain IP reputation.|Tiered API
[Mnemonic PassiveDNS](https://passivedns.mnemonic.no/)|Obtain Passive DNS information from PassiveDNS.mnemonic.no.|Free API
[Mojeek](https://www.mojeek.com/services/search/web-search-api/)|Obtain information from the Mojeek Search API, an independent web index, to identify sub-domains and links.|Commercial API
[MySpace](https://myspace.com/)|Gather username and location from MySpace.com profiles.|Free API
[NameAPI](https://www.nameapi.org/)|Check whether an email is disposable|Tiered API
[NetworksDB](https://networksdb.io/)|Search NetworksDB.io API for IP address and domain information.|Tiered API
[NeutrinoAPI](https://www.neutrinoapi.com/)|Search NeutrinoAPI for phone location information, IP address information, and host reputation.|Tiered API
[numverify](https://numverify.com/)|Lookup phone number location and carrier information from numverify.com.|Tiered API
[Onionsearchengine.com](https://onionsearchengine.com/)|Search Tor onionsearchengine.com for mentions of the target domain.|Free API
[Onyphe](https://www.onyphe.com/)|Check Onyphe data (threat list, geo-location, pastries, vulnerabilities)  about a given IP.|Tiered API
[Open Bug Bounty](https://www.openbugbounty.org/)|Check external vulnerability scanning/reporting service openbugbounty.org to see if the target is listed.|Free API
[OpenCorporates](https://opencorporates.com)|Look up company information from OpenCorporates.|Tiered API
[OpenDNS](https://www.opendns.com/)|Check if a host would be blocked by OpenDNS.|Free API
[OpenNIC DNS](https://www.opennic.org/)|Resolves host names in the OpenNIC alternative DNS system.|Free API
[OpenPhish](https://openphish.com/)|Check if a host/domain is malicious according to OpenPhish.com.|Free API
[OpenStreetMap](https://www.openstreetmap.org/)|Retrieves latitude/longitude coordinates for physical addresses from OpenStreetMap API.|Free API
Page Information|Obtain information about web pages (do they take passwords, do they contain forms, etc.)|Internal
[PasteBin](https://pastebin.com/)|PasteBin search (through your SearXNG instance, the Mojeek Search API or Google) to identify related content.|Tiered API
PGP Key Servers|Look up domains and e-mail addresses in PGP public key servers.|Internal
[PhishStats](https://phishstats.info/)|Check if a netblock or IP address is malicious according to PhishStats.|Free API
[PhishTank](https://phishtank.com/)|Check if a host/domain is malicious according to PhishTank.|Free API
Phone Number Extractor|Identify phone numbers in scraped webpages.|Internal
Port Scanner - TCP|Scans for commonly open TCP ports on Internet-facing systems.|Internal
[Project Honey Pot](https://www.projecthoneypot.org/)|Query the Project Honey Pot database for IP addresses.|Free API
[ProjectDiscovery Chaos](https://chaos.projectdiscovery.io)|Search for hosts/subdomains using chaos.projectdiscovery.io|Commercial API
[Pulsedive](https://pulsedive.com/)|Obtain information from Pulsedive's API.|Tiered API
[Quad9](https://quad9.net/)|Check if a host would be blocked by Quad9 DNS.|Free API
[ReverseWhois](https://viewdns.info/)|Find other domains registered with the target domain's Whois details, using the ViewDNS.info Reverse Whois API (the service behind reversewhois.io).|Tiered API
[RIPE](https://www.ripe.net/)|Queries the RIPE registry (includes ARIN data) to identify netblocks and other info.|Free API
[Robtex](https://robtex.com/)|Search Robtex.com for hosts sharing the same IP.|Free API
[searchcode](https://searchcode.com/)|Search public code repositories found during the scan for e-mail addresses, links and hostnames of the target, using searchcode's per-repository code search.|Free API
[SearXNG](https://docs.searxng.org/)|Search your own SearXNG instance through its JSON API to identify sub-domains and links.|Self-hosted
[SecurityTrails](https://securitytrails.com/)|Obtain Passive DNS and other information from SecurityTrails|Tiered API
[Seon](https://seon.io/)|Queries seon.io to gather intelligence about IP Addresses, email addresses, and phone numbers|Commercial API
[SHODAN](https://www.shodan.io/)|Obtain information from SHODAN about identified IP addresses.|Tiered API
Similar Domain Finder|Search various sources to identify similar looking domain names, for instance squatted domains.|Internal
[Skymem](https://www.skymem.info/)|Look up e-mail addresses on Skymem.|Free API
[SlideShare](https://www.slideshare.net)|Gather name and location from SlideShare profiles.|Free API
[Snov](https://snov.io/)|Gather available email IDs from identified domains|Tiered API
[Social Links](https://sociallinks.io/)|Queries SocialLinks.io to gather intelligence from social media platforms and dark web.|Commercial API
[Social Media Profile Finder](https://docs.searxng.org/)|Tries to discover the social media profiles for human names identified.|Tiered API
Social Network Identifier|Identify presence on social media networks such as LinkedIn, X (Twitter), YouTube, Discord, Telegram and others.|Internal
[SpamCop](https://www.spamcop.net/)|Check if a netblock or IP address is in the SpamCop database.|Free API
[Spamhaus Zen](https://www.spamhaus.org/)|Check if a netblock or IP address is in the Spamhaus Zen database.|Free API
[spur.us](https://spur.us/)|Identify VPN, proxy and Tor exits and other anonymous infrastructure behind IP addresses found, using the spur.us Context API.|Commercial API
SSL Certificate Analyzer|Gather information about SSL certificates used by the target's HTTPS sites.|Internal
[StackOverflow](https://www.stackexchange.com)|Search StackOverflow for any mentions of a target domain. Returns potentially related information.|Tiered API
[Steven Black Hosts](https://github.com/StevenBlack/hosts)|Check if a domain is malicious (malware or adware) according to Steven Black Hosts list.|Free API
Strange Header Identifier|Obtain non-standard HTTP headers returned by web servers.|Internal
Subdomain Takeover Checker|Check if affiliated subdomains are vulnerable to takeover.|Internal
[SURBL](https://www.surbl.org/)|Check if a netblock, IP address or domain is in the SURBL blacklist.|Free API
[Talos Intelligence](https://talosintelligence.com/)|Check if a netblock or IP address is malicious according to TalosIntelligence.|Free API
[Telegram](https://telegram.org/)|Identify Telegram users, bots, channels and groups and read public channel previews.|Free API
[TextMagic](https://www.textmagic.com/)|Obtain phone number type from TextMagic API|Tiered API
[ThreatFox](https://threatfox.abuse.ch)|Check if an IP address is malicious according to ThreatFox.|Free API
[ThreatMiner](https://www.threatminer.org/)|Obtain information from ThreatMiner's database for passive DNS and threat intelligence.|Free API
TLD Searcher|Search all Internet TLDs for domains with the same name as the target (this can be very slow.)|Internal
[Tonapi](https://tonapi.io/)|Queries tonapi.io to find the TON and USDT balances, scam flags, Telegram usernames and TON DNS names of identified TON wallets.|Tiered API
Tool - CMSeeK|Identify what Content Management System (CMS) might be used.|Tool
Tool - DNSTwist|Identify bit-squatting, typo and other similar domains to the target using a local DNSTwist installation.|Tool
Tool - GHunt|Look up public Google account data for email addresses with the operator's own GHunt session.|Tool
Tool - nbtscan|Scans for open NETBIOS nameservers on your target's network.|Tool
Tool - Nmap|Identify what Operating System might be used.|Tool
Tool - Nuclei|Fast and customisable vulnerability scanner.|Tool
Tool - onesixtyone|Fast scanner to find publicly exposed SNMP services.|Tool
Tool - Retire.js|Scanner detecting the use of JavaScript libraries with known vulnerabilities|Tool
Tool - snallygaster|Finds file leaks and other security problems on HTTP servers.|Tool
Tool - testssl.sh|Identify various TLS/SSL weaknesses, including Heartbleed, CRIME and ROBOT.|Tool
Tool - TruffleHog|Searches through git repositories for leaked credentials and secrets, digging deep into commit history.|Tool
Tool - user-scanner|Check usernames (and, opt-in, email addresses) against a curated set of public profile pages and public APIs using the user-scanner tool.|Tool
Tool - WAFW00F|Identify what web application firewall (WAF) is in use on the specified website.|Tool
Tool - Wappalyzer|Wappalyzer identifies technologies on websites.|Tool
Tool - WhatWeb|Identify what software is in use on the specified website.|Tool
[TOR Exit Nodes](https://metrics.torproject.org/)|Check if an IP adddress or netblock appears on the Tor Metrics exit node list.|Free API
[TORCH](https://torchsearch.wordpress.com/)|Search Tor 'TORCH' search engine for mentions of the target domain.|Free API
[TronGrid](https://www.trongrid.io/)|Queries TronGrid to find the TRX, USDT, USDC and USDD balances of identified Tron addresses.|Free API
[Twilio](https://www.twilio.com/)|Obtain the CNAM caller name of US phone numbers from the Twilio Lookup API.|Tiered API
[Twitter](https://x.com/)|Gather name and location from X (formerly Twitter) profiles.|Free API
[UCEPROTECT](https://www.uceprotect.net/)|Check if a netblock or IP address is in the UCEPROTECT database.|Free API
[URLScan.io](https://urlscan.io/)|Search URLScan.io cache for domain information.|Free API
[Venmo](https://venmo.com/)|Gather user information from Venmo API.|Free API
[ViewDNS.info](https://viewdns.info/)|Identify co-hosted websites and perform reverse Whois lookups using ViewDNS.info.|Tiered API
[VirusTotal](https://www.virustotal.com/)|Obtain information from VirusTotal about identified IP addresses and domains.|Tiered API
[VoIP Blacklist (VoIPBL)](https://voipbl.org/)|Check if an IP address or netblock is malicious according to VoIP Blacklist (VoIPBL).|Free API
[VXVault.net](http://vxvault.net/)|Check if a domain or IP address is malicious according to VXVault.net.|Free API
Web Analytics Extractor|Identify web analytics IDs in scraped webpages and DNS TXT records.|Internal
Web Framework Identifier|Identify the usage of popular web frameworks like jQuery, React, Next.js, WordPress and others.|Internal
Web Server Identifier|Obtain web server banners to identify versions of web servers being used.|Internal
Web Spider|Spidering of web-pages to extract content for searching.|Internal
[WhatCMS](https://whatcms.org/)|Check web technology using WhatCMS.org API.|Tiered API
Whois|Perform a WHOIS look-up on domain names and owned netblocks, falling back to the registry's RDAP service.|Internal
[Whoisology](https://whoisology.com/)|Reverse Whois lookups using Whoisology.com.|Commercial API
[Whoxy](https://www.whoxy.com/)|Reverse Whois lookups using Whoxy.com.|Commercial API
[WiGLE](https://wigle.net/)|Query WiGLE to identify nearby WiFi access points.|Free API
[Wikileaks](https://wikileaks.org/)|Search Wikileaks for mentions of domain names and e-mail addresses.|Free API
[Wikipedia Edits](https://www.wikipedia.org/)|Identify edits to Wikipedia articles made from a given IP address or username.|Free API
[XForce Exchange](https://exchange.xforce.ibmcloud.com/)|Obtain IP reputation and passive DNS information from IBM X-Force Exchange.|Tiered API
[XRPSCAN](https://xrpscan.com/)|Queries XRPSCAN to find the balance and known names of identified XRP Ledger accounts.|Free API
[Yandex DNS](https://dns.yandex.com/)|Check if a host would be blocked by Yandex DNS.|Free API
[YouTube](https://www.youtube.com/)|Resolve YouTube channels from links and usernames via public feeds and the YouTube Data API.|Tiered API
[Zetalytics](https://zetalytics.com/)|Query the Zetalytics database for hosts on your target domain(s).|Tiered API
[Zone-H Defacement Check](https://zone-h.org/)|Check if a hostname/domain appears on the zone-h.org 'special defacements' RSS feed.|Free API

### DOCUMENTATION

- [docs/mcp.md](docs/mcp.md): the MCP server for AI agents
- [docs/discord.md](docs/discord.md): the Discord bot
- [docs/ui.md](docs/ui.md): the web UI, its endpoints and the graph
- [docs/forum-sessions.md](docs/forum-sessions.md): exporting a browser session for forum lookups
- [docs/search.md](docs/search.md): web search providers and SearXNG set-up
- [test/README.md](test/README.md): the test layers and live checks
- [correlations/README.md](correlations/README.md): correlation rules

The upstream [project website](https://www.spiderfoot.net/documentation) documents SpiderFoot 4.0, on which this fork is based.
