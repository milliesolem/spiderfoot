# Forum sessions (sfp_forumaccounts)

Many game-cheat, account-trading, hacking and Turkish communities answer a plain request with a Cloudflare,
DDoS-Guard or similar browser check, or show member profiles to logged-in members only. The
**Forum Accounts (operator session)** module (`sfp_forumaccounts`) checks USERNAME values on these sites the
way you would: through your own browser session.

You pass each site's challenge and log in yourself, in your own browser, with your own account. You then hand
SpiderFoot two things: the browser's cookies, exported to a file, and that browser's User-Agent string.
SpiderFoot sends ordinary GET requests with those cookies. It never logs in, never submits a password, never
solves or automates a challenge, never imitates a browser's TLS fingerprint and never runs a headless browser.

## What SpiderFoot does with your session

* It reads the cookie file when the scan starts (a regular file of at most 8 MB; a FIFO, device or directory is
  refused). For each site it builds a separate cookie jar with only the cookies your browser would send to the
  site's lookup host (the `url` in `forums.json`), keeping each cookie's domain and path as exported. Cookies of
  other hosts, even other subdomains of the same site, never enter the jar. A cookie is therefore only ever sent
  to the host it belongs to, including when the site redirects or sends a `Refresh` header.
* Every cookie in the jar is marked Secure, whatever the export says, because every site is reached over
  `https://` only. A redirect down to plain `http://` therefore never carries a cookie in clear text.
* A lookup whose redirects leave the site's domain, drop to plain `http://` or land on a URL with user info
  (`https://other.example\@forum/...`) is thrown away, and the site is not used again in that scan.
* It requests only member lookup and profile pages (the URL templates in `spiderfoot/dicts/forums.json`). It
  never follows links found in pages, so it never opens a logout link, a moderator tool or a form. It posts,
  messages, follows and votes on nothing.
* It waits `delay` seconds (5 by default) between two requests to the same site, and looks up at most
  `max_lookups` usernames per scan. On sites whose profiles live at `/<name>` (Shopier, NSosyal), names that
  are routes of the site (`logout`, `settings`, `checkout`, `cikis` and so on) are never requested.
* Session ids and anti-forgery tokens in a profile URL (`sid=`, vBulletin's `s=`, `_xfToken=`, `securitytoken=`)
  are cut before the URL is reported.
* Cookie values never appear in SpiderFoot's logs, events or database. Logs name the cookies sent
  (`cookies=cf_clearance,xf_user`), never their values. Page bodies are never stored either: logged-in pages
  carry anti-forgery tokens.
* When a site answers three times in a row with a page the module does not recognise (an unknown bot wall, a
  changed layout), it stops using that site too, so an unrecognised wall is not requested for every username.
* When a site answers with a challenge, a login wall or a logged-out page, SpiderFoot reports it once for that
  site and skips the site for the rest of the scan:

  ```
  session for UnknownCheats challenged: re-export cookies from your browser (HTTP 200, browser check). Skipping UnknownCheats for the rest of this scan.
  ```

## What is collected, and what is not

For each hit the module emits:

| Event | Content |
|---|---|
| `ACCOUNT_EXTERNAL_OWNED` | `<site> (Category: <category>)` and the profile URL, in the same format as `sfp_accounts` |
| `DESCRIPTION_ABSTRACT` | one line of public profile fields: user title, rank or usergroup banners, join date, last activity, post and thread counts, reputation |
| `LINKED_URL_EXTERNAL` | links the member published on the profile (website field, bio, social icons), up to `max_links`; only with `username_details` |
| `RAW_RIR_DATA` | the parsed public fields as JSON (the above plus the member id and public counters such as likes or trophy points) |

Fields are read from named places in each page and from a whitelist of labels. Everything else is ignored.
SpiderFoot never collects e-mail addresses, IP addresses, private messages, contact details (MSN, Skype, ICQ),
age, birthday, gender, location, real names, visitor lists, warnings or any other moderator-only data. This holds
even when your account could see such data, as a moderator account might. Any value that contains an e-mail or
IP address is dropped as well.

**Staff sessions are refused.** A moderator or administrator sees more than members do: the last activity of
members who hide their online status, profiles limited to followers, warning points. When a page carries the
engine's staff-only controls (XenForo's staff bar, XenForo 1's moderator bar, the Mod CP / Admin CP links of
vBulletin, MyBB and phpBB), the module reports `session for X is a staff account` and does not use that site.
Export the cookies of a regular member account instead.

`DESCRIPTION_ABSTRACT`, `LINKED_URL_EXTERNAL` and `RAW_RIR_DATA` are only sent when `emit_details` is on.
Published links are also held back unless `username_details` is on. Every hit is found only because its name
equals a USERNAME, so it may be someone else who shares the name, and other modules would search and follow its
links as if they were the target's. The links stay in `RAW_RIR_DATA` either way.

**Some forums show members who viewed their profile.** vBulletin's Recent Visitors (UnknownCheats, OwnedCore,
elitepvpers, MPGH's old board, FRMTR), Hack Forums' Profile Visitors and TurkHackTeam's profile viewers add-on
all list the logged-in account that opened a profile. Only hits open a profile; a name that does not exist
records nothing. Use a dedicated account for these lookups, not your personal one.

## 1. Use the same network as the scan

Challenge clearance cookies (`cf_clearance`, DDoS-Guard's `__ddg*`, YouGame's `ipp_uid`) are tied to the
browser's User-Agent, usually to its IP address, and sometimes to its TLS fingerprint. vBulletin sessions are
also checked against the User-Agent and part of the IP address. Two rules follow:

* Open the sites in a browser whose traffic leaves from the same address as the SpiderFoot host: the same
  machine, the same VPN, or SpiderFoot's SOCKS proxy setting pointed at the network your browser uses.
* Some sites block datacenter addresses outright (Cloudflare "Attention Required!" or "Access denied", seen on
  2026-11-29 for Technopat, FRMTR, Hesap.com.tr, n11, EpicNPC, PlayerUp, Guided Hacking, CheatGlobal and
  Donanım Arşivi). Cookies cannot clear a block. Run those scans from a network where your browser loads the
  site. İtemSatış serves Turkey only, so it needs a Turkish egress for both the browser and SpiderFoot.

If clearance keeps failing although the egress and User-Agent match, the site is probably checking the TLS
fingerprint. SpiderFoot does not imitate one, so that site cannot be checked from SpiderFoot.

## 2. Log in and pass the challenges

1. Open each site you want checked and wait until its check passes. Where the site has accounts, log in.
   Sites marked "required" below show profiles to members only.
2. When logging in, tick **Stay logged in** (XenForo) or **Remember me** (vBulletin, MyBB, phpBB). This sets
   the long-lived login cookie that SpiderFoot looks for (`xf_user`, `bbuserid`/`bbpassword`, `mybbuser`,
   `<board>_k`), so it can tell an expired session from a guest page. A site marked "required" is skipped,
   without a request, when none of its login cookies is in the file.
3. Open one member profile on each site by hand, so you know your account is allowed to see profiles.

## 3. Export the cookies

Export only the sites you need. The module only reads cookies whose domain belongs to a site in
`forums.json` and ignores everything else, but a smaller file is a smaller secret.

**Firefox**: install the [cookies.txt](https://addons.mozilla.org/firefox/addon/cookies-txt/) add-on. Open the
site, click the add-on and choose *Current Site* to save a Netscape `cookies.txt`.

**Chrome, Chromium, Edge, Brave**: install
[Get cookies.txt LOCALLY](https://github.com/kairi003/Get-cookies.txt-LOCALLY). Open the site, click the
extension and choose *Export*. Avoid look-alike extensions that upload cookies; this one works offline.

**Either browser**: [Cookie-Editor](https://cookie-editor.com/) exports the current site as JSON (*Export*,
then *JSON*) or as Netscape text.

The module reads either format:

* Netscape `cookies.txt`: the format yt-dlp, gallery-dl and curl use, seven tab-separated fields per line. The
  `#HttpOnly_` prefix that some exporters add is understood.
* JSON: an array of `{domain, name, value, path, secure, hostOnly, expirationDate}` objects as Cookie-Editor and
  EditThisCookie write them, or an object with a `cookies` array (`expires` in place of `expirationDate`).

To check several sites, put the exports into one file. For `cookies.txt`, append the files (one
`# Netscape HTTP Cookie File` header line is enough). For JSON, merge the arrays into one array.

`yt-dlp --cookies-from-browser firefox --cookies all-cookies.txt --skip-download <any-url>` also writes a
`cookies.txt`, but it writes every cookie it loaded from that browser profile. Cut it down to the forums you
need before using it.

Clearance cookies are short-lived. Cloudflare's `cf_clearance` lasts 30 minutes by default, and each site can
set anything from minutes to a year; Akamai's (Hepsiburada) is shorter still. Export right before the scan.

## 4. Copy the User-Agent

The User-Agent must be the exact string of the browser that made the cookies:

* Firefox: open `about:support` and copy the **User Agent** row.
* Chrome and other Chromium browsers: open `chrome://version` and copy **User agent**.
* Any browser: open the developer console on the site and run `navigator.userAgent`.

A browser update changes the string. After an update, export again and update the option.

## 5. Keep the file private

The cookie file is your logged-in session: anyone who has it can act as you on those sites.

* Store it outside the SpiderFoot directory, scan exports and any repository, for example
  `~/.config/spiderfoot/forum-cookies.txt`.
* Make it readable by you only: `chmod 600 ~/.config/spiderfoot/forum-cookies.txt`. The module warns when
  other users can read it.
* Never share it, attach it to an issue or commit it.
* When you are done, log out of the sites in your browser. That ends the sessions, and the exported cookies
  stop working.

## 6. Configure the module

| Option | Meaning |
|---|---|
| `cookie_file` | path to the exported cookies (`~` is expanded) |
| `browser_user_agent` | the browser's exact User-Agent |
| `sites` | only these sites, as comma-separated keys or names (`unknowncheats,ogu,eksisozluk`); empty means every site that has cookies. A listed site without cookies is reported as missing. |
| `categories` | only these categories or tags (`cheats`, `account-trading`, `hacking`, `modding`, `marketplace`, `turkish`, `russian`) |
| `delay` | seconds between two requests to the same site (default 5) |
| `max_lookups` | usernames looked up per scan (default 20) |
| `emit_details` | also report profile fields and raw fields (default on) |
| `username_details` | also report the published links as `LINKED_URL_EXTERNAL` (default off) |
| `max_links` | published links reported per profile (default 10) |
| `min_username_length` | shorter usernames are skipped (default 3) |

When the module runs without `cookie_file` or `browser_user_agent` (for example as part of the Footprint or
Investigate use case), it reports once what is missing and makes no request.

## 7. When a site says "re-export cookies"

| Message | Meaning | What to do |
|---|---|---|
| `session for X missing` | the file has no cookies for the site, or no login cookie for a site that needs one, or the site showed its login page and the file had no login cookie | log in (with "stay logged in" ticked) and export again |
| `session for X expired` | login cookies were sent, but the site answered with its login page or a logged-out page | log in again and export again |
| `session for X challenged (… challenge / browser check)` | the clearance cookie is missing, expired, or bound to another User-Agent or address | open the site in the browser, pass the check, export again right away, and check the User-Agent and egress |
| `session for X challenged (… block …)` | the site blocks this network; cookies cannot help | scan from a network where your browser loads the site |
| `session for X challenged (… geo-block …)` | the site serves one country only | use an egress in that country (SOCKS proxy) for the browser and SpiderFoot |
| `X is rate limiting this scan` | HTTP 429 | raise `delay`, scan fewer names |
| `X redirected the lookup off the site` | the lookup went through or ended on another domain, plain http, a port other than 443, a URL with user info, or a URL whose host is ambiguous or not a plain host name (the message says `via …` for a hop in the chain and `to …` for the final URL); the answer was thrown away and no cookie was sent to another domain | check the site in the browser; its address may have moved |
| `session for X is a staff account` | the page shows the moderator or admin controls, so the account sees more than members do | log in with a regular member account and export again |
| `Unexpected answer from X` | neither a profile nor a recognised not-found page | run the live test below; the site may have changed |
| `X keeps giving answers the module does not recognise` | three unexpected answers in a row; the site is skipped for the scan | run the live test below |

## 8. Check each site with the live test

`test/live/test_live_sfp_forumaccounts.py` runs the module's own lookups with your session. For every site that
your file has cookies for, it looks up the site's known account (an official or staff account), which must be
found, and a random name, which must not be. Sites without cookies are skipped.

```
SF_LIVE=1 \
SF_FORUM_COOKIES=~/.config/spiderfoot/forum-cookies.txt \
SF_FORUM_UA='Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' \
.venv/bin/python -m pytest test/live/test_live_sfp_forumaccounts.py -v
```

* `SF_FORUM_KNOWN_<KEY>` sets or overrides a site's known account, for example
  `SF_FORUM_KNOWN_ELITEPVPERS=<a staff name from its showgroups.php>`. Sites listed below without a known account
  need it before a hit can be checked; until then the test checks only that a random name is not found.
* `SF_FORUM_DELAY` sets the delay between requests (default 5 seconds).
* `SF_FORUM_SOCKS=<host>:<port>` sends the test's requests through a SOCKS5 proxy, for when your browser's
  egress (the one its clearance cookies are bound to) is reached through one, as a scan would with SpiderFoot's
  SOCKS setting.
* A failure quotes the module's own message (`session for X expired: re-export cookies from your browser`), so
  you know which export to redo. "Unexpected answer" means the site's markup or lookup changed: update its entry
  in `spiderfoot/dicts/forums.json`.

Run the live test after the first export, and after a site has been reported as unexpected. Sites marked
confidence low, or whose not-found page was never captured (the notes say so), are only reliable once the live
test passes for them.

## Sites

Every lookup was reconstructed on 2026-11-29 from live requests, Wayback Machine and Common Crawl captures and
the engines' source code. None was made with a logged-in session, because SpiderFoot never logs in. The
`evidence` and `notes` fields of each entry in `spiderfoot/dicts/forums.json` say what was seen where.

| Key | Site | Host | Engine | Category / tags | Login | Login cookies | Known account | Confidence |
|---|---|---|---|---|---|---|---|---|
| `ogu` | OGU | oguser.com | mybb | account-trading | optional | `ogumybbuser` | OGU | medium |
| `unknowncheats` | UnknownCheats | www.unknowncheats.me | vbulletin | cheats | optional | `bbuserid`, `bbpassword` | Roverturbo | high |
| `mpgh` | MPGH | www.mpgh.net | custom | cheats | optional | `mpgh_userid`, `mpgh_password` | Dave84311 | low |
| `elitepvpers` | elitepvpers | www.elitepvpers.com | vbulletin | cheats | optional | `bbuserid`, `bbpassword` | (set SF_FORUM_KNOWN_ELITEPVPERS) | medium |
| `guidedhacking` | Guided Hacking | guidedhacking.com | xenforo2 | cheats | optional | `xf_user` | (set SF_FORUM_KNOWN_GUIDEDHACKING) | low |
| `ownedcore` | OwnedCore | www.ownedcore.com | vbulletin | cheats | optional | `ocf_userid`, `ocf_password` | devpmal | medium |
| `blasthack` | BlastHack | www.blast.hk | xenforo2 | cheats, russian | optional | `xf_user` | FYP | high |
| `yougame` | YouGame | yougame.biz | xenforo2 | cheats, russian | optional | `xf_user` | GOVARD | high |
| `cheatengine` | Cheat Engine forum | forum.cheatengine.org | phpbb2 | cheats | optional | - | Dark Byte | high |
| `fearless` | FearLess Cheat Engine | fearlessrevolution.com | phpbb3 | cheats | optional | `*_k` | admin | high |
| `cracked` | Cracked.st | cracked.st | mybb | hacking | optional | `mybbuser` | Liars | high |
| `hackforums` | Hack Forums | hackforums.net | mybb | hacking | optional | `mybbuser` | Omniscient | medium |
| `builtbybit` | BuiltByBit | builtbybit.com | xenforo2 | modding | optional | `bbb_user` | Mick | high |
| `blackhatworld` | BlackHatWorld | www.blackhatworld.com | xenforo2 | marketplace | optional | `xf_user` | Diamond Damien | high |
| `sythe` | Sythe | www.sythe.org | xenforo1 | account-trading | optional | `xf_user` | Sythe | high |
| `epicnpc` | EpicNPC | www.epicnpc.com | xenforo2 | account-trading | optional | `xf_user` | KingKanjut | medium |
| `playerup` | PlayerUp | www.playerup.com | xenforo1 | account-trading | optional | `xf_user` | Admin | medium |
| `lolzteam` | Lolzteam | lolz.live | xenforo1 | account-trading, russian | optional | `xf_user` | (set SF_FORUM_KNOWN_LOLZTEAM) | low |
| `v3rmillion` | V3rmillion | v3rm.net | xenforo2 | cheats | required | `xfbf_user` | aris | medium |
| `rscripts` | Rscripts | rscripts.net | custom | cheats | optional | - | (set SF_FORUM_KNOWN_RSCRIPTS) | medium |
| `exetools` | Exetools | forum.exetools.com | vbulletin | hacking | required | `bbuserid`, `bbpassword` | Aaron | medium |
| `ragezone` | RaGEZONE | forum.ragezone.com | xenforo2 | modding | required | `xf_user` | MentaL | high |
| `eksisozluk` | Ekşi Sözlük | eksisozluk.com | custom | turkish | optional | - | ssg | high |
| `technopat` | Technopat Sosyal | www.technopat.net | xenforo2 | turkish | optional | `xf_user` | Recep Baltaş | medium |
| `turkhackteam` | TurkHackTeam | www.turkhackteam.org | xenforo2 | hacking, turkish | required | `xf_user` | Admin | high |
| `frmtr` | FRMTR | www.frmtr.com | vbulletin | turkish | required | `bbftruserid`, `bbftrpassword` | (set SF_FORUM_KNOWN_FRMTR) | medium |
| `cheatglobal` | CheatGlobal | cheatglobal.com | xenforo2 | cheats, turkish | optional | `xfy_user` | Dreamfancy | medium |
| `kizlarsoruyor` | Kızlar Soruyor | www.kizlarsoruyor.com | custom | turkish | optional | - | kizlarsoruyor | medium |
| `teknoseyir` | TeknoSeyir | teknoseyir.com | custom | turkish | optional | `wordpress_logged_in_*` | mesutcevik | high |
| `hesap` | Hesap.com.tr | hesap.com.tr | custom | account-trading, turkish | optional | `remember_web_*` | hesap | medium |
| `itemsatis` | İtemSatış | www.itemsatis.com | custom | account-trading, turkish | optional | - | (set SF_FORUM_KNOWN_ITEMSATIS) | low |
| `dolap` | Dolap | dolap.com | custom | marketplace, turkish | optional | - | (set SF_FORUM_KNOWN_DOLAP) | medium |
| `n11` | n11 | www.n11.com | custom | marketplace, turkish | optional | - | n11 | medium |
| `hepsiburada` | Hepsiburada | www.hepsiburada.com | custom | marketplace, turkish | optional | - | hepsiburada | low |
| `shopier` | Shopier | www.shopier.com | custom | marketplace, turkish | optional | - | ArtNewspaperTurkiye | low |
| `kadinlarkulubu` | Kadınlar Kulübü | www.kadinlarkulubu.com | xenforo2 | turkish | required | `xf_user` | Curly | medium |
| `donanimarsivi` | Donanım Arşivi Forum | forum.donanimarsivi.com | xenforo2 | turkish | optional | `xf_user` | Abdullah Hacıgül | high |
| `nefisyemek` | Nefis Yemek Tarifleri | www.nefisyemektarifleri.com | custom | turkish | optional | `wordpress_logged_in_*` | (set SF_FORUM_KNOWN_NEFISYEMEK) | medium |
| `nsosyal` | NSosyal | nsosyal.com | custom | turkish | optional | - | nsosyal | medium |

"Login: optional" means profiles are public once the bot check is passed, so clearance cookies are enough. When
login cookies are present anyway, a logged-out page is reported as an expired session.

Not included, and why (also listed under `excluded` in `forums.json`):

* Platinmods, GameGuardian, SWAPD and ScriptBlox answer without a challenge, so they belong in `sfp_accounts`
  (SWAPD already is), not behind a session.
* Sahibinden stores: no store page could be captured, so there is nothing to tell a store from a miss yet.
* WeAreDevs: `/profile?username=` shows the viewer's own profile, so a logged-in lookup would always "find" you.
* aimware, PlayerAuctions, Oyuneks, Kopazar, Letgo, Sanalika and the new ShiftDelete forum have no profile
  page that can be reached by username.
* Nulled, Sinister.ly, DreamBot, OSBot, the old v3rmillion.net and the old Cracked and OGU domains are dead,
  seized or moved.

## Adding or fixing a site

Each entry in `spiderfoot/dicts/forums.json` is declarative. Most sites only need `engine`, `url`, `domains`
and a `lookup.profile` template, because the engine adapter in `modules/sfp_forumaccounts.py` already knows how
XenForo 1 and 2, vBulletin 3 and 4, MyBB, phpBB 2 and 3 pages look. Add `markers` (regular expressions for
`found`, `found_url`, `not_found`, `not_found_status`, `login_wall`, `logged_out`, `challenge` and `staff`, markup
only a moderator or administrator is served) and `fields`
(regular expressions whose first group is a public field) where a site differs. A one-off site uses
`"engine": "custom"` and describes itself entirely with markers and fields. A `(?P<name>...)` group in `found`
or `found_url` gives the name that a hit is checked against.

Rules for entries:

* Lookup templates are paths on the site's own host. Never use a URL that changes state or that shows the
  viewer's own profile when the name is missing (MyBB's `member.php?action=profile&username=` does).
* `known_account` is an official, staff or brand account, never a private individual.
* Add a fixture-backed test to `test/unit/modules/test_sfp_forumaccounts.py`. Fixtures are real pages: an
  archived copy (`https://web.archive.org/web/<timestamp>id_/<url>` returns the original bytes) or a page from
  another public board on the same engine, trimmed only by deleting, with the source and timestamp in a comment.
  Never use a page captured with your own session; it carries your tokens and name.
