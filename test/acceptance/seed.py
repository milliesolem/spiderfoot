#!/usr/bin/env python3
"""Seed a SpiderFoot data directory with synthetic scans for UI work.

Usage (from the repository root, with the same SPIDERFOOT_DATA as the server):
    SPIDERFOOT_DATA=<dir> python test/acceptance/seed.py [--force]

Writes, through SpiderFootDb:
  * one large FINISHED scan (about 3000 events across many types) whose values
    include hostile strings: a <script> tag, an <img onerror> payload, a 20 kB
    RAW_RIR_DATA blob, right-to-left and emoji text, so escaping and truncation
    are always exercised; correlations at every risk level, false positives,
    log lines and errors;
  * three small scans in other states (RUNNING, ABORTED, ERROR-FAILED).

The large scan stores the whole configuration a real scanner stores (every
module's options, about 700 keys), with made-up secrets set (SEEDED_SECRETS),
so the Scan settings tab is rendered at its real size and screenshots.py can
check that no secret reaches the page.

Idempotent: skips if the synthetic scans exist, unless --force is given, which
deletes and recreates them (real scans are left alone).
"""
import os
import random
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
os.chdir(REPO)

from sflib import SpiderFoot  # noqa: E402
from spiderfoot import SpiderFootDb, SpiderFootEvent, SpiderFootHelpers  # noqa: E402
from spiderfoot.config import default_config  # noqa: E402

NAME = "Synthetic: meridian-freight.example"
TARGET = "meridian-freight.example"
HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(document.domain)>',
    "javascript:alert('x')",
    "' OR 1=1 -- ",
    "‮exe.txt ⁧مرحبا بالعالم⁩ שלום",
    "Emoji \U0001F575️‍♂️ \U0001F525\U0001F480 \U0001F1F9\U0001F1F7 İstanbul Şişli Çağlayan",
    "{{7*7}} ${7*7} <%= 7*7 %>",
    "&lt;b&gt;already escaped&lt;/b&gt; &amp; &quot;quoted&quot;",
]

rng = random.Random(1337)


def config():
    data = SpiderFootHelpers.dataPath()
    return {
        '__database': f"{data}/spiderfoot.db",
        '_debug': False,
    }


# Made-up secrets in the large scan's stored configuration. None is a real key;
# screenshots.py fails the scan settings states if one of them reaches the page.
SEEDED_SECRETS = {
    "_socks5pwd": "seeded-proxy-password-not-real",
    "sfp_shodan:api_key": "SEEDEDSHODANKEY0123456789notreal",
    "sfp_virustotal:api_key": "seeded-virustotal-key-not-real",
    "sfp_searxng:url": "https://seeded-user:seeded-url-password@searx.example.org",
    "sfp_searxng:auth_header_secret": "Authorization: Bearer seeded-bearer-not-real",
}


def full_scan_config(modules_enabled):
    """The configuration a scanner stores for a scan: global options and every module's."""
    cfg = default_config(config()['__database'])
    cfg['__modules__'] = SpiderFootHelpers.loadModulesAsDict(os.path.join(REPO, "modules"), ['sfp_template.py'])
    stored = SpiderFoot(cfg).configSerialize(cfg)
    stored['_modulesenabled'] = modules_enabled
    stored.update({key: value for key, value in SEEDED_SECRETS.items() if key in stored or ':' not in key})
    return stored


def make_event(etype, data, module, source):
    ev = SpiderFootEvent(etype, data, module, source)
    ev.confidence = 100
    ev.visibility = 100
    ev.risk = 0
    return ev


def seed_big(dbh):
    scan_id = SpiderFootHelpers.genScanInstanceId()
    dbh.scanInstanceCreate(scan_id, NAME, TARGET)
    start = time.time() - 3600 * 5
    dbh.scanInstanceSet(scan_id, started=str(start * 1000), status="RUNNING")
    dbh.scanConfigSet(scan_id, full_scan_config(
        "sfp__stor_db,sfp_dnsresolve,sfp_crt,sfp_sslcert,sfp_spider,sfp_webserver,sfp_email,sfp_countryname,"
        "sfp_names,sfp_pageinfo,sfp_portscan_tcp,sfp_whois"))

    root = make_event("ROOT", TARGET, "", None)
    dbh.scanEventStore(scan_id, root)
    events = [root]
    hashes = {}

    def add(etype, data, module, source, risk=0, when=None):
        ev = make_event(etype, data, module, source)
        ev.risk = risk
        ev._generated = when or (start + rng.uniform(0, 3600 * 4))
        dbh.scanEventStore(scan_id, ev)
        events.append(ev)
        hashes.setdefault(etype, []).append(ev.hash)
        return ev

    domain = add("DOMAIN_NAME", TARGET, "sfp_dnsresolve", root)
    add("DOMAIN_NAME", "meridian-cargo.example", "sfp_crt", domain)
    add("DOMAIN_NAME", "harborline.example", "sfp_crt", domain)
    add("DOMAIN_REGISTRAR", "Example Registrar B.V.", "sfp_whois", domain)
    add("DOMAIN_WHOIS", "Domain Name: MERIDIAN-FREIGHT.EXAMPLE\nRegistry Domain ID: 1234_DOMAIN\nRegistrar: Example Registrar B.V.\nUpdated Date: 2026-03-02T10:11:12Z\nName Server: NS1.CLOUDFLARE.COM\nName Server: NS2.CLOUDFLARE.COM\nDNSSEC: unsigned\n" * 6, "sfp_whois", domain)

    words = ["www", "api", "mail", "vpn", "git", "ci", "staging", "dev", "status", "grafana", "auth", "admin", "assets",
             "cdn", "shop", "portal", "sso", "intranet", "jira", "wiki", "beta", "test", "m", "img", "files", "billing",
             "support", "docs", "blog", "metrics", "kibana", "jenkins", "proxy", "edge", "lb", "db", "redis", "mq", "s3",
             "backup"]
    hosts = []
    for i in range(220):
        word = words[i % len(words)]
        suffix = "" if i < len(words) else f"-{i // len(words)}"
        name = f"{word}{suffix}.{TARGET}"
        hosts.append(add("INTERNET_NAME", name, rng.choice(["sfp_crt", "sfp_dnsresolve", "sfp_spider"]), domain))
    # hostile host names
    for text in HOSTILE[:2]:
        hosts.append(add("INTERNET_NAME", f"{text}.{TARGET}", "sfp_crt", domain))
    add("INTERNET_NAME_UNRESOLVED", f"old-intranet.{TARGET}", "sfp_crt", domain)
    for i in range(60):
        add("INTERNET_NAME_UNRESOLVED", f"legacy{i}.{TARGET}", "sfp_crt", domain)

    ips = []
    for i, host in enumerate(hosts[:200]):
        ip = f"198.51.100.{i % 250 + 1}" if i % 3 else f"203.0.113.{i % 250 + 1}"
        ips.append(add("IP_ADDRESS", ip, "sfp_dnsresolve", host))
    for i in range(30):
        add("IPV6_ADDRESS", f"2001:db8:{i:x}::{i + 1:x}", "sfp_dnsresolve", hosts[i])
    for i, ipev in enumerate(ips[:180]):
        for port in rng.sample([22, 80, 443, 3306, 5432, 8080, 8443, 2375, 6379], 3):
            add("TCP_PORT_OPEN", f"{ipev.data}:{port}", "sfp_portscan_tcp", ipev)
        if i % 4 == 0:
            add("TCP_PORT_OPEN_BANNER", f"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.{i}", "sfp_portscan_tcp", ipev)
    for i in range(12):
        net = add("NETBLOCK_OWNER", f"198.51.{100 + i}.0/24", "sfp_dnsresolve", ips[i])
        add("BGP_AS_OWNER", str(64500 + i), "sfp_dnsresolve", net)
        add("RAW_RIR_DATA", ("{\"handle\": \"NET-198-51-100-0-1\", \"name\": \"EXAMPLE-NET\", \"remarks\": [\"" + "x" * 64 + "\"], "
                             "\"entities\": [{\"vcard\": [\"fn\", \"Example Org " + str(i) + "\"]}]}"), "sfp_whois", net)
    # the 20 kB blob
    blob = "{\"objectClassName\": \"ip network\", \"notices\": [" + ",".join(
        f"{{\"title\": \"Notice {n}\", \"description\": [\"{'lorem ipsum dolor sit amet ' * 6}\"]}}" for n in range(110)
    ) + "]}"
    assert len(blob) > 20000
    add("RAW_RIR_DATA", blob, "sfp_whois", ips[0])

    for i, host in enumerate(hosts[:160]):
        if i % 2 == 0:
            add("WEBSERVER_BANNER", rng.choice(["nginx/1.24.0", "Apache/2.4.58 (Ubuntu)", "cloudflare", "Microsoft-IIS/10.0", "envoy"]), "sfp_webserver", host)
        if i % 3 == 0:
            add("WEBSERVER_TECHNOLOGY", rng.choice(["PHP/8.2.12", "Express", "ASP.NET", "Grafana 10.4", "WordPress 6.4"]), "sfp_webserver", host)
        url = f"https://{host.data}/"
        add("LINKED_URL_INTERNAL", url, "sfp_spider", host)
        for p in range(4):
            add("LINKED_URL_INTERNAL", f"https://{host.data}/page/{p}?ref=nav&utm_source=sf", "sfp_spider", host)
        if i % 5 == 0:
            add("SSL_CERTIFICATE_ISSUED", f"CN={host.data}", "sfp_sslcert", host)
            add("SSL_CERTIFICATE_ISSUER", "C=US, O=Let's Encrypt, CN=R11", "sfp_sslcert", host)
            add("SSL_CERTIFICATE_RAW", "-----BEGIN CERTIFICATE-----\n" + "MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw\n" * 24 + "-----END CERTIFICATE-----", "sfp_sslcert", host)
        if i % 11 == 0:
            add("SSL_CERTIFICATE_EXPIRED", f"CN={host.data}", "sfp_sslcert", host, risk=60)
        if i % 9 == 0:
            add("SSL_CERTIFICATE_EXPIRING", f"CN={host.data}", "sfp_sslcert", host, risk=30)
        if i % 7 == 0:
            add("HTTP_CODE", rng.choice(["200", "301", "403", "404", "500"]), "sfp_spider", host)
        if i % 13 == 0:
            add("URL_FORM", f"https://{host.data}/login", "sfp_spider", host)
            add("URL_PASSWORD", f"https://{host.data}/login", "sfp_spider", host)
        if i % 17 == 0:
            add("URL_JAVASCRIPT", f"https://{host.data}/static/app.{i:04x}.js", "sfp_spider", host)
        if i % 19 == 0:
            add("TARGET_WEB_CONTENT", "<html><head><title>Meridian Freight</title><script>alert(1)</script></head><body>" + "<p>Shipping, freight and logistics across İzmir, Mersin and Rotterdam.</p>" * 30 + "</body></html>", "sfp_spider", host)

    people = ["Ayşe Yılmaz", "Mehmet Öztürk", "John Smith", "Zeynep Kaya", "Emre Çelik", "Fatma Şahin", "Ali Demir",
              "Elif Arslan", "<script>alert(1)</script>", "Jane O'Neil"]
    for i, person in enumerate(people):
        add("HUMAN_NAME", person, "sfp_names", hosts[i])
    for i in range(80):
        local = rng.choice(["info", "sales", "hr", "ayse.yilmaz", "m.ozturk", "noc", "abuse", "hostmaster", "jobs", "ops"])
        add("EMAILADDR", f"{local}{i if i > 9 else ''}@{TARGET}", "sfp_email", hosts[i % len(hosts)])
    add("EMAILADDR_GENERIC", f"postmaster@{TARGET}", "sfp_email", domain)
    add("EMAILADDR", "\"><img src=x onerror=alert(1)>@meridian-freight.example", "sfp_email", domain)
    for i in range(20):
        add("PHONE_NUMBER", f"+90 212 555 {1000 + i}", "sfp_pageinfo", hosts[i])
    for country in ["Turkey", "Netherlands", "United States", "Germany"]:
        add("COUNTRY_NAME", country, "sfp_countryname", domain)
    for i in range(30):
        add("GEOINFO", rng.choice(["İstanbul, Turkey", "Amsterdam, North Holland, Netherlands", "Ashburn, Virginia, United States", "Frankfurt am Main, Hesse, Germany"]), "sfp_countryname", ips[i])
    for i in range(16):
        add("SOCIAL_MEDIA", rng.choice(["Twitter: <SFURL>https://twitter.com/meridianfreight</SFURL>",
                                        "LinkedIn (Company): <SFURL>https://www.linkedin.com/company/meridian-freight</SFURL>",
                                        "Discord: <SFURL>https://discord.gg/meridian</SFURL>",
                                        "Telegram: <SFURL>https://t.me/meridianfreight</SFURL>",
                                        "YouTube: <SFURL>https://www.youtube.com/@meridianfreight</SFURL>"]), "sfp_spider", hosts[i])
    for i in range(10):
        add("ACCOUNT_EXTERNAL_OWNED", f"Ekşi Sözlük (Category: forum)\n<SFURL>https://eksisozluk.com/biri/meridian{i}</SFURL>", "sfp_names", domain)
    for i, text in enumerate(HOSTILE):
        add("RAW_DNS_RECORDS", f"TXT \"{text}\"", "sfp_dnsresolve", domain)
        add("AFFILIATE_INTERNET_NAME", f"partner{i}.example.net", "sfp_crt", domain)
        add("DNS_TEXT", f"v=spf1 include:_spf.example.net ~all {text}", "sfp_dnsresolve", domain)
    add("DNS_TEXT", "google-site-verification=" + "A" * 43, "sfp_dnsresolve", domain)
    for i in range(5):
        add("VULNERABILITY_CVE_HIGH", f"CVE-2024-{23897 + i}", "sfp_webserver", ips[i], risk=80)
        add("VULNERABILITY_CVE_MEDIUM", f"CVE-2023-{44487 + i}", "sfp_webserver", ips[i + 5], risk=50)
    add("MALICIOUS_IPADDR", "abuse.ch Feodo Tracker [203.0.113.7]\n<SFURL>https://feodotracker.abuse.ch/browse/host/203.0.113.7/</SFURL>", "sfp_dnsresolve", ips[6], risk=90)
    add("BLACKLISTED_IPADDR", "Spamhaus (DROP) [198.51.100.20]", "sfp_dnsresolve", ips[19], risk=70)
    for i in range(6):
        add("HASH", f"SHA256: {''.join(rng.choice('0123456789abcdef') for _ in range(64))}", "sfp_pageinfo", hosts[i])
        add("SIMILARDOMAIN", f"meridian-freight{i}.example", "sfp_crt", domain)
        add("CO_HOSTED_SITE", f"cohost{i}.example.org", "sfp_dnsresolve", ips[i])
    add("PROVIDER_DNS", "ns1.cloudflare.com", "sfp_dnsresolve", domain)
    add("PROVIDER_DNS", "ns2.cloudflare.com", "sfp_dnsresolve", domain)
    add("PROVIDER_MAIL", "aspmx.l.google.com", "sfp_dnsresolve", domain)
    add("PROVIDER_HOSTING", "Cloudflare, Inc.", "sfp_dnsresolve", ips[0])
    add("USERNAME", "meridian_ops", "sfp_names", domain)
    add("BITCOIN_ADDRESS", "1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R", "sfp_pageinfo", hosts[3])
    add("LEAKSITE_CONTENT", ("Paste dump for meridian-freight.example\n" + "user:hash:salt\n" * 50 + HOSTILE[0]), "sfp_pageinfo", domain, risk=60)

    # fill to about 3000 with long URLs that test truncation
    while len(events) < 3000:
        host = rng.choice(hosts)
        add("LINKED_URL_EXTERNAL", f"https://cdn.example.net/{host.data}/{rng.randrange(10**8):08d}/" + "segment/" * rng.randrange(1, 12) + "file.js?x=" + "y" * rng.randrange(0, 80), "sfp_spider", host)

    # false positives
    fp = [h for h in hashes["INTERNET_NAME_UNRESOLVED"][:12]] + hashes["SIMILARDOMAIN"][:2]
    dbh.scanResultsUpdateFP(scan_id, fp, "1")

    # correlations
    corr = [
        ("vulnerability_cve_high", "High risk vulnerability found", "Vulnerabilities with a high CVSS score were found on the target's infrastructure.", "HIGH", "CVE-2024-23897 reported on 5 hosts", hashes["VULNERABILITY_CVE_HIGH"]),
        ("malicious_ip", "Malicious IP address", "An IP address related to the target appears on a blocklist of malicious hosts.", "HIGH", "203.0.113.7 listed on abuse.ch Feodo Tracker", hashes["MALICIOUS_IPADDR"]),
        ("cert_expired", "Expired SSL certificate", "One or more SSL certificates on the target's hosts have expired.", "MEDIUM", "21 certificates have expired", hashes["SSL_CERTIFICATE_EXPIRED"]),
        ("open_db_port", "Database port exposed", "A database port is reachable from the Internet.", "MEDIUM", "MySQL open on 198.51.100.12:3306", hashes["TCP_PORT_OPEN"][:4]),
        ("hostile_title", "Hostile <script>alert(1)</script> title", "Description with \"quotes\" & <img src=x onerror=alert(1)>", "LOW", "<img src=x onerror=alert('corr')> in correlation title", hashes["RAW_DNS_RECORDS"][:3]),
        ("email_generic", "Generic e-mail address", "Generic addresses such as info@ or sales@ were found.", "LOW", "postmaster@meridian-freight.example", hashes["EMAILADDR_GENERIC"]),
        ("country_multiple", "Multiple countries", "The target's infrastructure is spread across several countries.", "INFO", "Hosts found in 4 countries", hashes["COUNTRY_NAME"]),
        ("rtl_text", "Right-to-left text", "Data contains bidirectional control characters.", "INFO", "‮exe.txt ⁧مرحبا⁩ \U0001F525", hashes["RAW_DNS_RECORDS"][4:5]),
    ]
    for rule_id, name, descr, risk, title, evs in corr:
        dbh.correlationResultCreate(scan_id, rule_id, name, descr, risk, f"id: {rule_id}\nmeta:\n  name: {name}\n  risk: {risk}\n", title, evs)

    # log lines and errors
    batch = []
    t = start
    mods = ["sfp_dnsresolve", "sfp_crt", "sfp_sslcert", "sfp_spider", "sfp_webserver", "sfp_portscan_tcp", "SpiderFoot"]
    for i in range(400):
        t += rng.uniform(1, 30)
        kind = "ERROR" if i % 37 == 0 else ("DEBUG" if i % 3 else "INFO")
        msg = rng.choice([
            "Scan [{}] completed.",
            "Fetched https://www.meridian-freight.example/ (200) in 0.42s",
            "Resolved api.meridian-freight.example to 198.51.100.14",
            "Unable to fetch https://staging.meridian-freight.example/ (timeout after 5s)",
            "Request to crt.sh returned HTTP 502, retrying",
            "Module sfp_portscan_tcp found 3 open ports on 198.51.100.12",
            "Error parsing data: <script>alert(1)</script>",
            "Got an RTL string ‮exe.txt and emoji \U0001F575",
        ]).format(scan_id)
        batch.append((scan_id, kind, msg, rng.choice(mods), t))
    dbh.scanLogEvents(batch)

    dbh.scanInstanceSet(scan_id, ended=str((start + 3600 * 4) * 1000), status="FINISHED")
    return scan_id, len(events)


def seed_small(dbh, name, target, status):
    scan_id = SpiderFootHelpers.genScanInstanceId()
    dbh.scanInstanceCreate(scan_id, name, target)
    start = time.time() - rng.uniform(600, 86400 * 3)
    dbh.scanInstanceSet(scan_id, started=str(start * 1000), status="RUNNING")
    dbh.scanConfigSet(scan_id, {"_modulesenabled": "sfp__stor_db,sfp_dnsresolve,sfp_countryname", "_debug": "0"})
    root = make_event("ROOT", target, "", None)
    dbh.scanEventStore(scan_id, root)
    ev = make_event("INTERNET_NAME" if "." in target else "HUMAN_NAME", target, "sfp_dnsresolve", root)
    dbh.scanEventStore(scan_id, ev)
    dbh.scanLogEvents([(scan_id, "INFO", f"Scan [{scan_id}] for '{target}' initiated.", "SpiderFoot", start)])
    if status == "ERROR-FAILED":
        dbh.scanLogEvents([(scan_id, "ERROR", "Scan [" + scan_id + "] failed: Unhandled exception (TypeError): '<' not supported between instances of 'str' and 'int'", "SpiderFoot", start + 4)])
    if status != "RUNNING":
        dbh.scanInstanceSet(scan_id, ended=str((start + 120) * 1000), status=status)
    else:
        dbh.scanInstanceSet(scan_id, status=status)
    return scan_id


def main():
    dbh = SpiderFootDb(config(), init=True)
    existing = [row for row in dbh.scanInstanceList() if row[1] == NAME or row[1].startswith(("Running: 1.1.1.1", "<img src=x", "Failed: tidewater"))]
    if existing and "--force" not in sys.argv:
        print("already seeded")
        return
    for row in existing:
        dbh.scanInstanceDelete(row[0])
    sid, count = seed_big(dbh)
    print(f"seeded {NAME} {sid} with {count} events")
    print(seed_small(dbh, "Running: 1.1.1.1", "1.1.1.1", "RUNNING"))
    print(seed_small(dbh, "<img src=x onerror=alert('name')> aborted", "harborline.example", "ABORTED"))
    print(seed_small(dbh, "Failed: tidewater-shipping.example", "tidewater-shipping.example", "ERROR-FAILED"))


if __name__ == "__main__":
    main()
