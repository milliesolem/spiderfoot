#!/usr/bin/env python3
"""Render every page and state of the web UI at 1440 and 390 px and audit it.

Needs Playwright with Chromium. Start SpiderFoot on a private port and data
directory first (see docs/ui.md), then:

    python test/acceptance/screenshots.py --base http://127.0.0.1:5101 --out /path/to/screens

For each state it saves <state>-<width>.png and records console errors, page
errors, failed requests, horizontal overflow, leftover blue in computed styles,
native controls without an accent-color, and any script element that a scan
value managed to inject. The summary is written to <out>/report.json and the
script exits 1 when something needs a look.
"""
import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

WIDTHS = (1440, 390)

# Parts of the made-up secrets seed.py stores in the large scan's configuration
# (seed.SEEDED_SECRETS): the scan settings states fail if one reaches the page.
SEEDED_SECRET_PARTS = ("seeded-proxy-password", "SEEDEDSHODANKEY", "seeded-virustotal-key", "seeded-user",
                       "seeded-url-password", "seeded-bearer")

# Every computed colour on the page, plus the controls that fall back to the
# browser's blue when accent-color is left on auto.
AUDIT_JS = r"""
() => {
  const props = ["color", "backgroundColor", "borderTopColor", "borderBottomColor", "borderLeftColor",
    "borderRightColor", "outlineColor", "textDecorationColor", "caretColor", "fill", "stroke", "boxShadow", "accentColor"];
  const parse = (value) => {
    const out = [];
    for (const m of String(value).matchAll(/rgba?\(([^)]+)\)/g)) {
      const parts = m[1].split(/[\s,\/]+/).filter(Boolean).map(Number);
      const [r, g, b, a = 1] = parts;
      if (a === 0) continue;
      out.push([r, g, b]);
    }
    return out;
  };
  const isBlue = ([r, g, b]) => {
    const max = Math.max(r, g, b), min = Math.min(r, g, b);
    const l = (max + min) / 510;
    if (max === min) return false;
    const s = (max - min) / (255 - Math.abs(max + min - 255));
    let h;
    if (max === r) h = ((g - b) / (max - min)) % 6;
    else if (max === g) h = (b - r) / (max - min) + 2;
    else h = (r - g) / (max - min) + 4;
    h = (h * 60 + 360) % 360;
    return h >= 185 && h <= 265 && s > 0.35 && l > 0.2 && l < 0.85;
  };
  const blue = [];
  const nodes = [document.documentElement, ...document.querySelectorAll("body *")];
  for (const el of nodes) {
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    for (const prop of props) {
      for (const rgb of parse(style[prop])) {
        if (isBlue(rgb)) blue.push({ el: el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (el.className && typeof el.className === "string" ? "." + el.className.split(" ").join(".") : ""), prop, value: style[prop] });
      }
    }
  }
  const autoAccent = [...document.querySelectorAll("input[type=checkbox], input[type=radio], input[type=range], progress")]
    .filter((el) => getComputedStyle(el).accentColor === "auto").map((el) => el.id || el.name || el.type);
  const doc = document.documentElement;
  const injected = [...document.querySelectorAll("script")].filter((s) => !s.src && /alert\(/.test(s.textContent)).length
    + [...document.querySelectorAll("img[onerror], [onerror]")].length;
  const fonts = new Set();
  for (const el of document.querySelectorAll("body *")) {
    if (el.children.length === 0 && el.textContent.trim()) fonts.add(getComputedStyle(el).fontFamily.split(",")[0].trim());
  }
  return {
    blue: blue.slice(0, 20),
    blueCount: blue.length,
    autoAccent,
    overflow: doc.scrollWidth - doc.clientWidth,
    injected,
    fonts: [...fonts],
    title: document.title,
  };
}
"""


def states(base, scan_id, small_id, real_id=None, created_id=None):
    """(name, path, action) for every page and state. action(page) sets the state up."""

    def wait(page, selector, timeout=15000):
        page.wait_for_selector(selector, timeout=timeout)

    def typed(value):
        def act(page):
            page.fill("#scantarget", value)
            page.wait_for_timeout(700)
        return act

    def click(*selectors, wait_for=None, pause=400):
        def act(page):
            for sel in selectors:
                page.click(sel)
                page.wait_for_timeout(pause)
            if wait_for:
                wait(page, wait_for)
        return act

    def graph(then=None):
        def act(page):
            wait(page, "#graph-container canvas")
            page.wait_for_function("() => { const g = document.querySelector('#graph-container').sfGraph; return g && g.state.nodes.length > 1; }", timeout=30000)
            page.wait_for_timeout(2500)
            if then:
                then(page)
        return act

    def filtered(page):
        # on phones the rail opens from Filters; hide the URL types and one relation
        if page.locator(".graph-filter-btn").is_visible():
            page.click(".graph-filter-btn")
        # a long type list is folded; open it
        if page.locator(".graph-rail .graph-fold").count():
            page.click(".graph-rail .graph-fold")
        for name in ("Linked URL - internal", "Linked URL - external"):
            button = page.locator(".graph-rail .graph-filter", has_text=name)
            if button.count():
                button.first.click()
        page.locator(".graph-rail section").nth(1).locator(".graph-filter").last.click()
        page.wait_for_timeout(600)

    def large(page):
        # the node select sits behind Filters on phones
        phone = page.locator(".graph-filter-btn").is_visible()
        if phone:
            page.click(".graph-filter-btn")
        page.select_option("#graphtools select >> nth=1", "3000")
        page.wait_for_function("() => document.querySelector('#graph-container').sfGraph.state.nodes.length > 1500", timeout=60000)
        if phone:
            page.click(".graph-filter-btn")
        page.wait_for_timeout(2500)

    def scan(hash_, wait_for):
        return (f"/scaninfo?id={scan_id}#{hash_}", lambda page: (wait(page, wait_for), page.wait_for_timeout(500)))

    def no_secrets(page):
        found = [part for part in SEEDED_SECRET_PARTS if part in page.content()]
        if found:
            raise AssertionError(f"a stored secret reached the page: {found}")

    def settings_shown(show_all):
        def act(page):
            wait(page, "#scansummary-content .facts")
            page.wait_for_timeout(500)
            # every row of the stored configuration, as an operator who pages through it sees it
            for _ in range(20 if show_all else 0):
                button = page.locator("#scansummary-content .table-foot:not([hidden]) button").last
                if not button.count():
                    break
                button.click()
                page.wait_for_timeout(300)
            no_secrets(page)
            if show_all:
                page.locator("#scansummary-content tr", has_text="sfp_digitaloceanspace").first.scroll_into_view_if_needed()
        return act

    out = [
        ("newscan", "/newscan", lambda page: page.wait_for_timeout(800)),
        ("newscan-target", "/newscan", typed("spiderfoot.net")),
        ("newscan-invalid", "/newscan", lambda page: (typed("not a target")(page), page.click("#btn-run-scan"), page.wait_for_timeout(300))),
        ("newscan-modules", "/newscan", lambda page: (page.click("#moduletab"), page.fill("#optfilter", "dns"), page.wait_for_timeout(300), page.locator("#selectors").scroll_into_view_if_needed())),
        ("newscan-types", "/newscan", lambda page: (page.click("#typetab"), page.locator("#selectors").scroll_into_view_if_needed())),
        # needed and optional API keys side by side (GitHub's is optional)
        ("newscan-module-keys", "/newscan", lambda page: (page.click("#moduletab"), page.fill("#optfilter", "git"), page.wait_for_timeout(300), page.locator("#selectors").scroll_into_view_if_needed())),
        ("newscan-usecase", "/newscan", lambda page: page.locator(".options").scroll_into_view_if_needed()),
        ("clonescan", f"/clonescan?id={scan_id}", lambda page: page.wait_for_timeout(800)),
        ("scanlist", "/", lambda page: wait(page, "#scanlist tbody tr")),
        ("scanlist-selected", "/", lambda page: (wait(page, "#scanlist tbody tr"), page.locator("#scanlist tbody input[type=checkbox]").nth(0).check(), page.locator("#scanlist tbody input[type=checkbox]").nth(1).check(), page.click("#btn-export"), page.wait_for_timeout(300))),
        # a finished scan: Delete stays disabled while a selected scan has not ended
        ("scanlist-confirm", "/", lambda page: (wait(page, "#scanlist tbody tr"), page.click("#statusfilter [data-status=finished]"), page.wait_for_timeout(300), page.locator("#scanlist tbody input[type=checkbox]").nth(0).check(), page.click("#btn-delete"), page.wait_for_timeout(300))),
        ("scanlist-running", "/", lambda page: (wait(page, "#scanlist tbody tr"), page.click("#statusfilter [data-status=running]"), page.wait_for_timeout(300))),
        # the seeded running scans have no scanner lock file, like those of an older SpiderFoot: Delete asks first and forces
        ("scanlist-force-confirm", "/", lambda page: (wait(page, "#scanlist tbody tr"), page.click("#statusfilter [data-status=running]"), page.wait_for_timeout(300), page.locator("#scanlist tbody tr button[title^='Delete scan (']").first.click(), page.wait_for_timeout(300))),
        ("scan-summary", *scan("summary", "#vbarsummary")),
        ("scan-correlations", f"/scaninfo?id={scan_id}#correlations", lambda page: (wait(page, ".corr-row"), page.locator(".corr-row").nth(0).click(), wait(page, ".corr-detail table"), page.locator(".corr-row").nth(1).click(), wait(page, ".corr-detail table >> nth=1"), page.wait_for_timeout(300))),
        ("scan-browse", *scan("browse", "#scansummary-content table")),
        ("scan-browse-hosts", *scan("browse/INTERNET_NAME", "#scansummary-content table tbody tr")),
        ("scan-browse-dns", *scan("browse/RAW_DNS_RECORDS", "#scansummary-content table tbody tr")),
        ("scan-browse-rir", *scan("browse/RAW_RIR_DATA", "#scansummary-content table tbody tr")),
        ("scan-browse-fp", f"/scaninfo?id={scan_id}#browse/INTERNET_NAME_UNRESOLVED", lambda page: (wait(page, "#scansummary-content table tbody tr"), page.locator("#scansummary-content tbody input[type=checkbox]").nth(0).check(), page.click("#btn-setfp"), page.wait_for_timeout(300))),
        ("scan-unique", *scan("browse/LINKED_URL_INTERNAL/unique", "#scansummary-content table tbody tr")),
        ("scan-dendro", *scan("browse/EMAILADDR/viz-dendro", "#scansummary-content svg")),
        # phones get the ranked list instead of unlabelled circles
        ("scan-bubbles", *scan("browse/WEBSERVER_BANNER/viz-bubble-data", "#scansummary-content svg, #scansummary-content .bubble-list")),
        ("scan-search", f"/scaninfo?id={scan_id}#browse", lambda page: (wait(page, "#scansummary-content table"), page.fill("#searchvalue", "*script*"), page.press("#searchvalue", "Enter"), wait(page, "#scansummary-content .crumbs .here"), page.wait_for_timeout(500))),
        ("scan-graph", f"/scaninfo?id={scan_id}#graph", graph()),
        ("scan-graph-detail", f"/scaninfo?id={scan_id}#graph", graph(lambda page: (page.fill("#graphfind input", "api.meridian"), page.press("#graphfind input", "Enter"), page.wait_for_selector(".graph-panel .graph-dl"), page.wait_for_timeout(900)))),
        ("scan-graph-search", f"/scaninfo?id={scan_id}#graph", graph(lambda page: (page.fill("#graphfind input", "grafana"), page.wait_for_timeout(500)))),
        ("scan-graph-filtered", f"/scaninfo?id={scan_id}#graph", graph(filtered)),
        ("scan-graph-hostile", f"/scaninfo?id={scan_id}#graph", graph(lambda page: (page.fill("#graphfind input", "script>"), page.press("#graphfind input", "Enter"), page.wait_for_selector(".graph-panel .graph-dl"), page.wait_for_timeout(900)))),
        ("scan-graph-large", f"/scaninfo?id={scan_id}#graph", graph(large)),
        ("scan-graph-empty", f"/scaninfo?id={small_id}#graph", lambda page: (wait(page, ".graph-empty .state"), page.wait_for_timeout(300))),
        ("scan-settings", f"/scaninfo?id={scan_id}#settings", settings_shown(False)),
        # the whole stored configuration (about 700 options, secrets masked), opened at its longest description
        ("scan-settings-all", f"/scaninfo?id={scan_id}#settings", settings_shown(True)),
        ("scan-log", *scan("log", "#scanlogs-content table tbody tr")),
        ("scan-log-errors", f"/scaninfo?id={scan_id}#log", lambda page: (wait(page, "#scanlogs-content table tbody tr"), page.click("#logtypes button:has-text('Errors')"), page.wait_for_timeout(300))),
        ("scan-export-menu", f"/scaninfo?id={scan_id}#browse", lambda page: (wait(page, "#scansummary-content table"), page.click("#btn-export"), page.wait_for_timeout(300))),
        ("scan-running", f"/scaninfo?id={small_id}", lambda page: (wait(page, "#vbarsummary"), page.wait_for_timeout(500))),
    ]
    if created_id:
        # Stop is offered from the moment a scan exists
        out.append(("scan-created", f"/scaninfo?id={created_id}", lambda page: (wait(page, "#vbarsummary"), page.wait_for_timeout(500))))
    if real_id:
        out += [
            ("scan-graph-real", f"/scaninfo?id={real_id}#graph", graph()),
            ("scan-graph-real-detail", f"/scaninfo?id={real_id}#graph/ROOT", graph(lambda page: page.wait_for_selector(".graph-panel .graph-dl"))),
        ]
    out += [
        ("settings", "/opts", lambda page: page.wait_for_timeout(600)),
        ("settings-module", "/opts#sfp_shodan", lambda page: (page.wait_for_timeout(600), page.click("#optsect_sfp_shodan details summary") if page.locator("#optsect_sfp_shodan details summary").count() else None, page.wait_for_timeout(300))),
        # a description with a long URL in it wraps instead of widening the page
        ("settings-long-description", "/opts#sfp_digitaloceanspace", lambda page: page.wait_for_timeout(600)),
        ("settings-filter", "/opts", lambda page: (page.click("#btn-sections") if page.locator("#btn-sections").is_visible() else None, page.fill("#modfilter", "dns"), page.click("#optrail [data-show=keys]"), page.wait_for_timeout(300))),
        ("settings-optional-keys", "/opts#sfp_github", lambda page: (page.click("#btn-sections") if page.locator("#btn-sections").is_visible() else None, page.click("#optrail [data-show=optional-keys]"), page.wait_for_timeout(300))),
        ("settings-reset", "/opts", lambda page: (page.click("#btn-reset-settings"), page.wait_for_timeout(300))),
        # secrets are password fields that say "Set" or "Not set", never the value
        ("settings-secrets", "/opts#sfp_searxng", lambda page: page.wait_for_timeout(600)),
        ("settings-secret-cleared", "/opts#sfp_searxng", lambda page: (page.wait_for_timeout(600), page.click("#optsect_sfp_searxng button[data-clear]") if page.locator("#optsect_sfp_searxng button[data-clear]").count() else None, page.wait_for_timeout(300))),
        ("settings-saved", "/opts?updated=1#sfp_dnsresolve", lambda page: page.wait_for_timeout(700)),
        ("about", "/", lambda page: (wait(page, "#scanlist tbody tr"), page.click("button.about"), page.wait_for_timeout(300))),
        ("error-404", "/doesnotexist", lambda page: page.wait_for_timeout(300)),
        ("error-scan", "/scaninfo?id=doesnotexist", lambda page: page.wait_for_timeout(300)),
    ]
    return out


def find_scans(base):
    with urllib.request.urlopen(f"{base}/scanlist") as response:
        rows = json.load(response)
    big = next((r[0] for r in rows if str(r[1]).startswith("Synthetic")), rows[0][0] if rows else None)
    running = next((r[0] for r in rows if r[6] == "RUNNING"), big)
    # a real scan, if one was run (sf.py -s ...): the finished or aborted one with the most elements
    seeded = ("Synthetic", "Running:", "Failed:", "<img", "e2e")
    real = [r for r in rows if not str(r[1]).startswith(seeded) and r[6] in ("FINISHED", "ABORTED") and int(r[7] or 0) > 1]
    real.sort(key=lambda r: -int(r[7] or 0))
    created = next((r[0] for r in rows if r[6] == "CREATED"), None)
    return big, running, (real[0][0] if real else None), created


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="http://127.0.0.1:5101")
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", help="regular expression of state names to run")
    parser.add_argument("--widths", default="1440,390")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    scan_id, small_id, real_id, created_id = find_scans(args.base)
    widths = [int(w) for w in args.widths.split(",")]
    report = {}
    problems = 0
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for name, path, action in states(args.base, scan_id, small_id, real_id, created_id):
            if args.only and not re.search(args.only, name):
                continue
            for width in widths:
                context = browser.new_context(viewport={"width": width, "height": 900 if width > 500 else 844}, device_scale_factor=1)
                page = context.new_page()
                errors = []
                expected_404 = name.startswith("error-404")
                page.on("console", lambda msg, errors=errors, e404=expected_404: errors.append(f"console.{msg.type}: {msg.text}") if msg.type in ("error", "warning") and not (e404 and "404" in msg.text) else None)
                page.on("pageerror", lambda exc, errors=errors: errors.append(f"pageerror: {exc}"))
                page.on("requestfailed", lambda req, errors=errors: errors.append(f"requestfailed: {req.url} {req.failure}") if "exportframe" not in req.url else None)
                page.on("dialog", lambda dialog, errors=errors: (errors.append(f"native dialog: {dialog.message}"), dialog.dismiss()))
                try:
                    page.goto(args.base + path, wait_until="networkidle")
                    action(page)
                except Exception as exc:  # keep going, but report it
                    errors.append(f"state setup failed: {exc}")
                audit = page.evaluate(AUDIT_JS)
                shot = out / f"{name}-{width}.png"
                page.screenshot(path=str(shot), full_page=width > 500 or name.startswith(("newscan", "settings", "error")))
                bad = errors or audit["blueCount"] or audit["autoAccent"] or audit["overflow"] > 0 or audit["injected"]
                problems += 1 if bad else 0
                report[f"{name}-{width}"] = {"errors": errors, **audit}
                flag = "CHECK" if bad else "ok"
                print(f"{flag:5} {name}-{width} overflow={audit['overflow']} blue={audit['blueCount']} auto-accent={len(audit['autoAccent'])} injected={audit['injected']} errors={len(errors)}")
                for line in errors[:5]:
                    print("      ", line[:300])
                for item in audit["blue"][:3]:
                    print("       blue:", item)
                context.close()
        browser.close()
    (out / "report.json").write_text(json.dumps(report, indent=1))
    print(f"{problems} states need a look; report in {out / 'report.json'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
