#!/usr/bin/env python3
"""End-to-end flows through the web UI with Playwright, mirroring scan.robot.

Start SpiderFoot on a private port and data directory first (see docs/ui.md):

    python test/acceptance/flows.py --base http://127.0.0.1:5101

It runs a real one-module scan (sfp_countryname, no network) through the new
scan form, opens every scan tab, marks and unmarks a false positive, searches,
clones, exports, saves a setting and restores it, then deletes the scan it
made. Exits 1 on the first failure.
"""
import argparse
import re
import sys

from playwright.sync_api import expect, sync_playwright


def run(base):
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.on("console", lambda msg: errors.append(f"console: {msg.text}") if msg.type == "error" else None)
        page.on("dialog", lambda dialog: (errors.append(f"native dialog: {dialog.message}"), dialog.dismiss()))

        def step(name):
            print(f"- {name}")

        step("navigation")
        page.goto(base + "/")
        page.click("#nav-link-newscan")
        expect(page.locator("#scantarget")).to_be_visible()
        for tab in ("usetab", "typetab", "moduletab"):
            expect(page.locator(f"#{tab}")).to_be_visible()
        page.click("#nav-link-scans")
        expect(page.locator("#scanlist")).to_be_visible()
        for button in ("btn-rerun", "btn-stop", "btn-refresh", "btn-export", "btn-delete"):
            expect(page.locator(f"#{button}")).to_be_visible()
        page.click("#nav-link-settings")
        for element in ("savesettingsform", "btn-save-changes", "btn-import-config", "btn-opt-export", "btn-reset-settings"):
            expect(page.locator(f"#{element}")).to_be_visible()

        step("new scan form rejects an unknown target")
        page.goto(base + "/newscan")
        page.fill("#scantarget", "not a target")
        page.wait_for_timeout(600)
        expect(page.locator("#targettype")).to_contain_text("Not a target")
        page.click("#btn-run-scan")
        page.wait_for_timeout(300)
        assert "/newscan" in page.url
        page.fill("#scantarget", "")
        page.click("#btn-run-scan")
        expect(page.locator("#formerror")).to_contain_text("Enter a target")

        step("module scan through the form")
        page.fill("#scanname", "e2e countryname")
        page.fill("#scantarget", "spiderfoot.net")
        expect(page.locator("#targettype")).to_contain_text("Internet name")
        page.click("#moduletab")
        page.click("#btn-deselect-all")
        expect(page.locator("#selcount")).to_contain_text("0 of")
        page.click("#btn-run-scan")
        expect(page.locator("#formerror")).to_contain_text("Select at least one module")
        page.fill("#optfilter", "country")
        page.check("#module_sfp_countryname")
        page.click("#btn-run-scan")
        page.wait_for_url(re.compile(r"/scaninfo\?id="), timeout=60000)
        scan_id = re.search(r"id=([0-9A-F]+)", page.url).group(1)
        expect(page.locator("#scanstatusbadge")).to_contain_text("Finished", timeout=90000)

        step("scan tabs")
        page.click("#btn-status")
        expect(page.locator("#vbarsummary")).to_be_visible()
        page.click("#btn-browse")
        for element in ("btn-refresh", "btn-export", "searchvalue", "searchbutton"):
            expect(page.locator(f"#{element}")).to_be_visible()
        page.click("#btn-correlations")
        expect(page.locator("#scansummary-content")).to_be_visible()
        page.click("#btn-graph")
        expect(page.locator("#graph-container, #graph-tab .state").first).to_be_visible()
        page.click("#btn-info")
        expect(page.locator("#mainbody")).to_contain_text("Meta information")
        expect(page.locator("#mainbody")).to_contain_text("Global settings")
        expect(page.locator("#mainbody")).to_contain_text("sfp_countryname")
        page.click("#btn-log")
        expect(page.locator("#btn-download-logs")).to_be_visible()
        expect(page.locator("#scanlogs-content")).to_be_visible()

        step("clone keeps the module selection")
        page.goto(f"{base}/clonescan?id={scan_id}")
        expect(page.locator("#moduletab")).to_have_attribute("aria-selected", "true")
        expect(page.locator("#module_sfp_countryname")).to_be_checked()
        expect(page.locator("#module_sfp_dnsresolve")).not_to_be_checked()
        expect(page.locator("#scantarget")).to_have_value("spiderfoot.net")

        step("false positives on the synthetic scan")
        rows = page.request.get(f"{base}/scanlist").json()
        synthetic = next(r[0] for r in rows if str(r[1]).startswith("Synthetic"))
        page.goto(f"{base}/scaninfo?id={synthetic}#browse/SIMILARDOMAIN")
        page.wait_for_selector("#scansummary-content tbody tr")
        row = page.locator("#scansummary-content tbody tr").filter(has_not=page.locator(".fp-mark")).first
        value = row.locator("td.primary .value").inner_text()
        row.locator("input[type=checkbox]").check()
        page.click("#btn-setfp")
        page.click("[data-fp='1']")
        expect(page.locator(".toast").last).to_contain_text("false positive")
        marked = page.locator("#scansummary-content tbody tr").filter(has_text=value)
        expect(marked.locator(".fp-mark")).to_be_visible()
        marked.locator("input[type=checkbox]").check()
        page.click("#btn-setfp")
        page.click("[data-fp='0']")
        expect(page.locator(".toast").last).to_contain_text("Unmarked")
        expect(page.locator("#scansummary-content tbody tr").filter(has_text=value).locator(".fp-mark")).to_have_count(0)

        step("search")
        page.goto(f"{base}/scaninfo?id={synthetic}#browse")
        page.wait_for_selector("#scansummary-content table")
        page.fill("#searchvalue", "*script*")
        page.press("#searchvalue", "Enter")
        expect(page.locator(".crumbs")).to_contain_text("result")
        assert page.locator("#scansummary-content tbody tr").count() > 0
        assert page.evaluate("() => document.querySelectorAll('img[onerror], [onerror]').length") == 0

        step("export goes through the download frame")
        with page.expect_response(lambda r: "scansearchresultexport" in r.url) as info:
            page.click("#btn-export")
            page.click("#exportmenu button:has-text('CSV')")
        response = info.value
        assert response.status == 200 and "attachment" in response.headers.get("content-disposition", ""), response.headers

        step("settings save and restore")
        page.goto(f"{base}/opts")
        before = page.input_value("[data-opt='_fetchtimeout']")
        page.fill("[data-opt='_fetchtimeout']", "7")
        expect(page.locator("#dirty")).to_contain_text("1 unsaved change")
        page.click("#btn-save-changes")
        page.wait_for_url(re.compile(r"updated=1"))
        expect(page.locator(".toast").last).to_contain_text("Settings saved")
        assert page.input_value("[data-opt='_fetchtimeout']") == "7"
        page.fill("[data-opt='_fetchtimeout']", before)
        page.click("#btn-save-changes")
        page.wait_for_url(re.compile(r"updated=1"))
        assert page.input_value("[data-opt='_fetchtimeout']") == before

        step("delete the scan made here")
        page.goto(base + "/")
        page.wait_for_selector("#scanlist tbody tr")
        page.locator("#scanlist tbody tr").filter(has_text="e2e countryname").first.locator("input[type=checkbox]").check()
        page.click("#btn-delete")
        dialog = page.locator("dialog[open]")
        expect(dialog).to_contain_text("Delete this scan?")
        dialog.locator("button[value=ok]").click()
        expect(page.locator(".toast").last).to_contain_text("Deleted")
        expect(page.locator("#scanlist tbody tr").filter(has_text="e2e countryname")).to_have_count(0)

        browser.close()
    real = [e for e in errors if "404" not in e]
    if real:
        print("errors:", *real, sep="\n  ")
        return 1
    print("all flows passed")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="http://127.0.0.1:5101")
    sys.exit(run(parser.parse_args().base))
