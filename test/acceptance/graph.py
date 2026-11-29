#!/usr/bin/env python3
"""The scan graph in a real browser: every control, hostile values, phones, frame rate.

Needs Playwright with Chromium and a server on a private port and data directory
seeded by test/acceptance/seed.py (see docs/ui.md):

    python test/acceptance/graph.py --base http://127.0.0.1:5101 [--out DIR]

It drives the graph of the seeded synthetic scan (about 3,000 events, hostile
values) at 1440 px and, with touch, at 390 px: zoom, labels, hulls, freeze,
fit, find with match stepping, the detail panel (copy, show more, neighbours),
expand, shortest path by shift-click and by the Path action, type and relation
filters, depth and node selects, PNG and SVG export, pivot to Browse, a deep
link to a node, reduced motion, and the frame rate of the 3,000 node graph.
Exits 1 on the first failure, or when the page logs an error.
"""
import argparse
import json
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

GRAPH = "#graph-container"


def find_scans(base):
    with urllib.request.urlopen(f"{base}/scanlist") as response:
        rows = json.load(response)
    big = next((r[0] for r in rows if str(r[1]).startswith("Synthetic")), None)
    if not big:
        raise SystemExit("no synthetic scan: run test/acceptance/seed.py first")
    return big


def api(page, expression):
    return page.evaluate(f"() => {{ const g = document.querySelector('{GRAPH}').sfGraph; return {expression}; }}")


def wait_graph(page, minimum=2):
    page.wait_for_selector(f"{GRAPH} canvas", timeout=20000)
    page.wait_for_function(f"() => {{ const g = document.querySelector('{GRAPH}') && document.querySelector('{GRAPH}').sfGraph; return g && g.state.nodes.length >= {minimum}; }}", timeout=60000)
    page.wait_for_timeout(900)


def node_id(page, predicate):
    return api(page, f"(g.state.nodes.find((n) => {predicate}) || {{}}).id || null")


def click_node(page, ident, shift=False):
    # hold the layout and let a running zoom transition (380 ms) finish, so the
    # node is still where it was measured when the click lands
    api(page, "(g.simulation.stop(), true)")
    page.wait_for_timeout(450)
    point = api(page, f"g.screenOf({json.dumps(ident)})")
    assert point, f"node {ident} is not loaded"
    if shift:
        page.keyboard.down("Shift")
    page.mouse.click(point["x"], point["y"])
    if shift:
        page.keyboard.up("Shift")


def node_on_screen(page, predicate):
    """A node matching predicate that is drawn clear of the rail and the panel."""
    return page.evaluate(f"""() => {{
      const g = document.querySelector('{GRAPH}').sfGraph;
      const canvas = document.querySelector('.graph-canvas').getBoundingClientRect();
      const rail = document.querySelector('.graph-rail').getBoundingClientRect();
      const panel = document.querySelector('.graph-panel');
      const right = panel.hidden ? canvas.right : panel.getBoundingClientRect().left;
      const near = (id) => g.state.nodes.filter((n) => n.id !== id);
      const fits = (n) => {{ const p = g.screenOf(n.id); return p.x > rail.right + 20 && p.x < right - 20 && p.y > canvas.top + 20 && p.y < canvas.bottom - 20; }};
      const found = g.state.nodes.find((n) => ({predicate}) && fits(n));
      return found ? found.id : null;
    }}""")


def run(base, out):
    errors = []
    scan = find_scans(base)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base)
        page = context.new_page()
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.on("console", lambda msg: errors.append(f"console: {msg.text}") if msg.type in ("error", "warning") else None)

        def step(name):
            print(f"- {name}")
            if errors:
                raise AssertionError(errors)

        step("graph tab draws the scan around its target")
        page.goto(f"{base}/scaninfo?id={scan}#graph")
        wait_graph(page)
        assert api(page, "g.state.roots.has('ROOT') && !!g.state.byId.get('ROOT')"), "no root"
        expect(page.locator(".graph-stats")).to_contain_text("nodes,")
        # long type lists fold to 12 rows so that Relations stays in view
        fold = page.locator(".graph-rail .graph-fold")
        if fold.count():
            folded = page.locator(".graph-rail section").nth(0).locator(".graph-filter").count()
            assert folded == 12, folded
            fold.click()
            expect(fold).to_have_text("Show fewer")
        assert page.locator(".graph-rail .graph-filter").count() > 20
        assert page.locator("script:not([src])").count() == 0 and page.locator("[onerror]").count() == 0

        step("zoom by keys, fit")
        page.focus(".graph-canvas")
        before = api(page, "g.zoomLevel()")
        page.keyboard.press("+")
        page.wait_for_timeout(400)
        assert api(page, "g.zoomLevel()") > before
        page.keyboard.press("-")
        page.keyboard.press("-")
        page.wait_for_timeout(400)
        assert api(page, "g.zoomLevel()") < before
        page.click(".graph-tools button:has-text('Fit')")
        page.wait_for_timeout(500)

        step("labels, hulls, freeze and resume")
        for label in ("Labels", "Hulls"):
            button = page.locator(f".graph-tools button:has-text('{label}')")
            button.click()
            expect(button).to_have_attribute("aria-pressed", "false")
            button.click()
            expect(button).to_have_attribute("aria-pressed", "true")
        page.click(".graph-tools button:has-text('Freeze')")
        expect(page.locator(".graph-tools button[aria-label='Resume layout']")).to_have_text("Resume")
        assert api(page, "g.state.nodes.every((n) => n.fx === n.x)")
        page.click(".graph-tools button:has-text('Resume')")
        expect(page.locator(".graph-tools button[aria-label='Freeze layout']")).to_have_text("Freeze")

        step("find in graph steps through matches")
        page.fill("#graphfind input", "grafana")
        count = page.locator(".graph-matches").inner_text()
        assert count.startswith("1/"), count
        page.press("#graphfind input", "Enter")
        expect(page.locator(".graph-panel")).to_be_visible()
        expect(page.locator(".graph-panel h3")).to_contain_text("grafana")
        page.press("#graphfind input", "Enter")
        assert page.locator(".graph-matches").inner_text().startswith("2/")
        page.press("#graphfind input", "Shift+Enter")
        assert page.locator(".graph-matches").inner_text().startswith("1/")
        assert "#graph/" in page.url
        page.focus(".graph-canvas")
        page.keyboard.press("Escape")
        expect(page.locator(".graph-panel")).to_be_hidden()
        assert page.input_value("#graphfind input") == ""

        step("detail panel: the root, show more, copy, a neighbour")
        click_node(page, "ROOT")
        panel = page.locator(".graph-panel")
        expect(panel.locator(".graph-type")).to_contain_text("scan target")
        for label in ("First seen", "Last seen", "Module", "Event type"):
            expect(panel).to_contain_text(label)
        more = panel.locator(".graph-more").first
        before = panel.locator(".graph-nbr").count()
        more.click()
        assert panel.locator(".graph-nbr").count() > before
        panel.locator("button:has-text('Copy')").click()
        expect(panel.locator("button:has-text('Copied')")).to_be_visible()
        assert page.evaluate("navigator.clipboard.readText()") == api(page, "g.state.byId.get('ROOT').value")
        target = panel.locator(".graph-nbr").nth(3)
        name = target.locator(".ellipsis").inner_text()
        target.click()
        expect(panel.locator("h3")).to_contain_text(name[:20])

        step("expand adds the neighbours a smaller graph left out")
        page.select_option("#graphtools select >> nth=1", "400")
        wait_graph(page)
        loaded = api(page, "g.state.nodes.length")
        hub = node_id(page, "n.id !== 'ROOT' && n.degree > 3 && n.type === 'INTERNET_NAME'")
        click_node(page, hub)
        panel.locator("button:has-text('Expand')").click()
        expect(panel.locator(".graph-panel-status")).to_contain_text("Added")
        assert api(page, "g.state.nodes.length") > loaded

        step("double-click expands too")
        other = node_id(page, "n.type === 'IP_ADDRESS' && !g.state.expanded.has(n.id)")
        page.wait_for_timeout(900)
        loaded = api(page, "g.state.nodes.length")
        point = api(page, f"g.screenOf({json.dumps(other)})")
        page.mouse.dblclick(point["x"], point["y"])
        page.wait_for_function(f"() => document.querySelector('{GRAPH}').sfGraph.state.expanded.has({json.dumps(other)})")

        step("shortest path by shift-click and by the Path action")
        page.select_option("#graphtools select >> nth=1", "800")
        wait_graph(page)
        api(page, "(g.simulation.stop(), true)")
        a = node_on_screen(page, "n.type === 'IP_ADDRESS'")
        click_node(page, a)
        page.wait_for_timeout(600)
        b = node_on_screen(page, f"n.type === 'EMAILADDR' && n.id !== {json.dumps(a)}") or node_on_screen(page, f"n.type === 'INTERNET_NAME' && n.id !== {json.dumps(a)}")
        click_node(page, b, shift=True)
        expect(page.locator(".graph-stats")).to_contain_text("Path:")
        assert api(page, "g.state.path && g.state.path.links.size") >= 2
        page.focus(".graph-canvas")
        page.keyboard.press("Escape")
        expect(page.locator(".graph-stats")).not_to_contain_text("Path:")
        click_node(page, b)
        page.wait_for_timeout(600)
        panel.locator("button:has-text('Path')").click()
        expect(panel.locator(".graph-panel-status")).to_contain_text("Select another node")
        c = node_on_screen(page, f"n.type === 'IP_ADDRESS' && n.id !== {json.dumps(b)}")
        click_node(page, c)
        expect(page.locator(".graph-stats")).to_contain_text("Path:")

        step("type and relation filters")
        page.focus(".graph-canvas")
        page.keyboard.press("Escape")
        rail = page.locator(".graph-rail")
        rail.locator("section").nth(0).locator("button:has-text('None')").click()
        expect(page.locator(".graph-stats")).to_contain_text("0 nodes, 0 edges")
        rail.locator("section").nth(0).locator("button:has-text('All')").click()
        first = rail.locator("section").nth(0).locator(".graph-filter").first
        first.click()
        expect(first).to_have_attribute("aria-pressed", "false")
        first.click()
        relation = rail.locator("section").nth(1).locator(".graph-filter").first
        edges = api(page, "g.state.links.length")
        relation.click()
        expect(relation).to_have_attribute("aria-pressed", "false")
        assert f"{edges:,} edges" not in page.locator(".graph-stats").inner_text()
        relation.click()

        step("depth select reloads nearer the root")
        page.select_option("#graphtools select >> nth=0", "1")
        wait_graph(page)
        assert api(page, "g.state.nodes.every((n) => n.depth <= 1)")
        page.select_option("#graphtools select >> nth=0", "3")
        wait_graph(page)

        step("PNG and SVG export")
        for label, suffix in (("PNG", ".png"), ("SVG", ".svg")):
            page.click("#btn-export")
            with page.expect_download() as info:
                page.click(f"#exportmenu button:has-text('{label}')")
            download = info.value
            assert download.suggested_filename == f"spiderfoot-{scan}-graph{suffix}", download.suggested_filename
            if out:
                download.save_as(str(Path(out) / f"export{suffix}"))
            if suffix == ".svg":
                text = Path(download.path()).read_text()
                # scan values are text in the drawing, never elements
                assert "<script" not in text and "<img" not in text, "markup from scan data in the SVG"

        step("pivot opens Browse on the value")
        page.fill("#graphfind input", "nginx")
        page.press("#graphfind input", "Enter")
        page.locator(".graph-panel button:has-text('Pivot')").click()
        page.wait_for_selector("#scansummary-content .crumbs .here")
        assert "#browse" in page.url
        expect(page.locator("#scansummary-content .crumbs")).to_contain_text("nginx")
        expect(page.locator("#scansummary-content table tbody tr").first).to_be_visible()

        step("a deep link selects its node, framed with its neighbours, labels apart")
        page.mouse.move(2, 2)
        page.goto(f"{base}/scaninfo?id={scan}#graph/ROOT")
        wait_graph(page)
        expect(page.locator(".graph-panel .graph-type")).to_contain_text("scan target", timeout=10000)
        page.wait_for_timeout(600)
        assert api(page, "g.zoomLevel()") <= 1.5 + 1e-6, api(page, "g.zoomLevel()")
        boxes = api(page, "g.labelBoxes()")
        clashes = [(a, b) for i, a in enumerate(boxes) for b in boxes[i + 1:]
                   if a["x"] < b["x2"] and a["x2"] > b["x"] and a["y"] < b["y2"] and a["y2"] > b["y"]]
        assert len(clashes) <= 1, clashes[:3]

        step("pictograms stay small when zoomed in")
        page.focus(".graph-canvas")
        for _ in range(6):
            page.keyboard.press("+")
            page.wait_for_timeout(200)
        page.wait_for_timeout(400)
        assert api(page, "g.zoomLevel()") > 4
        assert api(page, "g.markRadius('ROOT')") < 17, api(page, "g.markRadius('ROOT')")

        step("reduced motion: laid out once, then still")
        reduced = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
        still = reduced.new_page()
        still.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        still.goto(f"{base}/scaninfo?id={scan}#graph")
        wait_graph(still)
        frames = api(still, "g.frames()")
        still.wait_for_timeout(1500)
        assert api(still, "g.frames()") == frames, "the graph kept animating under reduced motion"
        reduced.close()

        step("390 px with touch: filters, tap, bottom sheet")
        phone = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
        mobile = phone.new_page()
        mobile.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        mobile.goto(f"{base}/scaninfo?id={scan}#graph")
        wait_graph(mobile)
        expect(mobile.locator(".graph-rail")).to_be_hidden()
        assert mobile.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0
        mobile.click(".graph-filter-btn")
        expect(mobile.locator(".graph-rail")).to_be_visible()
        expect(mobile.locator("#graphtools select").first).to_be_visible()
        mobile.click(".graph-filter-btn")
        api(mobile, "(g.simulation.stop(), true)")
        point = api(mobile, "g.screenOf('ROOT')")
        mobile.touchscreen.tap(point["x"], point["y"])
        expect(mobile.locator(".graph-panel")).to_be_visible()
        box = mobile.locator(".graph-panel").bounding_box()
        assert box["width"] >= 380 and box["y"] > 300, box
        if out:
            mobile.screenshot(path=str(Path(out) / "graph-touch-390.png"))
        phone.close()

        step("frame rate with 3,000 nodes")
        page.goto(f"{base}/scaninfo?id={scan}#graph")
        wait_graph(page)
        page.select_option("#graphtools select >> nth=1", "3000")
        wait_graph(page, 1500)
        rate = page.evaluate(f"""async () => {{
          const g = document.querySelector('{GRAPH}').sfGraph;
          const gaps = []; let last = performance.now();
          g.simulation.alpha(0.6).restart();
          await new Promise((resolve) => {{
            const end = performance.now() + 3000;
            const tick = (now) => {{ gaps.push(now - last); last = now; now < end ? requestAnimationFrame(tick) : resolve(); }};
            requestAnimationFrame(tick);
          }});
          g.simulation.stop();
          const canvas = document.querySelector('.graph-canvas');
          const f0 = g.frames(); const t0 = performance.now();
          await new Promise((resolve) => {{
            let n = 0;
            const wheel = () => {{ canvas.dispatchEvent(new WheelEvent('wheel', {{ deltaY: n % 2 ? 2 : -2, clientX: 800, clientY: 500, bubbles: true }})); ++n < 90 ? requestAnimationFrame(wheel) : resolve(); }};
            requestAnimationFrame(wheel);
          }});
          gaps.sort((a, b) => a - b);
          return {{ nodes: g.state.nodes.length, layoutMedianMs: gaps[Math.floor(gaps.length / 2)], layoutP90Ms: gaps[Math.floor(gaps.length * 0.9)],
                    zoomFps: (g.frames() - f0) / ((performance.now() - t0) / 1000) }};
        }}""")
        print("  ", rate)
        assert rate["nodes"] > 1500 and rate["zoomFps"] > 30, rate
        if out:
            page.screenshot(path=str(Path(out) / "graph-3000-1440.png"))

        browser.close()
    if errors:
        print("errors:", *errors, sep="\n  ")
        return 1
    print("all graph flows passed")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="http://127.0.0.1:5101")
    parser.add_argument("--out", help="directory for the exports and a few screenshots")
    args = parser.parse_args()
    sys.exit(run(args.base, args.out))
