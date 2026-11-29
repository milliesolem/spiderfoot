// Scan view: summary, correlations, browse (with drill-down, search, false
// positives and visualisations), graph, scan settings and log. One view at a
// time in #mainbody; the hash keeps the place (#browse/IP_ADDRESS/unique).
(function () {
  "use strict";

  const root = document.getElementById("scanview");
  if (!root) return;
  const { h, $, $$ } = sf;
  const id = root.dataset.id;
  const main = $("#mainbody");
  const badge = $("#scanstatusbadge");
  const times = $("#scantimes");
  const tabs = $$(".scan-tabs [role=tab]");
  const exportMenu = $("#exportmenu");
  const searchInput = $("#searchvalue");
  const formatSelect = $("#formatselect");
  const BAR = {
    search: $("#searchgroup"),
    format: $("#customtabview"),
    risk: $("#corrfilter"),
    graphfind: $("#graphfind"),
    graphtools: $("#graphtools"),
    logs: $("#logview"),
    fp: $("#modifyactions"),
    dl: $("#btn-download-logs"),
    exp: $("#exportwrap"),
  };
  const FORMATS = ["full", "unique", "viz-dendro", "viz-bubble-data", "viz-bubble-source"];
  const state = { view: "browse", type: null, format: "full", hideFp: false, query: null, risk: "ALL", logType: "ALL", graphNode: null };
  let status = root.dataset.status;
  let token = 0;
  let typeNames = new Map();
  let rowsTable = null;
  let poll = null;
  let graph = null;

  // ------------------------------------------------------------ helpers

  const typeLabel = (type) => sf.sentence(typeNames.get(type) || type || "");
  const remember = (summary) => {
    for (const row of summary || []) typeNames.set(row[0], row[1]);
  };
  const notYet = (value) => !value || String(value).startsWith("1970") || value === "Not yet";
  const fmtTime = (value) => (notYet(value) ? "Not yet" : value);
  const parse = (value) => (notYet(value) ? null : new Date(String(value).replace(" ", "T")));

  function duration(from, to) {
    const start = parse(from);
    const end = parse(to) || (sf.isRunning(status) ? new Date() : null);
    if (!start || !end) return "";
    const minutes = Math.max(0, Math.round((end - start) / 60000));
    if (minutes < 1) return "under a minute";
    const hours = Math.floor(minutes / 60);
    const days = Math.floor(hours / 24);
    if (days) return `${days}d ${hours % 24}h`;
    return hours ? `${hours}h ${minutes % 60}m` : `${minutes}m`;
  }

  function loading(text) {
    sf.fill(main, h("div", { class: "loading", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), text || "Loading"));
  }

  function failure(error, retry) {
    sf.fill(
      main,
      h(
        "div",
        { class: "state", role: "alert" },
        h("strong", { text: "This view could not load" }),
        h("p", { text: sf.truncate(error && error.message ? error.message : error, 300) }),
        retry ? h("button", { type: "button", class: "btn", text: "Try again", onclick: retry }) : null,
      ),
    );
  }

  const empty = (title, body) => h("div", { class: "state" }, h("strong", { text: title }), body ? h("p", { text: body }) : null);

  // Shows the named groups of the tool bar. A view that would leave only the
  // refresh button in it gets no tool bar at all.
  function showBar(...keys) {
    for (const [key, node] of Object.entries(BAR)) node.hidden = !keys.includes(key);
    $("#formatpick").hidden = !keys.includes("format");
    $("#scanbar").hidden = !keys.length;
  }

  function setExports(items) {
    sf.fill(
      exportMenu,
      items.map((item) =>
        item === "-"
          ? h("hr")
          : h("button", { type: "button", role: "menuitem", onclick: item.run }, item.label, item.hint ? h("span", { class: "hint", text: item.hint }) : null),
      ),
    );
  }
  const exportAll = [
    { label: "CSV", hint: "all events", run: () => sf.download("/scaneventresultexport", { id, type: "ALL" }) },
    { label: "Excel", hint: "all events", run: () => sf.download("/scaneventresultexport", { id, type: "ALL", filetype: "excel" }) },
    { label: "JSON", hint: "all events", run: () => sf.download("/scanexportjsonmulti", { ids: id }) },
  ];

  function crumbs(parts, meta, tools) {
    const items = [];
    parts.forEach((part, index) => {
      if (index) items.push(h("span", { class: "sepr", "aria-hidden": "true", text: "/" }));
      items.push(part.go ? h("button", { type: "button", class: "link-btn", text: part.label, onclick: part.go }) : h("span", { class: "here", text: part.label }));
    });
    return h("nav", { class: "crumbs", "aria-label": "Location" }, items, meta ? h("span", { class: "meta", text: meta }) : null, tools ? h("div", { class: "tools" }, tools) : null);
  }

  function setStatus(next) {
    if (!next) return;
    status = next;
    root.dataset.status = next;
    badge.dataset.status = next;
    const [label, kind] = sf.statusInfo(next);
    badge.dataset.state = kind;
    sf.fill(badge, kind === "running" ? h("span", { class: "spinner", "aria-hidden": "true" }) : null, label);
    // Stop wherever the server stops a scan (from CREATED until it ends), but
    // not on one already stopping
    $("#btn-stop-scan").hidden = !sf.canStop(next);
    $("#btn-rerun-scan").hidden = kind === "running";
  }

  // ------------------------------------------------------------ routing

  function writeHash() {
    let hash = state.view;
    if (state.view === "browse" && state.type) hash += `/${encodeURIComponent(state.type)}${state.format !== "full" ? `/${state.format}` : ""}`;
    if (state.view === "graph" && state.graphNode) hash += `/${encodeURIComponent(state.graphNode)}`;
    if (location.hash.slice(1) !== hash) history.replaceState(null, "", `#${hash}`);
  }

  function readHash() {
    const [view, type, format] = location.hash.slice(1).split("/");
    const known = tabs.some((tab) => tab.dataset.view === view);
    return {
      view: known ? view : null,
      type: type ? decodeURIComponent(type) : null,
      format: FORMATS.includes(format) ? format : "full",
    };
  }

  function go(view, opts) {
    const options = opts || {};
    state.view = view;
    if (view === "browse") {
      state.type = options.type !== undefined ? options.type : null;
      state.format = options.format || "full";
      state.query = options.query || null;
      if (options.hideFp !== undefined) state.hideFp = options.hideFp;
    } else {
      state.query = null;
    }
    state.graphNode = view === "graph" ? options.node || null : null;
    if (options.logType) state.logType = options.logType;
    writeHash();
    render();
  }

  function render(quiet) {
    token += 1;
    const mine = token;
    rowsTable = null;
    sf.closeMenus();
    if (window.sfViz) sfViz.hideTip();
    if (graph) {
      graph.destroy();
      graph = null;
    }
    for (const tab of tabs) {
      const on = tab.dataset.view === state.view;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      tab.classList.toggle("active", on);
      if (on) sf.revealTab(tab);
    }
    if (!quiet) loading();
    const views = { summary: viewSummary, correlations: viewCorrelations, browse: viewBrowse, graph: viewGraph, settings: viewSettings, log: viewLog };
    const run = views[state.view] || viewBrowse;
    Promise.resolve()
      .then(() => run(mine))
      .catch((error) => {
        if (mine === token) failure(error, () => render());
      });
  }
  window.refresh = () => render();

  // ------------------------------------------------------------ summary

  async function viewSummary(mine) {
    showBar("exp");
    setExports(exportAll);
    const [scan, summary, errors] = await Promise.all([
      sf.get("/scanstatus", { id }),
      sf.get("/scansummary", { id, by: "type" }),
      sf.get("/scanerrors", { id }),
    ]);
    if (mine !== token) return;
    remember(summary);
    if (scan && scan.length) setStatus(scan[5]);
    const total = summary.reduce((sum, row) => sum + Number(row[3] || 0), 0);
    const unique = summary.reduce((sum, row) => sum + Number(row[4] || 0), 0);
    const risks = (scan && scan[6]) || {};
    const corrCount = sf.RISKS.reduce((sum, risk) => sum + Number(risks[risk] || 0), 0);
    const fact = (label, value) => [h("dt", { text: label }), h("dd", {}, value)];
    const facts = h(
      "dl",
      { class: "facts" },
      fact("Finished", fmtTime(scan[4])),
      fact("Elements", unique === total ? sf.num(total) : `${sf.num(total)} total, ${sf.num(unique)} unique`),
      fact("Data types", sf.num(summary.length)),
      fact(
        "Correlations",
        corrCount ? h("button", { type: "button", class: "link-btn", onclick: () => go("correlations") }, sf.risks(risks)) : "None",
      ),
      fact(
        "Errors",
        errors.length ? h("button", { type: "button", class: "link-btn", text: sf.plural(errors.length, "error"), onclick: () => go("log", { logType: "ERROR" }) }) : "None",
      ),
    );

    const bars = h("div", { id: "vbarsummary" });
    if (!summary.length) {
      bars.append(empty("No data yet", sf.isRunning(status) ? "Results appear here as the modules find them." : "This scan found nothing."));
    } else {
      const max = Math.max(...summary.map((row) => Number(row[4]) || 0), 1);
      const sorted = summary.slice().sort((a, b) => b[4] - a[4] || b[3] - a[3]);
      bars.append(
        h("div", { class: "bars-head", "aria-hidden": "true" }, h("span", { text: "Type" }), h("span"), h("span", { text: "Unique" }), h("span", { text: "Total" })),
        h(
          "ul",
          { class: "bars" },
          sorted.map((row) =>
            h(
              "li",
              {},
              h(
                "button",
                { type: "button", title: `Browse ${typeLabel(row[0])}`, onclick: () => go("browse", { type: row[0] }) },
                h("span", { class: "label", text: typeLabel(row[0]) }),
                h("span", { class: "track", "aria-hidden": "true" }, h("span", { class: "bar-fill", style: `width:${Math.max(1, (100 * row[4]) / max).toFixed(1)}%` })),
                h("span", { class: "n u", text: sf.num(row[4]) }),
                h("span", { class: "n", text: sf.num(row[3]) }),
              ),
            ),
          ),
        ),
      );
    }
    sf.fill(
      main,
      h(
        "div",
        { id: "scansummary-content", class: "summary" },
        facts,
        h("section", { "aria-labelledby": "types-title" }, h("div", { class: "section-title" }, h("h2", { id: "types-title", class: "section-label", text: "Data types by unique elements" })), bars),
      ),
    );
  }

  // ------------------------------------------------------------ correlations

  async function viewCorrelations(mine) {
    showBar("risk", "exp");
    setExports([
      { label: "CSV", hint: "correlations", run: () => sf.download("/scancorrelationsexport", { id, filetype: "csv" }) },
      { label: "Excel", hint: "correlations", run: () => sf.download("/scancorrelationsexport", { id, filetype: "xlsx" }) },
      "-",
      ...exportAll,
    ]);
    const [data] = await Promise.all([sf.get("/scancorrelations", { id }), ensureTypes()]);
    if (mine !== token) return;
    // [id, title, rule id, risk, rule name, rule description, rule logic, events]
    const order = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
    const counts = { ALL: data.length };
    for (const row of data) counts[row[3]] = (counts[row[3]] || 0) + 1;
    const riskBar = BAR.risk;
    sf.fill(
      riskBar,
      ["ALL", ...sf.RISKS].map((risk) =>
        h(
          "button",
          {
            type: "button",
            "aria-pressed": String(state.risk === risk),
            onclick() {
              state.risk = risk;
              render(true);
            },
          },
          risk === "ALL" ? "All" : sf.riskLabel(risk),
          h("span", { class: "n", text: sf.num(counts[risk] || 0) }),
        ),
      ),
    );
    const rows = data.filter((row) => state.risk === "ALL" || row[3] === state.risk);
    const table = sf.table({
      cls: "corr-table",
      sort: { key: "risk", dir: "asc" },
      columns: [
        { key: "risk", label: "Risk", sort: (row) => order[row[3]] ?? 9, tdClass: "risk-cell", render: (row) => sf.risk(row[3]) },
        {
          key: "title",
          label: "Correlation",
          sort: (row) => row[1],
          tdClass: "primary wide",
          render: (row) => [
            h("span", { class: "chev", "aria-hidden": "true" }, sf.icon("right")),
            h("span", { class: "title break", dir: "auto" }, sf.richText(row[1])),
            h("span", { class: "sub", text: row[4] }),
          ],
        },
        { key: "events", label: "Elements", num: true, sort: (row) => Number(row[7]) || 0, stackLabel: "Elements", render: (row) => sf.num(row[7]) },
      ],
      rowClass: () => "corr-row",
      onRow(tr, row) {
        tr.tabIndex = 0;
        tr.setAttribute("aria-expanded", "false");
        const toggle = () => toggleCorrelation(tr, row);
        tr.addEventListener("click", (event) => {
          if (!event.target.closest("a, button")) toggle();
        });
        tr.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            toggle();
          }
        });
      },
      rows,
      empty: () =>
        data.length
          ? empty("No correlations at this risk")
          : empty("No correlations", sf.isRunning(status) ? "Correlation rules run when the scan finishes." : "No correlation rule matched this scan's data."),
    });
    sf.fill(main, h("div", { id: "scansummary-content", class: "pad-top" }, table.el));
  }

  async function toggleCorrelation(tr, row) {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains("corr-detail")) {
      next.remove();
      tr.classList.remove("is-open");
      tr.setAttribute("aria-expanded", "false");
      return;
    }
    tr.classList.add("is-open");
    tr.setAttribute("aria-expanded", "true");
    const cell = h("td", { colspan: 3 }, h("div", { class: "loading", role: "status" }, h("span", { class: "spinner" }), "Loading elements"));
    const detail = h("tr", { class: "corr-detail" }, cell);
    tr.after(detail);
    try {
      const data = await sf.get("/scaneventresults", { id, correlationId: row[0] });
      sf.fill(cell, row[5] ? h("p", { class: "rule", text: row[5] }) : null, eventTable(data.map(decodeEvent), { type: true, check: false }).el);
    } catch (error) {
      sf.fill(cell, h("p", { class: "rule", text: error.message }));
    }
  }

  // ------------------------------------------------------------ browse

  // scaneventresults: [when, data, source, module, conf, vis, risk, hash, fp, parent fp, type]
  const decodeEvent = (row) => ({
    when: row[0],
    data: sf.unescape(row[1]),
    source: sf.unescape(row[2]),
    module: row[3],
    hash: row[7],
    fp: String(row[8]) === "1",
    type: row[10],
  });
  // search: [when, data, source, module, conf, vis, risk, hash, descr, kind, type, fp, parent fp]
  const decodeSearch = (row) => ({
    when: row[0],
    data: sf.unescape(row[1]),
    source: sf.unescape(row[2]),
    module: row[3],
    hash: row[7],
    fp: String(row[11]) === "1",
    type: row[10],
    descr: row[8],
  });

  function eventTable(rows, opts) {
    const options = opts || {};
    const columns = [];
    if (options.type) {
      columns.push({ key: "type", label: "Type", sort: (row) => typeLabel(row.type), tdClass: "nowrap", render: (row) => sf.sentence(row.descr || typeNames.get(row.type) || row.type) });
    }
    columns.push(
      {
        key: "data",
        label: "Data element",
        sort: (row) => row.data,
        tdClass: "primary wide",
        render: (row) => [sf.value(row.data, { type: row.type }), row.fp ? h("span", { class: "fp-mark", text: "False positive" }) : null],
      },
      { key: "source", label: "Source data element", sort: (row) => row.source, tdClass: "wide", render: (row) => sf.value(row.source, { fold: 200 }) },
      { key: "module", label: "Module", sort: (row) => row.module, render: (row) => h("span", { class: "mono", text: row.module }) },
      { key: "when", label: "Identified", sort: (row) => row.when, tdClass: "nowrap", render: (row) => row.when },
    );
    return sf.table({
      cls: "events",
      columns,
      rows,
      pageSize: options.pageSize || 200,
      sort: options.sort || null,
      rowClass: (row) => (row.fp ? "is-fp" : null),
      check: options.check === false ? null : { id: (row) => row.hash, label: (row) => `Select ${sf.truncate(row.data, 60)}`, onChange: (ids) => { $("#btn-setfp").disabled = !ids.length; } },
      checkAllId: options.check === false ? null : "checkall",
      empty: options.empty,
    });
  }

  async function ensureTypes() {
    if (typeNames.size) return;
    remember(await sf.get("/scansummary", { id, by: "type" }));
  }

  function viewBrowse(mine) {
    if (state.query !== null) return viewSearch(mine);
    if (!state.type) return viewTypes(mine);
    return viewType(mine);
  }

  async function viewTypes(mine) {
    showBar("search", "exp");
    setExports(exportAll);
    searchInput.placeholder = "Search all data";
    const data = await sf.get("/scansummary", { id, by: "type" });
    if (mine !== token) return;
    remember(data);
    const total = data.reduce((sum, row) => sum + Number(row[3] || 0), 0);
    const table = sf.table({
      cls: "types",
      sort: { key: "label", dir: "asc" },
      columns: [
        {
          key: "label",
          label: "Type",
          sort: (row) => typeLabel(row[0]),
          tdClass: "primary wide",
          render: (row) => h("button", { type: "button", class: "linkish", text: typeLabel(row[0]), title: row[0], onclick: () => go("browse", { type: row[0] }) }),
        },
        { key: "unique", label: "Unique elements", num: true, sort: (row) => Number(row[4]) || 0, stackLabel: "Unique", render: (row) => sf.num(row[4]) },
        { key: "total", label: "Total elements", num: true, sort: (row) => Number(row[3]) || 0, stackLabel: "Total", render: (row) => sf.num(row[3]) },
        { key: "last", label: "Last element", sort: (row) => row[2], tdClass: "nowrap hide-sm", render: (row) => row[2] },
      ],
      rows: data,
      empty: () => empty("No data yet", sf.isRunning(status) ? "Results appear here as the modules find them." : "This scan found nothing."),
    });
    sf.fill(
      main,
      h(
        "div",
        { id: "scansummary-content" },
        crumbs([{ label: "All data types" }], data.length ? `${sf.plural(data.length, "type")}, ${sf.plural(total, "element")}` : null),
        table.el,
      ),
    );
  }

  function formatButtons() {
    for (const button of $$("button[data-format]", BAR.format)) button.setAttribute("aria-pressed", String(button.dataset.format === state.format));
    formatSelect.value = state.format;
  }

  async function viewType(mine) {
    const type = state.type;
    const full = state.format === "full";
    showBar("search", "format", "exp", ...(full ? ["fp"] : []));
    $("#btn-setfp").disabled = true;
    formatButtons();
    await ensureTypes();
    const label = typeLabel(type);
    searchInput.placeholder = `Search ${/^.[a-z]/.test(label) ? label.charAt(0).toLowerCase() + label.slice(1) : label}`;
    setExports([
      { label: "CSV", hint: label, run: () => sf.download("/scaneventresultexport", { id, type }) },
      { label: "Excel", hint: label, run: () => sf.download("/scaneventresultexport", { id, type, filetype: "excel" }) },
      "-",
      ...exportAll,
    ]);
    const base = [{ label: "All data types", go: () => go("browse") }, { label }];

    if (full) {
      const data = (await sf.get("/scaneventresults", { id, eventType: type })).map(decodeEvent);
      if (mine !== token) return;
      const fps = data.filter((row) => row.fp).length;
      const shown = state.hideFp ? data.filter((row) => !row.fp) : data;
      const tools = fps
        ? h(
            "div",
            { class: "toggles" },
            h("button", {
              type: "button",
              "aria-pressed": String(state.hideFp),
              text: `Hide ${sf.plural(fps, "false positive")}`,
              onclick() {
                state.hideFp = !state.hideFp;
                render(true);
              },
            }),
          )
        : null;
      rowsTable = eventTable(shown, {
        empty: () => empty("Nothing here", state.hideFp ? "Every element of this type is marked as a false positive." : "This type has no elements."),
      });
      sf.fill(main, h("div", { id: "scansummary-content" }, crumbs(base, sf.plural(data.length, "element"), tools), rowsTable.el));
      return;
    }

    if (state.format === "unique") {
      const data = await sf.get("/scaneventresultsunique", { id, eventType: type, filterfp: state.hideFp ? "1" : undefined });
      if (mine !== token) return;
      const rows = data.map((row) => ({ data: sf.unescape(row[0]), type: row[1], count: Number(row[2]) || 0 }));
      const table = sf.table({
        cls: "unique",
        sort: { key: "count", dir: "desc" },
        pageSize: 300,
        columns: [
          { key: "data", label: "Unique data element", sort: (row) => row.data, tdClass: "primary wide", render: (row) => sf.value(row.data, { type: row.type }) },
          { key: "count", label: "Occurrences", num: true, sort: (row) => row.count, stackLabel: "Occurrences", render: (row) => sf.num(row.count) },
        ],
        rows,
        empty: () => empty("Nothing here", "This type has no elements."),
      });
      sf.fill(main, h("div", { id: "scansummary-content" }, crumbs(base, sf.plural(rows.length, "unique element")), table.el));
      return;
    }

    if (state.format === "viz-dendro") {
      const data = await sf.get("/scanelementtypediscovery", { id, eventType: type });
      if (mine !== token) return;
      const holder = h("div", { class: "viz" });
      sf.fill(main, h("div", { id: "scansummary-content" }, crumbs(base, "Discovery path from the target"), holder));
      await sfViz.dendrogram(holder, data);
      return;
    }

    const field = state.format === "viz-bubble-source" ? "source" : "data";
    const data = (await sf.get("/scaneventresults", { id, eventType: type })).map(decodeEvent);
    if (mine !== token) return;
    const holder = h("div", { class: "viz" });
    sf.fill(main, h("div", { id: "scansummary-content" }, crumbs(base, field === "source" ? "Source elements by occurrence" : "Elements by occurrence"), holder));
    await sfViz.bubbles(holder, data.map((row) => sf.plainText(row[field])));
  }

  async function viewSearch(mine) {
    showBar("search", "exp");
    const query = state.query;
    const type = state.type;
    searchInput.value = query;
    searchInput.dispatchEvent(new Event("change"));
    setExports([
      { label: "CSV", hint: "search results", run: () => sf.download("/scansearchresultexport", { id, eventType: type || undefined, value: query }) },
      { label: "Excel", hint: "search results", run: () => sf.download("/scansearchresultexport", { id, eventType: type || undefined, value: query, filetype: "excel" }) },
    ]);
    await ensureTypes();
    const data = (await sf.search(id, query, type)).map(decodeSearch);
    if (mine !== token) return;
    const parts = [{ label: "All data types", go: () => go("browse") }];
    if (type) parts.push({ label: typeLabel(type), go: () => go("browse", { type }) });
    parts.push({ label: `Search for “${sf.truncate(query, 60)}”` });
    const table = eventTable(data, {
      type: !type,
      check: false,
      empty: () => empty("No results", "Try a wildcard such as *example*, or a /regular expression/."),
    });
    sf.fill(main, h("div", { id: "scansummary-content" }, crumbs(parts, sf.plural(data.length, "result")), table.el));
  }

  function runSearch() {
    const query = searchInput.value.trim();
    if (!query) {
      if (state.query !== null) go("browse", { type: state.type });
      return;
    }
    go("browse", { type: state.type, query });
  }

  async function setFp(flag) {
    if (!rowsTable) return;
    const ids = rowsTable.selected();
    if (!ids.length) {
      sf.toast("Select at least one element first.");
      return;
    }
    try {
      const result = await sf.post("/resultsetfp", { id, fp: flag, resultids: JSON.stringify(ids) });
      if (result[0] === "SUCCESS") {
        sf.toast(flag === "1" ? `Marked ${sf.plural(ids.length, "element")} and their children as false positives.` : `Unmarked ${sf.plural(ids.length, "element")}.`);
        render(true);
        return;
      }
      sf.toast(result[1] || "The server refused the change.", { kind: "error", title: result[0] === "WARNING" ? "Not changed" : "Error" });
    } catch (error) {
      sf.toast(error.message, { kind: "error", title: "Not changed" });
    }
  }

  // ------------------------------------------------------------ graph
  // The Gaia II graph (spiderfoot.graph.js) on scangraph: the stage fills the
  // window below the tool bar, whose find box and tools the graph fills in.

  function sizeGraph() {
    const section = $("#graph-tab");
    if (!section) return;
    const top = section.getBoundingClientRect().top + scrollY;
    section.style.height = `${Math.max(innerWidth < 720 ? 420 : 480, Math.floor(innerHeight - top))}px`;
  }
  window.addEventListener("resize", sf.debounce(sizeGraph, 120));
  // the head and the tool bar change height as fonts load and as tools open
  const graphLayout = new ResizeObserver(() => state.view === "graph" && sizeGraph());
  for (const part of [$("#scanbar"), $(".scan-head"), $(".scan-tabs")]) if (part) graphLayout.observe(part);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => state.view === "graph" && sizeGraph());

  // Pivot: Browse, searching for the value. Long values search by their start;
  // values the search would read as a pattern are matched exactly.
  const REGEX_SPECIAL = /[.*+?^${}()|[\]\\/]/g;
  function pivotQuery(value) {
    const text = String(value ?? "");
    if (text.length > 1000) return `${text.slice(0, 200)}*`;
    if (text.includes("*") || (text.startsWith("/") && text.endsWith("/"))) return "/^" + text.replace(REGEX_SPECIAL, "\\$&") + "$/";
    return text;
  }

  async function viewGraph(mine) {
    showBar("graphfind", "graphtools", "exp");
    setExports([
      { label: "PNG", hint: "graph image", run: () => graph && graph.exportPng() },
      { label: "SVG", hint: "graph drawing", run: () => graph && graph.exportSvg() },
      "-",
      { label: "GEXF", hint: "for Gephi", run: () => sf.download("/scanviz", { id, gexf: "1" }) },
      "-",
      ...exportAll,
    ]);
    const stage = h("div", { id: "graph-container" });
    sf.fill(main, h("section", { id: "graph-tab", class: "graph-wrap", "data-graph": "d3", "aria-label": "Graph" }, stage));
    sizeGraph();
    const d3 = await sfViz.ready();
    if (mine !== token) return;
    graph = sfGraph.mount({
      d3,
      scanId: id,
      stage,
      find: BAR.graphfind,
      tools: BAR.graphtools,
      status: () => status,
      route: () => state.graphNode || "",
      onSelect(nodeId) {
        state.graphNode = nodeId;
        writeHash();
      },
      pivot(node) {
        go("browse", { type: node.root ? null : node.type, query: pivotQuery(node.value) });
      },
    });
  }

  // ------------------------------------------------------------ scan settings

  async function viewSettings(mine) {
    showBar();
    const data = await sf.get("/scanopts", { id });
    if (mine !== token) return;
    if (!data || !data.meta) {
      sf.fill(main, empty("No settings recorded", "This scan has no stored configuration."));
      return;
    }
    const meta = data.meta;
    const config = data.config || {};
    const descs = data.configdesc || {};
    // the server masks secrets as the settings page does: "set", "unset", or "url" (shown without its user information)
    const masked = data.masked || {};
    const fact = (label, value) => [h("dt", { text: label }), h("dd", {}, value)];
    const keys = Object.keys(config).sort();
    const globals = keys.filter((key) => !key.includes(":"));
    const modules = keys.filter((key) => key.includes(":"));
    const optionCell = (key, desc) => [h("span", { class: "break", text: desc || "No description available." }), h("span", { class: "sub mono break", text: key })];
    // SpiderFoot words its yes/no options as questions; their 1 and 0 read as On and Off
    const optionValue = (key) => {
      const value = config[key];
      if (masked[key] === "set") return h("span", { class: "primary", text: "Set · not shown" });
      if (masked[key] === "unset") return h("span", { text: "Not set" });
      if (/\?\s*$/.test(descs[key] || "") && ["0", "1", 0, 1, true, false, "True", "False"].includes(value)) {
        return h("span", { text: ["1", 1, true, "True"].includes(value) ? "On" : "Off" });
      }
      return sf.value(value, { mono: true, fold: 300 });
    };
    const globalTable = sf.table({
      stack: true,
      cls: "config-table",
      columns: [
        { key: "opt", label: "Option", noSort: true, tdClass: "opt primary wide", render: (key) => optionCell(key, descs[key]) },
        { key: "val", label: "Value", noSort: true, tdClass: "wide val", render: optionValue },
      ],
      rows: globals,
    });
    const moduleTable = sf.table({
      stack: true,
      cls: "config-table",
      sort: { key: "mod", dir: "asc" },
      pageSize: 400,
      columns: [
        { key: "mod", label: "Module", sort: (key) => key, render: (key) => h("span", { class: "mono", text: key.split(":")[0] }) },
        { key: "opt", label: "Option", noSort: true, tdClass: "opt primary wide", render: (key) => optionCell(key.split(":").slice(1).join(":"), descs[key]) },
        { key: "val", label: "Value", noSort: true, tdClass: "wide val", render: optionValue },
      ],
      rows: modules,
    });
    sf.fill(
      main,
      h(
        "div",
        { id: "scansummary-content", class: "config" },
        h("h2", { text: "Meta information" }),
        h(
          "dl",
          { class: "facts" },
          fact("Name", h("span", { class: "break", dir: "auto", text: sf.unescape(meta[0]) })),
          fact("Internal ID", h("span", { class: "mono", text: id })),
          fact("Target", h("span", { class: "mono break", text: sf.unescape(meta[1]) })),
          fact("Started", fmtTime(meta[3])),
          fact("Completed", fmtTime(meta[4])),
          fact("Status", sf.status(meta[5])),
        ),
        h("h2", { text: "Global settings" }),
        globals.length ? globalTable.el : empty("No global settings recorded"),
        h("h2", { text: "Module settings" }),
        modules.length ? moduleTable.el : empty("No module settings recorded"),
      ),
    );
  }

  // ------------------------------------------------------------ log

  let logRows = [];
  let logTable = null;

  function drawLog() {
    const query = $("#logfilter").value.trim().toLowerCase();
    const rows = logRows.filter((row) => (state.logType === "ALL" || row.type === state.logType) && (!query || `${row.component} ${row.type} ${row.message}`.toLowerCase().includes(query)));
    logTable.update(rows);
    const counts = { ALL: logRows.length };
    for (const row of logRows) counts[row.type] = (counts[row.type] || 0) + 1;
    const kinds = ["ALL", ...["ERROR", "WARNING", "INFO", "DEBUG"].filter((kind) => counts[kind])];
    if (!kinds.includes(state.logType)) kinds.push(state.logType);
    sf.fill(
      $("#logtypes"),
      kinds.map((kind) =>
        h(
          "button",
          {
            type: "button",
            "aria-pressed": String(state.logType === kind),
            onclick() {
              state.logType = kind;
              drawLog();
            },
          },
          { ALL: "All", ERROR: "Errors", WARNING: "Warnings", INFO: "Info", DEBUG: "Debug" }[kind] || sf.riskLabel(kind),
          h("span", { class: "n", text: sf.num(counts[kind] || 0) }),
        ),
      ),
    );
  }

  async function viewLog(mine) {
    showBar("logs", "dl");
    const data = await sf.get("/scanlog", { id });
    if (mine !== token) return;
    // [time, component, type, message (escaped), row id]
    logRows = data.map((row) => ({ when: row[0], component: row[1], type: String(row[2] || "").toUpperCase(), message: sf.unescape(row[3]), rowid: row[4] }));
    logTable = sf.table({
      cls: "log-table",
      sort: { key: "when", dir: "desc" },
      pageSize: 300,
      columns: [
        { key: "when", label: "Time", sort: (row) => `${row.when} ${String(row.rowid).padStart(10, "0")}`, tdClass: "time", render: (row) => row.when },
        // module names are identifiers (mono); "SpiderFoot" itself is a name (sans)
        { key: "component", label: "Component", sort: (row) => row.component, tdClass: "comp", render: (row) => h("span", { class: /^sfp_/.test(row.component) ? "mono" : null, text: row.component }) },
        { key: "type", label: "Type", sort: (row) => row.type, tdClass: "ltype", render: (row) => sf.riskLabel(row.type) },
        { key: "message", label: "Event", sort: (row) => row.message, tdClass: "primary wide", render: (row) => sf.value(row.message, { mono: false, fold: 600 }) },
      ],
      rowClass: (row) => (row.type === "ERROR" ? "is-error" : null),
      rows: [],
      empty: () => empty(logRows.length ? "No log lines match" : "No log lines yet"),
    });
    sf.fill(main, h("div", { id: "scanlogs-content", class: "log" }, logTable.el));
    BAR.dl.disabled = !logRows.length;
    BAR.dl.title = logRows.length ? "" : "This scan has no log lines yet.";
    drawLog();
  }

  // ------------------------------------------------------------ polling

  async function tick() {
    clearTimeout(poll);
    try {
      const scan = await sf.get("/scanstatus", { id });
      if (scan && scan.length) {
        const was = sf.isRunning(status);
        setStatus(scan[5]);
        times.textContent = `Started ${fmtTime(scan[3])}${duration(scan[3], scan[4]) ? `, ${sf.isRunning(scan[5]) ? "running for" : "took"} ${duration(scan[3], scan[4])}` : ""}`;
        if (was && !sf.isRunning(scan[5])) {
          sf.toast(`The scan is ${sf.statusInfo(scan[5])[0].toLowerCase()}.`);
          render(true);
        } else if (sf.isRunning(scan[5]) && state.view === "summary") {
          render(true);
        }
      }
    } catch {
      // try again on the next tick
    }
    if (sf.isRunning(status)) poll = setTimeout(tick, 5000);
  }

  // ------------------------------------------------------------ wiring

  for (const tab of tabs) tab.addEventListener("click", () => go(tab.dataset.view));
  $(".scan-tabs").addEventListener("keydown", (event) => {
    const index = tabs.findIndex((tab) => tab.dataset.view === state.view);
    const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    const tab = tabs[(next + tabs.length) % tabs.length];
    go(tab.dataset.view);
    tab.focus();
  });
  $("#btn-refresh").addEventListener("click", () => render());
  $("#searchbutton").addEventListener("click", runSearch);
  // the clear button: an emptied search goes back to what was browsed before
  searchInput.addEventListener("search", () => {
    if (!searchInput.value) runSearch();
  });
  searchInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      runSearch();
    }
  });
  for (const button of $$("button[data-format]", BAR.format)) {
    button.addEventListener("click", () => go("browse", { type: state.type, format: button.dataset.format }));
  }
  // phones show the same choice as one compact select
  formatSelect.addEventListener("change", () => go("browse", { type: state.type, format: formatSelect.value }));
  for (const item of $$("[data-fp]")) item.addEventListener("click", () => setFp(item.dataset.fp));
  $("#btn-download-logs").addEventListener("click", () => sf.download("/scanexportlogs", { id }));
  $("#logfilter").addEventListener("input", sf.debounce(() => logTable && drawLog(), 150));
  $("#btn-stop-scan").addEventListener("click", async () => {
    const ok = await sf.confirm({ title: "Stop this scan?", body: "Modules finish what they are doing first, which can take a minute or two.", confirm: "Stop scan" });
    if (!ok) return;
    try {
      await sf.stopScan(id);
      sf.toast("Stopping the scan.");
      tick();
    } catch (error) {
      sf.toast(error.message, { kind: "error", title: "Not stopped" });
    }
  });
  window.addEventListener("hashchange", () => {
    const route = readHash();
    if (!route.view) return;
    if (route.view === "graph" && state.view === "graph" && graph) {
      // a node in the address: select it without drawing the graph again
      if (route.type && route.type !== state.graphNode) {
        state.graphNode = route.type;
        graph.focus(route.type);
      }
      return;
    }
    if (route.view === state.view && route.type === state.type && route.format === state.format && state.query === null) return;
    state.view = route.view;
    state.type = route.view === "browse" ? route.type : null;
    state.graphNode = route.view === "graph" ? route.type : null;
    state.format = route.format;
    state.query = null;
    render();
  });

  const route = readHash();
  if (route.view) {
    state.view = route.view;
    state.type = route.view === "browse" ? route.type : null;
    state.graphNode = route.view === "graph" ? route.type : null;
    state.format = route.format;
  } else {
    state.view = sf.isRunning(status) || status === "UNKNOWN" ? "summary" : "browse";
  }
  writeHash();
  render();
  tick();
})();
