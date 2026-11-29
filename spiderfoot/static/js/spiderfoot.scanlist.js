// Scan list: filter, status toggles, multi-select actions, per-row actions.
(function () {
  "use strict";

  const content = document.getElementById("scancontent");
  if (!content) return;
  const { h, $, $$ } = sf;
  const filterInput = $("#scanfilter");
  const toggles = $$("#statusfilter button");
  const selection = $("#selection");
  const bar = content.closest("main").querySelector(".bar");
  const buttons = { rerun: $("#btn-rerun"), stop: $("#btn-stop"), del: $("#btn-delete"), exp: $("#btn-export") };
  let rows = [];
  let status = "all";
  let poll = null;

  // [id, name, target, created, started, finished, status, elements, risks, liveness]
  // liveness: for a scan that has not ended, "alive", "dead" or "unknown"
  const GROUPS = {
    all: () => true,
    running: (s) => sf.isRunning(s),
    finished: (s) => s === "FINISHED",
    failed: (s) => s === "ABORTED" || String(s).includes("FAILED"),
  };
  const nameOf = (row) => sf.unescape(row[1]);
  const targetOf = (row) => sf.unescape(row[2]);
  // Started, or created while a scan has not started yet.
  const startedOf = (row) => (row[4] && row[4] !== "Not yet" ? row[4] : row[3]);
  const livenessOf = (row) => (row && row[9]) || "";
  const deletable = (row) => sf.canDelete(row[6], livenessOf(row));
  const forceOnly = (row) => sf.canForceDelete(row[6], livenessOf(row));

  // Three fixed slots, so each action keeps its column from row to row: stop
  // or rerun, clone, delete. A slot an action does not apply to stays blank.
  function rowActions(row) {
    const id = row[0];
    const state = row[6];
    const label = nameOf(row) || id;
    const blank = () => h("span", { class: "icon-btn blank", "aria-hidden": "true" });
    let first = blank();
    if (sf.canStop(state)) first = h("button", { type: "button", class: "icon-btn", title: "Stop scan", "aria-label": `Stop ${label}`, onclick: () => stop([id]) }, sf.icon("stop"));
    else if (!sf.isRunning(state)) first = h("a", { class: "icon-btn", href: sf.url("/rerunscan", { id }), title: "Rerun scan", "aria-label": `Rerun ${label}` }, sf.icon("repeat"));
    return h(
      "span",
      { class: "row-actions" },
      first,
      h("a", { class: "icon-btn", href: sf.url("/clonescan", { id }), title: "Clone into a new scan", "aria-label": `Clone ${label}` }, sf.icon("copy")),
      deletable(row)
        ? h("button", { type: "button", class: "icon-btn", title: "Delete scan", "aria-label": `Delete ${label}`, onclick: () => remove([id]) }, sf.icon("trash"))
        : forceOnly(row)
          ? h("button", { type: "button", class: "icon-btn", title: "Delete scan (SpiderFoot cannot tell whether it is still running)", "aria-label": `Delete ${label}`, onclick: () => remove([id]) }, sf.icon("trash"))
          : blank(),
    );
  }

  const table = sf.table({
    id: "scanlist",
    cls: "scan-table",
    sort: { key: "created", dir: "desc" },
    pageSize: 50,
    check: { id: (row) => row[0], label: (row) => `Select ${nameOf(row) || row[0]}`, onChange: selectionChanged },
    checkAllId: "checkall",
    columns: [
      {
        key: "name",
        label: "Name",
        sort: nameOf,
        tdClass: "primary name-cell",
        render: (row) => h("a", { class: "row-link", href: sf.url("/scaninfo", { id: row[0] }), text: nameOf(row) || row[0] }),
      },
      { key: "target", label: "Target", sort: targetOf, tdClass: "target wide", render: (row) => h("span", { class: "mono break", text: targetOf(row) }) },
      { key: "created", label: "Started", sort: startedOf, tdClass: "when", render: startedOf },
      { key: "finished", label: "Finished", sort: (row) => row[5], tdClass: "when hide-sm", render: (row) => row[5] },
      { key: "status", label: "Status", sort: (row) => sf.statusInfo(row[6])[0], render: (row) => sf.status(row[6]) },
      { key: "elements", label: "Elements", num: true, sort: (row) => Number(row[7]) || 0, stackLabel: "Elements", render: (row) => sf.num(row[7]) },
      {
        key: "risk",
        label: "Correlations",
        sort: (row) => (row[8] ? row[8].HIGH * 1e6 + row[8].MEDIUM * 1e4 + row[8].LOW * 100 + row[8].INFO : 0),
        num: false,
        render: (row) => sf.risks(row[8]),
      },
      { key: "actions", label: "", noSort: true, tdClass: "actions", render: rowActions },
    ],
    empty: () =>
      rows.length
        ? h("div", { class: "state" }, h("strong", { text: "No scans match" }), h("p", { text: "Clear the filter or pick another status." }))
        : h(
            "div",
            { class: "state" },
            h("strong", { text: "No scans yet" }),
            h("p", { text: "Scans you run appear here, with their status and what they found." }),
            h("a", { class: "btn primary", href: sf.url("/newscan"), text: "New scan" }),
          ),
  });
  sf.fill(content, table.el);

  function visibleRows() {
    const query = filterInput.value.trim().toLowerCase();
    return rows.filter((row) => {
      if (!GROUPS[status](row[6])) return false;
      if (!query) return true;
      return `${nameOf(row)} ${targetOf(row)} ${row[0]}`.toLowerCase().includes(query);
    });
  }

  function render() {
    for (const [key, test] of Object.entries(GROUPS)) {
      const n = rows.filter((row) => test(row[6])).length;
      const node = $(`[data-count="${key}"]`);
      if (node) node.textContent = sf.num(n);
    }
    // with no scans at all, the filter, toggles and selection actions have nothing to act on
    bar.classList.toggle("is-empty", !rows.length);
    table.update(visibleRows());
  }

  function selectionChanged(ids) {
    const chosen = rows.filter((row) => ids.includes(row[0]));
    selection.textContent = ids.length ? `${sf.num(ids.length)} selected` : "";
    bar.classList.toggle("has-selection", ids.length > 0);
    buttons.rerun.disabled = !ids.length;
    buttons.exp.disabled = !ids.length;
    buttons.stop.disabled = !chosen.some((row) => sf.canStop(row[6]));
    const blocked = chosen.some((row) => !deletable(row) && !forceOnly(row));
    buttons.del.disabled = !chosen.length || blocked;
    buttons.del.title = blocked ? "Scans that are running or stopping cannot be deleted. Stop them first." : "Delete the selected scans";
  }

  // Poll while a scan runs. A long scan can go minutes without a visible
  // change, so after two minutes without any the list checks once a minute
  // instead of every 8 seconds. (A scan whose scanner died is ended by the
  // server at start-up, when it is stopped, and while this list is read.)
  let lastSnapshot = "";
  let unchanged = 0;
  async function load() {
    try {
      rows = await sf.get("/scanlist");
      render();
    } catch (error) {
      sf.fill(content, h("div", { class: "state" }, h("strong", { text: "The scan list could not load" }), h("p", { text: error.message })));
      return;
    }
    clearTimeout(poll);
    const snapshot = JSON.stringify(rows.map((row) => [row[0], row[6], row[7]]));
    unchanged = snapshot === lastSnapshot ? unchanged + 1 : 0;
    lastSnapshot = snapshot;
    if (rows.some((row) => sf.isRunning(row[6]))) poll = setTimeout(load, unchanged >= 15 ? 60000 : 8000);
  }

  const describe = (ids) => ids.map((id) => {
    const row = rows.find((r) => r[0] === id);
    return row ? `${nameOf(row) || id} (${targetOf(row)})` : id;
  });

  async function stop(ids) {
    const many = ids.length > 1;
    const ok = await sf.confirm({
      title: many ? `Stop ${ids.length} scans?` : "Stop this scan?",
      body: "Modules finish what they are doing first, which can take a minute or two.",
      items: describe(ids),
      confirm: many ? "Stop scans" : "Stop scan",
    });
    if (!ok) return;
    try {
      await sf.stopScan(ids);
      sf.toast(many ? `Stopping ${ids.length} scans.` : "Stopping the scan.");
    } catch (error) {
      sf.toast(error.message, { kind: "error", title: "Not stopped" });
    }
    load();
  }

  // What the operator reads before scans whose scanner SpiderFoot cannot see
  // (an older version, or another machine, started them) are deleted with force.
  function unsureText(ids, unsure) {
    const one = unsure.length === 1;
    const which = ids.length === 1 ? "this scan is" : one ? "one of these scans is" : `${sf.num(unsure.length)} of these scans are`;
    return (
      `SpiderFoot cannot tell whether ${which} still running. An older version of SpiderFoot, or another machine, ` +
      `started ${one ? "it" : "them"} and left no sign of ${one ? "its scanner" : "their scanners"}. ` +
      `Delete only if you are sure ${one ? "it has" : "they have"} stopped. Results, logs and correlations are deleted too. This cannot be undone.`
    );
  }

  async function remove(ids) {
    const many = ids.length > 1;
    const unsure = ids.filter((id) => forceOnly(rows.find((row) => row[0] === id)));
    const ok = await sf.confirm(
      unsure.length
        ? {
            title: unsure.length > 1 ? `Delete ${sf.num(unsure.length)} scans that may still be running?` : "Delete a scan that may still be running?",
            body: unsureText(ids, unsure),
            items: describe(ids),
            confirm: "Delete anyway",
          }
        : {
            title: many ? `Delete ${ids.length} scans?` : "Delete this scan?",
            body: "Their results, logs and correlations are deleted too. This cannot be undone.",
            items: describe(ids),
            confirm: many ? "Delete scans" : "Delete scan",
          },
    );
    if (!ok) return;
    try {
      await sf.deleteScan(ids, { force: unsure.length > 0 });
      sf.toast(many ? `Deleted ${ids.length} scans.` : "Deleted the scan.");
    } catch (error) {
      sf.toast(error.message, { kind: "error", title: "Not deleted" });
    }
    load();
  }

  const EXPORTS = {
    csv: ["/scaneventresultexportmulti", {}],
    excel: ["/scaneventresultexportmulti", { filetype: "excel" }],
    json: ["/scanexportjsonmulti", {}],
    gexf: ["/scanvizmulti", {}],
  };

  for (const button of toggles) {
    button.addEventListener("click", () => {
      status = button.dataset.status;
      for (const other of toggles) other.setAttribute("aria-pressed", String(other === button));
      render();
    });
  }
  filterInput.addEventListener("input", sf.debounce(render, 120));
  $("#btn-refresh").addEventListener("click", load);
  buttons.rerun.addEventListener("click", () => {
    const ids = table.selected();
    if (ids.length) location.assign(sf.url("/rerunscanmulti", { ids: ids.join(",") }));
  });
  buttons.stop.addEventListener("click", () => {
    const ids = table.selected().filter((id) => sf.canStop((rows.find((row) => row[0] === id) || [])[6]));
    if (ids.length) stop(ids);
  });
  buttons.del.addEventListener("click", () => {
    const ids = table.selected();
    if (ids.length) remove(ids);
  });
  for (const item of $$("[data-export]")) {
    item.addEventListener("click", () => {
      const ids = table.selected();
      if (!ids.length) return;
      const [path, params] = EXPORTS[item.dataset.export];
      sf.download(path, { ...params, ids: ids.join(",") });
    });
  }

  // the notice of a multi-select rerun is said once; a reload must not repeat it
  if (new URLSearchParams(location.search).has("rerunscans")) history.replaceState(null, "", sf.url("/"));

  load();
})();
