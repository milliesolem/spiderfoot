// Browse visualisations on d3 v7 (static/gaia/js/d3.min.js): the discovery path
// of a data type and bubbles sized by how often a value occurs. Neutral marks;
// the accent only marks the root. Labels and tooltips are text, never HTML.
(function () {
  "use strict";

  const sfViz = (window.sfViz = window.sfViz || {});
  let tip = null;

  function tooltip(event, rows) {
    if (!tip) {
      tip = document.createElement("div");
      tip.className = "tip";
      tip.setAttribute("role", "tooltip");
      document.body.append(tip);
    }
    tip.replaceChildren(...rows);
    tip.hidden = false;
    const box = tip.getBoundingClientRect();
    const x = Math.max(8, Math.min(innerWidth - box.width - 8, event.clientX + 14));
    const y = event.clientY + box.height + 24 > innerHeight ? Math.max(8, event.clientY - box.height - 12) : event.clientY + 14;
    tip.style.left = `${x}px`;
    tip.style.top = `${y}px`;
  }
  function hideTip() {
    if (tip) tip.hidden = true;
  }
  const tipRow = (label, value) => sf.h("div", { class: "row" }, sf.h("span", { text: label }), sf.h("b", { text: value }));
  // bidirectional controls are shown as [RLO] and the like, never obeyed
  const tipValue = (value) => sf.h("div", { class: "val", text: sf.truncate(sf.bidiPlain(value), 400) });
  const plain = (value) => sf.bidiPlain(String(value ?? "").replace(/\s+/g, " "));
  // about how many characters of 11px Google Sans fit in a width
  const fits = (width) => Math.max(4, Math.floor(width / 6.2));

  // d3 is loaded on demand: most views never need it.
  let d3Promise = null;
  sfViz.ready = function () {
    if (window.d3 && window.d3.hierarchy) return Promise.resolve(window.d3);
    d3Promise =
      d3Promise ||
      new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = `${sf.root}/static/gaia/js/d3.min.js`;
        script.onload = () => resolve(window.d3);
        script.onerror = () => reject(new Error("d3 could not load"));
        document.head.append(script);
      });
    return d3Promise;
  };

  // data: {tree: {name, children}, data: {hash: scan result row}}
  sfViz.dendrogram = async function (container, data) {
    const d3 = await sfViz.ready();
    const rows = (data && data.data) || {};
    const tree = data && data.tree;
    if (!tree || !tree.name) {
      sf.fill(container, sf.h("div", { class: "state" }, sf.h("strong", { text: "No discovery path" }), sf.h("p", { text: "This type has no elements to trace back to the target." })));
      return;
    }
    const label = (name) => {
      const row = rows[name];
      return plain(row ? sf.plainText(row[1]) : String(name));
    };
    const root = d3.hierarchy(tree, (d) => d.children || null);
    const leaves = root.leaves().length;
    // The tree takes the width of the view. The root's label sits to its left
    // and the leaves' labels get what is left on the right, so neither collides
    // with the columns in between.
    const width = Math.max(560, container.clientWidth || 960);
    const height = Math.max(120, leaves * 22 + 20);
    const rootText = sf.truncate(label(tree.name), 32);
    const left = Math.min(240, rootText.length * 6.2 + 20);
    const leafRoom = Math.min(360, Math.max(160, width * 0.32));
    const inner = width - left - leafRoom;
    d3.cluster().size([height - 20, Math.min(inner, root.height * 320)])(root);

    const svg = d3
      .create("svg")
      .attr("width", width)
      .attr("height", height)
      .attr("viewBox", [0, 0, width, height])
      .attr("role", "img")
      .attr("aria-label", `Discovery path with ${leaves} ${leaves === 1 ? "element" : "elements"}`);
    const g = svg.append("g").attr("transform", `translate(${left},10)`);
    const columnGap = root.height > 1 ? Math.min(inner, root.height * 320) / root.height : inner;
    g.append("g")
      .selectAll("path")
      .data(root.links())
      .join("path")
      .attr("class", "dend-link")
      .attr("d", d3.linkHorizontal().x((d) => d.y).y((d) => d.x));
    const node = g
      .append("g")
      .selectAll("g")
      .data(root.descendants())
      .join("g")
      .attr("class", (d) => (d.depth === 0 ? "dend-node root" : "dend-node"))
      .attr("transform", (d) => `translate(${d.y},${d.x})`)
      .on("pointermove", (event, d) => {
        const row = rows[d.data.name];
        if (!row) return;
        tooltip(event, [tipRow("Type", sf.sentence(row[10] || row[4])), tipRow("Module", row[3] || "None"), tipValue(sf.plainText(row[1]))]);
      })
      .on("pointerleave", hideTip);
    node.append("circle").attr("r", (d) => (d.depth === 0 ? 4.5 : 3.5));
    const leafChars = fits(width - left - Math.min(inner, root.height * 320) - 24);
    const midChars = fits(columnGap - 40);
    node
      .append("text")
      .attr("dy", "0.32em")
      .attr("x", (d) => (d.depth === 0 || d.children ? -9 : 9))
      .attr("text-anchor", (d) => (d.depth === 0 || d.children ? "end" : "start"))
      .text((d) => (d.depth === 0 ? rootText : sf.truncate(label(d.data.name), d.children ? midChars : leafChars)));
    // as wide as what it draws, so it can sit in the middle of the view
    const longest = d3.max(root.leaves(), (d) => Math.min(leafChars, label(d.data.name).length)) || 0;
    const used = Math.ceil(Math.min(width, left + Math.min(inner, root.height * 320) + 9 + longest * 6.2 + 16));
    svg.attr("width", used).attr("viewBox", [0, 0, used, height]);
    sf.fill(container, svg.node());
  };

  // items: values to compare by how often they occur
  sfViz.bubbles = async function (container, items) {
    const d3 = await sfViz.ready();
    // counted without regard to case, shown as first seen
    const counts = new Map();
    const shown = new Map();
    for (const item of items) {
      const value = String(item ?? "").trim();
      if (!value) continue;
      const key = value.toLowerCase();
      if (!shown.has(key)) shown.set(key, value);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    const LIMIT = 400;
    const all = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    const data = all.slice(0, LIMIT).map(([key, count]) => ({ value: shown.get(key), count }));
    if (!data.length) {
      sf.fill(container, sf.h("div", { class: "state" }, sf.h("strong", { text: "Nothing to compare" }), sf.h("p", { text: "This type has no values yet." })));
      return;
    }
    // Bubbles of one size say nothing, and on a phone they are too small to
    // label: both get the ranked list instead.
    const same = data[0].count === data[data.length - 1].count;
    if (same || (container.clientWidth || 0) < 600) {
      const note = same
        ? data.length === 1
          ? "One value."
          : `Every value occurs ${sf.plural(data[0].count, "time")}, so they are listed instead of drawn.`
        : "Values by how often they occur.";
      const table = sf.table({
        cls: "bubble-list",
        sort: { key: "count", dir: "desc" },
        pageSize: 200,
        columns: [
          { key: "value", label: "Value", sort: (row) => row.value, tdClass: "primary wide", render: (row) => sf.value(row.value, { mono: sf.isMachine(null, row.value), fold: 300 }) },
          { key: "count", label: "Occurrences", num: true, sort: (row) => row.count, stackLabel: "Occurrences", render: (row) => sf.num(row.count) },
        ],
        rows: data,
      });
      sf.fill(container, sf.h("p", { class: "viz-note", text: note }), table.el, all.length > LIMIT ? sf.h("p", { class: "viz-note", text: `The ${LIMIT} most frequent of ${sf.num(all.length)} values.` }) : null);
      return;
    }
    const size = Math.max(320, Math.min(760, container.clientWidth || 760));
    const root = d3.pack().size([size, size]).padding(2)(d3.hierarchy({ children: data }).sum((d) => d.count));
    const svg = d3
      .create("svg")
      .attr("width", size)
      .attr("height", size)
      .attr("viewBox", [0, 0, size, size])
      .attr("role", "img")
      .attr("aria-label", `${data.length} distinct values sized by occurrences`);
    const node = svg
      .append("g")
      .selectAll("g")
      .data(root.leaves())
      .join("g")
      .attr("class", "bubble")
      .attr("transform", (d) => `translate(${d.x},${d.y})`)
      .on("pointermove", (event, d) => tooltip(event, [tipValue(d.data.value), tipRow("Occurrences", sf.num(d.data.count))]))
      .on("pointerleave", hideTip);
    node.append("circle").attr("r", (d) => d.r);
    node
      .filter((d) => d.r > 14)
      .append("text")
      .attr("text-anchor", "middle")
      .attr("dy", (d) => (d.r > 26 ? "-0.2em" : "0.32em"))
      .text((d) => sf.truncate(plain(d.data.value), Math.max(3, Math.floor((d.r * 1.7) / 6))));
    node
      .filter((d) => d.r > 26)
      .append("text")
      .attr("class", "n")
      .attr("text-anchor", "middle")
      .attr("dy", "1.1em")
      .text((d) => sf.num(d.data.count));
    const parts = [svg.node()];
    if (all.length > LIMIT) parts.push(sf.h("p", { class: "viz-note", text: `The ${LIMIT} most frequent of ${sf.num(all.length)} values.` }));
    sf.fill(container, parts);
  };

  sfViz.hideTip = hideTip;
})();
