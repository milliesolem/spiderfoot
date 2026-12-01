// SpiderFoot UI core, shared by every page. No framework.
//
// Every value that comes out of a scan is hostile. Text reaches the DOM through
// textContent (sf.h, sf.value), never through innerHTML, and links are only made
// from http(s) URLs. Some older JSON endpoints HTML-escape their values on the
// server; sf.unescape reverses exactly that before the text is set.
(function () {
  "use strict";

  const sf = (window.sf = window.sf || {});
  sf.root = document.body ? document.body.dataset.docroot || "" : "";

  // ---------------------------------------------------------------- DOM

  sf.h = function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key === "dataset") Object.assign(node.dataset, value);
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2).toLowerCase(), value);
      else if (key in node && typeof value !== "string") node[key] = value;
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    sf.append(node, children);
    return node;
  };

  sf.append = function (node, ...children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  };

  sf.fill = function (node, ...children) {
    node.replaceChildren();
    return sf.append(node, children);
  };

  const SVG = "http://www.w3.org/2000/svg";
  // Icons live in the sprite in HEADER.tmpl; names are static, never data.
  sf.icon = function (name, cls) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", cls ? `icon ${cls}` : "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG, "use");
    use.setAttribute("href", `#i-${name}`);
    svg.append(use);
    return svg;
  };

  sf.$ = (selector, root) => (root || document).querySelector(selector);
  sf.$$ = (selector, root) => [...(root || document).querySelectorAll(selector)];

  // ---------------------------------------------------------------- text

  const ENTITIES = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#x27;": "'", "&#39;": "'" };
  // The inverse of Python's html.escape(), one pass, nothing more.
  sf.unescape = (text) => String(text ?? "").replace(/&(?:amp|lt|gt|quot|#x27|#39);/g, (m) => ENTITIES[m]);

  const PROPER = new Set(["Bitcoin", "Ethereum", "Litecoin", "Dogecoin", "Monero", "Tron", "Cash", "Dash",
    "Javascript", "JavaScript", "Java", "Flash", "Wikipedia", "SpiderFoot", "Discord", "Telegram", "YouTube", "Google", "Bing"]);
  // "Affiliate - Internet Name" -> "Affiliate - internet name"; acronyms stay.
  sf.sentence = function (text) {
    let first = true;
    return String(text ?? "").replace(/[A-Za-z]+/g, (word, offset, whole) => {
      if (first) {
        first = false;
        return word;
      }
      if (/^[A-Z][a-z]+$/.test(word) && !PROPER.has(word)) return word.toLowerCase();
      // "E-mail": a lone capital that prefixes a hyphenated word
      if (word.length === 1 && whole.charAt(offset + 1) === "-") return word.toLowerCase();
      return word;
    });
  };

  const NUMBER = new Intl.NumberFormat("en");
  sf.num = (value) => NUMBER.format(Number(value) || 0);
  sf.plural = (count, one, many) => `${sf.num(count)} ${Number(count) === 1 ? one : many || `${one}s`}`;
  sf.truncate = (text, max) => {
    const value = String(text ?? "");
    return value.length > max ? `${value.slice(0, max - 1)}…` : value;
  };

  // ---------------------------------------------------------------- network

  sf.url = function (path, params) {
    const url = new URL(sf.root + path, location.origin);
    for (const [key, value] of Object.entries(params || {})) {
      if (value !== undefined && value !== null) url.searchParams.set(key, value);
    }
    return url.pathname + url.search;
  };

  async function request(path, params, method) {
    const init = { method, cache: "no-store", credentials: "same-origin", headers: { Accept: "application/json" } };
    let target = sf.url(path, method === "GET" ? params : null);
    if (method !== "GET") {
      const body = new URLSearchParams();
      for (const [key, value] of Object.entries(params || {})) if (value !== undefined && value !== null) body.set(key, value);
      init.body = body;
    }
    const response = await fetch(target, init);
    const type = response.headers.get("Content-Type") || "";
    let payload = null;
    if (type.includes("json")) payload = await response.json().catch(() => null);
    else payload = await response.text().catch(() => "");
    if (!response.ok) {
      const message = payload && payload.error && payload.error.message ? payload.error.message : `The server answered ${response.status}.`;
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    if (!type.includes("json")) {
      // Some handlers answer an HTML error page with a 200.
      const error = new Error(sf.htmlMessage(payload) || "The server did not answer with data.");
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  // The message of a rendered error page, read without rendering it.
  sf.htmlMessage = function (html) {
    try {
      const doc = new DOMParser().parseFromString(String(html || ""), "text/html");
      const title = doc.querySelector("main h1");
      return title ? title.textContent.trim() : "";
    } catch {
      return "";
    }
  };

  sf.get = (path, params) => request(path, params, "GET");
  sf.post = (path, params) => request(path, params, "POST");
  // Kept for older callers: POST, then postFunc(data).
  sf.fetchData = (url, params, postFunc) =>
    sf.post(url.startsWith(sf.root) ? url.slice(sf.root.length) : url, params).then(postFunc, (error) => sf.toast(error.message, { kind: "error" }));

  // Downloads go through a hidden frame so an error page never replaces the view.
  // A file download never fires the frame's load event; a page does, and the
  // only pages these addresses answer with are errors (or an empty export), so
  // a load means the download failed and the toast says why.
  sf.download = function (path, params) {
    const frame = document.getElementById("exportframe");
    const url = sf.url(path, params);
    if (!frame) {
      location.assign(url);
      return;
    }
    frame.onload = () => {
      frame.onload = null;
      let message = "";
      let empty = false;
      try {
        const doc = frame.contentDocument;
        if (!doc || doc.URL === "about:blank") return;
        const title = doc.querySelector("main h1");
        message = title ? title.textContent.trim() : "";
        empty = !doc.body || !doc.body.textContent.trim();
      } catch {
        return; // not ours to read
      }
      sf.toast(message || (empty ? "There was nothing to download." : "The download failed."), { kind: "error", title: "Not downloaded" });
      frame.removeAttribute("src");
    };
    frame.src = url;
  };

  // ---------------------------------------------------------------- toasts and dialogs

  sf.toast = function (message, opts) {
    const options = opts || {};
    const region = document.getElementById("toasts");
    if (!region) return;
    const node = sf.h(
      "div",
      { class: `toast${options.kind === "error" ? " error" : ""}`, role: options.kind === "error" ? "alert" : null },
      options.title ? sf.h("span", { class: "toast-title", text: options.title }) : null,
      sf.h("span", { text: message }),
      sf.h("button", { class: "toast-close", type: "button", text: "Dismiss", onclick: () => remove() }),
    );
    const remove = () => node.remove();
    region.append(node);
    while (region.children.length > 3) region.firstElementChild.remove();
    setTimeout(remove, options.timeout || (options.kind === "error" ? 9000 : 4500));
    return node;
  };

  let dialogSeq = 0;
  sf.confirm = function (opts) {
    const options = opts || {};
    return new Promise((resolve) => {
      const id = `confirm-${(dialogSeq += 1)}`;
      const dialog = sf.h(
        "dialog",
        { class: "dialog", "aria-labelledby": id },
        sf.h(
          "form",
          { method: "dialog" },
          sf.h(
            "div",
            { class: "dialog-body" },
            sf.h("h2", { id, text: options.title || "Are you sure?" }),
            options.body ? sf.h("p", { text: options.body }) : null,
            options.items && options.items.length
              ? sf.h("ul", { class: "ids" }, options.items.map((item) => sf.h("li", { dir: "auto", text: sf.bidiPlain(item) })))
              : null,
          ),
          sf.h(
            "div",
            { class: "dialog-actions" },
            sf.h("button", { class: "btn", value: "cancel", text: options.cancel || "Cancel" }),
            sf.h("button", { class: "btn primary", value: "ok", text: options.confirm || "OK" }),
          ),
        ),
      );
      dialog.addEventListener("close", () => {
        resolve(dialog.returnValue === "ok");
        dialog.remove();
      });
      document.body.append(dialog);
      dialog.showModal();
    });
  };

  // ---------------------------------------------------------------- menus

  function closeMenus(except) {
    for (const menu of sf.$$(".menu:not([hidden])")) {
      if (menu === except) continue;
      menu.hidden = true;
      const button = menu.parentElement && menu.parentElement.querySelector("[data-menu]");
      if (button) button.setAttribute("aria-expanded", "false");
    }
  }
  sf.closeMenus = closeMenus;

  document.addEventListener("click", (event) => {
    const opener = event.target.closest("[data-dialog]");
    if (opener) {
      const dialog = document.getElementById(opener.dataset.dialog);
      if (dialog && typeof dialog.showModal === "function") dialog.showModal();
      return;
    }
    const button = event.target.closest("[data-menu]");
    if (button) {
      const menu = button.parentElement.querySelector(".menu");
      if (!menu) return;
      const open = menu.hidden;
      closeMenus(menu);
      menu.hidden = !open;
      button.setAttribute("aria-expanded", String(open));
      if (open) {
        // Open towards the side with room, so the menu never leaves the screen.
        menu.classList.remove("left");
        if (menu.getBoundingClientRect().left < 8) menu.classList.add("left");
        const first = menu.querySelector("button:not(:disabled), a");
        if (first) first.focus();
      }
      return;
    }
    if (event.target.closest(".menu button, .menu a")) {
      closeMenus();
      return;
    }
    if (!event.target.closest(".menu")) closeMenus();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      const open = sf.$(".menu:not([hidden])");
      if (open) {
        closeMenus();
        const button = open.parentElement.querySelector("[data-menu]");
        if (button) button.focus();
      }
    }
    const menu = event.target.closest && event.target.closest(".menu");
    if (menu && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      event.preventDefault();
      const items = sf.$$("button:not(:disabled), a", menu);
      const index = items.indexOf(event.target);
      const next = items[(index + (event.key === "ArrowDown" ? 1 : items.length - 1)) % items.length];
      if (next) next.focus();
    }
  });

  // ---------------------------------------------------------------- scan values

  // Types whose values read as prose; everything else is a machine value and
  // is set in Google Sans Code.
  const PROSE = /^(HUMAN_NAME|COUNTRY_NAME|GEOINFO|PHYSICAL_ADDRESS|COMPANY_NAME|AFFILIATE_COMPANY_NAME|DESCRIPTION_|AFFILIATE_DESCRIPTION_|JOB_TITLE|DOMAIN_REGISTRAR|PROVIDER_HOSTING|PROVIDER_TELCO|SOCIAL_MEDIA|ACCOUNT_EXTERNAL|SIMILAR_ACCOUNT|HACKED_ACCOUNT|HACKED_USER|DATE_HUMAN_DOB|OPERATING_SYSTEM|SOFTWARE_USED|DEVICE_TYPE|PHONE_NUMBER_TYPE|APPSTORE_ENTRY|WIKIPEDIA|ERROR_MESSAGE|VULNERABILITY_GENERAL|VULNERABILITY_DISCLOSURE|MALICIOUS_|BLACKLISTED_|DEFACED|WEBSERVER_TECHNOLOGY|WEB_ANALYTICS)/;
  const MACHINE_TEXT = /^(?:[\w.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?|[0-9a-f:]{6,}|https?:\/\/\S+|[0-9a-f]{16,}|\S+@\S+)$/i;
  sf.isMachine = function (type, text) {
    if (type) return !PROSE.test(type);
    return MACHINE_TEXT.test(String(text ?? "").trim());
  };

  const SFURL = /<SFURL>([\s\S]*?)<\/SFURL>/gi;
  function safeHref(text) {
    try {
      const url = new URL(text.trim());
      return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
    } catch {
      return null;
    }
  }

  // Bidirectional overrides can make "exe.txt" read as "txt.exe". They are shown
  // as visible marks instead of being obeyed.
  const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
  const BIDI_NAMES = { "\u202A": "LRE", "\u202B": "RLE", "\u202C": "PDF", "\u202D": "LRO", "\u202E": "RLO", "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI" };
  function bidiSafe(text) {
    const out = [];
    let last = 0;
    for (const match of text.matchAll(BIDI)) {
      if (match.index > last) out.push(text.slice(last, match.index));
      const code = match[0].codePointAt(0).toString(16).toUpperCase();
      out.push(sf.h("span", { class: "ctl", title: `U+${code}, a bidirectional control character`, text: BIDI_NAMES[match[0]] }));
      last = match.index + 1;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  }

  // Plain text for places that cannot hold the marks above (SVG text, short
  // labels): bidirectional controls become [RLO] and the like instead of being obeyed.
  sf.bidiPlain = (text) => String(text ?? "").replace(BIDI, (mark) => `[${BIDI_NAMES[mark]}]`);

  // Plain text with <SFURL> markers turned into links, nothing else.
  sf.richText = function (text) {
    const out = [];
    const value = String(text ?? "");
    let last = 0;
    for (const match of value.matchAll(SFURL)) {
      if (match.index > last) out.push(...bidiSafe(value.slice(last, match.index)));
      const href = safeHref(match[1]);
      out.push(href ? sf.h("a", { href, target: "_blank", rel: "noopener noreferrer nofollow" }, bidiSafe(match[1])) : bidiSafe(match[1]));
      last = match.index + match[0].length;
    }
    if (last < value.length) out.push(...bidiSafe(value.slice(last)));
    return out;
  };
  sf.plainText = (text) => String(text ?? "").replace(SFURL, "$1");

  // A scan value: wrapped, machine values in the code face, long ones folded.
  sf.value = function (text, opts) {
    const options = opts || {};
    const value = String(text ?? "");
    const mono = options.mono !== undefined ? options.mono : sf.isMachine(options.type, value);
    const node = sf.h("div", { class: `value${mono ? " mono" : ""}`, dir: "auto" }, sf.richText(value));
    const lines = (value.match(/\n/g) || []).length;
    if (value.length <= (options.fold || 420) && lines < 6) return node;
    node.classList.add("folded");
    const toggle = sf.h("button", {
      type: "button",
      class: "unfold",
      text: `Show all ${sf.num(value.length)} characters`,
      onclick(event) {
        event.stopPropagation();
        const folded = node.classList.toggle("folded");
        toggle.textContent = folded ? `Show all ${sf.num(value.length)} characters` : "Show less";
      },
    });
    return sf.h("div", { class: "value-wrap" }, node, toggle);
  };

  // ---------------------------------------------------------------- scan status and risk

  const STATUS = {
    CREATED: ["Created", "running"],
    STARTING: ["Starting", "running"],
    STARTED: ["Started", "running"],
    INITIALIZING: ["Initialising", "running"],
    RUNNING: ["Running", "running"],
    "ABORT-REQUESTED": ["Stopping", "running"],
    ABORTING: ["Stopping", "running"],
    ABORTED: ["Aborted", "done"],
    FINISHED: ["Finished", "done"],
    "ERROR-FAILED": ["Failed", "failed"],
  };
  sf.statusInfo = (status) => STATUS[status] || [sf.sentence(String(status || "Unknown").toLowerCase().replace(/^\w/, (c) => c.toUpperCase())), "done"];
  sf.isRunning = (status) => sf.statusInfo(status)[1] === "running";
  // The server's own rules (sfwebui.stopscan and scandelete). A scan can be
  // stopped from the moment it exists until it ends or starts stopping
  // (sfscan.STOPPABLE). No scan that has not ended can be deleted (stopping
  // ones included), unless its scanner is proven dead ("dead" in /scanlist):
  // the server ends such a scan on a stop or delete request, at start-up and
  // while the scan list is read, after which it can go. A scan whose
  // scanner's liveness is "unknown" (an older SpiderFoot started it) can only
  // be deleted with force, which the operator confirms first.
  const STOPPABLE = ["CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING"];
  const ACTIVE = [...STOPPABLE, "ABORT-REQUESTED", "ABORTING"];
  sf.canStop = (status) => STOPPABLE.includes(status);
  sf.canDelete = (status, liveness) => !ACTIVE.includes(status) || liveness === "dead";
  sf.canForceDelete = (status, liveness) => ACTIVE.includes(status) && liveness === "unknown";
  sf.status = function (status) {
    const [label, state] = sf.statusInfo(status);
    return sf.h("span", { class: "status", dataset: { state, status: String(status || "") } }, state === "running" ? sf.h("span", { class: "spinner", "aria-hidden": "true" }) : null, label);
  };

  sf.RISKS = ["HIGH", "MEDIUM", "LOW", "INFO"];
  sf.riskLabel = (risk) => {
    const value = String(risk || "").toLowerCase();
    return value ? value.charAt(0).toUpperCase() + value.slice(1) : "";
  };
  sf.risk = (risk) => sf.h("span", { class: `risk risk-${String(risk || "").toLowerCase()}`, text: sf.riskLabel(risk) });
  // {HIGH: 2, MEDIUM: 0, ...} -> "2 high  1 low", only what is there.
  sf.risks = function (matrix) {
    const parts = sf.RISKS.filter((risk) => Number((matrix || {})[risk]) > 0).map((risk) =>
      sf.h("span", { class: `risk risk-${risk.toLowerCase()}`, text: `${sf.num(matrix[risk])} ${risk.toLowerCase()}` }),
    );
    return parts.length ? sf.h("span", { class: "risks" }, parts) : sf.h("span", { class: "muted", text: "None" });
  };

  // ---------------------------------------------------------------- scan actions

  sf.stopScan = (ids) => sf.post("/stopscan", { id: [].concat(ids).join(",") });
  sf.deleteScan = (ids, opts) => sf.post("/scandelete", { id: [].concat(ids).join(","), force: opts && opts.force ? "1" : undefined });
  sf.search = (scanId, value, type) => sf.get("/search", { id: scanId, eventType: type || undefined, value });

  // ---------------------------------------------------------------- tables

  // A sortable, selectable table that folds into stacked rows on phones.
  // columns: [{key, label, num, sort(row), render(row), cls, tdClass, stackLabel, noSort}]
  sf.table = function (opts) {
    const options = opts || {};
    const state = { rows: options.rows || [], sort: options.sort || null, limit: options.pageSize || Infinity, selected: new Set() };
    const table = sf.h("table", { id: options.id || null, class: `table${options.stack === false ? "" : " stack"}${options.cls ? ` ${options.cls}` : ""}` });
    const thead = sf.h("thead");
    const tbody = sf.h("tbody");
    table.append(thead, tbody);
    const foot = sf.h("div", { class: "table-foot", hidden: true });
    const empty = sf.h("div", { hidden: true });
    const el = sf.h("div", { class: "table-wrap" }, table, foot, empty);
    const check = options.check;
    let order = [];
    let lastChecked = null;
    let checkAll = null;

    function sortValue(column, row) {
      return column.sort ? column.sort(row) : row[column.key];
    }

    function sorted() {
      const rows = state.rows.slice();
      if (!state.sort) return rows;
      const column = options.columns.find((c) => c.key === state.sort.key);
      if (!column) return rows;
      const dir = state.sort.dir === "desc" ? -1 : 1;
      return rows.sort((a, b) => {
        const x = sortValue(column, a);
        const y = sortValue(column, b);
        if (typeof x === "number" && typeof y === "number") return (x - y) * dir;
        return String(x ?? "").localeCompare(String(y ?? ""), "en", { numeric: true, sensitivity: "base" }) * dir;
      });
    }

    function head() {
      const cells = [];
      if (check) {
        checkAll = sf.h("input", { type: "checkbox", "aria-label": "Select all rows", id: options.checkAllId || null });
        checkAll.addEventListener("change", () => {
          for (const row of order.slice(0, state.limit)) {
            const id = check.id(row);
            if (checkAll.checked) state.selected.add(id);
            else state.selected.delete(id);
          }
          for (const box of sf.$$("tbody input[data-row]", table)) box.checked = state.selected.has(box.dataset.row);
          changed();
        });
        cells.push(sf.h("th", { class: "check" }, checkAll));
      }
      for (const column of options.columns) {
        const th = sf.h("th", { class: `${column.num ? "num " : ""}${column.cls || ""}`.trim() || null, scope: "col" });
        if (column.noSort || !column.label) {
          th.textContent = column.label || "";
        } else {
          const active = state.sort && state.sort.key === column.key;
          if (active) th.setAttribute("aria-sort", state.sort.dir === "desc" ? "descending" : "ascending");
          th.append(
            sf.h(
              "button",
              {
                type: "button",
                class: "sort",
                onclick() {
                  const same = state.sort && state.sort.key === column.key;
                  state.sort = { key: column.key, dir: same && state.sort.dir === "asc" ? "desc" : same ? "asc" : column.num ? "desc" : "asc" };
                  draw();
                },
              },
              column.label,
              sf.h("span", { class: "arrow", "aria-hidden": "true", text: active ? (state.sort.dir === "desc" ? "↓" : "↑") : "" }),
            ),
          );
        }
        cells.push(th);
      }
      sf.fill(thead, sf.h("tr", {}, cells));
    }

    function changed() {
      if (checkAll) {
        const visible = order.slice(0, state.limit).map(check.id);
        const on = visible.filter((id) => state.selected.has(id)).length;
        checkAll.checked = visible.length > 0 && on === visible.length;
        checkAll.indeterminate = on > 0 && on < visible.length;
      }
      if (check && check.onChange) check.onChange([...state.selected]);
    }

    function rowNode(row) {
      const cells = [];
      if (check) {
        const id = check.id(row);
        const box = sf.h("input", { type: "checkbox", "aria-label": check.label ? check.label(row) : "Select row", dataset: { row: id } });
        box.checked = state.selected.has(id);
        box.addEventListener("click", (event) => {
          const boxes = sf.$$("tbody input[data-row]", table);
          if (event.shiftKey && lastChecked && boxes.includes(lastChecked)) {
            const a = boxes.indexOf(lastChecked);
            const b = boxes.indexOf(box);
            for (const other of boxes.slice(Math.min(a, b), Math.max(a, b) + 1)) {
              other.checked = box.checked;
              if (box.checked) state.selected.add(other.dataset.row);
              else state.selected.delete(other.dataset.row);
            }
          } else if (box.checked) state.selected.add(id);
          else state.selected.delete(id);
          lastChecked = box;
          changed();
        });
        // the whole cell toggles the box, which gives fingers a larger target
        const cell = sf.h("td", { class: "check" }, box);
        cell.addEventListener("click", (event) => {
          if (event.target === cell) box.click();
        });
        cells.push(cell);
      }
      for (const column of options.columns) {
        const content = column.render ? column.render(row) : row[column.key];
        cells.push(
          sf.h(
            "td",
            {
              class: [column.num ? "num" : "", column.tdClass || ""].join(" ").trim() || null,
              "data-label": column.stackLabel || null,
            },
            content,
          ),
        );
      }
      const tr = sf.h("tr", { class: options.rowClass ? options.rowClass(row) || null : null }, cells);
      if (options.onRow) options.onRow(tr, row);
      return tr;
    }

    function draw() {
      head();
      order = sorted();
      const shown = order.slice(0, state.limit);
      sf.fill(tbody, shown.map(rowNode));
      const hasRows = state.rows.length > 0;
      table.hidden = !hasRows;
      empty.hidden = hasRows;
      if (!hasRows && options.empty) sf.fill(empty, typeof options.empty === "function" ? options.empty() : options.empty);
      if (order.length > shown.length) {
        const step = options.pageSize || 200;
        sf.fill(
          foot,
          sf.h("span", { text: `Showing ${sf.num(shown.length)} of ${sf.num(order.length)}` }),
          sf.h("button", { type: "button", class: "btn", text: `Show ${sf.num(Math.min(step, order.length - shown.length))} more`, onclick: () => { state.limit += step; draw(); } }),
          order.length - shown.length > step
            ? sf.h("button", { type: "button", class: "link-btn", text: "Show all", onclick: () => { state.limit = Infinity; draw(); } })
            : null,
        );
        foot.hidden = false;
      } else {
        foot.hidden = true;
      }
      changed();
    }

    draw();
    return {
      el,
      table,
      tbody,
      update(rows) {
        state.rows = rows || [];
        if (check) {
          const ids = new Set(state.rows.map(check.id));
          for (const id of [...state.selected]) if (!ids.has(id)) state.selected.delete(id);
        }
        draw();
      },
      selected: () => [...state.selected],
      clear() {
        state.selected.clear();
        draw();
      },
      redraw: draw,
    };
  };

  // ---------------------------------------------------------------- misc

  sf.debounce = function (fn, ms) {
    let timer;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), ms || 200);
    };
  };

  sf.log = function (message) {
    if (typeof console === "object" && typeof console.log === "function") {
      console.log(`[${new Date().toISOString().replace("T", " ").slice(0, 19)}] ${message}`);
    }
  };

  // Every search filter gets the kit's thin clear button in place of the
  // browser's own, which cannot be restyled. It clears, fires input (so the
  // filter applies) and returns focus to the field.
  sf.clearable = function (input) {
    if (!input || input.dataset.clearable) return;
    input.dataset.clearable = "1";
    const button = sf.h(
      "button",
      {
        type: "button",
        class: "filter-clear",
        "aria-label": "Clear",
        title: "Clear",
        hidden: !input.value,
        onclick() {
          input.value = "";
          input.dispatchEvent(new Event("input", { bubbles: true }));
          input.dispatchEvent(new Event("search", { bubbles: true }));
          button.hidden = true;
          input.focus();
        },
      },
      sf.icon("close"),
    );
    input.after(button);
    const sync = () => {
      button.hidden = !input.value;
    };
    input.addEventListener("input", sync);
    input.addEventListener("change", sync);
    // values set from script (a pivot, a restored search) do not fire input
    new MutationObserver(sync).observe(input, { attributes: true, attributeFilter: ["value"] });
    input.addEventListener("focus", sync);
    return button;
  };

  // A tab strip that scrolls sideways on phones fades at the edge that has
  // more tabs behind it, so none is hidden without a cue.
  sf.scrollFade = function (strip) {
    if (!strip || strip.dataset.fade) return;
    strip.dataset.fade = "1";
    const update = () => {
      const max = strip.scrollWidth - strip.clientWidth;
      strip.classList.toggle("fade-right", max > 1 && strip.scrollLeft < max - 1);
      strip.classList.toggle("fade-left", max > 1 && strip.scrollLeft > 1);
    };
    strip.addEventListener("scroll", update, { passive: true });
    new ResizeObserver(update).observe(strip);
    update();
  };
  // Scrolls a tab strip, not the page, so that the given tab is in view.
  sf.revealTab = function (tab) {
    const strip = tab && tab.parentElement;
    if (!strip || strip.scrollWidth <= strip.clientWidth) return;
    const outer = strip.getBoundingClientRect();
    const inner = tab.getBoundingClientRect();
    if (inner.left < outer.left + 16) strip.scrollLeft -= outer.left + 40 - inner.left;
    else if (inner.right > outer.right - 16) strip.scrollLeft += inner.right - outer.right + 40;
  };

  // A one-off notice handed over by the server through data-notice.
  document.addEventListener("DOMContentLoaded", () => {
    for (const input of sf.$$(".filter input[type=search]")) sf.clearable(input);
    for (const strip of sf.$$(".site-tabs, .tabs")) sf.scrollFade(strip);
    const notice = document.querySelector("[data-notice]");
    if (notice && notice.dataset.notice) sf.toast(notice.dataset.notice);
  });
})();
