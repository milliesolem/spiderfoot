// Scan graph: Gaia II's asset graph (theme/static/js/views/graph.js and the helpers
// it takes from _lib.js), ported to SpiderFoot scans. One canvas at every size:
// zoom, pan, drag, labels by zoom, type and relation filters, cluster hulls, find,
// detail panel, expand and pivot, shortest path in the loaded graph, freeze, PNG
// and SVG export. Above BIG nodes it drops glyphs, dashes, hulls and most labels.
//
// A node is one distinct (event type, value) of the scan, the root is the scan
// target, and an edge runs from a source element to what was found from it; its
// relation is the module that found it. Data comes from scangraph, scangraphnode
// and scangraphexpand in sfwebui.py.
//
// Every value is hostile. Canvas text goes through fillText, DOM text through
// textContent (sf.h, sf.value) and SVG export text through textContent, so no
// value can become markup.
(function () {
  "use strict";

  const sfGraph = (window.sfGraph = window.sfGraph || {});
  const h = sf.h;

  const BIG = 1500;
  const MIN_MARK = 0.6; // marks stop shrinking below this zoom
  const MIN_MARK_BIG = 0.22;
  const SANS = '"Google Sans", system-ui, sans-serif';
  const RAIL = 212; // the filter rail's width; fit() keeps the graph clear of it
  const PANEL = 340;
  const NARROW = 760;

  const nodeRadius = (node) => Math.min(19, 7 + Math.sqrt(node.degree || 1) * 1.1);
  const GLYPH_UNITS = 24; // the pictograms' grid
  const GLYPH_STROKE = 1.5;
  const FIT_MAX = 1.2; // fit never zooms a small graph past this
  const FOCUS_MAX = 1.5; // nor does selecting a node by search or link

  // How much a mark grows with the zoom. Below 1 it follows the zoom down to a
  // floor; above 1 it grows far more slowly than the zoom, so zooming in spreads
  // the drawing out instead of blowing the pictograms up into clip art.
  function markScale(k, big) {
    const floor = big ? MIN_MARK_BIG : MIN_MARK;
    if (k <= floor) return floor;
    if (k <= 1) return k;
    return Math.min(1.6, Math.pow(k, 0.3));
  }
  // A mark's radius on screen, in CSS pixels. Hubs keep a larger mark, but past
  // 8 px their extra size is a third of what it would be.
  function screenRadius(node, k, big) {
    const r = nodeRadius(node) * markScale(k, big);
    return r <= 8 ? r : 8 + (r - 8) * 0.35;
  }

  const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const coarse = () => matchMedia("(pointer: coarse)").matches;

  // ------------------------------------------------------------ types

  // One family per kind of thing, each with a line pictogram on a 24 unit grid,
  // centred on 12,12, and a restrained colour (--g-<family> in spiderfoot.css).
  // The accent is not a type colour: it marks the scan target and nothing else.
  // Static strings, never built from data.
  const GLYPHS = {
    target: "M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM12 1.5V4M12 20v2.5M1.5 12H4M20 12h2.5", // crosshair
    domain: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM3 12h18M12 3c3 3 3.8 6 3.8 9s-.8 6-3.8 9c-3-3-3.8-6-3.8-9S9 6 12 3Z", // globe
    host: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01", // server
    ip: "M12 21.5s7.5-6.7 7.5-12a7.5 7.5 0 0 0-15 0c0 5.3 7.5 12 7.5 12ZM12 12a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z", // map pin
    netblock: "M9.5 3h5v5h-5zM3 16h5v5H3zM9.5 16h5v5h-5zM16 16h5v5h-5zM12 8v8M5.5 16v-4h13v4", // subnet tree
    asn: "M12 2.5 20.5 7.3v9.4L12 21.5l-8.5-4.8V7.3zM12 8.5v7M8.5 10.3l7 3.4M15.5 10.3l-7 3.4", // autonomous network hub
    port: "M3 5h18v12h-4.5v3h-9v-3H3zM8 9v3.5M12 9v3.5M16 9v3.5", // network port
    dns: "M12 3v18M8 21h8M6 5h11l3 3-3 3H6zM18 13H8l-3 2.5L8 18h10z", // signpost
    mail: "M3 13h5l2 3h4l2-3h5M5.5 5h13L21 13v6H3v-6z", // inbox tray
    software: "M7 7h10v10H7zM10 3.5V7M14 3.5V7M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5", // chip
    url: "M10 14a4.5 4.5 0 0 0 6.4 0l3-3A4.5 4.5 0 0 0 13 4.6l-1 1M14 10a4.5 4.5 0 0 0-6.4 0l-3 3A4.5 4.5 0 0 0 11 19.4l1-1", // chain link
    email: "M3 5.5h18v13H3zM3.5 6l8.5 7 8.5-7", // envelope
    account: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 12.5a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4ZM6.2 18.4c1.2-2.3 3.3-3.6 5.8-3.6s4.6 1.3 5.8 3.6", // user in a circle
    person: "M12 11.5a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4.5 20.5c.8-3.7 3.8-6 7.5-6s6.7 2.3 7.5 6", // user
    org: "M5 21V3h9v18M14 9h5v12M3 21h18M8 7h3M8 11h3M8 15h3M16.5 13h.01M16.5 17h.01", // office building
    cert: "M12 15a6 6 0 1 0 0-12 6 6 0 0 0 0 12ZM8.3 13.7 7 21.5l5-2.8 5 2.8-1.3-7.8", // rosette
    key: "M8 21a5.5 5.5 0 1 0 0-11 5.5 5.5 0 0 0 0 11ZM12 11.5 21 3M17 7l3 3M14 10l2.5 2.5", // key
    location: "M3 6.5 9 4l6 2.5L21 4v13.5L15 20l-6-2.5L3 20zM9 4v13.5M15 6.5V20", // folded map
    phone: "M7.5 2.5h9v19h-9zM11 18.5h2", // phone
    coin: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM14.6 9.3c-.5-.9-1.4-1.5-2.6-1.5-1.5 0-2.6.8-2.6 2 0 2.7 5.4 1.4 5.4 4.2 0 1.2-1.2 2.1-2.8 2.1-1.3 0-2.4-.6-2.9-1.6M12 6v1.8M12 16.1V18", // coin
    card: "M3 5.5h18v13H3zM3 9.5h18M6.5 15h4", // card
    blacklist: "M12 2.5 20 5.5v6c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10v-6zM9.5 9.5l5 5M14.5 9.5l-5 5", // shield, struck
    warning: "M12 3.5 2.5 20.5h19zM12 10v5M12 17.8h.01", // warning
    leak: "M6 11h12v10H6zM8.5 11V7.5a3.5 3.5 0 0 1 6.8-1.2M12 15v2.5", // open padlock
    file: "M14 3H6v18h12V7zM14 3v4h4M9 12.5h6M9 16h4", // document
    cloud: "M7 18.5h10.5a4 4 0 0 0 .6-8 6 6 0 0 0-11.5-1.6A4.8 4.8 0 0 0 7 18.5Z", // cloud
    data: "M8.5 7 3.5 12l5 5M15.5 7l5 5-5 5M13.5 4.5l-3 15", // raw data
    text: "M3.5 12.5V4h8.5l8.5 8.5-8.5 8.5zM8 8.5h.01", // tag
  };

  const FAMILY_ORDER = ["target", "domain", "host", "ip", "netblock", "asn", "port", "dns", "mail", "software", "url", "email",
    "account", "person", "org", "phone", "location", "cert", "key", "coin", "card", "blacklist", "warning", "leak", "file",
    "cloud", "text", "data"];

  const FALLBACK_COLOURS = {
    target: "#ececee", domain: "#e8e8e8", host: "#b8c2cc", ip: "#7fb7a6", netblock: "#5f9488", asn: "#c7ad7a",
    port: "#a4bcc0", dns: "#94b48a", mail: "#b0c48a", software: "#8e98a8", url: "#9f9f9f", email: "#d6a98f",
    account: "#cfaed2", person: "#e2bca8", org: "#e0c28f", phone: "#c9b79c", location: "#b4b4a0", cert: "#c2a6dc",
    key: "#dd9cb4", coin: "#cfc08a", card: "#c2b48e", blacklist: "#e3b27a", warning: "#e8a15c", leak: "#e09070",
    file: "#a8a29a", cloud: "#a9b6bd", text: "#9a9a9a", data: "#77777d",
  };

  // Ordered: the first match wins, so "MALICIOUS_IPADDR" is a warning, not an IP.
  // Patterns, not a fixed list, so event types added later still find a family.
  const FAMILY_RULES = [
    [/^ROOT$/, "target"],
    [/^(VULNERABILITY_|MALICIOUS_|DEFACED_)/, "warning"],
    [/^BLACKLISTED_/, "blacklist"],
    [/(_COMPROMISED$|^LEAKSITE_|^DARKNET_|^HACKED_|_COMPROMISED_)/, "leak"],
    [/^SSL_CERTIFICATE_RAW$/, "data"],
    [/^SSL_CERTIFICATE_/, "cert"],
    [/(_WHOIS$|^RAW_|_WEB_CONTENT$|^TARGET_WEB_COOKIE$|^WEBSERVER_HTTPHEADERS$|^WEBSERVER_STRANGEHEADER$)/, "data"],
    [/^(TCP_PORT_|UDP_PORT_)/, "port"],
    [/^NETBLOCK/, "netblock"],
    [/^BGP_AS_/, "asn"],
    [/^(IP_ADDRESS|IPV6_ADDRESS|AFFILIATE_IPADDR|AFFILIATE_IPV6_ADDRESS|INTERNAL_IP_ADDRESS|PROXY_HOST|VPN_HOST|TOR_EXIT_NODE)$/, "ip"],
    [/^(DOMAIN_NAME|DOMAIN_NAME_PARENT|AFFILIATE_DOMAIN_NAME|AFFILIATE_DOMAIN_UNREGISTERED|CO_HOSTED_SITE_DOMAIN|SIMILARDOMAIN)$/, "domain"],
    [/^(INTERNET_NAME|AFFILIATE_INTERNET_NAME|CO_HOSTED_SITE)/, "host"],
    [/^(PROVIDER_DNS|DNS_)/, "dns"],
    [/^PROVIDER_MAIL/, "mail"],
    [/^(EMAILADDR|AFFILIATE_EMAILADDR)/, "email"],
    [/^(LINKED_URL_|URL_|PROVIDER_JAVASCRIPT|PUBLIC_CODE_REPO)/, "url"],
    [/^(USERNAME|ACCOUNT_EXTERNAL|SIMILAR_ACCOUNT|SOCIAL_MEDIA)/, "account"],
    [/^(HUMAN_NAME|JOB_TITLE|DATE_HUMAN_DOB)/, "person"],
    [/^(COMPANY_NAME|AFFILIATE_COMPANY_NAME|PROVIDER_HOSTING|PROVIDER_TELCO|DOMAIN_REGISTRAR|LEI)$/, "org"],
    [/^(HASH|PGP_KEY|WEB_ANALYTICS_ID)/, "key"],
    [/^(COUNTRY_NAME|GEOINFO|PHYSICAL_|WIFI_)/, "location"],
    [/^PHONE_NUMBER/, "phone"],
    [/^(BITCOIN_|ETHEREUM_|TRON_|TON_|LITECOIN_|MONERO_|DOGECOIN_|XRP_|DASH_)/, "coin"],
    [/^(IBAN_NUMBER|CREDIT_CARD_NUMBER)/, "card"],
    [/^(INTERESTING_FILE|JUNK_FILE)/, "file"],
    [/^CLOUD_STORAGE_/, "cloud"],
    [/^(WEBSERVER_|SOFTWARE_USED|OPERATING_SYSTEM|HTTP_CODE|TARGET_WEB_CONTENT_TYPE|DEVICE_TYPE)/, "software"],
    [/(DESCRIPTION|WIKIPEDIA|APPSTORE|ERROR_MESSAGE)/, "text"],
    // newer and unknown types, by what their names say
    [/(ACCOUNT|USERNAME|PROFILE|DISCORD|TELEGRAM|YOUTUBE|STEAM|OGUSER|FORUM_USER)/, "account"],
    [/(MALICIOUS|VULNERAB|EXPLOIT|CHEAT)/, "warning"],
    [/(LEAK|BREACH|COMPROMISED|PASTE)/, "leak"],
    [/EMAIL/, "email"],
    [/(_URL$|^URL)/, "url"],
    [/(IPADDR|IP_ADDRESS)/, "ip"],
    [/PHONE/, "phone"],
    [/(HASH|_KEY$)/, "key"],
    [/(RAW|CONTENT|WHOIS)/, "data"],
  ];

  const familyCache = new Map();
  function familyOf(type, category) {
    const key = `${type}\u0000${category || ""}`;
    if (!familyCache.has(key)) {
      const rule = FAMILY_RULES.find(([pattern]) => pattern.test(String(type)));
      familyCache.set(key, rule ? rule[1] : category === "DATA" ? "data" : "text");
    }
    return familyCache.get(key);
  }

  const glyphCache = new Map();
  const familyGlyph = (family) => GLYPHS[family] || GLYPHS.text;
  function familyPath(family) {
    if (!glyphCache.has(family)) glyphCache.set(family, new Path2D(familyGlyph(family)));
    return glyphCache.get(family);
  }

  const colourCache = new Map();
  function familyColour(family) {
    if (!colourCache.has(family)) {
      const value = getComputedStyle(document.documentElement).getPropertyValue(`--g-${family}`).trim();
      colourCache.set(family, value || FALLBACK_COLOURS[family] || "#9a9a9a");
    }
    return colourCache.get(family);
  }
  const token = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

  const SVG_NS = "http://www.w3.org/2000/svg";
  function s(tag, attrs, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
    node.append(...children);
    return node;
  }

  // the family pictogram as a small SVG, for the rail
  function typeKey(family, size) {
    return s(
      "svg",
      { class: "graph-key", width: size || 16, height: size || 16, viewBox: "0 0 24 24", "aria-hidden": "true" },
      s("path", {
        d: familyGlyph(family),
        fill: "none",
        stroke: familyColour(family),
        "stroke-width": 1.8,
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      }),
    );
  }

  // Static icon paths on a 16 unit grid, 1.25 stroke. Never built from data.
  const ICONS = {
    close: "M3.5 3.5l9 9M12.5 3.5l-9 9",
    plus: "M8 3v10M3 8h10",
    minus: "M3 8h10",
    search: "M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10ZM14 14l-3.4-3.4",
  };
  function icon(name, size) {
    return s(
      "svg",
      { class: "graph-icon", viewBox: "0 0 16 16", width: size || 16, height: size || 16, fill: "none", "aria-hidden": "true" },
      s("path", { d: ICONS[name] || "", stroke: "currentColor", "stroke-width": "1.25", "stroke-linecap": "round", "stroke-linejoin": "round" }),
    );
  }

  // Bidirectional controls would reorder canvas text ("exe.txt" posing as
  // "txt.exe"); canvas labels show them as names, as sf.value does in the DOM.
  const BIDI = /[‪-‮⁦-⁩]/g;
  const BIDI_NAMES = { "‪": "LRE", "‫": "RLE", "‬": "PDF", "‭": "LRO", "‮": "RLO", "⁦": "LRI", "⁧": "RLI", "⁨": "FSI", "⁩": "PDI" };
  const plainLabel = (text) => String(text ?? "").replace(BIDI, (mark) => `[${BIDI_NAMES[mark]}]`);
  const truncate = sf.truncate;
  const num = sf.num;
  const plural = sf.plural;

  // Machine values read in the code face, names in the interface face, by the
  // same rule as Browse (sf.isMachine), so a host name reads the same in both.
  const monoFor = (type, text) => (type === "ROOT" ? sf.isMachine(null, text) : sf.isMachine(type, text));

  function canvasLabel(node, max) {
    node._labels = node._labels || {};
    if (!(max in node._labels)) node._labels[max] = truncate(plainLabel(node.value), max);
    return node._labels[max];
  }

  function saveBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = h("a", { href: url, download: filename, hidden: true });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // no clipboard API over plain http: fall back to a selection
      const area = h("textarea", { class: "sr-only", readonly: "" });
      area.value = text;
      document.body.append(area);
      area.select();
      let ok = false;
      try {
        ok = document.execCommand("copy");
      } catch {
        ok = false;
      }
      area.remove();
      return ok;
    }
  }

  // "2026-11-29 05:58:12" -> Date
  const parseTime = (value) => (value ? new Date(String(value).replace(" ", "T")) : null);
  function ago(value) {
    const date = parseTime(value);
    if (!date || Number.isNaN(date.getTime())) return "";
    const seconds = (Date.now() - date.getTime()) / 1000;
    if (seconds < 90) return "just now";
    if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
    if (seconds < 129600) return `${Math.round(seconds / 3600)}h ago`;
    if (seconds < 86400 * 60) return `${Math.round(seconds / 86400)}d ago`;
    if (seconds < 86400 * 730) return `${Math.round(seconds / (86400 * 30))}mo ago`;
    return `${Math.round(seconds / (86400 * 365))}y ago`;
  }
  const minute = (value) => (value ? String(value).slice(0, 16) : "—");

  // ------------------------------------------------------------ tooltip

  let tipNode = null;
  const tooltip = {
    show(event, ...rows) {
      if (!tipNode) {
        tipNode = h("div", { class: "tip graph-tip", role: "tooltip" });
        document.body.append(tipNode);
      }
      sf.fill(tipNode, rows.filter(Boolean));
      tipNode.hidden = false;
      this.move(event);
    },
    // avoid: boxes in client coordinates (the labels drawn on the canvas). The
    // card takes the corner around the pointer that covers the fewest of them.
    move(event, avoid) {
      if (!tipNode || tipNode.hidden) return;
      const x = event.clientX;
      const y = event.clientY;
      const box = tipNode.getBoundingClientRect();
      const clampX = (value) => Math.max(8, Math.min(innerWidth - box.width - 8, value));
      const clampY = (value) => Math.max(8, Math.min(innerHeight - box.height - 8, value));
      const corners = [14, 56].flatMap((gap) => [
        [x + gap, y + gap],
        [x - box.width - gap, y + gap],
        [x + gap, y - box.height - gap],
        [x - box.width - gap, y - box.height - gap],
      ]).map(([left, top]) => [clampX(left), clampY(top)]);
      const cost = ([left, top]) => {
        let n = 0;
        for (const other of avoid || []) {
          if (left < other.x2 && left + box.width > other.x && top < other.y2 && top + box.height > other.y) n += 1;
        }
        // never over the pointer itself
        if (x >= left - 4 && x <= left + box.width + 4 && y >= top - 4 && y <= top + box.height + 4) n += 100;
        return n;
      };
      let best = corners[0];
      for (const corner of corners.slice(1)) if (cost(corner) < cost(best)) best = corner;
      tipNode.style.left = `${best[0]}px`;
      tipNode.style.top = `${best[1]}px`;
    },
    hide() {
      if (tipNode) tipNode.hidden = true;
    },
  };
  const tipTitle = (text) => h("div", { class: "title", dir: "auto" }, sf.richText(truncate(text, 90)));
  const tipRow = (label, value) => h("div", { class: "row" }, h("span", { text: label }), h("b", { text: value }));

  // ------------------------------------------------------------ states

  function loading(el, text) {
    sf.fill(el, h("div", { class: "loading", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("span", { text: text || "Loading" })));
  }
  const emptyState = (title, body) => h("div", { class: "state" }, h("strong", { text: title }), body ? h("p", { text: body }) : null);
  function failure(el, error, retry) {
    sf.fill(
      el,
      h(
        "div",
        { class: "state", role: "alert" },
        h("strong", { text: "The graph could not load" }),
        h("p", { text: truncate(error && error.message ? error.message : error, 200) }),
        retry ? h("button", { class: "graph-btn", type: "button", text: "Try again", onclick: retry }) : null,
      ),
    );
  }

  // ------------------------------------------------------------ detail panel

  // Docked on the right of the stage; a bottom sheet on phones.
  // opts: api(node) -> detail, onNeighbor(id), onClose(), actions(node, say) -> [{label, run, primary, title}]
  function nodePanel(opts) {
    const body = h("div", { class: "graph-panel-body" });
    const root = h(
      "aside",
      { class: "graph-panel", hidden: true, "aria-label": "Element detail", tabIndex: -1 },
      h("button", { class: "graph-icon-btn graph-panel-close", type: "button", "aria-label": "Close detail", title: "Close", onclick: () => close() }, icon("close")),
      body,
    );
    let ticket = 0;
    let current = null;

    function close() {
      root.hidden = true;
      current = null;
      ticket += 1;
      if (opts.onClose) opts.onClose();
    }

    root.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        close();
      }
    });

    function neighbourButton(item, aside) {
      return h(
        "button",
        {
          type: "button",
          class: `graph-nbr${item.shared || item.fp ? " dim" : ""}`,
          title: truncate(plainLabel(item.value), 300),
          onclick: () => opts.onNeighbor(item.id),
        },
        h("span", { class: `ellipsis${monoFor(item.type, item.value) ? " mono" : ""}`, dir: "auto", text: plainLabel(item.value) }),
        h("em", { text: aside }),
      );
    }

    function group(title, items, aside) {
      const limit = 8;
      const list = h("ul", { class: "graph-nbrs" });
      const draw = (rows) => sf.fill(list, rows.map((item) => h("li", {}, neighbourButton(item, aside(item)))));
      draw(items.slice(0, limit));
      const more =
        items.length > limit
          ? h("button", {
              type: "button",
              class: "link-btn graph-more",
              text: `Show ${num(items.length - limit)} more`,
              onclick(event) {
                draw(items);
                event.currentTarget.remove();
              },
            })
          : null;
      return h("section", { class: "graph-panel-sec" }, h("h4", {}, h("span", { text: title }), h("span", { class: "graph-count", text: num(items.length) })), list, more);
    }

    // Sources first, then what was found from this, one group per type.
    function neighbourList(node) {
      const sources = node.neighbours.filter((item) => item.direction === "in");
      const found = new Map();
      for (const item of node.neighbours) {
        if (item.direction !== "out") continue;
        if (!found.has(item.typeLabel)) found.set(item.typeLabel, []);
        found.get(item.typeLabel).push(item);
      }
      const groups = [];
      if (sources.length) groups.push(group("Found from", sources, (item) => item.typeLabel));
      for (const [label, items] of [...found.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
        groups.push(group(label, items, (item) => item.relation));
      }
      if (node.neighbourTotal > node.neighbours.length) {
        groups.push(h("p", { class: "graph-note", text: `Listing ${num(node.neighbours.length)} of ${plural(node.neighbourTotal, "linked element")}.` }));
      }
      return groups;
    }

    function render(node) {
      const status = h("p", { class: "graph-panel-status", role: "status", hidden: true });
      const say = (text) => {
        status.hidden = !text;
        status.textContent = text || "";
      };
      const actions = opts.actions(node, say).map((action) =>
        h("button", { type: "button", class: `graph-btn${action.primary ? " primary" : ""}`, title: action.title || null, onclick: (event) => action.run(event.currentTarget) }, h("span", { text: action.label })),
      );
      const machine = monoFor(node.type, node.value);
      const full = node.value;
      const showsFull = full.length > node.label.length || /[\n\r]|<SFURL>/i.test(full);
      const attrs = [
        ["Event type", node.root ? node.types.join(", ") : node.type],
        ["Category", sf.sentence(String(node.category || "").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()))],
        ["Risk", String(node.risk)],
        ["Confidence", String(node.confidence)],
        ["Visibility", String(node.visibility)],
        ["Depth", node.depth === 0 ? "0, the scan target" : String(node.depth)],
        node.length > node.label.length ? ["Characters", num(node.length)] : null,
        ["Event IDs", node.hashes.slice(0, 3).join(", ") + (node.events > 3 ? ` and ${num(node.events - 3)} more` : "")],
        ["Node ID", node.id],
      ];
      const sources = node.sources || [];
      const moduleNames = node.modules.map((m) => m.name);
      sf.fill(
        body,
        h(
          "header",
          { class: "graph-panel-head" },
          h("span", { class: "graph-type", text: node.root ? `${node.typeLabel}, scan target` : node.typeLabel }),
          // a long value is shown folded below, so the heading only names it
          h("h3", { class: `break${machine ? " mono" : ""}`, dir: "auto" }, sf.richText(showsFull && full.length > 120 ? truncate(node.label, 64) : node.label)),
          showsFull ? h("div", { class: "graph-full" }, sf.value(full, { mono: machine || full.length > 280, fold: 280 })) : null,
          node.valueTruncated ? h("p", { class: "graph-note", text: `Showing the first ${num(full.length)} of ${num(node.length)} characters. Pivot shows it in full.` }) : null,
          node.shared ? h("p", { class: "graph-note", text: `A common value: found from ${plural(sources.length, "element")}. Sharing it does not mean they are related.` }) : null,
          node.fp ? h("p", { class: "graph-note", text: "Marked as a false positive." }) : null,
        ),
        h("div", { class: "graph-panel-actions" }, actions),
        status,
        h(
          "dl",
          { class: "graph-dl" },
          h("dt", { text: "First seen" }),
          h("dd", { text: minute(node.firstSeen) }),
          h("dt", { text: "Last seen" }),
          h("dd", { text: node.lastSeen ? `${minute(node.lastSeen)} (${ago(node.lastSeen)})` : "—" }),
          h("dt", { text: "Seen" }),
          h("dd", { text: plural(node.events || 1, "time") }),
          moduleNames.length ? h("dt", { text: moduleNames.length === 1 ? "Module" : "Modules" }) : null,
          moduleNames.length ? h("dd", { text: moduleNames.join(", ") }) : null,
          sources.length ? h("dt", { text: sources.length === 1 ? "Source" : "Sources" }) : null,
          sources.length
            ? h(
                "dd",
                {},
                h("button", { type: "button", class: "link-btn graph-source", dir: "auto", text: truncate(plainLabel(sources[0].value), 48), title: sources[0].typeLabel, onclick: () => opts.onNeighbor(sources[0].id) }),
                sources.length > 1 ? h("span", { class: "muted", text: ` and ${num(sources.length - 1)} more` }) : null,
              )
            : null,
        ),
        h(
          "section",
          { class: "graph-panel-sec" },
          h("h4", { text: "Attributes" }),
          h("dl", { class: "graph-dl" }, attrs.filter(Boolean).flatMap(([key, value]) => [h("dt", { text: key }), h("dd", { class: "mono break", text: truncate(value, 600) })])),
        ),
        neighbourList(node),
      );
    }

    async function show(id) {
      const mine = (ticket += 1);
      current = id;
      root.hidden = false;
      loading(body);
      try {
        const node = await opts.api(id);
        if (mine !== ticket) return null;
        render(node);
        return node;
      } catch (error) {
        if (mine !== ticket) return null;
        failure(body, error.status === 404 ? "This element is not in the scan any more." : error);
        return null;
      }
    }

    return {
      el: root,
      show,
      close,
      get current() {
        return current;
      },
    };
  }

  // ------------------------------------------------------------ the graph

  // ctx: { d3, scanId, stage, find, tools, status, route() -> node ID or "",
  //        onSelect(id or null), pivot(node detail) }
  sfGraph.mount = function mount(ctx) {
    const d3 = ctx.d3;
    const INK = token("--bg", "#0e0e0f");
    const RED = token("--accent", "#fb3f5f");
    const PAPER = token("--text", "#ececee");
    const stageEl = ctx.stage;
    stageEl.classList.add("graph-stage");

    const state = {
      nodes: [],
      links: [],
      byId: new Map(),
      hiddenTypes: new Set(),
      hiddenRelations: new Set(),
      clusterLabels: new Map(),
      root: null,
      roots: new Set(),
      truncated: false,
      selected: null,
      hover: null,
      term: "",
      matches: [],
      matchSet: new Set(),
      matchIndex: -1,
      path: null,
      pathFrom: null,
      frozen: false,
      labels: true,
      hulls: true,
      depth: 3,
      maxNodes: 800,
      expanded: new Set(),
      always: new Set(),
    };
    let transform = d3.zoomIdentity;
    let width = 0;
    let height = 0;
    let dirty = false;
    let tree = null;
    let fitted = false;
    let touched = false; // the reader has moved the view, so the layout stops refitting it
    let totals = null;
    let alive = true;
    let frames = 0; // drawn frames, read by test/acceptance for the frame rate
    let lastLabels = []; // label boxes of the last frame, which the hover card keeps clear of
    let lastPointer = null;

    const canvas = h("canvas", {
      class: "graph-canvas",
      tabIndex: 0,
      role: "application",
      "aria-label": "Scan graph. Plus and minus zoom, F fits, Escape clears. Find in graph selects a node; Browse lists every element.",
    });
    const paint = canvas.getContext("2d");

    const panel = nodePanel({
      api: (id) => sf.get("/scangraphnode", { id: ctx.scanId, node: id }),
      onNeighbor: focusNode,
      onClose() {
        state.selected = null;
        state.path = null;
        state.pathFrom = null;
        if (ctx.onSelect) ctx.onSelect(null);
        invalidate();
      },
      actions: (node, say) => [
        {
          label: "Pivot",
          primary: true,
          title: "Show every element with this value, and what was found from it, in Browse",
          run: () => ctx.pivot(node),
        },
        { label: "Expand", title: "Add what this links to in the scan", run: () => expand(node.id, say) },
        {
          label: "Path",
          title: "Show the shortest path from this to another node",
          run() {
            state.pathFrom = state.byId.get(node.id) || null;
            say(state.pathFrom ? `Select another node to show the path from this one.${coarse() ? "" : " Shift-click works too."}` : "Load this node into the graph first.");
          },
        },
        {
          label: "Copy",
          title: "Copy the whole value",
          async run(button) {
            const ok = await copyText(node.value);
            const label = button.querySelector("span");
            if (!label) return;
            label.textContent = ok ? "Copied" : "Copy failed";
            setTimeout(() => (label.textContent = "Copy"), 1200);
          },
        },
      ],
    });

    // -- toolbar ------------------------------------------------------------

    const searchInput = h("input", {
      type: "search",
      placeholder: "Find in graph",
      "aria-label": "Find a node in the graph",
      autocomplete: "off",
      spellcheck: false,
      oninput: () => setTerm(searchInput.value),
      onkeydown(event) {
        if (event.key === "Enter") {
          event.preventDefault();
          stepMatch(event.shiftKey ? -1 : 1);
        }
      },
    });
    const matchCount = h("span", { class: "graph-matches", "aria-live": "polite" });
    const iconButton = (name, label, onclick) => h("button", { type: "button", class: "graph-icon-btn", title: label, "aria-label": label, onclick }, icon(name));
    const textToggle = (label, title, get, set) => {
      const button = h("button", {
        type: "button",
        class: "graph-toggle",
        text: label,
        title,
        "aria-pressed": String(get()),
        onclick() {
          set(!get());
          button.setAttribute("aria-pressed", String(get()));
          invalidate();
        },
      });
      return button;
    };
    const select = (label, values, value, onchange) =>
      h(
        "label",
        { class: "graph-select" },
        h("span", { text: label }),
        h(
          "select",
          { onchange: (event) => onchange(Number(event.target.value)) },
          values.map((item) => h("option", { value: String(item), selected: item === value, text: num(item) })),
        ),
      );

    const freezeButton = h("button", {
      type: "button",
      class: "graph-toggle graph-action",
      title: "Freeze layout",
      "aria-label": "Freeze layout",
      "aria-pressed": "false",
      text: "Freeze",
      onclick: () => setFrozen(!state.frozen),
    });
    const filterButton = h("button", {
      type: "button",
      class: "graph-toggle graph-filter-btn",
      "aria-label": "Filters",
      "aria-expanded": "false",
      text: "Filters",
      onclick() {
        const open = rail.classList.toggle("open");
        tools.classList.toggle("open", open);
        filterButton.setAttribute("aria-expanded", String(open));
      },
    });

    const tools = ctx.tools;
    tools.classList.add("graph-tools");
    sf.fill(
      tools,
      h(
        "div",
        { class: "graph-tool-group" },
        select("Depth", [1, 2, 3, 4, 5, 6, 7, 8], state.depth, (value) => ((state.depth = value), load())),
        select("Nodes", [400, 800, 1500, 3000, 5000], state.maxNodes, (value) => ((state.maxNodes = value), load())),
      ),
      h(
        "div",
        { class: "graph-tool-group" },
        textToggle("Labels", "Show labels", () => state.labels, (value) => (state.labels = value)),
        textToggle("Hulls", "Show cluster hulls", () => state.hulls, (value) => (state.hulls = value)),
      ),
      h(
        "div",
        { class: "graph-tool-group" },
        freezeButton,
        h("button", { type: "button", class: "graph-toggle graph-action", title: "Fit to view", "aria-label": "Fit to view", text: "Fit", onclick: () => fit(true) }),
      ),
    );
    sf.fill(ctx.find, h("label", { class: "filter graph-search" }, icon("search"), searchInput), matchCount, filterButton);
    sf.clearable(searchInput);
    ctx.find.classList.add("graph-find");

    // -- filter rail ----------------------------------------------------------

    const TYPE_ROWS = 12;
    let railOpen = false;
    const typeList = h("ul", { class: "graph-filters" });
    const relationList = h("ul", { class: "graph-filters" });
    const setAll = (hidden, keys, on) => {
      hidden.clear();
      if (!on) for (const key of keys) hidden.add(key);
      renderFilters();
      afterFilter();
    };
    const railSection = (title, list, hidden, keys) =>
      h(
        "section",
        {},
        h(
          "h3",
          {},
          h("span", { text: title }),
          h(
            "span",
            { class: "graph-all" },
            h("button", { type: "button", text: "All", "aria-label": `Show all ${title.toLowerCase()}`, onclick: () => setAll(hidden, keys(), true) }),
            h("button", { type: "button", text: "None", "aria-label": `Hide all ${title.toLowerCase()}`, onclick: () => setAll(hidden, keys(), false) }),
          ),
        ),
        list,
      );
    const rail = h(
      "div",
      { class: "graph-rail" },
      railSection("Types", typeList, state.hiddenTypes, () => new Set(state.nodes.map((node) => node.type))),
      railSection("Relations", relationList, state.hiddenRelations, () => new Set(state.links.map((link) => link.relation))),
      h(
        "section",
        { class: "graph-legend" },
        h("h3", { text: "Legend" }),
        h("p", {}, h("i", { class: "graph-line" }), "Observed"),
        h("p", {}, h("i", { class: "graph-line dash" }), "Association"),
        h("p", {}, h("i", { class: "graph-ring" }), "Scan target"),
        h("p", {
          class: "graph-help",
          text: coarse()
            ? "Double-tap a node to expand it. Path in the detail shows the way to a second node. Relations name the module that found each link."
            : "Double-click a node to expand it. Shift-click a second node to show the path. Relations name the module that found each link.",
        }),
      ),
    );

    const stats = h("div", { class: "graph-stats", "aria-live": "polite", hidden: true });
    const zoomButtons = h("div", { class: "graph-zoom" }, iconButton("plus", "Zoom in", () => zoomBy(1.5)), iconButton("minus", "Zoom out", () => zoomBy(1 / 1.5)));
    const empty = h("div", { class: "graph-empty", hidden: true });
    // the panel comes before the zoom and the stats, which hide while it is open
    stageEl.replaceChildren(canvas, rail, empty, panel.el, stats, zoomButtons);

    // With nothing to draw, the tools that act on the drawing are switched off.
    function setIdle(idle) {
      zoomButtons.hidden = idle;
      searchInput.disabled = idle;
      for (const button of tools.querySelectorAll(".graph-toggle")) button.disabled = idle;
      if (idle) tooltip.hide();
    }

    function isVisible(node) {
      return !state.hiddenTypes.has(node.type);
    }
    function linkVisible(link) {
      return !state.hiddenRelations.has(link.relation) && isVisible(link.source) && isVisible(link.target);
    }
    const isBig = () => state.nodes.length > BIG;

    function renderFilters() {
      const types = d3.rollup(state.nodes, (rows) => rows.length, (node) => node.type);
      const label = new Map(state.nodes.map((node) => [node.type, node.typeLabel]));
      const ordered = [...types.keys()].sort((a, b) => {
        const fa = FAMILY_ORDER.indexOf(familyOf(a));
        const fb = FAMILY_ORDER.indexOf(familyOf(b));
        return fa - fb || types.get(b) - types.get(a) || String(label.get(a)).localeCompare(String(label.get(b)));
      });
      // Long type lists fold to their first TYPE_ROWS, so Relations stays in view;
      // a type that is switched off always stays listed.
      const folded = !railOpen && ordered.length > TYPE_ROWS + 2;
      const listed = folded ? ordered.filter((type, index) => index < TYPE_ROWS || state.hiddenTypes.has(type)) : ordered;
      const more = ordered.length - listed.length;
      sf.fill(
        typeList,
        listed.map((type) =>
          h(
            "li",
            {},
            h(
              "button",
              {
                type: "button",
                class: "graph-filter",
                title: `${label.get(type) || type} (${type})`,
                "aria-pressed": String(!state.hiddenTypes.has(type)),
                onclick() {
                  if (state.hiddenTypes.has(type)) state.hiddenTypes.delete(type);
                  else state.hiddenTypes.add(type);
                  renderFilters();
                  afterFilter();
                },
              },
              typeKey(familyOf(type, (state.nodes.find((node) => node.type === type) || {}).category)),
              h("span", { class: "graph-name", text: label.get(type) || type }),
              h("span", { class: "graph-count", text: num(types.get(type)) }),
            ),
          ),
        ),
        ordered.length > TYPE_ROWS + 2 && (railOpen || more > 0)
          ? h(
              "li",
              {},
              h("button", {
                type: "button",
                class: "graph-fold",
                "aria-expanded": String(railOpen),
                text: railOpen ? "Show fewer" : `Show ${num(more)} more`,
                onclick() {
                  railOpen = !railOpen;
                  renderFilters();
                },
              }),
            )
          : null,
      );
      const relations = d3.rollup(state.links, (rows) => ({ n: rows.length, derived: rows.every((link) => link.derived) }), (link) => link.relation);
      const names = [...relations.keys()].sort(
        (a, b) => relations.get(a).derived - relations.get(b).derived || relations.get(b).n - relations.get(a).n || a.localeCompare(b),
      );
      sf.fill(
        relationList,
        names.map((relation) =>
          h(
            "li",
            {},
            h(
              "button",
              {
                type: "button",
                class: "graph-filter",
                "aria-pressed": String(!state.hiddenRelations.has(relation)),
                onclick() {
                  if (state.hiddenRelations.has(relation)) state.hiddenRelations.delete(relation);
                  else state.hiddenRelations.add(relation);
                  renderFilters();
                  afterFilter();
                },
              },
              h("i", { class: `graph-line${relations.get(relation).derived ? " dash" : ""}` }),
              h("span", { class: "graph-name", text: relation }),
              h("span", { class: "graph-count", text: num(relations.get(relation).n) }),
            ),
          ),
        ),
      );
    }

    // One line under the drawing says what is drawn. Filtered: what the filters
    // leave of the loaded nodes. Otherwise: how much of the scan is loaded.
    function renderStats() {
      const loaded = state.nodes.length;
      stats.hidden = loaded < 2;
      if (loaded < 2) return;
      const nodes = state.nodes.filter(isVisible).length;
      const links = state.links.filter(linkVisible).length;
      const total = totals && totals.nodes > loaded ? totals.nodes : loaded;
      const narrow = width && width < 600;
      let text;
      if (nodes < loaded || links < state.links.length) {
        const hidden = [loaded > nodes ? plural(loaded - nodes, "node") : null, state.links.length > links ? plural(state.links.length - links, "edge") : null].filter(Boolean);
        text = `${plural(nodes, "node")}, ${plural(links, "edge")}${narrow ? "" : `; the filters hide ${hidden.join(" and ")}`}.`;
      } else if (total > loaded) {
        // the node limit, or else the depth, is what leaves the rest out
        const why = state.truncated ? ` The nearest to the target at depth ${state.depth}; raise Nodes for more.` : ` Those within depth ${state.depth}; raise Depth for more.`;
        text = `${num(loaded)} of ${plural(total, "node")}, ${plural(links, "edge")}.${narrow ? "" : why}`;
      } else {
        text = `${plural(nodes, "node")}, ${plural(links, "edge")}.`;
      }
      if (isBig() && !narrow) text += " Large graph: simplified drawing.";
      stats.textContent = text;
    }

    function afterFilter() {
      tree = null;
      if (state.selected && !isVisible(state.selected)) panel.close();
      computeMatches();
      renderStats();
      invalidate();
    }

    // -- simulation -----------------------------------------------------------

    // A cluster pulls its members together once it has a hull's worth of them
    // (three); a lone affiliate or similar domain floats like any other node.
    let anchors = new Map();
    const anchored = (node) => !!node.cluster && anchors.has(node.cluster);

    const simulation = d3
      .forceSimulation()
      .alphaDecay(0.03)
      .velocityDecay(0.42)
      .force("charge", d3.forceManyBody().strength(-85).distanceMax(420).theta(0.95))
      .force(
        "link",
        d3
          .forceLink()
          .id((node) => node.id)
          .distance((link) => (link.derived ? 90 : 46))
          .strength((link) => (link.derived ? 0.03 : link.shared ? 0.05 : 0.5)),
      )
      .force("collide", d3.forceCollide((node) => nodeRadius(node) + 9).iterations(2))
      .force("x", d3.forceX(0).strength((node) => (anchored(node) ? 0.1 : 0.03)))
      .force("y", d3.forceY(0).strength((node) => (anchored(node) ? 0.1 : 0.03)))
      .force("cluster", clusterForce)
      .stop()
      .on("tick", () => {
        tree = null;
        invalidate();
      })
      .on("end", () => {
        if (!touched && !state.selected) fit(true);
      });

    // Pulls cluster members together so that hulls stay readable.
    function clusterForce(alpha) {
      const centres = new Map();
      for (const node of state.nodes) {
        if (!node.cluster) continue;
        const centre = centres.get(node.cluster) || { x: 0, y: 0, n: 0 };
        centre.x += node.x;
        centre.y += node.y;
        centre.n += 1;
        centres.set(node.cluster, centre);
      }
      for (const node of state.nodes) {
        const centre = node.cluster && centres.get(node.cluster);
        if (!centre || centre.n < 3) continue;
        node.vx += (centre.x / centre.n - node.x) * alpha * 0.09;
        node.vy += (centre.y / centre.n - node.y) * alpha * 0.09;
      }
    }

    // Spreads clusters on an ellipse wider than tall, so that hulls do not stack and
    // common values settle between them.
    function placeAnchors() {
      const sizes = d3.rollups(state.nodes.filter((node) => node.cluster), (rows) => rows.length, (node) => node.cluster).filter(([, n]) => n >= 3);
      sizes.sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
      anchors = new Map();
      const radius = sizes.length > 1 ? 34 * Math.sqrt(state.nodes.length) : 0;
      const wide = Math.min(1.9, Math.max(1, width / (height || 1)));
      const clustered = d3.sum(sizes, ([, n]) => n);
      if (sizes.length > 1 && sizes[0][1] >= clustered * 0.6) {
        // One cluster holds most of the graph, as a scan of one domain does: it
        // takes the middle and the others ring it, just clear of its edge.
        const disc = (n) => 17 * Math.sqrt(n);
        const rest = sizes.slice(1);
        anchors.set(sizes[0][0], [0, 0]);
        rest.forEach(([id, n], index) => {
          const angle = (index / rest.length) * Math.PI * 2 + Math.PI;
          const distance = disc(sizes[0][1]) + disc(n) + 90;
          anchors.set(id, [Math.cos(angle) * distance * Math.min(wide, 1.4), Math.sin(angle) * distance]);
        });
      } else {
        sizes.forEach(([id], index) => {
          const angle = (index / sizes.length) * Math.PI * 2;
          anchors.set(id, [Math.cos(angle) * radius * wide, Math.sin(angle) * radius]);
        });
      }
      simulation.force("x").x((node) => (anchors.get(node.cluster) || [0])[0]).strength((node) => (anchored(node) ? 0.1 : 0.03));
      simulation.force("y").y((node) => (anchors.get(node.cluster) || [0, 0])[1]).strength((node) => (anchored(node) ? 0.1 : 0.03));
      // the six hubs are always labelled, common values included: a shared
      // banner or certificate is often the most telling cross-link
      const ranked = state.nodes.filter((node) => !state.roots.has(node.id)).sort((a, b) => b.degree - a.degree || String(a.id).localeCompare(String(b.id)));
      state.always = new Set(ranked.slice(0, 6));
    }

    function adopt(payload, seedNear) {
      let added = 0;
      for (const cluster of payload.clusters || []) state.clusterLabels.set(cluster.id, cluster.label);
      for (const raw of payload.nodes || []) {
        if (state.byId.has(raw.id)) {
          const known = state.byId.get(raw.id);
          Object.assign(known, raw);
          known._labels = null;
          continue;
        }
        const node = { ...raw };
        if (seedNear) {
          const angle = Math.random() * Math.PI * 2;
          node.x = seedNear.x + Math.cos(angle) * 30;
          node.y = seedNear.y + Math.sin(angle) * 30;
        }
        state.nodes.push(node);
        state.byId.set(node.id, node);
        added += 1;
      }
      const seen = new Set(state.links.map(linkKey));
      for (const raw of payload.links || []) {
        const source = typeof raw.source === "string" ? raw.source : raw.source.id;
        const target = typeof raw.target === "string" ? raw.target : raw.target.id;
        const key = `${source}\u0000${target}\u0000${raw.relation}`;
        const a = state.byId.get(source);
        const b = state.byId.get(target);
        if (seen.has(key) || !a || !b) continue;
        seen.add(key);
        state.links.push({ ...raw, source: a, target: b, shared: a.shared || b.shared });
      }
      return added;
    }

    function linkKey(link) {
      return `${link.source.id}\u0000${link.target.id}\u0000${link.relation}`;
    }

    // Above BIG the collision force runs one pass per tick instead of two and the
    // charge approximates far nodes more coarsely: at that density it looks the
    // same and the tick costs about half.
    function tune() {
      simulation.force("collide").iterations(isBig() ? 1 : 2);
      simulation.force("charge").theta(isBig() ? 1.4 : 0.95);
      simulation.alphaDecay(isBig() ? 0.06 : 0.03);
    }

    function restart(alpha) {
      simulation.nodes(state.nodes);
      simulation.force("link").links(state.links);
      tune();
      placeAnchors();
      tree = null;
      if (state.frozen) return invalidate();
      simulation.alpha(alpha);
      if (reducedMotion()) {
        simulation.tick(120);
        invalidate();
      } else simulation.restart();
      return undefined;
    }

    async function load() {
      simulation.stop();
      Object.assign(state, { nodes: [], links: [], selected: null, hover: null, path: null, pathFrom: null, matches: [], matchSet: new Set(), matchIndex: -1 });
      state.byId = new Map();
      state.expanded = new Set();
      state.clusterLabels = new Map();
      if (!panel.el.hidden) panel.close();
      fitted = false;
      touched = false;
      empty.hidden = false;
      loading(empty, "Loading graph");
      renderFilters();
      stats.textContent = "";
      stats.hidden = true;
      invalidate();
      try {
        const payload = await sf.get("/scangraph", { id: ctx.scanId, depth: state.depth, maxnodes: state.maxNodes });
        if (!alive) return;
        totals = payload.totals || null;
        adopt(payload);
        state.root = payload.root;
        state.roots = new Set(payload.root ? [payload.root] : []);
        state.truncated = !!payload.truncated;
        if (state.nodes.length < 2) {
          setIdle(true);
          sf.fill(
            empty,
            emptyState(
              "Nothing to draw yet",
              sf.isRunning(ctx.status()) ? "Elements appear here as the modules find them. Refresh to update." : "The graph links each element to what it was found from, and this scan found nothing past its target.",
            ),
          );
          empty.classList.add("quiet");
          renderFilters();
          renderStats();
          invalidate();
          return;
        }
        empty.hidden = true;
        setIdle(false);
        renderFilters();
        renderStats();
        simulation.nodes(state.nodes);
        simulation.force("link").links(state.links);
        tune();
        placeAnchors();
        simulation.alpha(1);
        const ticks = state.nodes.length > 3000 ? 30 : isBig() ? 70 : 240;
        for (let i = 0; i < ticks; i += 1) simulation.tick();
        fit(false);
        if (!reducedMotion() && !state.frozen) simulation.alpha(0.08).restart();
        const route = ctx.route ? ctx.route() : "";
        if (route) focusNode(route).catch(() => panel.show(route));
      } catch (error) {
        if (!alive) return;
        empty.hidden = false;
        failure(empty, error, load);
      }
    }

    // -- drawing --------------------------------------------------------------

    function invalidate() {
      if (dirty || !alive) return;
      dirty = true;
      requestAnimationFrame(() => {
        dirty = false;
        if (!alive) return;
        draw(paint, width, height, transform, devicePixelRatio || 1);
        frames += 1;
        if (state.hover && lastPointer) tooltip.move(lastPointer, labelBoxesOnPage());
      });
    }

    function labelBoxesOnPage() {
      const box = canvas.getBoundingClientRect();
      return lastLabels.map((b) => ({ x: b.x + box.left, x2: b.x2 + box.left, y: b.y + box.top, y2: b.y2 + box.top }));
    }

    function neighbourhood() {
      const anchor = state.hover || state.selected;
      if (!anchor) return null;
      const near = new Set([anchor]);
      let edges = 0;
      for (const link of state.links) {
        if (link.source !== anchor && link.target !== anchor) continue;
        near.add(link.source === anchor ? link.target : link.source);
        if (linkVisible(link)) edges += 1;
      }
      return { anchor, near, edges };
    }

    function drawHulls(g, view, k) {
      const groups = d3.group(state.nodes.filter((node) => node.cluster && isVisible(node)), (node) => node.cluster);
      const curve = d3.line().curve(d3.curveCatmullRomClosed.alpha(0.6)).context(g);
      const titles = [];
      for (const [id, members] of groups) {
        if (members.length < 3) continue;
        const hull = d3.polygonHull(members.map((node) => [node.x, node.y]));
        if (!hull) continue;
        const [cx, cy] = d3.polygonCentroid(hull);
        const pad = 22 + 6 / k;
        const points = hull.map(([x, y]) => {
          const length = Math.hypot(x - cx, y - cy) || 1;
          return [x + ((x - cx) / length) * pad, y + ((y - cy) / length) * pad];
        });
        const active = state.selected && state.selected.cluster === id;
        g.beginPath();
        curve(points);
        g.fillStyle = "rgba(255,255,255,.02)";
        g.fill();
        g.lineWidth = 1 / k;
        g.strokeStyle = active ? "rgba(255,255,255,.4)" : "rgba(255,255,255,.1)";
        g.stroke();
        const top = points.reduce((best, point) => (point[1] < best[1] ? point : best), points[0]);
        titles.push({ id, x: top[0], y: top[1], n: members.length });
      }
      return titles;
    }

    function linkStyle(g, link, focus, k, big) {
      const onPath = state.path && state.path.links.has(link);
      const touching = focus && (link.source === focus.anchor || link.target === focus.anchor);
      let alpha = link.shared ? 0.05 : link.derived ? 0.3 : 0.2;
      if (focus && !touching) alpha *= 0.3;
      // an element with hundreds of edges would light up as a starburst
      if (touching) alpha = focus.edges <= 24 ? 0.85 : Math.max(0.3, 0.85 * Math.sqrt(24 / focus.edges));
      if (state.path && !onPath) alpha = Math.min(alpha, 0.05);
      g.strokeStyle = onPath ? PAPER : `rgba(255,255,255,${alpha})`;
      g.lineWidth = (onPath ? 2 : touching ? 1.2 : big ? 0.5 : 0.8) / k;
      if (!big) g.setLineDash(link.derived ? [4 / k, 4 / k] : []);
    }

    function drawNode(g, node, focus, scale) {
      const radius = nodeRadius(node);
      const dimmed =
        (focus && !focus.near.has(node)) ||
        (state.term && !state.matchSet.has(node)) ||
        (state.path && !state.path.nodes.has(node));
      g.globalAlpha = dimmed ? 0.14 : node.fp ? 0.4 : node.shared ? 0.72 : 1;
      const family = familyOf(node.type, node.category);
      const colour = familyColour(family);
      const unitPx = (scale.dpr * screenRadius(node, scale.k, scale.big)) / radius;
      g.setTransform(unitPx, 0, 0, unitPx, scale.e + node.x * scale.a, scale.f + node.y * scale.a);
      // a dark disc keeps edges out of the pictogram
      g.beginPath();
      g.arc(0, 0, radius, 0, Math.PI * 2);
      g.fillStyle = INK;
      g.fill();
      if (state.nodes.length > BIG) {
        g.fillStyle = colour;
        g.beginPath();
        g.arc(0, 0, radius * 0.6, 0, Math.PI * 2);
        g.fill();
      } else {
        const unit = (radius * 2 * 0.86) / GLYPH_UNITS;
        g.save();
        g.scale(unit, unit);
        g.translate(-GLYPH_UNITS / 2, -GLYPH_UNITS / 2);
        g.strokeStyle = colour;
        g.lineWidth = GLYPH_STROKE / unit;
        g.lineCap = "round";
        g.lineJoin = "round";
        g.stroke(familyPath(family));
        g.restore();
      }
      // ring widths and gaps stay the same on screen whatever the mark's size
      const px = scale.dpr / unitPx;
      const ring = (colourName, extra, dash) => {
        g.beginPath();
        g.arc(0, 0, radius + extra * px, 0, Math.PI * 2);
        g.strokeStyle = colourName;
        g.lineWidth = 1.5 * px;
        g.setLineDash(dash ? dash.map((d) => d * px) : []);
        g.stroke();
        g.setLineDash([]);
      };
      if (state.roots.has(node.id)) ring(RED, 4);
      // the selected element takes the accent too, dashed so it never reads as the target
      if (node === state.selected) ring(RED, state.roots.has(node.id) ? 8 : 5, [3, 2.5]);
      else if (state.term && state.matches[state.matchIndex] === node) ring(PAPER, 5);
      else if (state.term && state.matchSet.has(node)) ring("rgba(255,255,255,.6)", 4);
      g.globalAlpha = 1;
    }

    // A big graph's dots, batched: one path per colour and opacity instead of a
    // transform and two fills per node. Same marks as drawNode draws above BIG.
    function drawDots(g, scale, marked) {
      const discs = new Path2D();
      const groups = new Map();
      for (const node of state.nodes) {
        if (!isVisible(node) || marked(node)) continue;
        const radius = screenRadius(node, scale.k, true) * scale.dpr;
        const x = scale.e + node.x * scale.a;
        const y = scale.f + node.y * scale.a;
        discs.moveTo(x + radius, y);
        discs.arc(x, y, radius, 0, Math.PI * 2);
        const dimmed = (state.term && !state.matchSet.has(node)) || (state.path && !state.path.nodes.has(node));
        const alpha = dimmed ? 0.14 : node.fp ? 0.4 : node.shared ? 0.72 : 1;
        const colour = familyColour(familyOf(node.type, node.category));
        const key = `${colour}\u0000${alpha}`;
        if (!groups.has(key)) groups.set(key, { colour, alpha, path: new Path2D() });
        const dot = groups.get(key).path;
        dot.moveTo(x + radius * 0.6, y);
        dot.arc(x, y, radius * 0.6, 0, Math.PI * 2);
      }
      g.setTransform(1, 0, 0, 1, 0, 0);
      g.fillStyle = INK;
      g.fill(discs);
      for (const { colour, alpha, path } of groups.values()) {
        g.globalAlpha = alpha;
        g.fillStyle = colour;
        g.fill(path);
      }
      g.globalAlpha = 1;
    }

    // self: a node whose own mark does not count against its label
    const overlaps = (box, list, self) =>
      list.some((other) => (!self || other.node !== self) && box.x < other.x2 && box.x2 > other.x && box.y < other.y2 && box.y2 > other.y);

    // The text of a label on a knockout of the page colour, so edges and hull
    // lines never run through it.
    function labelText(g, text, box, alpha, colour) {
      g.globalAlpha = alpha * 0.82;
      g.fillStyle = INK;
      g.fillRect(box.x, box.y + 1, box.x2 - box.x, box.y2 - box.y - 2);
      g.globalAlpha = alpha;
      g.lineWidth = 4;
      g.strokeStyle = INK;
      g.strokeText(text, box.tx, box.ty);
      g.fillStyle = colour;
      g.fillText(text, box.tx, box.ty);
    }

    // Labels go in one greedy pass, most important first; none lands on another.
    // Forced labels (what the reader points at, the target, the current match)
    // always draw. Priority labels (the hubs, a path, a few matches, the
    // neighbours of the hovered or selected element) may cover other marks but
    // never another label. The rest show from 1.9x zoom where there is room.
    function drawLabels(g, view, focus, big, bounds, reserved) {
      const k = view.k;
      const taken = (reserved || []).slice();
      const fewMatches = state.matches.length <= 24;
      const forced = (node) => node === state.selected || node === state.hover || state.roots.has(node.id) || state.matches[state.matchIndex] === node;
      const priority = (node) =>
        forced(node) ||
        (state.path && state.path.nodes.has(node)) ||
        (fewMatches && state.matchSet.has(node)) ||
        (focus && focus.near.has(node)) ||
        (state.labels && !big && state.always.has(node));
      const matched = (node) => state.term && state.matchSet.has(node);
      const wanted = (node) => {
        if (priority(node) || matched(node)) return true;
        if (!state.labels || big) return false;
        return k >= 1.9;
      };
      const rank = (node) => (forced(node) ? 3 : priority(node) ? 2 : matched(node) ? 1 : 0);
      const candidates = state.nodes.filter((node) => isVisible(node) && wanted(node)).sort((a, b) => rank(b) - rank(a) || b.degree - a.degree);
      // Marks count as taken space, so a label does not land on another node.
      const marks = big
        ? []
        : state.nodes.filter(isVisible).map((node) => {
            const radius = screenRadius(node, k, big) + 1;
            const x = view.x + node.x * k;
            const y = view.y + node.y * k;
            return { node, x: x - radius, y: y - radius, x2: x + radius, y2: y + radius };
          });
      g.font = `400 11.5px ${SANS}`;
      g.textBaseline = "middle";
      g.textAlign = "start";
      g.lineJoin = "round";
      for (const node of candidates.slice(0, 260)) {
        const text = canvasLabel(node, 30);
        const measured = g.measureText(text).width;
        const offset = screenRadius(node, k, big) + 6;
        const px = view.x + node.x * k;
        const y = view.y + node.y * k;
        if (px > bounds.w + 4 || y < -8 || y > bounds.h + 8 || px < -4) continue;
        const place = (x, ly) => ({ node, x: x - 3, y: ly - 8, x2: x + measured + 3, y2: ly + 8, tx: x, ty: ly });
        const spots = [
          place(px + offset, y),
          place(px - offset - measured, y),
          place(px - measured / 2, y - offset - 5),
          place(px - measured / 2, y + offset + 5),
        ].filter((box) => box.x >= 2 && box.x2 <= bounds.w - 2);
        const clear = (box) => !overlaps(box, taken) && !overlaps(box, marks, node);
        const faint = (focus && !focus.near.has(node)) || (state.term && !state.matchSet.has(node));
        // a hub outside the hovered or selected neighbourhood only labels where it has room
        const level = faint && !forced(node) ? Math.min(rank(node), 1) : rank(node);
        let box = spots.find(clear);
        if (!box && level >= 2) box = spots.find((spot) => !overlaps(spot, taken));
        if (!box && level === 3) box = spots[0];
        if (!box) continue;
        taken.push(box);
        const hub = state.always.has(node);
        labelText(g, text, box, faint ? 0.3 : node.fp ? 0.45 : node.shared && !hub && level < 2 ? 0.6 : 1, level >= 2 ? "#f5f5f5" : "#bdbdbd");
      }
      g.globalAlpha = 1;
      return { taken, marks };
    }

    // Relation names on the edges of the hovered or selected element: all of
    // them when there are a few, otherwise only the edge to the hovered
    // neighbour of the selected element. Each goes through the same collision
    // pass as the labels and is dropped when it would cover one.
    function drawEdgeLabels(g, view, focus, links, placed, bounds) {
      const k = view.k;
      if (!focus || !focus.anchor || k <= 0.9) return;
      const incident = links.filter((link) => link.source === focus.anchor || link.target === focus.anchor);
      let shown = incident;
      if (incident.length > 12) {
        const other = state.hover && state.selected && state.hover !== state.selected ? state.hover : null;
        shown = other ? links.filter((link) => (link.source === state.selected && link.target === other) || (link.target === state.selected && link.source === other)) : [];
      }
      if (!shown.length) return;
      g.font = `400 10px ${SANS}`;
      g.textBaseline = "middle";
      g.textAlign = "start";
      for (const link of shown) {
        const x = view.x + ((link.source.x + link.target.x) / 2) * k;
        const y = view.y + ((link.source.y + link.target.y) / 2) * k;
        const text = truncate(plainLabel(link.relation), 40);
        const width = g.measureText(text).width;
        const box = { x: x - width / 2 - 3, x2: x + width / 2 + 3, y: y - 7, y2: y + 7, tx: x - width / 2, ty: y };
        if (box.x2 - box.x > Math.hypot((link.source.x - link.target.x) * k, (link.source.y - link.target.y) * k) - 12) continue;
        if (box.x < 2 || box.x2 > bounds.w - 2 || box.y < 2 || box.y2 > bounds.h - 2 || overlaps(box, placed.taken) || overlaps(box, placed.marks)) continue;
        placed.taken.push(box);
        labelText(g, text, box, 1, "#9a9a9a");
      }
      g.globalAlpha = 1;
    }

    function draw(g, w, h_, view, dpr) {
      if (!w || !h_) return;
      const big = isBig();
      const focus = big ? null : neighbourhood();
      const k = view.k;
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.fillStyle = INK;
      g.fillRect(0, 0, w, h_);
      g.setTransform(dpr * k, 0, 0, dpr * k, dpr * view.x, dpr * view.y);

      const titles = state.hulls && !big ? drawHulls(g, view, k) : [];

      g.lineCap = "round";
      const links = state.links.filter(linkVisible);
      if (big) {
        g.beginPath();
        for (const link of links) {
          g.moveTo(link.source.x, link.source.y);
          g.lineTo(link.target.x, link.target.y);
        }
        g.strokeStyle = "rgba(255,255,255,.1)";
        g.lineWidth = 0.5 / k;
        g.stroke();
        if (state.path) {
          g.beginPath();
          for (const link of state.path.links) {
            g.moveTo(link.source.x, link.source.y);
            g.lineTo(link.target.x, link.target.y);
          }
          g.strokeStyle = PAPER;
          g.lineWidth = 2 / k;
          g.stroke();
        }
      } else {
        for (const link of links) {
          g.beginPath();
          g.moveTo(link.source.x, link.source.y);
          g.lineTo(link.target.x, link.target.y);
          linkStyle(g, link, focus, k, big);
          g.stroke();
        }
        g.setLineDash([]);
      }

      const scale = { a: dpr * k, dpr, k, big, e: dpr * view.x, f: dpr * view.y };
      // marked nodes go last, so their rings stay on top of a dense cluster
      const marked = (node) => state.roots.has(node.id) || node === state.selected || node === state.hover || (state.term && state.matchSet.has(node));
      if (big) drawDots(g, scale, marked);
      else for (const node of state.nodes) if (isVisible(node) && !marked(node)) drawNode(g, node, focus, scale);
      for (const node of state.nodes) if (isVisible(node) && marked(node)) drawNode(g, node, focus, scale);

      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      // hull names take their place first, so no label lands on one
      g.font = `500 10px ${SANS}`;
      const named = titles.map((title) => {
        const text = truncate(plainLabel(state.clusterLabels.get(title.id) || title.id), 30);
        const measured = g.measureText(text).width;
        const x = Math.max(8, Math.min(w - measured - 8, view.x + title.x * k - measured / 2));
        const y = Math.max(14, view.y + title.y * k - 5);
        return { text, x: x - 3, x2: x + measured + 3, y: y - 10, y2: y + 4, tx: x, ty: y };
      });
      const placed = drawLabels(g, view, focus, big, { w, h: h_ }, named);
      drawEdgeLabels(g, view, focus, links, placed, { w, h: h_ });
      if (named.length) {
        g.font = `500 10px ${SANS}`;
        g.textBaseline = "alphabetic";
        g.textAlign = "start";
        for (const title of named) {
          g.lineWidth = 4;
          g.strokeStyle = INK;
          g.strokeText(title.text, title.tx, title.ty);
          g.fillStyle = "#7d7d7d";
          g.fillText(title.text, title.tx, title.ty);
        }
      }
      if (g === paint) lastLabels = placed.taken;
    }

    // -- interaction ----------------------------------------------------------

    function nearest(px, py) {
      tree =
        tree ||
        d3
          .quadtree()
          .x((node) => node.x)
          .y((node) => node.y)
          .addAll(state.nodes.filter(isVisible));
      const [x, y] = transform.invert([px, py]);
      const reach = Math.max(14, 16 / transform.k) * (coarse() ? 1.6 : 1);
      return tree.find(x, y, reach) || null;
    }

    const zoom = d3
      .zoom()
      .scaleExtent([0.06, 8])
      .on("zoom", (event) => {
        transform = event.transform;
        if (event.sourceEvent) touched = true;
        invalidate();
      });

    const drag = d3
      .drag()
      .container(canvas)
      .subject((event) => nearest(event.x, event.y))
      .on("start", (event) => {
        tooltip.hide();
        event.subject.fx = event.subject.x;
        event.subject.fy = event.subject.y;
        if (!state.frozen) simulation.alphaTarget(0.15).restart();
      })
      .on("drag", (event) => {
        const [x, y] = transform.invert(d3.pointer(event, canvas));
        event.subject.fx = x;
        event.subject.fy = y;
        if (state.frozen) {
          event.subject.x = x;
          event.subject.y = y;
          tree = null;
          invalidate();
        }
      })
      .on("end", (event) => {
        simulation.alphaTarget(0);
        if (!state.frozen) {
          event.subject.fx = null;
          event.subject.fy = null;
        }
      });

    const surface = d3.select(canvas);
    surface.call(drag).call(zoom).on("dblclick.zoom", null);

    canvas.addEventListener("pointermove", (event) => {
      if (event.buttons || event.pointerType === "touch") return;
      const box = canvas.getBoundingClientRect();
      const node = nearest(event.clientX - box.left, event.clientY - box.top);
      if (node !== state.hover) {
        state.hover = node;
        canvas.style.cursor = node ? "pointer" : "grab";
        invalidate();
      }
      lastPointer = node ? { clientX: event.clientX, clientY: event.clientY } : null;
      if (node) {
        tooltip.show(
          event,
          tipTitle(node.value),
          tipRow(node.typeLabel, plural(node.degree, "link")),
          node.root ? tipRow("Scan target", "yes") : null,
          node.shared ? tipRow("Common value", "yes") : null,
          node.fp ? tipRow("False positive", "yes") : null,
        );
        tooltip.move(event, labelBoxesOnPage());
      } else tooltip.hide();
    });
    canvas.addEventListener("pointerleave", () => {
      state.hover = null;
      lastPointer = null;
      tooltip.hide();
      invalidate();
    });
    canvas.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const box = canvas.getBoundingClientRect();
      const node = nearest(event.clientX - box.left, event.clientY - box.top);
      if (!node) {
        if (state.selected) panel.close();
        return;
      }
      const from = state.pathFrom || (event.shiftKey ? state.selected : null);
      if (from && from !== node) {
        state.pathFrom = null;
        findPath(from, node);
        return;
      }
      select_(node);
    });
    canvas.addEventListener("dblclick", (event) => {
      const box = canvas.getBoundingClientRect();
      const node = nearest(event.clientX - box.left, event.clientY - box.top);
      if (node) expand(node.id);
    });
    canvas.addEventListener("keydown", (event) => {
      const actions = {
        "+": () => zoomBy(1.5),
        "=": () => zoomBy(1.5),
        "-": () => zoomBy(1 / 1.5),
        f: () => fit(true),
        Escape: () => {
          state.path = null;
          state.pathFrom = null;
          setTerm("");
          searchInput.value = "";
          renderStats();
          if (state.selected) panel.close();
        },
      };
      if (actions[event.key]) {
        event.preventDefault();
        actions[event.key]();
      }
    });

    // view: "keep" centres on the node at the current zoom (a click); "focus"
    // frames the node and its first ring of neighbours (search, links, the panel)
    function select_(node, view) {
      state.selected = node;
      state.path = null;
      state.pathFrom = null;
      panel.show(node.id);
      if (ctx.onSelect) ctx.onSelect(node.id);
      if (view === "focus") focusOn(node);
      else centreOn(node, transform.k);
      renderStats();
      invalidate();
    }

    function zoomBy(factor) {
      surface.transition().duration(reducedMotion() ? 0 : 180).call(zoom.scaleBy, factor);
    }

    function fit(animate) {
      const shown = state.nodes.filter(isVisible);
      if (!shown.length || !width || !height) return;
      const [x0, x1] = d3.extent(shown, (node) => node.x);
      const [y0, y1] = d3.extent(shown, (node) => node.y);
      const left = width > NARROW ? RAIL + 8 : 16;
      const right = 16;
      const k = Math.min(FIT_MAX, Math.max(0.06, Math.min((width - left - right) / (x1 - x0 + 80), (height - 64) / (y1 - y0 + 80))));
      const target = d3.zoomIdentity.translate(left + (width - left - right) / 2 - (k * (x0 + x1)) / 2, height / 2 - (k * (y0 + y1)) / 2).scale(k);
      fitted = true;
      (animate && !reducedMotion() ? surface.transition().duration(380) : surface).call(zoom.transform, target);
    }

    // The part of the canvas that the rail and the detail panel leave free.
    function freeArea() {
      if (width < NARROW) {
        const h_ = panel.el.hidden ? height : height * 0.4;
        return { cx: width / 2, cy: h_ / 2, w: width - 32, h: h_ - 24 };
      }
      const left = RAIL;
      const right = width - (panel.el.hidden ? 0 : PANEL);
      return { cx: (left + right) / 2, cy: height / 2, w: right - left - 32, h: height - 48 };
    }

    function centreOn(node, k) {
      const scale = k === undefined ? Math.max(transform.k, 1.3) : k;
      const area = freeArea();
      const target = d3.zoomIdentity.translate(area.cx - node.x * scale, area.cy - node.y * scale).scale(scale);
      surface.transition().duration(reducedMotion() ? 0 : 380).call(zoom.transform, target);
    }

    // Centres the node and zooms so that its neighbours fit around it, never
    // past FOCUS_MAX: a selection shows the element in its context.
    function focusOn(node) {
      let dx = 40;
      let dy = 40;
      for (const link of state.links) {
        if (!linkVisible(link) || (link.source !== node && link.target !== node)) continue;
        const other = link.source === node ? link.target : link.source;
        dx = Math.max(dx, Math.abs(other.x - node.x) + 40);
        dy = Math.max(dy, Math.abs(other.y - node.y) + 30);
      }
      const area = freeArea();
      const k = Math.max(0.06, Math.min(FOCUS_MAX, area.w / 2 / dx, area.h / 2 / dy));
      centreOn(node, k);
    }

    function setFrozen(value) {
      state.frozen = value;
      freezeButton.setAttribute("aria-pressed", String(value));
      freezeButton.title = value ? "Resume layout" : "Freeze layout";
      freezeButton.setAttribute("aria-label", freezeButton.title);
      freezeButton.textContent = value ? "Resume" : "Freeze";
      if (value) {
        simulation.stop();
        for (const node of state.nodes) {
          node.fx = node.x;
          node.fy = node.y;
        }
      } else {
        for (const node of state.nodes) {
          node.fx = null;
          node.fy = null;
        }
        if (reducedMotion()) {
          simulation.alpha(0.2).tick(60);
          invalidate();
        } else simulation.alpha(0.2).restart();
      }
    }

    function computeMatches() {
      const term = state.term;
      state.matches = term ? state.nodes.filter((node) => isVisible(node) && String(node.value).toLowerCase().includes(term)) : [];
      state.matchSet = new Set(state.matches);
      state.matchIndex = state.matches.length ? 0 : -1;
      matchCount.textContent = term ? `${state.matches.length ? 1 : 0}/${num(state.matches.length)}` : "";
    }

    function setTerm(value) {
      state.term = value.trim().toLowerCase();
      computeMatches();
      invalidate();
    }

    function stepMatch(delta) {
      if (!state.matches.length) return;
      const count = state.matches.length;
      // the first Enter takes the match the counter already shows
      if (state.selected !== state.matches[state.matchIndex]) state.matchIndex = Math.max(0, state.matchIndex);
      else state.matchIndex = (state.matchIndex + delta + count) % count;
      matchCount.textContent = `${state.matchIndex + 1}/${num(count)}`;
      select_(state.matches[state.matchIndex], "focus");
    }

    async function focusNode(id) {
      if (!state.byId.has(id)) {
        await expandFrom(id);
      }
      const node = state.byId.get(id);
      if (!node) return panel.show(id);
      if (state.hiddenTypes.has(node.type)) {
        state.hiddenTypes.delete(node.type);
        renderFilters();
        afterFilter();
      }
      select_(node, "focus");
      return null;
    }

    // Pulls one node's neighbours in the scan into the graph.
    async function expandFrom(id, seed) {
      const payload = await sf.get("/scangraphexpand", { id: ctx.scanId, node: id, limit: 200 });
      if (!alive) return 0;
      const known = state.byId.get(id);
      const added = adopt(payload, seed || known || (state.byId.get(state.root) || { x: 0, y: 0 }));
      state.expanded.add(id);
      empty.hidden = true;
      setIdle(false);
      renderFilters();
      renderStats();
      restart(added ? 0.45 : 0.05);
      return { added, total: payload.total, truncated: payload.truncated };
    }

    async function expand(id, say) {
      try {
        const result = await expandFrom(id, state.byId.get(id));
        computeMatches();
        if (say) {
          if (!result.added) say("Everything this links to is already in the graph.");
          else say(`Added ${plural(result.added, "element")}${result.truncated ? `, the best connected ${num(200)} of ${num(result.total)}` : ""}.`);
        }
      } catch (error) {
        if (say) say(`Expand failed: ${truncate(error.message, 120)}`);
      }
    }

    function findPath(from, to) {
      const adjacency = new Map();
      const push = (a, b, link) => {
        if (!adjacency.has(a)) adjacency.set(a, []);
        adjacency.get(a).push([b, link]);
      };
      for (const link of state.links.filter(linkVisible)) {
        push(link.source, link.target, link);
        push(link.target, link.source, link);
      }
      const previous = new Map([[from, null]]);
      const queue = [from];
      for (let index = 0; index < queue.length && !previous.has(to); index += 1) {
        for (const [next, link] of adjacency.get(queue[index]) || []) {
          if (previous.has(next)) continue;
          previous.set(next, [queue[index], link]);
          queue.push(next);
        }
      }
      if (!previous.has(to)) {
        state.path = null;
        stats.textContent = "No path between these nodes in the loaded graph.";
        invalidate();
        return;
      }
      const nodes = new Set([to]);
      const links = new Set();
      for (let step = previous.get(to); step; step = previous.get(step[0])) {
        nodes.add(step[0]);
        links.add(step[1]);
      }
      state.path = { nodes, links };
      stats.textContent = `Path: ${links.size} ${links.size === 1 ? "hop" : "hops"}. Press Escape to clear.`;
      invalidate();
    }

    // -- export ---------------------------------------------------------------

    function exportTransform(w, h_) {
      const shown = state.nodes.filter(isVisible);
      const [x0, x1] = d3.extent(shown, (node) => node.x);
      const [y0, y1] = d3.extent(shown, (node) => node.y);
      const k = Math.min(w / (x1 - x0 + 120), h_ / (y1 - y0 + 120));
      return d3.zoomIdentity.translate(w / 2 - (k * (x0 + x1)) / 2, h_ / 2 - (k * (y0 + y1)) / 2).scale(k);
    }

    function exportPng() {
      if (!state.nodes.length) return;
      const w = 2400;
      const h_ = 1500;
      const out = h("canvas", { width: w, height: h_ });
      draw(out.getContext("2d"), w, h_, exportTransform(w, h_), 1);
      out.toBlob((blob) => blob && saveBlob(blob, `spiderfoot-${ctx.scanId}-graph.png`), "image/png");
    }

    function exportSvg() {
      if (!state.nodes.length) return;
      const w = 1600;
      const h_ = 1000;
      const view = exportTransform(w, h_);
      const px = (value) => (view.x + value * view.k).toFixed(1);
      const py = (value) => (view.y + value * view.k).toFixed(1);
      const root = s("svg", { xmlns: SVG_NS, viewBox: `0 0 ${w} ${h_}`, width: w, height: h_ });
      root.append(s("rect", { width: w, height: h_, fill: INK }));
      for (const link of state.links.filter(linkVisible)) {
        const line = s("line", {
          x1: px(link.source.x),
          y1: py(link.source.y),
          x2: px(link.target.x),
          y2: py(link.target.y),
          stroke: "#fff",
          "stroke-opacity": link.shared ? 0.06 : 0.25,
          "stroke-width": 0.8,
        });
        if (link.derived) line.setAttribute("stroke-dasharray", "4 4");
        const title = s("title");
        title.textContent = link.relation;
        line.append(title);
        root.append(line);
      }
      const scale = Math.max(0.6, Math.min(1.4, view.k));
      for (const node of state.nodes.filter(isVisible)) {
        const radius = nodeRadius(node) * scale;
        const unit = (radius * 2 * 0.86) / GLYPH_UNITS;
        const opacity = node.fp ? 0.4 : node.shared ? 0.45 : 1;
        const family = familyOf(node.type, node.category);
        const mark = s("g", { transform: `translate(${px(node.x)} ${py(node.y)})`, opacity });
        mark.append(s("circle", { r: radius.toFixed(1), fill: INK }));
        if (state.roots.has(node.id)) mark.append(s("circle", { r: (radius + 4).toFixed(1), fill: "none", stroke: RED, "stroke-width": 1.5 }));
        mark.append(
          s("path", {
            d: familyGlyph(family),
            transform: `scale(${unit.toFixed(3)}) translate(${-GLYPH_UNITS / 2} ${-GLYPH_UNITS / 2})`,
            fill: "none",
            stroke: familyColour(family),
            "stroke-width": (GLYPH_STROKE / unit).toFixed(2),
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
          }),
        );
        const title = s("title");
        title.textContent = `${node.typeLabel}: ${plainLabel(node.value)}`;
        mark.append(title);
        root.append(mark);
        if (node.degree >= 4 || state.roots.has(node.id)) {
          const text = s("text", {
            x: (Number(px(node.x)) + radius + 5).toFixed(1),
            y: (Number(py(node.y)) + 3).toFixed(1),
            fill: "#d0d0d0",
            "font-family": "Google Sans, sans-serif",
            "font-size": 10,
          });
          text.textContent = truncate(plainLabel(node.value), 40);
          root.append(text);
        }
      }
      const markup = new XMLSerializer().serializeToString(root);
      saveBlob(new Blob([markup], { type: "image/svg+xml" }), `spiderfoot-${ctx.scanId}-graph.svg`);
    }

    // -- lifecycle ------------------------------------------------------------

    const observer = new ResizeObserver(() => {
      const box = stageEl.getBoundingClientRect();
      if (!box.width || !box.height) return;
      width = box.width;
      height = box.height;
      const dpr = devicePixelRatio || 1;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      if (!fitted && state.nodes.length) fit(false);
      invalidate();
    });
    observer.observe(stageEl);

    // the font arrives after the first frame; draw the labels again when it does
    if (document.fonts && document.fonts.load) document.fonts.load(`400 11.5px ${SANS}`).then(invalidate, () => {});

    const api = {
      state,
      simulation,
      focus: (id) => focusNode(id).catch(() => panel.show(id)),
      exportPng,
      exportSvg,
      reload: load,
      frames: () => frames,
      zoomLevel: () => transform.k,
      // the label boxes of the last frame, in canvas pixels (for tests)
      labelBoxes: () => lastLabels.map((box) => ({ x: box.x, x2: box.x2, y: box.y, y2: box.y2 })),
      // a node's mark radius on screen at the current zoom (for tests)
      markRadius: (id) => (state.byId.has(id) ? screenRadius(state.byId.get(id), transform.k, isBig()) : null),
      // where a node is drawn, in page coordinates (for tests that click it)
      screenOf(id) {
        const node = state.byId.get(id);
        if (!node) return null;
        const box = canvas.getBoundingClientRect();
        return { x: box.left + transform.x + node.x * transform.k, y: box.top + transform.y + node.y * transform.k };
      },
      destroy() {
        alive = false;
        simulation.stop();
        observer.disconnect();
        tooltip.hide();
        surface.interrupt();
        sf.fill(ctx.find);
        sf.fill(ctx.tools);
        ctx.tools.classList.remove("open");
      },
    };
    // Read by test/acceptance/screenshots.py.
    stageEl.sfGraph = api;
    load();
    return api;
  };
})();
