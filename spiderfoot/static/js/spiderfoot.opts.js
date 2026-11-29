// Settings: one section at a time from the rail, save, import, export, reset.
(function () {
  "use strict";

  const form = document.getElementById("savesettingsform");
  if (!form) return;
  const { $, $$ } = sf;
  const rail = $("#optrail");
  const list = $("#raillist");
  const filter = $("#modfilter");
  const showToggles = $$("#optrail .toggles button");
  const dirtyLabel = $("#dirty");
  const sectionsButton = $("#btn-sections");
  const fields = $$("[data-opt]", form);
  const initial = new Map(fields.map((field) => [field, valueOf(field)]));
  // what a set secret's field says ("Set · type to replace", or a URL's host
  // with its user information left out), restored by Undo
  const setPlaceholder = new Map(fields.filter((field) => field.dataset.kind === "secret").map((field) => [field, field.placeholder]));
  let show = "all";
  let submitting = false;

  // Secret fields (API keys, passwords, tokens) start empty: the page never
  // holds a stored secret. One left empty is left out of what is saved, which
  // keeps its stored value; Clear saves it as empty instead.
  const CLEARED = "\u0000cleared";
  function valueOf(field) {
    if (field.dataset.kind === "bool") return field.checked ? "1" : "0";
    if (field.dataset.kind === "secret" && !field.value && field.dataset.cleared === "1") return CLEARED;
    return field.value;
  }

  function switchTab(section) {
    const panel = document.getElementById(`optsect_${section}`) ? section : "global";
    for (const node of $$(".optsect", form)) node.hidden = node.id !== `optsect_${panel}`;
    for (const button of $$("button[data-section]", list)) {
      if (button.dataset.section === panel) button.setAttribute("aria-current", "true");
      else button.removeAttribute("aria-current");
    }
    const current = $(`button[data-section="${CSS.escape(panel)}"]`, list);
    if (current) current.scrollIntoView({ block: "nearest" });
    if (location.hash.slice(1) !== panel) history.replaceState(null, "", `#${panel}`);
    if (rail.classList.contains("open")) toggleRail(false);
    window.scrollTo({ top: 0 });
  }
  window.switchTab = switchTab;

  function applyFilter() {
    const query = filter.value.trim().toLowerCase();
    for (const button of $$("button[data-section]", list)) {
      if (button.dataset.section === "global") continue;
      // data-key: "1" needs an API key, "optional" works without one
      const keyed = { all: true, keys: button.dataset.key === "1", "optional-keys": button.dataset.key === "optional" }[show];
      const hit = (!query || (button.dataset.text || "").includes(query)) && Boolean(keyed);
      button.hidden = !hit;
    }
  }

  function toggleRail(open) {
    rail.classList.toggle("open", open);
    sectionsButton.setAttribute("aria-expanded", String(open));
  }

  function changed() {
    const n = fields.filter((field) => valueOf(field) !== initial.get(field)).length;
    // "2 unsaved changes", shortened to "2 unsaved" on phones
    sf.fill(dirtyLabel, n ? [`${sf.num(n)} unsaved`, sf.h("span", { class: "wide-only", text: n === 1 ? " change" : " changes" })] : null);
    return n;
  }

  function collect() {
    const all = {};
    for (const field of fields) {
      const value = valueOf(field);
      if (field.dataset.kind === "secret") {
        if (value === CLEARED) all[field.dataset.opt] = "";
        else if (value) all[field.dataset.opt] = value;
        continue;
      }
      all[field.dataset.opt] = value;
    }
    return all;
  }

  function setCleared(field, button, cleared) {
    field.dataset.cleared = cleared ? "1" : "";
    if (cleared) field.value = "";
    field.placeholder = cleared ? "Cleared when you save" : setPlaceholder.get(field) || "Set · type to replace";
    field.closest(".secret").dataset.state = cleared ? "cleared" : "set";
    button.textContent = cleared ? "Undo" : "Clear";
    const state = document.getElementById(`${field.getAttribute("aria-labelledby")}-state`);
    if (state) state.textContent = cleared ? "The stored value is removed when you save." : "A value is set. It is not shown; type a new one to replace it.";
    changed();
  }

  form.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-clear]");
    if (!button) return;
    const field = document.getElementById(button.dataset.clear);
    if (field) setCleared(field, button, field.dataset.cleared !== "1");
  });
  form.addEventListener("input", (event) => {
    // typing a new value into a cleared field replaces the secret instead
    const field = event.target;
    if (field.dataset && field.dataset.kind === "secret" && field.dataset.cleared === "1" && field.value) {
      const button = field.closest(".secret").querySelector("button[data-clear]");
      if (button) setCleared(field, button, false);
    }
  });

  list.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-section]");
    if (button) switchTab(button.dataset.section);
  });
  filter.addEventListener("input", applyFilter);
  filter.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      const first = $$("button[data-section]", list).find((button) => !button.hidden && button.dataset.section !== "global");
      if (first) switchTab(first.dataset.section);
    }
  });
  for (const button of showToggles) {
    button.addEventListener("click", () => {
      show = button.dataset.show;
      for (const other of showToggles) other.setAttribute("aria-pressed", String(other === button));
      applyFilter();
    });
  }
  sectionsButton.addEventListener("click", () => toggleRail(!rail.classList.contains("open")));
  form.addEventListener("input", changed);
  form.addEventListener("change", changed);

  form.addEventListener("submit", () => {
    if (!$("#allopts").value) $("#allopts").value = JSON.stringify(collect());
    submitting = true;
    try {
      sessionStorage.setItem("sf-opts-section", location.hash.slice(1));
    } catch {
      // storage refused: the page opens on Global
    }
  });
  $("#btn-save-changes").addEventListener("click", () => {
    $("#allopts").value = JSON.stringify(collect());
  });
  $("#btn-import-config").addEventListener("click", () => $("#configFile").click());
  $("#configFile").addEventListener("change", () => {
    if (!$("#configFile").files.length) return;
    $("#allopts").value = "";
    submitting = true;
    form.requestSubmit ? form.requestSubmit() : form.submit();
  });
  $("#btn-opt-export").addEventListener("click", () => sf.download("/optsexport", { pattern: "api_key" }));
  $("#btn-reset-settings").addEventListener("click", async () => {
    const ok = await sf.confirm({
      title: "Reset every setting?",
      body: "Global and module options, API keys included, go back to their defaults. Export your API keys first if you want to keep them.",
      confirm: "Reset settings",
    });
    if (!ok) return;
    $("#allopts").value = "RESET";
    submitting = true;
    form.submit();
  });

  window.addEventListener("beforeunload", (event) => {
    if (!submitting && changed()) {
      event.preventDefault();
      event.returnValue = "";
    }
  });
  window.addEventListener("hashchange", () => switchTab(location.hash.slice(1)));

  let start = location.hash.slice(1);
  try {
    if (!start && form.closest("[data-notice]") && form.closest("[data-notice]").dataset.notice) start = sessionStorage.getItem("sf-opts-section") || "";
    sessionStorage.removeItem("sf-opts-section");
  } catch {
    // no storage
  }
  switchTab(start || "global");
})();
