// New scan: the target pill, the detected target type, and module selection by
// use case, by required data or by module.
(function () {
  "use strict";

  const form = document.getElementById("scanform");
  if (!form) return;
  const { $, $$ } = sf;
  const TABS = ["use", "type", "module"];
  const target = $("#scantarget");
  const name = $("#scanname");
  const line = $("#targettype");
  const error = $("#formerror");
  const clear = $("#btn-clear-target");
  const bar = $("#selectors");
  const filter = $("#optfilter");
  const count = $("#selcount");
  const nomatch = $("#nomatch");
  const run = $("#btn-run-scan");
  let active = "use";
  let detected = { target: null, type: undefined };

  const rowsOf = (tab) => $$(tab === "type" ? "#typetable .type-row" : tab === "module" ? "#moduletable .module-row" : "#none");
  const boxesOf = (tab) => $$(`#${tab}table input[type=checkbox]`);

  function switchTab(tab) {
    active = TABS.includes(tab) ? tab : "use";
    for (const name of TABS) {
      const on = name === active;
      const button = $(`#${name}tab`);
      button.setAttribute("aria-selected", String(on));
      button.tabIndex = on ? 0 : -1;
      $(`#${name}table`).hidden = !on;
    }
    bar.hidden = active === "use";
    filter.value = "";
    filter.placeholder = active === "type" ? "Filter data types" : "Filter modules";
    applyFilter();
    hideError();
  }
  window.switchTab = switchTab;

  function applyFilter() {
    const query = filter.value.trim().toLowerCase();
    let shown = 0;
    for (const row of rowsOf(active)) {
      const hit = !query || (row.dataset.text || "").includes(query);
      row.hidden = !hit;
      if (hit) shown += 1;
    }
    nomatch.hidden = active === "use" || shown > 0;
    updateCount();
  }

  function updateCount() {
    if (active === "use") return;
    const boxes = boxesOf(active);
    const on = boxes.filter((box) => box.checked).length;
    const noun = active === "type" ? "data types" : "modules";
    count.textContent = `${sf.num(on)} of ${sf.num(boxes.length)} ${noun} selected`;
  }

  function setVisible(checked) {
    for (const row of rowsOf(active)) {
      if (row.hidden) continue;
      const box = row.querySelector("input[type=checkbox]");
      if (box) box.checked = checked;
    }
    updateCount();
  }

  function showError(message, focus) {
    error.textContent = message;
    error.hidden = false;
    if (focus) focus.focus();
  }
  function hideError() {
    error.hidden = true;
    error.textContent = "";
  }

  // The server decides what a target is; the line under the pill says what it saw.
  const ACCEPTED = "Try a domain, hostname, IP address, subnet, AS number, e-mail address, E.164 phone number, cryptocurrency address (Bitcoin, Ethereum, Tron, TON, Litecoin, Monero, Dogecoin, Bitcoin Cash, XRP, Dash), or a name or username in quotes.";
  const detect = sf.debounce(async () => {
    const value = target.value.trim();
    clear.hidden = !value;
    if (!value) {
      detected = { target: null, type: undefined };
      sf.fill(line);
      line.classList.remove("bad");
      return;
    }
    try {
      const result = await sf.get("/targettype", { target: value });
      if (target.value.trim() !== value) return;
      detected = { target: value, type: result.type };
      line.classList.toggle("bad", !result.type);
      if (result.type) sf.fill(line, "Scans as ", sf.h("span", { class: "kind", text: sf.sentence(result.descr || result.type) }));
      else sf.fill(line, "Not a target SpiderFoot recognises. ", ACCEPTED);
    } catch {
      sf.fill(line);
    }
  }, 220);

  target.addEventListener("input", () => {
    hideError();
    detect();
  });
  clear.addEventListener("click", () => {
    target.value = "";
    detect();
    target.focus();
  });

  for (const tab of TABS) $(`#${tab}tab`).addEventListener("click", () => switchTab(tab));
  $(".options .tabs").addEventListener("keydown", (event) => {
    const index = TABS.indexOf(active);
    const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: TABS.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    const tab = TABS[(next + TABS.length) % TABS.length];
    switchTab(tab);
    $(`#${tab}tab`).focus();
  });
  filter.addEventListener("input", applyFilter);
  filter.addEventListener("keydown", (event) => {
    if (event.key === "Enter") event.preventDefault();
  });
  $("#btn-select-all").addEventListener("click", () => setVisible(true));
  $("#btn-deselect-all").addEventListener("click", () => setVisible(false));
  for (const tab of ["type", "module"]) $(`#${tab}table`).addEventListener("change", updateCount);

  form.addEventListener("submit", (event) => {
    hideError();
    const value = target.value.trim();
    if (!value) {
      event.preventDefault();
      showError("Enter a target to scan.", target);
      return;
    }
    if (detected.target === value && detected.type === null) {
      // the line under the pill already says why
      event.preventDefault();
      target.focus();
      return;
    }
    target.value = value;
    if (!name.value.trim()) name.value = value;
    const picked = (tab) => boxesOf(tab).filter((box) => box.checked).map((box) => box.id);
    // startscan always takes a use case; it only falls back to it when no
    // module or type list is sent, and those are never sent empty from here.
    $("#modulelist").value = "";
    $("#typelist").value = "";
    if (active !== "use") {
      const ids = picked(active);
      if (!ids.length) {
        event.preventDefault();
        showError(active === "type" ? "Select at least one data type." : "Select at least one module.");
        return;
      }
      $(`#${active}list`).value = ids.join(",");
    }
    run.disabled = true;
    run.textContent = "Starting";
  });

  // Back from a submitted form: let the button work again.
  window.addEventListener("pageshow", () => {
    run.disabled = false;
    run.textContent = "Run scan";
  });

  switchTab(form.dataset.start);
  if (target.value) detect();
  else if (matchMedia("(min-width: 46rem)").matches) target.focus({ preventScroll: true });
})();
