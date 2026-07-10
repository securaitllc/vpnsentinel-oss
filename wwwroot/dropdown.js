// Shared icon-dropdown component — upgrades native <select>s into the app's pill dropdown.
// Loaded by index.html and admin.html BEFORE app.js / admin.js so the globals exist first.
(function () {
  "use strict";
  const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");

  function closeAllDrops(except) {
    document.querySelectorAll(".icondrop-menu").forEach((m) => {
      if (m === except) return;
      m.hidden = true;
      m.closest(".icondrop")?.querySelector(".icondrop-toggle")?.setAttribute("aria-expanded", "false");
    });
  }

  function buildMenu(sel, menu) {
    menu.textContent = "";
    for (const o of sel.options) {
      const li = document.createElement("li");
      li.setAttribute("role", "option");
      li.dataset.val = o.value;
      li.textContent = o.textContent;
      menu.appendChild(li);
    }
  }

  // Upgrade one <select>. icon: optional bx-* class. small: compact variant for panel heads.
  function enhanceSelect(sel, opts = {}) {
    if (!sel || sel.dataset.enhanced) return;
    sel.dataset.enhanced = "1";
    const icon = opts.icon || sel.dataset.dropIcon || "";
    const wrap = document.createElement("div");
    wrap.className = "icondrop" + (opts.small ? " sm" : "");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "icondrop-toggle";
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (sel.title) btn.title = sel.title;
    // Static template; `icon` is a controlled bx-* class from our own markup, never user input.
    btn.innerHTML = (icon ? `<i class="bx ${icon}"></i>` : "") +
      `<span class="icondrop-label"></span><i class="bx bx-chevron-down icondrop-caret" aria-hidden="true"></i>`;
    const menu = document.createElement("ul");
    menu.className = "icondrop-menu";
    menu.setAttribute("role", "listbox");
    menu.hidden = true;
    buildMenu(sel, menu);
    sel.parentNode.insertBefore(wrap, sel);
    wrap.append(btn, menu, sel);
    sel.classList.add("icondrop-native");
    const label = btn.querySelector(".icondrop-label");
    const sync = () => {
      // No option selected (selectedIndex -1) → the label would render blank. Fall back to the
      // first option, the same default the native <select> shows.
      if (sel.selectedIndex < 0 && sel.options.length) sel.selectedIndex = 0;
      label.textContent = sel.options[sel.selectedIndex]?.textContent ?? "";
      menu.querySelectorAll("li").forEach((li) => li.setAttribute("aria-selected", String(li.dataset.val === sel.value)));
    };
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = menu.hidden;
      closeAllDrops();
      menu.hidden = !willOpen;
      btn.setAttribute("aria-expanded", String(willOpen));
    });
    menu.addEventListener("click", (e) => {
      const li = e.target.closest("li[data-val]"); if (!li) return;
      if (sel.value !== li.dataset.val) { sel.value = li.dataset.val; sel.dispatchEvent(new Event("change", { bubbles: true })); }
      sync();
      menu.hidden = true; btn.setAttribute("aria-expanded", "false");
    });
    sel.addEventListener("change", sync);
    // Re-sync when options are repopulated dynamically (e.g. role dropdowns filled via innerHTML).
    new MutationObserver(() => { buildMenu(sel, menu); sync(); }).observe(sel, { childList: true });
    // Re-sync the label when code sets `select.value = …` programmatically (no change event fires).
    Object.defineProperty(sel, "value", {
      configurable: true,
      get() { return valueDesc.get.call(sel); },
      set(v) { valueDesc.set.call(sel, v); sync(); },
    });
    sync();
    return wrap;
  }

  // Infer per-select options: .topn → compact; data-drop-icon → leading icon.
  function dropOpts(sel) {
    return { small: sel.classList.contains("topn"), icon: sel.dataset.dropIcon || "" };
  }
  function enhanceAll(root = document) {
    root.querySelectorAll("select:not([data-no-drop])").forEach((s) => enhanceSelect(s, dropOpts(s)));
  }
  // Enhance every current <select> and watch for ones inserted later (modals, dynamic forms).
  function autoEnhance(root = document) {
    enhanceAll(root);
    new MutationObserver((muts) => {
      for (const m of muts) for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.matches && n.matches("select:not([data-no-drop])")) enhanceSelect(n, dropOpts(n));
        n.querySelectorAll && n.querySelectorAll("select:not([data-no-drop])").forEach((s) => enhanceSelect(s, dropOpts(s)));
      }
    }).observe(document.body, { childList: true, subtree: true });
  }

  document.addEventListener("click", (e) => { if (!e.target.closest(".icondrop")) closeAllDrops(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAllDrops(); });

  window.enhanceSelect = enhanceSelect;
  window.enhanceAll = enhanceAll;
  window.autoEnhance = autoEnhance;
  window.closeAllDrops = closeAllDrops;
})();
