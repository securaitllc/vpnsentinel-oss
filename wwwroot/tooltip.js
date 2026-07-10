/* Dependency-free tooltip. One floating element at <body> level so it sits above the hovered element
   and isn't clipped by scrolling panes; flips below near the top edge. Styles both .info-i[data-tip]
   help icons and native title="". For native titles, the text is moved to data-vps-title while
   hovered (so the OS bubble never shows) and restored on mouse-out. */
(function () {
  var tip = null;
  var current = null;

  function ensureTip() {
    if (tip) return tip;
    tip = document.createElement("div");
    tip.className = "vps-tip";
    tip.setAttribute("role", "tooltip");
    document.body.appendChild(tip);
    return tip;
  }

  // anchorX = where the arrow points (cursor for mouse; element centre for keyboard focus).
  function position(el, t, anchorX) {
    var r = el.getBoundingClientRect();
    // Reset to a known spot so the width/height measure isn't skewed by a prior placement.
    t.style.left = "0px";
    t.style.top = "0px";
    var tr = t.getBoundingClientRect();
    var margin = 8;

    var cx = (anchorX == null) ? (r.left + r.width / 2) : anchorX;
    var left = cx - tr.width / 2;
    left = Math.max(margin, Math.min(left, window.innerWidth - tr.width - margin));

    var placement = "top";
    var top = r.top - tr.height - 10;
    if (top < margin) { top = r.bottom + 10; placement = "bottom"; }

    t.style.left = Math.round(left) + "px";
    t.style.top = Math.round(top) + "px";
    t.setAttribute("data-placement", placement);
    // Keep the arrow on the anchor even when the box was clamped to the viewport edge.
    t.style.setProperty("--tip-arrow", Math.round(cx - left) + "px");
  }

  // For native titles, stash + strip the title so the OS bubble can't show.
  function textFor(el) {
    if (el.hasAttribute("data-tip")) return el.getAttribute("data-tip");
    if (el.hasAttribute("data-vps-title")) return el.getAttribute("data-vps-title");
    var t = el.getAttribute("title");
    if (t) { el.setAttribute("data-vps-title", t); el.removeAttribute("title"); return t; }
    return null;
  }

  function restore(el) {
    if (el && el.hasAttribute("data-vps-title")) {
      if (!el.getAttribute("title")) el.setAttribute("title", el.getAttribute("data-vps-title"));
      el.removeAttribute("data-vps-title");
    }
  }

  function showFor(el, anchorX) {
    // Never cover the search box or its autocomplete: the input sits near the top, so the tooltip flips
    // BELOW — right over the suggest dropdown. Skip while the search is focused or the dropdown is open.
    if (el.closest && el.closest(".search")) {
      var sug = document.getElementById("searchSuggest");
      var inp = document.getElementById("searchIp");
      if ((sug && !sug.hidden) || (inp && document.activeElement === inp)) return;
    }
    var text = textFor(el);
    if (!text) return;
    current = el;
    var t = ensureTip();
    t.textContent = text;
    position(el, t, anchorX);
    t.classList.add("show");
  }

  function hideNow() {
    if (tip) tip.classList.remove("show");
    if (current) { restore(current); current = null; }
  }

  function findTarget(node) {
    return node && node.closest ? node.closest("[data-tip], [title]") : null;
  }

  document.addEventListener("mouseover", function (e) {
    var el = findTarget(e.target);
    if (!el || el === current) return;
    if (current) hideNow();
    showFor(el, e.clientX);
  });
  document.addEventListener("mouseout", function (e) {
    if (!current) return;
    // Ignore moves that stay inside the same titled element.
    if (e.relatedTarget && current.contains(e.relatedTarget)) return;
    hideNow();
  });
  // Follow the cursor horizontally so the tooltip stays next to the pointer on wide targets.
  document.addEventListener("mousemove", function (e) {
    if (current && tip && tip.classList.contains("show")) position(current, tip, e.clientX);
  });

  // Keyboard accessibility for the help icons.
  document.addEventListener("focusin", function (e) {
    var el = e.target.closest ? e.target.closest(".info-i[data-tip]") : null;
    if (el) { if (current && current !== el) hideNow(); showFor(el); return; }
    // Entering the search box: drop any open tooltip so it can't sit over the input or its dropdown.
    if (e.target.closest && e.target.closest(".search")) hideNow();
  });
  document.addEventListener("focusout", hideNow);

  // Scroll/resize would strand the tooltip.
  window.addEventListener("scroll", hideNow, true);
  window.addEventListener("resize", hideNow);
})();

// Version chips (footer + sidebar) from /api/version.
(function () {
  var els = document.querySelectorAll(".app-version");
  if (!els.length) return;
  fetch("/api/version")
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (v) {
      if (!v || !v.version) return;
      // SemVer core in the chip; full build string on hover.
      var core = "v" + v.version.split("+")[0];
      els.forEach(function (el) { el.textContent = core; el.title = v.version; });
    })
    .catch(function () { });
})();
