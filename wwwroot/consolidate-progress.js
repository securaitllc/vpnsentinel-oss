// Background block-list-consolidation progress balloon (+ results panel on the admin Data → Consolidate page).
// Runs server-side; the balloon follows across navigation. Self-contained; reuses .toast styles.
(function () {
  const STATUS_URL = "/api/admin/consolidate/status";
  const POLL_MS = 1200;
  const SHOWN_KEY = "vps-consolidate-shown";

  let balloon = null, polling = false, timer = null;

  function ensureStack() {
    let s = document.getElementById("toastStack");
    if (!s) { s = document.createElement("div"); s.id = "toastStack"; s.className = "toast-stack"; document.body.appendChild(s); }
    return s;
  }
  function makeBalloon() {
    const t = document.createElement("div");
    t.className = "toast toast-progress";
    t.setAttribute("role", "status"); t.setAttribute("aria-live", "polite");
    t.innerHTML = `<span class="toast-spin"></span><span class="toast-msg"></span>`;
    ensureStack().appendChild(t);
    setTimeout(() => t.classList.add("show"), 10);
    return t;
  }
  function setMsg(html) { if (!balloon) balloon = makeBalloon(); const m = balloon.querySelector(".toast-msg"); if (m) m.innerHTML = html; }
  function finish(html, ok) {
    if (!balloon) balloon = makeBalloon();
    const sp = balloon.querySelector(".toast-spin"); if (sp) sp.remove();
    balloon.classList.remove("toast-progress");
    balloon.classList.add(ok ? "toast-ok" : "toast-err");
    const m = balloon.querySelector(".toast-msg"); if (m) m.innerHTML = html;
    const b = balloon; balloon = null;
    setTimeout(() => { b.classList.remove("show"); setTimeout(() => b.remove(), 300); }, 13000);
  }
  function clearBalloon() { if (!balloon) return; const b = balloon; balloon = null; b.classList.remove("show"); setTimeout(() => b.remove(), 300); }
  const n = (x) => (x || 0).toLocaleString();
  const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

  let reviewOffset = 0;
  const PAGE = 50;
  const band = (s) => s >= 70 ? "bad" : s >= 40 ? "warn" : "ok";

  // Render the results summary, download links, paginated review table, and the "add to feed" button into
  // the admin panel (only present on the Consolidate page).
  function renderPanel(j) {
    const out = document.getElementById("consResult"); if (!out) return;
    if (j.status === "running") { out.innerHTML = `<p class="muted">Consolidating ${esc(j.source)}…</p>`; return; }
    if (j.status === "error") { out.innerHTML = `<p style="color:var(--red)">Consolidation failed: ${esc(j.error) || "unknown error"}</p>`; return; }
    if (j.status !== "done") return;
    const dl = (w, l) => `<a class="btn btn-ghost" href="/api/admin/consolidate/download?which=${w}"><i class="bx bx-download"></i> ${l}</a>`;
    out.innerHTML = `
      <table class="mini-table" style="max-width:560px"><tbody>
        <tr><td><b>Confirmed attacker IPs</b> (from your list)</td><td class="num"><b>${n(j.consolidatedTotal)}</b></td></tr>
        <tr><td>Uploaded ranges</td><td class="num">${n(j.oldRanges)}</td></tr>
        <tr><td>&nbsp;&nbsp;↳ live (attacker inside → its IPs kept)</td><td class="num">${n(j.liveRanges)}</td></tr>
        <tr><td>&nbsp;&nbsp;↳ dead → <b>held for review</b></td><td class="num">${n(j.deadRangesForReview)}</td></tr>
        ${j.ipv6OrBadRanges ? `<tr><td>IPv6 / unparsed (manual)</td><td class="num">${n(j.ipv6OrBadRanges)}</td></tr>` : ""}
      </tbody></table>
      <div class="actions" style="margin-top:10px;flex-wrap:wrap;gap:8px">
        ${dl("consolidated", "Download new list")}${dl("review", "Review candidates")}${dl("live", "Live ranges")}
        <button id="consBlockAll" class="btn btn-red" title="Block every confirmed IP — they enter the FortiGate feed"><i class="bx bx-block"></i> Add all ${n(j.consolidatedTotal)} to feed</button>
      </div>
      <div class="section-title" style="margin-top:14px">Review confirmed IPs</div>
      <div id="consReview"><p class="muted">Loading…</p></div>
      <div class="actions" id="consReviewPager" style="margin-top:6px"></div>
      <p class="muted" style="font-size:12px;margin-top:6px">Source: ${esc(j.source)}. Nothing is blocked until you click <b>Add all to feed</b>; dead ranges are held for review only.</p>`;
    document.getElementById("consBlockAll")?.addEventListener("click", blockAll);
    reviewOffset = 0;
    loadReview();
  }

  async function loadReview() {
    const box = document.getElementById("consReview"); if (!box) return;
    box.innerHTML = `<p class="muted">Loading…</p>`;
    let j = null;
    try { const r = await fetch(`/api/admin/consolidate/list?offset=${reviewOffset}&limit=${PAGE}`, { credentials: "same-origin" }); if (r.ok) j = await r.json(); } catch { /* */ }
    if (!j) { box.innerHTML = `<p style="color:var(--red)">Couldn't load the list.</p>`; return; }
    if (!j.total) { box.innerHTML = `<p class="muted">No confirmed IPs.</p>`; return; }
    const rows = (j.items || []).map(d => `<tr>
      <td>${esc(d.IpAddress || d.ipAddress)}</td>
      <td class="num"><span class="risk ${band(d.RiskScore ?? d.riskScore ?? 0)}">${d.RiskScore ?? d.riskScore ?? 0}</span></td>
      <td class="num">${n(d.TotalFailures ?? d.totalFailures)}</td>
      <td>${esc(d.CountryCode || d.countryCode || "—")}</td>
      <td>${esc((d.Firewalls || d.firewalls || "—"))}</td>
      <td>${esc(d.status || "—")}</td></tr>`).join("");
    box.innerHTML = `<table class="mini-table"><thead><tr><th>IP</th><th>Risk</th><th>Failures</th><th>CC</th><th>Firewalls</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>`;
    const from = j.offset + 1, to = Math.min(j.offset + j.limit, j.total);
    const pager = document.getElementById("consReviewPager");
    if (pager) {
      pager.innerHTML = `<button class="btn btn-ghost" id="consPrev" ${j.offset <= 0 ? "disabled" : ""}>‹ Prev</button>`
        + `<span class="muted" style="font-size:12px">${n(from)}–${n(to)} of ${n(j.total)}</span>`
        + `<button class="btn btn-ghost" id="consNext" ${to >= j.total ? "disabled" : ""}>Next ›</button>`;
      document.getElementById("consPrev")?.addEventListener("click", () => { reviewOffset = Math.max(0, reviewOffset - PAGE); loadReview(); });
      document.getElementById("consNext")?.addEventListener("click", () => { reviewOffset += PAGE; loadReview(); });
    }
  }

  async function blockAll() {
    const btn = document.getElementById("consBlockAll"); if (!btn) return;
    if (!confirm("Block every confirmed IP and add them to the FortiGate feed? Allowlisted IPs are skipped; safe to re-run.")) return;
    btn.disabled = true; const old = btn.innerHTML; btn.innerHTML = `<span class="toast-spin"></span> Blocking…`;
    try {
      const r = await fetch("/api/admin/consolidate/block", { method: "POST", credentials: "same-origin" });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.ok === false) throw new Error(j.error || ("server " + r.status));
      btn.innerHTML = `<i class="bx bx-check"></i> ${n(j.blocked)} added to feed (${n(j.skipped)} already/allowlisted)`;
      loadReview();
    } catch (e) { btn.disabled = false; btn.innerHTML = old; alert("Block failed: " + e.message); }
  }

  function render(j) {
    renderPanel(j);
    if (j.status === "running") setMsg(`<b>Consolidating block lists…</b> ${esc(j.source)}`);
    else if (j.status === "done") finish(`<b>Consolidation complete</b><br>${n(j.consolidatedTotal)} confirmed attacker IPs from ${esc(j.source)}`, true);
    else if (j.status === "error") finish(`<b>Consolidation failed</b><br>${esc(j.error) || "unknown error"}`, false);
  }

  async function poll() {
    let j = null;
    try { const r = await fetch(STATUS_URL, { credentials: "same-origin" }); if (r.ok) j = await r.json(); } catch { /* transient */ }
    if (!j || !j.status) { clearBalloon(); polling = false; return; }
    if (j.status === "running") { render(j); timer = setTimeout(poll, POLL_MS); return; }
    // Terminal: always refresh the panel (if present); announce the balloon once per job.
    renderPanel(j);
    const shown = localStorage.getItem(SHOWN_KEY);
    const fresh = j.finishedAtUtc && (Date.now() - new Date(j.finishedAtUtc).getTime() < 5 * 60 * 1000);
    if (shown !== j.id) { localStorage.setItem(SHOWN_KEY, j.id); if (fresh) render(j); else clearBalloon(); }
    else clearBalloon();
    polling = false;
  }
  function startPolling() { if (polling) return; polling = true; if (timer) clearTimeout(timer); poll(); }

  async function startDefault() {
    const r = await fetch("/api/admin/consolidate/start", { method: "POST", credentials: "same-origin" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY); setMsg("<b>Consolidating block lists…</b> starting…"); startPolling(); return j;
  }
  async function startUpload(file) {
    const r = await fetch("/api/admin/consolidate/upload", { method: "POST", credentials: "same-origin", body: file });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY); setMsg("<b>Consolidating uploaded list…</b> starting…"); startPolling(); return j;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.ConsolidateProgress = { startDefault, startUpload, startPolling };
})();
