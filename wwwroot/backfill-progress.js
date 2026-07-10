// Background FortiAnalyzer-backfill progress balloon. Loaded on admin + dashboard; the backfill runs
// server-side and this one balloon follows across navigation. Self-contained; reuses .toast styles.
(function () {
  const STATUS_URL = "/api/harvest/backfill/status";
  const START_URL = "/api/harvest/backfill/start";
  const POLL_MS = 1500;
  const SHOWN_KEY = "vps-backfill-shown";   // id of the last finished job we announced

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

  function render(j) {
    if (j.status === "running") {
      setMsg(`<b>Backfilling FortiAnalyzer…</b> day ${j.daysDone}/${j.days}<br>`
        + `${n(j.added)} new · ${n(j.fetched)} pulled`);
    } else if (j.status === "done") {
      finish(`<b>Backfill complete</b><br>${n(j.added)} new events from ${n(j.fetched)} pulled over ${n(j.days)} day(s)`
        + (j.hadPartialDay ? `<br><span style="opacity:.85">some day(s) hit the FAZ search timeout — re-run to top up (safe)</span>` : ""), true);
    } else if (j.status === "error") {
      finish(`<b>Backfill failed</b><br>${esc(j.error) || "unknown error"}<br>`
        + `${n(j.added)} added before the error — re-running is safe (deduped).`, false);
    }
  }

  async function poll() {
    let j = null;
    try { const r = await fetch(STATUS_URL, { credentials: "same-origin" }); if (r.ok) j = await r.json(); } catch { /* transient */ }
    if (!j || !j.status) { clearBalloon(); polling = false; return; }
    if (j.status === "running") { render(j); timer = setTimeout(poll, POLL_MS); return; }
    const shown = localStorage.getItem(SHOWN_KEY);
    const fresh = j.finishedAtUtc && (Date.now() - new Date(j.finishedAtUtc).getTime() < 5 * 60 * 1000);
    if (shown !== j.id) { localStorage.setItem(SHOWN_KEY, j.id); if (fresh) render(j); else clearBalloon(); }
    else clearBalloon();
    polling = false;
  }
  function startPolling() { if (polling) return; polling = true; if (timer) clearTimeout(timer); poll(); }

  // Start a background backfill of the last `days` days. Throws on rejection (another backfill running).
  async function start(days) {
    const r = await fetch(START_URL + "?days=" + encodeURIComponent(days), { method: "POST", credentials: "same-origin" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY);
    setMsg(`<b>Backfilling FortiAnalyzer…</b> starting ${esc(days)} day(s)…`);
    startPolling();
    return j;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.BackfillProgress = { start, startPolling };
})();
