// Background "Import IP list" progress balloon. Loaded on admin + dashboard; the import runs
// server-side and the balloon follows across navigation. Self-contained; reuses .toast styles.
(function () {
  const STATUS_URL = "/api/import/list/status";
  const POLL_MS = 1500;
  const SHOWN_KEY = "vps-listimport-shown";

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
    balloon.querySelector(".toast-spin")?.remove();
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
      const enriching = j.total && j.done >= j.total;
      setMsg(enriching
        ? `<b>Enriching IP info…</b> ${n(j.enriched)} done<br>${n(j.created)} new · ${n(j.updated)} updated${j.blocked ? ` · ${n(j.blocked)} blocked` : ""}`
        : `<b>Importing IP list…</b> ${n(j.done)}/${n(j.total)}<br>${n(j.created)} new · ${n(j.updated)} updated${j.blocked ? ` · ${n(j.blocked)} blocked` : ""}`);
    } else if (j.status === "done") {
      finish(`<b>IP list imported</b><br>${n(j.created)} new · ${n(j.updated)} updated`
        + `${j.blocked ? ` · ${n(j.blocked)} blocked` : ""} · ${n(j.enriched)} enriched · ${n(j.skipped)} skipped`, true);
    } else if (j.status === "error") {
      finish(`<b>IP list import failed</b><br>${esc(j.error) || "unknown error"}<br>`
        + `re-running is safe (deduped).`, false);
    }
  }

  async function poll() {
    let j = null;
    try { const r = await fetch(STATUS_URL, { credentials: "same-origin" }); if (r.ok) j = await r.json(); } catch { }
    if (!j || !j.status) { clearBalloon(); polling = false; return; }
    if (j.status === "running") { render(j); timer = setTimeout(poll, POLL_MS); return; }
    const shown = localStorage.getItem(SHOWN_KEY);
    const fresh = j.finishedAtUtc && (Date.now() - new Date(j.finishedAtUtc).getTime() < 5 * 60 * 1000);
    if (shown !== j.id) { localStorage.setItem(SHOWN_KEY, j.id); if (fresh) render(j); else clearBalloon(); }
    else clearBalloon();
    polling = false;
  }
  function startPolling() { if (polling) return; polling = true; if (timer) clearTimeout(timer); poll(); }

  // Start a background list import. asBlocked/days go in the query string.
  async function start(text, asBlocked, days) {
    const r = await fetch(`/api/import/list/start?asBlocked=${asBlocked ? "true" : "false"}&days=${encodeURIComponent(days || 0)}`, {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "text/plain" }, body: text
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY);
    setMsg(`<b>Importing IP list…</b> starting ${n((text.match(/\n/g) || []).length + 1)} lines…`);
    startPolling();
    return j;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.ListImportProgress = { start, startPolling };
})();
