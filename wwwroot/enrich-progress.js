// Shared background bulk "Enrich & lookup" progress balloon. Starts the server-side job and polls it,
// so the 30s auto-refresh can't wipe an in-flight run. Reuses .toast styles. Mirrors import-progress.js.
(function () {
  const STATUS_URL = "/api/offenders/enrich-bulk/status";
  const START_URL = "/api/offenders/enrich-bulk/start";
  const POLL_MS = 1500;
  const SHOWN_KEY = "vps-enrich-shown";   // id of the last finished job we announced

  let balloon = null;
  let polling = false;
  let timer = null;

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
  function setMsg(html) {
    if (!balloon) balloon = makeBalloon();
    const m = balloon.querySelector(".toast-msg"); if (m) m.innerHTML = html;
  }
  function finish(html, ok) {
    if (!balloon) balloon = makeBalloon();
    const sp = balloon.querySelector(".toast-spin"); if (sp) sp.remove();
    balloon.classList.remove("toast-progress");
    balloon.classList.add(ok ? "toast-ok" : "toast-err");
    const m = balloon.querySelector(".toast-msg"); if (m) m.innerHTML = html;
    const b = balloon; balloon = null;
    setTimeout(() => { b.classList.remove("show"); setTimeout(() => b.remove(), 300); }, 12000);
  }
  function clearBalloon() {
    if (!balloon) return;
    const b = balloon; balloon = null;
    b.classList.remove("show"); setTimeout(() => b.remove(), 300);
  }
  const n = (x) => (x || 0).toLocaleString();
  const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

  function render(j) {
    if (j.status === "running") {
      setMsg(`<b>Enriching IPs…</b> ${n(j.processed)}/${n(j.total)}<br>`
        + `${n(j.done)} enriched${j.failed ? ` · ${n(j.failed)} failed` : ""}`);
    } else if (j.status === "done") {
      finish(`<b>Enrichment complete</b><br>${n(j.done)} enriched of ${n(j.total)}`
        + (j.failed ? ` · ${n(j.failed)} failed` : "")
        + (j.blocked ? `<br><span style="opacity:.85">stopped — reputation quota reached${j.note ? ` (${esc(j.note)})` : ""}</span>` : ""),
        j.done > 0 && !j.blocked);
      window.dispatchEvent(new CustomEvent("vps-enrich-done"));
    } else if (j.status === "error") {
      finish(`<b>Enrichment failed</b><br>${esc(j.error) || "unknown error"}<br>`
        + `${n(j.done)} enriched before the error.`, false);
      window.dispatchEvent(new CustomEvent("vps-enrich-done"));
    }
  }

  async function poll() {
    let j = null;
    try { const r = await fetch(STATUS_URL, { credentials: "same-origin" }); if (r.ok) j = await r.json(); }
    catch { /* transient */ }

    if (!j || !j.status) { clearBalloon(); polling = false; return; }

    if (j.status === "running") {
      render(j);
      timer = setTimeout(poll, POLL_MS);
      return;
    }

    // Terminal: announce once per job id, only if it just finished.
    const shown = localStorage.getItem(SHOWN_KEY);
    const fresh = j.finishedAtUtc && (Date.now() - new Date(j.finishedAtUtc).getTime() < 5 * 60 * 1000);
    if (shown !== j.id) {
      localStorage.setItem(SHOWN_KEY, j.id);
      if (fresh) render(j); else clearBalloon();
    } else {
      clearBalloon();
    }
    polling = false;
  }

  function startPolling() {
    if (polling) return;
    polling = true;
    if (timer) clearTimeout(timer);
    poll();
  }

  // Start a background bulk enrichment. Throws on rejection (e.g. one already running).
  async function start(ips) {
    const r = await fetch(START_URL, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ips })
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY);   // new job: let its completion announce
    setMsg(`<b>Enriching IPs…</b> starting ${n(ips.length)}…`);
    startPolling();
    return j;
  }

  // Reconnect to any in-flight enrichment on load so the balloon follows across navigation.
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.EnrichProgress = { start, startPolling };
})();
