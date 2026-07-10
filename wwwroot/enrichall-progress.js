// Background "enrich everything" progress balloon. Loaded on admin + dashboard; runs server-side and the one
// balloon follows across navigation. Self-contained; reuses .toast styles.
(function () {
  const STATUS_URL = "/api/admin/enrich/all/status";
  const POLL_MS = 2000;
  const SHOWN_KEY = "vps-enrichall-shown";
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
    balloon.classList.remove("toast-progress"); balloon.classList.add(ok ? "toast-ok" : "toast-err");
    const m = balloon.querySelector(".toast-msg"); if (m) m.innerHTML = html;
    const b = balloon; balloon = null;
    setTimeout(() => { b.classList.remove("show"); setTimeout(() => b.remove(), 300); }, 13000);
  }
  function clearBalloon() { if (!balloon) return; const b = balloon; balloon = null; b.classList.remove("show"); setTimeout(() => b.remove(), 300); }
  const n = (x) => (x || 0).toLocaleString();
  const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

  function render(j) {
    if (j.status === "running") {
      if (j.geoOnly) { setMsg(`<b>Backfilling CC / ASN…</b><br>${n(j.geoEnriched)} filled so far`); return; }
      const phase = j.phase === "reputation" ? "reputation (free bulk)" : "geo / ASN / CC";
      setMsg(`<b>Enriching all IPs…</b> ${esc(phase)}<br>${n(j.geoEnriched)} geo · ${n(j.repEnriched)} reputation`);
    } else if (j.status === "done") {
      if (j.geoOnly) { finish(`<b>CC/ASN backfill complete</b><br>${n(j.geoEnriched)} filled`, true); return; }
      finish(`<b>Enrichment complete</b><br>${n(j.geoEnriched)} geo/ASN/CC · ${n(j.repEnriched)} reputation`, true);
    } else if (j.status === "error") {
      finish(`<b>${j.geoOnly ? "CC/ASN backfill" : "Enrich-all"} failed</b><br>${esc(j.error) || "unknown error"}<br>${n(j.geoEnriched)} done — re-running is safe.`, false);
    }
  }

  async function poll() {
    let j = null;
    try { const r = await fetch(STATUS_URL, { credentials: "same-origin" }); if (r.ok) j = await r.json(); } catch { /* */ }
    if (!j || !j.status) { clearBalloon(); polling = false; return; }
    if (j.status === "running") { render(j); timer = setTimeout(poll, POLL_MS); return; }
    const shown = localStorage.getItem(SHOWN_KEY);
    const fresh = j.finishedAtUtc && (Date.now() - new Date(j.finishedAtUtc).getTime() < 5 * 60 * 1000);
    if (shown !== j.id) { localStorage.setItem(SHOWN_KEY, j.id); if (fresh) render(j); else clearBalloon(); }
    else clearBalloon();
    polling = false;
  }
  function startPolling() { if (polling) return; polling = true; if (timer) clearTimeout(timer); poll(); }

  async function start(geoOnly) {
    const url = geoOnly ? "/api/admin/enrich/geo-all/start" : "/api/admin/enrich/all/start";
    const r = await fetch(url, { method: "POST", credentials: "same-origin" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.ok === false) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY);
    setMsg(geoOnly ? "<b>Backfilling CC / ASN…</b> starting…" : "<b>Enriching all IPs…</b> starting…");
    startPolling(); return j;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.EnrichAll = { start, startPolling };
})();
