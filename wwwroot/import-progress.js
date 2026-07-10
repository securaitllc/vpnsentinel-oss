// Shared background-import progress balloon. Loaded on admin + dashboard; the import runs server-side
// and one balloon follows across navigation. Self-contained; reuses .toast styles.
(function () {
  const STATUS_URL = "/api/import/fortilog/status";
  const START_URL = "/api/import/fortilog/start";
  const POLL_MS = 1500;
  const SHOWN_KEY = "vps-import-shown";   // id of the last finished job we announced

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
    setTimeout(() => { b.classList.remove("show"); setTimeout(() => b.remove(), 300); }, 13000);
  }
  function clearBalloon() {
    if (!balloon) return;
    const b = balloon; balloon = null;
    b.classList.remove("show"); setTimeout(() => b.remove(), 300);
  }
  const n = (x) => (x || 0).toLocaleString();
  const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

  function render(j) {
    const probeBit = (j.probesAdded || j.probesParsed) ? ` · ${n(j.probesAdded)} probe${j.probesAdded === 1 ? "" : "s"}` : "";
    if (j.status === "running") {
      setMsg(`<b>Importing logs…</b> chunk ${j.doneChunks}/${j.totalChunks}<br>`
        + `${n(j.added)} new · ${n(j.duplicates)} already on file${probeBit} · ${n(j.skipped)} other`);
    } else if (j.status === "done") {
      finish(`<b>Import complete</b><br>${n(j.added)} new events from ${n(j.parsed)} VPN-fail lines`
        + (j.probesParsed ? `<br>${n(j.probesAdded)} new probe/alert events from ${n(j.probesParsed)} alert lines` : "")
        + `<br>${n(j.duplicates)} already on file · ${n(j.skipped)} other lines`
        + (j.note ? `<br><span style="opacity:.85">${esc(j.note)}</span>` : ""), true);
    } else if (j.status === "error") {
      finish(`<b>Import failed</b><br>${esc(j.error) || "unknown error"}<br>`
        + `${n(j.added)} imported before the error — re-running is safe (deduped).`, false);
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

    // Terminal: announce once per job id, only if it just finished (not an old completion on reload).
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

  // Start a background import. `payload` is a File/Blob (streamed — no UI freeze on big files) or a string
  // (small manual paste). Throws on rejection (e.g. another import already running).
  async function start(payload) {
    const isText = typeof payload === "string";
    const r = await fetch(START_URL, {
      method: "POST", credentials: "same-origin",
      headers: isText ? { "Content-Type": "text/plain" } : undefined,
      body: payload   // a File/Blob streams to the server without being read into a JS string
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || ("server " + r.status));
    localStorage.removeItem(SHOWN_KEY);   // new job: let its completion announce
    setMsg(`<b>Importing logs…</b> uploading…`);
    startPolling();
    return j;
  }

  // Reconnect to any in-flight import on load so the balloon follows across navigation.
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", startPolling);
  else startPolling();

  window.ImportProgress = { start, startPolling };
})();
