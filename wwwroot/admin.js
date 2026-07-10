"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c =>
  ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));
const fmt = (iso) => iso ? new Date(iso).toISOString().slice(0, 16).replace("T", " ") : "—";
// Vuexy "custom option" SVG-icon check for ON/OFF status (replaces the old ✓ / ○ glyphs).
// Returns HTML — the host element MUST be assigned via innerHTML, not textContent.
const CHK_ON = '<span class="svgchk on"><svg viewBox="0 0 24 24"><path d="M5 13l4 4L19 7"/></svg></span>';
const CHK_OFF = '<span class="svgchk off"></span>';
const onoff = (on, onTxt = "ON", offTxt = "OFF") => (on ? CHK_ON + onTxt : CHK_OFF + offTxt);

async function api(url, opts) {
  const r = await fetch(url, opts);
  if (r.status === 401) { window.location.href = "/login"; throw new Error("unauth"); }
  if (r.status === 403) {
    document.body.innerHTML = "<p style='padding:30px;color:#f85149'>Admin only.</p>"; throw new Error("forbidden");
  }
  if (!r.ok) throw new Error(url + " -> " + r.status + " " + (await r.text()));
  return r.status === 204 ? null : r.json().catch(() => null);
}

let tfMaxFeeds = 15;
async function loadThreatFeed() {
  try {
    const r = await api("/api/admin/threatfeed");
    tfMaxFeeds = r.maxFeeds || 15;
    if ($("#tfToggle")) $("#tfToggle").checked = !!r.enabled;
    renderTfRows(r.feeds || []);
  } catch { /* not admin */ }
}
function tfRow(f) {
  f = f || { name: "", url: "", intervalHours: 24, enabled: true };
  const dot = f.error ? "bad" : (f.lastRunUtc ? "ok" : "unknown");
  const last = f.lastRunUtc
    ? `${(f.total || 0).toLocaleString()} IPs<br><small class="muted">${(f.count || 0).toLocaleString()} new · ${fmt(f.lastRunUtc)}</small>`
    : "—";
  const tr = document.createElement("tr");
  tr.innerHTML = `
    <td><span class="tf-dot ${dot}" title="${esc(f.error || (f.lastRunUtc ? 'reachable' : 'not run yet'))}"></span></td>
    <td><input class="tf-name" value="${esc(f.name || "")}" placeholder="name" style="width:100%" /></td>
    <td><input class="tf-url" value="${esc(f.url || "")}" placeholder="https://…/list.txt" style="width:100%" /></td>
    <td><input class="tf-int" type="number" min="1" max="168" value="${f.intervalHours || 24}" style="width:64px" /></td>
    <td><select class="tf-action" title="Block → IPs go to the blocklist (domains skipped). Allow → IPs go to the IP allowlist (domains skipped)." style="width:100%">
      <option value="block">Block</option><option value="allow">Allow</option></select></td>
    <td style="text-align:center"><input type="checkbox" class="tf-en" ${f.enabled !== false ? "checked" : ""} /></td>
    <td class="tf-last muted" style="font-size:12px">${last}</td>
    <td style="white-space:nowrap"><button class="btn-icon tf-test" title="Detect what the feed contains (IPs vs domains) + how many are new"><i class="bx bx-plug"></i></button>
      <button class="btn-icon tf-run" title="Import this feed now (block or allow per the Action)"><i class="bx bx-down-arrow-circle"></i></button>
      <button class="btn-icon tf-del" title="Remove"><i class="bx bx-x"></i></button></td>`;
  tr.querySelector(".tf-action").value = f.action === "allow" ? "allow" : "block";
  tr.querySelector(".tf-del").onclick = () => { tr.remove(); applyTfPaging(); };
  tr.querySelector(".tf-run").onclick = async () => {
    const url = tr.querySelector(".tf-url").value.trim(); if (!url) return;
    const cell = tr.querySelector(".tf-last");
    cell.textContent = "Importing…";
    try {
      const j = await api("/api/admin/threatfeed/run?url=" + encodeURIComponent(url), { method: "POST" });
      cell.innerHTML = j.ok
        ? `<small class="muted">blocked ${(j.blocked || 0).toLocaleString()} · allowed ${(j.allowed || 0).toLocaleString()} IP · +${(j.domainsAdded || 0).toLocaleString()} domains${j.domainsSkipped ? ` · ${(j.domainsSkipped).toLocaleString()} dom skipped` : ""}${(j.errors && j.errors.length) ? " · err" : ""}</small>`
        : `<span style="color:var(--red)">${esc(j.error || "failed")}</span>`;
    } catch (e) { cell.innerHTML = `<span style="color:var(--red)">${esc(e.message)}</span>`; }
  };
  tr.querySelector(".tf-test").onclick = async () => {
    const url = tr.querySelector(".tf-url").value.trim(); if (!url) return;
    const dotEl = tr.querySelector(".tf-dot"); dotEl.className = "tf-dot unknown"; dotEl.title = "checking…";
    try {
      const j = await api("/api/admin/threatfeed/test?url=" + encodeURIComponent(url));
      dotEl.className = "tf-dot " + (j.reachable ? "ok" : "bad");
      if (j.reachable) {
        // Auto-rewrite feedback: if /blob/ was normalized to raw, reflect it in the field.
        if (j.normalizedUrl && j.normalizedUrl !== url) tr.querySelector(".tf-url").value = j.normalizedUrl;
        dotEl.title = `${(j.ips || 0).toLocaleString()} IPs · ${(j.domains || 0).toLocaleString()} domains · ${(j.newCount || 0).toLocaleString()} new`;
        tr.querySelector(".tf-last").innerHTML =
          `${(j.ips || 0).toLocaleString()} IPs · ${(j.domains || 0).toLocaleString()} domains<br><small class="muted">${(j.newCount || 0).toLocaleString()} new IPs if blocked</small>`;
      } else { dotEl.title = j.error || "unreachable"; tr.querySelector(".tf-last").textContent = "unreachable"; }
    } catch (e) { dotEl.className = "tf-dot bad"; dotEl.title = e.message; }
  };
  return tr;
}
function renderTfRows(feeds) {
  const tb = $("#tfRows"); if (!tb) return;
  tb.innerHTML = "";
  feeds.forEach(f => tb.appendChild(tfRow(f)));
  if (!feeds.length) tb.appendChild(tfRow());
  tfPage = 1; applyTfPaging();
}

// ── Threat-feed table: client-side search + pagination.
//    Rows stay in the DOM (hidden off-page) so inline edits persist; collectTf reads them all.
let tfPage = 1;
const TF_PAGE = 4;
const tfRowsAll = () => [...($("#tfRows")?.querySelectorAll("tr") || [])];
function applyTfPaging() {
  const f = ($("#tfSearch")?.value || "").trim().toLowerCase();
  const rows = tfRowsAll();
  const vis = rows.filter(tr => {
    if (!f) return true;
    const n = (tr.querySelector(".tf-name")?.value || "").toLowerCase();
    const u = (tr.querySelector(".tf-url")?.value || "").toLowerCase();
    return n.includes(f) || u.includes(f);
  });
  const total = vis.length;
  const pages = Math.max(1, Math.ceil(total / TF_PAGE));
  tfPage = Math.min(Math.max(1, tfPage), pages);
  const start = (tfPage - 1) * TF_PAGE;
  const onPage = new Set(vis.slice(start, start + TF_PAGE));
  rows.forEach(tr => { tr.style.display = onPage.has(tr) ? "" : "none"; });
  renderTfPager(total, pages, start, Math.min(start + TF_PAGE, total));
}
function renderTfPager(total, pages, start, end) {
  const el = $("#tfPager"); if (!el) return;
  if (total <= TF_PAGE) { el.innerHTML = total ? `<span class="pager-info">${total} feed${total === 1 ? "" : "s"}</span>` : ""; return; }
  const n = [`<button class="pg-btn" data-pg="1" ${tfPage === 1 ? "disabled" : ""}>«</button>`,
             `<button class="pg-btn" data-pg="${tfPage - 1}" ${tfPage === 1 ? "disabled" : ""}>‹</button>`];
  for (const p of periPageList(tfPage, pages))
    n.push(p === "…" ? `<span class="pg-ellipsis">…</span>`
      : `<button class="pg-btn ${p === tfPage ? "active" : ""}" data-pg="${p}">${p}</button>`);
  n.push(`<button class="pg-btn" data-pg="${tfPage + 1}" ${tfPage === pages ? "disabled" : ""}>›</button>`,
         `<button class="pg-btn" data-pg="${pages}" ${tfPage === pages ? "disabled" : ""}>»</button>`);
  el.innerHTML = `<span class="pager-info">Showing ${start + 1}–${end} of ${total}</span><span class="pager-btns">${n.join("")}</span>`;
}
$("#tfPager")?.addEventListener("click", (e) => {
  const b = e.target.closest("[data-pg]"); if (!b || b.disabled) return;
  tfPage = +b.dataset.pg; applyTfPaging();
});
$("#tfSearch")?.addEventListener("input", () => { tfPage = 1; applyTfPaging(); });
function collectTf() {
  return [...$("#tfRows").querySelectorAll("tr")].map(tr => ({
    name: tr.querySelector(".tf-name").value.trim(),
    url: tr.querySelector(".tf-url").value.trim(),
    intervalHours: parseInt(tr.querySelector(".tf-int").value, 10) || 24,
    enabled: tr.querySelector(".tf-en").checked,
    action: tr.querySelector(".tf-action")?.value === "allow" ? "allow" : "block",
  })).filter(f => f.url);
}
async function saveThreatFeed() {
  const enabled = $("#tfToggle")?.checked || false;
  const feeds = collectTf();
  if (enabled && feeds.some(f => f.enabled) &&
      !confirm("Threat-feed import is ON. Enabled feeds import on their schedule — Block feeds add IPs to your blocklist; Allow feeds add IPs to the IP allowlist (domains skipped). Continue?")) return;
  const msg = $("#tfMsg"); msg.textContent = "Saving…";
  const r = await fetch("/api/admin/threatfeed", { method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled, feeds }) });
  msg.textContent = r.ok ? "Saved ✓" : "Failed"; setTimeout(() => (msg.textContent = ""), 1800);
  loadThreatFeed();
}
$("#tfAdd")?.addEventListener("click", () => {
  if ($("#tfRows").querySelectorAll("tr").length >= tfMaxFeeds) { $("#tfMsg").textContent = `Max ${tfMaxFeeds} feeds.`; return; }
  if ($("#tfSearch")) $("#tfSearch").value = "";    // clear filter so the new row shows
  $("#tfRows").appendChild(tfRow());
  tfPage = Math.ceil(tfRowsAll().length / TF_PAGE);
  applyTfPaging();
  tfRowsAll().slice(-1)[0]?.querySelector(".tf-name")?.focus();
});
$("#tfSave")?.addEventListener("click", saveThreatFeed);
$("#tfRunAll")?.addEventListener("click", async () => {
  const b = $("#tfRunAll"), msg = $("#tfMsg");
  b.disabled = true; const t0 = b.innerHTML; b.innerHTML = '<i class="bx bx-down-arrow-circle"></i> Importing…';
  msg.textContent = "Importing all enabled feeds…";
  try {
    const j = await api("/api/admin/threatfeed/run", { method: "POST" });
    msg.textContent = j.ok
      ? `✓ ${j.feeds} feed(s): blocked ${(j.blocked || 0).toLocaleString()} IP · allowlisted ${(j.allowed || 0).toLocaleString()} IP + ${(j.domainsAdded || 0).toLocaleString()} domains${j.domainsSkipped ? ` · ${(j.domainsSkipped).toLocaleString()} domains skipped (block feeds)` : ""}${(j.errors && j.errors.length) ? " · errors: " + j.errors.join("; ") : ""}`
      : (j.error || "Failed");
  } catch (e) { msg.textContent = "Failed: " + e.message; }
  b.disabled = false; b.innerHTML = t0;
  loadThreatFeed();
});

// AbuseIPDB key config (Admin). Write-only key.
async function loadAbuseIpdb() {
  try {
    const r = await api("/api/admin/abuseipdb");
    $("#aipEnabled").checked = !!r.enabled;
    $("#aipKey").placeholder = r.configured ? `Key set (${r.keySource}) — paste to replace` : "AbuseIPDB API key";
    $("#aipStatus").innerHTML = r.configured
      ? `${onoff(r.enabled)} — key configured (${r.keySource})`
      : "No API key configured — reporting & second-opinion lookups disabled.";
    $("#aipStatus").style.color = r.configured && r.enabled ? "var(--green)" : "var(--muted)";
  } catch { /* not admin */ }
}
$("#aipSave")?.addEventListener("click", async () => {
  const body = {
    apiKey: $("#aipKey").value,
    enabled: $("#aipEnabled").checked,
  };
  const r = await fetch("/api/admin/abuseipdb", { method: "PUT",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const msg = $("#aipMsg");
  msg.textContent = r.ok ? "Saved ✓" : "Failed";
  $("#aipKey").value = "";
  setTimeout(() => (msg.textContent = ""), 2000);
  loadAbuseIpdb();
});

// Backfill (Admin): runs SERVER-SIDE in the background (day by day), so you can navigate away — the
// progress balloon at the bottom follows you. Dedups on the FAZ id, so re-running is safe.
$("#backfillBtn")?.addEventListener("click", async () => {
  const days = $("#bfDays").value;
  const msg = $("#bfMsg"); const btn = $("#backfillBtn");
  btn.disabled = true; msg.style.color = "var(--muted)";
  try {
    await window.BackfillProgress.start(days);   // returns immediately; balloon shows progress
    msg.style.color = "var(--green)";
    msg.textContent = `Backfill started for the last ${days} day(s) — it runs in the background; watch the progress balloon. You can leave this page.`;
  } catch (e) {
    msg.style.color = "var(--red)";
    msg.textContent = "Couldn't start backfill: " + e.message;
  }
  btn.disabled = false;
});

// Import IP list (Admin) — bootstrap history from a pasted/uploaded IP list.
$("#impFile")?.addEventListener("change", (e) => {
  const file = e.target.files[0]; if (!file) return;
  $("#impFileName").textContent = file.name + " — reading…";
  const reader = new FileReader();
  reader.onload = () => { $("#impText").value = reader.result; $("#impFileName").textContent = file.name + " loaded"; };
  reader.onerror = () => { $("#impFileName").textContent = "Could not read file"; };
  reader.readAsText(file);
});
$("#impRun")?.addEventListener("click", async () => {
  const text = $("#impText").value, msg = $("#impMsg");
  if (!text.trim()) { msg.style.color = "var(--red)"; msg.textContent = "Nothing to import — choose a file or paste IPs."; return; }
  const asBlocked = $("#impBlocked").checked, days = $("#impDays").value || 0;
  // Server-side background import — progress balloon follows you; you can leave this page.
  try {
    await window.ListImportProgress.start(text, asBlocked, days);
    msg.style.color = "var(--green)"; msg.textContent = "Importing in the background — progress shows in the balloon. You can leave this page.";
    $("#impText").value = "";
  } catch (e) {
    msg.style.color = "var(--red)"; msg.textContent = "✗ Couldn't start import: " + e.message;
  }
});

// FortiAnalyzer raw-log import (Admin). A chosen file is STREAMED straight to the server on import — we
// never read multi-MB files into a JS string or the textarea (that froze the UI). The textarea is only
// for small manual pastes.
let _rawFile = null;
$("#rawFile")?.addEventListener("change", (e) => {
  _rawFile = e.target.files[0] || null;
  if (!_rawFile) { $("#rawFileName").textContent = ""; return; }
  $("#rawFileName").textContent = `${_rawFile.name} ready (${(_rawFile.size / 1048576).toFixed(1)} MB) — click Import`;
  $("#rawText").value = "";   // file path: don't load into the textarea (huge files freeze it)
});
// Import runs server-side (RawImportService); keeps going if you leave the page. import-progress.js
// shows live progress.
$("#rawImport")?.addEventListener("click", async () => {
  const text = $("#rawText").value;
  const payload = _rawFile || (text.trim() ? text : null);
  const msg = $("#rawMsg");
  if (!payload) { msg.style.color = "var(--red)"; msg.textContent = "Nothing to import — paste lines or choose a file."; return; }
  $("#rawImport").disabled = true;
  msg.style.color = "var(--muted)"; msg.textContent = "Uploading & starting background import…";
  try {
    const j = await window.ImportProgress.start(payload);
    _rawFile = null; if ($("#rawFile")) $("#rawFile").value = ""; $("#rawFileName").textContent = "";
    msg.style.color = "var(--green)";
    msg.textContent = `Import started in the background — ${(j.totalLines || 0).toLocaleString()} lines `
      + `in ${j.totalChunks} chunks. You can leave this page; the progress balloon follows you.`;
  } catch (e) {
    msg.style.color = "var(--red)";
    msg.textContent = "Could not start import: " + e.message
      + (String(e.message).includes("already running") ? " — watch the balloon for the one in progress." : "");
  }
  $("#rawImport").disabled = false;
});

// Block policy (Admin). Save patches the runtime overrides.
async function loadBlockPolicy() {
  try {
    const r = await api("/api/admin/blockpolicy");
    $("#bpFail").value = r.minTotalFailures;
    $("#bpDays").value = r.minDistinctDays;
    $("#bpWindow").value = r.evaluationWindowDays;
    $("#bpDur").value = r.blockDurationMonths;
    $("#bpLife").value = r.minLifetimeFailures;
    if ($("#bpFw")) $("#bpFw").value = r.minDistinctFirewalls;
    $("#bpFlEnabled").checked = !!r.fastLaneEnabled;
    $("#bpFlBurst").value = r.fastLaneBurstFailures;
    $("#bpFlWindow").value = r.fastLaneWindowMinutes;
    $("#bpFlHours").value = r.fastLaneBlockHours;
  } catch { /* not admin */ }
}
$("#bpSave")?.addEventListener("click", async () => {
  const num = (id) => { const v = parseInt($(id).value, 10); return Number.isFinite(v) ? v : null; };
  const body = {
    minTotalFailures: num("#bpFail"), minDistinctDays: num("#bpDays"),
    evaluationWindowDays: num("#bpWindow"), blockDurationMonths: num("#bpDur"),
    minLifetimeFailures: num("#bpLife"), minDistinctFirewalls: num("#bpFw"),
    fastLaneEnabled: $("#bpFlEnabled").checked,
    fastLaneBurstFailures: num("#bpFlBurst"), fastLaneWindowMinutes: num("#bpFlWindow"),
    fastLaneBlockHours: num("#bpFlHours"),
  };
  const r = await fetch("/api/admin/blockpolicy", { method: "PUT",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const msg = $("#bpMsg");
  msg.style.color = r.ok ? "var(--green)" : "var(--red)";
  msg.textContent = r.ok ? "Saved ✓ — applies on the next evaluation." : "Failed";
  setTimeout(() => (msg.textContent = ""), 3000);
  loadBlockPolicy();
});
$("#swRun")?.addEventListener("click", async () => {
  const min = Math.max(1, parseInt($("#swMin").value, 10) || 25);
  if (!confirm(`Block every watched IP with ≥ ${min} all-time failures now? This adds them to the FortiGate feed.`)) return;
  const msg = $("#swMsg");
  msg.style.color = "var(--muted)"; msg.textContent = "Sweeping…"; $("#swRun").disabled = true;
  try {
    const r = await fetch("/api/admin/block-sweep?minFailures=" + min, { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { msg.style.color = "var(--red)"; msg.textContent = "Sweep failed: " + (j.error || r.status); }
    else {
      msg.style.color = "var(--green)";
      msg.textContent = `✓ Blocked ${j.blocked?.toLocaleString()} IPs (≥${j.threshold}, `
        + `${j.candidates?.toLocaleString()} matched, ${j.skippedAllowlisted?.toLocaleString()} allowlisted skipped).`;
    }
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Sweep error: " + e.message; }
  $("#swRun").disabled = false;
});

// Backfill CC/ASN for EVERY IP missing it — server-side, chunked, loops until none left (free ip-api). Balloon-tracked.
$("#geoBackfill")?.addEventListener("click", async () => {
  const btn = $("#geoBackfill"), msg = $("#geoMsg");
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = "Starting CC/ASN backfill…";
  try {
    await window.EnrichAll.start(true);   // geoOnly: loops every missing IP in chunks, server-side
    msg.style.color = "var(--green)";
    msg.textContent = "Backfilling CC/ASN server-side — watch the balloon. Fills every missing IP in chunks; you can leave this page.";
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Couldn't start: " + e.message; }
  btn.disabled = false;
});
// Enrich EVERY offender server-side (free geo/ASN/CC for all, then free bulk reputation). Background + balloon.
$("#enrichAll")?.addEventListener("click", async () => {
  const btn = $("#enrichAll"), msg = $("#geoMsg");
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = "Starting full enrichment…";
  try {
    await window.EnrichAll.start();
    msg.style.color = "var(--green)";
    msg.textContent = "Enriching all IPs server-side — watch the balloon. It's a long pass (free, rate-limited); you can leave this page.";
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Couldn't start: " + e.message; }
  btn.disabled = false;
});
// Database compaction (Admin). Dedups, recomputes counters, clears log ids, VACUUMs.
const kb = (b) => b >= 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.round(b / 1024) + " KB";
$("#compactBtn")?.addEventListener("click", async () => {
  const msg = $("#compactMsg");
  msg.style.color = "var(--muted)"; msg.textContent = "Compacting… this can take a moment.";
  $("#compactBtn").disabled = true;
  try {
    const r = await fetch("/api/admin/maintenance/compact", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { msg.style.color = "var(--red)"; msg.textContent = "Compact failed: " + (j.error || r.status); }
    else {
      msg.style.color = "var(--green)";
      msg.textContent = `✓ Removed ${j.removedDuplicates?.toLocaleString()} duplicate rows · `
        + `cleared ${j.clearedLogIds?.toLocaleString()} log ids · recomputed ${j.offendersRecomputed?.toLocaleString()} offenders · `
        + `freed ${kb(j.bytesFreed || 0)} (${kb(j.bytesBefore || 0)} → ${kb(j.bytesAfter || 0)}).`;
      loadDbStats();   // refresh the now-stale size panel
    }
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Compact error: " + e.message; }
  $("#compactBtn").disabled = false;
});

// Recompute Recent-abuse / Bot flags from stored reputation data (no API).
$("#reflagBtn")?.addEventListener("click", async () => {
  const msg = $("#reflagMsg");
  msg.style.color = "var(--muted)"; msg.textContent = "Recomputing…"; $("#reflagBtn").disabled = true;
  try {
    const r = await fetch("/api/admin/maintenance/recompute-flags", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { msg.style.color = "var(--red)"; msg.textContent = "Failed: " + (j.error || r.status); }
    else {
      msg.style.color = "var(--green)";
      msg.textContent = `✓ Updated ${j.changed?.toLocaleString()} of ${j.scanned?.toLocaleString()} enriched IPs (no API used).`;
    }
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Error: " + e.message; }
  $("#reflagBtn").disabled = false;
});

// Backup database — consistent VACUUM INTO snapshot to App_Data; safe before server maintenance.
$("#backupBtn")?.addEventListener("click", async () => {
  const msg = $("#backupMsg");
  msg.style.color = "var(--muted)"; msg.textContent = "Snapshotting…"; $("#backupBtn").disabled = true;
  try {
    const r = await fetch("/api/admin/maintenance/backup", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) { msg.style.color = "var(--red)"; msg.textContent = "Backup failed: " + (j.error || r.status); }
    else { msg.style.color = "var(--green)"; msg.textContent = `✓ ${j.file} (${kb(j.bytes || 0)}) saved in App_Data.`; }
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Backup error: " + e.message; }
  $("#backupBtn").disabled = false;
});

// ── Users & access ──
let allUsers = [];
const uname = (u) => (((u.firstName || "") + " " + (u.lastName || "")).trim()) || u.username;
const roleClass = (r) => "role-" + (r || "").toLowerCase();
const roleOptions = (sel) => ["Admin", "Analyst", "Viewer"].map(r => `<option ${r === sel ? "selected" : ""}>${r}</option>`).join("");
const ROLE_DESC = {
  Admin: "Full control — manage users, blocking, and configuration.",
  Analyst: "Block / allowlist / report on offenders. No admin or user management.",
  Viewer: "Read-only dashboard. No actions.",
};
const ROLE_ICON = { Admin: "bx-shield-quarter", Analyst: "bx-target-lock", Viewer: "bx-show" };

async function load() {
  allUsers = await api("/api/admin/users");
  renderRoles();
  renderUsersTable();
  $("#userList").style.display = "";
  $("#userDetail").style.display = "none";
}

function renderRoles() {
  $("#rolesRow").innerHTML = ["Admin", "Analyst", "Viewer"].map(role => {
    const m = allUsers.filter(u => u.role === role);
    return `<section class="role-card2">
      <div class="rc-top">
        <span class="muted rc-total">Total <b>${m.length}</b> user${m.length === 1 ? "" : "s"}</span>
      </div>
      <div class="rc-name"><i class="bx ${ROLE_ICON[role] || "bx-user"}"></i> ${role}</div>
      <p class="muted rc-desc">${ROLE_DESC[role]}</p>
    </section>`;
  }).join("");
}

// Export the user list to CSV (client-side).
function exportUsersCsv() {
  const head = ["Name", "Username", "Email", "Role", "Status", "Last login (UTC)"];
  const rows = allUsers.map(u => [
    uname(u), u.username, u.email || "", u.role,
    u.isActive ? "Active" : "Suspended", u.lastLoginUtc ? fmt(u.lastLoginUtc) : "",
  ]);
  const escCsv = (v) => {
    let s = (v ?? "").toString();
    if (/^[=+\-@\t\r\n]/.test(s)) s = "'" + s;   // neutralize spreadsheet formula injection
    return `"${s.replace(/"/g, '""')}"`;
  };
  const csv = [head, ...rows].map(r => r.map(escCsv).join(",")).join("\r\n");
  const blob = new Blob(["﻿" + csv], { type: "text/csv;charset=utf-8;" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "vpn-sentinel-users.csv";
  a.click();
  URL.revokeObjectURL(a.href);
}
$("#usersExport")?.addEventListener("click", exportUsersCsv);

function renderUsersTable() {
  $("#uTable tbody").innerHTML = allUsers.map(u => `
    <tr data-id="${u.id}">
      <td><b>${esc(uname(u))}</b><div class="muted" style="font-size:11px">@${esc(u.username)}</div></td>
      <td>${esc(u.email) || "—"}</td>
      <td><span class="role-badge ${roleClass(u.role)}">${esc(u.role)}</span></td>
      <td>${u.isActive ? '<span class="pill Cleared">Active</span>' : '<span class="pill Blocked">Suspended</span>'}</td>
      <td class="muted">${fmt(u.lastLoginUtc)}</td>
      <td style="text-align:right"><button class="btn btn-ghost" data-view="${u.id}" title="View details &amp; security"><i class="bx bx-show"></i> View</button></td>
    </tr>`).join("");
  document.querySelectorAll("#uTable [data-view]").forEach(b => b.addEventListener("click", () => openUserDetail(+b.dataset.view)));
}

function openUserDetail(id) {
  const u = allUsers.find(x => x.id === id); if (!u) return;
  $("#userList").style.display = "none";
  const d = $("#userDetail"); d.style.display = "";
  d.innerHTML = `
    <section class="panel">
      <div class="user-profile">
        <h2 style="margin:12px 0 6px">${esc(uname(u))}</h2>
        <span class="role-badge ${roleClass(u.role)}">${esc(u.role)}</span>
      </div>
      <div class="admin-sec-title" style="margin:18px 0 8px">Details</div>
      <div class="ud-kv"><span>Username</span><b>${esc(u.username)}</b></div>
      <div class="ud-kv"><span>Name</span><b>${esc(uname(u))}</b></div>
      <div class="ud-kv"><span>Email</span><b>${esc(u.email) || "—"}</b></div>
      <div class="ud-kv"><span>Role</span><b><span class="role-badge ${roleClass(u.role)}">${esc(u.role)}</span></b></div>
      <div class="ud-kv"><span>Review emails</span><b>${u.receiveReviewEmails ? "Yes" : "No"}</b></div>
      <div class="ud-kv"><span>Status</span><b>${u.isActive ? CHK_ON + "Active" : CHK_OFF + "Suspended"}</b></div>
      <div class="ud-kv"><span>Last login</span><b>${fmt(u.lastLoginUtc)}</b></div>
      <div class="ud-kv"><span>Created</span><b>${fmt(u.createdAtUtc)}</b></div>
      <div class="actions" style="margin-top:14px">
        <button class="btn btn-primary" id="udEdit" title="Edit this user's details &amp; role"><i class="bx bx-edit"></i> Edit details</button>
        <button class="btn btn-red" id="udDelete" title="Permanently delete this user">Delete</button>
        <span id="udMsg" class="muted"></span>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><h2>Change password</h2></div>
      <div class="actions" style="flex-direction:column;align-items:stretch;gap:8px;max-width:340px">
        <input id="udPw" type="password" placeholder="New password (min 10)" autocomplete="new-password" />
        <input id="udPw2" type="password" placeholder="Confirm new password" autocomplete="new-password" />
        <label class="muted"><input type="checkbox" id="udForce" /> Force password change on next login</label>
        <button class="btn btn-primary" id="udPwSave" title="Set a new password for this user">Save new password</button>
        <span id="udPwMsg" class="muted"></span>
      </div>
      <hr style="border:none;border-top:1px solid var(--line);margin:16px 0" />
      <div class="panel-head"><h2>Account</h2></div>
      <div class="actions" style="align-items:center">
        <span class="muted">This account is <b>${u.isActive ? "active" : "suspended"}</b>.</span>
        <button class="btn ${u.isActive ? "btn-red" : "btn-green"}" id="udActive">${u.isActive ? "Suspend" : "Activate"}</button>
        ${u.mustChangePassword ? '<span class="pill Blocked" title="Must change password at next login">must change pw</span>' : ""}
      </div>
    </section>
    <div class="span-all" style="margin-top:6px"><button class="btn" id="udBack"><i class="bx bx-left-arrow-alt"></i> Back to users</button></div>`;

  $("#udBack").addEventListener("click", () => load());
  $("#udEdit").addEventListener("click", () => openEditUser(id));
  $("#udDelete").addEventListener("click", async () => {
    if (!confirm("Permanently delete this user?")) return;
    const r = await fetch("/api/admin/users/" + id, { method: "DELETE" });
    if (!r.ok) { alert((await r.json().catch(() => ({}))).error || "Delete failed"); return; }
    load();
  });
  $("#udPwSave").addEventListener("click", async () => {
    const pw = $("#udPw").value, pw2 = $("#udPw2").value, m = $("#udPwMsg");
    if (pw.length < 10) { m.style.color = "var(--red)"; m.textContent = "Password must be at least 10 characters."; return; }
    if (pw !== pw2) { m.style.color = "var(--red)"; m.textContent = "Passwords don't match."; return; }
    const r = await fetch("/api/admin/users/" + id + "/password", { method: "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: pw, mustChange: $("#udForce").checked }) });
    m.style.color = r.ok ? "var(--green)" : "var(--red)";
    m.textContent = r.ok ? "Password updated ✓" : ((await r.json().catch(() => ({}))).error || "Failed");
    if (r.ok) { $("#udPw").value = ""; $("#udPw2").value = ""; allUsers = await api("/api/admin/users"); }
  });
  $("#udActive").addEventListener("click", async () => {
    const r = await fetch("/api/admin/users/" + id + "/active", { method: "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ active: !u.isActive }) });
    if (!r.ok) { alert((await r.json().catch(() => ({}))).error || "Failed"); return; }
    allUsers = await api("/api/admin/users"); openUserDetail(id);
  });
}

function openEditUser(id) {
  const u = allUsers.find(x => x.id === id); if (!u) return;
  $("#emTitle").textContent = "Edit " + u.username;
  $("#emFn").value = u.firstName || "";
  $("#emLn").value = u.lastName || "";
  $("#emUser").value = u.username;
  $("#emEm").value = u.email || "";
  $("#emRole").innerHTML = roleOptions(u.role);
  $("#emRev").checked = !!u.receiveReviewEmails;
  $("#emMsg").textContent = "";
  $("#editModal").hidden = false;
  $("#emSave").onclick = async () => {
    const body = { firstName: $("#emFn").value, lastName: $("#emLn").value, email: $("#emEm").value,
      receiveReviewEmails: $("#emRev").checked, role: $("#emRole").value };
    const r = await fetch("/api/admin/users/" + id, { method: "PUT",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) {
      const m = $("#emMsg"); m.style.color = "var(--red)";
      m.textContent = (await r.json().catch(() => ({}))).error || "Failed"; return;
    }
    $("#editModal").hidden = true;
    allUsers = await api("/api/admin/users");
    if ($("#userDetail").style.display !== "none") openUserDetail(id);
    else { renderRoles(); renderUsersTable(); }
  };
}
const closeEdit = () => { $("#editModal").hidden = true; };
$("#emClose")?.addEventListener("click", closeEdit);
$("#emCancel")?.addEventListener("click", closeEdit);
$("#editModal")?.addEventListener("click", (e) => { if (e.target.id === "editModal") closeEdit(); });

$("#addToggle")?.addEventListener("click", () => {
  const f = $("#addForm"); f.style.display = f.style.display === "none" ? "" : "none";
});
$("#addBtn").addEventListener("click", async () => {
  const body = {
    username: $("#nu").value, password: $("#np").value, role: $("#nr").value,
    firstName: $("#nfn").value, lastName: $("#nln").value, email: $("#nem").value,
    receiveReviewEmails: $("#nre").checked,
  };
  const r = await fetch("/api/admin/users", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const msg = $("#msg");
  if (r.ok) {
    msg.textContent = "Added.";
    ["nfn","nln","nem","nu","np"].forEach(i => $("#"+i).value="");
    $("#nre").checked = false; $("#addForm").style.display = "none"; load();
  } else { msg.textContent = (await r.json().catch(() => ({}))).error || ("Failed " + r.status); }
});
$("#logoutBtn").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" }); window.location.href = "/login";
});
load().catch(() => {});
loadThreatFeed();
loadAbuseIpdb();
loadBlockPolicy();
loadFortiAnalyzer();
loadProbeConfig();
loadFeed();

// ── Connections: FortiAnalyzer. Secrets are write-only; Test uses SAVED settings, so Save first. ──
async function loadFortiAnalyzer() {
  try {
    const r = await api("/api/admin/fortianalyzer");
    $("#fazUrl").value = r.baseUrl || "";
    $("#fazAdom").value = r.adom || "";
    $("#fazDevice").value = r.deviceId || "";
    $("#fazUser").value = r.apiUser || "";
    $("#fazVpn").value = ["SslVpn", "IPsec", "Both"].includes(r.vpnType) ? r.vpnType : "SslVpn";
    if (r.searchTimeoutSeconds != null) $("#fazTimeout").value = r.searchTimeoutSeconds;
    $("#fazEnabled").checked = !!r.enabled;
    $("#fazInsecure").checked = !!r.insecure;
    $("#fazKey").placeholder = r.keyConfigured ? `API key set (${r.keySource}) — paste to replace` : "FortiAnalyzer API key";
    const ok = r.keyConfigured && r.baseUrl && r.enabled;
    $("#fazStatus").innerHTML = !r.baseUrl ? "No FortiAnalyzer URL configured — harvesting is idle."
      : !r.keyConfigured ? "URL set but no API key — harvesting is idle."
      : (r.enabled ? `${CHK_ON}Configured (key ${esc(r.keySource)}) and harvesting enabled.`
                   : `${CHK_OFF}Configured, but harvesting is disabled.`);
    $("#fazStatus").style.color = ok ? "var(--green)" : "var(--muted)";
    const tile = $("#fazTileState");
    if (tile) {
      tile.innerHTML = !r.baseUrl ? "Not configured"
        : !r.keyConfigured ? "URL set · no API key"
        : (r.enabled ? `${CHK_ON}Harvesting enabled` : `${CHK_OFF}Harvesting off`);
      tile.style.color = ok ? "var(--green)" : "var(--muted)";
    }
  } catch { /* not admin */ }
}
$("#fazSave")?.addEventListener("click", async () => {
  const to = parseInt($("#fazTimeout").value, 10);
  const body = {
    baseUrl: $("#fazUrl").value, adom: $("#fazAdom").value, apiUser: $("#fazUser").value,
    deviceId: $("#fazDevice").value, vpnType: $("#fazVpn").value, apiKey: $("#fazKey").value,
    insecure: $("#fazInsecure").checked, enabled: $("#fazEnabled").checked,
    searchTimeoutSeconds: Number.isFinite(to) ? to : null,
  };
  const msg = $("#fazMsg"); msg.textContent = "Saving…";
  try {
    const r = await fetch("/api/admin/fortianalyzer", { method: "PUT",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    await saveFeedExtras();   // Exclude-IPv6, Public feed base URL + Dashboard URL all live in this (FortiAnalyzer) section
    msg.textContent = r.ok ? "Saved ✓" : "Failed";
  } catch { msg.textContent = "Failed"; }
  $("#fazKey").value = "";
  setTimeout(() => (msg.textContent = ""), 2000);
  loadFortiAnalyzer();
});
$("#fazTest")?.addEventListener("click", async () => {
  const s = $("#fazStatus"); s.style.color = "var(--muted)"; s.textContent = "Testing FortiAnalyzer connection (saved settings)…";
  try {
    const r = await fetch("/api/admin/fortianalyzer/test", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    s.style.color = j.ok ? "var(--green)" : "var(--red)";
    s.textContent = (j.ok ? "✓ " : "✕ ") + (j.detail || "no response");
  } catch (e) { s.style.color = "var(--red)"; s.textContent = "Test failed: " + e.message; }
});

// ── SSL-VPN alerts / probes ──
async function loadProbeConfig() {
  try {
    const r = await api("/api/admin/probe-config");
    $("#probeLogType").value = r.fazLogType || "";
    $("#probeFilter").value = r.fazFilter || "";
    if (r.minEventsToBlock != null) $("#probeMinEvents").value = r.minEventsToBlock;
    if (r.minPortsToBlock != null) $("#probeMinPorts").value = r.minPortsToBlock;
    if (r.windowMinutes != null) $("#probeWindow").value = r.windowMinutes;
    if (r.retentionDays != null) $("#probeRetention").value = r.retentionDays;
    $("#probeEnabled").checked = !!r.enabled;
    $("#probeAutoBlock").checked = !!r.autoBlock;
    $("#probeToken").placeholder = r.ingestTokenConfigured ? "Token set — paste to replace" : "Push ingest token (blank = push disabled)";
    $("#probeStatus").innerHTML = r.ingestTokenConfigured
      ? `${CHK_ON}Push ingestion enabled. Pull from FAZ ${r.enabled ? "ON" : "OFF"}; auto-block ${r.autoBlock ? "ON" : "OFF"}.`
      : `Push ingestion disabled (no token). Pull from FAZ ${r.enabled ? "ON" : "OFF"}.`;
    $("#probeStatus").style.color = (r.ingestTokenConfigured || r.enabled) ? "var(--green)" : "var(--muted)";
  } catch { /* not admin */ }
}
$("#probeSave")?.addEventListener("click", async () => {
  const num = (id) => { const v = parseInt($(id).value, 10); return Number.isFinite(v) ? v : null; };
  const body = {
    fazLogType: $("#probeLogType").value, fazFilter: $("#probeFilter").value,
    minEventsToBlock: num("#probeMinEvents"), minPortsToBlock: num("#probeMinPorts"),
    windowMinutes: num("#probeWindow"), retentionDays: num("#probeRetention"),
    enabled: $("#probeEnabled").checked, autoBlock: $("#probeAutoBlock").checked,
    ingestToken: $("#probeToken").value,
  };
  const msg = $("#probeMsg"); msg.textContent = "Saving…";
  try {
    const r = await fetch("/api/admin/probe-config", { method: "PUT",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    msg.textContent = r.ok ? "Saved ✓" : "Failed";
  } catch { msg.textContent = "Failed"; }
  $("#probeToken").value = "";
  setTimeout(() => (msg.textContent = ""), 2000);
  loadProbeConfig();
});
$("#probeDiag")?.addEventListener("click", async () => {
  const s = $("#probeStatus"); s.style.color = "var(--muted)"; s.textContent = "Running probe diagnostic (last 24h, read-only)…";
  try {
    const r = await fetch("/api/admin/probe/diagnose?hours=24", { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (j.ok) {
      s.style.color = j.parsedProbes > 0 ? "var(--green)" : "var(--muted)";
      s.textContent = `✓ ${j.totalRows} rows, ${j.parsedProbes} parsed probe(s) (logtype ${j.config?.logtype}). ${j.parsedProbes ? "Filter looks good." : "No rows — check the filter/logtype."}`;
    } else { s.style.color = "var(--red)"; s.textContent = "✕ " + (j.error || "diagnostic failed"); }
  } catch (e) { s.style.color = "var(--red)"; s.textContent = "Diagnostic failed: " + e.message; }
});

// ── Feed output & paths ──
async function loadFeed() {
  try {
    const r = await api("/api/admin/feed");
    if ($("#feedPath")) $("#feedPath").value = r.feedFilePath || "";
    if ($("#feedArchiveDir")) $("#feedArchiveDir").value = r.archiveDirectory || "";
    if ($("#feedMaxEntries") && r.maxEntries != null) $("#feedMaxEntries").value = r.maxEntries;
    if ($("#feedDashUrl")) $("#feedDashUrl").value = r.dashboardUrl || "";
    if ($("#feedMirrors")) $("#feedMirrors").value = r.mirrorFilePaths || "";
    if ($("#feedWriteStatic")) $("#feedWriteStatic").checked = !!r.writeStaticFile;
    // Live blocklist URL FortiGates pull from; uses the address the admin reached the app on.
    if ($("#feedUrl")) $("#feedUrl").value = location.origin + "/feed/blocklist.txt";
    if ($("#feedArchiveDaily")) $("#feedArchiveDaily").checked = !!r.archiveDaily;
    if ($("#feedRegenChange")) $("#feedRegenChange").checked = !!r.regenerateOnChangeOnly;
    if ($("#feedExcludeIpv6")) $("#feedExcludeIpv6").checked = !!r.excludeIpv6;
    if ($("#feedPublicBase")) $("#feedPublicBase").value = r.publicBaseUrl || "";
    const tile = $("#feedTileState");
    if (tile) { tile.textContent = r.feedFilePath || "Not set"; tile.style.color = "var(--muted)"; }
  } catch { /* not admin */ }
}
// Feed settings live under the Integrations → FortiAnalyzer section (Exclude-IPv6, Public feed base URL,
// Dashboard URL). saveFeedExtras reads them by id, so saving that section persists them via a partial feed PUT.
async function saveFeedExtras() {
  const body = {
    dashboardUrl: $("#feedDashUrl")?.value ?? "",
    excludeIpv6: $("#feedExcludeIpv6")?.checked ?? false,
    publicBaseUrl: $("#feedPublicBase")?.value?.trim() ?? "",
  };
  try { await fetch("/api/admin/feed", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
  catch { /* surfaced by the calling section's status */ }
}
// navigator.clipboard needs a secure context; fall back to execCommand for plain-http deployments.
$("#feedUrlCopy")?.addEventListener("click", async () => {
  const inp = $("#feedUrl"); if (!inp) return;
  inp.focus(); inp.select();
  try { await navigator.clipboard.writeText(inp.value); } catch { try { document.execCommand("copy"); } catch {} }
  const b = $("#feedUrlCopy"), t = b.textContent; b.textContent = "Copied ✓"; setTimeout(() => (b.textContent = t), 1200);
});

// ── Connections modal: open from a tile, switch sections via the left nav. ──
const connModal = $("#connModal");
function switchConnPane(pane) {
  document.querySelectorAll("#connModal .conn-nav-item").forEach(b => b.classList.toggle("active", b.dataset.pane === pane));
  document.querySelectorAll("#connModal .conn-pane").forEach(p => p.classList.toggle("active", p.dataset.pane === pane));
  // Lazy-load DB stats on first Maintenance open; the COUNTs can be heavy.
  if (pane === "maint" && !dbStatsLoaded) { dbStatsLoaded = true; loadDbStats(); }
  if (pane === "ipallow") loadScannerDomains();
}
// Auto-unblock review moved out of Admin settings — it lives on the Dashboard (reviewBtn) now.

// Data pane sub-pages: 1 = Backfill + Import IP list, 2 = raw logs + threat feed.
document.querySelectorAll(".data-pager .dpg-btn").forEach(b => b.addEventListener("click", () => {
  const p = b.dataset.dpage;
  document.querySelectorAll(".data-pager .dpg-btn").forEach(x => x.classList.toggle("active", x.dataset.dpage === p));
  document.querySelectorAll('.conn-pane[data-pane="data"] .dpage').forEach(d => d.hidden = d.dataset.dpage !== p);
}));

// ── Database size + row counts (Maintenance pane) ──
let dbStatsLoaded = false;
async function loadDbStats() {
  const el = $("#dbStats"); if (!el) return;
  el.innerHTML = '<span class="muted">Loading…</span>';
  let j; try { j = await api("/api/admin/db-stats"); } catch { el.innerHTML = '<span class="muted">unavailable</span>'; return; }
  const sz = (b) => b >= 1e9 ? (b / 1e9).toFixed(2) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : (b / 1e3).toFixed(0) + " KB";
  const t = j.tables || {};
  const rows = [
    ["Raw login failures", t.loginFailures, "pruned after the retention window"],
    ["Offenders (unique IPs)", t.offenders, "kept — long-term IP history"],
    ["Blocks", t.ipBlocks, "kept"],
    ["Threat-intel checks", t.threatIntel, "kept"],
    ["Feed audit", t.feedAudit, "kept"],
    ["Allowlist", t.allowlist, "—"],
    ["Users", t.users, "—"],
    ["Settings", t.settings, "—"],
  ];
  // Free pages = SQLite freelist only; Compact (VACUUM) also defragments, so it can free more.
  el.innerHTML = `
    <div class="db-size-row">
      <div class="db-size-big"><div class="db-k">Database file</div><div class="db-v">${sz(j.sizeBytes || 0)}</div></div>
      <div class="db-size-big"><div class="db-k">Free pages</div><div class="db-v">${sz(j.reclaimableBytes || 0)}</div></div>
      <div class="db-size-big"><div class="db-k">Oldest raw event</div><div class="db-v" style="font-size:16px">${j.oldestFailureUtc ? esc(fmt(j.oldestFailureUtc)) : "—"}</div></div>
    </div>
    <div class="table-wrap" style="margin-top:12px"><table class="db-table"><thead><tr>
      <th>Table</th><th style="text-align:right">Rows</th><th>Retention</th></tr></thead><tbody>
      ${rows.map(([n, c, note]) => `<tr><td>${n}</td><td style="text-align:right;font-variant-numeric:tabular-nums">${(c || 0).toLocaleString()}</td><td class="muted">${note}</td></tr>`).join("")}
    </tbody></table></div>`;
}
$("#dbStatsRefresh")?.addEventListener("click", loadDbStats);
// Embedded = inside the dashboard's Settings iframe; closing tells the parent to remove the overlay.
const EMBEDDED = window.self !== window.top;
function openConn(pane) { if (!connModal) return; connModal.hidden = false; switchConnPane(pane || "faz"); }
function closeConn() {
  if (EMBEDDED) { window.parent.postMessage("vps-close-settings", "*"); return; }
  if (connModal) connModal.hidden = true;
}
document.querySelectorAll(".conn-tile").forEach(t => t.addEventListener("click", () => openConn(t.dataset.conn)));
document.querySelectorAll("#connModal .conn-nav-item").forEach(b => b.addEventListener("click", () => switchConnPane(b.dataset.pane)));
$("#connClose")?.addEventListener("click", closeConn);
connModal?.addEventListener("click", (e) => { if (e.target === connModal) closeConn(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && connModal && !connModal.hidden) closeConn();
});
document.querySelectorAll("[data-open]").forEach(a =>
  a.addEventListener("click", (e) => { e.preventDefault(); openConn(a.dataset.open); }));
// Opened from the dashboard Settings gear (admin.html#settings) → open the modal immediately.
(function () {
  const wantPane = location.hash.startsWith("#open-") ? location.hash.slice(6) : null;
  if (EMBEDDED || location.hash === "#settings" || new URLSearchParams(location.search).has("settings")) openConn(wantPane || "faz");
  else if (wantPane) openConn(wantPane);
})();

// --- Shell: theme (shared localStorage key), clock, user, nav ---
(function () {
  const THEME_KEY = "vps-theme";
  const applyTheme = (v) => {
    document.documentElement.dataset.theme =
      v === "auto" ? (matchMedia("(prefers-color-scheme: dark)").matches ? "materialize-dark" : "materialize")
        : (v || "materialize");
  };
  const saved = localStorage.getItem(THEME_KEY) || "materialize";
  const sel = $("#themeSel");
  if (sel) {
    sel.value = saved;
    sel.addEventListener("change", (e) => { localStorage.setItem(THEME_KEY, e.target.value); applyTheme(e.target.value); });
  }
  const tick = () => { const t = $("#ts"); if (t) t.textContent = new Date().toISOString().slice(0, 19).replace("T", " ") + " UTC"; };
  tick(); setInterval(tick, 1000);
  api("/api/auth/me").then((u) => { const w = $("#who"); if (w && u) w.textContent = u.username; }).catch(() => {});
  // Sidebar nav shows one admin section at a time.
  function showSection(id) {
    document.querySelectorAll(".admin-section").forEach((s) => { s.style.display = s.id === id ? "" : "none"; });
    document.querySelectorAll(".side-nav .nav-item[href^='#']").forEach((n) =>
      n.classList.toggle("active", n.getAttribute("href") === "#" + id));
    window.scrollTo(0, 0);
  }
  document.querySelectorAll(".side-nav .nav-item[href^='#']").forEach((a) =>
    a.addEventListener("click", (e) => { e.preventDefault(); showSection(a.getAttribute("href").slice(1)); }));
  showSection("sec-users");
})();

// ── Consolidate block lists (Admin → Data → page 3) — upload only; runs server-side; balloon + panel via consolidate-progress.js ──
$("#consFile")?.addEventListener("change", (e) => {
  const f = e.target.files[0];
  $("#consFileName").textContent = f ? `${f.name} (${(f.size / 1048576).toFixed(1)} MB)` : "Choose a file…";
});
// ── Bulk block (Admin → Data → page 4) — server-side; balloon via bulkip-progress.js.
//    Bulk allowlist moved to Settings → IP allowlist. ──
$("#blockFile")?.addEventListener("change", (e) => {
  const f = e.target.files[0];
  $("#blockFileName").textContent = f ? `${f.name} (${(f.size / 1048576).toFixed(1)} MB)` : "Choose a file…";
});
$("#blockUpload")?.addEventListener("click", async () => {
  const btn = $("#blockUpload"), msg = $("#blockMsg"); const file = $("#blockFile")?.files?.[0];
  if (!file) { msg.style.color = "var(--red)"; msg.textContent = "Choose a blocklist file first."; return; }
  if (!confirm("Block every IP in this file and add them to the FortiGate feed? Allowlisted & private IPs are skipped; safe to re-run.")) return;
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = `Uploading ${file.name}…`;
  try {
    await window.BulkIp.startBlock(file);
    if ($("#blockFile")) $("#blockFile").value = ""; $("#blockFileName").textContent = "Choose a file…";
    msg.style.color = "var(--green)"; msg.textContent = "Uploaded — blocking server-side; watch the balloon. You can leave this page.";
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Couldn't start: " + e.message; }
  btn.disabled = false;
});

$("#consUpload")?.addEventListener("click", async () => {
  const btn = $("#consUpload"), msg = $("#consMsg");
  const file = $("#consFile")?.files?.[0];
  if (!file) { msg.style.color = "var(--red)"; msg.textContent = "Choose a block-list file first."; return; }
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = `Uploading ${file.name} (${(file.size/1048576).toFixed(1)} MB)…`;
  try {
    await window.ConsolidateProgress.startUpload(file);
    if ($("#consFile")) $("#consFile").value = "";
    if ($("#consFileName")) $("#consFileName").textContent = "Choose a file…";
    msg.style.color = "var(--green)"; msg.textContent = "Uploaded — consolidating server-side; watch the balloon. Results appear below when done.";
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Couldn't start: " + e.message; }
  btn.disabled = false;
});

// Upgrade every admin <select> into the shared icon-dropdown (and any inserted later, e.g. role pickers).
autoEnhance(document);

// ── IP allowlist management + investigation ──
async function loadIpAllow(q) {
  const tb = $("#ipTable")?.querySelector("tbody"); if (!tb) return;
  try {
    const qs = (q ? "?q=" + encodeURIComponent(q) + "&" : "?") + "limit=500";
    const r = await api("/api/allowlist" + qs);
    const items = r?.items || [], total = r?.total ?? items.length;
    if ($("#ipCount")) $("#ipCount").textContent = `${total} entr${total === 1 ? "y" : "ies"}`;
    tb.innerHTML = items.length ? items.map(e => {
      const isRange = e.ipOrCidr.includes("/") && !/\/(32|128)$/.test(e.ipOrCidr);
      return `<tr data-ip="${esc(e.ipOrCidr)}" data-id="${e.id}">
        <td class="mono">${esc(e.ipOrCidr)}</td>
        <td class="muted">${esc(e.reason) || "—"}</td>
        <td class="muted">${esc(e.addedBy)}</td>
        <td class="muted">${fmt(e.addedAtUtc)}</td>
        <td style="text-align:right;white-space:nowrap">
          ${isRange ? "" : `<button class="btn btn-ghost ip-inv" title="Investigate this IP"><i class="bx bx-search-alt"></i></button>`}
          <button class="btn btn-ghost ip-del" title="Remove from allowlist"><i class="bx bx-trash"></i></button>
        </td></tr>`;
    }).join("")
      : `<tr><td colspan="5" class="muted" style="padding:14px">No allowlisted IPs yet — add one above or bulk-import a list.</td></tr>`;
  } catch { /* 401/403 handled in api */ }
}
$("#ipAddBtn")?.addEventListener("click", async () => {
  const ipOrCidr = ($("#ipAddInput")?.value || "").trim(); if (!ipOrCidr) return;
  const msg = $("#ipAddMsg"); msg.style.color = "var(--muted)"; msg.textContent = "Adding…";
  try {
    const r = await api("/api/allowlist", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ipOrCidr, reason: $("#ipAddReason")?.value || "" }) });
    msg.style.color = "var(--green)"; msg.textContent = `Allowlisted ${r.ipOrCidr} ✓`;
    $("#ipAddInput").value = ""; $("#ipAddReason").value = "";
    loadIpAllow($("#ipSearch")?.value);
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Failed — check the IP / CIDR."; }
  setTimeout(() => { msg.textContent = ""; msg.style.color = ""; }, 4000);
});
$("#ipAddInput")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("#ipAddBtn").click(); });

// ── Allowlist an authorized scanner by domain (resolve + reverse-DNS match → allowlist & unblock) ──
async function loadScannerDomains() {
  const el = $("#scanDomainList"); if (!el) return;
  try {
    const ds = (await api("/api/admin/scanner-domains")).domains || [];
    el.innerHTML = ds.length
      ? "Remembered (re-applied every 6h): " + ds.map(d => `<span class="tagchip" style="margin:2px">${esc(d)} <a href="#" data-del-scan="${esc(d)}" title="Stop auto-applying — keeps existing allowlist entries">✕</a></span>`).join(" ")
      : '<span class="muted">No scanner domains remembered yet.</span>';
    el.querySelectorAll("[data-del-scan]").forEach(a => a.addEventListener("click", async (e) => {
      e.preventDefault();
      await fetch("/api/admin/scanner-domains?domain=" + encodeURIComponent(a.dataset.delScan), { method: "DELETE" });
      loadScannerDomains();
    }));
  } catch { /* not admin */ }
}
$("#scanDomainBtn")?.addEventListener("click", async () => {
  const domain = ($("#scanDomainInput")?.value || "").trim(); if (!domain) return;
  const msg = $("#scanDomainMsg"), btn = $("#scanDomainBtn");
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = "Resolving + matching probing IPs by reverse-DNS… (can take a few seconds)";
  try {
    const r = await fetch("/api/admin/allowlist/by-domain?domain=" + encodeURIComponent(domain), { method: "POST" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) { msg.style.color = "var(--red)"; msg.textContent = "Failed: " + (j.error || r.status); }
    else {
      msg.style.color = "var(--green)";
      msg.textContent = `✓ ${j.domain}: ${(j.allowlisted || 0).toLocaleString()} IP(s) allowlisted, ${(j.unblocked || 0).toLocaleString()} unblocked (${j.forwardIps || 0} resolved + ${j.rdnsMatched || 0} by reverse-DNS).`;
      $("#scanDomainInput").value = "";
      loadScannerDomains(); loadIpAllow($("#ipSearch")?.value);
    }
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Error: " + e.message; }
  btn.disabled = false;
});
$("#scanApplyAllBtn")?.addEventListener("click", async () => {
  const msg = $("#scanDomainMsg"), btn = $("#scanApplyAllBtn");
  btn.disabled = true; msg.style.color = "var(--muted)"; msg.textContent = "Re-applying all remembered scanner domains…";
  try {
    const j = await (await fetch("/api/admin/scanner-domains/apply-all", { method: "POST" })).json().catch(() => ({}));
    const tot = (j.results || []).reduce((a, x) => a + (x.allowlisted || 0), 0);
    const unb = (j.results || []).reduce((a, x) => a + (x.unblocked || 0), 0);
    msg.style.color = "var(--green)"; msg.textContent = `✓ ${j.domains || 0} domain(s): ${tot} allowlisted, ${unb} unblocked.`;
    loadIpAllow($("#ipSearch")?.value);
  } catch (e) { msg.style.color = "var(--red)"; msg.textContent = "Error: " + e.message; }
  btn.disabled = false;
});
$("#scanDomainInput")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("#scanDomainBtn").click(); });
$("#ipFile")?.addEventListener("change", (e) => {
  const f = e.target.files?.[0];
  if ($("#ipFileName")) $("#ipFileName").textContent = f ? `${f.name} (${(f.size / 1048576).toFixed(1)} MB)` : "Choose a file…";
});
$("#ipBulkBtn")?.addEventListener("click", async () => {
  const f = $("#ipFile")?.files?.[0], msg = $("#ipBulkMsg");
  if (!f) { msg.style.color = "var(--red)"; msg.textContent = "Choose a file first."; return; }
  msg.style.color = "var(--muted)"; msg.textContent = `Uploading ${f.name}…`;
  try {
    await window.BulkIp.startAllowlist(f, $("#ipBulkReason")?.value || "");
    msg.style.color = "var(--green)"; msg.textContent = "Imported — watch the balloon for results.";
    $("#ipFile").value = ""; $("#ipFileName").textContent = "Choose a file…";
    loadIpAllow($("#ipSearch")?.value);
    setTimeout(() => loadIpAllow($("#ipSearch")?.value), 3000);   // catch the async server-side job's results
  } catch { msg.style.color = "var(--red)"; msg.textContent = "Import failed."; }
});
$("#ipTable")?.addEventListener("click", async (e) => {
  const tr = e.target.closest("tr[data-ip]"); if (!tr) return;
  if (e.target.closest(".ip-del")) {
    if (!confirm(`Remove ${tr.dataset.ip} from the IP allowlist? It can be blocked again after this.`)) return;
    try { await api("/api/admin/allowlist/" + tr.dataset.id, { method: "DELETE" }); loadIpAllow($("#ipSearch")?.value); } catch { }
  } else if (e.target.closest(".ip-inv") || e.target.closest("td.mono")) {
    openIpDetail(tr.dataset.ip);
  }
});
let _ipSearchT;
$("#ipSearch")?.addEventListener("input", (e) => {
  clearTimeout(_ipSearchT);
  _ipSearchT = setTimeout(() => loadIpAllow(e.target.value.trim()), 250);
});
// IP detail: offender history + active-block state + AbuseIPDB reputation.
async function openIpDetail(ip) {
  const modal = $("#ipInvModal"), body = $("#ipInvBody");
  if (!modal) return;
  // Title shows the IP + a copy button so it can be pasted into the dashboard search for a full IP detail.
  $("#ipInvTitle").innerHTML = `${esc(ip)} <button class="ipd-copy" id="ipInvCopy" title="Copy IP" aria-label="Copy IP"><i class="bx bx-copy"></i></button>`;
  $("#ipInvCopy")?.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(ip); }
    catch { try { const ta = document.createElement("textarea"); ta.value = ip; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); } catch {} }
    const b = $("#ipInvCopy"); if (b) { const h = b.innerHTML; b.innerHTML = '<i class="bx bx-check"></i>'; setTimeout(() => (b.innerHTML = h), 1200); }
  });
  body.innerHTML = `<p class="muted">Checking offender history + reputation…</p>`;
  modal.hidden = false;
  let r;
  try { r = await api("/api/admin/allowlist/investigate?ip=" + encodeURIComponent(ip)); }
  catch (e) { body.innerHTML = `<p class="fqd-warn">${e.message.includes("400") ? "CIDR ranges can't be investigated per-host." : "Investigation failed."}</p>`; return; }
  const o = r.offender, ab = r.abuse;
  body.innerHTML = `
    <div class="fqd-sec"><div class="fqd-h">Offender history</div>
      ${o ? `<p class="fqd-warn"><i class="bx bx-error-circle"></i> Tracked offender — <b>${esc(o.status)}</b>${r.blocked ? " · currently blocked" : ""}</p>
        <ul class="fqd-hits"><li>${o.totalFailures} failures · risk ${o.riskScore} · ${esc(o.countryCode) || "—"} ${esc(o.asnName) || ""} ${o.asnNumber ? "(" + esc(o.asnNumber) + ")" : ""}</li>
          <li class="muted">First seen ${fmt(o.firstSeenUtc)} · last seen ${fmt(o.lastSeenUtc)}</li></ul>`
        : `<p class="fqd-ok"><i class="bx bx-check-circle"></i> Not a tracked offender — no failed-login history.</p>`}</div>
    <div class="fqd-grid">
      <div class="fqd-card"><div class="fqd-k">AbuseIPDB</div>
        <div class="fqd-v">${ab ? `<span class="${ab.confidence >= 25 ? "bad" : "ok"}">${ab.confidence}% confidence</span> · ${ab.totalReports} reports${ab.isTor ? " · Tor" : ""}` : "<span class='muted'>not configured</span>"}</div></div>
      <div class="fqd-card"><div class="fqd-k">Block status</div>
        <div class="fqd-v">${r.blocked ? `<span class="bad">actively blocked</span>` : `<span class="ok">not blocked</span>`}</div></div>
    </div>`;
}
$("#ipInvClose")?.addEventListener("click", () => { $("#ipInvModal").hidden = true; });
$("#ipInvModal")?.addEventListener("click", (e) => { if (e.target.id === "ipInvModal") $("#ipInvModal").hidden = true; });
loadIpAllow();
