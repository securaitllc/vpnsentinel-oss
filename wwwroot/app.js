"use strict";

const state = {
  range: "24h", from: "", to: "", asn: "", status: "", watched: false,
  sortKey: "riskScore", sortDir: -1, rows: [], knownIps: null, live: false,
  isAdmin: false,
  // Per-widget Top-N (number or "all"), persisted to localStorage.
  topn: { asns: 10, isps: 10, trends: 10, usernames: 10, firewalls: 10, offenders: 50 },
  last: {},   // cached datasets so Top-N changes re-render without refetch
};
let tsChart, liveTimer;

const $ = (s) => document.querySelector(s);
const esc = (s) => (s ?? "").toString().replace(/[<>&"]/g, c =>
  ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));
// DB timestamps come back without a timezone (UTC value, no 'Z'); a bare new Date() parses them as LOCAL and
// shifts them. Append 'Z' when no offset is present so they're read as UTC, then display in UTC.
const fmt = (iso) => iso ? new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z").toISOString().slice(0, 16).replace("T", " ") : "";
const band = (s) => s >= 75 ? "critical" : s >= 50 ? "high" : s >= 25 ? "medium" : "low";
const num = (n) => (n == null || n === "") ? "" : Number(n).toLocaleString();

// "all" = no limit.
function topN(arr, key) {
  const n = state.topn[key];
  return n === "all" ? arr : arr.slice(0, n);
}

function toast(msg, ok = true) {
  let stack = document.getElementById("toastStack");
  if (!stack) {
    stack = document.createElement("div");
    stack.id = "toastStack";
    stack.className = "toast-stack";
    document.body.appendChild(stack);
  }
  const t = document.createElement("div");
  t.className = "toast " + (ok ? "toast-ok" : "toast-err");
  t.setAttribute("role", "status");
  t.setAttribute("aria-live", "polite");
  t.textContent = msg;
  stack.appendChild(t);
  setTimeout(() => t.classList.add("show"), 10);
  setTimeout(() => { t.classList.remove("show"); setTimeout(() => t.remove(), 300); }, 4200);
}

function filterParams() {
  const p = new URLSearchParams();
  if (state.from && state.to) { p.set("from", state.from); p.set("to", state.to); }
  else if (state.range && state.range !== "all") p.set("range", state.range);
  if (state.asn) p.set("asn", state.asn);
  if (state.status) p.set("status", state.status);
  if (state.watched) p.set("watched", "true");
  return p;
}
const qs = () => { const s = filterParams().toString(); return s ? "?" + s : ""; };

async function api(url, opts) {
  const r = await fetch(url, opts);
  if (r.status === 401) { window.location.href = "/login"; throw new Error("unauthorized"); }
  if (!r.ok) throw new Error(url + " -> " + r.status);
  return r.status === 204 ? null : r.json();
}

async function initUser() {
  const me = await api("/api/auth/me");
  const who = $("#who");
  who.textContent = `${me.username} · ${me.role}`;
  state.role = me.role;
  state.isAdmin = me.role === "Admin";
  state.canAct = me.role === "Admin" || me.role === "Analyst";   // Viewer = read-only
  if (!state.canAct) document.body.classList.add("viewer");
  if (state.isAdmin) {
    // User chip doubles as the admin entry point; opens the Settings overlay.
    who.classList.add("is-admin");
    who.title = "Open settings & admin";
    who.innerHTML = `<span class="who-gear"><i class="bx bx-cog"></i></span><span>${esc(me.username)} · ${esc(me.role)}</span>`;
    who.addEventListener("click", openSettingsOverlay);
    // Dev block shown only with devEnabled; the seed endpoint isn't mapped otherwise.
    if (me.devEnabled) { const dev = $("#devBlock"); if (dev) dev.style.display = ""; }
  }
}

// Loads admin.html in a transparent iframe; admin.js detects the embed and posts "vps-close-settings" on close.
function openSettingsOverlay() {
  if (document.getElementById("settingsOverlay")) return;
  const ov = document.createElement("div");
  ov.id = "settingsOverlay";
  ov.className = "settings-overlay";
  ov.innerHTML = `<iframe src="/admin#settings" title="Settings" allow="clipboard-write"></iframe>`;
  document.body.appendChild(ov);
  document.body.style.overflow = "hidden";
}
function closeSettingsOverlay() {
  const o = document.getElementById("settingsOverlay");
  if (o) o.remove();
  document.body.style.overflow = "";
}
window.addEventListener("message", (e) => {
  if (e.data === "vps-close-settings") closeSettingsOverlay();
});

// Per-user prefs (panel order, top-N, theme) saved server-side.
async function loadServerPrefs() {
  try {
    const p = await api("/api/prefs");
    if (p && typeof p === "object") {
      if (p.topn) Object.assign(state.topn, p.topn);
      if (Array.isArray(p.order)) localStorage.setItem("vps-panel-order-v3", JSON.stringify(p.order));
      if (p.theme) localStorage.setItem("vps-theme", p.theme);
      if (p.topn) localStorage.setItem("vps-topn", JSON.stringify(state.topn));
    }
  } catch { /* first login / no prefs */ }
}
let prefsTimer;
function saveServerPrefs() {
  clearTimeout(prefsTimer);
  prefsTimer = setTimeout(() => {
    const order = [...document.querySelectorAll("#panels section[draggable]")].map(s => s.dataset.panel);
    const body = JSON.stringify({ order, topn: state.topn, theme: localStorage.getItem("vps-theme") });
    fetch("/api/prefs", { method: "PUT", headers: { "Content-Type": "application/json" }, body }).catch(() => {});
  }, 600);
}

async function loadAll() {
  const q = qs();
  const rq = state.range && state.range !== "all" ? "?range=" + state.range : "";
  const uq = rq ? rq + "&limit=500" : "?limit=500";
  state.last = state.last || {};

  // Fire sidebar badges first so they paint without waiting on the slow dashboard queries (LCP).
  loadFazHealth();

  // Each widget renders on its own data; independent and failure-isolated so a slow query can't blank the page.
  const go = (path, fn) => api(path).then(fn).catch(() => {});

  await Promise.all([
    go("/api/stats" + q, renderCards),
    go("/api/offenders" + q, (offenders) => {
      const ips = new Set(offenders.map(o => o.ipAddress));
      if (state.knownIps) {
        const fresh = [...ips].filter(ip => !state.knownIps.has(ip));
        if (fresh.length) toast(`${fresh.length} new offender${fresh.length > 1 ? "s" : ""} detected.`, true);
      }
      state.knownIps = ips;
      state.rows = offenders;
      renderTable();
    }),
    go("/api/asns" + q, (asns) => { state.last.asns = asns; renderAsnChart(asns); }),
    go("/api/countries" + q, (c) => { state.last.countries = c; renderCountriesList(c); }),
    go("/api/isps" + q, (i) => { state.last.isps = i; renderIsps(i); }),
    go("/api/timeseries" + q, renderTimeSeries),
    go("/api/trends" + rq, (t) => { state.last.trends = t; renderTrends(t); }),
    go("/api/usernames" + uq, (u) => { state.last.usernames = u; renderUsernames(u); }),
    go("/api/firewalls" + q, (f) => { state.last.firewalls = f; renderFirewalls(f); }),
  ]);

}

// Compact relative time, e.g. "3m ago".
function timeAgo(iso) {
  if (!iso) return "never";
  const secs = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (secs < 90) return Math.round(secs) + "s ago";
  if (secs < 5400) return Math.round(secs / 60) + "m ago";
  if (secs < 172800) return Math.round(secs / 3600) + "h ago";
  return Math.round(secs / 86400) + "d ago";
}

// FortiAnalyzer harvest-health badge.
async function loadFazHealth() {
  const el = $("#fazHealth"); if (!el) return;
  let h; try { h = await api("/api/harvest/health"); } catch { return; }
  const dot = `<span class="fh-dot"></span>`;
  let cls = "unknown", text = "FortiAnalyzer — checking…", tip = "";
  if (!h.enabled) { cls = "off"; text = "FortiAnalyzer — harvesting off"; tip = "Set Harvest.EnableFortiAnalyzer to turn on."; }
  else if (h.kind === "Ok") { cls = "ok"; text = `FortiAnalyzer — connected · ${timeAgo(h.lastSuccessUtc)}`; tip = `Last harvest pulled ${h.lastRows} row(s).`; }
  else if (h.kind === "Unknown") { cls = "unknown"; text = "FortiAnalyzer — awaiting first harvest"; tip = "No harvest has run yet this session."; }
  else if (h.kind === "AuthFailed") { cls = "down"; text = "FortiAnalyzer — auth failed"; tip = h.lastError || "API key rejected or trusted-host mismatch."; }
  else if (h.kind === "QueryError") { cls = "warn"; text = "FortiAnalyzer — query error"; tip = h.lastError || "The logview query was rejected."; }
  else { cls = "down"; const since = h.lastSuccessUtc ? `since last OK ${timeAgo(h.lastSuccessUtc)}` : "— never connected";
         text = `FortiAnalyzer — unreachable · ${h.consecutiveFailures} fail${h.consecutiveFailures === 1 ? "" : "s"}`;
         tip = `${h.lastError || "Cannot reach FortiAnalyzer."} (${since})`; }
  el.className = "faz-health " + cls;
  el.title = tip;
  el.innerHTML = `${dot}<span class="fh-text">${esc(text)}</span>`;
}

// Countdown to a future UTC time, clamped at 0.
function fmtCountdown(iso) {
  if (!iso) return "—";
  let s = Math.max(0, Math.floor((new Date(iso).getTime() - Date.now()) / 1000));
  const h = Math.floor(s / 3600); s -= h * 3600;
  const m = Math.floor(s / 60); s -= m * 60;
  return (h > 0 ? h + "h " : "") + String(m).padStart(2, "0") + "m " + String(s).padStart(2, "0") + "s";
}
function tickCountdowns() {
  document.querySelectorAll("[data-countdown]").forEach(el => {
    const t = el.getAttribute("data-countdown");
    el.textContent = (new Date(t).getTime() - Date.now() <= 0) ? "now" : fmtCountdown(t);
  });
}

// Re-render a widget from cached data on a Top-N change.
function rerender(key) {
  const L = state.last;
  if (key === "asns") renderAsnChart(L.asns || []);
  else if (key === "isps") renderIsps(L.isps || []);
  else if (key === "trends") renderTrends(L.trends || {});
  else if (key === "usernames") { renderUsernames(L.usernames || []); renderCountriesList(L.countries || []); }
  else if (key === "firewalls") renderFirewalls(L.firewalls || []);
  else if (key === "offenders") renderTable();
}

function renderTrends(t) {
  const fmtRow = (x, type) => `<div class="intel-row clickable" data-spike="${type}" data-key="${esc(x.key)}"
      data-label="${esc(x.label)}" title="Click to see offenders + top attack username">
    <span>${esc(x.key)}${type === "cc" ? "" : " · " + esc(x.label)}</span>
    <span class="meta"><span class="spike-up">▲ ${x.deltaPct}%</span> &nbsp;${x.previous}→${x.current}</span></div>`;
  const merged = [
    ...(t.asns || []).map(x => ({ ...x, _type: "asn" })),
    ...(t.countries || []).map(x => ({ ...x, _type: "cc" })),
  ];
  const list = topN(merged, "trends");
  $("#trends").innerHTML = list.length ? list.map(x => fmtRow(x, x._type)).join("")
    : `<div class="empty">No notable spikes in this window.</div>`;
  $("#trends").querySelectorAll("[data-spike]").forEach(r => r.addEventListener("click", () =>
    openGroupOverlay(r.dataset.spike, r.dataset.key, r.dataset.label)));
}

// Spike click -> offenders in that ASN/country + top username(s) targeted.
async function openGroupOverlay(type, key, label) {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  const title = type === "asn" ? `${key} ${label || ""}` : type === "isp" ? `ISP — ${key}`
    : type === "firewall" ? `Firewall — ${key}` : `Country ${key}`;
  $("#mTitle").textContent = title;
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;

  const p = new URLSearchParams();
  if (state.range && state.range !== "all") p.set("range", state.range);
  p.set(type, key);
  let offenders, usernames;
  try {
    [offenders, usernames] = await Promise.all([
      api("/api/offenders?" + p.toString()),
      api("/api/usernames?" + p.toString()),
    ]);
  } catch (e) {
    $("#mBody").innerHTML = `<p style="color:var(--red)">Couldn't load: ${esc(e.message)}</p>`;
    return;
  }

  const topUsers = usernames.slice(0, 5).map(u =>
    `<span class="tagchip">${esc(u.username)} <b>${u.distinctIps}IP/${u.attempts}</b>${u.spray ? ` <i class="bx bx-error-circle"></i>` : ""}</span>`).join(" ")
    || "<span class='muted'>none</span>";

  $("#mBody").innerHTML = `
    <div><div class="section-title">Top username(s) targeted</div><div>${topUsers}</div></div>
    <div><div class="section-title">${offenders.length} offender IP(s)</div></div>
    <table class="mini-table"><thead><tr>
      <th>IP</th><th>Risk</th><th>CC</th><th>Failures</th><th>Status</th><th>Firewall</th></tr></thead>
    <tbody>${offenders.map(r => `<tr class="clickable" data-ip="${esc(r.ipAddress)}">
      <td><b>${esc(r.ipAddress)}</b>${ipFlags(r)}</td>
      <td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
      <td>${r.countryCode ? `${ccFlag(r.countryCode)} ${esc(r.countryCode)}` : "—"}</td>
      <td class="num">${r.totalFailures}</td>
      <td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td>
      <td>${esc(r.firewalls || "—")}</td></tr>`).join("")}</tbody></table>`;
  $("#mBody").querySelectorAll("tr[data-ip]").forEach(tr =>
    tr.addEventListener("click", () => modalDrill(() => openGroupOverlay(type, key, label), () => openDetail(tr.dataset.ip))));
}

// IP lookup -> whitelist / blacklist / offender status.
async function openLookup(ip) {
  ip = (ip || "").trim();
  if (!ip) return;
  $("#modal").hidden = false;
  $("#mTitle").textContent = "IP lookup: " + ip;
  $("#mBody").innerHTML = `<p class="muted">Looking up…</p>`;
  let d;
  try { d = await api("/api/lookup?ip=" + encodeURIComponent(ip)); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">${esc(e.message.includes("400") ? "Enter a valid IP address." : e.message)}</p>`; return; }

  const wl = d.whitelisted
    ? `<div class="lookup-badge ok"><i class="bx bx-check-shield"></i> Whitelisted — matches <b>${esc(d.whitelistMatch)}</b>${d.whitelistMatch.includes("/") ? " (network block)" : " (single IP)"}`
      + `${d.whitelistReason ? `<br><span class="muted">Reason: ${esc(d.whitelistReason)}${d.whitelistBy ? ` · by ${esc(d.whitelistBy)}` : ""}${d.whitelistAtUtc ? ` · ${fmt(d.whitelistAtUtc)}` : ""}</span>` : ""}</div>`
    : `<div class="lookup-badge muted2"><i class="bx bx-circle"></i> Not on the allowlist</div>`;
  const bl = d.blacklisted
    ? `<div class="lookup-badge bad"><i class="bx bx-block"></i> Blocked (in feed) — expires ${fmt(d.block.expiresAtUtc)}${d.block.isFastLane ? " · fast-lane" : ""}<br><span class="muted">${esc(d.block.reason)}</span></div>`
    : `<div class="lookup-badge muted2"><i class="bx bx-circle"></i> Not currently blocked</div>`;
  const seen = d.isOffender
    ? `<div class="lookup-badge warn"><i class="bx bx-show"></i> Tracked offender — status ${esc(d.offender.status)}, risk ${d.offender.riskScore}, ${d.offender.totalFailures} failures</div>
       <div class="actions"><button class="btn btn-primary" id="lookupDrill" title="Open the full offender detail panel for this IP">Open full detail</button></div>`
    : `<div class="lookup-badge muted2"><i class="bx bx-circle"></i> Never seen as an offender</div>
       <div class="actions"><button class="btn btn-primary" id="lookupPreview" title="Enrich and look up this IP (reputation, geo, infrastructure) without tracking it — then decide whether to add it"><i class="bx bx-search-alt"></i> Enrich &amp; look up</button></div>`;

  $("#mBody").innerHTML = `<div class="lookup">${wl}${bl}${seen}</div>`;
  const drill = $("#lookupDrill");
  if (drill) drill.addEventListener("click", () => modalDrill(() => openLookup(ip), () => openDetail(ip)));

  // Enrich-before-add: look up without tracking, render intel, then offer Add / Discard.
  const prev = $("#lookupPreview");
  if (prev) prev.addEventListener("click", () => modalDrill(() => openLookup(ip), async () => {
    prev.disabled = true;
    prev.textContent = "Looking up…";
    try {
      const p = await api(`/api/offenders/${encodeURIComponent(ip)}/lookup`, { method: "POST" });
      if (p && p.tracked) { openDetail(ip); return; }   // became tracked meanwhile
      $("#modal").classList.add("ipd-mode");
      $("#mTitle").textContent = "IP detail";
      renderDetail(ip, p);
    } catch (e) {
      prev.disabled = false;
      prev.innerHTML = '<i class="bx bx-search-alt"></i> Enrich &amp; look up';
      $("#mBody").insertAdjacentHTML("beforeend",
        `<p style="color:var(--red)">${esc(e.message.includes("403") ? "You need Analyst or Admin access to look up an IP." : e.message)}</p>`);
    }
  }));
}

// IPv4/IPv6 -> IP status lookup; anything else -> free-text search.
function looksLikeIp(v) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (v.includes(":") && /^[0-9a-fA-F:]+$/.test(v));
}
function onSearch(v) {
  v = (v || "").trim();
  if (!v) return;
  if (looksLikeIp(v)) openLookup(v);
  else openSearch(v);
}

// Free-text search: country code / AS number / firewall (3+) / attempted username (3+).
async function openSearch(term) {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  modalReset();   // a fresh search is the root view — drilldowns from here push a Back-to-search thunk
  $("#mTitle").textContent = "Search: " + term;
  $("#mBody").innerHTML = `<p class="muted">Searching…</p>`;
  let d;
  try { d = await api("/api/search?q=" + encodeURIComponent(term)); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; return; }

  const off = d.offenders || [], users = d.usernames || [];
  if (!off.length && !users.length) {
    $("#mBody").innerHTML = `<p class="muted">No matches for "<b>${esc(term)}</b>".<br>`
      + `Try an IP, a 2-letter country code, an AS number/owner, an ISP (e.g. "amazon"), or 3+ characters of a firewall name or username.</p>`;
    return;
  }
  const offTable = off.length ? `
    <div class="section-title">Offenders (${off.length})</div>
    <table class="mini-table"><thead><tr><th>IP</th><th>ISP / ASN</th><th>Risk</th><th>CC</th>
      <th>Failures</th><th>Status</th><th>Firewall</th></tr></thead>
    <tbody>${off.map(o => `<tr class="clickable" data-ip="${esc(o.ipAddress)}" title="${esc(o.ipAddress)} — ${esc(o.isp || o.asnName || o.asn || "unknown ISP")} — ${o.totalFailures} failures · click for full detail">
      <td><b>${esc(o.ipAddress)}</b>${ipFlags(o)}</td>
      <td>${esc(o.isp || o.asnName || "—")}${o.asn ? ` <span class="meta">${esc(o.asn)}</span>` : ""}</td>
      <td class="num"><span class="risk ${band(o.riskScore)}">${o.riskScore}</span></td>
      <td>${o.countryCode ? `${ccFlag(o.countryCode)} ${esc(o.countryCode)}` : "—"}</td>
      <td class="num">${o.totalFailures}</td>
      <td><span class="pill ${esc(o.status)}">${esc(o.status)}</span></td>
      <td>${esc(o.firewalls || "—")}</td></tr>`).join("")}</tbody></table>` : "";
  const userList = users.length ? `
    <div class="section-title" style="margin-top:14px">Attempted usernames (${users.length})</div>
    <div>${users.map(u => `<div class="intel-row clickable" data-user="${esc(u.username)}"
        title="Open account drilldown — source IPs, firewalls, countries, timeline">
      <span>${esc(u.username)}</span>
      <span class="meta">${u.distinctIps} IPs · ${u.attempts} attempts</span></div>`).join("")}</div>` : "";
  $("#mBody").innerHTML = offTable + userList;
  // Drill from search → keep a Back-to-search thunk so the user can return to these results.
  $("#mBody").querySelectorAll("[data-ip]").forEach(el =>
    el.addEventListener("click", () => modalDrill(() => openSearch(term), () => openDetail(el.dataset.ip))));
  $("#mBody").querySelectorAll("[data-user]").forEach(el =>
    el.addEventListener("click", () => modalDrill(() => openSearch(term), () => openUsernameDetail(el.dataset.user, true))));
}

function renderUsernames(rows) {
  const list = topN(rows, "usernames");
  $("#usernames").innerHTML = list.length ? list.map(r => `<div class="intel-row clickable" data-user="${esc(r.username)}"
      title="Click for full account detail — source IPs, firewalls, countries, timeline">
    <span>${esc(r.username)} ${r.spray ? '<span class="flag">SPRAY</span>' : ""}</span>
    <span class="meta">${r.distinctIps} IPs · ${r.attempts} attempts</span></div>`).join("")
    : `<div class="empty">No targeted accounts.</div>`;
  $("#usernames").querySelectorAll("[data-user]").forEach(el =>
    el.addEventListener("click", () => openUsernameDetail(el.dataset.user)));
}

// Account drilldown: source IPs, firewalls, countries, recent attempts.
async function openUsernameDetail(username, allTime = false) {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  $("#mTitle").textContent = "Account: " + username;
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  // Search results are all-time, so a drilldown opened from search ignores the day filter.
  const rq = (!allTime && state.range && state.range !== "all") ? "&range=" + state.range : "";
  let d;
  try { d = await api("/api/usernames/detail?u=" + encodeURIComponent(username) + rq); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; return; }
  if (!d.attempts) { $("#mBody").innerHTML = `<p class="muted">No activity for this account${allTime ? "" : " in the selected range"}.</p>`; return; }

  const kv = [
    ["Total attempts", d.attempts], ["Distinct source IPs", d.distinctIps],
    ["Password spray", d.spray ? "⚠ likely" : "no"],
    ["First seen", fmt(d.firstSeen)], ["Last seen", fmt(d.lastSeen)],
  ].map(([k, v]) => `<div class="item"><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join("");

  const ips = d.ips.map(r => `<tr data-ip="${esc(r.ip)}" style="cursor:pointer">
    <td>${esc(r.ip)}${ipFlags(r)}</td><td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
    <td>${esc(r.countryCode)}</td><td>${esc(r.asn)}</td><td class="num">${r.attempts}</td>
    <td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td></tr>`).join("");
  const fws = d.firewalls.map(f => `<span class="tagchip">${esc(f.firewall)} <b>${f.attempts}</b></span>`).join(" ")
    || "<span class='muted'>none</span>";
  const ccs = d.countries.map(c => `<span class="tagchip">${esc(c.cc)} <b>${c.attempts}</b></span>`).join(" ")
    || "<span class='muted'>none</span>";
  const recent = d.recent.map(x => `<tr><td>${fmt(x.timestampUtc)}</td><td>${esc(x.ipAddress)}</td>
    <td>${esc(x.firewallName)}</td><td>${esc(x.source)}</td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">none</td></tr>`;

  $("#mBody").innerHTML = `
    <div class="kv">${kv}</div>
    <div><div class="section-title">Firewalls hit</div><div>${fws}</div></div>
    <div><div class="section-title">Source countries</div><div>${ccs}</div></div>
    <div><div class="section-title">Source IPs (${d.ips.length}) — click a row to drill in</div>
      <table class="mini-table"><thead><tr><th>IP</th><th>Risk</th><th>CC</th><th>ASN</th><th>Attempts</th><th>Status</th></tr></thead>
      <tbody>${ips}</tbody></table></div>
    <div><div class="section-title">Recent attempts</div>
      <table class="mini-table"><thead><tr><th>Time</th><th>IP</th><th>Firewall</th><th>Source</th></tr></thead>
      <tbody>${recent}</tbody></table></div>`;
  $("#mBody").querySelectorAll("tr[data-ip]").forEach(tr =>
    tr.addEventListener("click", () => modalDrill(() => openUsernameDetail(username, allTime), () => openDetail(tr.dataset.ip))));
}

function renderCards(s) {
  const a = s.all || {};
  // Show the all-time total beside the filtered value only when a range narrows it and the numbers differ.
  const ranged = state.range && state.range !== "all";
  // 12 cards in three rows of four: status · volume/risk · feeds (blocks then allows grouped together).
  const cards = [
    { label: "Failed logins", value: s.failedLogins, cls: "violet", noClick: true },
    { label: "New (24h)", value: s.new24h, cls: "cyan", status: "__new24h" },
    { label: "High-risk", value: s.highRisk, cls: "amber", status: "__highrisk" },
    { label: "Active blocks (feed)", value: s.activeBlocks, cls: "red", status: "Blocked" },
    { label: "Pending review", value: s.pendingReview, all: a.pendingReview, cls: "amber", status: "PendingReview" },
    { label: "Total", value: s.total, all: a.total, cls: "blue", status: "" },
  ];
  $("#cards").innerHTML = cards.map(c => {
    const showAll = ranged && c.all != null && c.all !== c.value;
    const sub = showAll ? `<span class="of-total" title="All-time total (ignores the time filter)">of ${num(c.all)} total</span>` : "";
    return `<div class="card ${c.cls}${c.noClick ? " nc" : ""}" data-status="${c.status ?? ""}" title="${c.noClick ? esc(c.label) + " — metric" : "Click to view these IPs"}">
       <div class="label">${c.label}</div><div class="value">${num(c.value)} ${sub}</div></div>`;
  }).join("");
  document.querySelectorAll("#cards .card:not(.nc)").forEach(card => card.addEventListener("click", () =>
    openListOverlay(card.dataset.status, card.querySelector(".label").textContent)));
}

async function openListOverlay(status, label) {
  if (status === "__allowlist") return openAllowlistOverlay();
  if (status === "__highrisk") return openMetricOverlay("minRisk=70", "High-risk offenders (risk ≥ 70)");
  if (status === "__new24h") return openMetricOverlay("newHours=24", "New offenders — first seen in 24h");
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  $("#mTitle").textContent = label + (status ? ` — ${status}` : " — all");
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;

  const p = filterParams();
  if (status) p.set("status", status); else p.delete("status");
  let rows;
  try { rows = await api("/api/offenders?" + p.toString()); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">Couldn't load: ${esc(e.message)}</p>`; return; }

  if (!rows.length) { $("#mBody").innerHTML = `<p class="muted">No IPs in this view.</p>`; return; }
  $("#mBody").innerHTML = `
    <p class="muted">${rows.length} IP(s). Click a row for full detail.</p>
    <table class="mini-table"><thead><tr>
      <th>IP</th><th>Risk</th><th>CC</th><th>Failures</th><th>Status</th><th>Firewall</th>
    </tr></thead><tbody>${rows.map(r => `
      <tr class="clickable" data-ip="${esc(r.ipAddress)}">
        <td><b>${esc(r.ipAddress)}</b>${ipFlags(r)}</td>
        <td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
        <td>${r.countryCode ? `${ccFlag(r.countryCode)} ${esc(r.countryCode)}` : "—"}</td>
        <td class="num">${r.totalFailures}</td>
        <td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td>
        <td>${esc(r.firewalls || "—")}</td></tr>`).join("")}</tbody></table>`;
  $("#mBody").querySelectorAll("tr[data-ip]").forEach(tr =>
    tr.addEventListener("click", () => modalDrill(() => openListOverlay(status, label), () => openDetail(tr.dataset.ip))));
}

// Metric-card drilldown: offenders matching an extra filter (minRisk / newHours). Same clickable
// table as openListOverlay, but the filter rides as a raw query fragment instead of a status.
async function openMetricOverlay(extraQuery, label) {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  $("#mTitle").textContent = label;
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  const p = filterParams();
  p.delete("status");
  let rows;
  try { rows = await api("/api/offenders?" + p.toString() + "&" + extraQuery); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">Couldn't load: ${esc(e.message)}</p>`; return; }
  if (!rows.length) { $("#mBody").innerHTML = `<p class="muted">No IPs in this view.</p>`; return; }
  $("#mBody").innerHTML = `
    <p class="muted">${rows.length} IP(s). Click a row for full detail.</p>
    <table class="mini-table"><thead><tr>
      <th>IP</th><th>Risk</th><th>CC</th><th>Failures</th><th>Status</th><th>Firewall</th>
    </tr></thead><tbody>${rows.map(r => `
      <tr class="clickable" data-ip="${esc(r.ipAddress)}">
        <td><b>${esc(r.ipAddress)}</b>${ipFlags(r)}</td>
        <td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
        <td>${r.countryCode ? `${ccFlag(r.countryCode)} ${esc(r.countryCode)}` : "—"}</td>
        <td class="num">${r.totalFailures}</td>
        <td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td>
        <td>${esc(r.firewalls || "—")}</td></tr>`).join("")}</tbody></table>`;
  $("#mBody").querySelectorAll("tr[data-ip]").forEach(tr =>
    tr.addEventListener("click", () => modalDrill(() => openMetricOverlay(extraQuery, label), () => openDetail(tr.dataset.ip))));
}

// Allowlist (whitelist) view — lists the allowlist table (IP/CIDR · reason · who · when), searchable +
// paginated. Single IPs click through to look up & enrich. Reason lives here (not on the offender row).
let _allowOffset = 0, _allowQ = "";
async function openAllowlistOverlay() {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  $("#mTitle").textContent = "Allowlisted IPs — never blocked";
  _allowOffset = 0; _allowQ = "";
  $("#mBody").innerHTML = `
    <div class="actions" style="margin-bottom:8px">
      <input id="alSearch" class="note-input" placeholder="Search IP / reason / who…" style="max-width:340px" autocomplete="off" />
    </div>
    <div id="alList"><p class="muted">Loading…</p></div>
    <div class="actions" id="alPager" style="margin-top:6px"></div>`;
  let t; $("#alSearch").addEventListener("input", (e) => {
    clearTimeout(t); t = setTimeout(() => { _allowQ = e.target.value.trim(); _allowOffset = 0; loadAllowlist(); }, 300);
  });
  loadAllowlist();
}
async function loadAllowlist() {
  const box = $("#alList"); if (!box) return;
  box.innerHTML = `<p class="muted">Loading…</p>`;
  let j;
  try { j = await api(`/api/allowlist?q=${encodeURIComponent(_allowQ)}&offset=${_allowOffset}&limit=50`); }
  catch (e) { box.innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; return; }
  if (!j.total) { box.innerHTML = `<p class="muted">No allowlisted IPs${_allowQ ? " match that search" : ""}.</p>`; $("#alPager").innerHTML = ""; return; }
  box.innerHTML = `<p class="muted">${num(j.total)} allowlisted entr${j.total === 1 ? "y" : "ies"}. Click a single IP to look up &amp; enrich.</p>
    <table class="mini-table"><thead><tr><th>IP / CIDR</th><th>Reason</th><th>Added by</th><th>When</th></tr></thead>
    <tbody>${j.items.map(a => `<tr class="clickable" data-ip="${esc(a.ipOrCidr)}">
      <td><b>${esc(a.ipOrCidr)}</b></td><td>${esc(a.reason || "—")}</td><td>${esc(a.addedBy || "—")}</td><td>${fmt(a.addedAtUtc)}</td></tr>`).join("")}</tbody></table>`;
  box.querySelectorAll("tr[data-ip]").forEach(tr => tr.addEventListener("click", () => {
    let ip = tr.dataset.ip;
    if (ip.includes("/")) {
      const [base, pfx] = ip.split("/");
      if (pfx === "32" || pfx === "128") ip = base;          // /32 (or /128) is a single host
      else { toast("CIDR ranges can't be looked up per-IP."); return; }
    }
    modalDrill(() => openAllowlistOverlay(), () => openLookup(ip));
  }));
  const from = j.offset + 1, to = Math.min(j.offset + j.limit, j.total);
  $("#alPager").innerHTML = `<button class="btn btn-ghost" id="alPrev" ${j.offset <= 0 ? "disabled" : ""}>‹ Prev</button>`
    + `<span class="muted" style="font-size:12px">${num(from)}–${num(to)} of ${num(j.total)}</span>`
    + `<button class="btn btn-ghost" id="alNext" ${to >= j.total ? "disabled" : ""}>Next ›</button>`;
  $("#alPrev")?.addEventListener("click", () => { _allowOffset = Math.max(0, _allowOffset - 50); loadAllowlist(); });
  $("#alNext")?.addEventListener("click", () => { _allowOffset += 50; loadAllowlist(); });
}

function renderAsnChart(asns) {
  const top = topN(asns, "asns");
  const max = Math.max(1, ...top.map(a => a.failures));
  $("#asnBars").innerHTML = top.map(a => {
    const pct = Math.round((a.failures / max) * 100);
    return `<div class="bar-row clickable" data-asn="${esc(a.asn)}" data-label="${esc(a.asnName)}"
        title="${esc(a.asn)} ${esc(a.asnName)} — ${a.failures} failures · click to view offender IPs">
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%">
        <span class="bar-name">${esc(a.asnName) || esc(a.asn)}</span>
        <span class="bar-sub">${esc(a.asn)}</span></div></div>
      <div class="bar-val">${num(a.failures)}</div></div>`;
  }).join("") || `<div class="empty">No ASN data.</div>`;
  $("#asnBars").querySelectorAll("[data-asn]").forEach(r =>
    r.addEventListener("click", () => openGroupOverlay("asn", r.dataset.asn, r.dataset.label)));
}

function renderFirewalls(rows) {
  const top = topN(rows, "firewalls");
  const max = Math.max(1, ...top.map(f => f.attempts));
  $("#fwBars").innerHTML = top.map(f => {
    const pct = Math.round((f.attempts / max) * 100);
    return `<div class="bar-row clickable" data-fw="${esc(f.firewall)}" title="${esc(f.firewall)} — ${f.attempts} hits from ${f.distinctIps} IPs · click for offender IPs">
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%">
        <span class="bar-name">${esc(f.firewall)}</span>
        <span class="bar-sub">${num(f.distinctIps)} IPs</span></div></div>
      <div class="bar-val">${num(f.attempts)}</div></div>`;
  }).join("") || `<div class="empty">No firewall data.</div>`;
  $("#fwBars").querySelectorAll("[data-fw]").forEach(r =>
    r.addEventListener("click", () => openGroupOverlay("firewall", r.dataset.fw, null)));
}

// Read a CSS var off :root so charts follow the active theme.
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

function renderTimeSeries(ts) {
  const labels = ts.points.map(p => p.t);
  const counts = ts.points.map(p => p.count);
  const grid = cssVar("--line") || "rgba(0,0,0,.1)";
  const tick = cssVar("--muted") || "#888";
  const accent = cssVar("--accent") || "#6c5ce7";
  const red = cssVar("--red") || "#ea5455";
  const total = counts.reduce((a, b) => a + b, 0);
  const peak = counts.length ? Math.max(...counts) : 0;
  const peakIdx = counts.indexOf(peak);
  const last = counts.length ? counts[counts.length - 1] : 0;
  $("#tsChart").setAttribute("aria-label",
    `Failed logins over time: ${num(total)} total across ${counts.length} intervals; peak ${num(peak)}, latest ${num(last)}.`);

  const stats = $("#tsStats");
  if (stats) stats.innerHTML = counts.length
    ? `<span class="ts-peak">▲ peak <b>${num(peak)}</b>${labels[peakIdx] ? " · " + esc(fmt(labels[peakIdx])) : ""}</span>`
      + `<span class="ts-total">Σ total <b>${num(total)}</b></span>`
    : "";

  // Dashed vertical line under the cursor down to the x-axis.
  const crosshair = {
    id: "tsCrosshair",
    afterDatasetsDraw(chart) {
      const act = chart.tooltip?.getActiveElements?.() || [];
      if (!act.length) return;
      const x = act[0].element.x, { top, bottom } = chart.chartArea, c = chart.ctx;
      c.save(); c.beginPath(); c.moveTo(x, top); c.lineTo(x, bottom);
      c.lineWidth = 1; c.strokeStyle = accent; c.globalAlpha = .5; c.setLineDash([4, 3]); c.stroke(); c.restore();
    },
  };

  if (tsChart) tsChart.destroy();
  tsChart = new Chart($("#tsChart"), {
    type: "line",
    data: { labels, datasets: [{
      data: counts, borderColor: accent, borderWidth: 2,
      backgroundColor: `color-mix(in srgb, ${accent} 16%, transparent)`, fill: true, tension: .3,
      // Only the peak gets a permanent (red) dot.
      pointRadius: counts.map((_, i) => i === peakIdx ? 4 : 0),
      pointBackgroundColor: counts.map((_, i) => i === peakIdx ? red : accent),
      pointBorderColor: counts.map((_, i) => i === peakIdx ? red : accent),
      pointHoverRadius: 5, pointHoverBackgroundColor: accent,
      pointHoverBorderColor: "#fff", pointHoverBorderWidth: 2,
    }] },
    options: {
      responsive: true, maintainAspectRatio: false, resizeDelay: 150,
      // Snap to the nearest day on hover, no need to land on a point.
      interaction: { mode: "index", intersect: false, axis: "x" },
      plugins: {
        legend: { display: false },
        tooltip: {
          mode: "index", intersect: false, displayColors: false, padding: 10,
          titleFont: { size: 12 }, bodyFont: { size: 15, weight: "bold" }, caretSize: 6,
          callbacks: {
            title: (items) => items.length ? fmt(labels[items[0].dataIndex]) : "",
            label: (item) => `${num(item.parsed.y)} failed login${item.parsed.y === 1 ? "" : "s"}`,
          },
        },
      },
      scales: {
        x: { type: "category", grid: { color: grid },
          ticks: { color: tick, maxTicksLimit: 8, callback: (v, i) => fmt(labels[i]) } },
        y: { grid: { color: grid }, ticks: { color: tick, callback: (v) => num(v) }, beginAtZero: true },
      },
    },
    plugins: [crosshair],
  });
}

// Top ISPs / hosting providers; sortable by any column.
const ispSort = { key: "failures", dir: "desc" };
function renderIsps(isps) {
  const table = $("#ispTable"); if (!table) return;
  const tb = table.querySelector("tbody");
  if (!table.dataset.sortWired) {
    table.dataset.sortWired = "1";
    table.querySelectorAll("thead th[data-isort]").forEach(th => {
      const sortBy = () => {
        const k = th.dataset.isort;
        if (ispSort.key === k) ispSort.dir = ispSort.dir === "asc" ? "desc" : "asc";
        else { ispSort.key = k; ispSort.dir = k === "isp" ? "asc" : "desc"; }
        renderIsps(state.last.isps || []);
      };
      th.tabIndex = 0;
      th.setAttribute("role", "button");
      th.addEventListener("click", sortBy);
      th.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sortBy(); } });
    });
  }
  const sorted = [...(isps || [])].sort((a, b) => {
    let x = a[ispSort.key], y = b[ispSort.key];
    if (typeof x === "string") { x = (x || "").toLowerCase(); y = (y || "").toLowerCase(); }
    return (x < y ? -1 : x > y ? 1 : 0) * (ispSort.dir === "asc" ? 1 : -1);
  });
  tb.innerHTML = topN(sorted, "isps").map(i =>
    `<tr class="clickable" data-isp="${esc(i.isp)}" title="Click to view offender IPs from ${esc(i.isp)}">
      <td>${esc(i.isp)}</td><td class="num">${num(i.ips)}</td><td class="num">${num(i.failures)}</td></tr>`).join("")
    || `<tr><td colspan="3" class="muted">No ISP data yet (IPs enrich in the background).</td></tr>`;
  tb.querySelectorAll("[data-isp]").forEach(tr =>
    tr.addEventListener("click", () => openGroupOverlay("isp", tr.dataset.isp, tr.dataset.isp)));
  table.querySelectorAll("thead th[data-isort]").forEach(th =>
    th.setAttribute("aria-sort", th.dataset.isort === ispSort.key ? (ispSort.dir === "asc" ? "ascending" : "descending") : "none"));
}

// Top countries list; shares the Most-targeted accounts panel and its Top-N filter.
function renderCountriesList(countries) {
  const list = $("#ccList"); if (!list) return;
  const rows = topN(countries || [], "usernames");
  list.innerHTML = rows.length ? rows.map(c => `<div class="intel-row clickable" data-cc="${esc(c.cc)}"
      title="Click to view offender IPs from ${esc(ccName(c.cc))}">
    <span>${ccFlag(c.cc)} ${esc(ccName(c.cc))} <span class="meta" style="font-weight:400">${esc(c.cc)}</span></span>
    <span class="meta">${num(c.ips)} IPs · ${num(c.failures)} attempts</span></div>`).join("")
    : `<div class="empty">No country data.</div>`;
  list.querySelectorAll("[data-cc]").forEach(el =>
    el.addEventListener("click", () => openGroupOverlay("cc", el.dataset.cc, el.dataset.cc)));
}

function renderTable() {
  const sorted = [...state.rows].sort((a, b) => {
    const k = state.sortKey; let x = a[k], y = b[k];
    if (typeof x === "string") { x = (x ?? "").toLowerCase(); y = (y ?? "").toLowerCase(); }
    return (x > y ? 1 : x < y ? -1 : 0) * state.sortDir;
  });
  const rows = topN(sorted, "offenders");
  $("#rowCount").textContent = `${rows.length} of ${state.rows.length} offenders`;
  if (!state.rows.length) {
    $("#offTable tbody").innerHTML = `<tr><td colspan="11" class="muted" style="padding:24px;text-align:center">
      No offenders in this view. Populate the database with <b><i class="bx bx-cloud-download"></i> Harvest now</b> (FortiAnalyzer),
      <b><i class="bx bx-import"></i> Import IP list</b>, or <i class="bx bx-leaf"></i> Seed demo data (Admin).</td></tr>`;
    return;
  }
  const tags = (t) => (t || "").split(",").filter(Boolean).slice(0, 3)
    .map(x => `<span class="tagchip">${esc(x.trim())}</span>`).join("");
  $("#offTable tbody").innerHTML = rows.map(r => `
    <tr data-ip="${esc(r.ipAddress)}">
      <td class="selcol"><input type="checkbox" class="rowsel" data-ip="${esc(r.ipAddress)}" aria-label="Select ${esc(r.ipAddress)}" /></td>
      <td><span class="star ${r.isWatched ? "on" : ""}" data-star="${esc(r.ipAddress)}"
        role="button" tabindex="0" aria-pressed="${r.isWatched ? "true" : "false"}"
        aria-label="Toggle watchlist for ${esc(r.ipAddress)}">★</span></td>
      <td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
      <td>${esc(r.ipAddress)}${ipFlags(r)}</td>
      <td class="num">${r.totalFailures}</td>
      <td class="num">${r.distinctDays}</td>
      <td>${tags(r.tags)}</td>
      <td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td>
      <td class="muted">${fmt(r.lastSeen)}</td>
      <td>${esc(r.countryCode)}</td>
      <td>${esc(r.firewalls)}</td>
    </tr>`).join("");
  document.querySelectorAll("#offTable tbody tr").forEach(tr =>
    tr.addEventListener("click", () => openDetail(tr.dataset.ip)));
  const toggleStar = async (s, e) => {
    e.stopPropagation();
    await api(`/api/offenders/${encodeURIComponent(s.dataset.star)}/watch`, { method: "POST" });
    s.classList.toggle("on"); loadAll();
  };
  document.querySelectorAll("#offTable .star").forEach(s => {
    s.addEventListener("click", (e) => toggleStar(s, e));
    s.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleStar(s, e); } });
  });
  document.querySelectorAll("#offTable .rowsel").forEach(c => {
    c.addEventListener("click", (e) => e.stopPropagation());   // don't open drilldown
    c.addEventListener("change", updateBulkBar);
  });
  updateBulkBar();
  updateSortIndicators();
}

// --- drilldown ---
// Country code -> flag-icons SVG span. (Emoji flags don't render on Windows/Edge — Segoe UI Emoji has
// no regional-indicator glyphs — so they show as bare letters. flag-icons renders an SVG everywhere.)
const ccFlag = (cc) => (cc && /^[A-Za-z]{2}$/.test(cc))
  ? `<span class="fi fi-${cc.toLowerCase()}" title="${cc.toUpperCase()}"></span>` : "";
// Country code -> English name; falls back to the raw code.
let _ccDN; try { _ccDN = new Intl.DisplayNames(["en"], { type: "region" }); } catch { _ccDN = null; }
const ccName = (cc) => { try { return (_ccDN && cc ? _ccDN.of(cc.toUpperCase()) : cc) || cc; } catch { return cc; } };
const yn = (b) => b ? `<span class="yn yes">YES</span>` : `<span class="yn no">no</span>`;
// Infrastructure icons next to an IP (Tor / VPN / proxy / bot / abuse / mobile).
function ipFlags(r) {
  const f = [];
  if (r.isTor) f.push(["bx-shield-x", "Tor exit"]);
  if (r.isVpn) f.push(["bxs-shield", "VPN"]);
  if (r.isProxy) f.push(["bx-transfer", "Proxy"]);
  if (r.botStatus) f.push(["bx-bot", "Bot / automation"]);
  if (r.recentAbuse) f.push(["bx-flag", "Recent abuse"]);
  if (r.isMobile) f.push(["bx-mobile", "Mobile network"]);
  // Generic anonymizer marker only if no specific flag fired.
  if (!f.length && r.isAnonymizer) f.push(["bx-mask", r.anonymizerKind || "anonymizer"]);
  return f.map(([ic, t]) => ` <span class="ipflag" title="${esc(t)}"><i class="bx ${ic}"></i></span>`).join("");
}
const scoreBand = (n) => n >= 85 ? "critical" : n >= 60 ? "high" : n >= 30 ? "medium" : "low";
const bar = (label, pct, text, band) => `
  <div class="ipd-bar">
    <div class="ipd-bar-top"><span>${label}</span><span class="ipd-bar-val">${text}</span></div>
    <div class="ipd-bar-track"><div class="ipd-bar-fill ${band || ""}" style="width:${Math.max(0, Math.min(100, pct))}%"></div></div>
  </div>`;
const ipKV = (k, v) => `<div class="ipd-kv"><span class="k">${k}</span><span class="v">${v || "—"}</span></div>`;
// Enum string from /api → display label.
const vpnLabel = (p) => p === "SslVpn" ? "SSL-VPN" : p === "IPsec" ? "IPsec" : "—";

async function openDetail(ip) {
  $("#modal").hidden = false;
  // ipd-mode hides the shared title bar; the IP popup has its own head row.
  $("#modal").classList.add("ipd-mode");
  $("#mTitle").textContent = "IP detail";
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  let d;
  // Query form (not /{ip}) so CIDR offenders like 1.10.16.0/20 work — a '/' can't sit in a path segment.
  try { d = await api("/api/offenders/detail?ip=" + encodeURIComponent(ip)); }
  catch (e) {
    // Not a tracked offender (e.g. an allowlisted or never-seen IP) → fall back to the IP lookup view
    // (allowlist/block status + Enrich) instead of dead-ending on a raw 404.
    if (String(e.message).includes("404")) { $("#modal").classList.remove("ipd-mode"); openLookup(ip); return; }
    $("#mBody").innerHTML = `<p style="color:var(--red)">Couldn't load ${esc(ip)}: ${esc(e.message)}</p>`;
    return;
  }
  renderDetail(ip, d);
}

function renderDetail(ip, d) {
  const isV6 = ip.includes(":");
  const fraud = d.fraudScore;                       // reputation threat score 0-100, null if never enriched
  const tScore = (fraud != null) ? fraud : d.riskScore;
  const tBand = scoreBand(tScore);
  const fBand = tBand;
  // Overall risk = worst of stored signals (reputation / activity / AbuseIPDB). No API call.
  const overallScore = Math.max(tScore || 0, d.riskScore || 0, d.abuseConfidence || 0);
  const overallBand = scoreBand(overallScore);

  // Threat-category chips from provider flags + analyst tags.
  const cats = [];
  if (d.isTor) cats.push(["tor", "bad"]);
  if (d.isVpn) cats.push(["vpn", "warn"]);
  if (d.isProxy) cats.push(["proxy", "warn"]);
  if (d.botStatus) cats.push(["bot", "bad"]);
  if (d.recentAbuse) cats.push(["recent abuse", "bad"]);
  if (d.isMobile) cats.push(["mobile", "ok"]);
  if (d.isAnonymizer && !d.isTor && !d.isVpn && !d.isProxy)
    cats.push([d.anonymizerKind || "anonymizer", "warn"]);
  if (d.source === "Manual") cats.push(["manually added", "tag"]);
  (d.tags || "").split(",").map(s => s.trim()).filter(Boolean).forEach(t => cats.push([t, "tag"]));
  const chips = cats.length
    ? cats.map(([t, c]) => `<span class="ipd-chip ${c}">${esc(t)}</span>`).join("")
    : `<span class="muted">no threat flags</span>`;

  const geo = ipKV("Country", d.countryCode ? `${ccFlag(d.countryCode)} ${esc(ccName(d.countryCode))}` : "")
    + ipKV("Region", esc(d.region))
    + ipKV("City", esc(d.city))
    + ipKV("ISP", esc(d.isp || d.asnName))
    + ipKV("ASN", d.asn ? esc(d.asn) : esc(d.asnName))
    // rDNS: hostname if resolved; "no PTR record" once a lookup found none; else "—".
    + ipKV("rDNS", d.hostname ? esc(d.hostname)
        : (d.hostnameCheckedAtUtc ? `<span class="muted">no PTR record</span>` : ""));

  const infra = `
    <div class="ipd-infra">
      <div><span class="il">Tor exit</span>${yn(d.isTor)}</div>
      <div><span class="il">Proxy</span>${yn(d.isProxy)}</div>
      <div><span class="il">VPN</span>${yn(d.isVpn)}</div>
      <div><span class="il">Recent abuse</span>${yn(d.recentAbuse)}</div>
      <div><span class="il">Bot / automation</span>${yn(d.botStatus)}</div>
      <div><span class="il">Mobile network</span>${yn(d.isMobile)}</div>
    </div>
    <div class="ipd-kv" style="margin-top:10px"><span class="k">Connection</span><span class="v">${esc(d.connectionType) || "—"}</span></div>
    <div class="ipd-kv"><span class="k">Abuse velocity</span><span class="v">${d.abuseVelocity ? `<span class="ipd-chip ${d.abuseVelocity === "high" ? "bad" : d.abuseVelocity === "medium" ? "warn" : "ok"}">${esc(d.abuseVelocity)}</span>` : "—"}</span></div>`;

  // Risk-factor bars.
  const bars =
    bar("Reputation risk", fraud ?? 0, fraud == null ? "—" : `${fraud}/100`, fBand)
    + bar("Failure volume", Math.min(100, d.totalFailures), `${d.totalFailures}`, d.totalFailures >= 50 ? "high" : "medium")
    + bar("Persistence", Math.min(100, d.distinctDays * 12.5), `${d.distinctDays} day(s)`, d.distinctDays >= 4 ? "high" : "medium")
    + bar("AbuseIPDB", d.abuseConfidence ?? 0, d.abuseConfidence == null ? "—" : `${d.abuseConfidence}%`, scoreBand(d.abuseConfidence ?? 0));

  // Hero ring = overall risk, broken down on the side. No lookup triggered.
  const ring = `
    <div class="ipd-ring ${overallBand}" style="--p:${overallScore}">
      <div class="ipd-ring-inner">
        <div class="ipd-ring-num">${overallScore}</div>
        <div class="ipd-ring-lbl">RISK SCORE</div>
      </div>
    </div>
    <div class="ipd-ring-side">
      <div class="ipd-kv"><span class="k">Verdict</span><span class="v"><span class="risk ${overallBand}">${overallBand.toUpperCase()}</span></span></div>
      <div class="ipd-kv"><span class="k" title="VPN Sentinel's own activity score — failures, persistence, ASN, geo">Sentinel (activity)</span><span class="v"><span class="risk ${esc(d.riskBand)}">${d.riskScore}</span></span></div>
      <div class="ipd-kv"><span class="k" title="External reputation (only when already enriched)">Threat intel</span><span class="v">${fraud == null ? "<span class='muted'>not enriched</span>" : `<span class="risk ${scoreBand(fraud)}">${fraud}</span>`}</span></div>
      <div class="ipd-kv"><span class="k">AbuseIPDB</span><span class="v">${d.abuseConfidence == null ? "—" : d.abuseConfidence + "%"}</span></div>
      <div class="ipd-kv"><span class="k">Classification</span><span class="v">${d.classification ? esc(d.classification) : "—"}</span></div>
      <div class="ipd-kv"><span class="k">Enriched</span><span class="v">${d.enrichedAt ? fmt(d.enrichedAt) : "<span class='muted'>never</span>"}</span></div>
    </div>`;

  // Lifecycle status -> coloured pill in the head.
  const STATUS_BADGE = {
    Blocked:       ["BLOCKED", "bad", "bx-block"],
    PendingReview: ["UNDER REVIEW", "warn", "bx-time"],
    Allowlisted:   ["ALLOWLISTED", "ok", "bx-check"],
    Cleared:       ["CLEARED", "ok", "bx-check"],
    Watching:      ["WATCHING", "neutral", "bx-show"],
  };
  const sb = STATUS_BADGE[d.status] || [String(d.status || "—").toUpperCase(), "neutral", "bx-circle"];
  const statusBadge = `<span class="ipd-status ${sb[1]}" title="Offender status"><i class="bx ${sb[2]}"></i> ${sb[0]}</span>`;

  const fails = d.failures.slice(0, 20).map(f =>
    `<tr><td>${fmt(f.timestampUtc)}</td><td>${esc(f.username)}</td>
     <td>${esc(f.firewallName)}</td><td>${esc(f.source)}</td><td>${vpnLabel(f.protocol)}</td></tr>`).join("")
     || `<tr><td colspan="5" class="muted">none</td></tr>`;

  const blocks = d.blocks.map(b =>
    `<tr><td>${fmt(b.BlockedAtUtc || b.blockedAtUtc)}</td><td>${fmt(b.ExpiresAtUtc || b.expiresAtUtc)}</td>
     <td>${esc(b.status)}</td><td>${esc(b.Reason || b.reason)}</td></tr>`).join("")
     || `<tr><td colspan="4" class="muted">none</td></tr>`;

  // SSL-VPN alert / port-probe activity (only rendered when the IP has probe events).
  const hasProbes = (d.probeCount || 0) > 0;
  const probeSigs = (d.probeSignatures || "").split(",").map(s => s.trim()).filter(Boolean);
  const probePorts = (d.probedPorts || "").split(",").map(s => s.trim()).filter(Boolean);
  const probeCard = hasProbes ? `
      <div class="ipd-card"><h4>SSL Alerts - Probes</h4>
        ${ipKV("Alert / probe events", `${d.probeCount}`)}
        ${d.distinctPortsProbed ? ipKV("Distinct ports", `${d.distinctPortsProbed}`) : ""}
        ${ipKV("Last probe", fmt(d.lastProbeAt))}
        ${probePorts.length ? `<div class="ipd-kv"><span class="k">Ports probed</span><span class="v">${probePorts.slice(0, 30).map(p => `<span class="ipd-chip tag">${esc(p)}</span>`).join(" ")}</span></div>` : ""}
        ${probeSigs.length ? `<div class="ipd-kv"><span class="k">Signatures</span><span class="v">${probeSigs.map(s => `<span class="ipd-chip warn">${esc(s)}</span>`).join(" ")}</span></div>` : ""}
      </div>` : "";

  const probeRows = (d.probes || []).slice(0, 30).map(p =>
    `<tr><td>${fmt(p.timestampUtc)}</td><td>${esc(p.signature) || "—"}</td><td>${p.targetPort ?? "—"}</td>
     <td>${esc(p.severity) || "—"}</td><td>${esc(p.action) || "—"}</td><td>${esc(p.firewallName) || "—"}</td>
     <td title="${esc(p.rawMessage) || ""}">${esc((p.rawMessage || "").slice(0, 60)) || "—"}</td></tr>`).join("")
     || `<tr><td colspan="7" class="muted">none</td></tr>`;
  const probeTable = hasProbes ? `
    <div><div class="section-title">SSL Alerts - Probes</div>
      <table class="mini-table"><thead><tr><th>Time</th><th>Signature</th><th>Port</th><th>Severity</th><th>Action</th><th>Firewall</th><th>Detail</th></tr></thead>
      <tbody>${probeRows}</tbody></table></div>` : "";

  // Preview mode (untracked IP). Allowlisted IPs get a different action set: keep the enrichment without
  // turning a trusted scanner into a target; tracking one as an offender is Admin-only (the 'gone rogue' case).
  const actionsHtml = d.preview ? `
    <div class="lookup-badge ${d.whitelisted ? "ok" : d.enriched ? "muted2" : "warn"}" style="margin-bottom:10px">
      ${d.whitelisted ? '<i class="bx bx-check-shield"></i> This IP is <b>allowlisted</b> — it will never be blocked. Save the enrichment to keep this intel on file.'
        : d.enriched ? '<i class="bx bx-search-alt"></i> Preview — this IP is <b>not tracked</b> yet. Review the intel below, then add or discard.'
        : '<i class="bx bx-error"></i> Preview — reputation lookup did not run. ' + esc(d.note || "")}
    </div>
    <div class="actions">
      ${d.whitelisted ? `
        <button class="btn btn-primary" data-act="savePreviewAllow" title="Save this enrichment and keep the IP allowlisted (never blocked)"><i class="bx bx-save"></i> Save enrichment (keep allowlisted)</button>
        ${state.isAdmin ? `<button class="btn btn-red" data-act="addPreview" title="Admin only: track this allowlisted IP as an offender — for the 'gone rogue' case. It stays allowlisted until you remove it from the allowlist."><i class="bx bx-plus"></i> Add to offenders (admin)</button>` : ""}
        <button class="btn btn-ghost" data-act="discard" title="Discard — keep it allowlisted, don't store the enrichment"><i class="bx bx-x"></i> Discard</button>`
      : `
        <button class="btn btn-primary" data-act="addPreview" title="Add this IP to the tracked offenders (keeps the enrichment just fetched — no extra lookup spent)"><i class="bx bx-plus"></i> Add to offenders</button>
        <button class="btn" data-act="addWatch" title="Add this IP and star it onto your watchlist so it shows under Watchlist"><i class="bx bx-star"></i> Add &amp; watch</button>
        <button class="btn btn-ghost" data-act="discard" title="Discard — do not track this IP"><i class="bx bx-x"></i> Discard</button>`}
    </div>`
    : state.canAct ? `
    <div class="actions">
      <select id="blockReason" class="topn" title="Reason recorded with the block">
        <option value="brute-force">brute-force</option>
        <option value="password-spray">password-spray</option>
        <option value="scanner">scanner</option>
        <option value="manual">manual</option>
        <option value="ticket">ticket #…</option>
      </select>
      <button class="btn btn-red" data-act="block" title="Block this IP for 6 months and add it to the FortiGate threat feed"><i class="bx bx-block"></i> Block 6mo</button>
      <button class="btn btn-green" data-act="unblock" title="Remove this IP from the block feed"><i class="bx bx-check"></i> Unblock</button>
      <button class="btn" data-act="allowlist" title="Allowlist this IP so it can never be blocked"><i class="bx bx-list-plus"></i> Allowlist</button>
      <button class="btn" data-act="watch" title="${d.isWatched ? "Remove this IP from your watchlist" : "Star this IP onto your watchlist"}">${d.isWatched ? '<i class="bx bxs-star"></i> Unwatch' : '<i class="bx bx-star"></i> Watch'}</button>
      <button class="btn" data-act="report" title="Report this IP to AbuseIPDB as brute-force (public report)"><i class="bx bx-flag"></i> Report to AbuseIPDB</button>
    </div>
    <div>
      <div class="section-title">Analyst notes &amp; tags</div>
      <input id="dTags" class="note-input" placeholder="tags, comma,separated" value="${esc(d.tags)}" />
      <textarea id="dNotes" class="note-input" rows="2" placeholder="Notes…">${esc(d.notes)}</textarea>
      <button class="btn btn-primary" data-act="savenote" title="Save the analyst notes and tags for this IP"><i class="bx bx-save"></i> Save note</button>
    </div>`
    : `<div class="muted">Read-only (Viewer role) — block/allowlist actions disabled.</div>`;

  $("#mBody").innerHTML = `
    <div class="ipd-head">
      <div class="ipd-ip">${esc(ip)}<button class="ipd-copy" data-copy="${esc(ip)}" title="Copy IP to clipboard" aria-label="Copy IP"><i class="bx bx-copy"></i></button>
        <span class="ipd-iptype">${isV6 ? "IPv6" : "IPv4"}</span></div>
      <span class="risk ${overallBand}" style="font-size:13px" title="Overall risk — the higher of threat reputation (${tScore}) and Sentinel activity score (${d.riskScore})">${overallBand.toUpperCase()} RISK</span>
      ${statusBadge}
      ${d.preview ? "" : `<button class="btn btn-primary ipd-lookup" data-act="lookup" title="Run reputation enrichment + rDNS / RDAP abuse contact / AbuseIPDB in one go"><i class="bx bx-search-alt"></i> Enrich &amp; lookup</button>`}
      <div class="mh-right">
        ${_modalStack.length ? `<button class="btn btn-ghost modal-back" data-act="back" title="Back to the previous view" aria-label="Back"><i class="bx bx-arrow-back"></i></button>` : ""}
        <button class="btn btn-red ipd-close" data-act="close" title="Close" aria-label="Close"><i class="bx bx-x"></i></button>
      </div>
    </div>
    <div class="ipd-cards">
      <div class="ipd-card ipd-hero">
        <div class="ipd-hero-score"><div class="ipd-ringwrap">${ring}</div></div>
        <div class="ipd-hero-sec"><h4>Threat categories</h4><div class="ipd-chips">${chips}</div></div>
        <div class="ipd-hero-sec"><h4>Risk factors</h4>${bars}</div>
      </div>
      <div class="ipd-card"><h4>Geolocation</h4>${geo}</div>
      <div class="ipd-card"><h4>Infrastructure</h4>${infra}</div>
      <div class="ipd-card"><h4>Activity</h4>
        ${ipKV("Failures", `${d.totalFailures}`)}
        ${ipKV("Distinct days", `${d.distinctDays}`)}
        ${ipKV("VPN", esc(d.vpnProtocols))}
        ${ipKV("Firewalls", esc(d.firewalls))}
        ${ipKV("First seen", fmt(d.firstSeen))}
        ${ipKV("Last seen", fmt(d.lastSeen))}
      </div>
      ${probeCard}
    </div>
    ${actionsHtml}
    ${d.preview ? "" : `
    <div id="abuseBox" class="abuse"></div>
    <div><div class="section-title">Recent failures</div>
      <table class="mini-table"><thead><tr><th>Time</th><th>User</th><th>Firewall</th><th>Source</th><th>VPN</th></tr></thead>
      <tbody>${fails}</tbody></table></div>
    <div><div class="section-title">Block history</div>
      <table class="mini-table"><thead><tr><th>Blocked</th><th>Expires</th><th>Status</th><th>Reason</th></tr></thead>
      <tbody>${blocks}</tbody></table></div>
    ${probeTable}`}`;

  $("#mBody").querySelectorAll("[data-act]").forEach(b =>
    b.addEventListener("click", () => doAction(ip, b.dataset.act)));
  $("#mBody").querySelectorAll("[data-copy]").forEach(b =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(b.dataset.copy); toast("IP copied to clipboard.", true); }
      catch { toast("Copy failed — select and copy manually.", false); }
    }));

  // Fill the intel box from cached fields; no RDAP / AbuseIPDB call on open. Skipped in preview.
  if (!d.preview) renderAbuse(ip, abuseFromDetail(ip, d));
}

async function doAction(ip, act) {
  if (act === "back") { modalBack(); return; }
  if (act === "close") { closeModal(); return; }
  if (act === "abuse") return loadAbuse(ip);
  // Preview discard: nothing was persisted.
  if (act === "discard") { closeModal(); return; }
  // Allowlisted IP: persist the enrichment but keep it allowlisted (Status=Allowlisted, never blocked).
  if (act === "savePreviewAllow") {
    toast(`Saving enrichment for ${ip} (stays allowlisted)…`);
    try {
      await api(`/api/offenders/${encodeURIComponent(ip)}/add?status=allowlisted`, { method: "POST" });
      toast(`${ip} enrichment saved — still allowlisted.`, true);
      openDetail(ip);
    } catch (e) { toast(e.message, false); }
    return;
  }
  // Preview add: commit the previewed IP (reuses cached enrichment), then reload the detail panel.
  // addWatch also stars it onto the watchlist (?watch=true) so it appears under Watchlist.
  if (act === "addPreview" || act === "addWatch") {
    const watch = act === "addWatch";
    toast(watch ? `Adding ${ip} to the watchlist…` : `Adding ${ip} to offenders…`);
    try {
      await api(`/api/offenders/${encodeURIComponent(ip)}/add${watch ? "?watch=true" : ""}`, { method: "POST" });
      toast(watch ? `${ip} added and watching.` : `${ip} added to offenders.`, true);
      openDetail(ip);
    } catch (e) {
      toast(e.message.includes("403") ? "You need Analyst or Admin access to add an IP." : e.message, false);
    }
    return;
  }
  // "Enrich & lookup": reputation enrichment + rDNS/RDAP/AbuseIPDB intel.
  if (act === "lookup") {
    toast(`Looking up ${ip} — reputation + intel…`);
    if (state.canAct) {
      try {
        const r = await api(`/api/offenders/${encodeURIComponent(ip)}/enrich`, { method: "POST" });
        if (r && r.ok === false && r.error) toast(r.error, false);
      } catch { /* enrich may be unavailable; intel below still runs */ }
    }
    // Fetch intel first (persists rDNS + AbuseIPDB confidence), then re-render so the panel reflects them.
    const a = await fetchAbuse(ip);
    await openDetail(ip);
    renderAbuse(ip, a);
    return;
  }
  if (act === "report") {
    if (!confirm(`Report ${ip} to AbuseIPDB as brute-force? This submits a PUBLIC abuse report.`)) return;
    const r = await api(`/api/offenders/${encodeURIComponent(ip)}/report`, { method: "POST" });
    if (r && r.ok) toast(`Reported ${ip} to AbuseIPDB — confidence now ${r.abuseConfidenceScore}%.`, true);
    else toast((r && r.error) || "AbuseIPDB report failed.", false);
    return;
  }
  if (act === "enrich") {
    toast(`Looking up ${ip} reputation…`);
    const r = await api(`/api/offenders/${encodeURIComponent(ip)}/enrich`, { method: "POST" });
    if (r && r.ok) { toast(`${ip} enriched (fraud ${r.fraudScore ?? "—"}).`, true); await openDetail(ip); loadAll(); }
    else toast((r && r.error) || "Enrichment unavailable (check provider credentials / budget).", false);
    return;
  }
  if (act === "block") {
    let reason = $("#blockReason")?.value || "manual";
    if (reason === "ticket") { const t = prompt("Ticket #:"); reason = t ? "ticket:" + t : "manual"; }
    await api(`/api/offenders/${encodeURIComponent(ip)}/block?reason=${encodeURIComponent(reason)}`, { method: "POST" });
    toast(`${ip} blocked (${reason}).`, true); await openDetail(ip); loadAll(); return;
  }
  if (act === "savenote") {
    await api(`/api/offenders/${encodeURIComponent(ip)}/note`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ notes: $("#dNotes").value, tags: $("#dTags").value }) });
    toast("Note saved.", true); loadAll(); return;
  }
  if (act === "allowlist" && !confirm(`Allowlist ${ip}? It will never be blocked.`)) return;
  await api(`/api/offenders/${encodeURIComponent(ip)}/${act}`, { method: "POST" });
  toast(`${ip}: ${act} done.`, true);
  await openDetail(ip);
  loadAll();
}

// /abuse also persists hostname (rDNS) + AbuseIPDB confidence. Fetch is split from render so
// "Enrich & lookup" can persist first, then re-render, then fill the box.
async function fetchAbuse(ip) {
  return await api(`/api/offenders/${encodeURIComponent(ip)}/abuse`);
}
function renderAbuse(ip, a) {
  const box = $("#abuseBox");
  if (!box || !a) return;
  const links = (a.reportLinks || []).map(l => `<a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)}</a>`).join(" · ");
  const anon = a.isAnonymizer ? `<div><b><i class="bx bx-error-circle"></i> Anonymizer:</b> <span class="flag">${esc(a.anonymizerKind || "yes")}</span></div>` : "";
  // Live /abuse always ran the PTR lookup; cached ones carry a flag.
  const checked = a.cached ? !!a.hostnameChecked : true;
  const host = a.hostname ? `<div><b>Hostname (rDNS):</b> ${esc(a.hostname)}</div>`
    : (checked ? `<div><b>Hostname (rDNS):</b> <span class="muted">no PTR record</span></div>` : "");
  const ai = a.abuseIpdb;
  const ipdb = ai
    ? `<div><b>AbuseIPDB:</b> ${ai.confidence}% confidence${ai.totalReports != null ? " · " + ai.totalReports + " reports" : ""}${ai.usage ? " · " + esc(ai.usage) : ""}${ai.isp ? " · " + esc(ai.isp) : ""}</div>`
    : `<div class="muted">AbuseIPDB: not loaded — click <b><i class="bx bx-search-alt"></i> Enrich &amp; lookup</b> (needs a key + <b>Enable</b> under Admin → AbuseIPDB).</div>`;
  const stamp = a.cached
    ? `<div class="muted" style="font-size:11px;margin-top:4px">Cached intel — click <b><i class="bx bx-search-alt"></i> Enrich &amp; lookup</b> to refresh from RDAP / AbuseIPDB.</div>`
    : "";
  box.innerHTML = `${anon}${host}${ipdb}
    <div><b>Abuse email:</b> ${a.abuseEmail
      ? `<a href="mailto:${esc(a.abuseEmail)}?subject=Abuse%20report%20for%20${encodeURIComponent(ip)}">${esc(a.abuseEmail)}</a>`
      : "<span class='muted'>not found</span>"}</div><div><b>Report:</b> ${links}</div>${stamp}`;
}
// Build the abuse box from persisted fields so opening a popup shows last-known intel without
// hitting RDAP / AbuseIPDB. Live refresh happens only on "Enrich & lookup".
function abuseFromDetail(ip, d) {
  return {
    isAnonymizer: d.isAnonymizer, anonymizerKind: d.anonymizerKind,
    hostname: d.hostname, hostnameChecked: !!d.hostnameCheckedAtUtc, abuseEmail: d.abuseEmail,
    abuseIpdb: d.abuseConfidence != null
      ? { confidence: d.abuseConfidence, totalReports: null, usage: d.connectionType, isp: d.isp }
      : null,
    reportLinks: [
      { label: "AbuseIPDB", url: `https://www.abuseipdb.com/report?ip=${encodeURIComponent(ip)}` },
      { label: "Spamhaus lookup", url: `https://check.spamhaus.org/results?query=${encodeURIComponent(ip)}` },
      { label: "RDAP record", url: `https://rdap.org/ip/${encodeURIComponent(ip)}` },
    ],
    cached: true,
  };
}
async function loadAbuse(ip) {
  const box = $("#abuseBox");
  if (box) box.innerHTML = `<span class="muted">Looking up rDNS, RDAP, AbuseIPDB…</span>`;
  renderAbuse(ip, await fetchAbuse(ip));
}

// --- wiring ---
{ const rs = $("#rangeSel"); if (rs) rs.value = state.range || "24h"; }
$("#rangeSel")?.addEventListener("change", (e) => {
  state.range = e.target.value; state.from = ""; state.to = "";
  $("#fromDate").value = ""; $("#toDate").value = ""; loadAll();
});
// Icon-dropdown component lives in dropdown.js (loaded first). Enhance every <select> now
// present (range, status, Top-N) and any inserted later (e.g. the IP-detail block-reason modal).
autoEnhance(document);
// ── Retractable controls (allowlist / deny / custom range): click icon to expand; Esc / outside-click closes. ──
(() => {
  const wraps = Array.from(document.querySelectorAll(".retract"));
  if (!wraps.length) return;
  const closeAll = (except) => wraps.forEach((w) => {
    if (w === except) return;
    w.classList.remove("open");
    w.querySelector(".retract-toggle")?.setAttribute("aria-expanded", "false");
  });
  wraps.forEach((w) => {
    const tog = w.querySelector(".retract-toggle");
    tog?.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !w.classList.contains("open");
      closeAll(w);
      w.classList.toggle("open", willOpen);
      tog.setAttribute("aria-expanded", String(willOpen));
      if (willOpen) setTimeout(() => w.querySelector("input")?.focus(), 60);
    });
  });
  // flatpickr renders its calendar popup on <body>, outside .retract — so a click on a day
  // would count as "outside" and collapse the panel mid-pick. Treat the calendar as inside.
  document.addEventListener("click", (e) => { if (!e.target.closest(".retract") && !e.target.closest(".flatpickr-calendar")) closeAll(null); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAll(null); });
})();
$("#applyDates").addEventListener("click", () => {
  const f = $("#fromDate").value.trim(), t = $("#toDate").value.trim();
  if (!f || !t) return alert("Pick both From and To dates.");
  // flatpickr emits "Y-m-d H:i" (e.g. "2026-06-30 14:30"); the API parses that as UTC. Pass it through —
  // appending "T00:00:00Z" to a value that already carries a time produced an unparseable string, so the
  // API silently fell back to all time. Only pad whole-day bounds when no time component was entered
  // (e.g. a plain typed date when the flatpickr CDN is blocked).
  const hasTime = (s) => /\d:\d/.test(s);
  state.from = hasTime(f) ? f : f + " 00:00:00";
  state.to = hasTime(t) ? t : t + " 23:59:59";
  loadAll();
});
$("#searchBtn").addEventListener("click", () => onSearch($("#searchIp").value));
$("#searchIp").addEventListener("keydown", (e) => { if (e.key === "Enter") onSearch($("#searchIp").value); });
$("#refreshBtn").addEventListener("click", () => { loadAll(); });
$("#seedBtn").addEventListener("click", async () => {
  if (!confirm("Seed FAKE test data? This does NOT contact FortiAnalyzer — it's for UI testing only.")) return;
  try {
    const r = await api("/api/dev/seed", { method: "POST" });
    toast(`Seeded ${r.seededOffenders} demo offenders, ${r.failures} failures.`, true);
  } catch (e) { toast("Seed failed: " + e.message, false); }
  loadAll();
});
$("#harvestBtn").addEventListener("click", async () => {
  const title = $("#harvestBtn").querySelector(".mi-title"); title.textContent = "Harvesting…";
  try {
    const r = await api("/api/harvest/run", { method: "POST" });
    toast(r.note ? r.note : `Harvest complete — ${r.totalAdded} new failures.`, !r.note);
  } catch { toast("Harvest failed.", false); }
  title.textContent = "Harvest now"; loadAll();
});
$("#csvBtn").addEventListener("click", () => {
  window.location = "/export/offenders.csv" + qs();
});
// Threat-feeds accordion: expand to the plain-text feeds (block / IP allow); open or copy each.
// Copy → Public feed base URL (what the FortiGate connectors pull). Open → Dashboard URL (the app address an
// admin can actually load the feed from). Each falls back to the address you reached the app on.
let _copyBase = "", _viewBase = "";
fetch("/api/feed-info").then(r => r.ok ? r.json() : null).then(j => {
  if (j?.copyBase) _copyBase = j.copyBase.replace(/\/+$/, "");
  if (j?.viewBase) _viewBase = j.viewBase.replace(/\/+$/, "");
}).catch(() => {});
$("#feedBtn").addEventListener("click", () => {
  const acc = $("#feedAcc"), btn = $("#feedBtn");
  const open = acc.hidden;
  acc.hidden = !open;
  btn.setAttribute("aria-expanded", String(open));
  btn.classList.toggle("feed-open", open);
});
$("#feedAcc").addEventListener("click", async (e) => {
  const row = e.target.closest(".feed-row"); if (!row) return;
  const path = row.dataset.feed;
  const act = e.target.closest(".feed-act")?.dataset.act;
  if (act === "copy") {
    const url = (_copyBase || location.origin) + path;   // FortiGate connector URL
    const b = e.target.closest(".feed-act");
    try { await navigator.clipboard.writeText(url); } catch { /* secure-context only */ }
    b.innerHTML = '<i class="bx bx-check"></i>';
    setTimeout(() => { b.innerHTML = '<i class="bx bx-copy"></i>'; }, 1100);
  } else {
    window.open((_viewBase || location.origin) + path, "_blank", "noopener");   // open/view in browser
  }
});
$("#pdfBtn").addEventListener("click", () => {
  const r = state.range && state.range !== "all" ? "?range=" + state.range : "";
  window.open("/report/management.pdf" + r, "_blank", "noopener");
});
// Classify a quick-add target: "ip" (IPv4/IPv6, optional /CIDR). Returns null otherwise.
// The server validates again before storing.
function classifyTarget(v) {
  v = (v || "").trim();
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(v)) return "ip";            // IPv4 / CIDR
  if (v.includes(":") && /^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(v)) return "ip";  // IPv6 / CIDR
  return null;
}
// Reason for a quick allow/block: the inline field, else a one-time prompt. null = user cancelled (abort).
function quickReason(inlineId, action, target) {
  const inline = ($("#" + inlineId)?.value || "").trim();
  if (inline) return inline;
  const r = prompt(`Reason to ${action} ${target}?`, "");
  return r === null ? null : r.trim();
}

$("#allowBtn").addEventListener("click", async () => {
  const v = $("#allowIp").value.trim(); if (!v) return;
  if (!classifyTarget(v)) return toast(`"${v}" is not a valid IP or CIDR.`, false);
  const reason = quickReason("allowReason", "allowlist", v); if (reason === null) return;
  const btn = $("#allowBtn"); btn.disabled = true; btn.setAttribute("aria-busy", "true");
  try {
    await api("/api/allowlist", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ipOrCidr: v, reason, addedBy: "dashboard" }) });
    toast(`${v} allowlisted — removed from block feed.`, true);
    $("#allowIp").value = ""; $("#allowReason").value = ""; loadAll();
  } catch (e) { toast(`Failed to allowlist ${v}: ${esc(e.message)}`, false); }
  finally { btn.disabled = false; btn.removeAttribute("aria-busy"); }
});
$("#denyBtn").addEventListener("click", async () => {
  const v = $("#denyIp").value.trim(); if (!v) return;
  if (!classifyTarget(v)) return toast(`"${v}" is not a valid IP or CIDR.`, false);
  const reason = quickReason("denyReason", "block", v); if (reason === null) return;
  const btn = $("#denyBtn"); btn.disabled = true; btn.setAttribute("aria-busy", "true");
  try {
    await api("/api/deny", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: v, reason }) });
    toast(`${v} blocked — added to the block feed.`, true);
    $("#denyIp").value = ""; $("#denyReason").value = ""; loadAll();
  } catch (e) {
    const m = e.message.includes("400") ? "Invalid, or it conflicts with the allow/block lists." : e.message;
    toast(`Failed to block ${v}: ${esc(m)}`, false);
  }
  finally { btn.disabled = false; btn.removeAttribute("aria-busy"); }
});
$("#allowIp").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#allowReason").focus(); });
$("#allowReason").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#allowBtn").click(); });
$("#denyIp").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#denyReason").focus(); });
$("#denyReason").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#denyBtn").click(); });
// Import modal — paste OR file upload
$("#logoutBtn").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" }); window.location.href = "/login";
});
// ── Modal back-stack: drill-downs push a restore thunk so the user can return without re-searching. ──
let _modalStack = [];
function modalUpdateBack() {
  const b = $("#mBack"); if (b) b.hidden = _modalStack.length === 0;   // shared header (non-ipd views)
  // IP-detail (ipd-mode) renders its own Back beside its close, driven by _modalStack at render time.
}
// Navigate from the current modal view to another, remembering how to rebuild the current one.
function modalDrill(back, forward) { _modalStack.push(back); modalUpdateBack(); forward(); }
function modalBack() { const prev = _modalStack.pop(); modalUpdateBack(); if (prev) prev(); }
function modalReset() { _modalStack = []; modalUpdateBack(); }
function closeModal() { $("#modal").hidden = true; modalReset(); }

$("#mBack").addEventListener("click", modalBack);
$("#mClose").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });
function sortBy(k) {
  if (state.sortKey === k) state.sortDir *= -1; else { state.sortKey = k; state.sortDir = -1; }
  renderTable();
}
function updateSortIndicators() {
  document.querySelectorAll("#offTable th").forEach(th =>
    th.setAttribute("aria-sort", th.dataset.k === state.sortKey
      ? (state.sortDir === 1 ? "ascending" : "descending") : "none"));
}
document.querySelectorAll("#offTable th").forEach(th => {
  if (!th.dataset.k) return;   // selection column header isn't sortable
  th.addEventListener("click", () => sortBy(th.dataset.k));
  th.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sortBy(th.dataset.k); }
  });
});

// --- bulk selection ---
function selectedIps() { return [...document.querySelectorAll("#offTable .rowsel:checked")].map(c => c.dataset.ip); }
function updateBulkBar() {
  const bar = $("#bulkBar"); if (!bar) return;
  const all = document.querySelectorAll("#offTable .rowsel");
  const n = selectedIps().length;
  bar.hidden = n === 0 || !state.canAct;
  $("#bulkCount").textContent = `${n} selected`;
  const sa = $("#selAll");
  if (sa) { sa.checked = all.length > 0 && n === all.length; sa.indeterminate = n > 0 && n < all.length; }
}
$("#selAll")?.addEventListener("change", (e) => {
  document.querySelectorAll("#offTable .rowsel").forEach(c => c.checked = e.target.checked);
  updateBulkBar();
});
$("#bulkClear")?.addEventListener("click", () => {
  document.querySelectorAll("#offTable .rowsel").forEach(c => c.checked = false);
  $("#selAll") && ($("#selAll").checked = false); updateBulkBar();
});
document.querySelectorAll("#bulkBar [data-bulk]").forEach(b => b.addEventListener("click", async () => {
  const ips = selectedIps(); if (!ips.length) return;
  const action = b.dataset.bulk;
  if (!confirm(`${action} ${ips.length} selected IP(s)?`)) return;
  try {
    const r = await api("/api/offenders/bulk", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ips, action }) });
    toast(`Bulk ${action}: ${r.done} done.`, true);
  } catch (e) { toast(`Bulk ${action} failed: ${e.message}`, false); }
  loadAll();
}));

// Bulk "Enrich & lookup": hands the IPs to a server-side background job (enrich-progress.js).
// Survives the 30s auto-refresh; ~1 reputation credit per lookup.
$("#bulkEnrich")?.addEventListener("click", async () => {
  const ips = selectedIps(); if (!ips.length) return;
  if (!confirm(`Enrich & lookup ${ips.length} selected IP(s)?\nEach uses ~1 reputation credit. `
    + `This runs in the background — you can keep working and the progress balloon will follow you.`)) return;
  try { await window.EnrichProgress.start(ips); }
  catch (e) { toast("Couldn't start enrichment: " + e.message, false); }
});
window.addEventListener("vps-enrich-done", () => loadAll().catch(() => {}));

$("#watchBtn").addEventListener("click", () => {
  state.watched = !state.watched;
  $("#watchBtn").classList.toggle("btn-primary", state.watched);
  loadAll();
});
function setLive(on) {
  state.live = on;
  $("#liveBtn").classList.toggle("active", on);
  // While live, the button icon becomes the SpinKit rotating-plane to signal active polling.
  $("#liveBtn").querySelector(".mi-ico").innerHTML = on
    ? '<span class="sk-rotating-plane"></span>'
    : '<i class="bx bx-time-five"></i>';
  $("#liveBtn").querySelector(".mi-title").textContent = "Live auto-refresh";
  clearInterval(liveTimer);
  if (on) liveTimer = setInterval(() => loadAll().catch(() => {}), 30000);
}
$("#liveBtn").addEventListener("click", () => setLive(!state.live));
// Only Materialize remains — day (materialize) / night (materialize-dark), toggled by one button.
const THEMES = ["materialize", "materialize-dark"];
function applyTheme(theme) {
  // migrate any legacy theme name to one of the two we keep
  if (!THEMES.includes(theme)) theme = /dark/.test(theme || "") ? "materialize-dark" : "materialize";
  localStorage.setItem("vps-theme", theme);
  document.documentElement.dataset.theme = theme;
  const t = $("#themeToggle");
  if (t) {
    const dark = theme === "materialize-dark";
    t.innerHTML = `<i class="bx ${dark ? "bx-sun" : "bx-moon"}"></i>`;
    t.title = dark ? "Switch to day" : "Switch to night";
  }
}
$("#themeToggle")?.addEventListener("click", () => {
  const next = localStorage.getItem("vps-theme") === "materialize-dark" ? "materialize" : "materialize-dark";
  applyTheme(next);
  saveServerPrefs();
  loadAll().catch(() => {});   // charts bake colours at draw time, repaint
});

// Client-side CSV download from flat objects.
function csvDownload(filename, rows) {
  if (!rows.length) return;
  const cols = Object.keys(rows[0]);
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const csv = [cols.join(","), ...rows.map(r => cols.map(c => q(r[c])).join(","))].join("\r\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.download = filename; a.click();
}

$("#auditBtn").addEventListener("click", () => openAudit());

async function openAudit(from, to) {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  modalReset();   // audit is a root view; an IP drilldown pushes a Back-to-audit thunk
  $("#mTitle").textContent = "Audit log";
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  const qs = "?limit=1000"
    + (from ? "&from=" + encodeURIComponent(from) : "")
    + (to ? "&to=" + encodeURIComponent(to) : "");
  let rows;
  try { rows = await api("/api/audit" + qs); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">Couldn't load the audit log: ${esc(e.message)}</p>`; return; }
  const controls = `<div class="audit-toolbar">
      <input type="text" id="auditFrom" class="note-input audit-date" placeholder="From — date & time" value="${esc(from || "")}" />
      <span class="dr-sep" aria-hidden="true">→</span>
      <input type="text" id="auditTo" class="note-input audit-date" placeholder="To — date & time" value="${esc(to || "")}" />
      <button id="auditApply" class="btn btn-primary audit-apply" title="${rows.length} event${rows.length === 1 ? "" : "s"} in view"><i class="bx bx-filter-alt"></i> Apply<span class="btn-notif">${rows.length}</span></button>
      <button id="auditClear" class="btn btn-ghost">Clear</button>
      <button id="auditCsv" class="btn" title="Download as CSV"><i class="bx bx-download"></i> Export CSV</button>
    </div>`;
  $("#mBody").innerHTML = controls + (rows.length ? `
    <table class="mini-table"><thead><tr><th>When</th><th>User</th><th>Action</th><th>IP</th><th>Detail</th></tr></thead>
    <tbody>${rows.map(a => `<tr><td>${fmt(a.timestampUtc)}</td>
      <td><b>${esc(a.user)}</b></td><td>${esc(a.action)}</td>
      <td>${a.ipAddress ? `<span class="ip-link clickable" data-ip="${esc(a.ipAddress)}" title="Open IP detail + enrich">${esc(a.ipAddress)}</span>` : "—"}</td>
      <td class="muted">${esc(a.detail)}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted">No audit entries for this range.</p>`);
  // datetime pickers + actions
  if (window.flatpickr) {
    const o = { enableTime: true, time_24hr: true, dateFormat: "Y-m-d H:i", allowInput: true, disableMobile: true };
    window.flatpickr("#auditFrom", o); window.flatpickr("#auditTo", o);
  }
  $("#auditApply")?.addEventListener("click", () => openAudit($("#auditFrom").value.trim(), $("#auditTo").value.trim()));
  $("#auditClear")?.addEventListener("click", () => openAudit());
  $("#auditCsv")?.addEventListener("click", () => csvDownload("audit-log.csv",
    rows.map(a => ({ when: fmt(a.timestampUtc), user: a.user, action: a.action, ip: a.ipAddress, detail: a.detail }))));
  // Click an audit IP → IP lookup (allowlist/block/offender status + Enrich), with Back to the audit log.
  $("#mBody").querySelectorAll("[data-ip]").forEach(el =>
    el.addEventListener("click", () => modalDrill(() => openAudit(from, to), () => openLookup(el.dataset.ip))));
}

// Standalone targeted-accounts list: search by username, see each account's top source IP + top
// firewall, export to CSV. The search is how you find real company accounts among the 100k+ sprayed
// names — the unfiltered view is the worst-sprayed; type part of a real login to surface a person.
$("#accountsAll")?.addEventListener("click", () => openAccountsList());

async function openAccountsList(q = "") {
  $("#modal").hidden = false;
  $("#modal").classList.remove("ipd-mode");
  modalReset();                          // this list is a root view; drilldowns push a Back thunk
  $("#mTitle").textContent = "Targeted accounts";
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  const limit = q ? 500 : 200;
  let rows;
  try { rows = await api("/api/usernames/full?limit=" + limit + (q ? "&q=" + encodeURIComponent(q) : "")); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; return; }

  const csvHref = "/export/usernames.csv?limit=500" + (q ? "&q=" + encodeURIComponent(q) : "");
  const note = q
    ? `${rows.length} account(s) matching “<b>${esc(q)}</b>” — all time.`
    : `Top ${rows.length} most-attacked accounts (by distinct source IPs) — all time. Search a username to find a specific employee.`;
  const toolbar = `<div class="audit-toolbar">
      <input type="text" id="acctQ" class="note-input" placeholder="Search username (e.g. a real employee login)…" value="${esc(q)}" style="min-width:280px" />
      <button id="acctSearch" class="btn btn-primary"><i class="bx bx-search"></i> Search</button>
      ${q ? `<button id="acctClear" class="btn btn-ghost">Clear</button>` : ""}
      <a class="btn" href="${csvHref}" title="Download this list as CSV"><i class="bx bx-download"></i> Export CSV</a>
    </div>
    <p class="muted" style="margin:6px 2px 12px">${note}</p>`;
  const body = rows.length ? `
    <table class="mini-table"><thead><tr>
      <th>Username</th><th>Attempts</th><th>IPs</th><th>FWs</th><th>Countries</th>
      <th>Top source IP</th><th>Top firewall</th><th>Last seen</th></tr></thead>
    <tbody>${rows.map(r => `<tr class="clickable" data-user="${esc(r.username)}" title="Open account drilldown — all source IPs, firewalls, countries, timeline">
      <td><b>${esc(r.username)}</b>${r.spray ? ' <span class="flag">SPRAY</span>' : ""}</td>
      <td class="num">${num(r.attempts)}</td>
      <td class="num">${num(r.distinctIps)}</td>
      <td class="num">${num(r.distinctFirewalls)}</td>
      <td class="num">${num(r.distinctCountries)}</td>
      <td>${esc(r.topIp || "—")}</td>
      <td>${esc(r.topFirewall || "—")}</td>
      <td>${fmt(r.lastSeen)}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted">No accounts${q ? ` matching “${esc(q)}”` : ""}.</p>`;

  $("#mBody").innerHTML = toolbar + body;
  const run = () => openAccountsList(($("#acctQ").value || "").trim());
  $("#acctSearch")?.addEventListener("click", run);
  $("#acctQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  $("#acctClear")?.addEventListener("click", () => openAccountsList());
  // Drill into one account, keeping a Back thunk to this (filtered) list.
  $("#mBody").querySelectorAll("tr[data-user]").forEach(el =>
    el.addEventListener("click", () => modalDrill(() => openAccountsList(q), () => openUsernameDetail(el.dataset.user, true))));
}

// Review: IPs auto-unblocked despite hostile behavior (Analyst+ view; Admin export).
$("#reviewBtn")?.addEventListener("click", async () => {
  $("#modal").hidden = false; $("#modal").classList.remove("ipd-mode");
  $("#mTitle").textContent = "Auto-unblocked attackers — review";
  $("#mBody").innerHTML = `<p class="muted">Loading…</p>`;
  let rows;
  try { rows = await api("/api/review/auto-unblocks"); }
  catch (e) { $("#mBody").innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; return; }
  const exportBtn = state.isAdmin
    ? `<a class="btn" href="/api/review/auto-unblocks/export.csv" title="Download as CSV (Admin only)"><i class="bx bx-download"></i> Export CSV</a>` : "";
  if (!rows.length) {
    $("#mBody").innerHTML = `<div class="actions">${exportBtn}</div><p class="muted">None — no behaviorally-hostile IP was auto-unblocked. <i class="bx bx-check-circle"></i></p>`;
    return;
  }
  $("#mBody").innerHTML = `
    <div class="actions"><span class="muted">${rows.length} IP(s) cleared despite fast-lane / high-risk behavior — all time (ignores the dashboard date filter). Current policy keeps these blocked.</span>${exportBtn}</div>
    <table class="mini-table"><thead><tr><th>IP</th><th>Unblocked</th><th>Burst</th><th>Risk</th><th>Failures</th><th>Days</th><th>VPN</th><th>Status</th></tr></thead>
    <tbody>${rows.map(r => `<tr class="clickable" data-ip="${esc(r.ip)}" title="Open full detail">
      <td><b>${esc(r.ip)}</b></td><td>${fmt(r.unblockedAt)}</td>
      <td>${r.wasFastLane ? `<i class="bx bx-bolt-circle"></i> yes` : "—"}</td>
      <td class="num"><span class="risk ${band(r.riskScore)}">${r.riskScore}</span></td>
      <td class="num">${r.totalFailures}</td><td class="num">${r.distinctDays}</td>
      <td>${esc(r.vpnProtocols || "—")}</td>
      <td><span class="pill ${esc(r.currentStatus)}">${esc(r.currentStatus)}</span></td></tr>`).join("")}</tbody></table>`;
  $("#mBody").querySelectorAll("[data-ip]").forEach(el => el.addEventListener("click", () => openDetail(el.dataset.ip)));
});

function initTopn() {
  const saved = JSON.parse(localStorage.getItem("vps-topn") || "null");
  if (saved) Object.assign(state.topn, saved);
  document.querySelectorAll(".topn").forEach(sel => {
    const key = sel.dataset.topn;
    const v = state.topn[key];
    sel.value = v === "all" ? "all" : String(v);
    sel.addEventListener("change", (e) => {
      const val = e.target.value;
      state.topn[key] = val === "all" ? "all" : parseInt(val, 10);
      localStorage.setItem("vps-topn", JSON.stringify(state.topn));
      rerender(key);
      saveServerPrefs();
    });
  });
}

// Draggable panels (grip = drag handle).
function initPanelDrag() {
  const container = $("#panels");
  const all = [...container.querySelectorAll("section[draggable]")];
  const htmlOrder = all.map(s => s.dataset.panel);          // default order in index.html
  const byId = new Map(all.map(s => [s.dataset.panel, s]));
  // One-time reset: the panel set changed this build, so discard any saved order (local or server) once.
  const RESET_KEY = "vps-layout-reset-2026-07-09";   // bumped: panel set changed (removed map + latest activity)
  const saved = JSON.parse(localStorage.getItem("vps-panel-order-v3") || "null");
  const validSaved = Array.isArray(saved) && saved.length === htmlOrder.length
    && saved.every(id => byId.has(id)) && htmlOrder.every(id => saved.includes(id));
  if (localStorage.getItem(RESET_KEY) !== "1") {
    localStorage.setItem(RESET_KEY, "1");
    // DOM is already in default order; persist it locally + server so the old order isn't re-applied.
    localStorage.setItem("vps-panel-order-v3", JSON.stringify(htmlOrder));
    saveServerPrefs();
  } else if (validSaved) {
    saved.forEach(id => container.appendChild(byId.get(id)));
  }
  let dragging = null;
  container.querySelectorAll("section[draggable]").forEach(sec => {
    sec.addEventListener("dragstart", () => { dragging = sec; sec.classList.add("dragging"); });
    sec.addEventListener("dragend", () => {
      dragging?.classList.remove("dragging");
      container.querySelectorAll("section").forEach(s => s.classList.remove("drop-target"));
      localStorage.setItem("vps-panel-order-v3",
        JSON.stringify([...container.querySelectorAll("section[draggable]")].map(s => s.dataset.panel)));
      dragging = null;
      saveServerPrefs();
    });
    sec.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (!dragging || dragging === sec) return;
      sec.classList.add("drop-target");
      const rect = sec.getBoundingClientRect();
      const after = (e.clientY > rect.top + rect.height / 2) || (e.clientX > rect.left + rect.width / 2);
      container.insertBefore(dragging, after ? sec.nextSibling : sec);
    });
    sec.addEventListener("dragleave", () => sec.classList.remove("drop-target"));
  });
}

// Sidebar clock in UTC to match FortiAnalyzer log timestamps.
function tick() { const ts = $("#ts"); if (ts) ts.textContent = new Date().toISOString().slice(0, 19).replace("T", " ") + " UTC"; tickCountdowns(); }
tick(); setInterval(tick, 1000);
(async () => {
  try {
    await initUser();
    await loadServerPrefs();                 // override localStorage
    applyTheme(localStorage.getItem("vps-theme") || "materialize");
    initTopn();
    initPanelDrag();
    // flatpickr date pickers; falls back to plain text inputs if the CDN is blocked.
    if (window.flatpickr) {
      // enableTime: drill down to the hour/minute, not just the day.
      const fpOpts = { enableTime: true, time_24hr: true, dateFormat: "Y-m-d H:i", allowInput: true, disableMobile: true };
      window.flatpickr("#fromDate", fpOpts);
      window.flatpickr("#toDate", fpOpts);
    }
    await loadAll();
    setLive(true);
  } catch (err) {
    if (err.message !== "unauthorized") {
      console.error(err);
      // still bring up the UI shell if prefs/user partially failed
      applyTheme(localStorage.getItem("vps-theme") || "materialize");
      initTopn(); initPanelDrag();
    }
  }
})();
