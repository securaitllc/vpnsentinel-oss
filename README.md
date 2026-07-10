<div align="center">

# 🛡️ VpnSentinel

### Your FortiGate SSL-VPN is getting brute-forced right now. VpnSentinel bans the IPs before you wake up.

A self-hosted, **fully offline** threat monitor for FortiGate perimeters. It watches your SSL-VPN
authentication stream, scores the IPs hammering your edge, **auto-blocks the bad ones**, and hands your
FortiGate a live blocklist to enforce — turning a noisy, ignored log into a self-defending firewall.

[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)](#requirements)
[![License](https://img.shields.io/badge/license-Apache%202.0-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-informational)](#requirements)
![Offline](https://img.shields.io/badge/cloud-none%20·%20no%20phone--home-success)
![Self-hosted](https://img.shields.io/badge/self--hosted-yes-blue)

_No cloud. No license server. No telemetry. It runs on your box, on your network — and only ever makes the
optional, free IP-reputation lookups you turn on yourself._

</div>

---

## Screenshots

> _The dashboard catching a live credential-stuffing burst — attackers scored and auto-blocked, feed updated._

![VpnSentinel dashboard](docs/screenshots/dashboard.svg)

<p align="center"><sub>Offender table · per-country / ASN / ISP breakdowns · block policy you control</sub></p>

<!-- The image above is a placeholder wireframe. Drop a real capture at docs/screenshots/dashboard.png
     and change the src above to dashboard.png — see docs/screenshots/README.md. -->

---

## Who it's for

A small NOC or IT team running **1–100 FortiGates** with no dedicated SOC. Your SSL-VPN is internet-facing,
brute-force is constant, and nobody has time to sit in FortiAnalyzer at 2 a.m. VpnSentinel is the piece that
watches the auth stream for you and slams the door on the offenders — no SIEM, no SOAR, no headcount required.

## What it does

- **🚫 Automatic auto-block** — an offending IP is blocked the moment it crosses your thresholds: raw failure
  **count**, sustained multi-day **persistence**, short-window **burst** (fast-lane), or **spray** across
  multiple firewalls. Every threshold is yours to set.
- **🔁 Firewall-native feed** — serves a plain-text IP block/allow list over HTTP(S) that a FortiGate
  **external threat-feed connector pulls directly**. Your perimeter enforces; VpnSentinel decides.
- **🌍 Free enrichment, optional** — country / ASN / ISP via [ip-api](https://ip-api.com) (keyless), plus
  IP-reputation scoring from [AbuseIPDB](https://www.abuseipdb.com) if you drop in a free API key. Nothing
  paid, nothing required.
- **📊 Live dashboard** — attack counts, per-country / per-ASN / per-ISP breakdowns, username analytics, and a
  searchable offender view. Local username/password login — no SSO, no external identity provider.
- **📥 Ingest that fits your stack** — FortiGate / FortiAnalyzer login events, direct syslog, and bulk import.
- **🕵️ Probe detection** — optional SSL-VPN port-scan / probe ingestion and auto-block.
- **📝 Audit log** — every administrative action is recorded and reviewable.

## How it works

```
FortiGate / FortiAnalyzer             VpnSentinel                        FortiGate
  auth + VPN login events  ──▶   ingest ─▶ score ─▶ auto-block engine  ──▶  pulls blocklist
                                              │                               over HTTP(S)
                                              ▼
                                   embedded web dashboard  ◀── you
```

1. **Ingest** — failed logins and firewall events stream in.
2. **Score** — each source IP accrues failures; the risk scorer weighs volume, persistence, spread, and (if
   enabled) AbuseIPDB reputation.
3. **Decide** — the block engine fires when an IP crosses any lane: count, persistence, burst, or spray.
4. **Enforce** — the blocked IP lands in the feed your FortiGate polls, and the door closes.
5. **Review** — clean IPs can be auto-reviewed and released; deliberate blocks stay put.

## Quick start

```bash
git clone https://github.com/securaitllc/vpnsentinel-oss.git && cd vpnsentinel-oss
./scripts/run-dev.sh            # http://localhost:8080  (+ your Tailscale IP if tailscaled is up)
# or, to also expose a self-signed HTTPS listener for feed testing:
./scripts/run-dev-https.sh      # + https://localhost:8443
```

On first run it creates a SQLite database under `App_Data/` (gitignored) and **generates a one-time admin
password** (printed once in the log) — sign in and change it. There is no hard-coded default password.

For a Windows-service deployment, see [`scripts/deploy.ps1`](scripts/deploy.ps1).

## Requirements

- **.NET 10** SDK/runtime. Cross-platform — Windows (as a service) or Linux (e.g. under systemd).
- A **FortiGate** (and optionally FortiAnalyzer) as the event source and blocklist consumer.
- No account, no license key, no internet dependency for the core loop.

## Configuration

Everything is driven from `appsettings.json`:

| Area | What you set |
|------|--------------|
| **Auto-block thresholds** | failure count, distinct-day persistence, evaluation window, block duration, burst window/count, multi-firewall spread |
| **Ingest** | FortiGate / FortiAnalyzer source, syslog listener, probe ingestion |
| **Feed** | IP block/allow list output path the FortiGate connector pulls |
| **Enrichment** | AbuseIPDB (optional free API key), ip-api geo (keyless) |
| **Auth** | admin account, session length |
| **Hardening** | HTTPS listener + certificate, data retention |

> API keys are encrypted at rest and never shipped in the binary. `appsettings.Development.json`,
> `appsettings.Production.json`, `App_Data/`, and `*.pfx` are gitignored — **never commit real credentials.**

## Security posture

- **Runs entirely on your network** — no license server, no telemetry, no auto-update phone-home. The only
  outbound calls are the optional, free reputation/geo lookups you explicitly enable.
- **No default password** — a strong one is generated on first run and a change is forced on first login.
- **HTTPS-capable** — bind a TLS listener for the dashboard and the FortiGate-facing feed.
- **Fail-closed blocking** — offenders stay blocked until deliberately cleared or auto-reviewed as clean.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Contributing

Issues and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). If VpnSentinel saved you a bad morning,
a ⭐ helps other FortiGate admins find it.

## License

[Apache License 2.0](LICENSE) — use it, fork it, ship it. A commercial edition with multi-site management and
priority support is available separately from [SecuraIT](https://securait.net).
