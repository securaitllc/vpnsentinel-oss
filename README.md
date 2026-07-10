<div align="center">

# VpnSentinel

**Real-time VPN login threat monitoring and automatic IP blocking for FortiGate perimeters.**

[![Runtime](https://img.shields.io/badge/.NET-10-512BD4)](#requirements)
[![License](https://img.shields.io/badge/license-Apache%202.0-green)](LICENSE)

_Open-source edition — self-hosted, offline, no accounts, no phone-home._

</div>

---

## What it does

VpnSentinel watches your SSL-VPN and firewall authentication stream, identifies the IPs hammering your perimeter, and **blocks them automatically** — then hands your FortiGate a live blocklist to enforce. It turns a noisy, ignored log into a self-defending edge.

It runs as a background service with an embedded web dashboard. No agents on endpoints, no cloud dependency, no license server — the detection and blocking happen entirely on your box, on your network. The only outbound calls it ever makes are the optional, free IP-reputation and geo lookups you turn on yourself.

## Highlights

- **Automatic auto-block** — offending IPs are blocked the moment they cross your thresholds, on failure **count**, sustained **persistence**, burst **fast-lane**, or spray across multiple firewalls. Thresholds are yours to set.
- **Firewall-native feeds** — serves IP and FQDN block/allow lists over HTTPS that FortiGate pulls directly. Your perimeter enforces; VpnSentinel decides.
- **Free enrichment, optional** — country / ASN / ISP from [ip-api](https://ip-api.com) (keyless), plus IP-reputation scoring from [AbuseIPDB](https://www.abuseipdb.com) if you drop in a free API key. Nothing paid, nothing required.
- **Live dashboard** — attack counts, per-country / per-ASN / per-ISP breakdowns, username analytics, and a searchable activity timeline.
- **Ingest that fits your stack** — FortiGate / FortiAnalyzer login events, direct syslog, and bulk import. RFC5424 syslog forwarding out to your SIEM (Rapid7 and compatible).
- **Tamper-evident audit** — every administrative action is recorded in a hash-chained, encrypted-at-rest audit archive.
- **Local auth** — a local username/password admin login. No SSO, no external identity provider.

## How it works

```
FortiGate / FortiAnalyzer             VpnSentinel                        FortiGate
  auth + VPN login events  ──▶   ingest ─▶ score ─▶ auto-block engine  ──▶  pulls blocklist
                                              │                               over HTTPS
                                              ▼
                                   embedded web dashboard  ◀── you
```

1. **Ingest** — login attempts and firewall events stream in.
2. **Score** — each source IP accrues failures; the risk scorer weighs volume, persistence, spread, and (if enabled) AbuseIPDB reputation.
3. **Decide** — the block engine fires when an IP crosses any lane: raw failure count, multi-day persistence, short-window burst, or multi-firewall spray.
4. **Enforce** — the blocked IP lands in the feed your FortiGate polls, and the door closes.
5. **Review** — clean IPs can be auto-reviewed and released; deliberate blocks stay put.

## Requirements

- **.NET 10** SDK/runtime. Cross-platform — runs on Windows (as a service) or Linux (e.g. under systemd).
- A **FortiGate** (and optionally FortiAnalyzer) as the event source and blocklist consumer.
- No account, no license key, no internet dependency for the core loop.

## Quick start (development)

```bash
git clone <your-fork-url> vpnsentinel && cd vpnsentinel
./scripts/run-dev.sh            # http://localhost:8080  (+ your Tailscale IP if tailscaled is up)
# or, to also expose a self-signed HTTPS listener for feed testing:
./scripts/run-dev-https.sh      # + https://localhost:8443
```

The SQLite database is created automatically on first run under `App_Data/` (gitignored). Default admin login comes from `appsettings.json` → `Sentinel:Auth` — **change it before exposing the dashboard.**

For a Windows-service deployment, see `scripts/deploy.ps1`.

## Configuration

Everything is driven from `appsettings.json`. Common knobs:

| Area | Keys |
|------|------|
| **Auto-block thresholds** | failure count, distinct-day persistence, evaluation window, block duration, burst window |
| **Ingest** | FortiGate / FortiAnalyzer source, syslog listener |
| **Feeds** | IP and FQDN block/allow list endpoints |
| **Enrichment** | AbuseIPDB (optional free API key), ip-api geo (keyless) |
| **Auth** | default admin username/password, session length |
| **Hardening** | HTTPS listener, certificate, audit retention |

> Secrets (mail passwords, API keys) are encrypted at rest and never shipped in the binary. Set them per deployment — **never commit real credentials.** `appsettings.Development.json`, `appsettings.Production.json`, `App_Data/`, and `*.pfx` are gitignored.

## Security posture

- **Runs entirely on your network** — no license server, no telemetry, no auto-update phone-home.
- **HTTPS-capable** — bind a TLS listener for the dashboard and the FortiGate-facing feed.
- **Tamper-evident audit** — administrative actions are hash-chained and encrypted at rest.
- Found a vulnerability? Please open a GitHub issue (or a private security advisory on the repo).

## License

Released under the **Apache License 2.0** — see [LICENSE](LICENSE).
