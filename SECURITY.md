# Security Policy

VpnSentinel is a security tool that runs on your network and writes block decisions your firewall enforces,
so we take reports seriously.

## Reporting a vulnerability

Please **do not** open a public issue for a security vulnerability.

- Preferred: open a private [GitHub Security Advisory](https://github.com/securaitllc/vpnsentinel-oss/security/advisories/new) on this repository.
- Or email **security@securait.net** with details and, if possible, a proof of concept.

You'll get an acknowledgement, and we'll work with you on a fix and coordinated disclosure. Credit is given
unless you'd rather stay anonymous.

## Scope

In scope: the VpnSentinel service, its web dashboard, its auth, and the blocklist feed it serves.

Out of scope: your FortiGate/FortiAnalyzer configuration, and third-party services (AbuseIPDB, ip-api) that
you optionally enable.

## Hardening reminders

- Change the generated admin password on first login (the app forces this).
- Put the dashboard behind HTTPS and don't expose it to the public internet.
- Keep API keys in per-deployment config; never commit them.
