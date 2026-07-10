# Contributing to VpnSentinel

Thanks for taking a look. This is the open-source edition of VpnSentinel — a self-hosted, offline
FortiGate SSL-VPN threat monitor. Contributions that keep it simple, self-contained, and offline are
very welcome.

## Ways to help

- **Report a bug** — open an issue with your FortiOS / FortiAnalyzer version, what you expected, and what
  happened. Log excerpts (with IPs/usernames redacted) help a lot.
- **Suggest a feature** — open an issue describing the problem first, not just the solution.
- **Send a PR** — small, focused PRs are easiest to review.

## Ground rules

- **Stay offline-first.** The core loop must never require a cloud service or phone home. Optional, free
  enrichment (AbuseIPDB, ip-api) is the only outbound traffic, and it's opt-in.
- **No secrets in the tree.** API keys, certificates, and real hostnames stay out of commits. `App_Data/`,
  `*.pfx`, and `appsettings.{Development,Production}.json` are gitignored — keep it that way.
- **Match the existing style.** It's a standard ASP.NET Core (.NET 10) app with a plain HTML/JS dashboard;
  no framework churn, please.

## Building

```bash
git clone https://github.com/securaitllc/vpnsentinel-oss.git && cd vpnsentinel-oss
dotnet build
./scripts/run-dev.sh          # http://localhost:8080
```

There's a small check suite under `tests/`:

```bash
dotnet run --project tests/ReviewPolicyChecks
```

## Pull requests

1. Fork, branch from `main`.
2. Keep the build green (`dotnet build`) and the checks passing.
3. Describe the change and why. Link the issue it closes.

By contributing you agree your work is licensed under the project's [Apache 2.0](LICENSE) license.
