# Screenshots

The README currently shows a placeholder wireframe (`dashboard.svg`). Replace it with real captures for the
strongest first impression — a populated dashboard catching live attacks is the whole pitch.

## What to capture

1. **`dashboard.png`** — the main dashboard with the KPI cards populated and the offender table showing
   blocked IPs. This is the hero image.
2. *(optional)* **`offender-detail.png`** — an offender's detail popup (geo, ASN, AbuseIPDB reputation).
3. *(optional)* **`settings.png`** — the Settings modal (FortiAnalyzer / feed / block policy).

## How to get populated data

Run the app with the demo seeder on (dev only — never in production):

```bash
Sentinel__Dev__Enabled=true Sentinel__Dev__AutoSeed=true ./scripts/run-dev.sh
```

It fills the database with synthetic offenders so the dashboard looks real. Sign in, open the dashboard, and
capture at ~1280×720 or wider (retina/2× looks crisp on GitHub).

## Wiring it into the README

Save the capture here as `dashboard.png`, then in the top-level `README.md` change:

```
![VpnSentinel dashboard](docs/screenshots/dashboard.svg)
```
to
```
![VpnSentinel dashboard](docs/screenshots/dashboard.png)
```

Commit and push. GitHub will render the real screenshot in the README and in the repo's social preview.
