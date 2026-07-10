# Deploy runbook — quick steps

Simple version. Full detail + safety reasoning is in `DEPLOY.md`.

## Which files do I replace?

**All of them — except `App_Data`.** You do NOT hand-pick changed files.

- `dotnet publish` builds **one folder** that contains the whole app (the `.dll`s + `wwwroot`).
  That folder **is** what goes on the server.
- That published folder **does not contain `App_Data`** (your DB, keys, feed). So your live data
  can't be overwritten.
- The deploy script copies the published folder over the server's app folder and **skips `App_Data`**
  (`robocopy /MIR /XD App_Data`). Result: 100% of the code is refreshed, your data is untouched.

So: every release = replace the entire app folder, keep `App_Data`. Don't think in terms of
individual files.

---

## A) On your dev machine — build the release

```powershell
git tag v4.7.0
git push --tags                 # if you use a remote; optional
dotnet publish -c Release -r win-x64 --self-contained true -o publish
```

- `git tag` sets the version (shows in the footer + `/api/version`). Bump the number each release.
- `publish\` now holds the full app. Copy that folder to the server at `C:\VpnSentinel\publish\`
  (RDP copy / file share / whatever you use).

---

## B) On the production server — deploy

1. Open **PowerShell as Administrator**.
2. Run:
   ```powershell
   cd C:\VpnSentinel
   .\deploy.ps1
   ```
   It does, in order: **backup the DB** (online, safe while ingesting) → save the current build for
   rollback → **stop the service** → copy the new files (skipping `App_Data`) → **start the service**
   → print the running version.
3. Confirm you see: `✅ Service up — version 4.7.0`.

First time only: edit the `param()` block at the top of `deploy.ps1` to match your server
(service name, `C:\VpnSentinel\...` paths, the `:8081` health URL).

---

## C) Verify (1 minute)

- Browser → the dashboard. Footer shows the new version.
- Settings → Data, harvest health is green within a couple of minutes (it auto-catches-up the
  pause during restart; events dedupe).

---

## D) If something's wrong — roll back

```powershell
.\deploy.ps1 -Rollback
```

Puts the previous build back and restarts. Your DB is unchanged (the new version only **added**
columns; the old code ignores them).

---

## Notes

- Downtime is a few seconds (stop → copy → start). The FortiGate feed file stays on disk, so the
  firewall keeps blocking during the restart.
- You never run database migrations. New columns/indexes apply themselves on startup.
- Keep the DB backups in `App_Data\backup-*.db` — prune old ones occasionally.
