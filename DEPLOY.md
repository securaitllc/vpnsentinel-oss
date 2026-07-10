# Deploying to production

Fast, repeatable, non-destructive. The app is a **Windows service** with a **SQLite** DB at
`App_Data\sentinel.db`. The golden rule: **deploy code, never touch `App_Data\`.**

## Why this is safe

- **Schema migrates itself, additively.** On startup `EnsureCreated` + `DbSchemaGuard` add any
  missing columns/indexes (and the FTS tables) in place — they never drop or rewrite data. New
  features' columns just appear. No migration step to run, nothing to break.
- **`App_Data\` is the only state** (DB + WAL, DataProtection `keys\`, generated `feed\`). It's left
  untouched by every deploy, so the live data and the FortiGate feed file survive.
- **Restart is seconds.** While stopped: the harvester pauses and auto-catches-up on the next tick
  (events dedupe), and FortiGate keeps polling the last-written `feed\blocklist.txt` on disk.
- **Forward/backward compatible.** Old code ignores the extra columns new code added, so a rollback
  to the previous build works against the same DB.

> No blue-green / side-by-side: two instances on one SQLite file would run duplicate harvest/block/
> enrich workers and contend on writes. Use the single-instance stop→swap→start below.

## One-time prod layout

```
C:\VpnSentinel\app\            <- service runs from here (replaced each deploy; App_Data lives inside)
C:\VpnSentinel\app\App_Data\   <- DB, keys, feed  (NEVER overwritten)
C:\VpnSentinel\publish\        <- drop the new build here before deploying
C:\VpnSentinel\rollback\       <- previous build kept here for instant rollback
```

## 1. Build (dev box)

```powershell
git tag v4.7.0            # MinVer stamps this as the version (do this per release)
dotnet publish -c Release -r win-x64 --self-contained true -o publish
```
Self-contained = no .NET runtime needed on the server. Copy `publish\` to `C:\VpnSentinel\publish\`
on the server (share / RDP / scp — your call).

## 2. Deploy (server)

```powershell
.\deploy.ps1            # see scripts\deploy.ps1 — backs up DB, stops, swaps (excludes App_Data), starts, verifies
```

## 3. Rollback (if the new build misbehaves)

```powershell
.\deploy.ps1 -Rollback  # swaps the kept previous build back; DB is unchanged
```

## Checklist per release

- [ ] `git tag vX.Y.Z` then `dotnet publish` (version shows in the footer + `/api/version`)
- [ ] DB backed up (deploy.ps1 does this automatically, online — safe during ingest)
- [ ] `/api/version` shows the new version after start
- [ ] Audit log / harvest health green within a couple minutes
