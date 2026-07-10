#requires -RunAsAdministrator
<#
  VPN Sentinel — production deploy / rollback.
  Stops the service, swaps the app folder (NEVER App_Data), starts, verifies /api/version.
  Schema migrates itself on startup (DbSchemaGuard), so there is no migration step.

  Edit the defaults below for your server, then:
    .\deploy.ps1            # deploy C:\VpnSentinel\publish -> app
    .\deploy.ps1 -Rollback  # restore the previous build
#>
param(
  [string]$Service   = "VpnSentinel",
  [string]$AppDir    = "C:\VpnSentinel\app",
  [string]$Publish   = "C:\VpnSentinel\publish",
  [string]$Rollbacks = "C:\VpnSentinel\rollback",
  [string]$HealthUrl = "http://localhost:8081/api/version",
  [switch]$Rollback
)
$ErrorActionPreference = "Stop"
$stamp   = Get-Date -Format "yyyyMMdd-HHmmss"
$dataDir = Join-Path $AppDir "App_Data"
$dbFile  = Join-Path $dataDir "sentinel.db"

function Backup-Db {
  if (-not (Test-Path $dbFile)) { Write-Host "No DB yet — skipping backup."; return }
  $dest = Join-Path $dataDir "backup-$stamp.db"
  # Online backup via the SQLite backup API — safe while the service is writing (WAL).
  # Requires sqlite3.exe on PATH; falls back to a stop-time file copy if absent.
  if (Get-Command sqlite3 -ErrorAction SilentlyContinue) {
    & sqlite3 $dbFile ".backup '$dest'"
    Write-Host "DB backed up -> $dest"
  } else {
    Write-Warning "sqlite3 not found; DB will be copied after the service stops."
    $script:CopyDbAfterStop = $dest
  }
}

if ($Rollback) {
  $prev = Get-ChildItem $Rollbacks -Directory | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $prev) { throw "No rollback build found in $Rollbacks." }
  Write-Host "Rolling back to $($prev.FullName)"
  Backup-Db
  Stop-Service $Service
  if ($script:CopyDbAfterStop) { Copy-Item $dbFile $script:CopyDbAfterStop -Force }
  robocopy $prev.FullName $AppDir /MIR /XD App_Data /NFL /NDL /NJH /NJS /NP | Out-Null
  Start-Service $Service
}
else {
  if (-not (Test-Path (Join-Path $Publish "VpnSentinel.dll"))) { throw "No build in $Publish (run dotnet publish first)." }
  Backup-Db
  # Keep the current build for instant rollback (excluding App_Data — data isn't part of a build).
  if (Test-Path $AppDir) {
    $keep = Join-Path $Rollbacks "app-$stamp"
    New-Item -ItemType Directory -Force -Path $keep | Out-Null
    robocopy $AppDir $keep /MIR /XD App_Data /NFL /NDL /NJH /NJS /NP | Out-Null
    Write-Host "Previous build saved -> $keep"
  }
  Stop-Service $Service
  if ($script:CopyDbAfterStop) { Copy-Item $dbFile $script:CopyDbAfterStop -Force }
  # /MIR mirrors the new build; /XD App_Data keeps the live DB/keys/feed completely out of it.
  robocopy $Publish $AppDir /MIR /XD App_Data /NFL /NDL /NJH /NJS /NP | Out-Null
  Start-Service $Service
}

# Verify the service answered with the expected version.
Start-Sleep -Seconds 8
try {
  $v = (Invoke-RestMethod -Uri $HealthUrl -TimeoutSec 10).version
  Write-Host "✅ Service up — version $v" -ForegroundColor Green
} catch {
  Write-Warning "Service did not answer $HealthUrl yet. Check: Get-Service $Service ; Get-EventLog Application -Newest 20"
}
