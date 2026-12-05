<#
.SYNOPSIS
    Create and verify an online SQLite backup before running schema migrations or upgrades.

.DESCRIPTION
    Uses usb_analyzer.core.database.DatabaseBackupManager (sqlite3.Connection.backup())
    to safely snapshot a live WAL-mode SQLite database, prints PRAGMA integrity_check and
    PRAGMA user_version before and after backup, and optionally runs schema migrations.
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [string]$DatabasePath,
    [string]$BackupDir,
    [switch]$RunMigrations,
    [switch]$AllowMissing
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-PythonExecutable {
    param(
        [string]$ExplicitPath,
        [string]$RootPath
    )
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Specified -PythonPath does not exist: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $candidates = @(
        (Join-Path $RootPath "code\.venv\Scripts\python.exe"),
        (Join-Path $RootPath "venv\Scripts\python.exe"),
        (Join-Path $RootPath ".venv\Scripts\python.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    throw "No virtual environment python.exe found. Checked: $($candidates -join ', ')"
}

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) {
    (Resolve-Path -LiteralPath $RepoRoot).Path
} else {
    (Resolve-Path -LiteralPath $scriptRepoRoot).Path
}

$codeDir = Join-Path $resolvedRepoRoot "code"
if (-not (Test-Path -LiteralPath (Join-Path $codeDir "pyproject.toml") -PathType Leaf)) {
    Write-Error "Invalid repository root '$resolvedRepoRoot': missing code\pyproject.toml."
    exit 1
}

$resolvedPython = Resolve-PythonExecutable -ExplicitPath $PythonPath -RootPath $resolvedRepoRoot

$env:PYTHONPATH = $codeDir
if ($DataDir) {
    $env:USB_ANALYZER_DATA_DIR = [System.IO.Path]::GetFullPath($DataDir)
} elseif ($UseLocalAppData) {
    $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
    $env:USB_ANALYZER_DATA_DIR = [System.IO.Path]::GetFullPath((Join-Path $localApp "USBAnalyzer"))
}
if ($DatabasePath) {
    $env:USB_ANALYZER_DATABASE_PATH = [System.IO.Path]::GetFullPath($DatabasePath)
}

$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$resolvedBackupDir = if ($BackupDir) { [System.IO.Path]::GetFullPath($BackupDir) } else { "" }

$backupScript = @'
import json
import os
import sys
from pathlib import Path

from usb_analyzer.core.config import clear_settings_cache, get_settings
from usb_analyzer.core.database import DatabaseBackupManager, EventStore

clear_settings_cache()
cfg = get_settings()
db_path = cfg.database_path
allow_missing = os.environ.get("USB_ANALYZER_BACKUP_ALLOW_MISSING") == "1"
run_migrations = os.environ.get("USB_ANALYZER_BACKUP_RUN_MIGRATIONS") == "1"
custom_backup_dir = os.environ.get("USB_ANALYZER_BACKUP_DIR", "").strip()
stamp = os.environ.get("USB_ANALYZER_BACKUP_STAMP", "manual")

if not db_path.exists():
    msg = f"Source SQLite database does not exist: {db_path}"
    if allow_missing:
        print(f"[INFO] {msg} (-AllowMissing set; skipping backup).")
        sys.exit(0)
    print(f"[ERROR] {msg}", file=sys.stderr)
    sys.exit(1)

mgr = DatabaseBackupManager(db_path)
pre_check = mgr.verify_database()
print("[PRE-BACKUP] ", json.dumps({
    "path": pre_check["path"],
    "PRAGMA integrity_check": pre_check["integrity"],
    "PRAGMA user_version": pre_check["schema_version"],
    "ok": pre_check["ok"],
}))
if not pre_check["ok"]:
    print(f"[ERROR] Source database failed integrity_check: {pre_check['integrity']}", file=sys.stderr)
    sys.exit(2)

backups_dir = Path(custom_backup_dir) if custom_backup_dir else (cfg.data_dir / "backups")
dest = backups_dir / f"usb_analyzer_pre_upgrade_{stamp}.db"
created = mgr.create_backup(dest)
post_backup_check = mgr.verify_database(created)
print("[BACKUP-OK]  ", json.dumps({
    "backup_path": str(created),
    "size_bytes": created.stat().st_size,
    "PRAGMA integrity_check": post_backup_check["integrity"],
    "PRAGMA user_version": post_backup_check["schema_version"],
    "ok": post_backup_check["ok"],
}))
if not post_backup_check["ok"]:
    print(f"[ERROR] Created backup failed integrity_check: {post_backup_check['integrity']}", file=sys.stderr)
    sys.exit(3)

if run_migrations:
    store = EventStore(db_path)
    ok, integrity = store.integrity_check()
    version = store.get_schema_version()
    chain = store.verify_chain()
    print("[MIGRATED]   ", json.dumps({
        "path": str(db_path),
        "PRAGMA integrity_check": integrity,
        "PRAGMA user_version": version,
        "hash_chain_valid": chain["valid"],
        "checked_events": chain["checked_count"],
        "ok": ok and chain["valid"],
    }))
    if not ok:
        print(f"[ERROR] Post-migration integrity_check failed: {integrity}", file=sys.stderr)
        sys.exit(4)
'@

$env:USB_ANALYZER_BACKUP_ALLOW_MISSING = if ($AllowMissing) { "1" } else { "0" }
$env:USB_ANALYZER_BACKUP_RUN_MIGRATIONS = if ($RunMigrations) { "1" } else { "0" }
$env:USB_ANALYZER_BACKUP_DIR = $resolvedBackupDir
$env:USB_ANALYZER_BACKUP_STAMP = $timestamp

$backupScript | & $resolvedPython -
$exitCode = $LASTEXITCODE

Remove-Item Env:USB_ANALYZER_BACKUP_ALLOW_MISSING -ErrorAction SilentlyContinue
Remove-Item Env:USB_ANALYZER_BACKUP_RUN_MIGRATIONS -ErrorAction SilentlyContinue
Remove-Item Env:USB_ANALYZER_BACKUP_DIR -ErrorAction SilentlyContinue
Remove-Item Env:USB_ANALYZER_BACKUP_STAMP -ErrorAction SilentlyContinue

if ($exitCode -ne 0) {
    Write-Error "Upgrade backup script failed with exit code $exitCode."
    exit $exitCode
}

exit 0
