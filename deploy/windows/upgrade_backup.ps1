<#
.SYNOPSIS
    Create and verify a consistent SQLite backup before running schema migrations or upgrades.

.DESCRIPTION
    Order of operations (safe upgrade):
      1. (-StopServices) stop the Scheduled Tasks and all USB Analyzer processes - no writers.
      2. WAL checkpoint + sqlite3 backup API into <DataDir>\backups\usb_analyzer_pre_upgrade_<UTC>.db,
         then PRAGMA integrity_check / user_version on the copy (deploy\common\deploy_helpers.py,
         stdlib only, independent of the application version being replaced).
      3. (-RunMigrations) open the live database with the installed code so schema migrations run,
         and verify integrity + the event hash chain.

    -UseLocalAppData resolves the interactive user's %LOCALAPPDATA%\USBAnalyzer, not the elevated
    administrator's profile (UAC account mismatch).
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [string]$TaskUser,
    [string]$DatabasePath,
    [string]$BackupDir,
    [switch]$RunMigrations,
    [switch]$AllowMissing,
    [switch]$StopServices,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) { (Resolve-Path -LiteralPath $RepoRoot).Path } else { (Resolve-Path -LiteralPath $scriptRepoRoot).Path }
$layout = Get-UALayout -AppDir $resolvedRepoRoot
if (-not (Test-Path -LiteralPath $layout.Pyproject -PathType Leaf)) {
    Write-Error "Invalid repository root '$resolvedRepoRoot': missing code\pyproject.toml."
    exit 1
}

$candidates = @()
if ($PythonPath) { $candidates += $PythonPath }
$candidates += @($layout.VenvPython, (Join-Path $layout.AppDir "venv\Scripts\python.exe"), (Join-Path $layout.AppDir ".venv\Scripts\python.exe"))
$resolvedPython = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
if (-not $resolvedPython) {
    Write-Error "No virtual environment python.exe found. Checked: $($candidates -join ', ')"
    exit 1
}

$target = $null
if ($UseLocalAppData -and -not $DataDir) {
    $target = Resolve-UATargetUser -TaskUser $TaskUser -LogPath $LogPath
}
$resolvedDataDir = if ($DataDir -or $UseLocalAppData) {
    Resolve-UADataDir -AppDir $layout.AppDir -DataDir $DataDir -UseLocalAppData:$UseLocalAppData -Target $target
} else {
    # Same resolution the application uses (USB_ANALYZER_DATA_DIR, .env files, defaults).
    $env:PYTHONPATH = $layout.CodeDir
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $resolvedFromApp = & $resolvedPython -c "from usb_analyzer.core.config import get_settings; print(get_settings().data_dir)" 2>$null
    $ErrorActionPreference = $previous
    if ($LASTEXITCODE -ne 0 -or -not $resolvedFromApp) { throw "Could not resolve the data directory from application settings." }
    ([string]($resolvedFromApp | Select-Object -Last 1)).Trim()
}
$paths = Get-UADataPaths -DataDir $resolvedDataDir
$dbPath = if ($DatabasePath) { [System.IO.Path]::GetFullPath($DatabasePath) } else { $paths.DatabasePath }
$resolvedBackupDir = if ($BackupDir) { [System.IO.Path]::GetFullPath($BackupDir) } else { $paths.BackupsDir }

if ($StopServices) {
    if (-not (Test-UAIsAdministrator)) {
        Write-Error "-StopServices requires an elevated prompt (Scheduled Tasks run elevated)."
        exit 1
    }
    Stop-UARuntime -AppDir $layout.AppDir -LogPath $LogPath | Out-Null
}

$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$dest = Join-Path $resolvedBackupDir "usb_analyzer_pre_upgrade_$timestamp.db"
$backupArgs = @("backup-db", "--db", $dbPath, "--dest", $dest)
if ($AllowMissing) { $backupArgs += "--allow-missing" }
$backup = Invoke-UAHelper -Python $resolvedPython -Helper $layout.Helper -Arguments $backupArgs
Write-UALog -LogPath $LogPath -Message "[BACKUP] $($backup.Raw)"
if ($backup.ExitCode -ne 0) {
    Write-Error "Pre-upgrade backup failed (exit $($backup.ExitCode)); nothing was migrated."
    exit $backup.ExitCode
}
if ($target -and -not $target.IsCurrent) {
    Grant-UATargetUserAccess -Path $resolvedBackupDir -Target $target -LogPath $LogPath
}

if ($RunMigrations -and (Test-Path -LiteralPath $dbPath -PathType Leaf)) {
    Set-UAProcessEnvironment -Paths $paths -CodeDir $layout.CodeDir
    $env:USB_ANALYZER_DATABASE_PATH = $dbPath
    $migrateScript = @'
import json
import sys

from usb_analyzer.core.config import clear_settings_cache, get_settings
from usb_analyzer.core.database import EventStore

clear_settings_cache()
cfg = get_settings()
store = EventStore(cfg.database_path)
ok, integrity = store.integrity_check()
version = store.get_schema_version()
chain = store.verify_chain()
print("[MIGRATED]   ", json.dumps({
    "path": str(cfg.database_path),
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
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $output = $migrateScript | & $resolvedPython - 2>&1 | ForEach-Object { "$_" }
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $previous
    foreach ($line in @($output)) { Write-UALog -LogPath $LogPath -Message $line }
    if ($exitCode -ne 0) {
        Write-Error "Migration verification failed (exit $exitCode). Restore with: python deploy\common\deploy_helpers.py restore-db --db `"$dbPath`" --backup `"$dest`""
        exit $exitCode
    }
    if ($target -and -not $target.IsCurrent) {
        Grant-UATargetUserAccess -Path $paths.DataDir -Target $target -LogPath $LogPath
    }
}

exit 0
