<#
.SYNOPSIS
    Stop and unregister USB Analyzer Windows Scheduled Tasks while preserving forensic data by default.

.DESCRIPTION
    1. Stops USBAnalyzerMonitor and USBAnalyzerAPI, then terminates any remaining USB Analyzer
       process (Scheduled-Task wrappers, launcher-started API/monitor).
    2. Unregisters both Scheduled Tasks and removes the launcher layout file.
    3. SQLite databases, backups, logs, offline spools, API tokens, and Quarantine Vault evidence
       are PRESERVED unless -PurgeData is explicitly specified AND confirmed (typed confirmation, or
       -Force for the installer's explicit "delete my data" choice).  The purge target is validated:
       drive roots, profile/system folders, the application directory, and folders that do not
       look like a USB Analyzer data directory are refused.

    -UseLocalAppData resolves the *interactive* user's %LOCALAPPDATA%\USBAnalyzer (not the
    elevated administrator's) - see install_service.ps1 for the UAC account-mismatch notes.
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [string]$TaskUser,
    [switch]$PurgeData,
    [switch]$Force,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) { (Resolve-Path -LiteralPath $RepoRoot).Path } else { (Resolve-Path -LiteralPath $scriptRepoRoot).Path }
$layout = Get-UALayout -AppDir $resolvedRepoRoot

$registered = @(Get-UATaskNames | Where-Object { $null -ne (Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue) })
$isAdmin = Test-UAIsAdministrator
if ($registered.Count -gt 0 -and -not $isAdmin) {
    Write-Error "Administrator elevation is required to stop and unregister the Scheduled Tasks: $($registered -join ', ')."
    exit 1
}

# Data dir resolution mirrors install_service.ps1 (explicit layout file wins for -UseLocalAppData).
$target = $null
try {
    $target = Resolve-UATargetUser -TaskUser $TaskUser -LogPath $LogPath
} catch {
    Write-UALog -LogPath $LogPath -Message "[WARN] $_"
}
$resolvedDataDir = Resolve-UADataDir -AppDir $layout.AppDir -DataDir $DataDir -UseLocalAppData:$UseLocalAppData -Target $target
if (-not $DataDir -and (Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf)) {
    foreach ($line in Get-Content -LiteralPath $layout.LayoutFile) {
        if ($line -match '^set "USB_ANALYZER_LAYOUT_DATA_DIR=(.+)"$') {
            $resolvedDataDir = [System.IO.Path]::GetFullPath(($Matches[1] -replace '%%', '%'))
        }
    }
}

# 1. Stop tasks + processes (never leaves a writer running against the DB).
try {
    Stop-UARuntime -AppDir $layout.AppDir -LogPath $LogPath | Out-Null
} catch {
    Write-UALog -LogPath $LogPath -Message "[WARN] $_"
}

# 2. Unregister tasks.
foreach ($taskName in $registered) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-UALog -LogPath $LogPath -Message "[+] Unregistered Scheduled Task '$taskName'."
}
if ($registered.Count -eq 0) {
    Write-UALog -LogPath $LogPath -Message "[*] No USB Analyzer Scheduled Tasks are registered."
}
if (Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf) {
    Remove-Item -LiteralPath $layout.LayoutFile -Force
}

if (-not $PurgeData) {
    Write-UALog -LogPath $LogPath -Message "[OK] Scheduled Tasks removed. Evidence, database, backups, logs, and Quarantine Vault preserved at:"
    Write-UALog -LogPath $LogPath -Message "     $resolvedDataDir"
    exit 0
}

# 3. Explicit, validated purge.
$unsafe = Test-UASafePurgePath -Path $resolvedDataDir -AppDir $layout.AppDir
if ($unsafe) {
    Write-Error "Refusing to purge '$resolvedDataDir': $unsafe."
    exit 1
}
if (-not (Test-Path -LiteralPath $resolvedDataDir)) {
    Write-UALog -LogPath $LogPath -Message "[*] DataDir '$resolvedDataDir' does not exist; nothing to purge."
    exit 0
}
if (-not $Force) {
    Write-Warning "This will PERMANENTLY delete SQLite event history, backups, logs, API tokens, and Quarantine Vault files at:"
    Write-Warning "  $resolvedDataDir"
    $reply = Read-Host "Type 'DELETE DATA' to confirm permanent purge"
    if ($reply -ne "DELETE DATA") {
        Write-UALog -LogPath $LogPath -Message "[ABORTED] Purge cancelled; data at '$resolvedDataDir' was NOT modified."
        exit 1
    }
}

Remove-Item -LiteralPath $resolvedDataDir -Recurse -Force
Write-UALog -LogPath $LogPath -Message "[OK] Purged USB Analyzer data directory: $resolvedDataDir"
exit 0
