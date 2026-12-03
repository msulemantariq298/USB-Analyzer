<#
.SYNOPSIS
    Stop and unregister USB Analyzer Windows Scheduled Tasks while preserving forensic data by default.

.DESCRIPTION
    Stops and unregisters USBAnalyzerMonitor and USBAnalyzerAPI Scheduled Tasks.
    SQLite databases, backups, logs, offline spools, API tokens, and Quarantine Vault
    evidence are PRESERVED unless -PurgeData is explicitly specified and confirmed.
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [switch]$PurgeData,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Administrator elevation is required to stop and unregister elevated Scheduled Tasks."
    exit 1
}

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) {
    (Resolve-Path -LiteralPath $RepoRoot).Path
} else {
    (Resolve-Path -LiteralPath $scriptRepoRoot).Path
}

if ($DataDir) {
    $resolvedDataDir = [System.IO.Path]::GetFullPath($DataDir)
} elseif ($UseLocalAppData) {
    $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
    $resolvedDataDir = [System.IO.Path]::GetFullPath((Join-Path $localApp "USBAnalyzer"))
} else {
    $resolvedDataDir = [System.IO.Path]::GetFullPath((Join-Path $resolvedRepoRoot "data"))
}

foreach ($taskName in @("USBAnalyzerMonitor", "USBAnalyzerAPI")) {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -eq $task) {
        Write-Host "[*] Scheduled Task '$taskName' is not registered."
        continue
    }

    if ($task.State -eq "Running") {
        Write-Host "[*] Stopping Scheduled Task '$taskName'..."
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }

    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "[+] Unregistered Scheduled Task '$taskName'."
}

# Stop any remaining detached processes if a Python venv is present
$pythonCandidates = @()
if ($PythonPath) {
    $pythonCandidates += $PythonPath
}
$pythonCandidates += @(
    (Join-Path $resolvedRepoRoot "code\.venv\Scripts\python.exe"),
    (Join-Path $resolvedRepoRoot "venv\Scripts\python.exe"),
    (Join-Path $resolvedRepoRoot ".venv\Scripts\python.exe")
)
$resolvedPython = $pythonCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
if ($resolvedPython) {
    $env:PYTHONPATH = Join-Path $resolvedRepoRoot "code"
    $env:USB_ANALYZER_DATA_DIR = $resolvedDataDir
    & $resolvedPython -m usb_analyzer.service stop | Out-Host
}

if (-not $PurgeData) {
    Write-Host "[OK] Scheduled Tasks removed. Evidence, database, backups, and Quarantine Vault preserved at:"
    Write-Host "     $resolvedDataDir"
    exit 0
}

# Safety guardrails before purging any forensic data
$rootDrive = [System.IO.Path]::GetPathRoot($resolvedDataDir)
if (-not $resolvedDataDir -or $resolvedDataDir -eq $rootDrive -or $resolvedDataDir -eq $resolvedRepoRoot) {
    Write-Error "Refusing to purge unsafe DataDir path: '$resolvedDataDir'."
    exit 1
}

if (-not (Test-Path -LiteralPath $resolvedDataDir)) {
    Write-Host "[*] DataDir '$resolvedDataDir' does not exist; nothing to purge."
    exit 0
}

if (-not $Force) {
    Write-Warning "This will PERMANENTLY delete SQLite event history, backups, logs, API tokens, and Quarantine Vault files at:"
    Write-Warning "  $resolvedDataDir"
    $reply = Read-Host "Type 'DELETE DATA' to confirm permanent purge"
    if ($reply -ne "DELETE DATA") {
        Write-Host "[ABORTED] Purge cancelled; data at '$resolvedDataDir' was NOT modified."
        exit 1
    }
}

Remove-Item -LiteralPath $resolvedDataDir -Recurse -Force
Write-Host "[OK] Purged USB Analyzer data directory: $resolvedDataDir"
exit 0
