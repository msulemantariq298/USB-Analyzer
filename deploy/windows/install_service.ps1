<#
.SYNOPSIS
    Install USB Analyzer background API and Windows device monitor as Windows Scheduled Tasks.

.DESCRIPTION
    Registers two Windows Scheduled Tasks:
      - USBAnalyzerAPI     : Runs FastAPI / Uvicorn (usb_analyzer.api.main:app)
      - USBAnalyzerMonitor : Runs Windows WMI + Raw Input + YARA-X monitor (usb_analyzer.device_monitor.windows)

    Note on Windows Session 0 / HID Raw Input:
      By default, tasks are registered for the current interactive user with Highest privileges
      (AtLogOn, LogonType Interactive) so Windows Raw Input (WM_INPUT) can observe desktop
      keyboard timing while pnputil.exe retains Administrator rights for USB port isolation.
      Pass -RunAsSystem to register under NT AUTHORITY\SYSTEM at boot (AtStartup); note that
      Session 0 isolation prevents WM_INPUT desktop HID capture under SYSTEM.
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [string]$ApiHost = "127.0.0.1",
    [int]$ApiPort = 8000,
    [ValidateSet("enforce", "balanced", "audit_only")]
    [string]$PolicyMode = "balanced",
    [switch]$RunAsSystem,
    [switch]$NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

function ConvertTo-PsSingleQuoted {
    param([string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Administrator elevation is required to register elevated USB Analyzer Scheduled Tasks. Re-run PowerShell as Administrator."
    exit 1
}

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) {
    (Resolve-Path -LiteralPath $RepoRoot).Path
} else {
    (Resolve-Path -LiteralPath $scriptRepoRoot).Path
}

$codeDir = Join-Path $resolvedRepoRoot "code"
$pyprojectPath = Join-Path $codeDir "pyproject.toml"
if (-not (Test-Path -LiteralPath $pyprojectPath -PathType Leaf)) {
    Write-Error "Invalid repository root '$resolvedRepoRoot': missing code\pyproject.toml."
    exit 1
}

$resolvedPython = Resolve-PythonExecutable -ExplicitPath $PythonPath -RootPath $resolvedRepoRoot

$distIndex = Join-Path $codeDir "usb_analyzer\api\static\dist\index.html"
if (-not (Test-Path -LiteralPath $distIndex -PathType Leaf)) {
    Write-Error "Prebuilt frontend bundle missing at '$distIndex'. Run 'cd code\frontend && npm ci && npm run build' first."
    exit 1
}

if ($ApiPort -lt 1 -or $ApiPort -gt 65535) {
    Write-Error "ApiPort must be between 1 and 65535 (got $ApiPort)."
    exit 1
}

if ($DataDir) {
    $resolvedDataDir = [System.IO.Path]::GetFullPath($DataDir)
} elseif ($UseLocalAppData) {
    $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
    $resolvedDataDir = [System.IO.Path]::GetFullPath((Join-Path $localApp "USBAnalyzer"))
} else {
    $resolvedDataDir = [System.IO.Path]::GetFullPath((Join-Path $resolvedRepoRoot "data"))
}

$dbPath = Join-Path $resolvedDataDir "usb_analyzer.db"
$quarantineDir = Join-Path $resolvedDataDir "quarantine"
$logDir = Join-Path $resolvedDataDir "logs"
$spoolDir = Join-Path $resolvedDataDir "spool"
$backupsDir = Join-Path $resolvedDataDir "backups"
$tokenPath = Join-Path $resolvedDataDir ".api_token"
$apiBaseUrl = "http://${ApiHost}:${ApiPort}"

foreach ($dir in @($resolvedDataDir, $quarantineDir, $logDir, $spoolDir, $backupsDir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

Write-Host "[*] Repo Root : $resolvedRepoRoot"
Write-Host "[*] Python    : $resolvedPython"
Write-Host "[*] Data Dir  : $resolvedDataDir"
Write-Host "[*] Policy    : $PolicyMode"

# Run preflight backup & migration verification via Python before launching tasks
$env:PYTHONPATH = $codeDir
$env:USB_ANALYZER_DATA_DIR = $resolvedDataDir
$env:USB_ANALYZER_DATABASE_PATH = $dbPath
$env:USB_ANALYZER_QUARANTINE_DIR = $quarantineDir
$env:USB_ANALYZER_LOG_DIR = $logDir
$env:USB_ANALYZER_SPOOL_DIR = $spoolDir
$env:USB_ANALYZER_AUTH_TOKEN_PATH = $tokenPath
$env:USB_ANALYZER_POLICY_MODE = $PolicyMode
$env:USB_ANALYZER_AUTH_ENABLED = "true"
$env:USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN = "false"
$env:USB_ANALYZER_CONSOLE_HID_SELF_PROTECT = "true"
$env:USB_ANALYZER_HOST_AV_SCAN_ENABLED = "false"
$env:USB_ANALYZER_API_HOST = $ApiHost
$env:USB_ANALYZER_API_PORT = [string]$ApiPort
$env:USB_ANALYZER_API_BASE_URL = $apiBaseUrl

$preflightScript = @'
import sys
from usb_analyzer.core.config import clear_settings_cache, get_settings
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.service import ensure_api_token

clear_settings_cache()
cfg = get_settings()
ensure_api_token(cfg.auth_token_path)
store = EventStore(cfg.database_path)
ok, integrity = store.integrity_check()
version = store.get_schema_version()
print(f"[PREFLIGHT] database={cfg.database_path} schema_version={version} integrity={integrity}")
if not ok or version < 3:
    sys.exit(2)
'@

$preflightScript | & $resolvedPython -
if ($LASTEXITCODE -ne 0) {
    Write-Error "Database/token preflight initialization failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

$powershellExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

function Build-TaskCommand {
    param([string]$ModuleArgs)
    $assignments = @(
        "`$env:PYTHONPATH = $(ConvertTo-PsSingleQuoted $codeDir)",
        "`$env:USB_ANALYZER_DATA_DIR = $(ConvertTo-PsSingleQuoted $resolvedDataDir)",
        "`$env:USB_ANALYZER_DATABASE_PATH = $(ConvertTo-PsSingleQuoted $dbPath)",
        "`$env:USB_ANALYZER_QUARANTINE_DIR = $(ConvertTo-PsSingleQuoted $quarantineDir)",
        "`$env:USB_ANALYZER_LOG_DIR = $(ConvertTo-PsSingleQuoted $logDir)",
        "`$env:USB_ANALYZER_SPOOL_DIR = $(ConvertTo-PsSingleQuoted $spoolDir)",
        "`$env:USB_ANALYZER_AUTH_TOKEN_PATH = $(ConvertTo-PsSingleQuoted $tokenPath)",
        "`$env:USB_ANALYZER_POLICY_MODE = $(ConvertTo-PsSingleQuoted $PolicyMode)",
        "`$env:USB_ANALYZER_AUTH_ENABLED = 'true'",
        "`$env:USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN = 'false'",
        "`$env:USB_ANALYZER_CONSOLE_HID_SELF_PROTECT = 'true'",
        "`$env:USB_ANALYZER_HOST_AV_SCAN_ENABLED = 'false'",
        "`$env:USB_ANALYZER_API_HOST = $(ConvertTo-PsSingleQuoted $ApiHost)",
        "`$env:USB_ANALYZER_API_PORT = $(ConvertTo-PsSingleQuoted ([string]$ApiPort))",
        "`$env:USB_ANALYZER_API_BASE_URL = $(ConvertTo-PsSingleQuoted $apiBaseUrl)",
        "& $(ConvertTo-PsSingleQuoted $resolvedPython) $ModuleArgs"
    )
    return $assignments -join "; "
}

$apiCmd = Build-TaskCommand -ModuleArgs "-m uvicorn usb_analyzer.api.main:app --host $ApiHost --port $ApiPort"
$monitorCmd = Build-TaskCommand -ModuleArgs "-m usb_analyzer.device_monitor.windows"

$apiAction = New-ScheduledTaskAction `
    -Execute $powershellExe `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$apiCmd`"" `
    -WorkingDirectory $resolvedRepoRoot

$monitorAction = New-ScheduledTaskAction `
    -Execute $powershellExe `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$monitorCmd`"" `
    -WorkingDirectory $resolvedRepoRoot

if ($RunAsSystem) {
    Write-Warning "Installing with -RunAsSystem (Session 0). Windows Raw Input WM_INPUT keyboard timing capture is unavailable in Session 0."
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -AtStartup
} else {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
}

$taskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

$tasks = @(
    @{
        Name        = "USBAnalyzerAPI"
        Description = "USB Analyzer FastAPI security API and local web console ($apiBaseUrl)"
        Action      = $apiAction
    },
    @{
        Name        = "USBAnalyzerMonitor"
        Description = "USB Analyzer Windows hardware, Raw Input HID, and YARA-X storage monitor"
        Action      = $monitorAction
    }
)

foreach ($taskDef in $tasks) {
    $existing = Get-ScheduledTask -TaskName $taskDef.Name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-Host "[*] Stopping and replacing existing task '$($taskDef.Name)'..."
        Stop-ScheduledTask -TaskName $taskDef.Name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskDef.Name -Confirm:$false
    }

    Register-ScheduledTask `
        -TaskName $taskDef.Name `
        -Description $taskDef.Description `
        -Action $taskDef.Action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $taskSettings | Out-Null

    Write-Host "[+] Registered Scheduled Task: $($taskDef.Name)"
}

if (-not $NoStart) {
    Write-Host "[*] Starting USBAnalyzerAPI..."
    Start-ScheduledTask -TaskName "USBAnalyzerAPI"

    $healthUrl = "${apiBaseUrl}/api/v1/health"
    $healthy = $false
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
            if ($resp.database_ok -eq $true) {
                $healthy = $true
                Write-Host "[+] API Health OK: status=$($resp.status), schema_version=$($resp.schema_version), integrity=$($resp.integrity)"
                break
            }
        } catch {
            # Retry until deadline
        }
    }
    if (-not $healthy) {
        Write-Error "USBAnalyzerAPI task started, but $healthUrl did not become healthy. Inspect logs in '$logDir'."
        exit 1
    }

    Write-Host "[*] Starting USBAnalyzerMonitor..."
    Start-ScheduledTask -TaskName "USBAnalyzerMonitor"
    Start-Sleep -Seconds 1

    $monTask = Get-ScheduledTask -TaskName "USBAnalyzerMonitor"
    Write-Host "[+] USBAnalyzerMonitor state: $($monTask.State)"
}

Write-Host "[OK] USB Analyzer Scheduled Tasks installed successfully."
exit 0
