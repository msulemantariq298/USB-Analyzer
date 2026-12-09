<#
.SYNOPSIS
    Install USB Analyzer background API and Windows device monitor as Windows Scheduled Tasks.

.DESCRIPTION
    Registers two Windows Scheduled Tasks that run deploy\windows\run_component.ps1:
      - USBAnalyzerAPI     : FastAPI / Uvicorn (usb_analyzer.api.main:app)
      - USBAnalyzerMonitor : Windows WMI + Raw Input + YARA-X monitor (usb_analyzer.device_monitor.windows)

    Lifecycle (safe re-install / upgrade):
      1. Stop the existing tasks and every USB Analyzer process (no writer may touch the DB).
      2. Resolve the target user and the data directory; export all USB_ANALYZER_* paths.
      3. Run the database migration / integrity / token preflight with the new code.
      4. Replace the tasks, write usb_analyzer_layout.cmd for the .bat launchers, start the tasks.
      5. Health check: GET /api/v1/health (database_ok) and a fresh monitor heartbeat.

    Session 0 / HID Raw Input:
      Windows Raw Input (WM_INPUT) only sees keystrokes on the interactive desktop.  A SYSTEM
      service/task runs in Session 0 and cannot observe per-user input, so by default the tasks
      run AtLogOn as the interactive user with RunLevel Highest (pnputil port isolation needs the
      user to be a local administrator).  -RunAsSystem registers NT AUTHORITY\SYSTEM AtStartup:
      HID/BadUSB timing capture is then DEGRADED (reported via the monitor heartbeat).

    UAC account mismatch:
      When a standard user elevates with a *different* administrator account, this script runs as
      that administrator.  The target user defaults to the owner of the interactive desktop
      session (not the elevated account) so the tasks and %LOCALAPPDATA%\USBAnalyzer belong to the
      person actually using the machine.  Override with -TaskUser DOMAIN\name.
#>

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonPath,
    [string]$DataDir,
    [switch]$UseLocalAppData,
    [string]$ApiHost = "127.0.0.1",
    [ValidateRange(1, 65535)][int]$ApiPort = 8000,
    [ValidateSet("enforce", "balanced", "audit_only")]
    [string]$PolicyMode = "balanced",
    [switch]$RunAsSystem,
    [string]$TaskUser,
    [switch]$NoStart,
    [int]$HealthTimeoutSeconds = 45,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

function Resolve-PythonExecutable {
    param([string]$ExplicitPath, $Layout)
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Specified -PythonPath does not exist: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    $candidates = @(
        $Layout.VenvPython,
        (Join-Path $Layout.AppDir "venv\Scripts\python.exe"),
        (Join-Path $Layout.AppDir ".venv\Scripts\python.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    throw "No virtual environment python.exe found. Run deploy\windows\bootstrap_venv.ps1 -RepoRoot <dir> first. Checked: $($candidates -join ', ')"
}

function ConvertTo-TaskArgument {
    param([string]$Value)
    if ($Value -match '"') { throw "Task argument may not contain double quotes: $Value" }
    return '"' + $Value.TrimEnd('\') + '"'
}

if ($ApiHost -notin @("127.0.0.1", "localhost", "::1")) {
    Write-Error "ApiHost must be a loopback address (127.0.0.1, localhost or ::1); got '$ApiHost'."
    exit 1
}

if (-not (Test-UAIsAdministrator)) {
    Write-Error "Administrator elevation is required to register elevated USB Analyzer Scheduled Tasks. Re-run PowerShell as Administrator."
    exit 1
}

$scriptRepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$resolvedRepoRoot = if ($RepoRoot) { (Resolve-Path -LiteralPath $RepoRoot).Path } else { (Resolve-Path -LiteralPath $scriptRepoRoot).Path }
$layout = Get-UALayout -AppDir $resolvedRepoRoot

if (-not (Test-Path -LiteralPath $layout.Pyproject -PathType Leaf)) {
    Write-Error "Invalid repository root '$resolvedRepoRoot': missing code\pyproject.toml."
    exit 1
}
if (-not (Test-Path -LiteralPath $layout.RunComponent -PathType Leaf)) {
    Write-Error "Missing task entry point '$($layout.RunComponent)'."
    exit 1
}

$resolvedPython = Resolve-PythonExecutable -ExplicitPath $PythonPath -Layout $layout

$distIndex = Join-Path $layout.CodeDir "usb_analyzer\api\static\dist\index.html"
if (-not (Test-Path -LiteralPath $distIndex -PathType Leaf)) {
    Write-Error "Prebuilt frontend bundle missing at '$distIndex'. Run 'cd code\frontend && npm ci && npm run build' first."
    exit 1
}

# --- target user + data directory -------------------------------------------------------------
$target = $null
if (-not $RunAsSystem) {
    $target = Resolve-UATargetUser -TaskUser $TaskUser -LogPath $LogPath
    if ($null -eq $target) {
        Write-Error "Cannot determine the interactive user (running as SYSTEM without a desktop session). Pass -TaskUser DOMAIN\name or -RunAsSystem."
        exit 1
    }
}
$resolvedDataDir = Resolve-UADataDir -AppDir $layout.AppDir -DataDir $DataDir -UseLocalAppData:$UseLocalAppData -MachineWide:$RunAsSystem -Target $target
$paths = Get-UADataPaths -DataDir $resolvedDataDir
$programFiles = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
foreach ($pf in $programFiles) {
    if ($resolvedDataDir.StartsWith($pf.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Write-Error "Data directory '$resolvedDataDir' is under Program Files, which is not writable at runtime. Use -UseLocalAppData or -DataDir."
        exit 1
    }
}

Write-UALog -LogPath $LogPath -Message "[*] Repo Root : $resolvedRepoRoot"
Write-UALog -LogPath $LogPath -Message "[*] Python    : $resolvedPython"
Write-UALog -LogPath $LogPath -Message "[*] Data Dir  : $resolvedDataDir"
Write-UALog -LogPath $LogPath -Message "[*] Log Dir   : $($paths.LogDir)"
Write-UALog -LogPath $LogPath -Message "[*] Policy    : $PolicyMode"
Write-UALog -LogPath $LogPath -Message "[*] Task user : $(if ($RunAsSystem) { 'NT AUTHORITY\SYSTEM (Session 0: no HID Raw Input)' } else { "$($target.Name) [$($target.Source)]" })"

# --- 1. stop writers before touching the database or replacing tasks --------------------------
Stop-UARuntime -AppDir $layout.AppDir -LogPath $LogPath | Out-Null

foreach ($dir in @($paths.DataDir, $paths.QuarantineDir, $paths.LogDir, $paths.SpoolDir, $paths.BackupsDir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

# --- 2/3. migration + token preflight with the code being installed ---------------------------
Set-UAProcessEnvironment -Paths $paths -CodeDir $layout.CodeDir -ApiHost $ApiHost -ApiPort $ApiPort -PolicyMode $PolicyMode
$env:USB_ANALYZER_AUTH_ENABLED = "true"
$env:USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN = "false"
$env:PYTHONDONTWRITEBYTECODE = "1"
$preflightCode = Invoke-UAMigrationPreflight -Python $resolvedPython -LogPath $LogPath
if ($preflightCode -ne 0) {
    Write-Error "Database/token preflight failed with exit code $preflightCode. Logs: $($paths.LogDir)"
    exit $preflightCode
}
if ($target -and -not $target.IsCurrent) {
    Grant-UATargetUserAccess -Path $paths.DataDir -Target $target -LogPath $LogPath
}

# --- 4. (re)register Scheduled Tasks ----------------------------------------------------------
$powershellExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

function New-ComponentAction {
    param([string]$Component)
    $argumentList = @(
        "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
        "-File", (ConvertTo-TaskArgument $layout.RunComponent),
        "-Component", $Component,
        "-AppDir", (ConvertTo-TaskArgument $layout.AppDir),
        "-PythonPath", (ConvertTo-TaskArgument $resolvedPython),
        "-DataDir", (ConvertTo-TaskArgument $resolvedDataDir),
        "-ApiHost", $ApiHost,
        "-ApiPort", [string]$ApiPort,
        "-PolicyMode", $PolicyMode
    ) -join " "
    return New-ScheduledTaskAction -Execute $powershellExe -Argument $argumentList -WorkingDirectory $layout.AppDir
}

if ($RunAsSystem) {
    Write-Warning "Installing with -RunAsSystem (Session 0). Windows Raw Input WM_INPUT keyboard timing capture is unavailable in Session 0; BadUSB HID timing detection will report DEGRADED."
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -AtStartup
} else {
    $principal = New-ScheduledTaskPrincipal -UserId $target.Name -LogonType Interactive -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $target.Name
    try {
        $admins = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | ForEach-Object { $_.SID.Value })
        if ($admins -notcontains $target.Sid) {
            Write-UALog -LogPath $LogPath -Message "[WARN] $($target.Name) is not a direct member of local Administrators; 'RunLevel Highest' cannot elevate, so pnputil port blocking will report block_requires_elevation."
        }
    } catch {
        Write-Verbose "Could not enumerate local Administrators: $_"
    }
}

$taskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

$urlHost = if ($ApiHost -match ':' -and -not ($ApiHost.StartsWith('[') -and $ApiHost.EndsWith(']'))) { "[$ApiHost]" } else { $ApiHost }
$apiBaseUrl = "http://${urlHost}:${ApiPort}"
$tasks = @(
    @{ Name = "USBAnalyzerAPI"; Description = "USB Analyzer FastAPI security API and local web console ($apiBaseUrl)"; Action = (New-ComponentAction -Component "api") },
    @{ Name = "USBAnalyzerMonitor"; Description = "USB Analyzer Windows hardware, Raw Input HID, and YARA-X storage monitor"; Action = (New-ComponentAction -Component "monitor") }
)

foreach ($taskDef in $tasks) {
    $existing = Get-ScheduledTask -TaskName $taskDef.Name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-UALog -LogPath $LogPath -Message "[*] Replacing existing task '$($taskDef.Name)'..."
        Unregister-ScheduledTask -TaskName $taskDef.Name -Confirm:$false
    }
    Register-ScheduledTask `
        -TaskName $taskDef.Name `
        -Description $taskDef.Description `
        -Action $taskDef.Action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $taskSettings | Out-Null
    Write-UALog -LogPath $LogPath -Message "[+] Registered Scheduled Task: $($taskDef.Name)"
}

$dataMode = if ($DataDir -or $RunAsSystem -or -not $UseLocalAppData) { "explicit" } else { "localappdata" }
$layoutFile = Write-UALayoutFile -AppDir $layout.AppDir -Mode "scheduled-tasks" -DataMode $dataMode -DataDir $resolvedDataDir -ApiHost $ApiHost -ApiPort $ApiPort
Write-UALog -LogPath $LogPath -Message "[+] Launcher layout written to $layoutFile"

# --- 5. start + health check ------------------------------------------------------------------
if (-not $NoStart) {
    $since = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Write-UALog -LogPath $LogPath -Message "[*] Starting USBAnalyzerAPI and USBAnalyzerMonitor..."
    Start-ScheduledTask -TaskName "USBAnalyzerAPI"
    Start-ScheduledTask -TaskName "USBAnalyzerMonitor"

    $health = Invoke-UAHelper -Python $resolvedPython -Helper $layout.Helper -Arguments @(
        "check-health", "--url", "$apiBaseUrl/api/v1/health", "--timeout", [string]$HealthTimeoutSeconds,
        "--db", $paths.DatabasePath, "--since", [string]$since, "--heartbeat-timeout", [string]$HealthTimeoutSeconds
    )
    Write-UALog -LogPath $LogPath -Message "[*] Health: $($health.Raw)"
    if ($health.ExitCode -eq 10) {
        Write-Error "USBAnalyzerAPI did not become healthy at $apiBaseUrl/api/v1/health. Inspect $($paths.LogDir)\api.task.log and usb-analyzer-api.log."
        exit 10
    }
    if ($health.ExitCode -eq 11) {
        Write-Error "API is healthy but the monitor published no heartbeat. Inspect $($paths.LogDir)\monitor.task.log and monitor.log."
        exit 11
    }
    if ($health.ExitCode -ne 0) {
        Write-Error "Health check failed (exit $($health.ExitCode))."
        exit $health.ExitCode
    }
    Write-UALog -LogPath $LogPath -Message "[+] API healthy and monitor heartbeat fresh."
}

Write-UALog -LogPath $LogPath -Message "[OK] USB Analyzer Scheduled Tasks installed successfully."
exit 0
