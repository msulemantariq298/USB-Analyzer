<#
.SYNOPSIS
    Shared helpers for the USB Analyzer Windows deployment scripts.

.DESCRIPTION
    Imported by preinstall.ps1, post_install.ps1, bootstrap_venv.ps1, install_service.ps1,
    uninstall_service.ps1 and upgrade_backup.ps1.  Windows PowerShell 5.1 compatible.

    Key responsibilities:
      * Locate a compatible base Python (>= 3.11, x64) and explain clearly when none exists.
      * Resolve the *interactive* target user (UAC "over-the-shoulder" elevation runs this code
        as a different administrator account, whose %LOCALAPPDATA% is the wrong profile).
      * Resolve the per-user data directory consistently (%LOCALAPPDATA%\USBAnalyzer of the
        target user) so the Scheduled Tasks, the Start Menu launcher and the CLI agree.
      * Stop the Scheduled Tasks and every USB Analyzer process before code is replaced.
      * Validate purge targets so an uninstall can never delete a profile/system directory.
#>

Set-StrictMode -Version Latest

$script:UATaskNames = @("USBAnalyzerMonitor", "USBAnalyzerAPI")
$script:UALayoutFileName = "usb_analyzer_layout.cmd"

function Test-UAIsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-UATaskNames {
    return $script:UATaskNames
}

function Write-UALog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$LogPath
    )
    Write-Host $Message
    if ($LogPath) {
        try {
            $stamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Add-Content -LiteralPath $LogPath -Value "$stamp $Message" -Encoding UTF8
        } catch {
            # Logging must never break the installer.
            Write-Verbose "Could not append to log $LogPath"
        }
    }
}

function Get-UALayout {
    param([Parameter(Mandatory = $true)][string]$AppDir)
    $root = [System.IO.Path]::GetFullPath($AppDir.TrimEnd('\'))
    $codeDir = Join-Path $root "code"
    $venvDir = Join-Path $codeDir ".venv"
    return [pscustomobject]@{
        AppDir       = $root
        CodeDir      = $codeDir
        PackageDir   = Join-Path $codeDir "usb_analyzer"
        Pyproject    = Join-Path $codeDir "pyproject.toml"
        VenvDir      = $venvDir
        VenvPython   = Join-Path $venvDir "Scripts\python.exe"
        VenvPrevious = Join-Path $codeDir ".venv.previous"
        WheelDir     = Join-Path $root "wheels"
        WheelInfo    = Join-Path $root "wheels\wheelhouse.json"
        Helper       = Join-Path $root "deploy\common\deploy_helpers.py"
        Manifest     = Join-Path $root "MANIFEST.sha256"
        RollbackDir  = Join-Path $root ".rollback"
        LayoutFile   = Join-Path $root $script:UALayoutFileName
        RunComponent = Join-Path $root "deploy\windows\run_component.ps1"
    }
}

function Get-UAProjectVersion {
    param([Parameter(Mandatory = $true)][string]$PyprojectPath)
    if (-not (Test-Path -LiteralPath $PyprojectPath -PathType Leaf)) {
        return $null
    }
    foreach ($line in Get-Content -LiteralPath $PyprojectPath) {
        if ($line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    return $null
}

function Invoke-UAHelper {
    <# Run deploy_helpers.py and return @{ ExitCode; Json; Raw }. Never throws on non-zero exit. #>
    param(
        [Parameter(Mandatory = $true)][string]$Python,
        [Parameter(Mandatory = $true)][string]$Helper,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & $Python -I $Helper @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $json = $null
    $lastLine = @($raw | Where-Object { $_ -match '^\s*\{' }) | Select-Object -Last 1
    if ($lastLine) {
        try { $json = $lastLine | ConvertFrom-Json } catch { $json = $null }
    }
    return [pscustomobject]@{ ExitCode = $code; Json = $json; Raw = ($raw -join [Environment]::NewLine) }
}

function Get-UAPythonCandidates {
    $found = New-Object System.Collections.Generic.List[string]
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $listing = & $pyLauncher.Source -0p 2>$null
        } finally {
            $ErrorActionPreference = $previous
        }
        foreach ($line in @($listing)) {
            if ("$line" -match '([A-Za-z]:\\.*?python\.exe)\s*$') {
                $found.Add($Matches[1])
            }
        }
    }
    foreach ($name in @("python", "python3")) {
        foreach ($cmd in @(Get-Command $name -All -ErrorAction SilentlyContinue)) {
            # Skip the Microsoft Store "App Execution Alias" stub, which opens the Store instead.
            if ($cmd.Source -and $cmd.Source -notmatch '\\WindowsApps\\') {
                $found.Add($cmd.Source)
            }
        }
    }
    foreach ($root in @($env:ProgramFiles, (Join-Path $env:SystemDrive ""))) {
        if ($root -and (Test-Path -LiteralPath $root)) {
            foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -Filter "Python3*" -ErrorAction SilentlyContinue)) {
                $exe = Join-Path $dir.FullName "python.exe"
                if (Test-Path -LiteralPath $exe -PathType Leaf) { $found.Add($exe) }
            }
        }
    }
    $unique = New-Object System.Collections.Generic.List[string]
    foreach ($item in $found) {
        if (-not $unique.Contains($item)) { $unique.Add($item) }
    }
    return $unique.ToArray()
}

function Find-UABasePython {
    <#
    Return the first interpreter that passes the helper preflight (>= 3.11, win-amd64 x64,
    and - when an offline wheelhouse is bundled - the exact MAJOR.MINOR it was built for).
    Throws a clear, actionable message when no interpreter qualifies.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Helper,
        [string]$ExplicitPython,
        [string]$RequireMinor,
        [string]$LogPath
    )
    $candidates = if ($ExplicitPython) { @($ExplicitPython) } else { @(Get-UAPythonCandidates) }
    $reasons = New-Object System.Collections.Generic.List[string]
    $helperArgs = @("preflight", "--require-x64")
    if ($RequireMinor) { $helperArgs += @("--require-minor", $RequireMinor) }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            $reasons.Add("$candidate : not found")
            continue
        }
        $result = Invoke-UAHelper -Python $candidate -Helper $Helper -Arguments $helperArgs
        if ($result.ExitCode -eq 0 -and $result.Json -and $result.Json.ok) {
            Write-UALog -LogPath $LogPath -Message "[*] Using base Python $($result.Json.version) ($($result.Json.platform)) at $candidate"
            if ($candidate -match '\\Users\\') {
                Write-UALog -LogPath $LogPath -Message "[WARN] Base Python lives in a user profile ($candidate). Elevated Scheduled Tasks will load its DLLs; prefer an all-users Python install under Program Files."
            }
            return $candidate
        }
        $why = if ($result.Json -and ($result.Json.PSObject.Properties.Name -contains "error")) { $result.Json.error } else { "preflight exit code $($result.ExitCode)" }
        $reasons.Add("$candidate : $why")
    }
    $detail = if ($reasons.Count -gt 0) { ($reasons -join "; ") } else { "no python.exe found on PATH, via the py launcher, or under Program Files" }
    $minorText = if ($RequireMinor) { " (offline wheelhouse requires exactly Python $RequireMinor)" } else { "" }
    throw "USB Analyzer requires 64-bit (x64) Python 3.11 or newer$minorText. Install it for all users from https://www.python.org/downloads/windows/ and re-run setup. Checked: $detail"
}

function Get-UAInteractiveUser {
    <# Owner of explorer.exe in this process's session (the real desktop user behind a UAC prompt). #>
    try {
        $sessionId = (Get-Process -Id $PID).SessionId
        $explorers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe' AND SessionId=$sessionId" -ErrorAction Stop)
        foreach ($proc in $explorers) {
            $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
            if ($owner -and $owner.User) {
                if ($owner.Domain) { return "$($owner.Domain)\$($owner.User)" }
                return $owner.User
            }
        }
    } catch {
        Write-Verbose "Interactive user lookup failed: $_"
    }
    return $null
}

function Resolve-UATargetUser {
    <#
    Return the account the Scheduled Tasks / per-user data directory belong to:
      Name, Sid, LocalAppData, IsCurrent, Source.
    Returns $null when no interactive user can be determined (e.g. setup running as SYSTEM).
    #>
    param([string]$TaskUser, [string]$LogPath)

    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    $currentSid = $current.User.Value
    $source = "explicit -TaskUser"
    $name = $TaskUser
    if (-not $name) {
        $name = Get-UAInteractiveUser
        $source = "interactive desktop session"
    }
    if (-not $name) {
        if ($currentSid -eq "S-1-5-18") {
            return $null
        }
        $name = $current.Name
        $source = "current process identity"
    }

    try {
        $sid = ([Security.Principal.NTAccount]$name).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "Cannot resolve Windows account '$name' to a SID: $_"
    }

    $isCurrent = ($sid -eq $currentSid)
    if ($isCurrent) {
        $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
    } else {
        $userProfile = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue
        if (-not $userProfile -or -not $userProfile.LocalPath) {
            throw "Account '$name' has no Windows profile on this machine; log on as that user once, or pass -DataDir explicitly."
        }
        $localApp = Join-Path $userProfile.LocalPath "AppData\Local"
        Write-UALog -LogPath $LogPath -Message "[WARN] UAC account mismatch: this script runs as '$($current.Name)' but the desktop user is '$name'. Using $name's profile ($localApp) for data and Scheduled Tasks."
    }
    return [pscustomobject]@{
        Name         = $name
        Sid          = $sid
        LocalAppData = [System.IO.Path]::GetFullPath($localApp)
        IsCurrent    = $isCurrent
        Source       = $source
    }
}

function Resolve-UADataDir {
    <#
    Precedence: explicit -DataDir > -UseLocalAppData (target user's %LOCALAPPDATA%\USBAnalyzer,
    or %ProgramData%\USBAnalyzer when running as SYSTEM) > <AppDir>\data (developer checkout only).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$AppDir,
        [string]$DataDir,
        [switch]$UseLocalAppData,
        [switch]$MachineWide,
        $Target
    )
    if ($DataDir) {
        return [System.IO.Path]::GetFullPath($DataDir)
    }
    if ($UseLocalAppData) {
        if ($MachineWide -or -not $Target) {
            $programData = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive "ProgramData" }
            return [System.IO.Path]::GetFullPath((Join-Path $programData "USBAnalyzer"))
        }
        return [System.IO.Path]::GetFullPath((Join-Path $Target.LocalAppData "USBAnalyzer"))
    }
    return [System.IO.Path]::GetFullPath((Join-Path $AppDir "data"))
}

function Get-UADataPaths {
    param([Parameter(Mandatory = $true)][string]$DataDir)
    return [pscustomobject]@{
        DataDir       = $DataDir
        DatabasePath  = Join-Path $DataDir "usb_analyzer.db"
        QuarantineDir = Join-Path $DataDir "quarantine"
        LogDir        = Join-Path $DataDir "logs"
        SpoolDir      = Join-Path $DataDir "spool"
        BackupsDir    = Join-Path $DataDir "backups"
        TokenPath     = Join-Path $DataDir ".api_token"
    }
}

function Set-UAProcessEnvironment {
    <# Export the USB_ANALYZER_* variables used by the API, the monitor and preflight helpers. #>
    param(
        [Parameter(Mandatory = $true)]$Paths,
        [Parameter(Mandatory = $true)][string]$CodeDir,
        [string]$ApiHost = "127.0.0.1",
        [int]$ApiPort = 8000,
        [string]$PolicyMode
    )
    $env:PYTHONPATH = $CodeDir
    $env:USB_ANALYZER_DATA_DIR = $Paths.DataDir
    $env:USB_ANALYZER_DATABASE_PATH = $Paths.DatabasePath
    $env:USB_ANALYZER_QUARANTINE_DIR = $Paths.QuarantineDir
    $env:USB_ANALYZER_LOG_DIR = $Paths.LogDir
    $env:USB_ANALYZER_SPOOL_DIR = $Paths.SpoolDir
    $env:USB_ANALYZER_AUTH_TOKEN_PATH = $Paths.TokenPath
    $env:USB_ANALYZER_API_HOST = $ApiHost
    $env:USB_ANALYZER_API_PORT = [string]$ApiPort
    # api_base_url is derived from host/port by Settings; never pin it separately (port drift).
    Remove-Item Env:USB_ANALYZER_API_BASE_URL -ErrorAction SilentlyContinue
    if ($PolicyMode) { $env:USB_ANALYZER_POLICY_MODE = $PolicyMode }
}

function Stop-UARuntime {
    <#
    Stop the Scheduled Tasks and terminate every USB Analyzer API/monitor process (including the
    hidden PowerShell wrappers started by the tasks).  Must run before code or the venv is replaced.
    #>
    param([string]$AppDir, [string]$LogPath, [int]$TimeoutSeconds = 15)

    foreach ($taskName in $script:UATaskNames) {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($null -ne $task -and "$($task.State)" -eq "Running") {
            Write-UALog -LogPath $LogPath -Message "[*] Stopping Scheduled Task '$taskName'..."
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        }
    }

    $markers = @("usb_analyzer.api.main", "usb_analyzer.device_monitor", "usb_analyzer.service", "run_component.ps1")
    # Only the installer-managed venv is matched by path (it is never shared with other tools);
    # everything else is matched by the USB Analyzer module markers on the command line.
    $appPrefix = if ($AppDir) { [System.IO.Path]::GetFullPath((Join-Path $AppDir "code\.venv")).TrimEnd('\') + '\' } else { $null }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $killed = 0
    do {
        $found = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ProcessId -ne $PID -and (
                (Test-UACommandLineMatch -CommandLine $_.CommandLine -Markers $markers) -or
                ($appPrefix -and $_.ExecutablePath -and $_.ExecutablePath.StartsWith($appPrefix, [StringComparison]::OrdinalIgnoreCase))
            )
        })
        foreach ($proc in $found) {
            Write-UALog -LogPath $LogPath -Message "[*] Terminating USB Analyzer process PID $($proc.ProcessId) ($($proc.Name))"
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            $killed++
        }
        if ($found.Count -eq 0) { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    $remaining = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and (Test-UACommandLineMatch -CommandLine $_.CommandLine -Markers $markers)
    })
    if ($remaining.Count -gt 0) {
        throw "USB Analyzer processes are still running (PIDs: $(($remaining | ForEach-Object { $_.ProcessId }) -join ', ')). Close them (elevated) and retry."
    }
    return $killed
}

function Test-UACommandLineMatch {
    param([string]$CommandLine, [string[]]$Markers)
    if (-not $CommandLine) { return $false }
    foreach ($marker in $Markers) {
        if ($CommandLine.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function Grant-UATargetUserAccess {
    <#
    When preflight steps ran as a different (elevated) administrator, the app's own restrictive
    DACL helper granted that administrator - not the desktop user - access to the data dir.
    Re-grant the target user full control so the Scheduled Tasks (running as that user) work.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Target, [string]$LogPath)
    if ($Target.IsCurrent -or -not (Test-Path -LiteralPath $Path)) { return }
    $icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $icacls $Path /grant "*$($Target.Sid):(OI)(CI)F" /T /C /Q 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        throw "Failed to grant $($Target.Name) access to ${Path}: $output"
    }
    Write-UALog -LogPath $LogPath -Message "[+] Granted $($Target.Name) full control of $Path (UAC account mismatch repair)."
}

function Test-UASafePurgePath {
    <# Return $null when $Path is a USB Analyzer data dir that may be purged, otherwise the reason. #>
    param([Parameter(Mandatory = $true)][string]$Path, [string]$AppDir)
    if (-not $Path) { return "empty path" }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not [System.IO.Path]::IsPathRooted($full)) { return "path is not absolute" }
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    if ($full -eq $root) { return "path is a drive root" }
    $forbidden = @(
        $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData,
        $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:PUBLIC,
        (Join-Path $env:SystemDrive "Users")
    ) | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\') }
    foreach ($bad in $forbidden) {
        if ($full -ieq $bad) { return "path is a protected system/profile directory ($bad)" }
    }
    if ($env:SystemRoot -and $full.StartsWith([System.IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        return "path is inside the Windows directory"
    }
    if ($AppDir) {
        $app = [System.IO.Path]::GetFullPath($AppDir).TrimEnd('\')
        if ($full -ieq $app -or $app.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return "path is (or contains) the application directory"
        }
    }
    if ((Split-Path -Leaf $full) -ine "USBAnalyzer") {
        $hasMarker = (Test-Path -LiteralPath (Join-Path $full "usb_analyzer.db")) -or (Test-Path -LiteralPath (Join-Path $full ".api_token"))
        if (-not $hasMarker) { return "directory is not named 'USBAnalyzer' and contains no usb_analyzer.db/.api_token marker" }
    }
    return $null
}

function Write-UALayoutFile {
    <#
    Persist the installed layout for start_usb_analyzer.bat / stop_usb_analyzer.bat so the Start
    Menu launcher uses the same data directory and port as the Scheduled Tasks.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$AppDir,
        [Parameter(Mandatory = $true)][ValidateSet("installed", "scheduled-tasks")][string]$Mode,
        [Parameter(Mandatory = $true)][ValidateSet("localappdata", "explicit")][string]$DataMode,
        [string]$DataDir,
        [string]$ApiHost = "127.0.0.1",
        [int]$ApiPort = 8000
    )
    $escape = { param($v) ($v -replace '%', '%%') }
    $lines = @(
        "@rem Generated by USB Analyzer deployment scripts. Do not edit; re-run install_service.ps1 instead.",
        "set `"USB_ANALYZER_LAYOUT_MODE=$Mode`"",
        "set `"USB_ANALYZER_LAYOUT_DATA=$DataMode`"",
        "set `"USB_ANALYZER_API_HOST=$(& $escape $ApiHost)`"",
        "set `"USB_ANALYZER_API_PORT=$ApiPort`""
    )
    if ($DataMode -eq "explicit") {
        $lines += "set `"USB_ANALYZER_LAYOUT_DATA_DIR=$(& $escape $DataDir)`""
    }
    if ($Mode -eq "scheduled-tasks") {
        $lines += 'set "USB_ANALYZER_SERVICE_MANAGED=true"'
    } else {
        $lines += 'set "USB_ANALYZER_SERVICE_MANAGED=false"'
    }
    $target = Join-Path $AppDir $script:UALayoutFileName
    # cmd.exe reads batch files in the OEM code page; ASCII-safe content written as ASCII.
    Set-Content -LiteralPath $target -Value $lines -Encoding ASCII
    return $target
}

function Save-UATaskXmlSnapshots {
    <#
    Export existing USB Analyzer Scheduled Task XML definitions via `schtasks /Query /XML`
    into $DestinationDir\<TaskName>.xml (UTF-16 matching the XML encoding declaration).
    Returns the array of task names that existed and were exported.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [string]$LogPath,
        [string]$SchtasksExe = "schtasks.exe"
    )
    New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    $saved = New-Object System.Collections.Generic.List[string]
    foreach ($taskName in $script:UATaskNames) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $xmlLines = & $SchtasksExe /Query /TN $taskName /XML ONE 2>$null
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previous
        }
        if ($code -eq 0 -and $xmlLines) {
            $xmlPath = Join-Path $DestinationDir "$taskName.xml"
            ($xmlLines -join [Environment]::NewLine) | Set-Content -LiteralPath $xmlPath -Encoding Unicode
            $saved.Add($taskName)
            Write-UALog -LogPath $LogPath -Message "[+] Saved Scheduled Task XML snapshot: $xmlPath"
        }
    }
    return $saved.ToArray()
}

function Restore-UATaskXmlSnapshots {
    <#
    Restore Scheduled Tasks from $SnapshotDir\<TaskName>.xml using `schtasks /Create /XML /F`.
    Any USB Analyzer task not present in $ExpectedTaskNames is deleted so half-upgraded
    or newly added tasks are not left behind on rollback.
    #>
    param(
        [string]$SnapshotDir,
        [string[]]$ExpectedTaskNames = @(),
        [string]$LogPath,
        [string]$SchtasksExe = "schtasks.exe"
    )
    $restored = New-Object System.Collections.Generic.List[string]
    foreach ($taskName in $script:UATaskNames) {
        $xmlPath = if ($SnapshotDir) { Join-Path $SnapshotDir "$taskName.xml" } else { $null }
        if (($ExpectedTaskNames -contains $taskName) -and $xmlPath -and (Test-Path -LiteralPath $xmlPath -PathType Leaf)) {
            $previous = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $out = & $SchtasksExe /Create /TN $taskName /XML $xmlPath /F 2>&1 | ForEach-Object { "$_" }
                $code = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $previous
            }
            if ($code -eq 0) {
                $restored.Add($taskName)
                Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Restored Scheduled Task '$taskName' from XML snapshot."
            } else {
                Write-UALog -LogPath $LogPath -Message "[WARN] Could not restore Scheduled Task '$taskName' from ${xmlPath}: $($out -join ' ')"
            }
        } elseif ($ExpectedTaskNames -notcontains $taskName) {
            $previous = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & $SchtasksExe /Query /TN $taskName 2>$null | Out-Null
                $existsCode = $LASTEXITCODE
                if ($existsCode -eq 0) {
                    & $SchtasksExe /Delete /TN $taskName /F 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Removed newly added Scheduled Task '$taskName'."
                    }
                }
            } finally {
                $ErrorActionPreference = $previous
            }
        }
    }
    return $restored.ToArray()
}

function Invoke-UAMigrationPreflight {
    <#
    Open the database with the *new* code (runs schema migrations), verify integrity, and create
    the API token if missing.  Caller must have stopped all writers and exported the environment.
    #>
    param([Parameter(Mandatory = $true)][string]$Python, [string]$LogPath)
    $script = @'
import sys
from usb_analyzer.core.config import clear_settings_cache, get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.service import ensure_api_token

clear_settings_cache()
cfg = get_settings()
ensure_api_token(cfg.auth_token_path)
store = EventStore(cfg.database_path)
ok, integrity = store.integrity_check()
version = store.get_schema_version()
print(f"[PREFLIGHT] database={cfg.database_path} schema_version={version} integrity={integrity}")
if not ok or version < 4:
    sys.exit(2)
'@
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = $script | & $Python - 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    foreach ($line in @($output)) { Write-UALog -LogPath $LogPath -Message $line }
    return $code
}

Export-ModuleMember -Function *-UA*
