<#
.SYNOPSIS
    Pre-install / pre-upgrade step: preflight, stop writers, snapshot code, back up the database.

.DESCRIPTION
    Called by the Inno Setup installer from PrepareToInstall (BEFORE any file is replaced), from
    {tmp} together with UsbAnalyzerDeploy.psm1 and deploy_helpers.py.  It can also be run manually
    before an in-place upgrade of an unpacked bundle.

      1. Python preflight: 64-bit (x64) Python >= 3.11 (and the wheelhouse's exact MAJOR.MINOR when
         an offline wheelhouse is bundled).  Failing here aborts setup with nothing changed.
      2. Fresh install (no <AppDir>\code\pyproject.toml): done.
      3. Upgrade: stop the Scheduled Tasks and every USB Analyzer process (writers stopped).
      4. Snapshot the current program code (no venv) into <AppDir>\.rollback\snapshot.
      5. WAL-checkpointed, integrity-verified backup of the target user's database into
         <DataDir>\backups\usb_analyzer_pre_upgrade_<UTC>.db.
      6. Record <AppDir>\.rollback\upgrade_state.json for post_install.ps1 (rollback inputs).

    Exit code 0 = continue; anything else = abort setup (the message is in -LogPath).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AppDir,
    [string]$HelperPath,
    [string]$WheelhouseInfo,
    [string]$PythonPath,
    [string]$TaskUser,
    [string]$DataDir,
    [switch]$SkipBackup,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

try {
    if (-not $HelperPath) {
        $HelperPath = @(
            (Join-Path $PSScriptRoot "deploy_helpers.py"),
            (Join-Path $PSScriptRoot "..\common\deploy_helpers.py")
        ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
    if (-not $HelperPath -or -not (Test-Path -LiteralPath $HelperPath -PathType Leaf)) {
        throw "deploy_helpers.py not found next to preinstall.ps1."
    }

    $requireMinor = ""
    if ($WheelhouseInfo -and (Test-Path -LiteralPath $WheelhouseInfo -PathType Leaf)) {
        $info = Get-Content -LiteralPath $WheelhouseInfo -Raw | ConvertFrom-Json
        if ($info.PSObject.Properties.Name -contains "python") { $requireMinor = [string]$info.python }
    }

    # 1. Preflight (throws an actionable message when no compatible interpreter exists).
    $basePython = Find-UABasePython -Helper $HelperPath -ExplicitPython $PythonPath -RequireMinor $requireMinor -LogPath $LogPath

    $layout = Get-UALayout -AppDir $AppDir
    if (-not (Test-Path -LiteralPath $layout.Pyproject -PathType Leaf)) {
        Write-UALog -LogPath $LogPath -Message "[*] Fresh installation into $($layout.AppDir); no upgrade steps needed."
        exit 0
    }

    $fromVersion = Get-UAProjectVersion -PyprojectPath $layout.Pyproject
    Write-UALog -LogPath $LogPath -Message "[*] Upgrading existing installation (version $fromVersion) at $($layout.AppDir)."

    # 3. Writers stopped before anything else.
    $stopped = Stop-UARuntime -AppDir $layout.AppDir -LogPath $LogPath
    Write-UALog -LogPath $LogPath -Message "[*] Stopped $stopped USB Analyzer process(es)."

    # 4. Code, layout, and Scheduled Task XML snapshot for rollback (the venv is preserved separately by bootstrap_venv.ps1).
    $snapshot = Join-Path $layout.RollbackDir "snapshot"
    if (Test-Path -LiteralPath $layout.RollbackDir) {
        Remove-Item -LiteralPath $layout.RollbackDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path (Join-Path $snapshot "code") -Force | Out-Null
    Copy-Item -LiteralPath $layout.PackageDir -Destination (Join-Path $snapshot "code") -Recurse -Force
    Get-ChildItem -LiteralPath (Join-Path $snapshot "code") -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
    Copy-Item -LiteralPath $layout.Pyproject -Destination (Join-Path $snapshot "code\pyproject.toml") -Force
    $layoutExisted = Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf
    foreach ($item in @("deploy", "start_usb_analyzer.bat", "stop_usb_analyzer.bat", "MANIFEST.sha256", "usb_analyzer_layout.cmd")) {
        $source = Join-Path $layout.AppDir $item
        if (Test-Path -LiteralPath $source) {
            Copy-Item -LiteralPath $source -Destination $snapshot -Recurse -Force
        }
    }
    $tasksDir = Join-Path $snapshot "tasks"
    $snapshottedTasks = @(Save-UATaskXmlSnapshots -DestinationDir $tasksDir -LogPath $LogPath)
    $tasksPresent = ($snapshottedTasks.Count -gt 0) -or (@(Get-UATaskNames | Where-Object { $null -ne (Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue) }).Count -gt 0)
    $prevPolicyMode = $null
    $prevApiHost = $null
    $prevApiPort = $null
    $prevRunAsSystem = $false
    $prevTaskDataDir = $null
    $apiTask = Get-ScheduledTask -TaskName "USBAnalyzerAPI" -ErrorAction SilentlyContinue
    if ($null -ne $apiTask) {
        if ($apiTask.Principal -and $apiTask.Principal.UserId -eq "NT AUTHORITY\SYSTEM") {
            $prevRunAsSystem = $true
        }
        $taskArgs = ($apiTask.Actions | Select-Object -First 1).Arguments
        if ($taskArgs) {
            if ($taskArgs -match '-PolicyMode\s+"?([A-Za-z_]+)"?') { $prevPolicyMode = $Matches[1] }
            if ($taskArgs -match '-ApiHost\s+"?([^\s"]+)"?') { $prevApiHost = $Matches[1] }
            if ($taskArgs -match '-ApiPort\s+"?(\d+)"?') { $prevApiPort = [int]$Matches[1] }
            if ($taskArgs -match '-DataDir\s+"([^"]+)"') { $prevTaskDataDir = $Matches[1] }
        }
    }
    Write-UALog -LogPath $LogPath -Message "[+] Code snapshot saved to $snapshot"

    # 5. Database backup (stdlib helper; independent of the code being replaced).
    $backupPath = $null
    $schemaBefore = $null
    $resolvedDataDir = $null
    $target = Resolve-UATargetUser -TaskUser $TaskUser -LogPath $LogPath
    $resolvedDataDir = Resolve-UADataDir -AppDir $layout.AppDir -DataDir $DataDir -UseLocalAppData -Target $target
    if (-not $DataDir -and (Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf)) {
        foreach ($line in Get-Content -LiteralPath $layout.LayoutFile) {
            if ($line -match '^set "USB_ANALYZER_LAYOUT_DATA_DIR=(.+)"$') {
                $resolvedDataDir = [System.IO.Path]::GetFullPath(($Matches[1] -replace '%%', '%'))
            }
        }
    }
    $paths = Get-UADataPaths -DataDir $resolvedDataDir
    $legacyData = Join-Path $layout.AppDir "data"
    if (Test-Path -LiteralPath (Join-Path $legacyData "usb_analyzer.db")) {
        Write-UALog -LogPath $LogPath -Message "[WARN] Found legacy data under Program Files ($legacyData). It is preserved but no longer used; the installed app uses $resolvedDataDir."
    }
    if (-not $SkipBackup) {
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
        $dest = Join-Path $paths.BackupsDir "usb_analyzer_pre_upgrade_$stamp.db"
        $version = Invoke-UAHelper -Python $basePython -Helper $HelperPath -Arguments @("schema-version", "--db", $paths.DatabasePath)
        if ($version.Json) { $schemaBefore = $version.Json.user_version }
        $backup = Invoke-UAHelper -Python $basePython -Helper $HelperPath -Arguments @("backup-db", "--db", $paths.DatabasePath, "--dest", $dest, "--allow-missing")
        Write-UALog -LogPath $LogPath -Message "[BACKUP] $($backup.Raw)"
        if ($backup.ExitCode -ne 0) {
            throw "Pre-upgrade database backup failed (exit $($backup.ExitCode)); the upgrade was aborted before any file was replaced."
        }
        if ($backup.Json -and ($backup.Json.PSObject.Properties.Name -contains "dest")) {
            $backupPath = $backup.Json.dest
            if ($target -and -not $target.IsCurrent) {
                Grant-UATargetUserAccess -Path $paths.BackupsDir -Target $target -LogPath $LogPath
            }
        }
    }

    # 6. Rollback inputs for post_install.ps1.
    $state = [ordered]@{
        from_version   = $fromVersion
        data_dir       = $resolvedDataDir
        task_data_dir  = $prevTaskDataDir
        policy_mode    = $prevPolicyMode
        api_host       = $prevApiHost
        api_port       = $prevApiPort
        run_as_system  = $prevRunAsSystem
        database_path  = $paths.DatabasePath
        backup_path    = $backupPath
        schema_before  = $schemaBefore
        snapshot_dir   = $snapshot
        layout_existed = $layoutExisted
        tasks_present  = $tasksPresent
        tasks_snapshot = $tasksDir
        task_names     = @($snapshottedTasks)
        created_utc    = (Get-Date).ToUniversalTime().ToString("o")
    }
    $state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $layout.RollbackDir "upgrade_state.json") -Encoding UTF8
    Write-UALog -LogPath $LogPath -Message "[OK] Pre-upgrade steps complete; files may now be replaced."
    exit 0
} catch {
    Write-UALog -LogPath $LogPath -Message "[ERROR] $_"
    exit 1
}
