<#
.SYNOPSIS
    Post-install / post-upgrade step run by the Inno Setup installer after files are copied.

.DESCRIPTION
      1. Verify the bundle against MANIFEST.sha256 (SHA-256 of every staged file, incl. wheels).
      2. Create or upgrade code\.venv (fingerprint-based; previous venv kept for rollback).
      3. Precompile bytecode so nothing is written under Program Files at runtime.
      4. Register (or restart) the Scheduled Tasks via install_service.ps1, which stops writers,
         runs migrations with the new code, starts the tasks and checks /api/v1/health plus a
         fresh monitor heartbeat.  Without Scheduled Tasks, the migration preflight runs only when
         a database already exists (first start creates it in the user's own context).
      5. Write usb_analyzer_layout.cmd so the Start Menu launcher uses %LOCALAPPDATA%\USBAnalyzer.
      On any failure after files were replaced: stop everything, restore the code snapshot and the
      previous venv, restore the pre-upgrade database backup if the schema changed, restart the
      previous tasks, and exit non-zero (the installer shows the log path).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AppDir,
    [ValidateSet("enforce", "balanced", "audit_only")][string]$PolicyMode = "balanced",
    [switch]$RegisterTasks,
    [string]$TaskUser,
    [ValidateRange(1, 65535)][int]$ApiPort = 8000,
    [switch]$PreserveConfig,
    [switch]$SkipManifest,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

$layout = Get-UALayout -AppDir $AppDir
$statePath = Join-Path $layout.RollbackDir "upgrade_state.json"
$state = $null
if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
}
$tasksExist = @(Get-UATaskNames | Where-Object { $null -ne (Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue) }).Count -gt 0
$layoutExistedAtStart = Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf

function Invoke-Script {
    param([string]$Name, [string[]]$Arguments)
    $scriptPath = Join-Path $PSScriptRoot $Name
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath @Arguments 2>&1 |
            ForEach-Object { Write-UALog -LogPath $LogPath -Message "    $_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) { throw "$Name failed with exit code $code." }
}

function Invoke-Rollback {
    param([string]$Reason)
    Write-UALog -LogPath $LogPath -Message "[ROLLBACK] $Reason"
    try { Stop-UARuntime -AppDir $layout.AppDir -LogPath $LogPath | Out-Null } catch { Write-UALog -LogPath $LogPath -Message "[WARN] $_" }

    if ($null -eq $state) {
        if (-not $tasksExist) {
            Restore-UATaskXmlSnapshots -ExpectedTaskNames @() -LogPath $LogPath | Out-Null
        }
        if (-not $layoutExistedAtStart -and (Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf)) {
            Remove-Item -LiteralPath $layout.LayoutFile -Force -ErrorAction SilentlyContinue
        }
        Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Fresh install: nothing to restore. Fix the reported problem and re-run setup."
        return
    }
    $snapshot = $state.snapshot_dir
    if ($snapshot -and (Test-Path -LiteralPath (Join-Path $snapshot "code\usb_analyzer"))) {
        Remove-Item -LiteralPath $layout.PackageDir -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath (Join-Path $snapshot "code\usb_analyzer") -Destination $layout.CodeDir -Recurse -Force
        Copy-Item -LiteralPath (Join-Path $snapshot "code\pyproject.toml") -Destination $layout.Pyproject -Force
        foreach ($item in @("deploy", "start_usb_analyzer.bat", "stop_usb_analyzer.bat", "MANIFEST.sha256", "usb_analyzer_layout.cmd")) {
            $source = Join-Path $snapshot $item
            $destItem = Join-Path $layout.AppDir $item
            if (Test-Path -LiteralPath $source) {
                if (Test-Path -LiteralPath $destItem -PathType Container) {
                    Remove-Item -LiteralPath $destItem -Recurse -Force -ErrorAction SilentlyContinue
                }
                Copy-Item -LiteralPath $source -Destination $destItem -Recurse -Force
            }
        }
        $layoutSnap = Join-Path $snapshot "usb_analyzer_layout.cmd"
        if (-not (Test-Path -LiteralPath $layoutSnap -PathType Leaf) -and (Test-Path -LiteralPath $layout.LayoutFile -PathType Leaf)) {
            Remove-Item -LiteralPath $layout.LayoutFile -Force -ErrorAction SilentlyContinue
        }
        Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Restored previous program code ($($state.from_version))."
    }
    if (Test-Path -LiteralPath $layout.VenvPrevious) {
        if (Test-Path -LiteralPath $layout.VenvDir) { Remove-Item -LiteralPath $layout.VenvDir -Recurse -Force }
        Rename-Item -LiteralPath $layout.VenvPrevious -NewName (Split-Path -Leaf $layout.VenvDir)
        Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Restored previous virtual environment."
    }
    $dbPython = if (Test-Path -LiteralPath $layout.VenvPython -PathType Leaf) {
        $layout.VenvPython
    } else {
        try { Find-UABasePython -Helper $layout.Helper -LogPath $LogPath } catch { $null }
    }
    if ($state.backup_path -and $dbPython) {
        $now = Invoke-UAHelper -Python $dbPython -Helper $layout.Helper -Arguments @("schema-version", "--db", $state.database_path)
        $schemaNow = if ($now.Json) { $now.Json.user_version } else { $null }
        if ($schemaNow -ne $state.schema_before) {
            $restore = Invoke-UAHelper -Python $dbPython -Helper $layout.Helper -Arguments @("restore-db", "--db", $state.database_path, "--backup", $state.backup_path)
            Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Database restore: $($restore.Raw)"
        } else {
            Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Schema unchanged ($schemaNow); live database kept. Backup: $($state.backup_path)"
        }
    }
    $tasksSnapDir = if ($state.PSObject.Properties.Name -contains "tasks_snapshot") { $state.tasks_snapshot } else { $null }
    $expectedTasks = if (($state.PSObject.Properties.Name -contains "task_names") -and $null -ne $state.task_names) {
        @($state.task_names)
    } elseif ($state.tasks_present) {
        @(Get-UATaskNames)
    } else {
        @()
    }
    Restore-UATaskXmlSnapshots -SnapshotDir $tasksSnapDir -ExpectedTaskNames $expectedTasks -LogPath $LogPath | Out-Null
    if ($state.tasks_present -or $expectedTasks.Count -gt 0) {
        $toStart = if ($expectedTasks.Count -gt 0) { $expectedTasks } else { @(Get-UATaskNames) }
        foreach ($taskName in $toStart) {
            Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        }
        Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Restarted the previous Scheduled Tasks."
    }
    Write-UALog -LogPath $LogPath -Message "[ROLLBACK] Done. Restored previous code, layout, Scheduled Tasks, and database state."
}

try {
    # 1. Bundle integrity.
    if (Test-Path -LiteralPath $layout.Manifest -PathType Leaf) {
        $basePython = Find-UABasePython -Helper $layout.Helper -LogPath $LogPath
        if (-not $SkipManifest) {
            $manifest = Invoke-UAHelper -Python $basePython -Helper $layout.Helper -Arguments @("verify-manifest", "--root", $layout.AppDir, "--manifest", $layout.Manifest)
            if ($manifest.ExitCode -ne 0) {
                throw "Bundle integrity check failed against MANIFEST.sha256: $($manifest.Raw)"
            }
            Write-UALog -LogPath $LogPath -Message "[+] MANIFEST.sha256 verified ($($manifest.Json.checked) files)."
        }
    } elseif (-not $SkipManifest) {
        throw "MANIFEST.sha256 is missing from $($layout.AppDir); refusing to install an unverifiable bundle (pass -SkipManifest for developer checkouts)."
    }

    # 2. Virtual environment (rebuilds when version/requirements/interpreter changed).
    $bootstrapArgs = @("-RepoRoot", $layout.AppDir, "-KeepPrevious")
    if ($LogPath) { $bootstrapArgs += @("-LogPath", $LogPath) }
    Invoke-Script -Name "bootstrap_venv.ps1" -Arguments $bootstrapArgs

    # 3. Precompile so the runtime never writes __pycache__ under Program Files.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $layout.VenvPython -m compileall -q $layout.PackageDir 2>&1 | ForEach-Object { Write-UALog -LogPath $LogPath -Message "    $_" }
    $compileCode = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($compileCode -ne 0) { throw "Bytecode compilation failed (exit $compileCode)." }

    # 4. Tasks / migration / health (preserve prior operator configuration on upgrade).
    $effectivePolicy = $PolicyMode
    $effectivePort = $ApiPort
    $effectiveHost = "127.0.0.1"
    $effectiveRunAsSystem = $false
    $effectiveDataDir = $null
    if ($null -ne $state -and ($PreserveConfig -or (-not $PSBoundParameters.ContainsKey("PolicyMode") -and -not $PSBoundParameters.ContainsKey("ApiPort")))) {
        if (($state.PSObject.Properties.Name -contains "policy_mode") -and $state.policy_mode) { $effectivePolicy = [string]$state.policy_mode }
        if (($state.PSObject.Properties.Name -contains "api_port") -and $state.api_port) { $effectivePort = [int]$state.api_port }
        if (($state.PSObject.Properties.Name -contains "api_host") -and $state.api_host) { $effectiveHost = [string]$state.api_host }
        if (($state.PSObject.Properties.Name -contains "run_as_system") -and $state.run_as_system) { $effectiveRunAsSystem = [bool]$state.run_as_system }
        if (($state.PSObject.Properties.Name -contains "task_data_dir") -and $state.task_data_dir) { $effectiveDataDir = [string]$state.task_data_dir }
    } elseif ($null -ne $state) {
        if (-not $PSBoundParameters.ContainsKey("PolicyMode") -and ($state.PSObject.Properties.Name -contains "policy_mode") -and $state.policy_mode) { $effectivePolicy = [string]$state.policy_mode }
        if (-not $PSBoundParameters.ContainsKey("ApiPort") -and ($state.PSObject.Properties.Name -contains "api_port") -and $state.api_port) { $effectivePort = [int]$state.api_port }
        if (($state.PSObject.Properties.Name -contains "api_host") -and $state.api_host) { $effectiveHost = [string]$state.api_host }
        if (($state.PSObject.Properties.Name -contains "run_as_system") -and $state.run_as_system) { $effectiveRunAsSystem = [bool]$state.run_as_system }
        if (($state.PSObject.Properties.Name -contains "task_data_dir") -and $state.task_data_dir) { $effectiveDataDir = [string]$state.task_data_dir }
    }
    $serviceArgs = @("-RepoRoot", $layout.AppDir, "-PolicyMode", $effectivePolicy, "-ApiHost", $effectiveHost, "-ApiPort", [string]$effectivePort)
    if ($effectiveDataDir) {
        $serviceArgs += @("-DataDir", $effectiveDataDir)
    } else {
        $serviceArgs += "-UseLocalAppData"
    }
    if ($effectiveRunAsSystem) { $serviceArgs += "-RunAsSystem" }
    if ($TaskUser) { $serviceArgs += @("-TaskUser", $TaskUser) }
    if ($LogPath) { $serviceArgs += @("-LogPath", $LogPath) }
    if ($RegisterTasks -or $tasksExist) {
        if (-not $RegisterTasks) {
            Write-UALog -LogPath $LogPath -Message "[*] Scheduled Tasks from the previous installation exist; refreshing them for the new version."
        }
        Invoke-Script -Name "install_service.ps1" -Arguments $serviceArgs
    } else {
        $target = Resolve-UATargetUser -TaskUser $TaskUser -LogPath $LogPath
        $dataDir = Resolve-UADataDir -AppDir $layout.AppDir -UseLocalAppData -Target $target
        $paths = Get-UADataPaths -DataDir $dataDir
        if (Test-Path -LiteralPath $paths.DatabasePath -PathType Leaf) {
            Set-UAProcessEnvironment -Paths $paths -CodeDir $layout.CodeDir -ApiHost $effectiveHost -ApiPort $effectivePort
            $env:PYTHONDONTWRITEBYTECODE = "1"
            $code = Invoke-UAMigrationPreflight -Python $layout.VenvPython -LogPath $LogPath
            if ($code -ne 0) { throw "Database migration preflight failed (exit $code)." }
            if ($target -and -not $target.IsCurrent) { Grant-UATargetUserAccess -Path $dataDir -Target $target -LogPath $LogPath }
        } else {
            Write-UALog -LogPath $LogPath -Message "[*] No database yet at $($paths.DatabasePath); it is created on first start in the user's context."
        }
        $layoutFile = Write-UALayoutFile -AppDir $layout.AppDir -Mode "installed" -DataMode "localappdata" -ApiHost $effectiveHost -ApiPort $effectivePort
        Write-UALog -LogPath $LogPath -Message "[+] Launcher layout written to $layoutFile (data: %LOCALAPPDATA%\USBAnalyzer)"
    }
} catch {
    Write-UALog -LogPath $LogPath -Message "[ERROR] $_"
    Invoke-Rollback -Reason "post-install step failed"
    exit 1
}

# 5. Success: discard rollback material (the pre-upgrade DB backup stays in <DataDir>\backups).
if (Test-Path -LiteralPath $layout.VenvPrevious) {
    Remove-Item -LiteralPath $layout.VenvPrevious -Recurse -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $layout.RollbackDir) {
    Remove-Item -LiteralPath $layout.RollbackDir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-UALog -LogPath $LogPath -Message "[OK] USB Analyzer post-install configuration complete."
exit 0
