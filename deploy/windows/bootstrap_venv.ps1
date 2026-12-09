<#
.SYNOPSIS
    Create or upgrade <RepoRoot>\code\.venv and install USB Analyzer dependencies.

.DESCRIPTION
    * Preflight: locates a 64-bit (x64) Python >= 3.11 (and, for an offline wheelhouse, the exact
      MAJOR.MINOR the wheels were built for) and fails with an actionable message otherwise.
    * Upgrade-aware: the venv carries a fingerprint (pyproject.toml hash, wheelhouse hash, base
      interpreter version).  When the fingerprint changes - new version, new requirements, new
      wheelhouse, different Python - the venv is rebuilt instead of being silently skipped.
    * Safe swap: the old venv is renamed to code\.venv.previous, a fresh venv is built at the final
      path, smoke-tested, and only then is the previous one discarded.  On any failure the previous
      venv is put back.  -KeepPrevious leaves code\.venv.previous for the caller's rollback.
    * Offline: when <RepoRoot>\wheels exists, installs with
      `pip install --no-index --find-links <wheels>` (no network access).

    USB Analyzer processes must be stopped first (preinstall.ps1 / install_service.ps1 do this);
    a running interpreter locks the venv files.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RepoRoot,
    [string]$PythonPath,
    [switch]$Force,
    [switch]$KeepPrevious,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments, [string]$What)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-UALog -LogPath $LogPath -Message "    $_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        throw "$What failed with exit code $code."
    }
}

$layout = Get-UALayout -AppDir (Resolve-Path -LiteralPath $RepoRoot).Path
if (-not (Test-Path -LiteralPath $layout.Pyproject -PathType Leaf)) {
    throw "Invalid application root '$($layout.AppDir)': missing code\pyproject.toml."
}
if (-not (Test-Path -LiteralPath $layout.Helper -PathType Leaf)) {
    throw "Missing deployment helper '$($layout.Helper)'. Rebuild the bundle with deploy\windows\build_bundle.ps1."
}

$projectVersion = Get-UAProjectVersion -PyprojectPath $layout.Pyproject
$offline = Test-Path -LiteralPath $layout.WheelDir -PathType Container
$requireMinor = ""
if ($offline -and (Test-Path -LiteralPath $layout.WheelInfo -PathType Leaf)) {
    $info = Get-Content -LiteralPath $layout.WheelInfo -Raw | ConvertFrom-Json
    if ($info.PSObject.Properties.Name -contains "python") { $requireMinor = [string]$info.python }
}

$basePython = Find-UABasePython -Helper $layout.Helper -ExplicitPython $PythonPath -RequireMinor $requireMinor -LogPath $LogPath
$baseInfo = (Invoke-UAHelper -Python $basePython -Helper $layout.Helper -Arguments @("preflight", "--require-x64")).Json

# Fingerprint of everything that determines the venv contents.
$fingerprintParts = New-Object System.Collections.Generic.List[string]
$fingerprintParts.Add("pyproject=" + (Get-FileSha256 -Path $layout.Pyproject))
$fingerprintParts.Add("python=" + $baseInfo.version + "/" + $baseInfo.platform)
$fingerprintParts.Add("mode=" + $(if ($offline) { "offline" } else { "online" }))
if ($offline) {
    foreach ($wheel in @(Get-ChildItem -LiteralPath $layout.WheelDir -File -Filter "*.whl" | Sort-Object Name)) {
        $fingerprintParts.Add("wheel=" + $wheel.Name + ":" + (Get-FileSha256 -Path $wheel.FullName))
    }
}
$fingerprintText = $fingerprintParts -join "`n"
$fingerprint = [BitConverter]::ToString(
    [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($fingerprintText))
).Replace("-", "").ToLowerInvariant()
$stampPath = Join-Path $layout.VenvDir "usb_analyzer_venv.json"
$smokeImports = "import fastapi, uvicorn, httpx, psutil, pydantic_settings, yara_x, win32api, wmi, usb_analyzer, usb_analyzer.core.config, usb_analyzer.core.database"

if (-not $Force -and (Test-Path -LiteralPath $layout.VenvPython -PathType Leaf) -and (Test-Path -LiteralPath $stampPath -PathType Leaf)) {
    $stamp = Get-Content -LiteralPath $stampPath -Raw | ConvertFrom-Json
    if ($stamp.fingerprint -eq $fingerprint) {
        $previousPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $layout.VenvPython -c $smokeImports 2>$null
        $smokeCode = $LASTEXITCODE
        $ErrorActionPreference = $previousPref
        if ($smokeCode -eq 0) {
            Write-UALog -LogPath $LogPath -Message "[*] Virtual environment is up to date ($($layout.VenvDir), version $($stamp.version))."
            exit 0
        }
        Write-UALog -LogPath $LogPath -Message "[WARN] Virtual environment fingerprint matches but imports fail; rebuilding."
    } else {
        Write-UALog -LogPath $LogPath -Message "[*] Virtual environment is outdated (version/requirements/interpreter changed); rebuilding."
    }
} elseif (Test-Path -LiteralPath $layout.VenvDir) {
    Write-UALog -LogPath $LogPath -Message "[*] Existing virtual environment has no fingerprint (legacy install) or -Force was given; rebuilding."
}

# Move the current venv aside (fails loudly if a running interpreter still holds it).
if (Test-Path -LiteralPath $layout.VenvPrevious) {
    Remove-Item -LiteralPath $layout.VenvPrevious -Recurse -Force
}
$hadPrevious = $false
if (Test-Path -LiteralPath $layout.VenvDir) {
    try {
        Rename-Item -LiteralPath $layout.VenvDir -NewName (Split-Path -Leaf $layout.VenvPrevious)
        $hadPrevious = $true
    } catch {
        throw "Cannot move the existing virtual environment aside ($($layout.VenvDir)). Stop USB Analyzer (stop_usb_analyzer.bat or uninstall_service.ps1) and retry. $_"
    }
}

try {
    Write-UALog -LogPath $LogPath -Message "[*] Creating virtual environment at $($layout.VenvDir) using $basePython..."
    Invoke-Native -Exe $basePython -Arguments @("-m", "venv", $layout.VenvDir) -What "python -m venv"

    if ($offline) {
        $requirement = if ($projectVersion) { "usb-analyzer==$projectVersion" } else { "usb-analyzer" }
        Write-UALog -LogPath $LogPath -Message "[*] Installing $requirement offline from $($layout.WheelDir) (--no-index)..."
        Invoke-Native -Exe $layout.VenvPython -Arguments @("-m", "pip", "install", "--no-index", "--find-links", $layout.WheelDir, $requirement) -What "offline pip install"
    } else {
        Write-UALog -LogPath $LogPath -Message "[*] Installing USB Analyzer and dependencies from $($layout.CodeDir) (network access required)..."
        Invoke-Native -Exe $layout.VenvPython -Arguments @("-m", "pip", "install", "--disable-pip-version-check", $layout.CodeDir) -What "pip install"
    }

    Invoke-Native -Exe $layout.VenvPython -Arguments @("-c", $smokeImports) -What "dependency import smoke test"

    $stampObject = [ordered]@{
        fingerprint  = $fingerprint
        version      = $projectVersion
        base_python  = $basePython
        python       = $baseInfo.version
        platform     = $baseInfo.platform
        offline      = [bool]$offline
        created_utc  = (Get-Date).ToUniversalTime().ToString("o")
    }
    $stampObject | ConvertTo-Json | Set-Content -LiteralPath $stampPath -Encoding UTF8
} catch {
    Write-UALog -LogPath $LogPath -Message "[ERROR] Virtual environment build failed: $_"
    if (Test-Path -LiteralPath $layout.VenvDir) {
        Remove-Item -LiteralPath $layout.VenvDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($hadPrevious) {
        Rename-Item -LiteralPath $layout.VenvPrevious -NewName (Split-Path -Leaf $layout.VenvDir)
        Write-UALog -LogPath $LogPath -Message "[*] Restored the previous virtual environment."
    }
    throw
}

if ($hadPrevious -and -not $KeepPrevious) {
    Remove-Item -LiteralPath $layout.VenvPrevious -Recurse -Force -ErrorAction SilentlyContinue
}

Write-UALog -LogPath $LogPath -Message "[OK] Virtual environment ready at $($layout.VenvPython) (version $projectVersion)."
exit 0
