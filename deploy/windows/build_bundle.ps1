<#
.SYNOPSIS
    Build a clean standalone Windows deployment bundle and optional offline wheelhouse + Inno Setup installer.

.DESCRIPTION
    Stages a clean distribution directory at dist\usb-analyzer-win64\ containing:
      - Prebuilt Vite offline dashboard (code\usb_analyzer\api\static\dist\)
      - USB Analyzer Python package sources (code\usb_analyzer\, code\pyproject.toml, code\.env.example)
      - Windows launchers and Scheduled Task / upgrade / uninstall scripts
      - Project documentation (README.md, docs\)
      - Optional offline Python wheelhouse (-IncludeWheelhouse)
      - SHA-256 integrity manifest (MANIFEST.sha256) covering every staged file, including wheels;
        post_install.ps1 verifies it (deploy\common\deploy_helpers.py verify-manifest) before
        creating the venv.  Integrity anchor for distribution is the Authenticode-signed installer.

    If Inno Setup 6 (ISCC.exe) is installed locally and -BuildInstaller is requested (or detected),
    compiles deploy\windows\usb_analyzer.iss into dist\usb-analyzer-setup-0.2.0.exe.
    Developer builds are unsigned unless Authenticode-signed separately in release automation.
#>

[CmdletBinding()]
param(
    [string]$OutDir,
    [switch]$IncludeWheelhouse,
    [switch]$SkipInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).Path
$stageDir = if ($OutDir) { [System.IO.Path]::GetFullPath($OutDir) } else { Join-Path $repoRoot "dist\usb-analyzer-win64" }
$codeDir = Join-Path $repoRoot "code"
$distIndex = Join-Path $codeDir "usb_analyzer\api\static\dist\index.html"

if (-not (Test-Path -LiteralPath (Join-Path $codeDir "pyproject.toml") -PathType Leaf)) {
    throw "Missing code\pyproject.toml under '$repoRoot'."
}

if (-not (Test-Path -LiteralPath $distIndex -PathType Leaf)) {
    Write-Host "[*] Prebuilt frontend missing; building via Vite..."
    Push-Location (Join-Path $codeDir "frontend")
    try {
        if (-not (Test-Path -LiteralPath "node_modules")) {
            npm ci
        }
        npm run build
    } finally {
        Pop-Location
    }
    if (-not (Test-Path -LiteralPath $distIndex -PathType Leaf)) {
        throw "Frontend build failed to generate '$distIndex'."
    }
}

Write-Host "[*] Staging Windows distribution bundle at: $stageDir"
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stageDir "code\usb_analyzer") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stageDir "deploy\windows") -Force | Out-Null

# Copy clean Python package (including prebuilt static/dist & rules) without bytecode caches
$sourcePkg = Join-Path $codeDir "usb_analyzer"
$destPkg = Join-Path $stageDir "code\usb_analyzer"
Copy-Item -Path (Join-Path $sourcePkg "*") -Destination $destPkg -Recurse -Force
Get-ChildItem -Path $destPkg -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Get-ChildItem -Path $destPkg -Recurse -File -Include "*.pyc", "*.pyo" | Remove-Item -Force

Copy-Item -LiteralPath (Join-Path $codeDir "pyproject.toml") -Destination (Join-Path $stageDir "code\pyproject.toml") -Force
Copy-Item -LiteralPath (Join-Path $codeDir ".env.example") -Destination (Join-Path $stageDir "code\.env.example") -Force
if (Test-Path -LiteralPath (Join-Path $codeDir "uv.lock")) {
    Copy-Item -LiteralPath (Join-Path $codeDir "uv.lock") -Destination (Join-Path $stageDir "code\uv.lock") -Force
}

Copy-Item -Path (Join-Path $repoRoot "deploy\windows\*.ps1") -Destination (Join-Path $stageDir "deploy\windows") -Force
Copy-Item -Path (Join-Path $repoRoot "deploy\windows\*.psm1") -Destination (Join-Path $stageDir "deploy\windows") -Force
New-Item -ItemType Directory -Path (Join-Path $stageDir "deploy\common") -Force | Out-Null
Copy-Item -Path (Join-Path $repoRoot "deploy\common\*.py") -Destination (Join-Path $stageDir "deploy\common") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "deploy\windows\usb_analyzer.iss") -Destination (Join-Path $stageDir "deploy\windows\usb_analyzer.iss") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "start_usb_analyzer.bat") -Destination $stageDir -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "stop_usb_analyzer.bat") -Destination $stageDir -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination $stageDir -Force

if (Test-Path -LiteralPath (Join-Path $repoRoot "docs")) {
    Copy-Item -Path (Join-Path $repoRoot "docs") -Destination (Join-Path $stageDir "docs") -Recurse -Force
}

if ($IncludeWheelhouse) {
    $wheelDir = Join-Path $stageDir "wheels"
    New-Item -ItemType Directory -Path $wheelDir -Force | Out-Null
    $pythonCandidates = @(
        (Join-Path $repoRoot "code\.venv\Scripts\python.exe"),
        (Join-Path $repoRoot "venv\Scripts\python.exe"),
        (Join-Path $repoRoot ".venv\Scripts\python.exe")
    )
    $pyExe = $pythonCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $pyExe) {
        throw "Cannot build offline wheelhouse: no virtual environment python.exe found."
    }
    $buildDir = Join-Path $codeDir "build"
    if (Test-Path -LiteralPath $buildDir) {
        Remove-Item -LiteralPath $buildDir -Recurse -Force
    }
    Get-ChildItem -LiteralPath $codeDir -Directory -Filter "*.egg-info" | Remove-Item -Recurse -Force
    $uvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($uvCmd) {
        Write-Host "[*] Building wheel with uv build..."
        & $uvCmd.Source build --wheel --directory $codeDir --out-dir $wheelDir
    }
    $hasPip = & $pyExe -m pip --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[*] Collecting dependency wheels into $wheelDir..."
        & $pyExe -m pip wheel --wheel-dir $wheelDir $codeDir
    } else {
        Write-Warning "pip is not installed in $pyExe; staged project wheel only (install pip or run uv sync online)."
    }
    # Record the interpreter ABI the wheels were built for; preinstall/bootstrap refuse a mismatch
    # instead of failing half-way through an offline pip install.
    $abiJson = & $pyExe -c "import json, sys, sysconfig; print(json.dumps({'python': f'{sys.version_info.major}.{sys.version_info.minor}', 'platform': sysconfig.get_platform()}))"
    if ($LASTEXITCODE -ne 0 -or -not $abiJson) {
        throw "Could not determine the wheelhouse Python ABI from $pyExe."
    }
    Set-Content -LiteralPath (Join-Path $wheelDir "wheelhouse.json") -Value $abiJson -Encoding ASCII
    if (-not (Get-ChildItem -LiteralPath $wheelDir -Filter "usb_analyzer-*.whl" -File)) {
        throw "Offline wheelhouse has no usb_analyzer-*.whl project wheel; offline installs would fail."
    }
}

# Write deterministic relative SHA-256 manifest
$manifestPath = Join-Path $stageDir "MANIFEST.sha256"
$manifestLines = Get-ChildItem -Path $stageDir -Recurse -File |
    Where-Object { $_.FullName -ne $manifestPath } |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
        $rel = $_.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
        "$hash  $rel"
    }
Set-Content -LiteralPath $manifestPath -Value $manifestLines -Encoding ASCII

Write-Host "[OK] Windows standalone bundle staged at: $stageDir"
Write-Host "     Files hashed in MANIFEST.sha256: $($manifestLines.Count)"

if (-not $SkipInstaller) {
    $isccCandidates = @(
        (Get-Command iscc -ErrorAction SilentlyContinue | ForEach-Object { $_.Source }),
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }
    $isccExe = $isccCandidates | Select-Object -First 1
    if ($isccExe) {
        $issPath = Join-Path $PSScriptRoot "usb_analyzer.iss"
        Write-Host "[*] Compiling Inno Setup installer via $isccExe..."
        & $isccExe "/DStageDir=$stageDir" "/DOutDir=$(Join-Path $repoRoot 'dist')" $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC.exe failed with exit code $LASTEXITCODE."
        }
        Write-Host "[OK] Inno Setup installer compiled under $(Join-Path $repoRoot 'dist') (unsigned developer build)."
    } else {
        Write-Host "[INFO] Inno Setup 6 (ISCC.exe) not found on this host; skipped .exe compilation."
        Write-Host "       To compile later: ISCC.exe `"/DStageDir=$stageDir`" `"$PSScriptRoot\usb_analyzer.iss`""
    }
}

exit 0
