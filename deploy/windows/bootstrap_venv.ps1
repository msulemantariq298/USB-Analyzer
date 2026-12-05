<#
.SYNOPSIS
    Create code\.venv and install USB Analyzer dependencies during Windows standalone installation.

.DESCRIPTION
    Locates Python 3.11+ on the host, creates <RepoRoot>\code\.venv if absent, and installs
    USB Analyzer from <RepoRoot>\wheels (offline) if present, otherwise from <RepoRoot>\code.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$resolvedRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$codeDir = Join-Path $resolvedRoot "code"
$venvDir = Join-Path $codeDir ".venv"
$venvPython = Join-Path $venvDir "Scripts\python.exe"
$wheelDir = Join-Path $resolvedRoot "wheels"

if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
    Write-Host "[*] Virtual environment already present at $venvPython"
    exit 0
}

$basePython = $null
foreach ($candidate in @("python", "python3")) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) {
        & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $basePython = $cmd.Source
            break
        }
    }
}

if (-not $basePython) {
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $resolved = & $pyLauncher.Source -3 -c "import sys; print(sys.executable) if sys.version_info >= (3, 11) else sys.exit(1)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $resolved) {
            $basePython = ($resolved | Select-Object -First 1).Trim()
        }
    }
}

if (-not $basePython) {
    throw "Python 3.11+ is required on PATH (or py launcher) to initialize USB Analyzer virtualenv."
}

Write-Host "[*] Creating virtual environment at $venvDir using $basePython..."
& $basePython -m venv $venvDir
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    throw "Failed to create Python virtual environment at $venvDir."
}

if (Test-Path -LiteralPath $wheelDir -PathType Container) {
    Write-Host "[*] Installing USB Analyzer offline from $wheelDir..."
    & $venvPython -m pip install --no-index --find-links $wheelDir usb-analyzer
} else {
    Write-Host "[*] Installing USB Analyzer from $codeDir..."
    & $venvPython -m pip install $codeDir
}

if ($LASTEXITCODE -ne 0) {
    throw "pip install inside $venvDir failed with exit code $LASTEXITCODE."
}

Write-Host "[OK] Initialized USB Analyzer virtual environment at $venvPython"
exit 0
