<#
.SYNOPSIS
  Run every quality gate: ruff, mypy, bandit, pip-audit, pytest (+ branch coverage), frontend tsc/biome/vitest/dist-freshness.
.EXAMPLE
  powershell -File scripts\run_all_checks.ps1 [-SkipFrontend] [-SkipE2E]
  Env: $env:PYTHON overrides the interpreter (default: ..\venv\Scripts\python.exe, .\.venv\Scripts\python.exe, else python).
#>
param([switch]$SkipFrontend, [switch]$SkipE2E)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$py = $env:PYTHON
if (-not $py) {
  $candidates = @(
    (Join-Path (Get-Location) '..\venv\Scripts\python.exe'),
    (Join-Path (Get-Location) '.venv\Scripts\python.exe')
  )
  $py = ($candidates | Where-Object { Test-Path $_ } | Select-Object -First 1)
  if (-not $py) { $py = 'python' }
}
$failed = New-Object System.Collections.Generic.List[string]
function Invoke-Gate([string]$Name, [scriptblock]$Cmd) {
  Write-Host "`n=== $Name ==="
  & $Cmd
  if ($LASTEXITCODE -eq 0) { Write-Host "--- PASS: $Name" } else { Write-Host "--- FAIL: $Name"; $script:failed.Add($Name) }
}
Invoke-Gate 'ruff'      { & $py -m ruff check --no-cache . }
Invoke-Gate 'mypy'      { & $py -m mypy --ignore-missing-imports usb_analyzer }
Invoke-Gate 'bandit'    { & $py -m bandit -r usb_analyzer -ll -q }
Invoke-Gate 'pip-audit' { & $py -m pip_audit --desc on }
$extra = @(); if ($SkipE2E) { $extra += '--ignore=tests/test_e2e_browser.py' }
Invoke-Gate 'pytest'    { & $py -W error::ResourceWarning -m pytest tests --cov=usb_analyzer --cov-branch --cov-report=term-missing -q -rs -p no:cacheprovider @extra }
if (-not $SkipFrontend) {
  Invoke-Gate 'frontend-typecheck' { npm --prefix frontend exec -- tsc --noEmit }
  Invoke-Gate 'frontend-lint'      { npm --prefix frontend exec -- biome check src }
  Invoke-Gate 'frontend-test'      { npm --prefix frontend exec -- vitest run }
  Invoke-Gate 'frontend-dist-freshness' {
    $tempDist = Join-Path ([System.IO.Path]::GetTempPath()) ("usb-analyzer-dist-" + [Guid]::NewGuid().ToString('N'))
    try {
      npm --prefix frontend exec -- vite build --outDir $tempDist --emptyOutDir
      if ($LASTEXITCODE -ne 0) { return }
      & $py -c "
import hashlib, sys
from pathlib import Path
committed = Path('usb_analyzer/api/static/dist')
built = Path(sys.argv[1])
if not committed.is_dir():
    raise SystemExit('Committed static/dist directory is missing')
c_files = {p.relative_to(committed).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in committed.rglob('*') if p.is_file()}
b_files = {p.relative_to(built).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in built.rglob('*') if p.is_file()}
if set(c_files) != set(b_files):
    missing = sorted(set(b_files) - set(c_files))
    extra = sorted(set(c_files) - set(b_files))
    raise SystemExit(f'static/dist path mismatch: missing={missing} extra={extra}')
diffs = [k for k in sorted(c_files) if c_files[k] != b_files[k]]
if diffs:
    raise SystemExit(f'static/dist content drift in {len(diffs)} file(s): {diffs[:5]}')
print(f'Verified static/dist freshness ({len(c_files)} files match Vite build)')
" $tempDist
    } finally {
      if (Test-Path $tempDist) { Remove-Item -Recurse -Force $tempDist }
    }
  }
}
if ($failed.Count -gt 0) { Write-Host "`nFAILED: $($failed -join ', ')"; exit 1 }
Write-Host "`nALL CHECKS PASSED"
