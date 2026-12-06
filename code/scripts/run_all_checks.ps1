<#
.SYNOPSIS
  Run every quality gate: ruff, mypy, bandit, pytest, frontend typecheck/lint/test/build.
.EXAMPLE
  powershell -File scripts\run_all_checks.ps1 [-SkipFrontend] [-SkipE2E]
  Env: $env:PYTHON overrides the interpreter (default: ..\venv\Scripts\python.exe, else python).
#>
param([switch]$SkipFrontend, [switch]$SkipE2E)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$py = $env:PYTHON
if (-not $py) {
  $venv = Join-Path (Get-Location) '..\venv\Scripts\python.exe'
  $py = if (Test-Path $venv) { $venv } else { 'python' }
}
$failed = New-Object System.Collections.Generic.List[string]
function Invoke-Gate([string]$Name, [scriptblock]$Cmd) {
  Write-Host "`n=== $Name ==="
  & $Cmd
  if ($LASTEXITCODE -eq 0) { Write-Host "--- PASS: $Name" } else { Write-Host "--- FAIL: $Name"; $script:failed.Add($Name) }
}
Invoke-Gate 'ruff'   { & $py -m ruff check --no-cache . }
Invoke-Gate 'mypy'   { & $py -m mypy --ignore-missing-imports usb_analyzer }
Invoke-Gate 'bandit' { & $py -m bandit -r usb_analyzer -ll -q }
$extra = @(); if ($SkipE2E) { $extra += '--ignore=tests/test_e2e_browser.py' }
Invoke-Gate 'pytest' { & $py -m pytest tests -q -rs -p no:cacheprovider @extra }
if (-not $SkipFrontend) {
  Invoke-Gate 'frontend-typecheck' { npm --prefix frontend run typecheck }
  Invoke-Gate 'frontend-lint'      { npm --prefix frontend run lint }
  Invoke-Gate 'frontend-test'      { npm --prefix frontend test }
  Invoke-Gate 'frontend-build'     { npm --prefix frontend run build }
}
if ($failed.Count -gt 0) { Write-Host "`nFAILED: $($failed -join ', ')"; exit 1 }
Write-Host "`nALL CHECKS PASSED"
