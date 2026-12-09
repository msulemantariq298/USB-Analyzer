<#
.SYNOPSIS
    Scheduled Task entry point that runs one USB Analyzer component with a consistent environment.

.DESCRIPTION
    Registered by install_service.ps1 as the action of the USBAnalyzerAPI / USBAnalyzerMonitor
    Scheduled Tasks.  Exports every USB_ANALYZER_* path explicitly (so a task never falls back to
    <install dir>\data under Program Files), disables runtime bytecode writes under Program Files,
    and appends the interpreter's stdout/stderr to <LogDir>\<component>.task.log (rotated at 10 MB)
    so start-up failures that happen before application logging is configured are visible.

    Application logs remain <LogDir>\usb-analyzer-api.log and <LogDir>\monitor.log.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet("api", "monitor")][string]$Component,
    [Parameter(Mandatory = $true)][string]$AppDir,
    [Parameter(Mandatory = $true)][string]$PythonPath,
    [Parameter(Mandatory = $true)][string]$DataDir,
    [string]$ApiHost = "127.0.0.1",
    [ValidateRange(1, 65535)][int]$ApiPort = 8000,
    [ValidateSet("enforce", "balanced", "audit_only")][string]$PolicyMode = "balanced"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "UsbAnalyzerDeploy.psm1") -Force

$codeDir = Join-Path $AppDir "code"
$paths = Get-UADataPaths -DataDir $DataDir
Set-UAProcessEnvironment -Paths $paths -CodeDir $codeDir -ApiHost $ApiHost -ApiPort $ApiPort -PolicyMode $PolicyMode
$env:USB_ANALYZER_AUTH_ENABLED = "true"
$env:USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN = "false"
$env:USB_ANALYZER_ALLOW_DEV_ORIGINS = "false"
$env:USB_ANALYZER_ENFORCEMENT_DRY_RUN = "false"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:PYTHONUNBUFFERED = "1"

New-Item -ItemType Directory -Path $paths.LogDir -Force | Out-Null
$taskLog = Join-Path $paths.LogDir "$Component.task.log"
if ((Test-Path -LiteralPath $taskLog) -and ((Get-Item -LiteralPath $taskLog).Length -gt 10MB)) {
    Move-Item -LiteralPath $taskLog -Destination "$taskLog.1" -Force
}

$arguments = if ($Component -eq "api") {
    @("-m", "uvicorn", "usb_analyzer.api.main:app", "--host", $ApiHost, "--port", [string]$ApiPort)
} else {
    @("-m", "usb_analyzer.device_monitor.windows")
}

Set-Location -LiteralPath $AppDir
Add-Content -LiteralPath $taskLog -Encoding UTF8 -Value ("{0} [run_component] starting {1}: {2} {3}" -f (Get-Date).ToString("o"), $Component, $PythonPath, ($arguments -join " "))

# Native stderr must not become a terminating error under Windows PowerShell 5.1.
$ErrorActionPreference = "Continue"
& $PythonPath @arguments 2>&1 | ForEach-Object { "$_" } | Out-File -LiteralPath $taskLog -Append -Encoding utf8
$exitCode = $LASTEXITCODE
Add-Content -LiteralPath $taskLog -Encoding UTF8 -Value ("{0} [run_component] {1} exited with code {2}" -f (Get-Date).ToString("o"), $Component, $exitCode)
exit $exitCode
