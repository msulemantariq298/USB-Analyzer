@echo off
rem Stop USB Analyzer. Paths resolve relative to this script (%~dp0) and are always quoted.
setlocal EnableExtensions DisableDelayedExpansion
title USB Analyzer - Stop Protection
set "UA_ROOT=%~dp0"
cd /d "%UA_ROOT%"

rem 0. Installed layout: same data dir / port as the Scheduled Tasks.
if exist "%UA_ROOT%usb_analyzer_layout.cmd" call "%UA_ROOT%usb_analyzer_layout.cmd"
if /i "%USB_ANALYZER_LAYOUT_DATA%"=="localappdata" if not defined USB_ANALYZER_DATA_DIR set "USB_ANALYZER_DATA_DIR=%LOCALAPPDATA%\USBAnalyzer"
if /i "%USB_ANALYZER_LAYOUT_DATA%"=="explicit" if not defined USB_ANALYZER_DATA_DIR set "USB_ANALYZER_DATA_DIR=%USB_ANALYZER_LAYOUT_DATA_DIR%"
if defined USB_ANALYZER_LAYOUT_MODE set "PYTHONDONTWRITEBYTECODE=1"

if defined PYTHONPATH goto :pythonpath_append
set "PYTHONPATH=%UA_ROOT%code"
goto :pythonpath_done
:pythonpath_append
set "PYTHONPATH=%UA_ROOT%code;%PYTHONPATH%"
:pythonpath_done

rem 1. Locate a healthy 64-bit Python 3.11+ venv with dependencies installed (prefer code\.venv, then root venv or .venv)
set "PYTHON_EXE="
for %%D in ("%UA_ROOT%code\.venv\Scripts\python.exe" "%UA_ROOT%venv\Scripts\python.exe" "%UA_ROOT%.venv\Scripts\python.exe") do (
    if not defined PYTHON_EXE if exist "%%~fD" (
        "%%~fD" -c "import sys, struct, httpx, fastapi, yara_x, psutil, usb_analyzer.service; sys.exit(0 if sys.version_info >= (3, 11) and struct.calcsize('P') == 8 else 1)" >nul 2>&1
        if not errorlevel 1 set "PYTHON_EXE=%%~fD"
    )
)
if defined PYTHON_EXE goto :have_python
echo [ERROR] Healthy Python virtual environment not found.
echo         Checked:
echo           - "%UA_ROOT%code\.venv\Scripts\python.exe"
echo           - "%UA_ROOT%venv\Scripts\python.exe"
echo           - "%UA_ROOT%.venv\Scripts\python.exe"
exit /b 1

:have_python

rem 2. Scheduled-task layout: end the tasks first so Task Scheduler does not restart them.
if /i not "%USB_ANALYZER_LAYOUT_MODE%"=="scheduled-tasks" goto :stop_processes
echo [*] Ending USB Analyzer Scheduled Tasks (requires an Administrator prompt)...
schtasks /End /TN "USBAnalyzerMonitor" >nul 2>&1
schtasks /End /TN "USBAnalyzerAPI" >nul 2>&1

:stop_processes
echo [*] Stopping USB Analyzer background service...
"%PYTHON_EXE%" -m usb_analyzer.service stop
set "STOP_EXIT=%errorlevel%"
if not "%STOP_EXIT%"=="0" (
    echo [ERROR] usb_analyzer.service stop exited with code %STOP_EXIT%.
    exit /b %STOP_EXIT%
)

rem 3. Verify remaining API and PID state honestly
"%PYTHON_EXE%" "%UA_ROOT%deploy\common\launcher_check.py" --expect-stopped
exit /b %errorlevel%
