@echo off
setlocal EnableExtensions
title USB Analyzer - Stop Protection
cd /d "%~dp0"

rem 1. Locate Python virtual environment (prefer code\.venv, fall back to root venv or .venv)
set "PYTHON_EXE="
if exist "%~dp0code\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0code\.venv\Scripts\python.exe"
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
) else if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
)

if not defined PYTHON_EXE (
    echo [ERROR] Python virtual environment not found.
    echo         Checked:
    echo           - "%~dp0code\.venv\Scripts\python.exe"
    echo           - "%~dp0venv\Scripts\python.exe"
    echo           - "%~dp0.venv\Scripts\python.exe"
    exit /b 1
)

if defined PYTHONPATH (
    set "PYTHONPATH=%~dp0code;%PYTHONPATH%"
) else (
    set "PYTHONPATH=%~dp0code"
)

echo [*] Stopping USB Analyzer background service...
"%PYTHON_EXE%" -m usb_analyzer.service stop
set "STOP_EXIT=%errorlevel%"
if not "%STOP_EXIT%"=="0" (
    echo [ERROR] usb_analyzer.service stop exited with code %STOP_EXIT%.
    exit /b %STOP_EXIT%
)

rem 2. Verify remaining API and PID state honestly
"%PYTHON_EXE%" -c "import json, sys; from usb_analyzer.service import get_service_status; st = get_service_status(); still_up = bool(st['api_active'] or any(st['running_pids'].values())); print('[CHECK] Post-stop status:', json.dumps({'status': st['status'], 'api_active': st['api_active'], 'monitor_active': st['monitor_active'], 'running_pids': st['running_pids']})); (print('[ERROR] USB Analyzer processes remain active. If running elevated or via Scheduled Tasks, run stop_usb_analyzer.bat as Administrator or use deploy\\windows\\uninstall_service.ps1.'), sys.exit(1)) if still_up else print('[OK] USB Analyzer background processes are stopped.')"
exit /b %errorlevel%
