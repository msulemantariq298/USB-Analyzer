@echo off
rem USB Analyzer launcher. All paths resolve relative to this script (%~dp0) and are quoted,
rem so installs under paths with spaces or parentheses work. The dashboard is opened only via
rem `python -m usb_analyzer.service open`, which mints a one-time launch ticket (never a bare URL).
setlocal EnableExtensions DisableDelayedExpansion
title USB Analyzer - Background Defense Service
set "UA_ROOT=%~dp0"
cd /d "%UA_ROOT%"

set "OPEN_DASHBOARD=1"
if /i "%~1"=="--no-open" set "OPEN_DASHBOARD=0"
if /i "%~1"=="--no-browser" set "OPEN_DASHBOARD=0"
if /i "%~1"=="--open" set "OPEN_DASHBOARD=1"

rem 0. Installed layout: same data dir / port as the Scheduled Tasks (never <install dir>\data).
if exist "%UA_ROOT%usb_analyzer_layout.cmd" call "%UA_ROOT%usb_analyzer_layout.cmd"
if /i "%USB_ANALYZER_LAYOUT_DATA%"=="localappdata" if not defined USB_ANALYZER_DATA_DIR set "USB_ANALYZER_DATA_DIR=%LOCALAPPDATA%\USBAnalyzer"
if /i "%USB_ANALYZER_LAYOUT_DATA%"=="explicit" if not defined USB_ANALYZER_DATA_DIR set "USB_ANALYZER_DATA_DIR=%USB_ANALYZER_LAYOUT_DATA_DIR%"
rem Installed copies live under Program Files: bytecode is precompiled, never written at runtime.
if defined USB_ANALYZER_LAYOUT_MODE set "PYTHONDONTWRITEBYTECODE=1"

rem 1. Set PYTHONPATH=code first so venv probes can verify usb_analyzer.service imports cleanly
if defined PYTHONPATH goto :pythonpath_append
set "PYTHONPATH=%UA_ROOT%code"
goto :pythonpath_done
:pythonpath_append
set "PYTHONPATH=%UA_ROOT%code;%PYTHONPATH%"
:pythonpath_done

rem 2. Locate a healthy 64-bit Python 3.11+ venv with dependencies installed (prefer code\.venv, then root venv or .venv)
set "PYTHON_EXE="
for %%D in ("%UA_ROOT%code\.venv\Scripts\python.exe" "%UA_ROOT%venv\Scripts\python.exe" "%UA_ROOT%.venv\Scripts\python.exe") do (
    if not defined PYTHON_EXE if exist "%%~fD" (
        "%%~fD" -c "import sys, struct, httpx, fastapi, yara_x, psutil, usb_analyzer.service; sys.exit(0 if sys.version_info >= (3, 11) and struct.calcsize('P') == 8 else 1)" >nul 2>&1
        if not errorlevel 1 set "PYTHON_EXE=%%~fD"
    )
)
if defined PYTHON_EXE goto :have_python

rem First-run convenience: automatically run setup when no working virtual environment exists yet.
if not defined USB_ANALYZER_LAYOUT_MODE if exist "%UA_ROOT%setup.bat" (
    echo [*] First-time launch: no complete virtual environment found; running setup.bat...
    call "%UA_ROOT%setup.bat"
    for %%D in ("%UA_ROOT%code\.venv\Scripts\python.exe" "%UA_ROOT%venv\Scripts\python.exe" "%UA_ROOT%.venv\Scripts\python.exe") do (
        if not defined PYTHON_EXE if exist "%%~fD" (
            "%%~fD" -c "import sys, struct, httpx, fastapi, yara_x, psutil, usb_analyzer.service; sys.exit(0 if sys.version_info >= (3, 11) and struct.calcsize('P') == 8 else 1)" >nul 2>&1
            if not errorlevel 1 set "PYTHON_EXE=%%~fD"
        )
    )
    if defined PYTHON_EXE goto :have_python
)
echo [ERROR] Healthy Python virtual environment not found.
echo         Checked (must be 64-bit Python 3.11+ with dependencies installed):
echo           - "%UA_ROOT%code\.venv\Scripts\python.exe"
echo           - "%UA_ROOT%venv\Scripts\python.exe"
echo           - "%UA_ROOT%.venv\Scripts\python.exe"
echo.
echo Remediation (64-bit Python 3.11+ required):
echo   Run .\setup.bat
echo   or: cd code ^&^& uv sync --extra dev
exit /b 1

:have_python

rem 2. Verify prebuilt frontend dist/index.html exists (build only if missing and npm is installed)
set "DIST_INDEX=%UA_ROOT%code\usb_analyzer\api\static\dist\index.html"
if exist "%DIST_INDEX%" goto :start_service

echo [WARN] Dashboard bundle missing at "%DIST_INDEX%".
if not exist "%UA_ROOT%code\frontend\package.json" (
    echo [ERROR] Frontend source manifest not found at "%UA_ROOT%code\frontend\package.json".
    exit /b 1
)
where npm >nul 2>&1
if errorlevel 1 (
    echo [ERROR] "%DIST_INDEX%" is missing and Node.js / npm was not found on PATH.
    echo.
    echo Remediation:
    echo   1. Install Node.js 20+ ^(https://nodejs.org/^) or restore code\usb_analyzer\api\static\dist\.
    echo   2. Build manually:
    echo        cd code\frontend ^&^& npm ci ^&^& npm run build
    exit /b 1
)
echo [*] Building frontend dashboard via Vite ^(npm run build^)...
pushd "%UA_ROOT%code\frontend"
if exist "node_modules" goto :npm_build
if exist "package-lock.json" (call npm ci) else (call npm install)
if errorlevel 1 (
    popd
    echo [ERROR] Failed to install frontend dependencies in code\frontend.
    exit /b 1
)
:npm_build
call npm run build
set "BUILD_EXIT=%errorlevel%"
popd
if not "%BUILD_EXIT%"=="0" (
    echo [ERROR] Frontend build failed with exit code %BUILD_EXIT%.
    exit /b %BUILD_EXIT%
)
if not exist "%DIST_INDEX%" (
    echo [ERROR] Frontend build completed, but "%DIST_INDEX%" was not created.
    exit /b 1
)

:start_service
echo [*] Using Python interpreter: "%PYTHON_EXE%"
if defined USB_ANALYZER_DATA_DIR echo [*] Data directory: "%USB_ANALYZER_DATA_DIR%"
set "SINCE_EPOCH=0"
set "LAUNCHER_CHECK=%UA_ROOT%deploy\common\launcher_check.py"
for /f "usebackq delims=" %%T in (`""%PYTHON_EXE%" "%LAUNCHER_CHECK%" --print-epoch"`) do set "SINCE_EPOCH=%%T"
if not defined SINCE_EPOCH set "SINCE_EPOCH=0"
if /i not "%USB_ANALYZER_LAYOUT_MODE%"=="scheduled-tasks" goto :start_detached

rem Scheduled-task layout: the elevated tasks own the API/monitor; start them if they are down.
"%PYTHON_EXE%" "%UA_ROOT%deploy\common\launcher_check.py" --quick
if not errorlevel 1 goto :verify
echo [*] Starting the USB Analyzer Scheduled Tasks...
schtasks /Run /TN "USBAnalyzerAPI" >nul 2>&1
set "TASK_EXIT=%errorlevel%"
schtasks /Run /TN "USBAnalyzerMonitor" >nul 2>&1
if "%TASK_EXIT%"=="0" goto :verify
echo [WARN] Could not start the Scheduled Tasks from this account; starting unelevated processes instead.

:start_detached
"%PYTHON_EXE%" -m usb_analyzer.service start --no-browser
set "START_EXIT=%errorlevel%"
if not "%START_EXIT%"=="0" (
    echo [ERROR] usb_analyzer.service start failed with exit code %START_EXIT%.
    goto :show_logs_fail
)

:verify
rem 3. Verify /api/v1/health (database_ok) and a fresh monitor heartbeat; prints real log paths.
"%PYTHON_EXE%" "%UA_ROOT%deploy\common\launcher_check.py" --expect-running --timeout 30 --since %SINCE_EPOCH%
if errorlevel 1 goto :show_logs_fail

rem Under Scheduled Tasks the tasks own the processes, so `open` must never spawn its own.
set "OPEN_ARGS="
if /i "%USB_ANALYZER_LAYOUT_MODE%"=="scheduled-tasks" set "OPEN_ARGS=--no-start"
if "%OPEN_DASHBOARD%"=="1" (
    "%PYTHON_EXE%" -m usb_analyzer.service open %OPEN_ARGS%
    if errorlevel 1 (
        echo [WARN] Automatic browser launch returned an error; run `"%PYTHON_EXE%" -m usb_analyzer.service launch-url` for a sign-in URL.
        exit /b 1
    )
)
exit /b 0

:show_logs_fail
echo.
echo Remediation:
echo   - Inspect the log files listed above (log directory:
"%PYTHON_EXE%" "%UA_ROOT%deploy\common\launcher_check.py" --print-log-dir
echo     ^)
echo   - Confirm no conflicting process is bound to the API port ^(default 8000^)
echo   - Test foreground startup: "%PYTHON_EXE%" -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000
exit /b 1
