@echo off
setlocal EnableExtensions
title USB Analyzer - Background Defense Service
cd /d "%~dp0"

set "OPEN_DASHBOARD=0"
if /i "%~1"=="--open" set "OPEN_DASHBOARD=1"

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
    echo.
    echo Remediation:
    echo   py -3.12 -m venv code\.venv
    echo   code\.venv\Scripts\python.exe -m pip install -e ".\code[dev]"
    exit /b 1
)

if defined PYTHONPATH (
    set "PYTHONPATH=%~dp0code;%PYTHONPATH%"
) else (
    set "PYTHONPATH=%~dp0code"
)

rem 2. Verify prebuilt frontend dist/index.html exists (build only if missing and npm is installed)
set "DIST_INDEX=%~dp0code\usb_analyzer\api\static\dist\index.html"
if not exist "%DIST_INDEX%" goto :build_frontend
goto :start_service

:build_frontend
echo [WARN] Dashboard bundle missing at "%DIST_INDEX%".
if not exist "%~dp0code\frontend\package.json" (
    echo [ERROR] Frontend source manifest not found at "%~dp0code\frontend\package.json".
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
pushd "%~dp0code\frontend"
if not exist "node_modules" (
    if exist "package-lock.json" (
        call npm ci
    ) else (
        call npm install
    )
    if errorlevel 1 (
        popd
        echo [ERROR] Failed to install frontend dependencies in code\frontend.
        exit /b 1
    )
)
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
"%PYTHON_EXE%" -m usb_analyzer.service start --no-browser
set "START_EXIT=%errorlevel%"
if not "%START_EXIT%"=="0" (
    echo [ERROR] usb_analyzer.service start failed with exit code %START_EXIT%.
    echo         Inspect logs under data\logs\api.log and data\logs\monitor.log.
    exit /b %START_EXIT%
)

rem 3. Verify API /api/v1/health and monitor process liveness
"%PYTHON_EXE%" -c "import json, sys, time; from usb_analyzer.core.capabilities import is_process_admin; from usb_analyzer.core.config import get_settings; from usb_analyzer.service import fetch_api_health, get_service_status; cfg = get_settings(); health = None; [ (health := fetch_api_health(cfg)) or time.sleep(0.5) for _ in range(10) if health is None ]; st = get_service_status(settings=cfg); print('[CHECK] Service Status:', json.dumps({'status': st['status'], 'api_active': st['api_active'], 'monitor_active': st['monitor_active'], 'tracked_pids': st['tracked_pids'], 'running_pids': st['running_pids'], 'health_url': st['health_url'], 'api_health': health})); (print('[ERROR] API health endpoint did not return HTTP 200 with healthy database:', st['health_url'], '-> check', str(cfg.log_dir / 'api.log')), sys.exit(1)) if not (st['api_active'] and isinstance(health, dict) and health.get('database_ok', False)) else None; (print('[ERROR] Monitor process is not running -> check', str(cfg.log_dir / 'monitor.log'), 'and ensure Windows USB monitor dependencies (SetupAPI / pywin32 / WMI) are installed.'), sys.exit(1)) if not st['monitor_active'] else None; print('[NOTE] Running without Administrator elevation: port blocking via pnputil requires an elevated shell or Scheduled Task.') if (not is_process_admin() and cfg.policy_mode != 'audit_only') else None; print('[OK] USB Analyzer verified online at', st['dashboard_url'], '(auth enabled:' if cfg.auth_enabled else '(auth disabled:', str(cfg.auth_enabled) + ')')"
set "HEALTH_EXIT=%errorlevel%"
if not "%HEALTH_EXIT%"=="0" (
    echo.
    echo Remediation:
    echo   - Inspect "%~dp0data\logs\api.log" and "%~dp0data\logs\monitor.log"
    echo   - Confirm no conflicting process is bound to the API port ^(default 8000^)
    echo   - Test foreground startup: "%PYTHON_EXE%" -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000
    exit /b %HEALTH_EXIT%
)

if "%OPEN_DASHBOARD%"=="1" (
    "%PYTHON_EXE%" -m usb_analyzer.service open
)

exit /b 0
