@echo off
rem One-time setup for USB Analyzer on Windows.
rem Creates/updates code\.venv cleanly and checks the prebuilt frontend dashboard.
setlocal EnableExtensions DisableDelayedExpansion
title USB Analyzer - One-Time Setup
set "UA_ROOT=%~dp0"
cd /d "%UA_ROOT%"

echo ========================================================================
echo   USB ANALYZER - ONE-TIME ENVIRONMENT SETUP
echo ========================================================================

rem Stop any running USB Analyzer processes so venv files are not locked.
if exist "%UA_ROOT%code\.venv\Scripts\python.exe" (
    set "PYTHONPATH=%UA_ROOT%code"
    "%UA_ROOT%code\.venv\Scripts\python.exe" -m usb_analyzer.service stop >nul 2>&1
)

rem Prefer deterministic uv lockfile install when uv is installed and no offline wheelhouse is staged.
if exist "%UA_ROOT%wheels" goto :bootstrap_ps
where uv >nul 2>&1
if errorlevel 1 goto :bootstrap_ps

echo [*] Installing Python dependencies with uv (code\.venv)...
pushd "%UA_ROOT%code"
call uv sync --extra dev
set "UV_EXIT=%errorlevel%"
popd
if "%UV_EXIT%"=="0" goto :check_frontend
echo [WARN] uv sync returned %UV_EXIT%; falling back to bootstrap_venv.ps1...

:bootstrap_ps
if not exist "%UA_ROOT%deploy\windows\bootstrap_venv.ps1" (
    echo [ERROR] Missing "%UA_ROOT%deploy\windows\bootstrap_venv.ps1".
    exit /b 1
)
echo [*] Setting up Python virtual environment via bootstrap_venv.ps1...
powershell -NoProfile -ExecutionPolicy Bypass -File "%UA_ROOT%deploy\windows\bootstrap_venv.ps1" -RepoRoot "%UA_ROOT%."
if errorlevel 1 (
    echo [ERROR] Virtual environment setup failed. Confirm Python 3.11+ ^(64-bit^) is installed.
    exit /b 1
)

:check_frontend
set "PYTHON_EXE="
if exist "%UA_ROOT%code\.venv\Scripts\python.exe" set "PYTHON_EXE=%UA_ROOT%code\.venv\Scripts\python.exe"
if not defined PYTHON_EXE if exist "%UA_ROOT%venv\Scripts\python.exe" set "PYTHON_EXE=%UA_ROOT%venv\Scripts\python.exe"
if not defined PYTHON_EXE (
    echo [ERROR] Virtual environment setup finished, but python.exe was not found.
    exit /b 1
)

set "DIST_INDEX=%UA_ROOT%code\usb_analyzer\api\static\dist\index.html"
if exist "%DIST_INDEX%" goto :smoke_check

echo [*] Prebuilt frontend bundle not found; checking Node.js / npm...
where npm >nul 2>&1
if errorlevel 1 (
    echo [WARN] Node.js / npm not found and "%DIST_INDEX%" is missing.
    echo        Install Node.js 20+ and run: cd code\frontend ^&^& npm ci ^&^& npm run build
    goto :smoke_check
)
pushd "%UA_ROOT%code\frontend"
if not exist "node_modules" (
    if exist "package-lock.json" (call npm ci) else (call npm install)
    if errorlevel 1 (
        popd
        echo [ERROR] Failed to install frontend dependencies.
        exit /b 1
    )
)
call npm run build
set "FE_EXIT=%errorlevel%"
popd
if not "%FE_EXIT%"=="0" (
    echo [ERROR] Frontend build failed with exit code %FE_EXIT%.
    exit /b %FE_EXIT%
)

:smoke_check
set "PYTHONPATH=%UA_ROOT%code"
"%PYTHON_EXE%" -c "import usb_analyzer; print('[OK] USB Analyzer', usb_analyzer.__version__, 'ready.')"
if errorlevel 1 (
    echo [ERROR] Package import check failed.
    exit /b 1
)

echo.
echo ========================================================================
echo   SETUP COMPLETE
echo   - Start the whole app:   .\start_usb_analyzer.bat
echo   - Stop the app:          .\stop_usb_analyzer.bat
echo ========================================================================
exit /b 0
