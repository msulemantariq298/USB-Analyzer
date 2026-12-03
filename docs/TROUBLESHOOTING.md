# USB Analyzer v0.2.0 — Troubleshooting Guide

---

## 1. Port Blocking Fails (`Administrator Privileges Required` / `DEGRADED`)

- **Symptom**: `/api/v1/capabilities` reports `enforcement.status == "DEGRADED"`, `can_block_ports == false`, or alerts show `Block Failed (Administrator Privileges Required)`.
- **Cause**:
  - On Windows, `pnputil.exe /disable-device` requires Administrator elevation (`is_process_admin() == True`).
  - On Linux, writing `/sys/bus/usb/devices/*/authorized` requires root (`euid == 0`) or `udev` write permission (`0664` for group `usb_analyzer` via `99-usb-analyzer.rules`).
- **Remediation**:
  - **Windows**: Start USB Analyzer from an elevated Administrator PowerShell/Command Prompt, or install Scheduled Tasks via [`deploy/windows/install_service.ps1`](../deploy/windows/install_service.ps1) (`RunLevel Highest`).
  - **Linux**: Verify `99-usb-analyzer.rules` is loaded (`sudo udevadm control --reload-rules && sudo udevadm trigger`), confirm `usb-analyzer` user belongs to `usb_analyzer`, and verify `ls -l /sys/bus/usb/devices/*/authorized`.
  - If you only want passive observation, switch Policy Mode to `audit_only` in Settings or `USB_ANALYZER_POLICY_MODE=audit_only`.

---

## 2. HID BadUSB Detection Shows `INACTIVE`, `DEGRADED`, or `UNAVAILABLE`

- **Symptom**: `/api/v1/capabilities` reports `hid_monitoring.status != "ACTIVE"`.
- **Expected Truthful Behavior**:
  - In standalone API mode (no monitor process running), `hid_monitoring.status` is `INACTIVE`.
  - When the monitor is running out-of-process, the API process reports `DEGRADED` (`"Monitor process is running; Windows Raw Input timing hook executes in the detached monitor process..."`) because the API process cannot directly verify the monitor's desktop `HWND` message pump. Check `<log_dir>/monitor.log` for `"HID BadUSB backend active: windows_raw_input"` or `"linux_evdev"`.
- **Windows Session 0 Isolation**:
  - If installed with `install_service.ps1 -RunAsSystem`, the monitor executes in Session 0 (`NT AUTHORITY\SYSTEM`), where Windows blocks `WM_INPUT` desktop keyboard sinks. Reinstall without `-RunAsSystem` so `USBAnalyzerMonitor` runs in the interactive user's elevated session (`AtLogOn`).
- **Linux `evdev` Permission Denied**:
  - `capabilities.py` checks `importlib.util.find_spec("evdev")` and `os.access("/dev/input/event*", os.R_OK)`.
  - Ensure `code[linux]` extras are installed (`pip install "./code[linux]"`), verify `/dev/input/event*` exists, and confirm the service user is in the `input` / `usb_analyzer` groups with `99-usb-analyzer.rules` active.

---

## 3. Windows COM / WMI Errors or Polling Fallback

- **Symptom**: `monitor.log` shows `Win32_DeviceChangeEvent watcher unavailable ... falling back to interval polling`, or WMI packages missing.
- **Cause**: Missing `wmi`/`pywin32` packages, WMI `Winmgmt` service stopped, or transient COM apartment failure.
- **Remediation**:
  - Verify `wmi` and `pythoncom` import inside the venv:
    ```powershell
    .\venv\Scripts\python.exe -c "import wmi, pythoncom; print('WMI OK')"
    ```
  - Check Windows Management Instrumentation service:
    ```powershell
    sc.exe query Winmgmt
    ```
  - Note: `WindowsDeviceInventoryService` automatically falls back to `1.0s` interval polling with a `30.0s` retry cooldown if `Win32_DeviceChangeEvent` fails, so device detection continues working even during transient WMI event subscription hiccups.

---

## 4. `start_usb_analyzer.bat` Fails on Missing `dist/index.html` or Missing Virtualenv

- **Symptom**: `start_usb_analyzer.bat` exits with code `1` complaining about missing Python venv or missing `code\usb_analyzer\api\static\dist\index.html`.
- **Remediation**:
  - **Missing venv**: Create either `code\.venv` or root `venv`:
    ```powershell
    py -3.12 -m venv code\.venv
    .\code\.venv\Scripts\python.exe -m pip install -e ".\code[dev]"
    ```
  - **Missing `dist/index.html` without Node.js**: Restore the tracked `code/usb_analyzer/api/static/dist/` directory from git, OR install Node.js 20+ and build:
    ```powershell
    cd code\frontend
    npm ci
    npm run build
    ```

---

## 5. `stop_usb_analyzer.bat` Reports Processes Still Active

- **Symptom**: `stop_usb_analyzer.bat` exits with `1` and prints `[ERROR] USB Analyzer processes remain active`.
- **Cause**: The API or monitor process was started in an elevated Administrator shell or via `USBAnalyzerAPI` / `USBAnalyzerMonitor` Scheduled Tasks, so an unelevated `stop_usb_analyzer.bat` gets `psutil.AccessDenied` when attempting termination.
- **Remediation**:
  - Run `stop_usb_analyzer.bat` from an **Administrator** prompt, OR stop the Scheduled Tasks cleanly:
    ```powershell
    Stop-ScheduledTask -TaskName USBAnalyzerMonitor, USBAnalyzerAPI
    ```

---

## 6. Offline Event Spool Backlog (`event_queue_health == DEGRADED`)

- **Symptom**: `/api/v1/capabilities` shows `event_queue_health.status == "DEGRADED"` and `spooled_events > 0`.
- **Cause**: The monitor generated events while the API server was offline, unreachable (`USB_ANALYZER_API_BASE_URL` mismatch), or returning HTTP `401` (mismatched `.api_token` paths between monitor and API!).
- **Remediation**:
  - Confirm API and monitor share the exact same `USB_ANALYZER_DATA_DIR` / `USB_ANALYZER_AUTH_TOKEN_PATH` and `USB_ANALYZER_API_BASE_URL`.
  - Inspect `<log_dir>/monitor.log` and `<log_dir>/api.log`.
  - Once the API is reachable with matching token, `ResilientEventSink` flushes up to `50` spooled events per batch automatically in FIFO order on the next monitor cycle.

---

## 7. `401 Unauthorized` or `403 Forbidden` on API / WebSocket Requests

- **403 `Forbidden Origin header` / `Cross-site request blocked`**:
  - Ensure requests originate from loopback (`http://127.0.0.1:8000`, `http://localhost:8000`, `http://[::1]:8000`, or Vite dev server `http://localhost:5173`). Foreign origins and `Origin: null` are always rejected.
- **401 `Unauthorized`**:
  - For scripts/CLI: pass `X-API-Token: <contents of data/.api_token>` or `Authorization: Bearer <token>`.
  - For browser/custom UI clients: first call `GET /api/v1/auth/session` (with cookies enabled) and send the returned `csrf_token` in `X-CSRF-Token`.
  - For WebSockets (`/api/v1/ws/telemetry`): authenticate via the `usb_analyzer_session` cookie OR send `{"type": "auth", "token": "<api_token>"}` as the first frame within `5` seconds. Query-string tokens (`?token=...`) are intentionally ignored.
- **403 on `/api/v1/storage/scan` or `/api/v1/quarantine`**:
  - Storage scanning and quarantine refuse host paths (including `C:\`), paths outside independently discovered mounted removable USB volumes, symlinks/reparse points, and `..` traversal. In `audit_only` mode, all quarantine mutations return `403`.

---

## 8. SQLite Database Integrity or Hash-Chain Verification Errors

- **Symptom**: `/api/v1/health` reports `database_ok: false` or `/api/v1/events/integrity` reports `valid: false` with non-empty `broken_ids`.
- **Diagnosis**:
  - Inspect `<data_dir>/usb_analyzer.db` via [`deploy/windows/upgrade_backup.ps1`](../deploy/windows/upgrade_backup.ps1) (without `-RunMigrations`) or `DatabaseBackupManager.verify_database()`.
  - If `valid: false` in `verify_chain()`, an unprivileged/out-of-band edit altered rows in `events`, or legacy migration did not run.
- **Remediation**:
  - Restore the most recent verified backup from `<data_dir>/backups/` using `DatabaseBackupManager.restore_backup()` while services are stopped (see [DEPLOYMENT.md](DEPLOYMENT.md#6-online-sqlite-backup--restore)).

---

## 9. Pytest Symlink Skips & Chromium / Playwright E2E Setup

- **`2 skipped` in `pytest` on Windows (`WinError 1314`)**:
  - `test_storage_scanner.py` skips two directory-symlink fixture tests when running without Windows Developer Mode or `SeCreateSymbolicLinkPrivilege` (Administrator). Enabling Windows Developer Mode or running pytest elevated executes those symlink checks.
- **Playwright Chromium Setup (`test_e2e_browser.py`)**:
  - `code/tests/test_e2e_browser.py` launches headless Chromium via `playwright` (`code[dev]` in `code/pyproject.toml`). If Playwright reports a missing browser executable, install Chromium first:
    ```powershell
    # Windows
    .\venv\Scripts\python.exe -m playwright install chromium
    ```
    ```bash
    # Linux (CI / Ubuntu)
    uv run --frozen playwright install --with-deps chromium
    ```
