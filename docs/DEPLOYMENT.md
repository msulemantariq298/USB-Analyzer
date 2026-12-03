# USB Analyzer v0.2.0 — Deployment & Operations Guide

---

## 1. Prerequisites & Build Artifacts

- **Python `>=3.11`** (verified with Python `3.14.7` on Windows).
  - Core + Windows deps (`code/pyproject.toml`): `fastapi`, `httpx`, `psutil`, `pydantic-settings`, `uvicorn[standard]`, `yara-x`, plus `pywin32` & `wmi` on `win32`.
  - Linux optional extras (`code[linux]`): `evdev`, `pyudev`.
- **Prebuilt Frontend Bundle (`code/usb_analyzer/api/static/dist/`)**:
  - Tracked in the repository so offline deployments work out of the box without Node.js.
  - To rebuild from React/TypeScript sources (`code/frontend/`), install **Node.js 20+**:
    ```bash
    cd code/frontend
    npm ci
    npm run typecheck
    npm run lint
    npm run build
    ```

---

## 2. Environment Variables (`USB_ANALYZER_*`)

Settings are loaded by `usb_analyzer.core.config.Settings` (`env_prefix="USB_ANALYZER_"`, `env_file=".env"`). See [`code/.env.example`](../code/.env.example).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `USB_ANALYZER_APP_NAME` | `USB Analyzer` | FastAPI application title |
| `USB_ANALYZER_DATA_DIR` | `<repo>/data` (or `%LOCALAPPDATA%\USBAnalyzer` / `~/.local/share/usb-analyzer` outside repo checkout) | Root directory for runtime data |
| `USB_ANALYZER_DATABASE_PATH` | `<data_dir>/usb_analyzer.db` | SQLite v2 WAL database path |
| `USB_ANALYZER_QUARANTINE_DIR` | `<data_dir>/quarantine` | Reversible `.quar` artifact vault |
| `USB_ANALYZER_LOG_DIR` | `<data_dir>/logs` | Rotating JSON logs (`usb-analyzer-api.log`, `monitor.log`, `api.log`) |
| `USB_ANALYZER_SPOOL_DIR` | `<data_dir>/spool` | Offline FIFO `event_spool.db` directory |
| `USB_ANALYZER_AUTH_TOKEN_PATH` | `<data_dir>/.api_token` | Local bearer token (`0600` / user-only ACL) |
| `USB_ANALYZER_API_PREFIX` | `/api/v1` | REST & WebSocket route prefix |
| `USB_ANALYZER_API_HOST` | `127.0.0.1` | API bind address (keep loopback for browser Origin/CSRF safety) |
| `USB_ANALYZER_API_PORT` | `8000` | API TCP port (`1–65535`) |
| `USB_ANALYZER_API_BASE_URL` | `http://127.0.0.1:8000` | Monitor -> API base URL (auto-derived if `API_HOST`/`API_PORT` set) |
| `USB_ANALYZER_API_TIMEOUT_SECONDS` | `5.0` | HTTP client request timeout |
| `USB_ANALYZER_POLICY_MODE` | `enforce` | Initial policy mode (`enforce`, `balanced`, `audit_only`); SQLite `policy_settings` takes precedence once saved |
| `USB_ANALYZER_AUTH_ENABLED` | `true` | Require auth on sensitive/mutating routes & WebSocket |
| `USB_ANALYZER_MAX_EVENT_RETENTION_DAYS` | `90` | Retention threshold (`>= 0`) |
| `USB_ANALYZER_LOG_LEVEL` | `INFO` | Python logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `USB_ANALYZER_DISABLE_NOTIFICATIONS` | unset (`"1"` disables) | Runtime toggle to suppress in-app notification dispatch (used in tests) |

---

## 3. Manual & CLI Startup

### Option A: Windows Batch Launchers
From the repository root:
```powershell
# Start API + Windows monitor, auto-build dist/ only if missing & npm exists, verify /api/v1/health
.\start_usb_analyzer.bat

# Same as above, and open http://127.0.0.1:8000/ only after /api/v1/health passes
.\start_usb_analyzer.bat --open

# Stop detached processes and confirm 0 running PIDs remain
.\stop_usb_analyzer.bat
```
Both scripts search `code\.venv\Scripts\python.exe`, then `venv\Scripts\python.exe`, then `.venv\Scripts\python.exe`, and exit non-zero on any failure.

### Option B: `usb_analyzer.service` CLI
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m usb_analyzer.service start --no-browser
.\venv\Scripts\python.exe -m usb_analyzer.service status --json
.\venv\Scripts\python.exe -m usb_analyzer.service open
.\venv\Scripts\python.exe -m usb_analyzer.service stop
```
Supported flags on `usb_analyzer.service`:
- Positional command: `start` | `stop` | `open` | `open_dashboard` | `dashboard` | `status` (default: `status`)
- `--no-browser` (prevent `start` from opening a browser automatically)
- `--monitor windows|linux` (override auto-detected monitor module)
- `--json` (machine-readable JSON output for `status`)

### Option C: Direct Foreground Uvicorn + Monitor
Run in two separate shells (helpful for debugging or custom process supervisors):
```powershell
$env:PYTHONPATH = "$PWD\code"

# Terminal 1: FastAPI API & dashboard
.\venv\Scripts\python.exe -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 (Windows): WMI + Raw Input + YARA-X monitor (elevate as Administrator for pnputil blocking)
.\venv\Scripts\python.exe -m usb_analyzer.device_monitor.windows --interval 1.0

# Terminal 2 (Linux): pyudev/sysfs + evdev + YARA-X monitor
./.venv/bin/python -m usb_analyzer.device_monitor.linux --interval 1.0
```

---

## 4. Windows Scheduled Tasks Deployment (`deploy/windows/`)

All scripts below were validated with the PowerShell AST parser (`[System.Management.Automation.Language.Parser]::ParseFile`) and `upgrade_backup.ps1` was tested against an isolated temporary SQLite database.

### Install (`deploy/windows/install_service.ps1`)
Run from an **Administrator** PowerShell prompt:
```powershell
# Default: interactive user AtLogOn with Highest privileges (supports BOTH pnputil AND WM_INPUT HID capture)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1

# Store data under %LOCALAPPDATA%\USBAnalyzer instead of <repo>\data
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1 -UseLocalAppData

# Headless / pre-logon mode under NT AUTHORITY\SYSTEM (Session 0: pnputil works, WM_INPUT desktop HID unavailable)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1 -RunAsSystem
```
This registers two Scheduled Tasks—`USBAnalyzerAPI` (running `python -m uvicorn usb_analyzer.api.main:app`) and `USBAnalyzerMonitor` (running `python -m usb_analyzer.device_monitor.windows`)—validates preflight DB integrity, starts them, and checks `/api/v1/health`.

### Pre-Upgrade Online Backup (`deploy/windows/upgrade_backup.ps1`)
Always snapshot the live WAL-mode database **before** upgrading or running migrations:
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\upgrade_backup.ps1 -RunMigrations
```
Uses `DatabaseBackupManager` (`sqlite3.Connection.backup()`) and prints JSON verification output including `PRAGMA integrity_check` and `PRAGMA user_version` before backup, on the backup artifact, and after migration.

### Uninstall (`deploy/windows/uninstall_service.ps1`)
Run as **Administrator**:
```powershell
# Stop and unregister tasks while preserving SQLite DB, backups, logs, and Quarantine Vault
powershell -ExecutionPolicy Bypass -File .\deploy\windows\uninstall_service.ps1

# Explicitly purge data (prompts for interactive 'DELETE DATA' confirmation)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\uninstall_service.ps1 -PurgeData
```

---

## 5. Linux `systemd` & `udev` Deployment (`deploy/linux/`)

> [!WARNING]
> **Physical Hardware Verification Required**: `deploy/linux/*` files have been checked with `bash -n` and LF line-ending verification on Windows, **not** executed on a physical Linux kernel. Validate `/api/v1/capabilities` and physical device behavior in a staging Linux environment before production rollout.

### Layout & Artifacts
- [`deploy/linux/install.sh`](../deploy/linux/install.sh): Strict `set -euo pipefail` installer. Creates system group `usb_analyzer` and service account `usb-analyzer` (member of `usb_analyzer` and `input`), copies `code/` to `/opt/usb-analyzer`, builds `/opt/usb-analyzer/.venv` with `code[linux]`, writes `/etc/usb-analyzer/usb-analyzer.env`, runs online `DatabaseBackupManager` backup (if DB exists) + schema v2 migration/integrity check, installs `udev` + `systemd` files, and checks `/api/v1/health`.
- [`deploy/linux/99-usb-analyzer.rules`](../deploy/linux/99-usb-analyzer.rules): Grants `usb_analyzer` group write permission (`0664`) on `/sys/bus/usb/devices/*/authorized` and read access on keyboard `/dev/input/event*` nodes (via `setfacl` preserving `GROUP="input"`).
- [`deploy/linux/usb-analyzer-api.service`](../deploy/linux/usb-analyzer-api.service): `systemd` unit running `uvicorn usb_analyzer.api.main:app` as `usb-analyzer`.
- [`deploy/linux/usb-analyzer-monitor.service`](../deploy/linux/usb-analyzer-monitor.service): `systemd` unit running `usb_analyzer.device_monitor.linux` after `systemd-udevd` and `usb-analyzer-api`.
- [`deploy/linux/uninstall.sh`](../deploy/linux/uninstall.sh): Stops/disables units, removes unit files and `udev` rules, removes `/opt/usb-analyzer`, and **preserves** `/var/lib/usb-analyzer`, `/var/log/usb-analyzer`, and `/etc/usb-analyzer` unless `--purge-data` is explicitly passed and confirmed.

```bash
# Install on Linux
sudo ./deploy/linux/install.sh

# Inspect live service logs and capabilities
sudo systemctl status usb-analyzer-api usb-analyzer-monitor
curl -s http://127.0.0.1:8000/api/v1/capabilities | python3 -m json.tool

# Uninstall while preserving quarantine & database evidence
sudo ./deploy/linux/uninstall.sh
```

---

## 6. Online SQLite Backup & Restore

- **Via UI / HTTP API**: Click **Backup Database** in Settings (or `POST /api/v1/database/backup` with valid auth + CSRF/API token). Backups are saved under `<data_dir>/backups/` and audited in `audit_log`.
- **Via Python (`DatabaseBackupManager`)**:
  ```python
  from usb_analyzer.core.database import DatabaseBackupManager

  mgr = DatabaseBackupManager("data/usb_analyzer.db")
  backup_file = mgr.create_backup("data/backups/manual_backup.db")
  print(mgr.verify_database(backup_file))
  ```
- **Restore from Verified Backup** (stop API & monitor first so no writers hold WAL locks):
  ```powershell
  .\stop_usb_analyzer.bat
  $env:PYTHONPATH = "$PWD\code"
  .\venv\Scripts\python.exe -c "from usb_analyzer.core.database import DatabaseBackupManager; print(DatabaseBackupManager('data/usb_analyzer.db').restore_backup('data/backups/usb_analyzer_pre_upgrade_YYYYMMDD_HHMMSS.db'))"
  .\start_usb_analyzer.bat
  ```
