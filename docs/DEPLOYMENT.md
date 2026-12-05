# USB Analyzer v0.2.0 — Deployment & Operations Guide

---

## 1. Prerequisites & Build Artifacts

- **Python `>=3.11`** (verified on Python `3.14.7` on Windows 11 Home).
  - Core + Windows deps (`code/pyproject.toml`): `fastapi`, `httpx`, `psutil`, `pydantic-settings`, `uvicorn[standard]`, `yara-x`, plus `pywin32` & `wmi` on `win32`.
  - Linux optional extras (`code[linux]`): `evdev`, `pyudev`.
- **Prebuilt Frontend Bundle (`code/usb_analyzer/api/static/dist/`)**:
  - Tracked in the repository so offline deployments start immediately without Node.js.
  - To rebuild from React/TypeScript sources (`code/frontend/`), install **Node.js 20+**:
    ```bash
    cd code/frontend
    npm ci
    npx tsc --noEmit
    npx biome check src
    npm run build
    ```

---

## 2. Environment Variables (`USB_ANALYZER_*`)

Settings are loaded by `usb_analyzer.core.config.Settings` (`env_prefix="USB_ANALYZER_"`). Copy [`code/.env.example`](../code/.env.example) to `.env` or `/etc/usb-analyzer/usb-analyzer.env`.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `USB_ANALYZER_APP_NAME` | `USB Analyzer` | FastAPI application title |
| `USB_ANALYZER_DATA_DIR` | `<repo>/data` (or `%LOCALAPPDATA%\USBAnalyzer` / `~/.local/share/usb-analyzer` outside repo) | Root runtime data directory |
| `USB_ANALYZER_DATABASE_PATH` | `<data_dir>/usb_analyzer.db` | SQLite v3 WAL database path |
| `USB_ANALYZER_QUARANTINE_DIR` | `<data_dir>/quarantine` | Reversible `.quar` artifact vault |
| `USB_ANALYZER_LOG_DIR` | `<data_dir>/logs` | Rotating JSON logs (`usb-analyzer-api.log`, `monitor.log`, plus boot logs) |
| `USB_ANALYZER_SPOOL_DIR` | `<data_dir>/spool` | Offline FIFO `event_spool.db` directory |
| `USB_ANALYZER_AUTH_TOKEN_PATH` | `<data_dir>/.api_token` | Local bearer token (strict DACL / `0600`) |
| `USB_ANALYZER_API_PREFIX` | `/api/v1` | REST & WebSocket route prefix |
| `USB_ANALYZER_API_HOST` | `127.0.0.1` | API bind address (keep loopback for Origin/CSRF safety) |
| `USB_ANALYZER_API_PORT` | `8000` | API TCP port (`1–65535`) |
| `USB_ANALYZER_API_BASE_URL` | `http://127.0.0.1:8000` | Monitor -> API base URL |
| `USB_ANALYZER_API_TIMEOUT_SECONDS` | `5.0` | HTTP client timeout |
| `USB_ANALYZER_POLICY_MODE` | `balanced` | Safe initial policy (`balanced`, `enforce`, `audit_only`); SQLite `policy_settings` takes precedence once saved |
| `USB_ANALYZER_CONSOLE_HID_SELF_PROTECT` | `true` | Protect baseline desktop console keyboard/mouse against startup port disablement |
| `USB_ANALYZER_AUTH_ENABLED` | `true` | Require auth on sensitive GET, mutating, and WebSocket routes |
| `USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN` | `false` | Keep `false` outside automated test suites (`PYTEST_CURRENT_TEST`) |
| `USB_ANALYZER_SESSION_TOKEN_TTL_SECONDS` | `3600` | HMAC-signed browser session lifetime in seconds |
| `USB_ANALYZER_MAX_EVENT_RETENTION_DAYS` | `90` | Automatic startup & manual retention cutoff (`>= 0`) |
| `USB_ANALYZER_HOST_AV_SCAN_ENABLED` | `false` | Opt-in host AV CLI scan (`MpCmdRun.exe` on Windows, `clamscan` on Linux) on flagged removable files |
| `USB_ANALYZER_LOG_LEVEL` | `INFO` | Python logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `USB_ANALYZER_DISABLE_NOTIFICATIONS` | unset (`"1"` disables) | Suppress OS toast notifications in CI/headless environments |

---

## 3. Manual & CLI Startup

### Option A: Windows Batch Launchers
```powershell
.\start_usb_analyzer.bat
.\start_usb_analyzer.bat --open
.\stop_usb_analyzer.bat
```
Both scripts search `code\.venv\Scripts\python.exe`, `venv\Scripts\python.exe`, and `.venv\Scripts\python.exe`, verify `/api/v1/health`, and verify clean PID termination on stop.

### Option B: `usb_analyzer.service` CLI
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m usb_analyzer.service start --no-browser
.\venv\Scripts\python.exe -m usb_analyzer.service status --json
.\venv\Scripts\python.exe -m usb_analyzer.service open
.\venv\Scripts\python.exe -m usb_analyzer.service stop
```

### Option C: Direct Foreground Uvicorn + Monitor
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000
.\venv\Scripts\python.exe -m usb_analyzer.device_monitor.windows --interval 1.0
# Linux equivalent:
# ./.venv/bin/python -m usb_analyzer.device_monitor.linux --interval 1.0
```

---

## 4. Windows Bundles, Installer Recipe & Scheduled Tasks (`deploy/windows/`)

All `.ps1` scripts were validated cleanly via the PowerShell AST parser (`Parser::ParseFile`).

### Standalone Windows Bundle & Inno Setup Installer (`build_bundle.ps1` / `usb_analyzer.iss`)
```powershell
# Stage clean bundle with MANIFEST.sha256 (+ optional offline wheelhouse with -IncludeWheelhouse)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\build_bundle.ps1 -IncludeWheelhouse

# If Inno Setup 6 (ISCC.exe) is installed, dist\usb-analyzer-setup-0.2.0.exe is compiled automatically.
# The installer invokes deploy\windows\bootstrap_venv.ps1 to provision {app}\code\.venv (offline from wheels\
# when bundled), runs upgrade_backup.ps1 -UseLocalAppData, and optionally registers Scheduled Tasks.
# Note: Developer builds are unsigned; sign the resulting installer with Authenticode before external distribution.
```

### Scheduled Tasks (`install_service.ps1`, `upgrade_backup.ps1`, `uninstall_service.ps1`)
Run from an **Administrator** PowerShell prompt:
```powershell
# Default: interactive user AtLogOn with Highest privileges (balanced mode: pnputil + WM_INPUT HID work)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1

# Store data under %LOCALAPPDATA%\USBAnalyzer
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1 -UseLocalAppData

# Pre-upgrade snapshot & schema v3 verification before updates
powershell -ExecutionPolicy Bypass -File .\deploy\windows\upgrade_backup.ps1 -UseLocalAppData -RunMigrations -AllowMissing

# Remove Scheduled Tasks while preserving forensic DB, backups, logs & Quarantine Vault
powershell -ExecutionPolicy Bypass -File .\deploy\windows\uninstall_service.ps1 -UseLocalAppData
```
Passing `-RunAsSystem` registers `NT AUTHORITY\SYSTEM` (`Session 0`), where Windows blocks `WM_INPUT` desktop keystroke timing; the monitor reports this truthfully via `monitor_heartbeat` to `/api/v1/capabilities`.

---

## 5. Linux Packaging, `systemd` & `udev` (`deploy/linux/`)

> [!WARNING]
> **Physical Linux Verification Pending**: `deploy/linux/*` scripts have been verified with `bash -n` syntax checks and LF line-ending validation on Windows, **not** executed on a physical Linux kernel. Test on a target Linux staging machine before production rollout.

- [`deploy/linux/build_wheelhouse.sh`](../deploy/linux/build_wheelhouse.sh): Builds offline wheels (`pip wheel code[linux]`) + `SHA256SUMS` for air-gapped Linux systems (`dist/wheelhouse-linux/`).
- [`deploy/linux/install.sh`](../deploy/linux/install.sh): Strict `set -euo pipefail` installer accepting `--policy-mode balanced|enforce|audit_only` (default `balanced`) and `--wheelhouse DIR` (`pip install --no-index --find-links ... "usb-analyzer[linux]"`), provisioning system account `usb-analyzer` (`usb_analyzer`, `input`), verifying SQLite v3 migration, installing `99-usb-analyzer.rules` and hardened `systemd` units (`usb-analyzer-api.service`, `usb-analyzer-monitor.service`), and validating `systemd-analyze verify` + `/api/v1/health`.
- Both `usb-analyzer-api.service` and `usb-analyzer-monitor.service` grant `ReadWritePaths` to `/var/lib/usb-analyzer /var/log/usb-analyzer /sys -/media -/mnt -/run/media` under `ProtectSystem=strict` so port blocking (`/devices/block`, `/devices/allow`) and quarantine (`/quarantine`) do not fail with `EROFS`.
- **Desktop `udisks2` Mount Note**: Most Linux desktop environments auto-mount removable USB drives under `/run/media/<desktop-user>` with `0700` permissions. While `usb-analyzer-api.service` / `usb-analyzer-monitor.service` allow `/run/media` inside `ProtectSystem=strict`, non-root service account `usb-analyzer` may require POSIX ACLs (`setfacl -m u:usb-analyzer:rwx`) on the mount point or root-owned mount rules (`/etc/fstab` / `udisks2` shared mount) to isolate/restore files inside desktop-user mounts.
- [`deploy/linux/uninstall.sh`](../deploy/linux/uninstall.sh): Removes services/udev rules and preserves `/var/lib/usb-analyzer`, logs, and config unless `--purge-data` is explicitly confirmed.

---

## 6. Online SQLite Backup, Restore & Retention Purge

- **Via UI / Authenticated API**:
  - Open **Settings -> Database Integrity, Retention & Recovery** (or click **Backup DB** in Overview header) to run **Verify Event Chain**, **Create SQLite Backup**, **Purge Old Events**, or **Restore** from **Available SQLite database backups** (`GET /api/v1/database/backups`, `POST /api/v1/database/backup`, `POST /api/v1/database/restore`, `POST /api/v1/system/retention/purge`).
  - Clean backups flush WAL state (`PRAGMA wal_checkpoint(TRUNCATE)`) into self-contained single files without `-wal`/`-shm` sidecars.
- **Via Python (`DatabaseBackupManager`)** while stopped:
  ```powershell
  .\stop_usb_analyzer.bat
  $env:PYTHONPATH = "$PWD\code"
  .\venv\Scripts\python.exe -c "from usb_analyzer.core.database import DatabaseBackupManager; print(DatabaseBackupManager('data/usb_analyzer.db').restore_backup('data/backups/manual_backup.db'))"
  .\start_usb_analyzer.bat
  ```
