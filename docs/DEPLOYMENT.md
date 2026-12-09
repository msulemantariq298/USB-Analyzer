# USB Analyzer v0.2.0 — Deployment & Operations Guide

---

## 1. Prerequisites & Build Artifacts

- **64-bit (x64) Python `>=3.11`**. Every installer runs a preflight (`deploy/common/deploy_helpers.py preflight`) and refuses older or 32-bit interpreters with an actionable message. On Windows, install Python **for all users** (under `C:\Program Files`): elevated Scheduled Tasks load the base interpreter's DLLs, and a per-user Python is user-writable.
  - Core + Windows deps (`code/pyproject.toml`): `fastapi`, `httpx`, `psutil`, `pydantic-settings`, `uvicorn[standard]`, `yara-x`, plus `pywin32` & `wmi` on `win32`.
  - Linux optional extras (`code[linux]`): `evdev`, `pyudev`.
- **Prebuilt Frontend Bundle (`code/usb_analyzer/api/static/dist/`)** is tracked in the repository. Rebuild with Node.js 20+:
  ```bash
  cd code/frontend && npm ci && npx tsc --noEmit && npx biome check src && npm run build
  ```

---

## 2. Opening the Dashboard (launch tickets)

Visiting `http://127.0.0.1:<port>/` alone **cannot** create a browser session (`GET /api/v1/auth/session` is read-only). Always open the dashboard through the CLI, which uses the API token to mint a single-use launch ticket (TTL `USB_ANALYZER_LAUNCH_TICKET_TTL_SECONDS`, default 120 s) and opens `http://127.0.0.1:<port>/#launch=<ticket>`:

| Command | Effect |
| :--- | :--- |
| `usb-analyzer open` / `python -m usb_analyzer.service open` | Starts the service if needed and opens the dashboard with a fresh ticket |
| `usb-analyzer launch-url` | Prints the one-time `#launch=` URL (for headless/remote-desktop use or a different user's browser) |

The Windows Start Menu shortcut and `start_usb_analyzer.bat --open` call `python -m usb_analyzer.service open`. Without a ticket or a valid session cookie the dashboard shows a "Session required" state.

---

## 3. Environment Variables (`USB_ANALYZER_*`)

Settings are loaded by `usb_analyzer.core.config.Settings`. Sources, lowest to highest precedence: built-in defaults → `.env` files (`<repo>/.env`, `<repo>/code/.env`, `%LOCALAPPDATA%\USBAnalyzer\.env` / `$XDG_DATA_HOME/usb-analyzer/.env`, `./.env`) → real process environment. [`code/.env.example`](../code/.env.example) can be copied **verbatim**: every active line equals the default and path variables are commented out.

**Relative path anchoring:** a relative `DATA_DIR` is anchored to the repo root (source checkout) or to `%LOCALAPPDATA%` / `$XDG_DATA_HOME` (installed package). A relative `DATABASE_PATH` is anchored to the repo root (checkout) or `DATA_DIR` (installed). Relative `QUARANTINE_DIR`, `LOG_DIR`, `SPOOL_DIR` and `AUTH_TOKEN_PATH` are anchored to `DATA_DIR`, so use only the leaf name (`quarantine`). `data/quarantine` would resolve to `DATA_DIR/data/quarantine`.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `USB_ANALYZER_APP_NAME` | `USB Analyzer` | FastAPI application title |
| `USB_ANALYZER_APP_VERSION` | `0.2.0` | Reported application version |
| `USB_ANALYZER_DATA_DIR` | `<repo>/data` in a source checkout; otherwise `%LOCALAPPDATA%\USBAnalyzer` / `~/.local/share/usb-analyzer`. Windows installer: the desktop user's `%LOCALAPPDATA%\USBAnalyzer`; Linux installer: `/var/lib/usb-analyzer` | Root runtime data directory |
| `USB_ANALYZER_DATABASE_PATH` | `<data_dir>/usb_analyzer.db` | SQLite WAL database |
| `USB_ANALYZER_QUARANTINE_DIR` | `<data_dir>/quarantine` | Quarantine Vault |
| `USB_ANALYZER_LOG_DIR` | `<data_dir>/logs` (Linux installer: `/var/log/usb-analyzer`) | `usb-analyzer-api.log`, `monitor.log`, `api.boot.log`/`monitor.boot.log` (CLI start), `api.task.log`/`monitor.task.log` (Windows Scheduled Tasks) |
| `USB_ANALYZER_SPOOL_DIR` | `<data_dir>/spool` | Offline event spool |
| `USB_ANALYZER_AUTH_TOKEN_PATH` | `<data_dir>/.api_token` | Local API token (restricted DACL / `0600`) |
| `USB_ANALYZER_API_PREFIX` | `/api/v1` | REST & WebSocket prefix |
| `USB_ANALYZER_API_HOST` | `127.0.0.1` | Bind address; must stay loopback (Host/Origin validation) |
| `USB_ANALYZER_API_PORT` | `8000` | API port (`1–65535`) |
| `USB_ANALYZER_API_BASE_URL` | derived: `http://<API_HOST>:<API_PORT>` | Monitor/CLI → API URL. Leave it unset: if you set it, changing only `API_PORT` leaves the monitor on the old port |
| `USB_ANALYZER_API_TIMEOUT_SECONDS` | `5.0` | HTTP client timeout |
| `USB_ANALYZER_POLICY_MODE` | `balanced` | Initial policy (`balanced`, `enforce`, `audit_only`); a value saved in the DB takes precedence |
| `USB_ANALYZER_CONSOLE_HID_SELF_PROTECT` | `true` | Never disable the baseline console keyboard/mouse |
| `USB_ANALYZER_AUTH_ENABLED` | `true` | Require authentication (disable only for local development) |
| `USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN` | `false` | Test suites only (set explicitly by `tests/conftest.py`) |
| `USB_ANALYZER_ALLOW_DEV_ORIGINS` | `false` | Allow Vite dev origins 5173/4173 |
| `USB_ANALYZER_SESSION_TOKEN_TTL_SECONDS` | `3600` | Browser session lifetime (renewable) |
| `USB_ANALYZER_SESSION_ABSOLUTE_TTL_SECONDS` | `43200` | Hard ceiling for a renewed session |
| `USB_ANALYZER_LAUNCH_TICKET_TTL_SECONDS` | `120` | Lifetime of a one-time launch ticket |
| `USB_ANALYZER_ENFORCEMENT_DRY_RUN` | `false` | Test/dev: record enforcement decisions without touching the OS |
| `USB_ANALYZER_MAX_EVENT_RETENTION_DAYS` | `90` | Retention cutoff (`>= 0`) |
| `USB_ANALYZER_HOST_AV_SCAN_ENABLED` | `false` | Opt-in host AV scan (`MpCmdRun.exe` / `clamscan`) |
| `USB_ANALYZER_LOG_LEVEL` | `INFO` | Python logging level |
| `USB_ANALYZER_DISABLE_NOTIFICATIONS` | `false` | Suppress Windows toast notifications in headless/CI sessions (`Settings.disable_notifications`) |
| `USB_ANALYZER_SERVICE_MANAGED` | `false` | `true` when Scheduled Tasks / `systemd` own the API & monitor (`usb-analyzer open` never spawns processes) |
| `USB_ANALYZER_MONITOR_HEARTBEAT_MAX_AGE_SECONDS` | `20.0` | Age threshold after which a stale monitor heartbeat reports `stalled` |
| `USB_ANALYZER_SERVICE_LOCK_TIMEOUT_SECONDS` | `20.0` | Cross-process service startup lock timeout |

All 50 `Settings` fields—including storage-scanner, YARA-X, archive, MS-OVBA, ADS, Authenticode, and concurrency limits (`USB_ANALYZER_SCAN_*`, `USB_ANALYZER_ARCHIVE_*`, `USB_ANALYZER_OFFICE_MAX_CONTAINER_BYTES`, `USB_ANALYZER_YARA_SCAN_TIMEOUT_SECONDS`, `USB_ANALYZER_HOST_AV_TIMEOUT_SECONDS`)—are documented with their defaults in [`code/.env.example`](../code/.env.example) and `code/usb_analyzer/core/config.py`. Loading a working-directory `.env` file (`$PWD/.env`) is disabled by default and requires setting `USB_ANALYZER_LOAD_CWD_ENV=1`.

---

## 4. Manual & CLI Startup (developer checkout)

### Option A: Windows batch launchers
```powershell
.\start_usb_analyzer.bat            # start, verify health/heartbeat, and open the dashboard in your browser
.\start_usb_analyzer.bat --no-open  # start and verify in the background without opening a browser tab
.\stop_usb_analyzer.bat
```
Both resolve every path from the script directory (`%~dp0`) and quote it, so paths with spaces or parentheses work. They look for `code\.venv`, `venv`, or `.venv`, check that the interpreter is 64-bit Python 3.11+, and print the real log file paths when something fails. If `usb_analyzer_layout.cmd` exists (written by the installer or `install_service.ps1`), the launchers use the same data directory and port as the Scheduled Tasks. In Scheduled-Task mode they start or end the tasks instead of spawning duplicate processes.

### Option B: CLI
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m usb_analyzer.service start --no-browser
.\venv\Scripts\python.exe -m usb_analyzer.service status --json
.\venv\Scripts\python.exe -m usb_analyzer.service open
.\venv\Scripts\python.exe -m usb_analyzer.service stop
```

### Option C: Foreground
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000
.\venv\Scripts\python.exe -m usb_analyzer.device_monitor.windows --interval 1.0
```

---

## 5. Windows Installer, Bundle & Scheduled Tasks (`deploy/windows/`)

### Bundle and installer
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\build_bundle.ps1 -IncludeWheelhouse
```
- Stages `dist\usb-analyzer-win64\` with `MANIFEST.sha256`, which holds the SHA-256 of every staged file, including wheels.
- `-IncludeWheelhouse` adds `wheels\` and `wheels\wheelhouse.json`, which records the Python `MAJOR.MINOR` and platform the wheels were built for. Offline installs require exactly that interpreter.
- If Inno Setup 6 is installed, the script compiles `dist\usb-analyzer-setup-<version>.exe`. The installer is unsigned unless Authenticode-signed; the signature is the real integrity anchor, and the manifest detects corrupted or partial bundles.

### Install / upgrade sequence (Inno Setup)
1. **PrepareToInstall** runs `preinstall.ps1` from `{tmp}` before any file is replaced:
   - Python preflight (x64, 3.11+, wheelhouse ABI).
   - On upgrade: stop the Scheduled Tasks and every USB Analyzer process.
   - Snapshot the current code to `{app}\.rollback`.
   - Take a WAL-checkpointed, integrity-verified DB backup to `<data>\backups\usb_analyzer_pre_upgrade_<UTC>.db`.
   - Any failure aborts setup with nothing changed.
2. Files are copied while no writer is running.
3. **post_install.ps1**:
   - Verifies `MANIFEST.sha256`.
   - Runs `bootstrap_venv.ps1`, which rebuilds `code\.venv` whenever `pyproject.toml`, the wheelhouse or the base Python changed (recorded in `usb_analyzer_venv.json`). The previous venv is kept as `.venv.previous`. Offline installs use `pip install --no-index --find-links wheels`.
   - Precompiles bytecode, so nothing is written under Program Files at runtime.
   - With the "Run at logon" task selected (or tasks already present), runs `install_service.ps1`: stop writers → migrate → register tasks → start → `/api/v1/health` (`database_ok`) **and** a fresh monitor heartbeat.
   - Writes `usb_analyzer_layout.cmd` for the launchers.
4. **Rollback on failure:**
   - Stop everything.
   - Restore the code snapshot and the previous venv.
   - Restore the pre-upgrade DB backup if the schema version changed; the replaced DB is kept aside as `*.failed-upgrade-*`, never deleted.
   - Restart the previous tasks.
   - Setup shows the log path (`%TEMP%\usb-analyzer-postinstall.log`). Re-run the previous installer afterwards so "Installed apps" shows the restored version.

### Data location and the UAC account mismatch
- Data **never** lives under Program Files. The installed app uses `%LOCALAPPDATA%\USBAnalyzer` of the **interactive desktop user**.
- When a standard user elevates setup with a different administrator account, the scripts detect the owner of the desktop session (`explorer.exe` in the setup's session). They then use that user's profile for data and tasks, print a warning, and re-grant that user access to anything created while elevated.
- Override with `install_service.ps1 -TaskUser DOMAIN\name`.
- Legacy data found in `{app}\data`, from earlier builds, is reported and preserved, never moved or deleted.

### Scheduled Tasks (manual, Administrator PowerShell)
```powershell
# Interactive desktop user, AtLogOn, RunLevel Highest, data in that user's %LOCALAPPDATA%\USBAnalyzer
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install_service.ps1 -UseLocalAppData [-TaskUser DOMAIN\name] [-ApiPort 8000]

# Stop writers, back up, migrate (manual upgrade of an unpacked bundle)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\upgrade_backup.ps1 -UseLocalAppData -StopServices -RunMigrations -AllowMissing

# Remove tasks; data preserved unless -PurgeData (validated path, typed confirmation or -Force)
powershell -ExecutionPolicy Bypass -File .\deploy\windows\uninstall_service.ps1 -UseLocalAppData
```
- Tasks run `deploy\windows\run_component.ps1`. It exports every `USB_ANALYZER_*` path explicitly and appends start-up output to `<logs>\api.task.log` / `monitor.task.log` (rotated at 10 MB).
- **Session 0 / HID limitation:**
  - Windows Raw Input (`WM_INPUT`) only observes the interactive desktop. A SYSTEM service or task runs in Session 0 and cannot see per-user keystroke timing, so the default is a logon task for the interactive user.
  - `-RunAsSystem` (AtStartup, data in `%ProgramData%\USBAnalyzer` unless `-DataDir`) keeps device monitoring and enforcement, but HID/BadUSB timing detection reports `UNAVAILABLE`.
  - `RunLevel Highest` elevates only if the task user is a local administrator. Otherwise pnputil blocking reports `block_requires_elevation`.

### Uninstall
- The uninstaller stops and removes the tasks and processes, then deletes the program files, venv, rollback material and layout file.
- It asks whether to **also delete user data**. The default answer is **No**, and silent uninstalls always keep data.

---

## 6. Linux Packaging, `systemd` & `udev` (`deploy/linux/`)

> [!WARNING]
> **Physical Linux verification pending (`NOT_TESTED_ENVIRONMENT`).** `deploy/linux/*` (`usb-analyzer-api.service.in`, `usb-analyzer-monitor.service.in`, `usb-analyzer.env.in`, `99-usb-analyzer.rules`, `install.sh`, `uninstall.sh`, `build_wheelhouse.sh`) is validated only via static/mocked tests (`bash -n`, unit/udev/env structure tests in `code/tests/test_deploy_static.py`, mocked `tmp_path` fixtures)—**not** executed on a physical Linux kernel/VM with `systemd` or `udev`. Linux `sysfs` `authorized=0` blocking is **post-enumeration** (`ACCEPTED_LIMITATION`). Test on a staging machine first.

### Install / upgrade
```bash
./deploy/linux/build_wheelhouse.sh                       # optional: offline wheels + wheelhouse.json + SHA256SUMS
sudo ./deploy/linux/install.sh [--prefix /opt/usb-analyzer] [--data-dir DIR] [--log-dir DIR] \
     [--config-dir /etc/usb-analyzer] [--api-port 8000] [--policy-mode balanced] [--wheelhouse DIR] [--no-start]
```
- **Layout:** `<prefix>/releases/<version>-<UTC>/{code,venv,deploy,docs}`, plus `<prefix>/current -> releases/...` (atomic symlink switch).
- **Unit rendering:** the units are rendered from `usb-analyzer-*.service.in` with the real prefix, data, log and config paths and service account. Custom `--prefix`/`PREFIX` is honoured everywhere.
- **Upgrade sequence (stop → replace → start):**
  1. Build and smoke-test the new release while the old services keep running.
  2. Stop the monitor and the API.
  3. Back up the DB (verified).
  4. Switch `current`.
  5. Render the units and udev rules.
  6. Migrate.
  7. Start the services.
  8. Health check: `/api/v1/health` plus a fresh monitor heartbeat.
- **Rollback:** on failure, `current` is switched back to the previous release, the DB backup is restored if the schema changed, and the old services are restarted. Two releases are kept (`--keep-releases`). A legacy `<prefix>/code` + `.venv` layout is adopted as the rollback release.
- **Offline:** `--wheelhouse` verifies `SHA256SUMS` before `pip install --no-index` and requires the matching Python `MAJOR.MINOR`.
- **Single source of truth:**
  - `<config-dir>/usb-analyzer.env` (rendered from `usb-analyzer.env.in`) is the only `EnvironmentFile=` of both units. The units contain no hardcoded ports or paths.
  - `USB_ANALYZER_API_BASE_URL` is removed from existing env files, because it is derived from `API_HOST`/`API_PORT`.
  - CLI flags update the env file; other keys are left as the operator set them.
  - `<config-dir>/install.conf` records the paths used, for later upgrades and the uninstaller.

### systemd hardening
- Both units set:
  - `NoNewPrivileges=yes` and an empty `CapabilityBoundingSet=`/`AmbientCapabilities=`.
  - `ProtectSystem=strict` and `ProtectHome=read-only`.
  - `ProtectKernelModules`/`Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native` and `UMask=0077`.
  - `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`. `AF_NETLINK` is required by pyudev's hot-plug monitor.
- `MemoryDenyWriteExecute` is not set because yara-x uses a JIT.
- **No writable `/sys` grant:**
  - `ProtectSystem=strict` does not make `/sys` read-only, so sysfs `authorized` writes work through the udev group permission alone.
  - `ProtectKernelTunables` is deliberately unset, because it would make `/sys` read-only.
- **Writable paths:**
  - API: `ReadWritePaths=<data> <log> -/media -/run/media -/mnt`. Quarantine moves a flagged file off the USB volume and Restore writes it back.
  - Monitor: `ReadWritePaths=<data> <log>` and `ReadOnlyPaths=-/media -/run/media -/mnt`. The scanner only reads.
- **Per-user data dirs:** a `--data-dir` under `/home`, `/root` or `/run/user` triggers a warning. `ReadWritePaths` overrides `ProtectHome=read-only`, but the service user also needs traverse permission.
- **Desktop-mounted media (unverified):**
  - udisks2 mounts volumes under `/run/media/<user>` or `/media/<user>` with `0700`/ACL permissions for that user. The `usb-analyzer` account needs an ACL (`setfacl -m u:usb-analyzer:rx /run/media/<user>`) or a system-wide mount policy to read them.
  - Whether volumes mounted **after** the service started propagate into its mount namespace (`ProtectSystem=strict` uses slave propagation), and with which read-only flags, has **not been verified on a Linux host**. Confirm that a hot-plugged volume is visible with `sudo nsenter -t $(systemctl show -p MainPID --value usb-analyzer-monitor) -m ls /run/media/<user>` before relying on scanning.

### udev (`99-usb-analyzer.rules`)
- **Port authorization:** `/sys/bus/usb/devices/<port>/authorized` is made `0664` group `usb_analyzer` for **bus-port devices only** (`KERNEL=="[0-9]*-[0-9]*"`). Root hubs (`usbN`) are excluded, because de-authorizing a root hub drops every device on the bus, including the keyboard.
- **Blocking is post-enumeration, not pre-driver.** Writing `authorized=0` unbinds a device that the kernel already enumerated and bound, so a BadUSB device may act before the monitor reacts. True pre-driver blocking requires `authorized_default=0` on the root hubs. That leaves **every** newly attached device, including replacement keyboards and mice, dead until explicitly authorized, so these rules do not set it.
- **Keyboard evdev nodes:** they keep `GROUP="input"`, `MODE="0660"`. A read-only ACL for `usb_analyzer` is added when `setfacl` works. Otherwise nothing is changed: the monitor relies on `SupplementaryGroups=input`, and the fallback is logged via `logger -t usb-analyzer-udev`.
- **Reload sequence:** the installer and uninstaller run `udevadm control --reload-rules`, then `udevadm trigger --action=change --subsystem-match=usb --subsystem-match=input`, then `udevadm settle`.

### Opening the dashboard on Linux
The API token belongs to the service account (`0600`). Print a one-time URL and open it in the desktop browser within the ticket TTL:
```bash
sudo -u usb-analyzer bash -c 'set -a && source /etc/usb-analyzer/usb-analyzer.env && set +a && exec /opt/usb-analyzer/current/venv/bin/usb-analyzer launch-url'
```

### Uninstall
```bash
sudo ./deploy/linux/uninstall.sh [--purge-data [--yes]]
```
- Paths come from `install.conf`.
- Every `rm -rf` target is validated first. Empty paths, `/`, system directories, `$HOME`/home directories and directories without the installer's marker (`.usb-analyzer-install`, `.usb-analyzer-data`, `.usb-analyzer-logs`, `install.conf`) are refused.
- Data, logs and config are preserved unless `--purge-data` is confirmed.

---

## 7. Online SQLite Backup, Restore & Retention

- **UI / API:** use **Settings → Database Integrity, Retention & Recovery** (`GET /api/v1/database/backups`, `POST /api/v1/database/backup`, `POST /api/v1/database/restore`, `POST /api/v1/system/retention/purge`). Restores validate a staged copy (including SHA-256 hash-chain verification, rejecting broken chains with HTTP `422` unless `allow_broken_chain=true`), reject reserved DOS/ADS/dot filenames, and take a safety backup before an atomic replace.
- **Offline (service stopped), stdlib only:**
  ```powershell
  .\stop_usb_analyzer.bat
  python deploy\common\deploy_helpers.py backup-db --db "%LOCALAPPDATA%\USBAnalyzer\usb_analyzer.db" --dest "%LOCALAPPDATA%\USBAnalyzer\backups\manual.db"
  python deploy\common\deploy_helpers.py restore-db --db "%LOCALAPPDATA%\USBAnalyzer\usb_analyzer.db" --backup "%LOCALAPPDATA%\USBAnalyzer\backups\manual.db"
  .\start_usb_analyzer.bat
  ```
  `restore-db` keeps the replaced database aside (`*.failed-upgrade-*`) instead of deleting it.
