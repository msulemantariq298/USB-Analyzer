# USB Analyzer v0.2.0 — Troubleshooting Guide

---

## 1. Port Blocking Fails (`Administrator Privileges Required` / `DEGRADED`)

- **Symptom**: `/api/v1/capabilities` reports `enforcement.status == "DEGRADED"`, `can_block_ports == false`, or alerts show `Block Failed (Administrator Privileges Required)`.
- **Cause**:
  - On Windows, `pnputil.exe /disable-device` requires Administrator elevation (`is_process_admin() == True`). `WindowsPnpUtilBlocker` also probes `cfgmgr32` `CM_Get_DevNode_Status` so already-enabled devices skip redundant `/enable-device` calls and disconnected nodes report clean errors.
  - On Linux, writing `/sys/bus/usb/devices/<port>/authorized` requires root (`euid == 0`) or the `udev` group permission (`0664`, group `usb_analyzer`, via `99-usb-analyzer.rules`). Root hubs (`usbN`) are intentionally excluded. Linux blocking is **post-enumeration** (the device was already enumerated and bound); it is not pre-driver protection unless `authorized_default=0` is configured, which this project does not do (see DEPLOYMENT.md §6).
- **Remediation**:
  - **Windows**: Start USB Analyzer from an elevated Administrator PowerShell/Command Prompt, or install Scheduled Tasks via [`deploy/windows/install_service.ps1`](../deploy/windows/install_service.ps1) (`RunLevel Highest`).
  - **Linux**: Reload the rules (`sudo udevadm control --reload-rules && sudo udevadm trigger --action=change --subsystem-match=usb --subsystem-match=input && sudo udevadm settle`), confirm `usb-analyzer` belongs to `usb_analyzer`, and check `ls -l /sys/bus/usb/devices/[0-9]*-*/authorized`.
  - **Windows Scheduled Tasks for a standard user**: `RunLevel Highest` cannot elevate a non-administrator, so blocking reports `block_requires_elevation`. Register the tasks for an administrator account (`install_service.ps1 -TaskUser`).
  - If you only need visibility without port blocking, set `USB_ANALYZER_POLICY_MODE=balanced` (default) or `audit_only`.

---

## 2. HID BadUSB Detection Shows `INACTIVE`, `DEGRADED`, or `UNAVAILABLE`

- **Symptom**: `/api/v1/capabilities` reports `hid_monitoring.status != "ACTIVE"`.
- **Cause & Expected Truthful Reporting**:
  - In standalone API mode (monitor not running), `hid_monitoring.status` is `INACTIVE`.
  - When the monitor is running interactively out-of-process, `monitor_heartbeat` propagates live HID status cleanly (`DEGRADED` when running out-of-process until live desktop hook state reports ready; check `<log_dir>/monitor.log` for `"HID BadUSB backend active"`).
  - Under Windows Session 0 (`install_service.ps1 -RunAsSystem`), `monitor_heartbeat` reports Session-0 `DEGRADED` directly to `/api/v1/capabilities`.
- **Remediation**:
  - Reinstall without `-RunAsSystem` so `USBAnalyzerMonitor` runs in the interactive user's elevated desktop session (`AtLogOn`), where `WM_INPUT` can inspect hardware timing (`hDevice > 0`).
  - On Linux, ensure `code[linux]` (`evdev`, `pyudev`) is installed and that `/dev/input/event*` is readable. Nodes stay `root:input 0660`; the monitor reads them through `SupplementaryGroups=input` or the optional `usb_analyzer` ACL. If `setfacl` is missing or ACLs are unsupported, look for `usb-analyzer-udev` messages in `journalctl`. The monitor unit must keep `AF_NETLINK` in `RestrictAddressFamilies`, otherwise hot-plug events degrade to interval polling.

---

## 3. Windows SetupAPI / WMI COM Errors or Polling Fallback

- **Symptom**: `monitor.log` notes WMI fallback or slow enumeration.
- **Details**: USB Analyzer uses fast Win32 `setupapi.dll` + `cfgmgr32.dll` paired with COM STA `WMI` (`Win32_DeviceChangeEvent` on `usb-wmi-events`) and automatic `1.0s` interval polling fallback.
- **Remediation**: Verify `pywin32` / `wmi` imports in the venv and confirm Windows `Winmgmt` service is running (`sc.exe query Winmgmt`) if WMI fallback is ever needed.

---

## 4. Storage Scans Report `unable_to_scan` or `partially_scanned`

- **Symptom**: A scanned USB drive or archive reports `unable_to_scan` or `partially_scanned` instead of `clean` (`0/100 CLEAN`; legacy `"informational"` values map to `clean` in `ScanClassification`).
- **Cause**: Password-protected/encrypted `.zip`/`.7z`/`.rar` containers, corrupted/truncated archives (including corrupt TAR tails), `.iso`/`.img` disk images, oversized files/archives exceeding limits (`1 GiB` per-file cap, `300s` budget, or archive decompression bounds), NTFS Alternate Data Stream read errors, or OS real-time AV file locks (`WinError 225`) prevent full payload inspection, so USB Analyzer intentionally refuses to declare `0/100 CLEAN`.
- **Remediation**: Inspect flagged files under **Hardware & Files -> Files -> Details** (**File Forensic Inspection** modal); isolate (`Isolate`) or avoid executing unverified encrypted/truncated payloads from untrusted USB drives.

---

## 5. Quarantine Restore Fails Due to Changed Drive Letter

- **Symptom**: Original removable drive letter (`E:\`) is unmounted or mounted under a different drive (`F:\`).
- **Remediation**: In **Quarantine Vault -> Restore** (**Restore Quarantined Artifact?**), enter a validated **local directory** (`target_dir`, such as `F:\Restored` or a local staging folder) or pass `target_dir` in `POST /api/v1/quarantine/{id}/restore`. All `\\` and `//` UNC/network/device paths, drive-relative paths, `..`, symlinks/reparse points, and protected OS/vault/app-data/Startup directories remain strictly rejected.

---

## 6. Launchers, Installer & Scheduled Tasks (Windows)

- **Missing venv / `dist/index.html`**: Run `deploy\windows\bootstrap_venv.ps1 -RepoRoot <dir>` (64-bit Python 3.11+), or create `code\.venv` and `pip install -e ".\code[dev]"`. To rebuild the frontend, run `cd code\frontend && npm ci && npm run build`.
- **Where are the logs?** `<data_dir>\logs`. The launchers print the exact path on failure (`launcher_check.py --print-log-dir`). Files: `usb-analyzer-api.log`, `monitor.log` (application), `api.boot.log` / `monitor.boot.log` (CLI start), `api.task.log` / `monitor.task.log` (Scheduled Tasks, including import errors before logging starts). The installed app uses `%LOCALAPPDATA%\USBAnalyzer\logs` for the desktop user, never `C:\Program Files\USB Analyzer\data`.
- **Dashboard shows "Session required"**: open it with the Start Menu shortcut, `start_usb_analyzer.bat --open`, `usb-analyzer open`, or a URL printed by `usb-analyzer launch-url`. Visiting `http://127.0.0.1:8000/` directly cannot create a session. Tickets are single-use and expire after `USB_ANALYZER_LAUNCH_TICKET_TTL_SECONDS` (120 s).
- **Shortcut and tasks disagree on data** (empty dashboard, `401` from the launcher): the launcher reads `usb_analyzer_layout.cmd` in the install directory. Re-run `install_service.ps1 -UseLocalAppData` to rewrite it. Data and Scheduled Tasks belong to the desktop user that was detected at install time (see the `Task user` line in the install log). Other Windows accounts get their own data directory.
- **Installer aborted in "Preparing to install"**: see `%TEMP%\usb-analyzer-preinstall.log`. Typical causes are no 64-bit Python 3.11+ (or not the wheelhouse's exact version), an unkillable USB Analyzer process, or a failed pre-upgrade DB backup. Nothing was changed.
- **Post-install configuration failed**: see `%TEMP%\usb-analyzer-postinstall.log`. The previous code, venv and (if the schema changed) database were restored, and the replaced DB was kept as `*.failed-upgrade-*`. Re-run the previous installer to realign "Installed apps".
- **Processes remain after `stop_usb_analyzer.bat`**: processes started by the elevated Scheduled Tasks can only be stopped from an **Administrator** prompt (`schtasks /End /TN USBAnalyzerAPI`, `Stop-ScheduledTask -TaskName USBAnalyzerMonitor,USBAnalyzerAPI`, or `uninstall_service.ps1`).
- **UAC prompt used a different administrator account**: the scripts target the desktop session owner and log `[WARN] UAC account mismatch`. If that is wrong, pass `-TaskUser DOMAIN\name`.

---

## 7. `401 Unauthorized`, `403`, or `421` on API / WebSocket Requests

- **421 `Misdirected Request`**: the `Host` header is not `127.0.0.1` / `localhost` / `[::1]` with the configured `USB_ANALYZER_API_PORT` (DNS-rebinding protection). Use the loopback URL printed by the launcher.
- **403 Origin rejected**: only same-origin loopback origins are accepted. Vite dev origins (5173/4173) require `USB_ANALYZER_ALLOW_DEV_ORIGINS=true`, and `testserver` requires `USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN=true` (set explicitly by the test suite only).
- **401 Unauthorized**: requests need `X-API-Token` / `Authorization: Bearer` (from `.api_token`) **or** the `SameSite=Strict` HttpOnly session cookie plus a matching `X-CSRF-Token`. Sessions are created only by `POST /api/v1/auth/session` with a launch ticket (`POST /api/v1/auth/launch-ticket` -> `#launch=<ticket>`), a valid cookie (renewal), or the API token. `GET /api/v1/auth/session` is a read-only probe and never issues credentials; `POST /api/v1/auth/logout` revokes the active session immediately. Sessions last `USB_ANALYZER_SESSION_TOKEN_TTL_SECONDS` (3600 s), renewable up to `USB_ANALYZER_SESSION_ABSOLUTE_TTL_SECONDS` (43200 s / 12 h). Rotating the API token ends all sessions.
- **WebSockets (`/api/v1/ws/telemetry`)**: browser cookie connections must send a first-frame `{"type": "auth", "csrf_token": "..."}` handshake within `5.0s` (API-token clients may use `X-API-Token` / `Bearer` headers or `{"type": "auth", "token": "..."}`). Close code `4401` means auth failure, session expiry/renewal, or logout; `1008` means an Origin/Host/Fetch-Metadata policy violation (never triggers session refresh).

---

## 8. SQLite Integrity, Schema Downgrade, Backup & Retention Issues

- **Integrity or Hash-Chain Errors (`database_ok: false` / `valid: false` / HTTP `422` on restore)**: Verify with `upgrade_backup.ps1` and restore a clean snapshot via **Settings -> Database Integrity, Retention & Recovery** or `POST /api/v1/database/restore` (which verifies `PRAGMA integrity_check`, schema `CANONICAL_TABLES`, foreign keys, and the SHA-256 hash chain, rejecting broken chains with HTTP `422` unless `allow_broken_chain=true`, and rejecting reserved DOS/ADS/dot filenames).
- **Schema Version Newer Than Application**: Opening a `v5+` database in `v4` (`SCHEMA_VERSION = 4`) raises an explicit downgrade protection error (`RuntimeError`) to prevent silent corruption—upgrade USB Analyzer or restore a `v4`-compatible backup.
- **Large Event Database**: Use **Prune Events Older Than (Days)** -> **Purge Old Events** in Settings (or `POST /api/v1/system/retention/purge`) to purge events older than configured retention days while preserving verifiable hash-chain continuity via `event_chain_anchors`.

---

## 9. Pytest Symlink Skips & Playwright Chromium

- **`2 skipped` in `pytest` on Windows (`WinError 1314`)**: `test_storage_scanner.py` lines `106` & `150` skip directory symlink tests on unprivileged Windows accounts without Developer Mode / `SeCreateSymbolicLinkPrivilege`.
- **Playwright Chromium**: Install once via `.\venv\Scripts\python.exe -m playwright install chromium` (Linux CI: `uv run --frozen playwright install --with-deps chromium`).

---

## 10. Linux Services (`systemd` / `udev`)

- **Service fails with `EROFS` / permission denied**: the units only grant `ReadWritePaths=<data-dir> <log-dir>` (the API also gets `-/media -/run/media -/mnt` for quarantine and restore). Paths configured outside these must be re-installed with `install.sh --data-dir/--log-dir` so the units are re-rendered. Do not hand-edit the rendered units.
- **Port changed but the monitor still uses the old one**: remove `USB_ANALYZER_API_BASE_URL` from `/etc/usb-analyzer/usb-analyzer.env` (it is derived from `API_HOST`/`API_PORT`), then `systemctl restart usb-analyzer-api usb-analyzer-monitor`.
- **Scanner sees no files on a desktop-mounted drive**: udisks2 mounts under `/run/media/<user>` with per-user permissions. Grant the service account read access (`setfacl -m u:usb-analyzer:rx /run/media/<user>`), and check that the mount is visible inside the unit's namespace (`nsenter -t <MainPID> -m ls /run/media/<user>`). Mount propagation into hardened units is not yet verified on real hardware.
- **Upgrade failed health check**: `install.sh` already rolled back (`current` points at the previous release, and the DB backup was restored if the schema changed). Inspect `journalctl -u usb-analyzer-api -u usb-analyzer-monitor -n 100`; the failed release is kept under `<prefix>/releases/`.

