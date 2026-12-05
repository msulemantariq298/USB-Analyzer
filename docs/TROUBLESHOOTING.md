# USB Analyzer v0.2.0 — Troubleshooting Guide

---

## 1. Port Blocking Fails (`Administrator Privileges Required` / `DEGRADED`)

- **Symptom**: `/api/v1/capabilities` reports `enforcement.status == "DEGRADED"`, `can_block_ports == false`, or alerts show `Block Failed (Administrator Privileges Required)`.
- **Cause**:
  - On Windows, `pnputil.exe /disable-device` requires Administrator elevation (`is_process_admin() == True`). `WindowsPnpUtilBlocker` also probes `cfgmgr32` `CM_Get_DevNode_Status` so already-enabled devices skip redundant `/enable-device` calls and disconnected nodes report clean errors.
  - On Linux, writing `/sys/bus/usb/devices/*/authorized` requires root (`euid == 0`) or `udev` write permission (`0664` for group `usb_analyzer` via `99-usb-analyzer.rules`).
- **Remediation**:
  - **Windows**: Start USB Analyzer from an elevated Administrator PowerShell/Command Prompt, or install Scheduled Tasks via [`deploy/windows/install_service.ps1`](../deploy/windows/install_service.ps1) (`RunLevel Highest`).
  - **Linux**: Verify `99-usb-analyzer.rules` is loaded (`sudo udevadm control --reload-rules && sudo udevadm trigger`), confirm `usb-analyzer` belongs to `usb_analyzer`, and verify `ls -l /sys/bus/usb/devices/*/authorized`.
  - If you only need visibility without port blocking, set `USB_ANALYZER_POLICY_MODE=balanced` (default) or `audit_only`.

---

## 2. HID BadUSB Detection Shows `INACTIVE`, `DEGRADED`, or `UNAVAILABLE`

- **Symptom**: `/api/v1/capabilities` reports `hid_monitoring.status != "ACTIVE"`.
- **Cause & Expected Truthful Reporting**:
  - In standalone API mode (monitor not running), `hid_monitoring.status` is `INACTIVE`.
  - When the monitor is running interactively out-of-process, `monitor_heartbeat` propagates live HID status cleanly (`DEGRADED` when running out-of-process until live desktop hook state reports ready; check `<log_dir>/monitor.log` for `"HID BadUSB backend active"`).
  - Under Windows Session 0 (`install_service.ps1 -RunAsSystem`), `monitor_heartbeat` propagates Session-0 `UNAVAILABLE` directly to `/api/v1/capabilities`.
- **Remediation**:
  - Reinstall without `-RunAsSystem` so `USBAnalyzerMonitor` runs in the interactive user's elevated desktop session (`AtLogOn`), where `WM_INPUT` can inspect hardware timing (`hDevice > 0`).
  - On Linux, ensure `code[linux]` (`evdev`, `pyudev`) is installed, `/dev/input/event*` is readable via `input`/`usb_analyzer` ACLs (`99-usb-analyzer.rules`), and hot-plug udev events are enabled.

---

## 3. Windows SetupAPI / WMI COM Errors or Polling Fallback

- **Symptom**: `monitor.log` notes WMI fallback or slow enumeration.
- **Details**: USB Analyzer uses fast Win32 `setupapi.dll` + `cfgmgr32.dll` (`~31 ms`) paired with COM STA `WMI` (`Win32_DeviceChangeEvent` on `usb-wmi-events`) and automatic `1.0s` interval polling fallback.
- **Remediation**: Verify `pywin32` / `wmi` imports in the venv and confirm Windows `Winmgmt` service is running (`sc.exe query Winmgmt`) if WMI fallback is ever needed.

---

## 4. Storage Scans Report `unable_to_scan` or `partially_scanned`

- **Symptom**: A scanned USB drive or archive reports `unable_to_scan` or `partially_scanned` instead of `informational` (`0/100 SAFE`).
- **Cause**: Password-protected/encrypted `.zip`/`.7z`/`.rar` containers, corrupted/truncated archives, `.iso`/`.img` disk images, oversized archives exceeding decompression bounds, NTFS Alternate Data Stream read errors, or OS real-time AV file locks (`WinError 225`) prevent full payload inspection, so USB Analyzer intentionally refuses to declare `0/100 SAFE`.
- **Remediation**: Inspect flagged files under **Hardware & Files -> Files -> Details** (**File Forensic Inspection** modal); isolate (`Isolate`) or avoid executing unverified encrypted/truncated payloads from untrusted USB drives.

---

## 5. Quarantine Restore Fails Due to Changed Drive Letter

- **Symptom**: Original removable drive letter (`E:\`) is unmounted or mounted under a different drive (`F:\`).
- **Remediation**: In **Quarantine Vault -> Restore** (**Restore Quarantined Artifact?**), enter a new destination folder on any currently mounted removable USB root inside **Alternate Removable USB Directory (Optional Cross-Drive Restore)** (or pass `target_dir` in `POST /api/v1/quarantine/{id}/restore`). Host system drives (`C:\`) and symlinks/reparse points remain strictly rejected.

---

## 6. `start_usb_analyzer.bat` / `stop_usb_analyzer.bat` Errors

- **Missing venv / `dist/index.html`**: Create `code\.venv` or `venv` and install `-e ".\code[dev]"`; build frontend in `code\frontend` with `npm ci && npm run build`.
- **Processes remain active after `stop_usb_analyzer.bat`**: Run `stop_usb_analyzer.bat` from an **Administrator** prompt (required to terminate elevated monitor/Scheduled Task PIDs), or run `Stop-ScheduledTask -TaskName USBAnalyzerMonitor, USBAnalyzerAPI`.

---

## 7. `401 Unauthorized` or `403 Forbidden` on API / WebSocket Requests

- **403 `Forbidden Origin header` / `Cross-site request blocked`**: Only same-origin loopback origins (`127.0.0.1`, `localhost`, `::1` matching API or Vite dev port) are allowed in production (`"testserver"` is blocked unless `USB_ANALYZER_ALLOW_TESTSERVER=1` during automated tests, and omitted-port URLs are checked against `80`/`443`).
- **401 `Unauthorized`**: All `16` sensitive GET plus `12` POST and `3` DELETE routes require `X-API-Token` / `Authorization: Bearer` (from `.api_token`) OR HMAC-signed `usb_analyzer_session` cookie (expires every `3600s` by default) + matching `X-CSRF-Token`. Browser tabs refresh expired sessions automatically.
- **WebSockets (`/api/v1/ws/telemetry`)**: Authenticate via cookie or first-frame `{"type": "auth", "token": "<api_token>"}` within `5s`; query-string tokens are ignored.

---

## 8. SQLite Integrity, Schema Downgrade, Backup & Retention Issues

- **Integrity or Hash-Chain Errors (`database_ok: false` / `valid: false`)**: Verify with `upgrade_backup.ps1` and restore a clean snapshot via **Settings -> Database Integrity, Retention & Recovery** or `POST /api/v1/database/restore` (after verifying `PRAGMA integrity_check`).
- **Schema Version Newer Than Application**: Opening a `v4+` database in `v3` raises an explicit downgrade protection error (`RuntimeError`) to prevent silent corruption—upgrade USB Analyzer or restore a `v3`-compatible backup.
- **Large Event Database**: Use **Prune Events Older Than (Days)** -> **Purge Old Events** in Settings (or `POST /api/v1/system/retention/purge`) to purge events older than configured retention days while preserving clean hash-chain continuity from genesis.

---

## 9. Pytest Symlink Skips & Playwright Chromium

- **`2 skipped` in `pytest` on Windows (`WinError 1314`)**: `test_storage_scanner.py` lines `106` & `150` skip directory symlink tests on unprivileged Windows accounts without Developer Mode / `SeCreateSymbolicLinkPrivilege`.
- **Playwright Chromium**: Install once via `.\venv\Scripts\python.exe -m playwright install chromium` (Linux CI: `uv run --frozen playwright install --with-deps chromium`).
