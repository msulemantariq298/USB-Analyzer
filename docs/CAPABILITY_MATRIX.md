# USB Analyzer v0.2.0 — Capability & Verification Matrix

This matrix documents every subsystem in **USB Analyzer v0.2.0** strictly according to ground-truth verification evidence (`code/usb_analyzer/core/capabilities.py`, live Windows execution, and `code/tests/`).

---

## 1. Verified on Windows

| Subsystem | Implementation | Verification Evidence | Runtime Conditions / Notes |
| :--- | :--- | :--- | :--- |
| **Windows Device Inventory** | `WindowsWmiProvider`, `WindowsDeviceInventoryService` (`Win32_PnPEntity`, `Win32_DiskDrive`, `Win32_DeviceChangeEvent`) | Verified on live Windows host (`start_usb_analyzer.bat` + `monitor.py`) and `test_device_monitor.py`, `test_windows_volume_mapping.py` | Uses single-worker COM STA thread (`pythoncom.CoInitialize` / `CoUninitialize`) and debounced event watcher with interval fallback. |
| **Hardware Fingerprinting & Spoof Detection** | `extract_fingerprint`, `detect_spoofed_identity`, `is_known_attacker_hardware` | Verified via `test_fingerprint.py` and `test_device_monitor.py` | Distinguishes factory serials from Windows port-synthesized instance IDs (`6&1234567&0`); detects 5 BadUSB hardware signatures (`KNOWN_ATTACKER_SIGNATURES`). |
| **Storage Malware Scanner** | `SignatureEngine` (`yara-x`), `analyze_file_stream`, `detect_magic_file_type`, `score_file_risk`, `scan_path`, `StorageScanService` | Verified via `test_signatures.py`, `test_storage_scanner.py`, `test_storage_scan_service.py` (2 symlink tests skipped on unprivileged Windows due to `WinError 1314`) | Evaluates **19** YARA-X rules and **7** hash IOCs; bounded ZIP inspection; read-only scanning; never deletes/modifies scanned files. |
| **Reversible Quarantine Vault** | `QuarantineVault` (`storage_scanner/quarantine.py`) | Verified via `test_quarantine.py` (including Windows NTFS junction blocking) and `test_api.py` | Atomic `O_EXCL` + `fsync`, SHA-256 triple-check, blocks symlinks/reparse points/traversal, restricts permissions (`icacls`), refuses mutations in `audit_only`. |
| **Windows Port Enforcement** | `WindowsPnpUtilBlocker` (`pnputil.exe /disable-device`, `/enable-device`, `/enum-devices`) | Verified via `test_policy.py` and `capabilities.py` | Requires **Administrator** elevation (`is_process_admin()`); operates **post-connection** after PnP enumeration; reports `DEGRADED` when unelevated. |
| **Windows HID Keystroke Defense** | `WindowsRawInputBackend` (`WM_INPUT` + `GetRawInputDeviceInfoW`), `KeystrokeDynamicsTracker` | Verified via `test_hid_detector.py` and ctypes Win32 backend | Non-logging (salted BLAKE2b scancode hash + timing only). **Requires an interactive desktop session**; Session 0 (`SYSTEM` services) cannot receive `WM_INPUT`. |
| **SQLite v2, Hash Chain & Online Backup** | `EventStore`, `DatabaseBackupManager`, `migrate_database` (`core/migrations.py`, `core/database.py`) | Verified via `test_database.py` and `deploy/windows/upgrade_backup.ps1` | WAL mode, 8 tables, `PRAGMA integrity_check`, SHA-256 event hash chain (`verify_chain()`), atomic `sqlite3.Connection.backup()`. |
| **Offline FIFO Event Spool** | `OfflineEventSpool`, `ResilientEventSink` (`core/spool.py`, `core/api_client.py`) | Verified via `test_api_client.py` and `test_api.py` | Bounds queue at `5000` events / `10 MiB`; strict FIFO flush ordering; surfaces pending backlog in `event_queue_health`. |
| **FastAPI Auth, CSRF, Rate Limits & WebSocket** | `api/main.py`, `api/security.py`, `ConnectionManager` | Verified via `test_api.py` | Loopback `Origin` & `Sec-Fetch-Site` policy, `HttpOnly` cookie + `X-CSRF-Token`, `X-API-Token`/`Bearer`, first-frame WS JSON auth, sliding-window rate limits. |
| **Prebuilt Offline Web Console** | React 19 + TypeScript + Vite 6 bundle (`code/usb_analyzer/api/static/dist/`) | Verified via `test_dashboard.py` and headless Chromium Playwright E2E (`test_e2e_browser.py`) | Zero external CDN links; local WOFF2 fonts (`Montserrat`, `JetBrains Mono`). |
| **Forensic Exports (CSV / JSON / PDF)** | `/api/v1/reports/events.csv`, `events.json`, `incident/pdf` (`reports/incident_pdf.py`) | Verified via `test_reports.py`, `test_api.py`, and `test_e2e_browser.py` | UTF-8 BOM CSV with formula-injection neutralization; zero-dependency PDF-1.4 vector report. |
| **Windows Launchers & Deployment Scripts** | `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`, `deploy/windows/*.ps1` | Verified on live Windows host (`start`/`stop` test on port `18088`, `upgrade_backup.ps1` temp DB run, PowerShell AST parser check) | `install_service.ps1` registers `USBAnalyzerAPI` and `USBAnalyzerMonitor` Scheduled Tasks. |

---

## 2. Verified in Simulated Linux Harness Only (Physical Kernel Unverified)

| Subsystem / Artifact | Implementation | Verification Evidence | What Remains Unverified |
| :--- | :--- | :--- | :--- |
| **Linux Device Enumeration** | `LinuxUdevProvider`, `enumerate_sysfs_devices` (`device_monitor/linux.py`) | Verified in `test_linux_monitor.py` and `test_cross_platform_capabilities.py` using `tmp_path` mock sysfs directories and monkeypatched interface tuples | Live `pyudev.Context()` enumeration, `/proc/mounts` correlation on real kernel block devices, and physical hotplug timing. |
| **Linux Pre-Driver Port Authorization** | `LinuxSysfsBlocker` (`policy/enforcement.py`) | Verified in `test_linux_monitor.py` and `test_cross_platform_capabilities.py` against `tmp_path` mock `authorized` files | Real kernel `/sys/bus/usb/devices/*/authorized` write behavior, `udev` race timing, and hub re-enumeration on physical Linux. |
| **Linux HID Keystroke Timing** | `LinuxEvdevBackend` (`hid_detector/detector.py`) | Verified in `test_hid_detector.py` and `test_cross_platform_capabilities.py` using mocked `evdev` and `select` modules | Live `/dev/input/event*` `EV_KEY` reads, `dev.phys` bus-port attribution, and `input` group / ACL permissions on physical Linux. |
| **Linux systemd & udev Deployment** | `deploy/linux/usb-analyzer-api.service`, `usb-analyzer-monitor.service`, `99-usb-analyzer.rules`, `install.sh`, `uninstall.sh` | Verified via `bash -n` syntax checks and LF line-ending verification | Live `systemd-udevd` rule triggering, `setfacl` ACL application on `/dev/input/event*`, `ProtectSystem=strict` sandboxing, and `systemctl` lifecycle on a Linux distribution. |

---

## 3. Optional / Discovery-Only

| Subsystem | Implementation | Exact Runtime Status | Clarification |
| :--- | :--- | :--- | :--- |
| **Host Antivirus Integration** | `probe_antivirus_capabilities()` (`storage_scanner/analyzer.py`), `_probe_antivirus()` (`core/capabilities.py`) | `integrated_in_scan_pipeline = False` | USB Analyzer **probes** host AV presence (`MpCmdRun.exe` + `WinDefend` service on Windows; `clamscan`/`clamdscan` on Linux) and detects OS real-time read locks (`WinError 225`/`226` on Windows, `os_realtime_block_detection = True`). It **never** spawns slow per-file external AV CLI subprocesses inside the storage scan pipeline. |
| **Headless Chromium E2E Harness** | `code/tests/test_e2e_browser.py` (uses `playwright` from `code/pyproject.toml` `[project.optional-dependencies].dev`) | Optional dev/CI browser test | Exercises full browser UI against an isolated `uvicorn` server; requires `playwright install chromium` (and `--with-deps` on Linux) before running locally. |

---

## 4. Architectural Boundaries & Unsupported Features

- **macOS (`darwin`) & BSD**: `get_monitor_module("darwin")` and `collect_system_capabilities()` explicitly return `UNSUPPORTED` for hardware device monitoring, HID capture, and port enforcement on non-Windows, non-Linux platforms.
- **Pre-Enumeration / Hardware Electrical Protection**: USB Analyzer is a user-space endpoint monitor; it cannot stop electrical attacks (USB Killer), firmware-level DMA attacks without OS IOMMU/VT-d, or sub-millisecond BadUSB keystrokes injected before OS PnP enumeration completes on Windows (`pnputil` is strictly post-connection).
- **Automatic Silent File Deletion / Auto-Quarantine**: `StorageScanService` never automatically deletes or moves files on removable media; Quarantine isolation is an explicit operator-triggered action via `/api/v1/quarantine` and is refused in `audit_only` mode.
- **Remote / Multi-Host Management**: Binds to loopback `127.0.0.1:8000` by default and rejects non-loopback `Origin` headers (`ALLOWED_ORIGIN_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}`). It is a single-endpoint local defense console, not a centralized multi-host SIEM/EDR server.
- **Hardware-Backed Log Immutability**: SQLite SHA-256 event hash chaining (`prev_hash` / `record_hash`) provides tamper-evidence against accidental corruption or unprivileged edits; it does **not** prevent a privileged local `SYSTEM`/`root` attacker from rewriting the entire SQLite database and recomputing hashes.
