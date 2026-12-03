# USB Analyzer v0.2.0 — Endpoint Hardware Defense & Malware Inspection Console

**USB Analyzer** is a local-first endpoint USB security monitor, read-only removable storage malware analyzer, non-logging BadUSB keystroke-injection detector, and policy enforcement console with a FastAPI backend, WAL-mode SQLite v2 event store, authenticated WebSocket telemetry stream, and a prebuilt React + TypeScript dashboard.

---

## Verification & Hardware-Support Status Notice

> [!IMPORTANT]
> Be explicit about what has been verified on real hardware versus simulated test harnesses:
> - **Verified on Windows**: FastAPI/Uvicorn API (`127.0.0.1:8000`), SQLite v2 WAL persistence + SHA-256 event hash chain + online backup/restore, VirusTotal `yara-x` storage scanner, reversible Quarantine Vault, Windows WMI COM-STA hardware inventory & `pnputil` port enforcement, Windows Raw Input (`WM_INPUT`) HID backend, prebuilt offline Vite dashboard (`code/usb_analyzer/api/static/dist/`), Windows batch launchers (`start_usb_analyzer.bat` / `stop_usb_analyzer.bat`), PowerShell AST syntax checks + `upgrade_backup.ps1` verification, and automated backend unit/integration/benchmark tests (`code/tests/`). On unprivileged Windows accounts, 2 directory-symlink tests in `test_storage_scanner.py` require `SeCreateSymbolicLinkPrivilege` / Developer Mode and skip otherwise.
> - **Verified in Simulated Linux Harness Only (Physical Kernel Unverified)**: Linux `udev`/`sysfs` enumeration (`LinuxUdevProvider`, `enumerate_sysfs_devices`), `sysfs` port authorization (`LinuxSysfsBlocker`), Linux `evdev` HID timing (`LinuxEvdevBackend`), and `deploy/linux/*` (`systemd` units, `99-usb-analyzer.rules`, `install.sh`, `uninstall.sh`) have been tested only via mocked/temporary filesystem fixtures (`test_linux_monitor.py`, `test_cross_platform_capabilities.py`, `test_hid_detector.py`) and `bash -n` syntax checks—**not** on a physical Linux kernel with live USB hardware.

---

## Key Capabilities & Security Guarantees

- **Hardware Fingerprinting & Spoof Detection**: Extracts `VID`, `PID`, factory serial numbers (distinguishing real hardware serials from Windows port-synthesized instance IDs like `6&1234567&0`), USB classes, and composite interfaces; detects `VID:PID` serial spoofing against the whitelist and flags 5 known BadUSB hardware signatures (Hak5 Rubber Ducky, Teensy/MalDuino, Digispark, Bash Bunny, GreatFET/FaceDancer).
- **Read-Only Storage Malware Analyzer (`0–100` Risk Score)**:
  - **VirusTotal YARA-X Engine (`yara-x`)**: Evaluates **19** compiled YARA-X rules (16 rules in `usb_malware.yar` + 3 built-in filename/PE masquerade rules; zero `eval()`) and **7** SHA-256/MD5 malware IOCs.
  - **Static & Archive Analysis**: Single-pass SHA-256/MD5 hashing, Shannon entropy (`0.00–8.00` b/B), magic-byte + COFF/PE header checks, double-extension & RTLO (`U+202E`) detection, and bounded ZIP inspection resistant to ZIP bombs and ZipSlip traversal.
  - **Never Mutates During Scan**: Scanning opens files read-only and skips symlinks/reparse points and OS metadata folders (`System Volume Information`, `$Recycle.Bin`).
- **Operator-Controlled Reversible Quarantine Vault**: Moves suspicious files off verified mounted removable USB drives into `data/quarantine/<uuid>.quar` using atomic `O_EXCL` + `fsync`, strict symlink/reparse/traversal blocking, pre/mid/post-copy SHA-256 verification, `0600` / `icacls` restrictions, and reversible restore/delete audit trails. Refuses all mutations in `audit_only` mode.
- **Non-Keylogging BadUSB HID Timing Defense**: Uses Windows Raw Input (`WM_INPUT` + `GetRawInputDeviceInfoW`) and Linux `evdev` (`/dev/input/event*`) to measure inter-keystroke intervals (`IKIs`), robotic cadence standard deviation, and distinct key-transition counts. Key identifiers are hashed immediately with an ephemeral random 16-byte per-session salt (BLAKE2b); **plaintext keystrokes are never stored or logged**.
- **Zero-Trust Policy Engine (`enforce` / `balanced` / `audit_only`)**:
  - `enforce` *(default)*: Strict allowlist—unregistered devices are disabled at the USB port (`pnputil` on Windows, `sysfs` `authorized=0` on Linux) when elevated.
  - `balanced`: Permits configured standard desktop peripherals (`DEFAULT_BALANCED_PERIPHERAL_CATEGORIES`) while still enforcing strict serial/spoof rules, storage scanning, and BadUSB defense.
  - `audit_only`: Observe-and-log only; never invokes port blockers and refuses quarantine mutations.
- **Hardened Local API & Prebuilt Offline Console**: Loopback `Origin` and `Sec-Fetch-Site` enforcement, `X-Frame-Options: DENY`, `X-API-Token` / `Bearer` token auth (`.api_token` at `0600` permissions), HMAC-bound `HttpOnly; SameSite=Lax` cookie + `X-CSRF-Token` session bootstrap, first-frame WebSocket JSON authentication, and an offline Vite bundle with zero external CDN requests.

---

## Architecture Summary

```text
  Physical USB / Storage / HID Events
                 │
                 ▼
  Device Monitor (Windows WMI STA + WM_INPUT | Linux pyudev/sysfs + evdev)
    ├─ Hardware Fingerprinting & Spoof Detection
    ├─ StorageScanService (read-only YARA-X, hashes, entropy, magic bytes)
    ├─ BadUsbDetector (non-logging IKI timing & robotic cadence)
    └─ PolicyEngine (enforce / balanced / audit_only -> pnputil | sysfs)
                 │
                 ▼  (ApiEventClient + ResilientEventSink + FIFO OfflineEventSpool)
  FastAPI + Uvicorn (127.0.0.1:8000)
    ├─ SQLite v2 (WAL, SHA-256 event hash chain, file_scans, file_analyses,
    │             quarantine_records, audit_log, whitelist, session_allows)
    ├─ Authenticated WebSocket (/api/v1/ws/telemetry)
    └─ CSV / JSON / Pure-Python Vector PDF Forensic Reports
                 │
                 ▼
  Prebuilt React 19 + Vite 6 Console (http://127.0.0.1:8000/)
```

---

## Quick Start

### Prerequisites
- **Python `>=3.11`** (tested on Python `3.14.7` on Windows).
- Virtual environment at `code\.venv` (or root `venv` / `.venv`) with dependencies installed:
  ```powershell
  py -3.12 -m venv code\.venv
  .\code\.venv\Scripts\python.exe -m pip install -e ".\code[dev]"
  ```
- **Node.js 20+ (optional)**: Only required if modifying frontend TypeScript/React code, because `code/usb_analyzer/api/static/dist/` is prebuilt for immediate offline startup.
- **Administrator / root privileges (for active port blocking)**: Unprivileged processes can still monitor, scan storage, inspect capabilities, and export reports; Windows `pnputil /disable-device` requires an elevated Administrator shell or Scheduled Task.

### Option A: Windows Batch Launchers (Recommended for Local Evaluation)
Start the detached API + Windows monitor and verify `/api/v1/health`:
```powershell
.\start_usb_analyzer.bat
```
Pass `--open` to open `http://127.0.0.1:8000/` in your default browser only after `/api/v1/health` reports healthy:
```powershell
.\start_usb_analyzer.bat --open
```
Stop background services and verify zero processes remain:
```powershell
.\stop_usb_analyzer.bat
```

### Option B: Direct Service CLI (`usb_analyzer.service`)
```powershell
$env:PYTHONPATH = "$PWD\code"
.\venv\Scripts\python.exe -m usb_analyzer.service start --no-browser
.\venv\Scripts\python.exe -m usb_analyzer.service status --json
.\venv\Scripts\python.exe -m usb_analyzer.service stop
```

### Option C: Direct Foreground Processes (Two Terminals)
```powershell
$env:PYTHONPATH = "$PWD\code"
# Terminal 1 — FastAPI backend + web console
.\venv\Scripts\python.exe -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Windows monitor (or usb_analyzer.device_monitor.linux on Linux)
.\venv\Scripts\python.exe -m usb_analyzer.device_monitor.windows
```

### Option D: Windows Scheduled Tasks & Linux `systemd`/`udev`
See [DEPLOYMENT.md](docs/DEPLOYMENT.md) for [`deploy/windows/install_service.ps1`](deploy/windows/install_service.ps1), [`deploy/windows/upgrade_backup.ps1`](deploy/windows/upgrade_backup.ps1), [`deploy/windows/uninstall_service.ps1`](deploy/windows/uninstall_service.ps1), and [`deploy/linux/install.sh`](deploy/linux/install.sh).

---

## Development & Verification Commands

```powershell
# Install Playwright Chromium once if running test_e2e_browser.py locally
.\venv\Scripts\python.exe -m playwright install chromium

# Backend unit, integration, benchmark, and Chromium E2E test suite
Push-Location code
..\venv\Scripts\python.exe -m pytest

# Static analysis, security scan & type checking (matches .github/workflows/ci.yml)
..\venv\Scripts\python.exe -m ruff check .
..\venv\Scripts\python.exe -m mypy --ignore-missing-imports usb_analyzer
..\venv\Scripts\python.exe -m bandit -r usb_analyzer -ll -q
Pop-Location

# Frontend verification & production bundle rebuild (code/frontend/)
Push-Location code\frontend
npm run typecheck
npm run lint
npm run build
Pop-Location
```

---

## Documentation Suite

| Document | Contents |
| :--- | :--- |
| [Architecture Guide](docs/ARCHITECTURE.md) | Subsystem pipeline, SQLite v2 schema, `OfflineEventSpool`, COM STA isolation, API & React/Vite dashboard |
| [Capability Matrix](docs/CAPABILITY_MATRIX.md) | Ground-truth classification: Verified on Windows vs Simulated Linux vs Discovery-Only vs Unsupported |
| [Security Threat Model](docs/SECURITY_THREAT_MODEL.md) | Non-keylogging HID privacy, hash-chain boundary, PnP/sysfs/IOMMU limits, quarantine TOCTOU/symlink defenses, CSRF/WS auth |
| [Deployment & Operations](docs/DEPLOYMENT.md) | `USB_ANALYZER_*` env vars, manual/batch/Scheduled Task/systemd startup, udev rules, online SQLite backup & restore |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Privilege elevation, Session 0 `WM_INPUT`, COM/WMI fallback, offline `dist/`, spool backlog, auth/Origin errors |
