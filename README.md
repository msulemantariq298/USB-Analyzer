# USB Analyzer v0.2.0 — Endpoint Hardware Defense & Malware Inspection Console

**USB Analyzer** is a local-first endpoint USB security monitor, read-only removable storage malware analyzer, non-logging BadUSB keystroke-injection detector, and policy enforcement console with a FastAPI backend, WAL-mode SQLite v3 event store, authenticated WebSocket telemetry stream, and a prebuilt React + TypeScript dashboard.

---

## Verification & Hardware-Support Status Notice

> [!IMPORTANT]
> Be explicit about what has been verified on real hardware versus simulated test harnesses:
> - **Verified on Windows 11 Home (Python `3.14.7`)**: FastAPI/Uvicorn API (`127.0.0.1:8000`), SQLite v3 WAL persistence + SHA-256 event hash chain + online backup/restore, VirusTotal `yara-x` storage scanner (`21` rules = `18` `.yar` + `3` built-in, `7` hash IOCs), reversible Quarantine Vault with cross-drive restore, Windows SetupAPI + `cfgmgr32` fast USB discovery (`30.86 ms` live vs `4391.0 ms` WMI fallback = `142.3x` faster on connected host USB hardware), UASP `USBSTOR`/`SCSI\DISK` ancestor normalization, `pnputil` port enforcement probe (`cfgmgr32` `CM_Get_DevNode_Status`), Windows Raw Input (`WM_INPUT`) HID backend, prebuilt offline Vite dashboard (`code/usb_analyzer/api/static/dist/`), Windows batch launchers (`start_usb_analyzer.bat` / `stop_usb_analyzer.bat`), Windows bundle staging (`deploy/windows/build_bundle.ps1` -> `131` hashed files), PowerShell AST syntax checks, Git Bash `bash -n` on Linux scripts, `uv build --wheel` (`119` files), Playwright Chromium E2E, and automated backend tests (`code/tests/`, with `2` symlink tests skipped in `test_storage_scanner.py` due to unprivileged Windows `WinError 1314`). Static checks (`ruff`, `mypy`, `bandit -ll`, `pip-audit`) all exited **`0`**.
> - **Verified in Simulated Linux Harness Only (Physical Kernel Unverified)**: Linux `pyudev` netlink / `sysfs` enumeration (`LinuxUdevProvider`, `enumerate_sysfs_devices`) + LUKS `/dev/mapper` correlation, `sysfs` port authorization (`LinuxSysfsBlocker`), Linux hot-plug `evdev` HID timing (`LinuxEvdevBackend`), and `deploy/linux/*` (`systemd` units, `99-usb-analyzer.rules`, `install.sh`, `uninstall.sh`, `build_wheelhouse.sh`) have been tested only via mocked/temporary filesystem fixtures (`test_linux_monitor.py`, `test_cross_platform_capabilities.py`, `test_hid_detector.py`) and `bash -n` syntax checks—**not** on a physical Linux kernel with live USB hardware.
> - **Unsigned Developer Distribution**: No Authenticode code-signing certificate or kernel minifilter/WDM driver (`WDK`/`WHQL`) is included in this repository (`deploy/windows/usb_analyzer.iss` builds an unsigned installer when Inno Setup 6 `ISCC.exe` is installed).

---

## Key Capabilities & Security Guarantees

- **Hardware Fingerprinting, UASP Linking & Spoof Detection**: Extracts `VID`, `PID`, revision, interfaces, real vs port-synthesized serial numbers, and traverses PnP/`sysfs` ancestors (`USB\...`, `USBSTOR\...`, UASP `SCSI\DISK...`, Linux `/dev/mapper/*`); checks `KNOWN_ATTACKER_SIGNATURES` (`5` BadUSB hardware profiles) and `expected_serials` spoofing + `serial_omitted_or_placeholder` anomalies without false positives on twin devices.
- **Read-Only Storage Malware Analyzer (`0–100` Risk Score)**:
  - **VirusTotal YARA-X Engine (`yara-x`)**: Evaluates **21** compiled YARA-X rules (rule set `e600cd7e...`, classifying bare PE MZ+API rules cleanly as `warning` below `confirmed_malicious` and using `36 KiB` ISO-9660 `CD001` header coverage) plus **7** SHA-256/MD5 malware IOCs.
  - **Archive, Tail & Stream Inspection**: Single-pass SHA-256/MD5 hashing, Shannon entropy (`0.00–8.00` b/B), magic-byte + PE heuristics, double-extension & RTLO (`U+202E`) checks, bounded `.zip`/`.tar`/`.tgz`/OOXML archive inspection, NTFS Alternate Data Stream (ADS) inspection, `>5 MiB` tail YARA check, explicit `unable_to_scan` / `partially_scanned` outcomes for encrypted/corrupted ZIPs & `.iso`/`.img` containers (never masked as `0/100 SAFE`), and opt-in Host AV CLI integration (`USB_ANALYZER_HOST_AV_SCAN_ENABLED=true`).
  - **Never Mutates During Scan**: Opens files read-only and skips symlinks/reparse points and OS metadata folders (`System Volume Information`, `$Recycle.Bin`).
- **Operator-Controlled Reversible Quarantine Vault**: Moves suspicious files off verified mounted removable USB drives into `data/quarantine/<uuid>.quar` using atomic `O_EXCL` + `fsync`, strict symlink/reparse/traversal blocking (including dangling symlinks & alternate restore dirs), triple SHA-256 verification, restrictive DACLs/ACL (`SYSTEM`, `Administrators`, owner only), unlinking removable sources before DB insertion, and reversible restore (including alternate `target_dir` cross-drive fallback on mounted USB volumes). Refuses mutations in `audit_only` mode.
- **Non-Keylogging BadUSB HID Timing Defense**: Uses x64-typed Windows Raw Input (`WM_INPUT` + `GetRawInputDeviceInfoW`) and hot-plug Linux `evdev` (`/dev/input/event*`) to measure inter-keystroke intervals (`IKIs`), robotic cadence standard deviation, and short `8`-key injection bursts while isolating `hDevice == 0` synthetic events to `"SOFTWARE\\UNATTRIBUTED_INPUT"`. Key identifiers are salted immediately with ephemeral random 16-byte BLAKE2b keys; **plaintext keystrokes are never stored or logged**.
- **Safe Zero-Trust Policy Engine (`balanced` / `enforce` / `audit_only`)**:
  - `balanced` *(default)*: Wires `console_hid_self_protect = true` to safeguard active console keyboards/mice from self-lockout at startup and permits standard peripherals while strictly checking serial spoofing, BadUSB HID cadence, and removable storage scans.
  - `enforce`: Strict allowlist—unregistered devices are disabled at the USB port (`pnputil` + `cfgmgr32` verification on Windows when elevated; `sysfs` `authorized=0` on Linux), while safeguarding active console HID inputs.
  - `audit_only`: Observe-and-log only; never invokes port blockers and refuses quarantine mutations.
- **Hardened Local API & WCAG 2.2 AA Offline Console**: Enforces strict loopback `Origin` & scheme/port rules (`"testserver"` opt-in only for tests), authenticates **all** `16` sensitive GET + `12` POST + `3` DELETE + WS routes with HMAC-bound TTL (`3600s`) `HttpOnly; SameSite=Lax` cookie + `X-CSRF-Token` or `.api_token`, offloads blocking I/O via `asyncio.to_thread`, syncs monitor heartbeat/capabilities via SQLite v3, and serves a prebuilt React 19 + Vite 6 console with Light/Dark/System themes, first-run onboarding, backup/restore UI, and zero external CDN requests.

---

## Architecture Summary

```text
  Physical USB / Storage / HID Events
                 │
                 ▼
  Device Monitor (Windows SetupAPI+cfgmgr32+WMI | Linux pyudev/sysfs+evdev)
    ├─ Canonical UASP/LUKS Identity & Spoof Detection
    ├─ StorageScanService (read-only YARA-X, hashes, archives, ADS, opt-in AV)
    ├─ BadUsbDetector (non-logging IKI timing & robotic burst heuristics)
    └─ PolicyEngine (balanced [default] | enforce | audit_only -> pnputil | sysfs)
                 │
                 ▼  (ApiEventClient + ResilientEventSink + FIFO OfflineEventSpool)
  FastAPI + Uvicorn (127.0.0.1:8000, asyncio.to_thread offload)
    ├─ SQLite v3 (WAL, composite indexes, SHA-256 hash chain, backup/restore, retention)
    ├─ Authenticated REST & WebSocket (/api/v1/ws/telemetry)
    └─ CSV / JSON / Pure-Python Vector PDF Forensic Reports
                 │
                 ▼
  Prebuilt React 19 + Vite 6 Console (http://127.0.0.1:8000/, Light/Dark, WCAG AA)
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
```powershell
.\start_usb_analyzer.bat
.\start_usb_analyzer.bat --open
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

### Option D: Windows Bundles / Scheduled Tasks & Linux `systemd`/`udev`
See [DEPLOYMENT.md](docs/DEPLOYMENT.md) for [`deploy/windows/bootstrap_venv.ps1`](deploy/windows/bootstrap_venv.ps1), [`deploy/windows/build_bundle.ps1`](deploy/windows/build_bundle.ps1), [`deploy/windows/usb_analyzer.iss`](deploy/windows/usb_analyzer.iss), [`deploy/windows/install_service.ps1`](deploy/windows/install_service.ps1), [`deploy/linux/build_wheelhouse.sh`](deploy/linux/build_wheelhouse.sh), and [`deploy/linux/install.sh`](deploy/linux/install.sh).

---

## Development & Verification Commands

```powershell
# Install Playwright Chromium once if running test_e2e_browser.py locally
.\venv\Scripts\python.exe -m playwright install chromium

# Full backend, API, benchmark, and Chromium E2E test suite
Push-Location code
..\venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests -ra

# Static analysis, security scan & type checking (matches .github/workflows/ci.yml)
..\venv\Scripts\ruff.exe check --no-cache .
..\venv\Scripts\mypy.exe --config-file pyproject.toml usb_analyzer
..\venv\Scripts\bandit.exe -r usb_analyzer -ll -q
Pop-Location

# Frontend verification & production bundle rebuild (code/frontend/)
Push-Location code\frontend
npx tsc --noEmit
npx biome check src
npm run build
Pop-Location
```

---

## Documentation Suite

| Document | Contents |
| :--- | :--- |
| [Architecture Guide](docs/ARCHITECTURE.md) | Subsystem pipeline, SQLite v3 schema, SetupAPI/UASP normalization, API & React/Vite dashboard |
| [Capability Matrix](docs/CAPABILITY_MATRIX.md) | Ground-truth classification: Verified on Windows vs Simulated Linux vs Opt-In vs Unsupported |
| [Security Threat Model](docs/SECURITY_THREAT_MODEL.md) | Non-keylogging HID privacy, hash-chain boundary, PnP/sysfs/IOMMU limits, quarantine & CSRF/WS auth |
| [Deployment & Operations](docs/DEPLOYMENT.md) | `USB_ANALYZER_*` env vars, Windows bundles/Inno Setup/tasks, Linux wheelhouse/`systemd`/`udev`, SQLite backup/restore |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Privilege elevation, Session 0 `WM_INPUT`, SetupAPI/WMI fallback, encrypted archive alerts, auth/Origin errors |
