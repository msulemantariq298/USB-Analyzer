# USB Analyzer

[![Version](https://img.shields.io/badge/version-0.2.0-116A5B)](#)
[![Python](https://img.shields.io/badge/python-3.11%2B-0B1726)](#prerequisites)
[![Frontend](https://img.shields.io/badge/frontend-React%20%2B%20TypeScript-1F539A)](#repository-structure)
[![License](https://img.shields.io/badge/license-MIT-4A5568)](#license)

**USB Analyzer** is a local-first endpoint USB security platform combining real-time hardware fingerprinting, read-only removable storage malware inspection, non-keylogging BadUSB keystroke-timing defense, policy-driven port containment, reversible file quarantine, and tamper-evident forensic reporting.

---

## Key Capabilities

- **Hardware Fingerprinting & UASP Correlation:** Inspects `VID`, `PID`, revision, USB interfaces, and manufacturer versus OS-synthesized port serials; traverses PnP/`sysfs` ancestors (`USB\...`, `USBSTOR\...`, UASP `SCSI\DISK...`, and Linux `/dev/mapper/*`) so composite and UASP enclosures map consistently to physical USB hardware.
- **Read-Only Storage Malware Analyzer (`0–100` Risk Score):** Evaluates mounted removable media without executing payloads using `yara-x` (`23` detection rules / `24` compiled rules and `7` hash IOCs), `1 MiB` sliding windows (`64 KiB` overlap, up to `1 GiB` per file), Shannon entropy, magic-byte/PE anomaly checks, **MS-OVBA** Office macro extraction, **offline Authenticode** signature verification, bounded `.zip`/`.tar` archive inspection, NTFS Alternate Data Streams (ADS), explicit coverage reporting (`scanned`, `partially_scanned`, `unable_to_scan`, `excluded`), and opt-in Host AV scanning.
- **Reversible Quarantine Vault:** Isolates flagged files atomically into `data/quarantine/<uuid>.quar` using `O_EXCL`, `fsync`, symlink/reparse/traversal blocking, restrictive ACLs, triple SHA-256 verification, and SQLite commit-before-unlink on isolate, restore, and delete.
- **Non-Keylogging BadUSB HID Defense:** Monitors x64 Windows Raw Input (`WM_INPUT`) and Linux `evdev` inter-keystroke intervals (`IKIs`), variance, and `8`-key bursts using ephemeral salted BLAKE2b device hashes (`hDevice == 0` software injection isolated separately). Keystroke characters are never logged or persisted.
- **Zero-Trust Policy Engine (`balanced` / `enforce` / `audit_only`):** Defaults to `balanced` with console HID self-protection enabled to avoid locking out active desktop keyboards or mice; supports verified port blocking via `pnputil.exe /disable-device` (`CM_Get_DevNode_Status` confirmation) on Windows and `sysfs` `authorized=0` on Linux.
- **Hardened Local Console & Hash-Chained Forensics:** Enforces loopback `Host` (`421`) and `Origin`/`Sec-Fetch-Site` (`403`) guards, one-time launch-ticket bootstrap into `HttpOnly; SameSite=Strict` cookies + `X-CSRF-Token`, authenticated WebSocket telemetry, SQLite `v4` WAL persistence (`9` tables) with chronological SHA-256 hash chaining, online DB backup/restore, and pure-Python PDF incident exports.

---

## Architecture

```text
  USB / HID Hardware Event
           │
           ├──▶ device_monitor (Windows SetupAPI + cfgmgr32 / Linux pyudev + sysfs)
           │         └── UASP parent normalization & spoofed-serial checks
           │
           ├──▶ storage_scanner (read-only YARA-X, entropy, archives, OVBA, Authenticode, ADS)
           │         └── quarantine vault (O_EXCL + fsync + triple SHA-256 custody)
           │
           ├──▶ hid_detector (WM_INPUT / evdev inter-keystroke timing, zero character logging)
           │
           ▼
         policy (balanced / enforce / audit_only + console HID safeguard + pnputil / sysfs)
           │
           ├──▶ core/database (SQLite v4 WAL, SHA-256 event hash chain, online backup/restore)
           └──▶ api + frontend (FastAPI + authenticated WebSocket + offline Vite React UI + PDF)
```

| Module | Responsibility |
| :--- | :--- |
| `code/usb_analyzer/device_monitor/` | Cross-platform USB enumeration, hardware fingerprinting, UASP ancestor normalization |
| `code/usb_analyzer/storage_scanner/` | Bounded sliding-window YARA-X & heuristic scanner, archive/macro parsers, quarantine vault |
| `code/usb_analyzer/hid_detector/` | Non-logging inter-keystroke timing analyzer (`WM_INPUT` on Windows, `evdev` on Linux) |
| `code/usb_analyzer/policy/` | Whitelist persistence, console HID anti-lockout rules, verified port blocking/unblocking |
| `code/usb_analyzer/core/` | Settings, SQLite `v4` migrations, SHA-256 hash chain, capability truth probes, lifecycle control |
| `code/usb_analyzer/reports/` | Pure-Python forensic PDF generator aligned strictly with verified OS enforcement state |
| `code/usb_analyzer/api/` & `code/frontend/` | FastAPI REST/WebSocket server, CSRF/session security, prebuilt offline React console |

---

## Repository Structure

```text
USB Analyzer/
├── README.md
├── setup.bat                      # One-time Python env & bundle setup (Windows)
├── start_usb_analyzer.bat         # Starts service + monitor and opens authenticated UI
├── stop_usb_analyzer.bat          # Clean shutdown of background processes
├── code/
│   ├── pyproject.toml             # Package metadata, dependencies, ruff/mypy/pytest config
│   ├── uv.lock                    # Locked Python dependency graph
│   ├── .env.example               # Runtime configuration template
│   ├── usb_analyzer/              # Application package & prebuilt static/dist dashboard
│   ├── frontend/                  # React + TypeScript + Vite source
│   ├── tests/                     # Automated backend unit, security, integrity & E2E tests
│   └── scripts/                   # Single-command validation runners (run_all_checks.ps1/.sh)
├── deploy/
│   ├── ACCEPTANCE.md              # Packaging & service installation checklist
│   ├── common/                    # Shared deploy validation & launcher checks
│   ├── windows/                   # Bundle builder, Scheduled Tasks & Inno Setup script
│   └── linux/                     # Offline wheelhouse builder, systemd units & udev rules
└── docs/                          # Architecture, Capability Matrix, Security Model, Deployment, Troubleshooting
```

---

## Quick Start

### Prerequisites

- **Python `3.11+` (64-bit)** (verified on Windows 11 with Python `3.11` and `3.14`).
- **Node.js `20+` (optional):** Only required if modifying `code/frontend/`; the production UI is prebuilt under `code/usb_analyzer/api/static/dist/`.
- **Administrator / `root` privileges (optional, for port blocking):** Standard users can run discovery, storage scanning, quarantine, capability checks, and forensic exports. Hardware port disabling (`pnputil /disable-device` on Windows, `sysfs` writes on Linux) requires elevation.

### Step 1 — One-Time Setup

Run from the repository root in PowerShell or double-click `setup.bat`:

```powershell
.\setup.bat
```

*(Manual setup alternatives: `cd code; uv sync --extra dev` or `py -3 -m venv venv; .\venv\Scripts\python.exe -m pip install -e ".\code[dev]"`.)*

### Step 2 — Start & Stop the Application

```powershell
# Start the API server + USB/HID monitor and open the authenticated dashboard
.\start_usb_analyzer.bat

# Start silently in the background without launching a browser tab
.\start_usb_analyzer.bat --no-open

# Stop the background service cleanly
.\stop_usb_analyzer.bat
```

Run from an **Administrator** shell if you want active OS port blocking enabled via `pnputil.exe`. The launcher automatically detects a healthy 64-bit virtual environment in `code\.venv`, `venv`, or `.venv`.

### Alternative Launch Options

<details>
<summary>Manual two-terminal development launch, Service CLI, and system installers</summary>

#### Service CLI (`usb_analyzer.service`)

```powershell
python -m usb_analyzer.service start               # Start service + open authenticated browser
python -m usb_analyzer.service start --no-browser  # Start headless
python -m usb_analyzer.service open                # Open dashboard using single-use ticket
python -m usb_analyzer.service status --json       # Inspect runtime & health JSON
python -m usb_analyzer.service stop                # Stop service cleanly
```

*(Run with `PYTHONPATH=code` or via `uv run --directory code python -m usb_analyzer.service ...`.)*

#### Manual Two-Terminal Launch

```powershell
# Terminal 1 — FastAPI API & Dashboard
Set-Location code
# $env:USB_ANALYZER_AUTH_ENABLED = "false"         # Optional for local dev without launch tickets
python -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Device Monitor (Windows)
Set-Location code
python -m usb_analyzer.device_monitor.windows --interval 1.0

# Terminal 2 — Device Monitor (Linux)
python -m usb_analyzer.device_monitor.linux --interval 1.0
```

When authentication is enabled (default), open the authenticated URL automatically rather than browsing bare `http://127.0.0.1:8000/`:

```powershell
python -m usb_analyzer.service open --no-start
```

#### Production Installers & Services

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [deploy/ACCEPTANCE.md](deploy/ACCEPTANCE.md) for Windows bundle/Inno Setup/Scheduled Task installation (`deploy/windows/`) and Linux wheelhouse/`systemd`/`udev` installation (`deploy/linux/`).

</details>

---

## Testing & Verification

Run the unified check runner from `code/`:

```powershell
# Run all backend and frontend checks (use -SkipE2E if Playwright Chromium is not installed)
powershell -File code\scripts\run_all_checks.ps1 -SkipE2E
```

Or invoke individual suites from `code/` (`USB_ANALYZER_ENFORCEMENT_DRY_RUN=1` ensures tests never alter host USB hardware):

```powershell
cd code
$env:USB_ANALYZER_ENFORCEMENT_DRY_RUN = "1"

# Backend unit, security, data integrity & deployment tests
pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning --cov=usb_analyzer --cov-branch -q

# Headless Chromium browser E2E suite (after `playwright install chromium`)
$env:USB_ANALYZER_E2E_REQUIRE_BROWSER = "1"
pytest tests/test_e2e_browser.py -W error::ResourceWarning -q

# Static analysis, cross-platform type checks & dependency security
ruff check .
mypy usb_analyzer
mypy --platform linux usb_analyzer
bandit -r usb_analyzer -ll -q
pip-audit
```

Frontend verification from `code/frontend/`:

```powershell
cd code\frontend
npm ci                     # First time only
npx tsc --noEmit
npx biome check src
npx vitest run
npm run build              # Updates code/usb_analyzer/api/static/dist/
```

---

## Platform Support & Verification Scope

| Area | Status | Notes |
| :--- | :--- | :--- |
| **Windows 11 (`win32`)** | Verified on Host | FastAPI/Uvicorn console, SQLite `v4` WAL + hash chain, YARA-X storage scanner, Quarantine Vault, SetupAPI/`cfgmgr32` UASP normalization, `pnputil` port control (`CM_Get_DevNode_Status`), `WM_INPUT` HID backend, prebuilt Vite UI (`74` offline assets), launchers & packaging AST checks (`810 passed, 7 skipped` backend pytest; `35` static deploy checks; `123` Vitest). |
| **Linux (`udev` / `sysfs` / `evdev`)** | Simulated / CI Verified | `LinuxUdevProvider`, LUKS `/dev/mapper` correlation, `sysfs` `authorized=0` blocking, `LinuxEvdevBackend`, and `deploy/linux/*` scripts are verified via unit fixtures, `mypy --platform linux`, `bash -n`, and Ubuntu CI runners — not on physical Linux USB hardware. |
| **Driver / Code Signing** | Unsigned Developer Build | No Authenticode signing certificate or WDK/WHQL minifilter driver is bundled (`deploy/windows/usb_analyzer.iss` creates an unsigned installer when Inno Setup 6 is installed). |

---

## Documentation

| Document | Description |
| :--- | :--- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline internals, SQLite `v4` schema (`9` tables), SetupAPI/UASP normalization, API & frontend |
| [docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md) | Platform-by-platform runtime capabilities and honest feature status |
| [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md) | Privacy boundaries, hash-chain integrity, quarantine isolation, CSRF & WebSocket auth |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Environment variables, Windows bundles/Inno Setup, Linux `systemd`/`udev`, SQLite backups |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Elevation guidance, Session 0 `WM_INPUT`, SetupAPI/WMI fallback, encrypted archives |

---

## License

Released under the [MIT License](code/pyproject.toml).
