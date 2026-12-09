# USB Analyzer v0.2.0 — Endpoint USB Security & Malware Console

**USB Analyzer** is a local-first USB device monitor, read-only removable storage scanner (YARA-X + hashes + archive/macro inspection), non-logging BadUSB keystroke-injection detector, and policy enforcement console with a FastAPI backend, WAL-mode SQLite `v4` event store, authenticated WebSocket stream, and a prebuilt React + TypeScript web dashboard.

---

## Quick Start (Setup & Run)

### Prerequisites
- **Python `>=3.11` (64-bit)** (tested on Windows 11 with Python `3.11.18` / `3.14.7`).
- **Node.js `20+` (optional)**: Only needed if you modify files under `code/frontend/` — the production web dashboard is already prebuilt at `code/usb_analyzer/api/static/dist/`.
- **Administrator / `root` privileges (optional, for port blocking)**: Normal users can monitor USB devices, scan drives, quarantine files, inspect capabilities, and export reports. Port disabling on Windows (`pnputil /disable-device`) requires an elevated Administrator shell or Scheduled Task.

### Step 1 — One-Time Setup
Double-click `setup.bat` or run from PowerShell at the repository root:

```powershell
.\setup.bat
```

*(If you prefer `uv` manually: `cd code; uv sync --extra dev`. Standard `venv`: `py -3 -m venv code\.venv; .\code\.venv\Scripts\python.exe -m pip install -e ".\code[dev]"`.)*

> [!TIP]
> If you skip `.\setup.bat`, running `.\start_usb_analyzer.bat` automatically runs first-time setup when no virtual environment exists yet.

---

### Option 1: One-Click Run & Stop (Recommended)

```powershell
# Starts the FastAPI web server + Windows USB/HID monitor and opens the authenticated web dashboard
.\start_usb_analyzer.bat

# Stops the background service cleanly
.\stop_usb_analyzer.bat
```

- Use `.\start_usb_analyzer.bat --no-open` to start in the background without opening a browser tab.
- Run from an **Administrator** PowerShell prompt if you want active USB port disabling (`pnputil`).

---

### Option 2: Manual Two-Terminal Launch (Live Logs / Development)

Open two PowerShell terminals at the repository root:

**Terminal 1 — API & Web Console:**
```powershell
.\code\.venv\Scripts\Activate.ps1
Set-Location code
# Optional for local dev only: disable session-ticket auth so plain http://127.0.0.1:8000/ loads directly
# $env:USB_ANALYZER_AUTH_ENABLED = "false"
python -m uvicorn usb_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Hardware Device Monitor:**

*Windows:*
```powershell
.\code\.venv\Scripts\Activate.ps1
Set-Location code
python -m usb_analyzer.device_monitor.windows --interval 1.0
```

*Linux:*
```bash
python -m usb_analyzer.device_monitor.linux --interval 1.0
```

**Opening the Web Console:**
- Because authentication is enabled by default, opening bare `http://127.0.0.1:8000/` shows **"Session Required"**. Open an authenticated browser tab automatically from the repo root:
  ```powershell
  .\code\.venv\Scripts\python.exe -m usb_analyzer.service open --no-start
  ```
- Or, if you set `$env:USB_ANALYZER_AUTH_ENABLED = "false"` in Terminal 1 for local development, open `http://127.0.0.1:8000/` directly (health check: `http://127.0.0.1:8000/api/v1/health`).

---

### Option 3: Service CLI (`usb_analyzer.service`)

```powershell
uv run --directory code python -m usb_analyzer.service start          # Start + open authenticated dashboard
uv run --directory code python -m usb_analyzer.service start --no-browser
uv run --directory code python -m usb_analyzer.service open           # Open dashboard in browser
uv run --directory code python -m usb_analyzer.service status --json
uv run --directory code python -m usb_analyzer.service stop
```

### Option 4: Installers, Scheduled Tasks & Linux `systemd`/`udev`
See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [deploy/ACCEPTANCE.md](deploy/ACCEPTANCE.md) for [`deploy/windows/bootstrap_venv.ps1`](deploy/windows/bootstrap_venv.ps1), [`deploy/windows/build_bundle.ps1`](deploy/windows/build_bundle.ps1), [`deploy/windows/usb_analyzer.iss`](deploy/windows/usb_analyzer.iss), [`deploy/windows/install_service.ps1`](deploy/windows/install_service.ps1), [`deploy/linux/build_wheelhouse.sh`](deploy/linux/build_wheelhouse.sh), and [`deploy/linux/install.sh`](deploy/linux/install.sh).

---

## Running Tests & Quality Checks

### Backend Tests, E2E & Static Checks
Run from `code\` (`USB_ANALYZER_ENFORCEMENT_DRY_RUN=1` ensures tests never toggle real USB hardware):

```powershell
cd code

# Full backend suite with branch coverage (excluding Playwright browser test)
$env:USB_ANALYZER_ENFORCEMENT_DRY_RUN = "1"
uv run --extra dev pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning --cov=usb_analyzer --cov-branch --cov-report=term-missing -q -rs

# Install Chromium once, then run Playwright end-to-end test
uv run --extra dev playwright install chromium
$env:USB_ANALYZER_E2E_REQUIRE_BROWSER = "1"
uv run --extra dev pytest tests/test_e2e_browser.py -W error::ResourceWarning -q -rs

# Linting, Windows & Linux typechecking, SAST, and dependency checks
uv run --extra dev ruff check .
uv run --extra dev mypy usb_analyzer
uv run --extra dev mypy --platform linux usb_analyzer
uv run --extra dev bandit -r usb_analyzer -ll -q
uv lock --check
uv run --extra dev pip-audit
```

### Frontend Tests, Lint & Bundle Rebuild
Run from `code\frontend\`:

```powershell
cd code\frontend

npm ci                     # First time only (if node_modules is absent)
npx tsc --noEmit
npx biome check src
npx vitest run
npm audit --audit-level=moderate
npm run build              # Rebuilds code/usb_analyzer/api/static/dist/
```

---

## Verification & Hardware-Support Status Notice

> [!IMPORTANT]
> Be explicit about what has been verified on real hardware versus simulated test harnesses:
> - **Verified on Windows 11 (`win32`)**: FastAPI/Uvicorn API (`127.0.0.1:8000`), SQLite `v4` WAL persistence (`9` tables including `event_chain_anchors`) + SHA-256 event hash chain + online backup/restore with chain verification, VirusTotal `yara-x` storage scanner (`23` detection rules = `20` `usb_malware.yar` + `3` built-in, plus `1` internal indicator rule, `7` hash IOCs), reversible Quarantine Vault with validated local-directory restore, Windows SetupAPI + `cfgmgr32` USB discovery, UASP `USBSTOR`/`SCSI\DISK` ancestor normalization, `pnputil` port enforcement probe (`cfgmgr32` `CM_Get_DevNode_Status`), Windows Raw Input (`WM_INPUT`) HID backend, prebuilt offline Vite dashboard (`code/usb_analyzer/api/static/dist/`, `74` files), Windows batch launchers (`setup.bat` / `start_usb_analyzer.bat` / `stop_usb_analyzer.bat`), PowerShell AST syntax checks (`10` files), Git Bash `bash -n` on Linux scripts (`4` files), and automated test suites (`810 passed, 7 skipped` backend pytest + `123 passed` Vitest tests; Playwright Chromium E2E and `uv`/static dev linters run in CI or dev environments with `--extra dev` installed).
> - **Simulated / Static Verification Only (`NOT_TESTED_ENVIRONMENT` on Linux Kernel/VM)**: Linux `pyudev` netlink / `sysfs` enumeration (`LinuxUdevProvider`, `enumerate_sysfs_devices`) + LUKS `/dev/mapper` correlation, post-enumeration `sysfs` port de-authorization (`LinuxSysfsBlocker`, `authorized=0`), Linux hot-plug `evdev` HID timing (`LinuxEvdevBackend`), and `deploy/linux/*` have been tested only via mocked/temporary fixtures (`test_linux_monitor.py`, `test_cross_platform_capabilities.py`, `test_hid_detector.py`), `test_deploy_static.py`, `mypy --platform linux`, and `bash -n` — **not** on a physical Linux kernel or VM with live USB hardware.
> - **Unsigned Developer Distribution**: No Authenticode code-signing certificate or kernel minifilter/WDM driver (`WDK`/`WHQL`) is included in this repository (`deploy/windows/usb_analyzer.iss` builds an unsigned installer when Inno Setup 6 `ISCC.exe` is installed).

---

## Key Capabilities & Security Guarantees

- **Hardware Fingerprinting, UASP Linking & Spoof Detection**: Extracts `VID`, `PID`, revision, interfaces, real vs port-synthesized serial numbers, and traverses PnP/`sysfs` ancestors (`USB\...`, `USBSTOR\...`, UASP `SCSI\DISK...`, Linux `/dev/mapper/*`); flags spoofing and placeholder serials without false positives on twin devices.
- **Read-Only Storage Malware Analyzer (`0–100` Risk Score)**: Evaluates `23` detection YARA-X rules (`24` compiled) and `7` hash IOCs using `1 MiB` sliding windows (`64 KiB` overlap) up to `1 GiB` per file, Shannon entropy, magic-byte + PE heuristics, **MS-OVBA** Office macro extraction, **offline Authenticode** verification, bounded `.zip`/`.tar`/`.tgz`/`.tar.bz2`/`.tar.xz`/OOXML extraction, NTFS Alternate Data Streams, explicit `unable_to_scan` / `partially_scanned` / `excluded` coverage reporting, and opt-in Host AV (`USB_ANALYZER_HOST_AV_SCAN_ENABLED=true`).
- **Operator-Controlled Reversible Quarantine Vault**: Moves suspicious files into `data/quarantine/<uuid>.quar` using `O_EXCL` + `fsync`, strict symlink/reparse/traversal blocking, triple SHA-256 verification, restrictive ACLs, and SQLite commit-before-unlink on isolate, restore, and delete (refuses mutations in `audit_only`).
- **Non-Keylogging BadUSB HID Defense**: Uses x64 Windows Raw Input (`WM_INPUT`) and Linux `evdev` timing intervals (`IKIs`, robotic cadence variance, `8`-key bursts) with ephemeral salted BLAKE2b device hashes (`hDevice == 0` isolated as software input); plaintext keystrokes are never stored or logged.
- **Safe Zero-Trust Policy Engine (`balanced` / `enforce` / `audit_only`)**: Defaults to `balanced` with `console_hid_self_protect = true` to avoid locking out active console keyboards/mice; automatically clears disconnected policy-only allowances cleanly and re-enables previously blocked devices when replugged after approval.
- **Hardened Local API & Console**: Enforces loopback `Host` (`421`) and `Origin`/`Sec-Fetch-Site` (`403`), one-time `#launch=` ticket bootstrap -> `HttpOnly; SameSite=Strict` cookies + `X-CSRF-Token`, `{type: "auth", csrf_token}` WS handshake, session revocation (`POST /api/v1/auth/logout`), and SQLite `v4` integrity verification + online backup/restore.

---

## Documentation Suite

| Document | Contents |
| :--- | :--- |
| [Architecture Guide](docs/ARCHITECTURE.md) | Subsystem pipeline, SQLite `v4` schema (`9` tables), SetupAPI/UASP normalization, API & dashboard |
| [Capability Matrix](docs/CAPABILITY_MATRIX.md) | Ground-truth classification: Verified on Windows vs Simulated Linux vs Opt-In vs Unsupported |
| [Security Threat Model](docs/SECURITY_THREAT_MODEL.md) | Non-keylogging HID privacy, hash-chain boundary, PnP/`sysfs` limits, quarantine & CSRF/WS auth |
| [Deployment & Operations](docs/DEPLOYMENT.md) | `USB_ANALYZER_*` env vars, Windows bundles/Inno Setup/tasks, Linux wheelhouse/`systemd`/`udev`, SQLite backup/restore |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Elevation requirements, Session 0 `WM_INPUT`, SetupAPI/WMI fallback, encrypted archives, auth errors |
