# 10 — Platform Support, Deployment, CI/CD, and Dependency Audit

## 1. Honest Platform Verification Matrix (Section 12 Hierarchy)

Following Section 12, lower verification levels are **never** promoted into higher OS/hardware/deployment claims:

| Platform & Subsystem | Source Inspected | Static Analysis | Unit Tests | Integration Tests | E2E Browser | Real OS Execution | Real Hardware | Real Deploy / Recovery | Overall Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Windows Discovery (SetupAPI/WMI)** | Yes | Yes (`ruff`, `mypy`) | Yes (mocked) | Yes (temp API) | — | Prior host logs only (`NOT_TESTED` in this audit) | No USB/UASP attached | — | `PARTIAL` (UASP/NTFS mount defects remain) |
| **Windows Enforcement (`pnputil`/`cfgmgr32`)** | Yes | Yes | Yes (`Mock` / fake `run`) | Dry-run only | Dry-run only | Not run (Standard User) | No (`0` live port blocks) | — | `NOT_TESTED_ENVIRONMENT` |
| **Windows HID (`WM_INPUT` RawInput)** | Yes | Yes | Start/stop only (`0% wndproc`) | No | No | Opt-in skipped (`L390`) | No live BadUSB | — | `PARTIAL` (tracker leak, `0%` wndproc tests) |
| **Windows Storage Scanner & Quarantine** | Yes | Yes | Yes (`tmp_path`) | Yes (API/DB temp) | Partial (E2E fail @465) | Temp NTFS files only | No physical removable flash | — | `VERIFIED_FAIL` (`A10-06`, `SVI`, `A10-01`, `A10-12`, Monitor C5) |
| **Windows Installer / Tasks / `.bat`** | Yes | Yes (PS AST `0` err) | Partial (`test_deploy_static.py`) | No | — | **No** (`ISCC.exe`/Admin absent) | — | **No** | `NOT_TESTED_ENVIRONMENT` (`<3` check, rollback, `::1`, `--since`) |
| **Linux Discovery (`sysfs`/`pyudev`/LUKS)** | Yes | Yes (`mypy --platform linux`) | Yes (mocked sysfs/JSON) | Mocked fixtures | — | **Never executed** | **Never** | — | `NOT_TESTED_ENVIRONMENT` (`NEW-04/11` code fixed, untested on kernel) |
| **Linux HID (`evdev`)** | Yes | Yes | Mocked `SimpleNamespace` | No | No | **Never executed** | **Never** | — | `VERIFIED_FAIL` (`select()` dead-FD bug + `NOT_TESTED_ENVIRONMENT`) |
| **Linux Systemd / `udev` / `install.sh`** | Yes | Yes (`bash -n` 0, LF 0 CRLF) | Template check only | No | — | **Never executed** | — | **Never** | `NOT_TESTED_ENVIRONMENT` (`<3` check, rollback, `udisks2 0700` unproved) |

---

## 2. Deployment, Script & Configuration Defects (`AUD-DEPLOY-001`)

### Windows Deployment (`deploy/windows/*`, `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`)
- **Resolved Positively:** `deploy/windows/UsbAnalyzerDeploy.psm1:187-253, 371-392` resolves interactive `explorer.exe` user & grants `icacls *SID:(OI)(CI)F` on data dirs; `post_install.ps1` + `install_service.ps1` generate `usb_analyzer_layout.cmd` aligned across `start_usb_analyzer.bat` & `stop_usb_analyzer.bat` (`NEW-08b`); `bootstrap_venv.ps1` fingerprints `pyproject.toml`/wheels & rotates `.venv.previous`; Inno `[Code]` defaults uninstall data deletion prompt to `IDNO` safely validated by `Test-UASafePurgePath`.
- **Remaining Bugs (`VERIFIED_FAIL` / `PARTIAL`):**
  1. **Stale SQLite `< 3` Check (`deploy/windows/UsbAnalyzerDeploy.psm1:475`):** `if not ok or version < 3:` misses `SCHEMA_VERSION = 4`.
  2. **Unbracketed IPv6 `::1` (`install_service.ps1:201` & `core/config.py:306`):** Generates invalid `http://::1:8000` for health polling (`launcher_check.py`) when `ApiHost = "::1"`.
  3. **Incomplete Upgrade Rollback (`preinstall.ps1:73-87`, `post_install.ps1:57-99`):** Does not snapshot `usb_analyzer_layout.cmd` or existing Scheduled Task XMLs; `usb_analyzer.iss:158-162` shows only a message box if `post_install.ps1` fails (Uninstall version stays new; rolled-back code runs under new task definitions).
  4. **Heartbeat `--since` & Service Flag Omissions:** `start_usb_analyzer.bat:117` calls `launcher_check.py --expect-running --timeout 30` **without `--since`**, letting stale 30s-old heartbeats pass (`deploy_helpers.heartbeat_is_fresh` checks timestamps + `status=="running"` only, never PID liveness); `usb_analyzer_layout.cmd` never exports `USB_ANALYZER_SERVICE_MANAGED=true`; `bootstrap_venv.ps1:89` smoke-checks dependencies without importing `usb_analyzer`; `install_service.ps1:22,177` describes Session-0 HID as `"UNAVAILABLE"` instead of `"DEGRADED"`.

### Linux Deployment (`deploy/linux/*`)
- **Resolved Positively:** `*.service.in` templates (`usb-analyzer-api.service.in`, `usb-analyzer-monitor.service.in`) render custom dirs cleanly, keep `EnvironmentFile` precedence, and omit `ReadWritePaths=/sys` (`ISS-XPLAT-03`); `99-usb-analyzer.rules` excludes root hubs (`KERNEL=="[0-9]*-[0-9]*"`), never sets `authorized_default=0`, and grants `GROUP="input"` + `setfacl` (`MODE="0660"`); `uninstall.sh` uses `realpath -m` `safe_dir` + marker check.
- **Remaining Bugs & Unverified Constraints:**
  1. **Broken Rollback Order (`install.sh:239-280, 293-356`):** Overwrites `ENV_FILE` (`usb-analyzer.env`) and `INSTALL_CONF` *before* stopping services, DB backup, `current` symlink switch, and unit rendering; `rollback()` leaves mutated env/conf/systemd units/udev rules on failure.
  2. **Stale SQLite `< 3` Check (`install.sh:379`):** Rejects only `< 3` instead of `< 4`.
  3. **`USB_ANALYZER_SERVICE_MANAGED=true` Omitted (`deploy/linux/usb-analyzer.env.in`):** Direct `usb-analyzer open` without `--no-start` does not know systemd owns services (`install.sh:430` also relies on `grep -v '^#' | xargs` env parsing).
  4. **`udisks2` `0700` Desktop Mounts (`NOT_TESTED_ENVIRONMENT`):** Under `User=usb-analyzer`, `/run/media/<user>` (`0700`) blocks both scanning and quarantine unless desktop ACLs/groups permit access, and systemd `ProtectSystem=strict` + mount propagation remains unexecuted on Linux.

---

## 3. CI Workflow & Developer Check Scripts Audit

- **`.github/workflows/ci.yml`:**
  - Runs TypeScript, Biome, **Vitest** (`npx vitest run`), Vite build + offline CDN verify on Ubuntu (`Node 24`), then passes built artifact to Windows/Ubuntu Python matrix (`["3.13", "3.14"]`) running LF checks, `ruff`, `mypy`, `bandit -ll`, `pip-audit`, deploy tests, `pytest -W error::ResourceWarning` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1`), `bash -n`/PS AST, and wheel asset assertions.
  - **Gaps:** (1) Triggers only on `[main, master, improvements]` (`ci.yml:5`); (2) matrix omits Python `3.11` & `3.12` despite `requires-python >= 3.11` (`pyproject.toml:9`); (3) never runs `uv sync --extra linux` (leaving `evdev`/`pyudev` untested on CI); (4) overwrites `static/dist` from `frontend-dist` artifact without checking committed `static/dist` staleness; (5) builds wheel (`uv build --wheel`) without installing/smoke-testing it outside checkout; (6) **live E2E at `HEAD c1f5693` FAILS (`test_e2e_browser.py:465`)**, so CI would be red on both OS runners.
- **`code/scripts/run_all_checks.{ps1,sh}`:**
  - Hardcodes `..\venv\...` (missing `code\.venv`); runs `npm run build` (`ps1:31`, `sh:36`), **mutating tracked `code/usb_analyzer/api/static/dist/`** on every invocation; skips `pip-audit`, coverage, and wheel smoke tests.

---

## 4. Dependency & Supply-Chain Inventory (Section 16)

- **Python (`code/pyproject.toml`, `code/uv.lock` — `77` packages resolved, `0` known CVEs via `pip-audit`):**
  - Runtime: `fastapi`, `httpx`, `psutil`, `pydantic-settings`, `pywin32` (Win32 marker), `uvicorn[standard]`, `wmi` (Win32 marker), `yara-x`; Linux extra: `evdev 2.0.0` (**sdist-only (`wheels=0`) in `uv.lock`, requiring C compiler/kernel headers on offline Linux build hosts**), `pyudev`.
  - Dev: `bandit`, `httpx2` (**actively used by `starlette.testclient` `2.17.0`**, verified via runtime import `starlette.testclient.httpx`), `mypy`, `pip-audit`, `playwright`, `pytest`, `pytest-cov`, `ruff`. Note `pyproject.toml` specifies lower bounds `>=` rather than exact pins (reproducibility relies on `code/uv.lock` + `uv sync --locked`).
- **Frontend (`code/frontend/package.json`, `package-lock.json` — `0` vulnerabilities via `npm audit`):**
  - Runtime: React `19`, Chart.js `4.4.8`, Lucide `0.475.0`, Fontsource `@fontsource/{montserrat,jetbrains-mono}`.
  - Dev: `vite`, `typescript`, `@biomejs/biome`, `vitest ^4.1.12`, `@testing-library/{react,dom}`, `jsdom` (last four absent from local `node_modules` -> `AUD-TEST-001`).
- **Checkout Git Encoding (`.gitattributes`, `AUD-PERF-001`):** `.gitattributes` fixes LF on Linux scripts/units/rules and CRLF on `.bat`/`.cmd`, **but omits `code/usb_analyzer/api/static/dist/** eol=lf` (or `-text`)**, causing Windows git checkout (`core.autocrlf=true`) to rewrite LF -> CRLF in `index.html`, `.css`, and `.js`, altering byte length/SHA-256 vs fresh Vite build.
