# USB Analyzer v0.2.0 — Deployment & Packaging Verification

This report records exact verification results for Windows and Linux packaging recipes, service scripts, configuration templates, and CI automation.

---

## 1. Python Package & Bundle Artifacts

| Artifact / Command | Outcome | Observed Verification Output |
| :--- | :--- | :--- |
| **`code/pyproject.toml`** | **Verified** | Updated `[build-system]` to `setuptools>=77.0.3` and `license = "MIT"` SPDX string. |
| **`uv lock --check --directory code`** | **Passed (`exit 0`)** | `Resolved 77 packages` without drift. |
| **`uv build --wheel --directory code`** | **Passed (`exit 0`)** | Built `usb_analyzer-0.2.0-py3-none-any.whl` containing **`119` files**, verified to include `usb_analyzer/api/static/dist/index.html` and `usb_analyzer/storage_scanner/rules/usb_malware.yar`. |
| **`code/.env.example`** | **Verified** | Complete reference covering all `USB_ANALYZER_*` `Settings` keys (`balanced`, `auth_enabled=true`, `allow_testserver_origin=false`, `session_token_ttl_seconds=3600`, `console_hid_self_protect=true`, `host_av_scan_enabled=false`, `max_event_retention_days=90`). |
| **`code/frontend` (`npx tsc --noEmit`, `npx biome check src`, `npm run build`)** | **Passed (`exit 0`)** | Zero TS errors, `26` files clean in Biome (`0` errors/`0` warnings), production Vite bundle compiled cleanly (`0` external CDN links verified by `test_dashboard.py` & `test_e2e_browser.py`). |

---

## 2. Windows Packaging & Scripts (`deploy/windows/`, `*.bat`)

| Artifact | Verification Performed | Notes |
| :--- | :--- | :--- |
| **`deploy/windows/bootstrap_venv.ps1`** | PowerShell AST parser (`Parser::ParseFile`) | `AST OK`. Creates `{app}\code\.venv` from host Python `3.11+` and installs offline from `wheels\` when present (before `upgrade_backup.ps1` / `install_service.ps1`). |
| **`deploy/windows/build_bundle.ps1`** | Executed `-SkipInstaller` + PowerShell AST check | Staged clean standalone distribution (`dist/usb-analyzer-win64/`), stripped `__pycache__`/`*.pyc`, emitted `MANIFEST.sha256` with **`131` hashed files**. Supports `-IncludeWheelhouse` offline dependencies and auto-invokes `ISCC.exe` when Inno Setup 6 is present. |
| **`deploy/windows/usb_analyzer.iss`** | Reviewed against Inno Setup 6 directive syntax | Installs staged bundle, runs `bootstrap_venv.ps1`, runs `upgrade_backup.ps1 -UseLocalAppData` consistently with `install_service.ps1 -UseLocalAppData -PolicyMode balanced`, and preserves forensic evidence on uninstall. **Unsigned developer recipe** (no `ISCC.exe` or Authenticode cert on dev host). |
| **`deploy/windows/install_service.ps1`** | PowerShell AST parser (`Parser::ParseFile`) | `AST OK`. Default `$PolicyMode = "balanced"`, `USB_ANALYZER_AUTH_ENABLED = "true"`, preflight enforces schema `version >= 3`. |
| **`deploy/windows/upgrade_backup.ps1`** | PowerShell AST parser (`Parser::ParseFile`) | `AST OK`. Supports `-DataDir`, `-UseLocalAppData`, `-DatabasePath`, `-AllowMissing`, `-RunMigrations`. |
| **`deploy/windows/uninstall_service.ps1`** | PowerShell AST parser (`Parser::ParseFile`) | `AST OK`. Unregisters Scheduled Tasks while preserving forensic data unless `-PurgeData` is confirmed. |
| **`start_usb_analyzer.bat` / `stop_usb_analyzer.bat`** | Syntax/output audit | Verified venv lookup (`code\.venv`, `venv`, `.venv`), updated health probe wording for SetupAPI/`pywin32`, reports `auth enabled` status cleanly. |

---

## 3. Linux Packaging, `systemd` & `udev` (`deploy/linux/`)

> [!WARNING]
> **Physical Linux Execution Not Performed on Windows Host**: `WSL` returned `HCS_E_SERVICE_NOT_AVAILABLE` on this Windows 11 Home host; therefore Linux artifacts were syntax- and line-ending-verified rather than booted under `systemd`/`udev`.

| Artifact | Verification Performed | Notes |
| :--- | :--- | :--- |
| **`deploy/linux/install.sh`** | Git Bash `bash -n` (`exit 0`) + LF normalized | Supports `--policy-mode balanced|enforce|audit_only` (default `balanced`) and `--wheelhouse DIR` offline installs (`pip install --no-index --find-links ... "usb-analyzer[linux]"`, skipping online `pip install --upgrade pip`); validates SQLite `version >= 3`; invokes `systemd-analyze verify` when available. |
| **`deploy/linux/build_wheelhouse.sh`** | Git Bash `bash -n` (`exit 0`) + LF normalized | Builds offline `code[linux]` wheels + `SHA256SUMS` on target Linux architecture. |
| **`deploy/linux/uninstall.sh`** | Git Bash `bash -n` (`exit 0`) + LF normalized | Preserves `/var/lib/usb-analyzer`, logs, and config unless `--purge-data` is confirmed. |
| **`usb-analyzer-api.service` & `usb-analyzer-monitor.service`** | Manual directive review + LF normalized | Defaults (`balanced`, `AUTH_ENABLED=true`) placed **before** `EnvironmentFile=`; `api.service` binds `--host ${USB_ANALYZER_API_HOST} --port ${USB_ANALYZER_API_PORT}`; both grant `ReadWritePaths` to `/var/lib/usb-analyzer /var/log/usb-analyzer /sys -/media -/mnt -/run/media` so port blocking and Quarantine avoid `EROFS`. |
| **`deploy/linux/99-usb-analyzer.rules`** | Manual udev review + LF normalized | Safely quotes positional paths (`"$1"`) to grant `usb_analyzer` `0664` on `authorized` and read ACL on keyboard `event*`. Documents `udisks2` desktop `0700` mount considerations cleanly in `DEPLOYMENT.md`. |

---

## 4. CI/CD Pipeline (`.github/workflows/ci.yml`)

- Parsed cleanly via Python `PyYAML` (`yaml.safe_load` valid).
- Configured for `push` & `pull_request` across `[main, master, improvements]`.
- Runs frontend Vite build + CDN check, Ubuntu & Windows Python `3.13`/`3.14` test + Playwright Chromium E2E matrix (`-W error::ResourceWarning`), `ruff`, `mypy`, `bandit -ll`, `pip-audit`, `bash -n`, PowerShell AST checks, and wheel asset verification.
