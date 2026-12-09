# 02 — Repository State, Environment, Tooling, and Verification Method

## 1. Repository & Git Baseline

| Property | Observed Value |
| :--- | :--- |
| Repository Root | `d:\NUST\Third Semester\Information Security\Project\USB-Analyzer` |
| Active Branch | `remediation/comprehensive` |
| Audited Commit (`HEAD`) | `c1f5693e84a0734e18b2a69a4a23304928843374` (`23` commits atop `b86a4d9`) |
| Pre-Remediation Baseline (`HEAD` of prior audit) | `b86a4d9a71700e62d48c7bc3d48832119340162a` |
| Working Tree Status (Start & End) | Clean (`git status --short` = `''`; zero tracked files modified, created audit artifacts only) |
| Declared Package Version (`v0.2.0`) | `0.2.0` (`code/pyproject.toml:3`, `usb_analyzer/__init__.py`, `core/config.py`, `frontend/package.json`) |
| `.env` Present | `code/.env` (keys verified safe/non-secret: `USB_ANALYZER_APP_NAME`, `USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db`, `USB_ANALYZER_API_PREFIX`, `USB_ANALYZER_API_BASE_URL`, `USB_ANALYZER_API_TIMEOUT_SECONDS`, `USB_ANALYZER_LOG_LEVEL`) |

### Remediated Commit Sequence (`b86a4d9..c1f5693`, verified via git log)
- `393cb7c` contracts & master plan (`core/contracts.py`, `HANDOFF` / Wave 0)
- `189b0b6` `EnforcementResult` contract (`C7`)
- `05912e5` / `f2406c5` Wave 1 checkpoint & recovery (`usb_analyzer` YARA globals & fixes)
- `0f79613` Linux `sysfs` / `holders` / `pyudev` (`A4`)
- `2b09e76` Windows identity / enforcement / HID (`A3`, `A5`)
- `bb3673a` Storage scanner / archives / MS-OVBA (`A6`)
- `7f26557` Scan vocabulary & report updates
- `2b18f53` Dashboard & React remediation (`A7`)
- `05583b9` Deployment scripts & templates (`A8`)
- `bf60bce` Documentation updates (`README`, `docs/`)
- `d1e36bf` CI/CD, Playwright E2E, `conftest.py`, `run_all_checks.{ps1,sh}` (`A9`)
- `f72ac15` Process lifecycle & capabilities truth (`A12`)
- `cca3a06`, `c815e37`, `79ff37e` Inventory failure surfacing, UASP parent canonicalization, reports `03`/`05`/`08`
- `0e4c7cb` (`A10-01` + Bandit `B608`/`B613` `A10-13`), `c3f77a3` (`A10-02`), `1cf3b4d` (`A10-05`), `7864240` (`A10-03`)
- `742c779` / `8ebc015` / `c1f5693` `HANDOFF_PROMPT.md` & `review_A10_security.md` / `review_A11_acceptance.md`

---

## 2. Host Environment & Tool Availability

| Tool / Runtime | Status | Version / Location | Notes |
| :--- | :---: | :--- | :--- |
| Host OS | Available | Windows 11 (`10.0.26300-SP0 x64`) | No WSL kernel (`bash.exe` on `PATH` is WSL shim) |
| Python Virtualenv | Available | `3.14.7` at `.\venv\Scripts\python.exe` | `code\.venv` contains runtime pkgs only (no `pytest`/`ruff`) |
| `uv` | Available | Installed globally | `uv lock --check` resolved `77` packages cleanly |
| `pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`, `playwright` | Available | Installed inside root `venv\Scripts\` | Used directly from `code/` |
| Node / npm | Available | `v24.4.1` / `11.18.0` | Local `code\frontend\node_modules` has `vite 6.4.6`, `typescript 5.9.3`, `@biomejs/biome 1.9.4` |
| **Vitest / Testing Library / jsdom** | **Missing locally** | **Absent from `code\frontend\node_modules`** | Declared in `package.json`/`package-lock.json`; `tsc --noEmit` & `vitest` fail offline |
| Playwright Chromium | Available | `chromium_headless_shell-1255` (`chrome-headless-shell.exe`) & `chromium-1255` (`chrome.exe`) in `%LOCALAPPDATA%\ms-playwright` | Passed via `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE` |
| Git Bash | Available | `5.2.37(1)-release` (`C:\Program Files\Git\bin\bash.exe`) | Verified `bash -n` on `deploy/linux/*.sh` |
| `semgrep`, `gitleaks`, `trivy`, `rg`, `ISCC`, `shellcheck`, `PSScriptAnalyzer` | Not Installed | — | Documented as `NOT_TESTED_TOOL_UNAVAILABLE` |

---

## 3. Verification Execution Log (All Checks Executed Directly on `HEAD c1f5693`)

1. **Ruff Static Lint** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m ruff check --no-cache usb_analyzer tests` -> **Exit `0`** (`All checks passed!`).
2. **Mypy Windows Target** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m mypy --ignore-missing-imports --no-incremental usb_analyzer` -> **Exit `0`** (`Success: no issues found in 41 source files`).
3. **Mypy Linux Target** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m mypy --platform linux --ignore-missing-imports --no-incremental usb_analyzer` -> **Exit `0`** (`Success: no issues found in 41 source files`).
4. **Bandit Security Scan (`-ll` Med/High)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m bandit -r usb_analyzer -ll -q` -> **Exit `0`** (`No issues identified`; `22,002` LoC scanned; `2` `#nosec B608` annotations in `quarantine.py:527,629`; verbose `-ll` logged `15` Low findings). Running `-l` (including Low) returned **Exit `1`** with `227` output lines.
5. **Lockfile & Vulnerability Audits**:
   `uv lock --check` (`cwd=code/`) -> **Exit `0`** (`Resolved 77 packages in 68ms`); `pip_audit --desc on` -> **Exit `0`** (`No known vulnerabilities found`, skips local `usb-analyzer`); `npm audit` (`cwd=code\frontend`) -> **Exit `0`** (`found 0 vulnerabilities`).
6. **Non-E2E Backend Pytest (`-W error::ResourceWarning`)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests --ignore=tests/test_e2e_browser.py -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_1` -> **Exit `0`**, **`627 passed, 7 skipped` in `156.23s`** (`159.13s` wall).
   - 7 Skips: `tests\test_hid_detector.py:390` (`[1]` opt-in `USB_ANALYZER_LIVE_HID_TESTS=1`), `tests\test_linux_sysfs_tree.py:98` (`[4]` WinError 1314 symlink privilege), `tests\test_storage_scanner.py:106` & `:150` (`[2]` WinError 1314 symlink privilege).
7. **Backend Branch + Statement Coverage (`pytest-cov`)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_cov` -> **Exit `0`**, **`627 passed, 7 skipped` in `155.76s`**, total **`81%`** (`13,040` statements, `2,131` missed, `4,354` branches, `804` partial branches).
8. **Playwright E2E Suite** (`cwd=code/`):
   `USB_ANALYZER_E2E_REQUIRE_BROWSER=1`, `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE=...\chromium_headless_shell-1255\...\chrome-headless-shell.exe`:
   `..\venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests/test_e2e_browser.py -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_e2e` -> **Exit `1`**, **`1 failed in 32.60s`** (`test_e2e_browser_full_workflow` failed `AssertionError` at `tests\test_e2e_browser.py:465`: header `Scans: 1 | Flagged: 1`, `Files` tab `0 scan(s) · 0 file(s)`).
9. **Frontend TypeScript / Biome / Vitest / Vite Build** (`cwd=code\frontend/`):
   - `npx tsc --noEmit` -> **Exit `2` (`21` errors)** (`TS2307` missing `vitest` / `@testing-library/react`, `TS7006` implicit `any` in test files). (Even an isolated scratch tsconfig excluding tests hit `TS2688 Cannot find type definition file for 'vite/client'` outside `code\frontend`.)
   - `npx biome check src` -> **Exit `0`** (`Checked 38 files in 294ms`).
   - `npx vitest run` -> **Exit `1`** (`Cannot find package 'vitest'`; killed `npx` auto-install prompt to preserve offline/clean rule).
   - `.\node_modules\.bin\vite.cmd build --outDir <scratch>\vite_dist_audit --emptyOutDir` -> **Exit `0`** in `5.60s` (`1,626` modules, `74` files). Exact relative path set matches tracked `code/usb_analyzer/api/static/dist/` (`74/74`); `71` font/vendor files match SHA-256 identically, while `index.html`, `index-BL1zJu11.css`, and `index-DIC5Mkki.js` match **byte-for-byte after normalizing Windows git checkout CRLF -> LF** (`AUD-PERF-001`).
10. **Deploy Syntax & LF Checks**:
    - `C:\Program Files\Git\bin\bash.exe -n deploy\linux\*.sh` -> **Exit `0`** (`build_wheelhouse.sh`, `install.sh`, `uninstall.sh`).
    - Python byte check across `git ls-files -- 'deploy/linux/*' '*.sh' '*.rules' '*.service' '*.in'` -> **`8/8` LF OK (`0` CRLF)**.
    - PowerShell AST parser on `deploy\windows\*.{ps1,psm1}` -> **`9/9` files, `0` parse errors**.

---

## 4. Test DB Isolation Verification & Audit Side-Effect Accounting

- Before running `pytest`, `data/usb_analyzer.db` was observed read-only at `PRAGMA user_version = 3` (`mtime 2026-12-05T03:10:17.864819Z`).
- During Step 3, subagent `dd3efbf1` ran `api_main.create_app()` in an inline Python snippet (`17:41:38Z`) without overriding `USB_ANALYZER_DATABASE_PATH`, triggering `EventStore.__init__` -> `migrate_database()` at `17:41:57.636185Z` (`user_version = 4`, adding empty `event_chain_anchors`; preserving `67` events, `21` audit logs, `1` scan, `3` file analyses, `2` whitelist rows, `2` policy_settings rows; `.api_token`, `backups`, `logs`, `quarantine`, `spool` untouched).
- To verify conclusively whether any test inside `code/tests/` can touch `data/` or `code/data/`, two dedicated pytest runs wrapped `sqlite3.connect` to fail loudly on any path inside `data/` or `code/data/`:
  - `task-3889` (`cwd=repo root`, all 634 non-E2E tests): **0 breaches**, `627 passed, 7 skipped` in `146.39s`.
  - `task-3895` (`cwd=code/`, 215 tests in `test_database`, `test_process_lifecycle`, `test_reports*`, `test_scanner_api`, `test_service`, `test_storage_scan_service`, `test_uasp*`, `test_windows*`): **0 breaches**, `215 passed` in `25.95s`.
- Result: `tests/conftest.py` and `tests/test_e2e_browser.py` isolation works cleanly (`AUD-DOC-002` is solely an artifact of the ad-hoc subagent `create_app()` call).
