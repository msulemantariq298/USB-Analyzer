# 13 — Phase J QA, Weak-Test Elimination & CI Report

## Issues Addressed (`qa-ci-engineer`)
- **Removed Final `A10-10` Hook (`code/usb_analyzer/policy/enforcement.py:111-118`):** Added explicit injectable `status_probe` on `WindowsPnpUtilBlocker`, eliminated `subprocess.run.__module__ != "subprocess"`, and updated test doubles in `test_policy.py` & `test_windows_enforcement_results.py`.
- **Eliminated ALL 5 Section 6.5 Vacuous Tests + 32 Bare `pytest.raises` + Silent Skips:**
  - Replaced `assert sys.platform is not None` (`test_hid_detector.py`), `_ = _os.name` (`test_storage_scanner.py`), silent `if` skips (`test_quarantine.py`, `test_cross_platform_capabilities.py`, `test_api.py`), and tightened all `pytest.raises` calls across `tests/*.py` (`AST BARE_COUNT = 0`).
- **E2E & Regression Coverage:**
  - Verified live Playwright workflow (`test_e2e_browser.py`) including rapid modal dismiss, genuine Monitor scan persistence, and `/auth/logout` revocation flow (`1 passed in 38.56s`).
  - Added tests for IPv6 `[::1]` URLs (`test_service.py`), explicit `status_probe` (`test_policy.py`), and edge scanner/HID cases.
- **CI & Check Scripts (`.github/workflows/ci.yml`, `code/scripts/run_all_checks.{ps1,sh}`):**
  - Updated `run_all_checks` to support both `..\venv` and `.\.venv`, include `tsc`, `biome`, `vitest`, `pip-audit`, coverage, and validate Vite `static/dist` freshness in a temp dir without dirtying tracked assets.
  - Expanded `.github/workflows/ci.yml` to trigger on `remediation/comprehensive`, test Python `3.11`–`3.14`, install `--extra linux` + run `--platform linux` mypy on Ubuntu, verify `static/dist` paths, and smoke-install the built wheel in an isolated venv.

## Verification (`99548a95`)
- `AST BARE_COUNT: 0`
- `790 passed, 7 skipped in 229.01s` (`-W error::ResourceWarning`, `81%` branch+stmt coverage across `14,645` statements & `5,006` branches)
- `test_e2e_browser.py`: `1 passed in 38.56s`
- `ruff`, `mypy` (Win + Linux), Vite `static/dist` byte-hash match (`74` files, `0` diffs), PS AST, and Linux LF checks clean.
