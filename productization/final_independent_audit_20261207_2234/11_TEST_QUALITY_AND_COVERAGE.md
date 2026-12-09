# 11 — Test Execution, Test Quality, Coverage, and Verification Gaps

## 1. Executed Test Suite Summary (`HEAD c1f5693`)

| Suite / Command | CWD & Env | Exit | Passed | Failed | Skipped | Duration | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning -q -rs -p no:cacheprovider --basetemp=...` | `code/` | `0` | **627** | `0` | **7** | `156.23s` | Zero `ResourceWarning`s; 7 explicit env skips (`hid:390`, `linux_sysfs_tree:98 [4]`, `storage_scanner:106,150`). |
| `pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing` | `code/` | `0` | **627** | `0` | **7** | `155.76s` | **`81%`** combined stmt+branch coverage (`13,040` stmts, `2,131` miss, `4,354` branch, `804` brpart). |
| `pytest tests/test_e2e_browser.py -W error::ResourceWarning -q -rs` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1` + local Chromium) | `code/` | **`1`** | `0` | **`1`** | `0` | `32.60s` | **FAILED `AssertionError` at line `465`** (`Files` tab empty `0 scan(s) · 0 file(s)` after `POST /events`, broken by `A10-02` `AUD-SEC-001`). |
| `npx tsc --noEmit` | `code/frontend/` | **`2`** | — | `21` err | — | <2s | Fails because `vitest`, `@testing-library/react`, `jsdom` are missing from local `node_modules`. |
| `npx vitest run` (`8` test suites) | `code/frontend/` | **`1`** | `0` | — | — | — | Cannot load `vitest` offline without `npm ci` (`NOT_TESTED_TOOL_UNAVAILABLE`). |
| `pytest tests` + in-process `sqlite3.connect` guard (`task-3889` & `task-3895`) | repo root & `code/` | `0` | `627` / `215` | `0` | `7` / `0` | `146.39s` / `25.95s` | Zero DB writes into `data/` or `code/data/`. |

---

## 2. Exact Per-Module Coverage (`pytest-cov` Branch + Statement, Non-E2E)

| Module | Stmts | Miss | Branch | BrPart | Cover | Primary Uncovered Risk Areas |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `usb_analyzer\hid_detector\detector.py` | 750 | 310 | 224 | 36 | **`57%`** | `WindowsRawInputBackend` `wndproc`/`WM_INPUT`/`GetRawInputData` (`262-573`); `LinuxEvdevBackend` `select()` dead-FD recovery (`782-817`) |
| `usb_analyzer\service.py` | 508 | 144 | 168 | 30 | **`68%`** | Live OS `Popen`, `_terminate_pid_tree`, error paths (`570-596`), `main()` interactive CLI (`652-682, 828-855`) |
| `usb_analyzer\core\logging_config.py` | 80 | 20 | 22 | 4 | **`69%`** | Console / fallback handlers (`79-99`) |
| `usb_analyzer\device_monitor\windows.py` | 1,083 | 272 | 376 | 65 | **`71%`** | Native Win32 `SetupDi*`/`CM_Get_Parent`/`GetVolumePathNamesForVolumeNameW` (`564-688`), WMI prop lookup (`1669-1690`), `__main__` |
| `usb_analyzer\policy\enforcement.py` | 409 | 77 | 170 | 25 | **`77%`** | Native `cfgmgr32.dll` calls (`85-106`), Linux `sysfs` `authorized` I/O errors (`486-513`), exit `3010` / localized paths |
| `usb_analyzer\storage_scanner\analyzer.py` | 857 | 174 | 342 | 59 | **`77%`** | **`run_host_antivirus_scan` (`869-903`) 0%**, `verify_authenticode` (`964-1024`) `WinVerifyTrust` paths |
| `usb_analyzer\storage_scanner\quarantine.py` | 733 | 137 | 262 | 78 | **`77%`** | Reparse checks, disk-full/permission error mappers (`116-127, 375-421`), `reconcile` edge errors |
| `usb_analyzer\storage_scanner\signatures.py` | 838 | 168 | 322 | 63 | **`78%`** | Compressed `.bz2`/`.xz` (`1277-1291`), TAR/ZIP corruption/bomb branches, timeout/cap edge branches |
| `usb_analyzer\policy\store.py` | 258 | 44 | 78 | 20 | **`80%`** | DB edge catches, `upsert_console_enrollment` (dead `434-435`), `delete_console_device` |
| `usb_analyzer\core\config.py` | 231 | 33 | 64 | 16 | **`81%`** | Windows `win32security`/`icacls` failure branches (`380-406`), platform dir lookup (`68-77`) |
| `usb_analyzer\core\capabilities.py` | 462 | 54 | 164 | 19 | **`88%`** | Live Linux probes (`1140-1148`), Defender/ClamAV error branches (`1017-1033`) |
| `usb_analyzer\api\main.py` | 1,093 | 137 | 288 | 63 | **`83%`** | Startup/shutdown error paths, NTFS mount/UNC/500 paths, audit/analytics edge filters |
| `usb_analyzer\device_monitor\linux.py` | 880 | 130 | 360 | 63 | **`83%`** | Real `pyudev` netlink branches (`1174-1251`), error branches (100% mocked) |
| Remaining 16 modules (`database.py` 85%, `scanner.py` 82%, `service.py` 85%, `engine.py` 84%, `monitor.py` 88%, `common.py` 89%, `fingerprint.py` 90%, `security.py` 91%, `migrations.py` 91%, `process_lifecycle.py` 91%, `tracker.py` 94%, `incident_pdf.py` 94%, `contracts.py` 96%, `models.py` 98%, `schemas.py`/`events.py` 100%) | — | — | — | — | `82–100%` | Total across all 41 modules: **81%** |

---

## 3. Section 6.5 Vacuous & Weak Test Audit (All 5 Cited Cases + 33 Newly Identified)

### 3.1 All 5 Examples Cited in `HANDOFF_PROMPT` §3C / Master Prompt §6.5 Remain Unfixed
1. **`code/tests/test_hid_detector.py:380`:** Literal tautology `assert sys.platform is not None` inside `test_linux_evdev_backend_hotplug_discovery` (plus dead `del tmp_path` at `:321`).
2. **`code/tests/test_storage_scanner.py:266`:** No-op statement `_ = _os.name` (paired with unused local `import os as _os` at `:191`).
3. **`code/tests/test_quarantine.py:185-207`:** Wraps junction escape check in `if res.returncode == 0:` — silently passes with **zero assertion and no `pytest.skip()`** whenever `mklink /J` exits non-zero; `:196` uses bare `pytest.raises(ValueError)`.
4. **`code/tests/test_cross_platform_capabilities.py:727` (`comment L721`):** Uses `with pytest.raises(OSError):` without `match=` or `as exc_info`.
5. **`code/tests/test_windows_inventory_status.py:466`:** Uses `with pytest.raises(RuntimeError):` without `match=` (and `:224` uses bare `with pytest.raises(InventoryEnumerationError):`).

### 3.2 Newly Cataloged Weak / Buggy Test Patterns Across Suite
- **Assertion Precedence Bug (`code/tests/test_forged_scan_event.py:47`):**
  `assert resp.status_code in (403, 404, 422) and "recorded scan" in resp.text or resp.status_code == 403, resp.text` — Python's `and` binds tighter than `or`, so any HTTP `403` skips validating `"recorded scan" in resp.text`.
- **`32` Bare `pytest.raises(...)` Blocks Without `match=` or `exc_info` Verification Across `14` Files:**
  - `test_api.py:330, 337`; `test_api_client.py:85`; `test_cross_platform_capabilities.py:727`; `test_data_integrity_quarantine.py:85, 134, 229, 250, 297, 303, 345`; `test_data_integrity_restore.py:131, 243, 257, 290`; `test_database.py:297`; `test_process_lifecycle.py:252, 277`; `test_quarantine.py:196`; `test_restore_rejects_foreign_schema_objects.py:52`; `test_restore_target_hardening.py:144`; `test_scanner_macros.py:251, 253, 255, 257, 262, 268`; `test_scanner_streaming.py:182, 184`; `test_storage_scanner.py:160`; `test_windows_inventory_status.py:224, 466`.
- **Silent Conditional Assertion Skips (No `else` / `pytest.skip`):**
  - `test_cross_platform_capabilities.py:614-618` (`if signal.SIGINT in prev:` skips assertion silently).
  - `test_api.py:392-395` (`if not caps["is_admin"]:` silently skips assertions when run elevated).
  - `test_quarantine.py:175-184` (`if symlink_supported:` skips assertion instead of explicit `pytest.skip` unlike `test_storage_scanner.py:106`).
- **False Sense of Coverage / Masking:**
  - `test_uasp_device_identity_api.py:124-130` manually seeds `PARENT` into `save_scan_results()`, masking the live bug where `/storage/scan` persists `SCSI\DISK` (`AUD-WIN-001`).
  - `test_quarantine_and_backup.test.ts:9` in frontend locks in the invalid UNC acceptance (`AUD-SEC-002`).
  - `status.test.ts:135` asserts `.toBeTruthy()` without checking exact badge label.
- **Note on `conftest.py` Fix (`VERIFIED_PASS`):** `PYTEST_CURRENT_TEST` implicit bypasses are gone (`conftest.py:14-70`), and `task-3889`/`task-3895` proved `pytest` writes strictly inside isolated temp directories.
