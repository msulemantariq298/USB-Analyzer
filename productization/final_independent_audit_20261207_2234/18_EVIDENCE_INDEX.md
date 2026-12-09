# 18 — Verification Evidence, Source Mapping, and Probe Index

This index cross-references every canonical finding, automated check task, isolated adversarial probe, coverage metric, and source symbol verified on `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374`).

---

## 1. Executed Command & Task Log Registry

| Log Reference | Check / Command Executed | CWD / Mode | Exit | Key Measured Result |
| :--- | :--- | :--- | :---: | :--- |
| `task-3715.log` | `ruff check --no-cache`, `mypy` (Win + `--platform linux`), `bandit -r usb_analyzer -ll` & `-l`, `pip_audit --desc on`, `uv lock --check` | `code/` (host Python `3.14.7`) | `0` (`-l`: `1`) | `ruff` clean; `mypy` `41` files clean (Win+Linux); `bandit -ll` `0` Med/High (`2` `#nosec B608` at `quarantine.py:527,629`); `bandit -l` `227` Low lines; `77` pkgs resolved, `0` CVEs. |
| `task-3716.log` | `npx tsc --noEmit`, `npx biome check src`, `npx vitest run`, `npm audit`, `vite build --outDir scratch/vite_dist_audit` | `code/frontend/` | `tsc=2`, `biome=0`, `vitest=1`, `vite=0` | `21` TS errors (missing `vitest`/`@testing-library`/`jsdom`); Biome `38` files clean; `npm audit` `0` vulns; Vite `1,626` modules/`74` files (`71` exact SHA-256 + `3` CRLF checkout diffs on `index.html`/`.css`/`.js`). |
| `task-3753.log` | `pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning -q -rs -p no:cacheprovider` | `code/` | `0` | **`627 passed, 7 skipped` in `156.23s`** (`0` `ResourceWarning`s). |
| `task-3777.log` | `pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing` | `code/` | `0` | **`627 passed, 7 skipped` in `155.76s`** (`158.22s` wall); **`81%`** (`13,040` stmts, `2,131` miss, `4,354` branch, `804` brpart). |
| `task-3766.log` | `pytest tests/test_e2e_browser.py -W error::ResourceWarning -q -rs` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1` + local Chromium) | `code/` | **`1`** | **`1 failed in 32.60s`** (`34.25s` wall): `AssertionError` at `tests\test_e2e_browser.py:465` (`Files` tab empty `0 scan(s) · 0 file(s)` after `POST /events`). |
| `task-3866.log` (`steps/3866`) | Isolated adversarial probe suite `probe_1..probe_7` in unique `tempfile.TemporaryDirectory`s | Isolated temp dirs (`venv`) | `0` | Reproduced `A10-02` `403`/`0` scans, `//127.0.0.1/c$/Windows` UNC bypass, `12.179s` TAR overrun + trailing corrupt `"clean"`, `A10-03` broken/null hash `200 ok`, `A10-12` external delete, `A10-07` `NUL`/`CON.db`/ADS, `A10-05` `429->200`, `A10-08` WS, `A10-10` `200`, `SVI` `"SAFE"`. |
| `step 3913` (`probe_final`) | Isolated probe verification for `A10-04`, `reconcile_whitelist_entry`, and forward-slash `//?/`/`//./` checks | Isolated temp dirs | `0` | `POST /devices/block` on enrolled keyboard -> **`200 OK`** (`DryRun` executed immediately); serial-only `reconcile_whitelist_entry` -> **`[]`** (`SCSI\DISK` orphaned on `device_id` rule). |
| `task-3889.log` & `task-3895.log` | `pytest` wrapped with live `sqlite3.connect` guard rejecting any path inside `data/` or `code/data/` | Root (`634`) & `code/` (`215`) | `0` | **Zero DB writes into `data/` or `code/data/`** (`627 passed, 7 skipped` in `146.39s`; `215 passed` in `25.95s`). |
| Deploy static check | `bash.exe -n deploy/linux/*.sh`; Git LF byte scan; PowerShell AST parser on `deploy/windows/*.{ps1,psm1}` | Repo root | `0` | `3/3` shell scripts `bash -n` OK; `8/8` Linux files LF (`0` CRLF); `9/9` PowerShell files `0` parse errors. |

---

## 2. Verbatim Isolated Probe Measurements

### `probe_1_a10_02_monitor_scan` (`task-3866`)
- `POST /api/v1/events` (`scan.completed` + `file_analyses`) -> `201 Created`, `/api/v1/summary` `storage_scans = 1`.
- `GET /api/v1/storage/results` -> `storage_results_scan_count = 0`, `storage_results_file_count = 0`.
- `POST /api/v1/quarantine` (device unmounted / no volume match) -> `403 Forbidden` (`"is outside allowed removable roots and does not match a recorded scan of this device"`).

### `probe_2_a10_01_forward_unc` (`task-3866` & `step 3913`)
- `\\\\127.0.0.1\\c$\\Windows` -> `_is_non_local_windows_path: true`.
- `//127.0.0.1/c$/Windows` -> `_is_non_local_windows_path: false`, `_is_within_C_Windows: false` (`_is_protected: false` in `step 3913`).
- `//localhost/admin$/System32` -> `_is_non_local_windows_path: false`, `_is_within_C_Windows: false`.
- `//?/C:/Windows` & `//./C:/Windows` -> `_is_non_local: false`, rejected later at API boundary (`ValueError`).

### `probe_3_a10_06_tar` (`task-3866`)
- Crafted `64 MiB` zero-filled member inside `.tar.gz` scanned with `0.05s` deadline -> `tar_gz_64mib_elapsed_sec: 12.179` (`> 240x` overrun).
- Valid TAR member followed by corrupted TAR header -> `trailing_corrupt_classification: "clean"`, `flags: []`, `notes: []`.
- Oversized compressed ZIP bomb -> `bomb_classification: "partially_scanned"`, `flags: ["archive_limit_exceeded"]` (ZIP bounds hold).

### `probe_4_a10_03_and_a10_12` (`task-3866`)
- `POST /api/v1/database/restore` (`tampered_chain.db` / `null_hash.db`) -> **`200 OK`**, `integrity: "ok"`, `schema_version: 4`, `quarantine_reconciliation.checked: 0`.
- Subsequent `GET /api/v1/events/integrity` -> `valid: false`, `checked_count: 2`, `broken_ids: ["6b0cfbe3-a748-40a6-8e18-987928ac6666"]` (tampered) and `["804b4b87-b6eb-4f71-9276-b90eb38e0623", "a29dca5c-881d-4e32-a8eb-d1e104ddd683"]` (null-hash).
- `QuarantineVault.reconcile()` on DB row `id='rec-a10-12'`, `status='restoring'`, `quarantine_path=outside_secret/important_host_file.txt` -> returned `resolved` and deleted host file (`a10_12_outside_file_still_exists_after_reconcile: false`).

### `probe_5_a10_07`, `probe_6_auth_ws_caps_lat`, `probe_7_svi`, & `probe_final`
- **Backup Names (`probe_5`):** `NUL`->`NUL.db`, `CON.db`, `COM1.db`, `good.db:hid`->`good.db:hid.db`, `good:hid.db`, `backup.`->`backup..db`, `backup.db.`->`backup.db..db` all `ACCEPTED` by `_resolve_safe_backup_path`.
- **Auth & Latency (`probe_6`):** `35` bad tokens -> `429`, followed immediately by valid token (`200`), launch ticket (`200`); WS cookie without CSRF -> `type: "connected"`; `USB_ANALYZER_ALLOW_TESTSERVER=1` -> `200`; `GET /capabilities` = `44.07ms` (created `quarantine_dir` on disk!); `GET /summary` = `16.41ms`.
- **SVI Excluded (`probe_7`):** `System Volume Information\evil.ps1` -> `files_scanned: 0`, `excluded_count: 1`, `scan_classification: "excluded"`, `excluded_in_safe_aggregates: true`, `service_emitted_verdict: "SAFE"`, `action_taken: "Verified Clean"`.
- **`A10-04` & UASP Reconcile (`step 3913`):** `POST /devices/block` on enrolled keyboard (`USB\VID_046D&PID_C077\KBD1`) -> **`200 OK`**, `console_hid_protected: true`, ran `DryRun` `pnputil /disable-device`. `reconcile_whitelist_entry` with serial-only rule -> `[]`; with `device_id` rule -> unblocked `USB\VID_0781&PID_5583\4C530001230101` while `SCSI\DISK&VEN_SANDISK...` remained in `_blocked`.

---

## 3. Canonical `AUD-*` to Source Location & Verification Cross-Reference

| `AUD-*` | Exact Source Files & Line Ranges | Linked Test Files |
| :--- | :--- | :--- |
| `AUD-SEC-001` | `api/main.py:277-289,971-983`; `windows.py:1806-1827`; `linux.py:1367-1388`; `storage_scanner/service.py:516-559` | `test_forged_scan_event.py`, `test_e2e_browser.py:381-465` (FAIL) |
| `AUD-DB-001` | `storage_scanner/quarantine.py:1108-1154,1229-1311`; `api/main.py:1766` | `test_data_integrity_quarantine.py` (`probe_4`) |
| `AUD-SEC-002` | `quarantine.py:150-164,875-902`; `QuarantineConfirmDialog.tsx:37-49`; `quarantine-and-backup.test.ts:9` | `test_restore_target_hardening.py` (`probe_2`, `step 3913`) |
| `AUD-DB-002` | `core/database.py:317-396,641-721,1049-1295`; `migrations.py:162-225`; `api/main.py:1738-1816`; `schemas.py:126-189` | `test_database.py`, `test_data_integrity_restore.py` (`probe_4`) |
| `AUD-SCAN-001` | `storage_scanner/signatures.py:1198-1270` | `test_scanner_streaming.py` (`probe_3`) |
| `AUD-SCAN-002` | `storage_scanner/scanner.py:87-96,128-132,593-607,780-813`; `storage_scanner/service.py:44,182-183,237,345-353,479,498-511` | `test_storage_scan_service.py` (`probe_7`) |
| `AUD-WIN-001` | `storage_scanner/service.py:531-532`; `api/main.py:384-423,471,1178,1361,1492,1858`; `scanner.py:922,942-946`; `engine.py:533-536,1124-1139`; `windows.py:501-508,982-1003,1166-1255`; `service.py:585`; `enforcement.py:298-328` | `test_uasp_device_identity_api.py`, `test_windows_inventory_status.py` (`step 3913`) |
| `AUD-LINUX-001` | `hid_detector/detector.py:576-846`; `device_monitor/linux.py:731-743,1091-1131,1169-1251`; `policy/enforcement.py` | `test_hid_detector.py:321-380`, `test_linux_sysfs_tree.py` |
| `AUD-SEC-003` | `api/main.py:1055-1167`; `api/schemas.py:61-63`; `policy/engine.py:980-1060` | `test_policy_engine.py` (`step 3913`) |
| `AUD-HID-001` | `device_monitor/fingerprint.py:68-78,417-420`; `hid_detector/detector.py:465,535-541,985-991,1144-1148` | `test_fingerprint.py`, `test_hid_detector.py:390` |
| `AUD-FE-001` | `App.tsx:716,729,806,862,887,901,912,973,1002`; `WhitelistDialog.tsx:55,583-599`; `FileForensicDialog.tsx:119,129`; `InspectionSection.tsx:936,962-972,1075`; `status.ts:175-186`; `api/main.py:864-878`; `contracts.py:184` | `App.test.tsx`, `WhitelistDialog.test.tsx`, `InspectionSection.test.tsx`, `status.test.ts` |
| `AUD-DEPLOY-001` | `deploy/windows/{UsbAnalyzerDeploy.psm1:475, install_service.ps1:201, preinstall.ps1, post_install.ps1}`; `deploy/linux/{install.sh:239-379, usb-analyzer.env.in}`; `start_usb_analyzer.bat:117`; `config.py:277,306`; `.github/workflows/ci.yml:5,87,109,188`; `run_all_checks.ps1:13,31` | `test_deploy_static.py`, `test_deploy_packaging.py` |
| `AUD-TEST-001` | `tests/test_e2e_browser.py:381-465`; `frontend/package.json`; `tests/{test_hid_detector.py:380, test_storage_scanner.py:266, test_quarantine.py:185-207, test_cross_platform_capabilities.py:727, test_windows_inventory_status.py:466, test_forged_scan_event.py:47}` | See report `11` Section 3 (full 14-file list of `32` bare `pytest.raises`) |
| `AUD-DOC-001` | `reports/common.py:188-197,315`; `incident_pdf.py:809,1119-1128`; `api/main.py:1955-1962`; `App.tsx:260-266,1379`; `InspectionSection.tsx:152`; `MitreMatrixDialog.tsx:17-24,90`; `README.md`; `docs/*.md`; `code/.env.example` | `test_report_and_contract_integrity.py`, `test_reports.py` |
| `AUD-SEC-004..006` | `api/security.py:72-74,151-168,430-533,660-711`; `api/main.py:429,741-803,889-908`; `capabilities.py:959,1095`; `config.py:277,389-390`; `service.py:77,146-149`; `windows_notifier.py:51`; `enforcement.py:83` | `test_api_security.py`, `test_api.py` (`probe_6`) |
| `AUD-DB-003` | `api/main.py:434-463,1650-1676`; `core/database.py:1008,1109-1159` | `test_database.py` (`probe_5`) |
| `AUD-SCAN-003` | `storage_scanner/analyzer.py:862-936`; `scanner.py:841-874` | `test_host_antivirus.py` |
| `AUD-PERF-001` | `api/main.py:322-335,565-658,829-908,1484-1495,1683-1755`; `capabilities.py:177-208,1054,1095`; `.gitattributes` | `task-3716` (`VITE_BUILD` SHA comparison) & `probe_6` (`44.07ms` / `16.41ms`) |
| `AUD-FE-002` | `console.css:81-82,777,1038,2323-2351,2771,2853-2880`; `InspectionSection.tsx:456-470`; `WhitelistPolicyCard.tsx:51-70,84`; `App.tsx:519,611-617,1002,1030,1113`; `ActivityTimelineCard.tsx:65-118`; `OverviewSection.tsx:424-430,626`; `DeviceInspectionDialog.tsx:511` | Subagent `006c91c4` static CSS token contrast & DOM inspection |
| `AUD-DOC-002` | `data/usb_analyzer.db`, `code/.env:2`, `api/main.py:560-561` | `task-3889.log`, `task-3895.log` (`0` test-suite leaks) |

---

## 4. Exact Pytest Skipped Cases (`7` Verified)

1. `tests\test_hid_detector.py:390` (`[1]`) — Opt-in `USB_ANALYZER_LIVE_HID_TESTS=1` (protects operator's real desktop keyboard from test sink hook).
2. `tests\test_linux_sysfs_tree.py:98` (`[4]`) — Standard-user Windows symlink privilege unavailable (`WinError 1314`).
3. `tests\test_storage_scanner.py:106` (`[1]`) — Directory symlinks unavailable (`WinError 1314`).
4. `tests\test_storage_scanner.py:150` (`[1]`) — Directory symlinks unavailable (`WinError 1314`).

## 5. Scratch Verification Scripts (Kept Outside Repo)

All temporary verification harnesses, isolated `basetemp` directories, coverage files, and build outputs were kept inside the conversation brain scratch directory (`C:\Users\jkwha\.gemini\antigravity\brain\648a26dd-1d67-4e5e-a01e-5be7d3af9cee\scratch\`), including `adversarial_probe.py`, `post_audit_probe.py`, `build_ledger.py`, `check_db_state.py`, `vite_dist_audit`, `pytest_basetemp_*`, and `pytest_guard_*`, leaving tracked workspace files completely unmodified.
