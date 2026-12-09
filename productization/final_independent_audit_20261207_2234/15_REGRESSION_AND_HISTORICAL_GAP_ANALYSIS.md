# 15 — Regression Analysis and Historical Gap Reconciliation

**Audited Baseline Comparison:** `b86a4d9a71700e62d48c7bc3d48832119340162a` -> `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374`, `23` commits)  
**Machine-Readable Source of Truth:** [`issue_ledger.json`](issue_ledger.json) & [`issue_ledger.csv`](issue_ledger.csv) (`116` total tracked records: `22 AUD-*`, `49 ISS-*`, `20 NEW-*`, `13 A10-*`, `12 A11-*`)

---

## 1. Executive Reconciliation: Claimed Progress vs Verified Truth

| Historical Claim Source | Stated Claim at `HEAD c1f5693` | Independently Verified Outcome |
| :--- | :--- | :--- |
| `productization/REMEDIATION_TRACEABILITY.md` | `"40 / 49 ISS-*"` marked `Fixed & Verified`, `"5"` `Delivered + Documented Scope Boundary`, `"4"` `Implemented / Statically Verified` (`0` Failed) | **`11 / 49` `VERIFIED_PASS`**, **`28 / 49` `PARTIAL`**, **`3 / 49` `VERIFIED_FAIL`** (`ISS-CRIT-04`, `ISS-DOC-01`, `ISS-MNT-03`), **`5 / 49` `NOT_TESTED_ENVIRONMENT`**, **`2 / 49` `ACCEPTED_LIMITATION`** |
| `productization/comprehensive_remediation/HANDOFF_PROMPT.md` | Informal `"50-55%"` estimate; `"592+ passed"`; omits `A10-02` Monitor scan regression and live E2E break | Across all **94 distinct historical requirements** (`49 ISS + 20 NEW + 13 A10 + 12 A11`): **`17 / 94` (`18.1%`) `VERIFIED_PASS`**, **`49 / 94` (`52.1%`) `PARTIAL`**, **`21 / 94` (`22.3%`) `VERIFIED_FAIL`**, **`5 / 94` (`5.3%`) `NOT_TESTED_ENVIRONMENT`**, **`2 / 94` (`2.1%`) `ACCEPTED_LIMITATION`** |

> [!NOTE]
> The `17 / 94` ratio measures requirement-item closure equally across the overlapping `ISS`, `NEW`, `A10`, and `A11` backlogs. It is **not** a weighted measure of engineering completeness (many `PARTIAL` items reflect `80–90%` completed implementation with one remaining edge defect), nor does it override the binary release gate (`NO-GO` due to `13` release-blocking `AUD-*` findings).

---

## 2. Newly Introduced Regressions and Defects (`b86a4d9..c1f5693`)

1. **`AUD-SEC-001` (`P0 - Critical`) — `A10-02` Fix (`c3f77a3`) Broke Monitor Scan DB Persistence & Live E2E:**
   - **What changed:** Commit `c3f77a3` removed `_persist_scan_if_completed()` from `POST /api/v1/events` (`api/main.py:971-983`) to stop external clients from forging `file_scans`/`file_analyses` rows for C5 quarantine authorization, attaching persistence instead only to `_ApiScanEventSink` inside `POST /api/v1/storage/scan` (`api/main.py:277-289`).
   - **Regression caused:** Both Windows (`device_monitor/windows.py:1806-1827`) and Linux (`device_monitor/linux.py:1367-1388`) detached Monitor daemons run `StorageScanService` (`storage_scanner/service.py:516-559`) over `ApiEventClient -> POST /api/v1/events`, which still returns `HTTP 201` and increments `/summary` `storage_scans`, **but persists zero `file_scans`/`file_analyses` rows**. Consequence: `Files` tab stays empty (`0 scan(s) · 0 file(s)`), post-block C5 quarantine returns `HTTP 403 Forbidden`, and `pytest tests/test_e2e_browser.py:465` fails live (`AssertionError` in `32.60s`).
2. **`AUD-SCAN-001` (`P1 - High`) — Trailing Corrupt TAR Headers Classify as `"clean"`:**
   - After a valid TAR entry, switching `_inspect_tar` (`storage_scanner/signatures.py:1198-1270`) to streaming `tarfile.open(..., mode="r|*")` hits Python's `tarfile` EOF termination on corrupted trailing headers without raising `TarError`, causing valid-prefix / corrupted-tail TARs to return `scan_classification = "clean"` (confirmed in `probe_3`: `trailing_corrupt_classification: "clean"`). Simultaneously, `A10-06` bounded seeking remains unimplemented (`64 MiB` `.tar.gz` with `0.05s` budget ran `12.179s`).
3. **`AUD-SCAN-002` (`P1 - High`) — `System Volume Information` Excluded Files Emit `"SAFE"` / `"Verified Clean"`:**
   - Adding `"excluded"` to `StorageScanService._SAFE_AGGREGATES` (`storage_scanner/service.py:44, 498-511`) causes a drive whose only non-empty hidden payload lives inside `System Volume Information\evil.ps1` (`files_scanned=0`, `excluded_count=1`) to emit `verdict="SAFE"` and `action_taken="Verified Clean"` (confirmed in `probe_7`).
4. **`AUD-SEC-002` (`P1 - High`) — Forward-Slash UNC Bypass & Frontend Regex Mismatch (Incomplete `A10-01` in `0e4c7cb`):**
   - `quarantine.py:150-164` rejects backslash `\\...`, `\\?\`, `\\.\`, and protected Windows prefixes, but does not normalize `/` -> `\` before prefix checks, leaving `//127.0.0.1/c$/Windows` and `//localhost/admin$/System32` returning `_is_non_local_windows_path = False` and `_is_protected = False` (confirmed in `probe_2`), while `QuarantineConfirmDialog.tsx:40` and `quarantine-and-backup.test.ts:9` still accept UNC paths rejected by the backend.
5. **`AUD-DEPLOY-001` (`P1 - High`) — Schema `3 -> 4` Broke Installer Pre-Upgrade Guards:**
   - `core/migrations.py:36` bumped `SCHEMA_VERSION = 4`, leaving stale `< 3` checks in `deploy/windows/UsbAnalyzerDeploy.psm1:475` and `deploy/linux/install.sh:379`.
6. **`AUD-FE-001` (`P1 - High`) — `/summary` Contract Drop & `"unreadable"` Quarantine UI Bugs:**
   - `api/main.py:864-878` constructs `SummaryDevice` without `enforcement_status`, collapsing `Isolated`, `block_requires_reboot`, and `unavailable` devices to `"unverified"` on Overview (`status.ts:175-186`). Meanwhile `InspectionSection.tsx:936-942, 1075` matches non-hex `"(unreadable)"` / empty `sha256` against quarantined hashes and enables `Isolate` on unreadable `score=20` entries.
7. **`AUD-TEST-001` & `AUD-PERF-001` — Local `node_modules` Gap & `static/dist` CRLF Checkout Drift:**
   - `code/frontend/node_modules` omits `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom`, failing `npx tsc --noEmit` (`exit 2`, 21 errors) and `npx vitest run` (`exit 1`) offline. `.gitattributes` omits `code/usb_analyzer/api/static/dist/**`, producing CRLF checkout diffs on `index.html`, `index-BL1zJu11.css`, and `index-DIC5Mkki.js` vs clean Vite builds.

---

## 3. Complete Historical `ISS-*` Reconciliation (`49 / 49` Items)

| ID | Original Severity | Component | Traceability Claim | Independent Status | Linked `AUD-*` | Verified Summary / Remaining Gap |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `ISS-CRIT-01` | Critical | `engine.py`, `monitor.py`, `api/main.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-003`, `AUD-HID-001` | Startup console baseline + balanced HID fixed; `POST /devices/block` lacks `confirm_console_hid` (`A10-04`). |
| `ISS-CRIT-02` | Critical | `fingerprint.py`, `monitor.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `expected_serials` set per `(VID, PID)` verified passing in `test_fingerprint.py` & `test_device_monitor.py`. |
| `ISS-CRIT-03` | Critical | `detector.py`, `win32_ctypes.py` | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | x64 ctypes signatures added; `wndproc`/`WM_INPUT` path (`57%` cov) unexecuted without opt-in env; tracker disconnect leak remains. |
| `ISS-CRIT-04` | Critical | `hid_detector/detector.py` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-LINUX-001` | `LinuxEvdevBackend` keeps `0.5s` polling, exits `_read_loop` on `select()` dead-FD bug (`L790-794`), and has zero Linux kernel execution. |
| `ISS-SEC-01` | Critical (Scope) | `windows.py`, `linux.py`, `capabilities.py`, `docs/` | Delivered + Scope Boundary | `PARTIAL` | `AUD-DOC-001` | SetupAPI & `capabilities.py` wording improved; `docs/CAPABILITY_MATRIX.md:31` still claims `"Linux Pre-Driver Port Authorization"`. |
| `ISS-SEC-02` | High | `config.py`, `service.py`, `security.py`, `quarantine.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-006` | `O_EXCL` + in-memory token cache fixed; `config.py:389-390` falls through if `win32security` & `icacls` both fail, `os.link` loser ACL & `data_dir` errors unchecked. |
| `ISS-SEC-03` | High | `fingerprint.py`, `detector.py` | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | `hDevice==0` software attribution isolated; `detect_spoofed_identity` still returns `False` on `port:`/`bus:`/`synthesized:`/`a&b&c` serials; phantom helper message at `:540`. |
| `ISS-SEC-04` | Medium | `api/main.py`, `api/security.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | Launch-ticket, Host `421`, `SameSite=Strict`, & `A10-05` rate limit fixed; WS CSRF (`A10-08`), logout/revocation (`A10-09`), & `ALLOW_TESTSERVER` (`A10-10`) remain. |
| `ISS-FUNC-01` | High | `quarantine.py`, `api/main.py`, `QuarantineConfirmDialog.tsx` | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-SEC-002`, `AUD-SEC-001` | Unified DDL & `NEW-02` commit-before-unlink fixed; `A10-12` `reconcile()` arbitrary unlink, `A10-01` `//` UNC, & `A10-02` Monitor C5 `403` remain. |
| `ISS-FUNC-02` | High | `windows.py`, `engine.py`, `enforcement.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | `CM_Get_Parent` & `/devices/block\|allow` parent canonicalization work; `StorageScanService._scan`, C5 `/quarantine`, whitelist reconcile, & NTFS mounts remain broken. |
| `ISS-FUNC-03` | High | `enforcement.py`, `api/main.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `_probe_cfgmgr32_status` handles already-started, disabled, and missing ports cleanly (mocked & prior host logs; hardware requires admin). |
| `ISS-FUNC-04` | High | `frontend/src/*` | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-DOC-001` | 12s reset & dialog error displays improved; phantom `device_class`, `FileForensicDialog` leaked `isolateError`, & `"(unreadable)"` sha256 match remain. |
| `ISS-FUNC-05` | Medium | `database.py`, `migrations.py`, `api/main.py` | Fixed & Verified | `PARTIAL` | `AUD-DB-002`, `AUD-DB-003`, `AUD-PERF-001` | Staged restore, safety backup, & `v>4` guard added; `A10-03` chain verify missing on restore, `A10-07` backup names, & purge anchor/PDF gaps remain. |
| `ISS-DET-01` | High | `storage_scanner/{signatures,analyzer,scanner,service}.py` | Fixed & Verified | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002` | Sliding 1 MiB window, MS-OVBA, ZIP bomb/ZipSlip, 40 KiB ISO header fixed; `A10-06` TAR skip DoS, corrupt tail clean, & SVI `EXCLUDED -> SAFE` remain. |
| `ISS-DET-02` | High | `usb_malware.yar`, `analyzer.py`, `tracker.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `HEURISTIC_SCORE_CAP=79`, PE checks, Authenticode evidence, & `KeystrokeDynamicsTracker` cadence/`is_robotic` gating verified passing. |
| `ISS-ARCH-01` | Medium | `monitor.py`, `capabilities.py`, `policy/store.py`, `service.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-001`, `AUD-SCAN-002`, `AUD-WIN-001` | SQLite `policy_settings` syncs mode/blocked IDs/heartbeat; 1s cache TTL, `StorageScanService` manifests, HID trackers, & Monitor->DB scan persistence remain split. |
| `ISS-ARCH-02` | High | `api/main.py`, `api/security.py` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | Most mutations offloaded via `asyncio.to_thread`; lifespan, WS auth, `.stat()` CSP, `/quarantine` sync, & backup/restore prechecks still run sync on event loop. |
| `ISS-ARCH-03` | Low-Med | `api/main.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | PEP 562 lazy `__getattr__` + `create_app()` factory eliminates import-time side effects (`test_api_security.py:652`). |
| `ISS-PERF-01` | High | `windows.py`, `storage_scanner/service.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | SetupAPI + `cfgmgr32` enumeration and async `check_and_reschedule_async` verified (live WMI fallback edge noted in `AUD-WIN-001`). |
| `ISS-PERF-02` | Low | `api/main.py`, `core/capabilities.py` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | `SignatureEngine` & `15s` AV probe cached; repeated SQLite/psutil/process probes keep `/capabilities` at `44.07ms` on empty DB. |
| `ISS-PERF-03` | Low | `database.py`, `migrations.py`, `OverviewSection.tsx` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | `add_many`, composite indexes, & `get_summary_counts` added; `/summary` still loads up to `10,000` events + `10,000` quarantine rows in Python. |
| `ISS-REL-01` | Medium | `service.py`, `process_lifecycle.py`, `capabilities.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | Service lock + `cmdline`/`create_time` guard prevent duplicate spawn & PID reuse; `_terminate_pid_tree` still invokes `TerminateProcess` without graceful IPC stop. |
| `ISS-REL-02` | Medium | `service.py`, `scanner.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Separate boot logs & mid-scan unplug sets `cancelled=True` / `partially_scanned` cleanly. |
| `ISS-REL-03` | Medium | `database.py`, `quarantine.py` | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-DB-003` | WAL backup sidecar cleanup & `NEW-02` restore ordering fixed; `delete_record` unlinks pre-commit without lock & `reconcile()` lacks validation (`A10-12`). |
| `ISS-REL-04` | High | `policy/enforcement.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | `cfgmgr32` bitmask, exit codes `5/3010/1641`, & EN/DE/FR/ES tokens added; fallback `_verify_device_state` regex/tokens stay English-only. |
| `ISS-XPLAT-01` | High | `deploy/linux/*`, `linux.py`, `detector.py` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | Zero live Linux kernel/udev/evdev/systemd runs; CI `ubuntu-latest` omits `--extra linux`. |
| `ISS-XPLAT-02` | High | `deploy/linux/{*.service.in, install.sh}` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | `.service.in` renders custom paths cleanly; `install.sh` has rollback order & `< 3` check bugs; never run on systemd. |
| `ISS-XPLAT-03` | High | `deploy/linux/*.service.in`, `docs/DEPLOYMENT.md` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | `ReadWritePaths=/sys` removed; `udisks2 0700` mount constraint & `ProtectSystem=strict` unverified on desktop Linux. |
| `ISS-XPLAT-04` | Med-High | `device_monitor/linux.py`, `capabilities.py` | Fixed & Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | `pyudev.Monitor`, `sys_path` fix, `dm-10` exact match, & Linux capability probe added in code; mocked tests only (`wait_for_change` returns immediately without monitor/`stop_event`). |
| `ISS-DEP-01` | High | `deploy/windows/*`, `deploy/linux/*`, `*.bat` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | Scripts authored and syntax-checked (`PS AST 0 err`, `bash -n 0`), but `< 3` schema & rollback bugs remain and no live install/upgrade ran. |
| `ISS-DEP-02` | Medium | `deploy/windows/*`, `*.bat`, `docs/` | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001` | Layout alignment & `stop_usb_analyzer.bat` Task Scheduler stop fixed; `start_usb_analyzer.bat` omits `--since`, `install_service.ps1` emits unbracketed `::1`, `< 3` check remains. |
| `ISS-DEP-03` | Medium | `.github/workflows/ci.yml` | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001`, `AUD-TEST-001` | Added `bash -n`, PS AST, LF check, wheel check; omits Python `3.11`/`3.12`, `--extra linux`, wheel install test, and live E2E currently fails. |
| `ISS-UI-01` | High | `console.css` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Primary text/buttons meet AA; Settings checkboxes (`2.07:1`), borders (`1.23–2.62:1`), dark metric bars (`1.77–2.24:1`), & empty donut (`2.21:1`) fail `3:1`. |
| `ISS-UI-02` | High | `CommandSidebar.tsx`, `App.tsx` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Collapsed `<aside>` uses `inert`; `#app-main-wrap` lacks `inert` when mobile drawer overlay is open. |
| `ISS-UI-03` | High | `ModalDialog.tsx` + 5 wrappers | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `useRetainedValue` keeps `<dialog>` mounted through close animation and restores focus cleanly. |
| `ISS-UI-04` | High | `ScrollRegion.tsx` + dialogs/cards | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | `ScrollRegion` (`tabIndex=0`) wraps main/dialog tables; `WhitelistPolicyCard` & `DeviceInspectionDialog` `<pre>` lack `tabIndex=0`. |
| `ISS-UI-05` | Low-Med | `App.tsx`, `client.ts`, `CustomMenu.tsx`, `useTelemetryWebSocket.ts` | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002` | Search seq/abort, `4401` renew / `1008` stop, & `ToastStack` popover fixed; `CustomMenu` Label-in-Name & `handleRangeChange` abort guard remain. |
| `ISS-DOC-01` | Medium | `README.md`, `docs/*.md`, `productization/` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-DOC-001` | `README`/`docs` cite `SameSite=Lax`, SQLite `v3`/`8` tables, `21` YARA rules, cross-drive restore, WS `1008` refresh, Linux Pre-Driver, & deleted `.service` units. |
| `ISS-DOC-02` | Low-Med | `code/.env.example`, `config.py`, `README.md` | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | `.env.example` relative path hazard fixed (`test_deploy_static.py`); README mixes `.venv` paths & `.env.example` omits `21` Settings keys. |
| `ISS-MNT-01` | Low | `reports/common.py`, `api/main.py`, `policy/models.py` | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | Shared helpers extracted; `classify_event_verdict` still hard-codes `"Isolated & Blocked"` / `"Contained / Review"` ignoring `_BLOCK_ACTION_BY_STATUS`. |
| `ISS-MNT-02` | Low | `pyproject.toml`, `package.json`, `__init__.py`, `config.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Unified `__version__ == "0.2.0"` and narrowed broad `except Exception` blocks cleanly. |
| `ISS-MNT-03` | Medium | `code/tests/*.py` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-TEST-001` | Non-E2E `81%` (`627 passed, 7 skipped`), but E2E fails live, Vitest missing locally, all 5 Section 6.5 vacuous tests + 32 bare `pytest.raises` remain, `detector.py` stays `57%`. |
| `ISS-OPT-01` | Low (Enh) | `index.html`, `console.css`, `SettingsDialog.tsx`, `ActivityTimelineCard.tsx` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Dark theme + FOUC guard complete; `<3:1` UI contrast & Chart.js `prefers-reduced-motion` (`ActivityTimelineCard`) remain. |
| `ISS-OPT-02` | Low (Enh) | `App.tsx`, `SettingsDialog.tsx`, `BackupResultDialog.tsx` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Confirm dialogs wrap Purge/Restore, `BackupResultDialog` shows integrity, sound persists, `>10k` banner & truncation caption implemented. |
| `ISS-OPT-03` | Low (Enh) | `code/pyproject.toml` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | SPDX `license = "MIT"` and `setuptools>=77.0.3` cleanly resolved in `uv.lock` (`77` pkgs). |
| `ISS-FUT-01` | Info (Opt) | `analyzer.py`, `scanner.py`, `capabilities.py` | Delivered + Scope Boundary | `PARTIAL` | `AUD-SCAN-003` | `clamscan --` & capabilities status fixed; `shutil.which("MpCmdRun.exe")` precedence (`A10-11`) & `0%` enabled-mode AV tests remain. |
| `ISS-FUT-02` | Info (Fut) | `detector.py`, `install_service.ps1`, `docs/` | Delivered + Scope Boundary | **`ACCEPTED_LIMITATION`** | `AUD-HID-001` | Session-0 `DEGRADED` status & interactive task default are intentional boundaries (`detector.py:540` text must stop citing nonexistent helper). |
| `ISS-FUT-03` | Info (Fut) | `99-usb-analyzer.rules`, `docs/` | Delivered + Scope Boundary | **`ACCEPTED_LIMITATION`** | `AUD-DOC-001` | Post-enumeration `authorized=0` de-authorization is intentional (`CAPABILITY_MATRIX.md:31` must drop `"Linux Pre-Driver"`). |
| `ISS-FUT-04` | Info (Fut) | `signatures.py`, `analyzer.py` | Delivered + Scope Boundary | **`VERIFIED_PASS`** | `—` | Pure-Python MS-CFB/OVBA decompression & Windows `WinVerifyTrust` Authenticode evidence verified passing. |

---

## 4. Complete Historical `NEW-*`, `A10-*`, and `A11-*` Reconciliations

### 4.1 `NEW-01` through `NEW-13c` (`20` Unique Ledger Entries)
- **`VERIFIED_PASS` (`4`):** `NEW-01` (read-only `GET /auth/session` + launch-ticket flow), `NEW-02` (`restore_file` commits `RESTORED` before `.quar` unlink + rollback), `NEW-08b` (`stop_usb_analyzer.bat` layout + `schtasks /End`), `NEW-10b` (`allow_dev_origins=False` + strict CORS/Origin `C2`).
- **`PARTIAL` (`16`):**
  - `NEW-03` -> `AUD-SEC-003`, `AUD-WIN-001`, `AUD-HID-001` (baseline & cadence fixed; `A10-04`, `reconcile_whitelist_entry`, Windows tracker leak remain).
  - `NEW-04` -> `AUD-LINUX-001` (`sys_path` fixed in source; unverified on Linux kernel).
  - `NEW-05` -> `AUD-DB-001`, `AUD-DB-002`, `AUD-DB-003` (staged restore + safety backup fixed; `A10-03`, `A10-07`, `A10-12` remain).
  - `NEW-06` -> `AUD-FE-001` (12s reset & glider fixed; phantom `device_class` remains).
  - `NEW-07` -> `AUD-SEC-001`, `AUD-WIN-001`, `AUD-FE-001` (C5 recorded-scan + API parent canonicalization added; `A10-02` broke Monitor DB scans, `StorageScanService._scan` uses raw `SCSI\DISK`, `VolumePresence` unused).
  - `NEW-08`, `NEW-08a`, `NEW-08c` -> `AUD-DEPLOY-001` (refactored layout/templates; `< 3` schema guards, upgrade/install rollback gaps, `::1`, `--since`, & zero VM tests remain).
  - `NEW-09` -> `AUD-DOC-001` (`.env.example` paths fixed; `README` `.venv` drift & 21 missing `.env.example` Settings keys).
  - `NEW-10` -> `AUD-SEC-004`, `AUD-SEC-005` (Host `421` & `?toast_action=` fixed; WS CSRF, logout, `ALLOW_TESTSERVER=1` remain).
  - `NEW-11` -> `AUD-WIN-001` (`dm-10` & `404 target_dir_missing` fixed; NTFS folder mounts still fail `_is_reparse_point` & `SYSTEMDRIVE`).
  - `NEW-12` -> `AUD-SCAN-001`, `AUD-SCAN-002`, `AUD-SCAN-003` (`1 MiB` window, OVBA, `HEURISTIC_SCORE_CAP=79`, Authenticode, FileForensic UI fixed; `A10-06` TAR DoS, corrupt tail clean, SVI `SAFE`, `A10-11` PATH remain).
  - `NEW-13`, `NEW-13a`, `NEW-13b`, `NEW-13c` -> `AUD-WIN-001`, `AUD-SEC-001`, `AUD-PERF-001`, `AUD-HID-001`, `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` (locks/`ToastStack`/`ModalDialog`/CSV fixed; `TerminateProcess`, async loop I/O, contrast, `refreshAll()` blocking, PDF/UI copy remain).

### 4.2 Security Review `A10-01`..`A10-13` (`13` Items)
| ID | Sev | Independent Status | Linked `AUD-*` | Exact Evidence at `HEAD c1f5693` |
| :--- | :---: | :---: | :--- | :--- |
| `A10-01` | High | `PARTIAL` | `AUD-SEC-002` | Backslash `\\...` fixed in `0e4c7cb`; forward-slash `//127.0.0.1/c$/Windows` & `//localhost/admin$/System32` bypass `_is_non_local_windows_path` & `_is_protected` (`probe_2`); UI regex accepts `\\server\share`. |
| `A10-02` | Critical | `PARTIAL` | `AUD-SEC-001`, `AUD-TEST-001` | Forged `POST /events` blocked, **but** legitimate Monitor `StorageScanService -> POST /events` lost persistence, returning `0` scans/`403` C5 quarantine & breaking E2E (`probe_1`, `test_e2e_browser.py:465`). |
| `A10-03` | High | `PARTIAL` | `AUD-DB-002` | Triggers & views rejected cleanly (`7864240`), **but** `verify_chain()` not called/surfaced on restore (tampered & NULL-hash DB return `200` `integrity="ok"` in `probe_4`) and foreign base tables allowed. |
| `A10-04` | High | `VERIFIED_FAIL` | `AUD-SEC-003` | Unimplemented: `POST /devices/block` on enrolled console keyboard succeeds `200 OK` without `confirm_console_hid` (`probe_final`). |
| `A10-05` | High | **`VERIFIED_PASS`** | `—` | Fixed in `1cf3b4d`: valid token & launch-ticket return `200` after 35 failed `401`/`429` spam requests (`probe_6`). |
| `A10-06` | High | `VERIFIED_FAIL` | `AUD-SCAN-001` | Unfixed: `64 MiB` `.tar.gz` w/ `0.05s` deadline ran `12.179s`; trailing corrupt TAR after valid member classified `"clean"` (`probe_3`). |
| `A10-07` | Med | `VERIFIED_FAIL` | `AUD-DB-003` | Unfixed: `NUL`, `CON.db`, `COM1.db`, `good.db:hid`, `backup.` accepted by `_resolve_safe_backup_path` (`probe_5`). |
| `A10-08` | Med | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: WebSocket connects with session cookie alone and emits `connected` (`probe_6`). |
| `A10-09` | Med | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: No `/auth/logout` endpoint or token revocation store; rotated cookies remain valid until expiry. |
| `A10-10` | Med | `PARTIAL` | `AUD-SEC-005` | `PYTEST_CURRENT_TEST` removed; legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` returns `200` (`probe_6`) & `__module__` hooks remain. |
| `A10-11` | Med | `VERIFIED_FAIL` | `AUD-SCAN-003` | `clamscan --` fixed; `_find_windows_defender_cli` still runs `shutil.which("MpCmdRun.exe")` first (`analyzer.py:914`). |
| `A10-12` | Critical | `VERIFIED_FAIL` | `AUD-DB-001` | Unfixed: `QuarantineVault.reconcile()` deleted an external file outside `quarantine_dir` via a crafted `restoring` DB row (`probe_4`). |
| `A10-13` | Med | **`VERIFIED_PASS`** | `—` | Fixed in `0e4c7cb`: zero literal U+202E chars; `bandit -r usb_analyzer -ll` exits `0` (`0` Medium/High issues). |

### 4.3 Acceptance Review `A11-01`..`A11-12` (`12` Items)
| ID | Sev | Independent Status | Linked `AUD-*` | Exact Evidence at `HEAD c1f5693` |
| :--- | :---: | :---: | :--- | :--- |
| `A11-01` | High | `VERIFIED_FAIL` | `AUD-FE-001`, `AUD-TEST-001` | All modal handlers in `App.tsx` still `await refreshAll()`/`refreshCoreData()` before `onClose()`; E2E fails live at line `465`. |
| `A11-02` | Med | `PARTIAL` | `AUD-PERF-001` | Measured `44.07ms` (`/capabilities`) & `16.41ms` (`/summary`) on 0-row DB, but redundant SQLite opens, `3-4` `psutil` passes, & 10k-row fetches persist. |
| `A11-03`..`A11-10` | Med/Low | `VERIFIED_FAIL` | `AUD-DOC-001` | Stale `README.md` & `docs/*.md` (`SameSite=Lax`, SQLite `v3`/8 tables, `21` YARA rules, cross-drive restore, Linux Pre-Driver, `.service` units, WS `1008`, legacy timings/missing bare-URL note). |
| `A11-11` | Med | `VERIFIED_FAIL` | `AUD-DOC-001` | `reports/common.py:188-197,315` & `incident_pdf.py:809` emit `"Isolated & Blocked"`, `"Contained / Review"`, `"Standard peripheral verified"`, `"Ports isolated"`, & mix DB-wide counts into 500-row window UI. |
| `A11-12` | Med | `VERIFIED_FAIL` | `AUD-DOC-001`, `AUD-FE-001` | `InspectionSection.tsx:152` (`"Verified and authorized..."`), `ThreatAlertDecisionDialog` (`"Real-Time Threat Decision"`), & `App.tsx:260-266` (`"Threat Intercepted"` / `"Verified Safe"`) remain unchanged. |

---

## 5. Why Gaps Persist Across Remediation Waves

1. **Patch Isolation Over End-to-End Contract Closure:** Fixes (`A10-02` in `c3f77a3`, `0e4c7cb`, UASP parent resolution) targeted the specific offending function or unit test (`test_forged_scan_event.py`, `test_uasp_device_identity_api.py`), leaving adjacent execution paths (`Monitor -> POST /events`, `StorageScanService._scan`, `reconcile_whitelist_entry`, `//` forward slashes, `QuarantineConfirmDialog.tsx`) out of sync.
2. **Documentation & Tests Detached From Later Commits:** `README.md`/`docs/*.md` (`bf60bce`) were not regenerated after `SCHEMA_VERSION = 4`, `SameSite=Strict`, `WS 4401`, or YARA rule additions (`23`), while tests occasionally encoded buggy expectations (`test_quarantine_and_backup.test.ts:9`, `test_forged_scan_event.py:47`, `test_uasp_device_identity_api.py:124-130`).
3. **Host Environment Ceilings:** Without Linux VMs, Inno Setup (`ISCC.exe`), admin privileges, or attached UASP/BadUSB devices, platform scripts and kernel integrations remain statically validated rather than runtime-proven.
