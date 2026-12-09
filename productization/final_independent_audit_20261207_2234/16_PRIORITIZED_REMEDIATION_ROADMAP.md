# 16 — Prioritized Remediation Roadmap (Phases A–G)

**Purpose:** Actionable, dependency-ordered execution sequence to resolve all `13` release-blocking `AUD-*` findings, clear the `8` non-blocking P2 quality/security/doc findings, and establish OS/hardware verification before any GA release tag.  
**Precondition Check:** Keep every confirmed fix intact (`NEW-01` auth bootstrap, `NEW-02` restore atomicity, `A10-05` failure-only rate limit, `A10-13` zero-bidi/Bandit `-ll`, MS-OVBA, `1 MiB` sliding YARA-X, `NEW-06` 12s poll fix, `ISS-UI-03` modal focus retention).

---

## Dependency Overview (`Phase Execution Graph`)

```
Phase A (P0 Blockers + Test Env Unblock)
   ├──▶ Phase B (DB Restore Chain & Vault Path Hardening)
   ├──▶ Phase C (TAR DoS, Excluded SVI Safe Verdict, Host AV Path)
   ├──▶ Phase D (Frontend Modal Speed, Contract Sync, WCAG Contrast) ──┐
   ├──▶ Phase E (UASP/HID Enforcement Safety, Linux Evdev, Auth/Perf)  ├──▶ Phase F (Tests & CI & Docs) ──▶ Phase G (Deploy Fixes + Clean VM / Hardware Acceptance)
```

---

## Phase A — Immediate P0 Fixes & Test Suite Unblocking (`~1–1.5 days`, Blocks All Downstream Testing)

1. **`AUD-DB-001` (`P0`) — Harden `QuarantineVault.reconcile()` (`A10-12`) & `delete_record` Lock (`quarantine.py:1108-1311`):**
   - In `_reconcile_restoring()` and `_reconcile_pending()`, validate that `quarantine_path` resolves strictly inside resolved `quarantine_dir` with zero intermediate symlinks/reparse points (`_has_reparse_point_component`) before inspecting or unlinking `.quar`; otherwise transition row cleanly to `FAILED` with an explicit error and zero filesystem side effects.
   - Validate `restore_target` through `_validate_restore_dir()` + `_is_non_local_windows_path()` + protected OS dirs before trusting target existence or auto-completing `restored`.
   - Serialize `QuarantineVault.delete_record()` with per-vault lock / `DELETING` DB state committed *before* unlinking `.quar`.
2. **`AUD-SEC-001` (`P0`) — Restore Trusted Monitor Scan Persistence (`A10-02` Regression) & Repair Live E2E (`test_e2e_browser.py`):**
   - **Design option (preferred):** Give `MonitorStorageScan` / `StorageScanService` direct authenticated persistence (`EventStore.save_scan_results()` under DB write lock OR a dedicated internal/local-service `POST /api/v1/storage/scans/internal` proof path distinct from untrusted `POST /api/v1/events`) so Monitor scans populate `file_scans` and `file_analyses` cleanly while public `POST /api/v1/events` stays unable to forge C5 quarantine authorization (`test_forged_scan_event.py`).
   - Fix `code/tests/test_e2e_browser.py:381-465` to exercise the real trusted scan/seed path and pass cleanly with `USB_ANALYZER_E2E_REQUIRE_BROWSER=1`.
3. **Sync Frontend `node_modules` (`AUD-TEST-001` prerequisite):**
   - Run `npm ci` inside `code/frontend` (with lockfile intact) to restore `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom` so `npx tsc --noEmit` and `npx vitest run` execute locally.
   - **Phase A Gate:** `pytest -W error::ResourceWarning` passes **all tests including `tests/test_e2e_browser.py`**, `test_forged_scan_event.py` rejects forged public `/events`, and a crafted `restoring` row outside `quarantine_dir` in `reconcile()` leaves host files untouched.

---

## Phase B — Restore Validation, Chain Integrity & Backup Hardening (`~1 day`)

1. **`AUD-SEC-002` (`P1`, `A10-01`) — Close Forward-Slash UNC & Frontend Mismatch:**
   - Normalize `"/" -> "\\"` (and strip trailing slashes) at the top of `_is_non_local_windows_path()` and protected-path comparisons in `quarantine.py:150-164, 875-902` so `//127.0.0.1/c$/Windows`, `//localhost/admin$/...`, and `//?/UNC/...` always reject cleanly.
   - Remove the UNC branch in `QuarantineConfirmDialog.tsx:40` (`^\\\\[^\\]+\\[^\\]+`), clarify the local-directory-only prompt text (replacing raw `"high_suspicious"` at `:169`), and update `quarantine-and-backup.test.ts:9`.
2. **`AUD-DB-002` (`P1`, `A10-03`) — Verify & Surface Event Hash Chain on Restore + Schema/Integrity Hardening:**
   - In `DatabaseBackupManager.restore_backup()` / `api/main.py:1738-1816`, run `verify_chain()` across `security_events` on the staged DB copy (fail/reject or require explicit override & surface exact `integrity` boolean/`broken_ids` in `DatabaseRestoreResponse` — never return `integrity="ok"` on tampered chains).
   - Remove NULL-hash silent laundering in `migrations.py:162-177`; verify unexpected foreign *base tables* alongside triggers/views; hash-chain `audit_log` or document immutability constraints; enable `PRAGMA foreign_keys = ON` after fixing `file_scans.device_id` -> `NULL` / orphan migration handling.
3. **`AUD-DB-003` (`P2`, `A10-07`) — Harden Backup Names & Listing:**
   - Reject Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` ignoring `.db`/extensions), `:` (ADS), and trailing dots/spaces in `_resolve_safe_backup_path` (`api/main.py:434-463`). Filter `.db-wal`/`.db-shm` out of `list_database_backups` and guard backup inspection against reparse points (`database.py:1109-1159`).
   - **Phase B Gate:** `probe_2`, `probe_4`, and `probe_5` equivalents become automated negative tests passing in pytest.

---

## Phase C — Storage Scanner, Archive DoS, SVI & Host AV Hardening (`~1 day`)

1. **`AUD-SCAN-001` (`P1`, `A10-06`) — Bounded TAR Stream Inspection & Trailing Corruption:**
   - Replace unbounded `tarfile` `mode="r|*"` skipping in `signatures.py:1198-1270` with a bounded/chunked stream reader enforcing `deadline.check()` and `max_uncompressed_bytes` across *discarded/skipped* member bytes (not only inspected files).
   - After reading entries, inspect residual stream framing or checksum framing so corrupted trailing TAR headers after valid members transition to `unable_to_scan`/`partially_scanned` instead of `"clean"`.
2. **`AUD-SCAN-002` (`P1`) — Stop Emitting `"SAFE"` When `System Volume Information` Excludes Files:**
   - Remove `"excluded"` (or require `files_scanned > 0` or zero hidden executable/script exclusions in SVI) from `StorageScanService._SAFE_AGGREGATES` (`storage_scanner/service.py:44, 498-511`) so excluded `System Volume Information` payloads surface `"Scan Incomplete"` / `"untrusted"` rather than `"Verified Clean"`.
   - Count `PermissionError` on `os.scandir()`/`entry.stat()` toward `error_count` (`scanner.py:780-813`), enforce depth budget on `dir_queue`, and capture Windows Alternate Data Streams (`ADS`) failures/metadata consistently.
3. **`AUD-SCAN-003` (`P2`, `A10-11`) — Trusted Windows Defender Path & AV Outcome Integrity:**
   - Reverse `_find_windows_defender_cli` (`analyzer.py:914`) to resolve `%ProgramFiles%\Windows Defender\MpCmdRun.exe` (and `Platform\*\MpCmdRun.exe` sorted semantically with reparse/ownership check) **before** falling back cleanly or failing — removing `shutil.which("MpCmdRun.exe")` hijack risk. Surface AV nonzero/timeout errors in overall scan classification and add unit tests covering enabled Defender/ClamAV execution (`analyzer.py:869-903`).

---

## Phase D — Frontend Workflows, Contracts & WCAG Accessibility (`~1.5 days`)

1. **`AUD-FE-001` (`P1`, `A11-01`) — Non-Blocking Modal Dismissal & Contract Fixes:**
   - Decouple modal close callbacks (`App.tsx:716, 729, 806, 862, 887, 901, 912, 973, 1002`) from awaiting 11-request `refreshAll()` (close optimistically or trigger background refresh so modal dismisses in `< 100ms` without hanging Playwright/UI).
   - Include `enforcement_status` in `SummaryDevice` (`api/main.py:864-878` & `schemas.py`) and fix `status.ts:175-186`; either wire `VolumePresence` (`contracts.py:184`) across API/UI or remove the dead symbol; remove phantom `device_class` from `WhitelistDialog`/`WhitelistPolicyCard`/`DeviceInspectionDialog` (`WhitelistDialog.tsx:55,583-599`); reset `isolateError` in `FileForensicDialog` footer (`:119, 129`); validate `/^[0-9a-f]{64}$/i` before `alreadyQuarantined` lookup and disable `Isolate` on unreadable/no-path entries (`InspectionSection.tsx:936,1075`); fix `"untrusted"` -> `"SUSPICIOUS"` badge mismatch (`:962-972`).
2. **`AUD-FE-002` (`P2`) — WCAG `3:1` Contrast, Label-in-Name & Mobile Focus:**
   - Update `--ui-border` / checkbox fill / focus-ring / dark metric bar / empty donut colors in `console.css` so all UI components achieve `>= 3:1` in light & dark mode; align `InspectionSection.tsx:456-470` and `WhitelistPolicyCard.tsx:51-70` visible text with `aria-label` (WCAG 2.5.3); set `inert` on `#app-main-wrap` when mobile drawer opens (`App.tsx:1113`); wrap `<pre>`/`WhitelistPolicyCard` in `ScrollRegion` (`tabIndex={0}`); disable Chart.js animation in `ActivityTimelineCard.tsx` under `prefers-reduced-motion`; add `ResizeObserver` to `.seg-glider` in `InspectionSection` & `ActivityTimelineCard` and `AbortController` to `handleRangeChange`.

---

## Phase E — Windows UASP/NTFS, HID Safety, Linux Evdev & API Security (`~2 days`)

1. **`AUD-SEC-003` (`P1`, `A10-04`) — Protect Console HID From Accidental Manual Block:**
   - Require `confirm_console_hid: bool = False` in `DeviceActionRequest` (`schemas.py:61-63`), enforce confirmation in `POST /api/v1/devices/block` (`api/main.py:1055-1167`) / `PolicyEngine`, returning HTTP `409 Conflict` (`error_code: "console_hid_confirmation_required"`) until confirmed explicitly via `DeviceInspectionDialog` / `ThreatAlertDecisionDialog`.
2. **`AUD-WIN-001` (`P1`) — Canonicalize UASP Everywhere + NTFS Mounts + Graceful Shutdown:**
   - Canonicalize `SCSI\DISK` -> parent `USB\VID_...` + resolve `serial_number` inside `StorageScanService._scan` (`service.py:531`) & `reconcile_whitelist_entry` (`engine.py:1124-1139`) so auto-block, post-block quarantine, and serial-bound whitelist unblock all agree on the physical `USB` parent ID.
   - Distinguish legitimate Windows removable volume GUID / NTFS folder mounts (`win32file.GetVolumeNameForVolumeMountPointW`) from untrusted directory junctions in `scanner.py:922,942-946` & `quarantine.py:884` (`_is_protected` root `SYSTEMDRIVE` check).
   - Add graceful IPC/event stop before `TerminateProcess` fallback in `core/process_lifecycle.py` / `service.py:585`; localize fallback `_verify_device_state` tokens in `enforcement.py:298-328`.
3. **`AUD-HID-001` (`P1`) — Spoof Prefixes, Tracker Eviction & Interactive Copy:**
   - Treat `port:`, `bus:`, `synthesized:`, and multi-instance `&` tokens strictly in `detect_spoofed_identity` (`fingerprint.py:68-78`); prune stale entries in `WindowsRawInputBackend._device_cache`/`trackers` (`detector.py:465`); remove phantom desktop helper claim at `detector.py:540`.
4. **`AUD-LINUX-001` (`P1`, `ISS-CRIT-04`) — Repair `LinuxEvdevBackend` & Event Loop:**
   - Fix `detector.py:782-817` so dead FDs (`ENODEV`) never break the entire `select()` loop, add `pyudev`/wake-pipe hot-plug wakeup (`0.5s` poll removal) & surface `permission_denied`, and ensure `wait_for_change` (`linux.py:1169`) handles `stop_event`.
5. **`AUD-SEC-004`, `005`, `006`, `AUD-PERF-001` (`P2`) — Residual Security & Performance:**
   - Add WS CSRF handshake/token check (`A10-08`), `POST /api/v1/auth/logout` revocation (`A10-09`), remove `USB_ANALYZER_ALLOW_TESTSERVER=1` & `__module__` test hooks (`A10-10`), make `GET /capabilities` side-effect-free (`capabilities.py:959,1095`), fail closed on Windows DACL fallbacks (`config.py:389`), aggregate `/summary` & event integrity cleanly in SQLite without 10k-row reloads/sync event-loop I/O, and fix `.gitattributes` for `code/usb_analyzer/api/static/dist/**` (`eol=lf` or `-text`).

---

## Phase F — Test Hardening, CI Matrix & Documentation Truth (`~1 day`)

1. **`AUD-TEST-001` (`P1`, `ISS-MNT-03`) — Eliminate Weak Tests & Close CI Gaps:**
   - Replace all **5** Section 6.5 vacuous tests (`test_hid_detector.py:380`, `test_storage_scanner.py:266`, `test_quarantine.py:185-207`, `test_cross_platform_capabilities.py:727`, `test_windows_inventory_status.py:466`), fix `test_forged_scan_event.py:47` operator precedence bug, tighten **32** bare `pytest.raises(...)` across 14 files, fix silent conditional skips, and make `code/scripts/run_all_checks.{ps1,sh}` check `--dry-run` / scratch dist without dirtying `static/dist`.
   - Expand `.github/workflows/ci.yml`: add `uv sync --extra linux` on Ubuntu, Python `3.11`/`3.12` coverage, built wheel `pip install` smoke test in isolated venv, and `static/dist` freshness validation.
2. **`AUD-DOC-001` (`P2`, `A11-03..12`) — Reconcile Reports, PDF, UI Strings & Docs:**
   - Derive `reports/common.py:188-197` strictly from `_BLOCK_ACTION_BY_STATUS` & `enforcement_status`; update `incident_pdf.py:809,1119-1128` KPI copy & clarify `500`-event window vs DB totals; fix `"Verified and authorized"`, `"Real-Time Threat Decision"`, `pushToast` titles (`App.tsx:260-266`), and `MitreMatrixDialog` capability rollup.
   - Update `README.md`, `docs/*.md` (`SameSite=Strict`, SQLite `v4`/`9` tables, `23` reported/`24` compiled YARA rules + `1 GiB` sliding window, local-dir restore + commit-before-unlink, WS `4401`/`1008`, route counts, `.service.in` units, post-enumeration Linux wording, bare-URL ticket note, `.venv` consistency) and document the 21 newer keys in `code/.env.example`.

---

## Phase G — Installer Fixes & Real OS / Hardware Acceptance Sign-Off (`~1–2 days`)

1. **`AUD-DEPLOY-001` (`P1`) — Fix Windows & Linux Installers Before Building Artifacts:**
   - Update `< 3` schema guards -> `< 4` in `UsbAnalyzerDeploy.psm1:475` and `install.sh:379`.
   - Fix `install_service.ps1:201` / `config.py:306` bracketed `[::1]`, add `usb_analyzer_layout.cmd` & Scheduled Task XML snapshot/rollback in `preinstall`/`post_install` + `usb_analyzer.iss`, pass `--since` in `start_usb_analyzer.bat`, export `USB_ANALYZER_SERVICE_MANAGED=true`, and update Session-0 `DEGRADED` wording.
   - Fix `install.sh:239-356` order (snapshot & render into staging before overwriting live `ENV_FILE`/`INSTALL_CONF`), export `USB_ANALYZER_SERVICE_MANAGED=true` in `usb-analyzer.env.in`.
2. **Mandatory Live Environment Sign-Off (VM & Physical Devices):**
   - Execute full Windows Admin + Inno Setup (`ISCC.exe`) clean install, upgrade, failed-post-install rollback, uninstall (`IDNO` default), physical USB + UASP drive + NTFS folder mount + BadUSB HID injection (`USB_ANALYZER_LIVE_HID_TESTS=1`).
   - Execute real Linux VM (`systemd`, `udevadm`, `pyudev`, `LinuxEvdevBackend` hot-plug, `udisks2 0700` mount permissions, offline `evdev` wheel/sdist build, `install.sh` / `uninstall.sh`).
