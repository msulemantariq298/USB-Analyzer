# 04 — Master Findings Ledger & Historical Reconciliation

Canonical register generated from [`issue_ledger.json`](issue_ledger.json) ([`issue_ledger.csv`](issue_ledger.csv)).
All **22 `AUD-*` findings** carry the full 24-field Section 17 schema, paired with complete reconciliation of all **49 `ISS-*`**, **20 `NEW-*`**, **13 `A10-*`**, and **12 `A11-*`** identifiers.

---

## 1. Current Audit Findings Summary (`22` Total)

| Issue ID | Severity | Confidence | Status | Blocks Release | Affected Component | Previous ID |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| [`AUD-SEC-001`](#aud-sec-001) | P0 - Critical | Confirmed | `VERIFIED_FAIL` | YES | API Events Ingestion / Monitor Storage Scan Service / Quarantine Authorization | `A10-02, NEW-07` |
| [`AUD-DB-001`](#aud-db-001) | P0 - Critical | Confirmed | `VERIFIED_FAIL` | YES | Quarantine Vault Lifecycle & DB Restore Reconciliation | `A10-12, ISS-FUNC-01, NEW-02` |
| [`AUD-SEC-002`](#aud-sec-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Quarantine Restore Target Validation (Backend + Frontend) | `A10-01` |
| [`AUD-DB-002`](#aud-db-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Database Backup/Restore, Schema Migrations, Retention Purge & Integrity API | `A10-03, ISS-FUNC-05, NEW-05` |
| [`AUD-SCAN-001`](#aud-scan-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Storage Scanner Container Inspection (TAR/TAR.GZ/TAR.BZ2/TAR.XZ) | `A10-06, ISS-DET-01, NEW-12` |
| [`AUD-SCAN-002`](#aud-scan-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Storage Scanner Traversal, ScanResult Classification & StorageScanService Verdict Mapping | `NEW-12, ISS-DET-01, ISS-ARCH-01` |
| [`AUD-WIN-001`](#aud-win-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Windows Device Discovery, UASP Identity, Storage Scan/Quarantine, Whitelist Reconcile & Process Shutdown | `NEW-07, NEW-11, NEW-13a, ISS-FUNC-02, ISS-REL-04` |
| [`AUD-LINUX-001`](#aud-linux-001) | P1 - High | Confirmed | `NOT_TESTED_ENVIRONMENT` | YES | Linux Device Discovery, Evdev HID Backend, Systemd/Udev Enforcement | `ISS-XPLAT-01, ISS-CRIT-04, NEW-04, NEW-11` |
| [`AUD-SEC-003`](#aud-sec-003) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | API Manual Block Endpoint & PolicyEngine | `A10-04, ISS-CRIT-01` |
| [`AUD-HID-001`](#aud-hid-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Device Fingerprinting & HID BadUSB Detector | `ISS-SEC-03, ISS-CRIT-03, ISS-FUT-02, NEW-03` |
| [`AUD-FE-001`](#aud-fe-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | React Dashboard Workflows, TypeScript State & Backend /summary Contract | `A11-01, ISS-FUNC-04, ISS-UI-05, NEW-07, NEW-13` |
| [`AUD-DEPLOY-001`](#aud-deploy-001) | P1 - High | Confirmed | `NOT_TESTED_ENVIRONMENT` | YES | Windows/Linux Installers, Scheduled Tasks, Batch Launchers, Config & GitHub Actions CI | `NEW-08, NEW-08a, NEW-08b, NEW-08c, ISS-DEP-01, ISS-DEP-02, ISS-DEP-03, ISS-XPLAT-02, ISS-XPLAT-03` |
| [`AUD-TEST-001`](#aud-test-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Automated Test Suite, Local Dev Tooling & QA Coverage | `A11-01, ISS-MNT-03` |
| [`AUD-DOC-001`](#aud-doc-001) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Incident PDF, CSV/Report Helpers, Frontend Copy & Project Documentation | `A11-03..A11-12, ISS-DOC-01, NEW-13c` |
| [`AUD-SEC-004`](#aud-sec-004) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | WebSocket & Session Management | `A10-08, A10-09, ISS-SEC-04` |
| [`AUD-DB-003`](#aud-db-003) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Database Backup Filename Validation & Listing | `A10-07` |
| [`AUD-SCAN-003`](#aud-scan-003) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Storage Scanner Opt-In Host AV Probe | `A10-11, ISS-FUT-01` |
| [`AUD-SEC-005`](#aud-sec-005) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | API Host Middleware, Enforcement Status Probe & Mounted Volume Helper | `A10-10` |
| [`AUD-SEC-006`](#aud-sec-006) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Capabilities Probe, Token ACLs & Notification Settings | `ISS-SEC-02, NEW-13b` |
| [`AUD-PERF-001`](#aud-perf-001) | P2 - Medium | Confirmed | `PARTIAL` | No | API Performance, Asyncio Event Loop Hygiene, Git Packaging | `A11-02, ISS-ARCH-02` |
| [`AUD-FE-002`](#aud-fe-002) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Frontend CSS Contrast Tokens & Accessibility / UX Edge Cases | `ISS-OPT-01, ISS-UI-02, ISS-UI-05, NEW-13c` |
| [`AUD-DOC-002`](#aud-doc-002) | P4 - Informational | Confirmed | `VERIFIED_PASS` | No | Local Host State / Audit Process Observation | `N/A` |

---

## 2. Full Finding Specifications (Section 17 Required Schema)

### `AUD-SEC-001` — Monitor-triggered storage scans no longer persist to file_scans/file_analyses (A10-02 regression)

- **1. Issue ID:** `AUD-SEC-001`
- **2. Title:** Monitor-triggered storage scans no longer persist to file_scans/file_analyses (A10-02 regression)
- **3. Severity:** P0 - Critical
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Events Ingestion / Monitor Storage Scan Service / Quarantine Authorization
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/storage_scanner/service.py; code/tests/test_e2e_browser.py`
- **8. Relevant Symbol(s):** `create_event, _persist_scan_if_completed, _ApiScanEventSink.add, StorageScanService._scan, ApiEventClient.add`
- **9. Line Range(s):** `api/main.py:277-289,971-983; windows.py:1806-1827; linux.py:1367-1388; storage_scanner/service.py:516-559; test_e2e_browser.py:381-465`
- **10. Description:** Removing _persist_scan_if_completed() from POST /api/v1/events (commit c3f77a3) stopped forged scan persistence from external callers, but left detached Monitor processes with no scan-persistence path. MonitorStorageScan uses ApiEventClient -> POST /api/v1/events and never writes EventStore.save_scan_results() directly.
- **11. Expected Behaviour:** Trusted local Monitor-initiated storage scans persist to file_scans and file_analyses (populating /api/v1/storage/results and C5 recorded-scan quarantine authorization), while untrusted public event submissions cannot forge scan rows.
- **12. Actual Behaviour:** POST /api/v1/events returns 201 and increments /summary storage_scans, while file_scans/file_analyses stay empty (0 scans/0 files on /storage/results), C5 recorded-scan POST /quarantine returns 403, and Playwright test_e2e_browser.py:465 fails live.
- **13. Root Cause:** _persist_scan_if_completed() is now wired only to _ApiScanEventSink.add inside POST /api/v1/storage/scan; StorageScanService has no direct EventStore or internal trusted scan-persistence channel when running in the monitor daemon.
- **14. Security / Reliability / User Impact:** Automatic USB storage scan results disappear from the Files inspection tab, recorded-scan quarantine fails HTTP 403 after a port is auto-blocked on Windows/Linux monitors, and the CI E2E suite fails.
- **15. Reproduction Steps / Evidence:** Isolated adversarial probe_1_a10_02_monitor_scan: POST /api/v1/events (scan.completed with file_analyses) -> 201; /summary.storage_scans=1; /storage/results returned 0 scans/0 files; POST /quarantine -> 403 Forbidden. Live E2E pytest tests/test_e2e_browser.py -> FAILED at line 465.
- **16. Relevant Tests:** `code/tests/test_forged_scan_event.py; code/tests/test_e2e_browser.py`
- **17. Regression Test Exists:** Yes (test_forged_scan_event.py verifies rejection; test_e2e_browser.py fails on the broken workflow; no test covers Monitor StorageScanService -> DB persistence)
- **18. Previous Issue ID(s):** `A10-02, NEW-07`
- **19. New or Previously Known:** New Regression (introduced in c3f77a3)
- **20. Dependencies / Blockers:** Must preserve A10-02 forged-event fix when adding trusted monitor persistence.
- **21. Recommended Correction:** Have Monitor's StorageScanService persist verified scans directly to EventStore.save_scan_results() (under shared DB locking) or authenticate a dedicated internal/local worker scan-result endpoint restricted from arbitrary event replay; update test_e2e_browser.py to trigger/seed via trusted scan path.
- **22. Acceptance Criteria:** 1. Automatic Monitor scans populate file_scans and file_analyses and support C5 recorded-scan quarantine. 2. Public POST /api/v1/events still cannot forge file_scans/file_analyses. 3. test_e2e_browser.py passes with USB_ANALYZER_E2E_REQUIRE_BROWSER=1.
- **23. Suggested Verification:** Run test_forged_scan_event.py, add integration test simulating detached Monitor StorageScanService scan + post-block C5 quarantine, and re-run test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-8 hours) · Blocks Release: **YES**

### `AUD-DB-001` — QuarantineVault.reconcile() deletes unvalidated sqlite quarantine_path outside vault (A10-12) & delete_record unlinks before commit

- **1. Issue ID:** `AUD-DB-001`
- **2. Title:** QuarantineVault.reconcile() deletes unvalidated sqlite quarantine_path outside vault (A10-12) & delete_record unlinks before commit
- **3. Severity:** P0 - Critical
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Quarantine Vault Lifecycle & DB Restore Reconciliation
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `QuarantineVault._reconcile_restoring, QuarantineVault._reconcile_pending, QuarantineVault.delete_record, restore_database_backup`
- **9. Line Range(s):** `quarantine.py:1108-1154,1229-1311; api/main.py:1766`
- **10. Description:** _reconcile_restoring() and _reconcile_pending() trust quarantine_path and restore_target directly from SQLite without verifying vault containment, _validate_restore_dir, _is_non_local_windows_path, protected dirs, or intermediate reparse points. Triggered automatically after POST /database/restore via reconcile(). Separately, delete_record() unlinks .quar before DB commit without a concurrency lock against restore_file().
- **11. Expected Behaviour:** Reconciliation validates that vault files resolve strictly inside quarantine_dir (no reparse points) and restore targets pass full restore validation before touching any filesystem path; delete_record() serializes against restore_file() and commits or marks deleting cleanly.
- **12. Actual Behaviour:** A SQLite row with status='restoring' pointing quarantine_path at an arbitrary host file caused vault.reconcile() to permanently delete the external file outside quarantine_dir.
- **13. Root Cause:** Path hardening checks added to isolate_file(), restore_file(), and delete_record() were never applied to _reconcile_restoring() and _reconcile_pending().
- **14. Security / Reliability / User Impact:** Restoring a crafted/tampered database backup (or tampered local DB) enables arbitrary file deletion or target probing outside the quarantine vault.
- **15. Reproduction Steps / Evidence:** Isolated probe_4_a10_03_and_a10_12: inserted status='restoring' row with quarantine_path pointing to outside_secret/important_host_file.txt; vault2.reconcile() reported 'resolved' and deleted outside_file (a10_12_outside_file_still_exists_after_reconcile: false).
- **16. Relevant Tests:** `code/tests/test_data_integrity_quarantine.py`
- **17. Regression Test Exists:** No (reconcile tests only use valid in-vault paths)
- **18. Previous Issue ID(s):** `A10-12, ISS-FUNC-01, NEW-02`
- **19. New or Previously Known:** Previously Known (A10-12 explicitly unfixed in HANDOFF_PROMPT)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** In _reconcile_pending/_reconcile_restoring, require quarantine_path to be strictly within resolved quarantine_dir (no symlinks/reparse points), require restore_target to pass _validate_restore_dir (and reject unknown/protected paths into FAILED state), and add per-vault locking or transitional DELETING state in delete_record().
- **22. Acceptance Criteria:** Out-of-vault quarantine_path or unsafe restore_target in pending/restoring records transitions cleanly to failed without touching external files; concurrent delete/restore cannot unlink an actively restoring artifact.
- **23. Suggested Verification:** Add regression tests in test_data_integrity_quarantine.py asserting external files survive reconcile() on tampered restoring/pending rows and concurrent delete/restore isolation.
- **24. Estimated Effort / Blocks Release:** Medium (3-5 hours) · Blocks Release: **YES**

### `AUD-SEC-002` — Forward-slash UNC & loopback admin-share paths bypass restore target validation (A10-01 gap & frontend mismatch)

- **1. Issue ID:** `AUD-SEC-002`
- **2. Title:** Forward-slash UNC & loopback admin-share paths bypass restore target validation (A10-01 gap & frontend mismatch)
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Quarantine Restore Target Validation (Backend + Frontend)
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/quarantine.py; code/frontend/src/components/dialogs/QuarantineConfirmDialog.tsx; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts`
- **8. Relevant Symbol(s):** `_is_non_local_windows_path, QuarantineVault._validate_restore_dir, QuarantineVault._is_protected, validateRestoreTargetDir`
- **9. Line Range(s):** `quarantine.py:150-164,875-902; QuarantineConfirmDialog.tsx:37-49; quarantine-and-backup.test.ts:9`
- **10. Description:** _is_non_local_windows_path() only checks text.startswith('\\\\'), missing forward-slash UNC, loopback admin shares, and namespace spellings (//127.0.0.1/c$/Windows, //localhost/admin$/System32, //?/UNC/127.0.0.1/c$/Windows). Simultaneously, frontend QuarantineConfirmDialog accepts backslash UNC paths (^\\\\[^\\]+\\[^\\]+) conflicting with backend local-drive-only policy.
- **11. Expected Behaviour:** Backend normalizes slashes before checking Windows non-local/UNC/device prefixes and resolves SMB/loopback targets cleanly; frontend validates against the same local-drive-only contract.
- **12. Actual Behaviour:** _is_non_local_windows_path('//127.0.0.1/c$/Windows') returns False and _is_protected() returns False against C:\Windows; frontend client-side validation admits \\server\share and receives raw HTTP 400 from backend.
- **13. Root Cause:** Prefix check operates on raw backslash string without slash normalization; frontend validation regex was not updated when A10-01 changed backend policy to local-drive-only.
- **14. Security / Reliability / User Impact:** API callers using forward-slash loopback admin shares (//127.0.0.1/c$/Windows) can bypass protected-directory blocks and write quarantined malware over network shares/admin shares; UI operators receive raw 400 errors after passing client validation.
- **15. Reproduction Steps / Evidence:** Isolated probe_2 & probe_final: _is_non_local_windows_path('//127.0.0.1/c$/Windows') == False; _is_protected(Path('//127.0.0.1/c$/Windows'), [C:\Windows]) == False. QuarantineConfirmDialog.tsx:40 explicitly matches ^\\\\[^\\]+\\[^\\]+.
- **16. Relevant Tests:** `code/tests/test_restore_target_hardening.py; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts`
- **17. Regression Test Exists:** Partial (backslash paths tested in test_restore_target_hardening.py; forward-slash bypass untested; frontend test locks in wrong UNC permission)
- **18. Previous Issue ID(s):** `A10-01`
- **19. New or Previously Known:** Previously Known (incomplete fix in 0e4c7cb + missed frontend sync)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Reject any target_dir whose leading two characters (after '/' -> '\\' normalization) are '\\', plus any resolved Path.drive starting with '\\'; update QuarantineConfirmDialog.tsx and its test to require local drive paths on Windows and document why UNC paths are disallowed.
- **22. Acceptance Criteria:** All forward/backslash UNC, //?/, //./, //127.0.0.1/c$, //localhost/admin$ inputs raise RestoreTargetError(400, code='target_dir_not_local'); QuarantineConfirmDialog rejects them cleanly before POST.
- **23. Suggested Verification:** Expand test_restore_target_hardening.py with forward-slash UNC/admin-share/UNC-extended vectors and update Vitest quarantine-and-backup.test.ts.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **YES**

### `AUD-DB-002` — Database restore does not verify/surface event hash chain (A10-03), backfills nulled hashes, and lacks audit_log integrity/foreign keys

- **1. Issue ID:** `AUD-DB-002`
- **2. Title:** Database restore does not verify/surface event hash chain (A10-03), backfills nulled hashes, and lacks audit_log integrity/foreign keys
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Database Backup/Restore, Schema Migrations, Retention Purge & Integrity API
- **7. Exact File Path(s):** `code/usb_analyzer/core/database.py; code/usb_analyzer/core/migrations.py; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py`
- **8. Relevant Symbol(s):** `DatabaseBackupManager.restore_backup_detailed, inspect_candidate, _backfill_event_hashes, unexpected_schema_objects, EventStore.purge_older_than, EventsIntegrityResponse`
- **9. Line Range(s):** `database.py:317-396,641-721,1049-1106,1167-1246,1288-1295; migrations.py:162-225; api/main.py:1738-1816; schemas.py:126-131,180-189`
- **10. Description:** 1) restore_backup_detailed() never runs EventStore.verify_chain() on the candidate/staged DB and DatabaseRestoreResponse omits chain_valid (reporting integrity='ok' purely from PRAGMA integrity_check). 2) _backfill_event_hashes() recomputes/overwrites prev_hash/record_hash when any row has record_hash IS NULL during v0->v3 migration, laundering tampered records. 3) purge_older_than() anchors surviving rows without checking if the deleted predecessor was already broken, and EventsIntegrityResponse strips anchored_gaps/errors/first_broken_id. 4) unexpected_schema_objects() only rejects TRIGGER/VIEW (ignoring foreign tables), and audit_log lacks a hash chain / schema lacks FOREIGN KEY constraints.
- **11. Expected Behaviour:** Restore runs verify_chain() on the staged DB and surfaces chain_valid (or refuses/flags tampered chains per explicit policy); migration fails or records tamper if record_hash is partially nulled; purge refuses/flags pre-broken chains.
- **12. Actual Behaviour:** POST /api/v1/database/restore on a tampered SHA-256 chain DB returned HTTP 200 {'status':'ok', 'integrity':'ok'} while subsequent GET /events/integrity immediately returned valid=False.
- **13. Root Cause:** A10-03 follow-up item ('run verify_chain on the staged copy and surface result') was explicitly deferred in HANDOFF_PROMPT §3A.3; backfill and anchor helpers prioritize repair over tamper refusal.
- **14. Security / Reliability / User Impact:** Operators restoring a tampered or corrupted backup are told integrity is 'ok' with zero warning that the audit event log is broken or laundered.
- **15. Reproduction Steps / Evidence:** Isolated probe_4_a10_03_and_a10_12: restored tampered_chain.db -> HTTP 200 status='ok', integrity='ok'; subsequent GET /api/v1/events/integrity -> valid=False, broken_ids=[...].
- **16. Relevant Tests:** `code/tests/test_restore_rejects_foreign_schema_objects.py; code/tests/test_data_integrity_restore.py; code/tests/test_data_integrity_migrations.py`
- **17. Regression Test Exists:** No (only tests schema objects/triggers/views, not event hash chain verification on restore)
- **18. Previous Issue ID(s):** `A10-03, ISS-FUNC-05, NEW-05`
- **19. New or Previously Known:** Previously Known (A10-03 follow-up explicit backlog + deep audit findings)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Run verify_chain() on staged DB in restore_backup_detailed(), refuse broken chains unless an explicit operator override flag is given and include chain_valid/broken_count in RestoreReport & DatabaseRestoreResponse; surface anchored_gaps in EventsIntegrityResponse; verify predecessor integrity in purge_older_than(); block partial NULL record_hash laundering; reject unexpected base/virtual tables in unexpected_schema_objects().
- **22. Acceptance Criteria:** Restoring a tampered-chain backup refuses with 422 (or explicitly returns chain_valid=False with warning banner per chosen policy) and passes regression tests covering tampered details, nulled record_hash, and foreign tables.
- **23. Suggested Verification:** Add tampered-chain and foreign-table restore tests to test_restore_rejects_foreign_schema_objects.py and test_data_integrity_api.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **YES**

### `AUD-SCAN-001` — TAR stream member skipping bypasses deadline/size limits (A10-06 DoS) & trailing corrupt headers classify clean

- **1. Issue ID:** `AUD-SCAN-001`
- **2. Title:** TAR stream member skipping bypasses deadline/size limits (A10-06 DoS) & trailing corrupt headers classify clean
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Container Inspection (TAR/TAR.GZ/TAR.BZ2/TAR.XZ)
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/signatures.py`
- **8. Relevant Symbol(s):** `SignatureEngine._inspect_tar`
- **9. Line Range(s):** `signatures.py:1198-1270`
- **10. Description:** _inspect_tar opens TAR containers with CPython tarfile mode='r|*'. When a member stops early at archive_max_member_bytes or is skipped via continue, the next tf.next() executes CPython _Stream.seek() in 10 KiB chunks with no time.monotonic() Deadline check, no CancelToken check, no member.size pre-check, and no compression-ratio cap. Additionally, GNUTYPE_LONGNAME/PAX headers read declared sizes before tf.next() returns, _proc_gnusparse_10 ValueError is uncaught here, and tarfile r|* with ignore_zeros=False interprets trailing garbage headers after >=1 valid member as EOF returning clean.
- **11. Expected Behaviour:** TAR inspection pre-checks declared member sizes/PAX headers against ScanLimits, enforces Deadline/CancelToken on every read/skip chunk, bounds memory/expansion, and flags trailing corrupt blocks as unable_to_scan.
- **12. Actual Behaviour:** Bounded 64 MiB .tar.gz with 0.05s budget ran 12.179s (~243x budget overrun); valid entry + trailing garbage bytes classified as 'clean' with flags=[] and scan_notes=[].
- **13. Root Cause:** Reliance on CPython tarfile.open(..., mode='r|*') tf.next() seeking instead of deadline-aware bounded skipping and explicit post-header corruption verification.
- **14. Security / Reliability / User Impact:** A small compressed TAR declaring large members pins a storage scanner worker for minutes/hours (DoS); truncated/corrupted TARs with valid first entries falsely report Clean.
- **15. Reproduction Steps / Evidence:** Isolated probe_3_a10_06_tar: huge_skip.tar.gz elapsed=12.179s (budget=0.05s); trailing_corrupt.tar returned classification='clean', flags=[], scan_notes=[].
- **16. Relevant Tests:** `code/tests/test_scanner_archives.py`
- **17. Regression Test Exists:** No (A10-06 explicitly listed as unfinished in HANDOFF_PROMPT §3A.1)
- **18. Previous Issue ID(s):** `A10-06, ISS-DET-01, NEW-12`
- **19. New or Previously Known:** Previously Known (A10-06 unfixed + newly proved trailing-corrupt false clean)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Wrap the underlying stream with a deadline/cancel/budget-checking reader passed into tarfile, pre-validate declared member.size and PAX/longname header sizes before reading/skipping, stop immediately when member size exceeds remaining budget/cap or non-regular types exceed limits, catch ValueError in tar loop, and inspect trailing bytes after tf.next() returns None to detect mid-stream header corruption.
- **22. Acceptance Criteria:** Sparse/compressed 1 TiB declared TAR aborts within ScanLimits.file_time_budget_seconds and classifies partially_scanned/unable_to_scan; trailing corrupt TAR classifies unable_to_scan.
- **23. Suggested Verification:** Add bounded 1 TiB sparse TAR, compressed skip-overrun, and post-valid trailing-garbage TAR tests to test_scanner_archives.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-8 hours) · Blocks Release: **YES**

### `AUD-SCAN-002` — Excluded system directory bypass emits SAFE verdict (System Volume Information) + directory stat & ADS gaps

- **1. Issue ID:** `AUD-SCAN-002`
- **2. Title:** Excluded system directory bypass emits SAFE verdict (System Volume Information) + directory stat & ADS gaps
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Traversal, ScanResult Classification & StorageScanService Verdict Mapping
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/storage_scanner/signatures.py`
- **8. Relevant Symbol(s):** `IGNORED_SYSTEM_DIRS, is_excluded_dir_name, _Scanner._walk, _SAFE_AGGREGATES, StorageScanService._scan, _record_os_error, _enumerate_ntfs_alternate_streams`
- **9. Line Range(s):** `scanner.py:87-96,128-132,593-607,780-813; service.py:44,182-183,237,345-353,479,498-511`
- **10. Description:** 1) Any folder named 'System Volume Information' / '$RECYCLE.BIN' etc. at any depth skips scanning; ScanResult.classification returns 'excluded', yet StorageScanService includes ScanClassification.EXCLUDED in _SAFE_AGGREGATES and emits verdict='SAFE', severity='INFO', action_taken='Verified Clean'. 2) Directory entry stat/reparse OSError at scanner.py:604-607 appends error without 'kind':'directory' or WinError 225 check, leaving ScanResult.classification='clean'. 3) ADS scanning skips directories and ignores WinError 225. 4) StorageScanService maintains process-local _volume_manifests with mismatched key normalization (.casefold vs .resolve) and updates manifest before queued scheduling.
- **11. Expected Behaviour:** Excluded directories on removable media cannot make StorageScanService claim 'Verified Clean'; folder exclusions outside root OS metadata paths are flagged/configurable; entry OSError/WinError 225 never classifies clean; scan manifests stay consistent across API and Monitor.
- **12. Actual Behaviour:** Creating System Volume Information\evil.ps1 on USB produced files_scanned=0, excluded_count=1, scan_classification='excluded', verdict='SAFE', action_taken='Verified Clean'.
- **13. Root Cause:** StorageScanService._SAFE_AGGREGATES treats EXCLUDED as safe without distinguishing root OS metadata or surfacing incomplete coverage; scanner error accounting omits non-file entry stat exceptions.
- **14. Security / Reliability / User Impact:** An attacker can place arbitrary malware inside a folder named 'System Volume Information' on a USB drive and receive a green SAFE / Verified Clean verdict.
- **15. Reproduction Steps / Evidence:** Isolated probe_7_svi_excluded: System Volume Information\evil.ps1 -> files_scanned=0, excluded_count=1, excluded_in_safe_aggregates=True, service_emitted_verdict='SAFE', service_emitted_action_taken='Verified Clean'.
- **16. Relevant Tests:** `code/tests/test_storage_scanner.py; code/tests/test_storage_scan_service.py; code/tests/test_scanner_traversal.py`
- **17. Regression Test Exists:** No (System Volume Information at depth / SAFE verdict untested)
- **18. Previous Issue ID(s):** `NEW-12, ISS-DET-01, ISS-ARCH-01`
- **19. New or Previously Known:** New Finding (expanding NEW-12)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Remove ScanClassification.EXCLUDED from _SAFE_AGGREGATES (emit WARNING/Coverage Incomplete when any files are skipped), scan or restrict exclusion strictly to depth==1 configurable OS folders, classify entry stat OSError as unable_to_scan/WinError 225, and scan directory ADSs.
- **22. Acceptance Criteria:** USB drive containing excluded directories is never emitted as verdict='SAFE'/'Verified Clean'; entry stat/reparse errors prevent clean verdict.
- **23. Suggested Verification:** Add regression tests in test_storage_scan_service.py and test_scanner_traversal.py for nested System Volume Information and entry stat OSError.
- **24. Estimated Effort / Blocks Release:** Small-Medium (3-4 hours) · Blocks Release: **YES**

### `AUD-WIN-001` — UASP SCSI\DISK auto-block/quarantine mismatch, whitelist reconcile orphans, NTFS mount reparse block, and TerminateProcess shutdown

- **1. Issue ID:** `AUD-WIN-001`
- **2. Title:** UASP SCSI\DISK auto-block/quarantine mismatch, whitelist reconcile orphans, NTFS mount reparse block, and TerminateProcess shutdown
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Windows Device Discovery, UASP Identity, Storage Scan/Quarantine, Whitelist Reconcile & Process Shutdown
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/api/main.py; code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/service.py`
- **8. Relevant Symbol(s):** `StorageScanService._scan, _ensure_enforceable_device_id, get_mounted_usb_volumes, _is_reparse_point, PolicyEngine.reconcile_whitelist_entry, _consolidate_usb_entities, _terminate_pid_tree, _verify_device_state`
- **9. Line Range(s):** `storage_scanner/service.py:531-532; api/main.py:384-423,471,1178,1361,1492,1858; scanner.py:922,942-946; engine.py:533-536,1124-1139; windows.py:501-508,982-1003,1166-1255; service.py:585; enforcement.py:298-328`
- **10. Description:** 1) StorageScanService._scan calls block_threat(device_id=SCSI\DISK...) uncanonicalized -> WindowsPnpUtilBlocker rejects with UNAVAILABLE. 2) API /storage/scan saves SCSI\DISK to file_scans while /quarantine overwrites device_id to USB parent -> mismatches _find_recorded_analysis. 3) reconcile_whitelist_entry() stores serial_number=None in _blocked (so serial-bound rules never unblock) and fails unblocking orphaned alternate SCSI\DISK rows when device_id rules match. 4) USBSTOR\ and &MI_xx skip parent canonicalization in _ensure_enforceable_device_id and POST /policy/whitelist; windows.py parent child_device_ids omits SCSI\DISK/USBSTOR\. 5) _is_reparse_point & SYSTEMDRIVE filter reject Windows NTFS folder mounts. 6) service.py:_terminate_pid_tree uses TerminateProcess (skipping clean finally: flush), and enforcement.py _verify_device_state parses English-only status strings.
- **11. Expected Behaviour:** Physical USB parent ID is canonicalized consistently for blocks, scans, quarantine recorded-scan authorization, session allows, and whitelist reconciliation; NTFS volume mount points (IO_REPARSE_TAG_MOUNT_POINT) scan safely; Windows service stop allows graceful monitor teardown.
- **12. Actual Behaviour:** probe_final proved adding serial-bound whitelist rule left both USB parent and SCSI child blocked (reconcile_results=[]), and device_id rule orphaned SCSI\DISK; code confirms SCSI\DISK block_threat failure and NTFS mount-point reparse rejection.
- **13. Root Cause:** Canonicalization in C5 was added narrowly at only three API handlers; block_threat callers omit serial_number in details and persist non-enforceable child IDs into _blocked.
- **14. Security / Reliability / User Impact:** UASP SSDs/flash drives fail automatic malware port blocking, fail post-block C5 quarantine, stay orphaned/blocked after whitelisting, and fail scanning when mounted on NTFS folders; service stop leaves stale 'running' heartbeat.
- **15. Reproduction Steps / Evidence:** probe_final JSON: reconcile_whitelist_serial_only -> reconcile_results=[]; reconcile_whitelist_device_id -> blocked_ids_after=['SCSI\\DISK...']; source inspection of storage_scanner/service.py:531, api/main.py:415,1361,1492, scanner.py:942-946.
- **16. Relevant Tests:** `code/tests/test_uasp_device_identity_api.py; code/tests/test_windows_volume_mapping.py; code/tests/test_windows_enforcement_results.py`
- **17. Regression Test Exists:** Partial (test_uasp_device_identity_api.py seeds PARENT manually into save_scan_results, masking the live SCSI\DISK mismatch)
- **18. Previous Issue ID(s):** `NEW-07, NEW-11, NEW-13a, ISS-FUNC-02, ISS-REL-04`
- **19. New or Previously Known:** Previously Known (partially fixed in c815e37; core scan/reconcile/mount bugs remain)
- **20. Dependencies / Blockers:** Windows hardware required for physical UASP SSD & NTFS mount-point verification.
- **21. Recommended Correction:** Canonicalize UASP/USBSTOR/MI_xx to physical USB parent before StorageScanService._scan, /storage/scan, block_threat(), and whitelist rules; store alternate IDs cleanly without trying pnputil on child SCSI nodes during whitelist reconcile; include serial_number in block_threat details; check IO_REPARSE_TAG_MOUNT_POINT against SetupAPI volume GUIDs for NTFS mounts; add Windows named Event/pipe stop signal before TerminateProcess.
- **22. Acceptance Criteria:** UASP storage scan, auto-block, post-block C5 quarantine, whitelist unblocking, and NTFS folder mounts work end-to-end across mocked & physical hardware checks.
- **23. Suggested Verification:** Expand test_uasp_device_identity_api.py to scan under SCSI\DISK and quarantine under parent/child without manual DB seeding; add test_windows_volume_mapping.py NTFS mount-point test; test reconcile_whitelist_entry with serial-bound rules and alternate IDs.
- **24. Estimated Effort / Blocks Release:** Large (1-2 days) · Blocks Release: **YES**

### `AUD-LINUX-001` — Linux stack completely unverified on real kernel & LinuxEvdevBackend retains 0.5s polling + select() dead-FD termination bug

- **1. Issue ID:** `AUD-LINUX-001`
- **2. Title:** Linux stack completely unverified on real kernel & LinuxEvdevBackend retains 0.5s polling + select() dead-FD termination bug
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `NOT_TESTED_ENVIRONMENT`
- **6. Affected Component:** Linux Device Discovery, Evdev HID Backend, Systemd/Udev Enforcement
- **7. Exact File Path(s):** `code/usb_analyzer/hid_detector/detector.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/policy/enforcement.py`
- **8. Relevant Symbol(s):** `LinuxEvdevBackend._read_loop, LinuxEvdevBackend._scan_new_keyboards, LinuxEvdevBackend.get_status, LinuxUdevProvider.wait_for_change, probe_linux_discovery_capability, _block_matches_device`
- **9. Line Range(s):** `detector.py:576-846; linux.py:731-743,1091-1131,1169-1251`
- **10. Description:** While NEW-04 (_list_devices_pyudev sys_path) and NEW-11 (dm-10 prefix in _block_matches_device & LUKS stacks) were repaired in linux.py, ZERO live Linux kernel execution has occurred anywhere (CI omits --extra linux, dev host has no WSL/Linux). Source inspection also shows LinuxEvdevBackend still polls every 0.5s without pyudev wake pipe, discards hotplug permission_denied counts, sets _status='ERROR' and permanently exits _read_loop when select() raises OSError/ValueError without fd < 0 (e.g. unplugged device or EINTR), leaves _devices/_device_id_cache uncleaned on dead FDs, and lacks thread.is_alive() check in get_status().
- **11. Expected Behaviour:** LinuxEvdevBackend handles unplugged keyboards / EBADF / EINTR without killing monitoring for remaining keyboards, uses event-driven pyudev hotplug, surfaces hotplug permission failures, and all Linux modules are verified on a real Linux kernel.
- **12. Actual Behaviour:** All Linux tests run only with mocked sysfs/SimpleNamespace objects on Windows/Ubuntu CI without --extra linux; source code in detector.py:750-795 contains the select() termination bug and 0.5s polling.
- **13. Root Cause:** Wave 1 Linux remediation modified linux.py discovery/stack logic but did not fix LinuxEvdevBackend._read_loop in detector.py or procure a Linux test environment.
- **14. Security / Reliability / User Impact:** Unplugging a keyboard on Linux can permanently crash BadUSB keystroke monitoring until service restart; Linux deployment, udev rules, udisks2 ACLs, and sysfs port blocking remain unproved in real operation.
- **15. Reproduction Steps / Evidence:** Source inspection of detector.py:757,782-795,839-846; ci.yml:109 lacks '--extra linux'; task-3753 test_linux_* all mocked.
- **16. Relevant Tests:** `code/tests/test_linux_monitor.py; code/tests/test_linux_sysfs_discovery.py; code/tests/test_linux_sysfs_tree.py; code/tests/test_hid_detector.py; code/tests/test_cross_platform_capabilities.py`
- **17. Regression Test Exists:** No real-kernel test; mocked unit test exists for hotplug polling
- **18. Previous Issue ID(s):** `ISS-XPLAT-01, ISS-CRIT-04, NEW-04, NEW-11`
- **19. New or Previously Known:** Previously Known (NEW-04/NEW-11 fixed in source; ISS-CRIT-04 & ISS-XPLAT-01 remain open)
- **20. Dependencies / Blockers:** Requires physical Linux VM/host with kernel sysfs, udev, evdev/uinput, udisks2, and systemd.
- **21. Recommended Correction:** Use select() + wake pipe/pyudev Monitor inside LinuxEvdevBackend, probe individual fds with non-blocking select/fstat to remove dead keyboards cleanly without breaking the loop, clean caches, check thread liveness in get_status(), enable '--extra linux' in Ubuntu CI, and validate in a real Linux VM.
- **22. Acceptance Criteria:** Unplugging one virtual uinput keyboard does not stop evdev monitoring of remaining keyboards; Ubuntu/Fedora VM verifies pyudev, evdev, udev rules, and systemd services end-to-end.
- **23. Suggested Verification:** Add dead-FD recovery unit test in test_hid_detector.py; run full integration test on Linux host with uinput/vhci-hcd/systemd.
- **24. Estimated Effort / Blocks Release:** Medium-Large (1 day code + Linux VM verification) · Blocks Release: **YES**

### `AUD-SEC-003` — Manual block endpoint lacks console HID confirmation gate (A10-04 self-lockout risk)

- **1. Issue ID:** `AUD-SEC-003`
- **2. Title:** Manual block endpoint lacks console HID confirmation gate (A10-04 self-lockout risk)
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Manual Block Endpoint & PolicyEngine
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/policy/engine.py`
- **8. Relevant Symbol(s):** `block_device_manually, DeviceBlockRequest, PolicyEngine.block_threat`
- **9. Line Range(s):** `api/main.py:1055-1167; schemas.py:61-63; engine.py:980-1060`
- **10. Description:** POST /api/v1/devices/block passes operator_action=True into PolicyEngine.block_threat(), which bypasses protect_initial_console_hid (`if protected and not (force or operator_action)`) without requiring an explicit confirmation flag (confirm_console_hid=True) or returning HTTP 409 confirmation-required.
- **11. Expected Behaviour:** Attempting to block an enrolled protected console keyboard/mouse requires explicit opt-in confirmation (confirm_console_hid=True) before invoking pnputil/sysfs disable.
- **12. Actual Behaviour:** POST /api/v1/devices/block against an enrolled console keyboard immediately calls the OS blocker and returns HTTP 200 with only a post-facto warning in summary.
- **13. Root Cause:** confirm_console_hid was deferred in HANDOFF_PROMPT §3A.4.
- **14. Security / Reliability / User Impact:** An accidental operator click or API call disables the active console keyboard/mouse when elevated, locking the user out of the desktop.
- **15. Reproduction Steps / Evidence:** Isolated probe_final: POST /devices/block on enrolled keyboard returned HTTP 200 and invoked DryRun pnputil /disable-device immediately (console_hid_protected=True, post-facto WARNING).
- **16. Relevant Tests:** `code/tests/test_api.py; code/tests/test_hid_lockout_regressions.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-04, ISS-CRIT-01`
- **19. New or Previously Known:** Previously Known (A10-04 unfixed)
- **20. Dependencies / Blockers:** Frontend DeviceInspectionDialog / ThreatAlertDecisionDialog should surface confirmation step when 409/console_hid_protected is returned.
- **21. Recommended Correction:** Add optional confirm_console_hid: bool = False to DeviceBlockRequest; return HTTP 409 (code='console_hid_confirmation_required') when blocking an enrolled console HID without confirm_console_hid=True, and wire an explicit UI confirmation step.
- **22. Acceptance Criteria:** POST /devices/block without confirm_console_hid=True refuses blocking an enrolled console HID with 409 without invoking the OS blocker; with confirm_console_hid=True it proceeds.
- **23. Suggested Verification:** Add API & UI tests asserting 409 guard without confirm_console_hid and 200 with confirm_console_hid=True.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **YES**

### `AUD-HID-001` — Spoof detection bypass via reserved serial prefixes, Windows HID tracker leak, and phantom desktop helper message

- **1. Issue ID:** `AUD-HID-001`
- **2. Title:** Spoof detection bypass via reserved serial prefixes, Windows HID tracker leak, and phantom desktop helper message
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Device Fingerprinting & HID BadUSB Detector
- **7. Exact File Path(s):** `code/usb_analyzer/device_monitor/fingerprint.py; code/usb_analyzer/hid_detector/detector.py`
- **8. Relevant Symbol(s):** `detect_spoofed_identity, is_synthesized_serial, BadUsbDetector.unregister_hid_device, BadUsbDetector._source_key, WindowsRawInputBackend._run_message_loop`
- **9. Line Range(s):** `fingerprint.py:68-78,417-420; detector.py:465,535-541,985-991,1144-1148`
- **10. Description:** 1) detect_spoofed_identity() returns False whenever is_synthesized_serial(serial_number) is True — an attacker device reporting serial 'port:1', 'bus:0', 'synthesized:x', or 'a&b&c' completely bypasses spoofed-identity detection against a serial-bound whitelist. 2) Windows Raw Input events set device_id=None/device_path='HID\...', so unregister_hid_device('USB\...') never evicts Windows _trackers_by_device keys on disconnect. 3) WindowsRawInputBackend._run_message_loop still directs Session-0 admins to a non-existent 'interactive desktop HID helper'. 4) WindowsRawInputBackend WM_INPUT handler has 0% runtime test execution without opt-in hardware flag.
- **11. Expected Behaviour:** Spoof detection relies on provenance serial_is_synthesized rather than raw device serial prefixes; disconnect evicts per-device Windows HID trackers cleanly; Session-0 status explains supported interactive Task Scheduler logon mode accurately.
- **12. Actual Behaviour:** detect_spoofed_identity checks is_synthesized_serial(fingerprint.serial_number); _trackers_by_device keyed by device_path persists past USB disconnect until 256-entry clear; detector.py:540 references nonexistent desktop HID helper.
- **13. Root Cause:** Helper is_synthesized_serial conflates genuine OS-synthesized IDs with literal string values from descriptors; Windows/Monitor keyspaces differ (HID\ device_path vs USB\ device_id).
- **14. Security / Reliability / User Impact:** An attacker BadUSB cloning a trusted VID:PID with serial 'port:0' or 'a&b&c' avoids spoof detection; HID tracker timing state can bleed across replugs; admins receive misleading troubleshooting instructions.
- **15. Reproduction Steps / Evidence:** Source inspection of fingerprint.py:417-420, detector.py:465,535-541,985-991,1144-1148; test coverage on hid_detector/detector.py is 57% (WM_INPUT wndproc untested at 262-573).
- **16. Relevant Tests:** `code/tests/test_fingerprint.py; code/tests/test_hid_detector.py; code/tests/test_hid_lockout_regressions.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-SEC-03, ISS-CRIT-03, ISS-FUT-02, NEW-03`
- **19. New or Previously Known:** Previously Known (ISS-SEC-03 & ISS-CRIT-03 partially fixed; gaps remain)
- **20. Dependencies / Blockers:** Live WM_INPUT test requires interactive desktop + physical or synthetic HID injection.
- **21. Recommended Correction:** Trust serial_is_synthesized provenance flag rather than parsing literal attacker serial prefixes in detect_spoofed_identity; evict matching USB/HID child keys on unregister_hid_device; update Session-0 detail string; add synthetic WM_INPUT/GetRawInputData unit test.
- **22. Acceptance Criteria:** Crafted serials ('port:1', 'a&b&c') trigger spoof detection when matching serial-bound whitelist VID:PID; disconnect evicts matching HID tracker entries; WM_INPUT parsing has automated mocked unit tests.
- **23. Suggested Verification:** Add crafted serial spoof tests in test_fingerprint.py and tracker eviction + WM_INPUT struct tests in test_hid_detector.py.
- **24. Estimated Effort / Blocks Release:** Small-Medium (3-5 hours) · Blocks Release: **YES**

### `AUD-FE-001` — Frontend workflow & contract bugs: refreshAll blocks modals, phantom device_class, unreadable Isolate/alreadyQuarantined, /summary status drop

- **1. Issue ID:** `AUD-FE-001`
- **2. Title:** Frontend workflow & contract bugs: refreshAll blocks modals, phantom device_class, unreadable Isolate/alreadyQuarantined, /summary status drop
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** React Dashboard Workflows, TypeScript State & Backend /summary Contract
- **7. Exact File Path(s):** `code/frontend/src/App.tsx; code/frontend/src/components/dialogs/WhitelistDialog.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/FileForensicDialog.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/utils/status.ts; code/frontend/src/types/api.ts; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/core/contracts.py`
- **8. Relevant Symbol(s):** `handleIsolateFile, handleQuarantineConfirm, WhitelistDialog, FileForensicDialog, InspectionSection, resolveDeviceEnforcement, VolumePresence, SummaryDevice`
- **9. Line Range(s):** `App.tsx:716,729,806,862,887,901,912,973,1002; WhitelistDialog.tsx:55,583-599; FileForensicDialog.tsx:119,129; InspectionSection.tsx:936,962-972,1075; status.ts:175-186; api/main.py:864-878; contracts.py:184`
- **10. Description:** 1) All 9 modal mutation handlers await refreshAll()/refreshCoreData() before onClose(), blocking dialog close for 11 parallel fetches (A11 slowdown). 2) WhitelistDialog/WhitelistPolicyCard/DeviceInspectionDialog still expose and submit dead device_class dropped silently by backend. 3) FileForensicDialog Close/View USB footer buttons bypass error state cleanup, leaving stale isolateError on reopen. 4) InspectionSection allows Isolate on unreadable score=20 files and matches alreadyQuarantined against sentinel '(unreadable)' or shared empty sha256. 5) /api/v1/summary omits enforcement_status, causing status.ts to collapse 'Isolated'/reboot/pending/unavailable into 'unverified'; InspectionSection collapses 'untrusted' into 'SUSPICIOUS'. 6) VolumePresence contract (contracts.py:184) is completely unused.
- **11. Expected Behaviour:** Modals close immediately after verified POST success and refresh asynchronously; dead device_class is removed (or persisted cleanly); dialog error state resets cleanly on every close path; unreadable/non-hex digests cannot trigger/match quarantine; /summary preserves authoritative EnforcementStatus & ScanClassification.
- **12. Actual Behaviour:** Every listed bug is active in HEAD source (note NEW-06 12s reset bug, ToastStack popover top-layer, ModalDialog focus return, WS 4401/1008, and Settings ConfirmActionDialog were fixed).
- **13. Root Cause:** Incomplete wave follow-ups from A7/A11 review.
- **14. Security / Reliability / User Impact:** Operators encounter sluggish modal closes/timeouts, misleading dead form fields, stale error banners, broken Quarantine button state on unreadable/empty files, and degraded enforcement status fidelity on the Overview tab.
- **15. Reproduction Steps / Evidence:** Source inspection across App.tsx, dialogs, status.ts, and api/main.py; Vitest & Playwright E2E failures prevent full frontend gate green.
- **16. Relevant Tests:** `code/tests/test_e2e_browser.py; code/frontend/src/utils/status.test.ts; code/frontend/src/components/dialogs/WhitelistDialog.test.tsx`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A11-01, ISS-FUNC-04, ISS-UI-05, NEW-07, NEW-13`
- **19. New or Previously Known:** Previously Known + Newly identified contract mismatches
- **20. Dependencies / Blockers:** Must also fix AUD-SEC-002 UNC validation in QuarantineConfirmDialog.tsx.
- **21. Recommended Correction:** Close modals upon POST success and fire background refresh; remove dead device_class UI inputs (or add schema/store support); reset FileForensicDialog isolateError on open/close; validate 64-hex digest and !incomplete before enabling Isolate/matching quarantine; expose enforcement_status in SummaryDevice and render 'UNTRUSTED' badge distinctly; either integrate VolumePresence or remove dead contract.
- **22. Acceptance Criteria:** Modals close in <200ms after POST 200/201; no dead form fields remain; Overview/Files badges match contracts.py 1:1.
- **23. Suggested Verification:** Run updated Vitest suite after npm ci, verify typecheck/biome/vite build, and pass test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Medium (1 day) · Blocks Release: **YES**

### `AUD-DEPLOY-001` — Installer/deployment runtime unverified on Windows/Linux, stale <3 schema checks, broken rollback scope, unbracketed ::1, CI omissions

- **1. Issue ID:** `AUD-DEPLOY-001`
- **2. Title:** Installer/deployment runtime unverified on Windows/Linux, stale <3 schema checks, broken rollback scope, unbracketed ::1, CI omissions
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `NOT_TESTED_ENVIRONMENT`
- **6. Affected Component:** Windows/Linux Installers, Scheduled Tasks, Batch Launchers, Config & GitHub Actions CI
- **7. Exact File Path(s):** `deploy/windows/UsbAnalyzerDeploy.psm1; deploy/windows/install_service.ps1; deploy/windows/preinstall.ps1; deploy/windows/post_install.ps1; deploy/linux/install.sh; deploy/linux/usb-analyzer.env.in; start_usb_analyzer.bat; code/usb_analyzer/core/config.py; .github/workflows/ci.yml; code/scripts/run_all_checks.ps1`
- **8. Relevant Symbol(s):** `Test-UAMigration, install_service.ps1, Invoke-Rollback, cmd_check_health, Settings._resolve_paths, ci.yml, run_all_checks.ps1`
- **9. Line Range(s):** `UsbAnalyzerDeploy.psm1:475; install.sh:239-280,338-356,379; install_service.ps1:201; config.py:277,306; start_usb_analyzer.bat:117; ci.yml:5,87,109,188; run_all_checks.ps1:13,31`
- **10. Description:** 1) Windows UsbAnalyzerDeploy.psm1:475 and Linux install.sh:379 still reject schema version < 3 instead of < 4 (SCHEMA_VERSION=4). 2) Windows preinstall/post_install rollback omits usb_analyzer_layout.cmd & Scheduled Task definitions; Linux install.sh overwrites ENV_FILE/INSTALL_CONF before stop/backup/switch and never rolls them back. 3) install_service.ps1:201 & config.py:306 produce invalid unbracketed http://::1:8000 URLs for IPv6 localhost. 4) start_usb_analyzer.bat:117 omits --since (and deploy_helpers.heartbeat_is_fresh lacks PID liveness check); usb_analyzer_layout.cmd & usb-analyzer.env.in omit USB_ANALYZER_SERVICE_MANAGED=true. 5) Real Windows Inno build/install/upgrade/uninstall and Linux install.sh/systemd/udev/udisks2 0700 behavior remain unexecuted. 6) ci.yml omits Python 3.11/3.12, '--extra linux', and wheel-install smoke tests (note wheel currently would fail runtime outside checkout without venv sync check); run_all_checks mutates tracked static/dist/.
- **11. Expected Behaviour:** Installers check SCHEMA_VERSION=4, perform atomic/complete rollback, support [::1] cleanly, set service_managed under service managers, and are tested in clean Windows/Linux environments + expanded CI.
- **12. Actual Behaviour:** Verified statically only (PowerShell AST 0 errors, bash -n 0, LF 0 CRLF); defects above verified in code; real installer execution untested.
- **13. Root Cause:** Schema bumped to v4 after deployment wave without updating preflight guards; no ISCC.exe or Linux VM available during implementation.
- **14. Security / Reliability / User Impact:** Upgrades leaving broken v3 DBs pass preflight, failed upgrades leave orphaned Scheduled Task/env configuration, IPv6 ::1 service checks fail, and real installer regressions remain unknown.
- **15. Reproduction Steps / Evidence:** Source inspection of UsbAnalyzerDeploy.psm1:475, install.sh:379,239-356, install_service.ps1:201, config.py:306, start_usb_analyzer.bat:117, ci.yml.
- **16. Relevant Tests:** `code/tests/test_deploy_static.py; code/tests/test_process_lifecycle.py`
- **17. Regression Test Exists:** Partial (test_deploy_static.py checks syntax & backup helpers only; zero installer execution tests)
- **18. Previous Issue ID(s):** `NEW-08, NEW-08a, NEW-08b, NEW-08c, ISS-DEP-01, ISS-DEP-02, ISS-DEP-03, ISS-XPLAT-02, ISS-XPLAT-03`
- **19. New or Previously Known:** Previously Known (partially refactored in 05583b9; runtime & rollback gaps remain)
- **20. Dependencies / Blockers:** Inno Setup compiler (ISCC.exe), Windows Admin VM, Linux systemd VM.
- **21. Recommended Correction:** Update schema checks to < 4, bracket IPv6 hosts in config.py & install_service.ps1, backup/restore layout/tasks/env files in rollback, set USB_ANALYZER_SERVICE_MANAGED=true in service envs, pass --since in start_usb_analyzer.bat, run Vite --outDir tmp in run_all_checks, expand CI matrix (3.11/3.12, --extra linux, wheel smoke test), and execute full install/upgrade/rollback/uninstall tests on Windows & Linux VMs.
- **22. Acceptance Criteria:** Clean install -> upgrade -> forced rollback -> uninstall passes on Windows 11 VM (Inno Setup) and Ubuntu Linux VM (systemd/udev); CI passes on all supported Python versions with --extra linux.
- **23. Suggested Verification:** Run full VM deployment matrix and extend test_deploy_static.py for schema < 4 and IPv6 bracketing.
- **24. Estimated Effort / Blocks Release:** Large (1-2 days including VM runs) · Blocks Release: **YES**

### `AUD-TEST-001` — Playwright E2E fails live, local frontend node_modules lacks Vitest (tsc exits 2), and 37 weak/vacuous tests remain

- **1. Issue ID:** `AUD-TEST-001`
- **2. Title:** Playwright E2E fails live, local frontend node_modules lacks Vitest (tsc exits 2), and 37 weak/vacuous tests remain
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Automated Test Suite, Local Dev Tooling & QA Coverage
- **7. Exact File Path(s):** `code/tests/test_e2e_browser.py; code/frontend/package.json; code/frontend/node_modules; code/tests/test_hid_detector.py; code/tests/test_storage_scanner.py; code/tests/test_quarantine.py; code/tests/test_cross_platform_capabilities.py; code/tests/test_windows_inventory_status.py; code/tests/test_forged_scan_event.py`
- **8. Relevant Symbol(s):** `test_e2e_browser_full_workflow, test_linux_evdev_backend_hotplug_discovery, test_scan_rejects_reparse_point, test_quarantine_rejects_reparse_point_escape, test_inventory_returns_unusable_status, test_forged_scan_event`
- **9. Line Range(s):** `test_e2e_browser.py:381-465; test_hid_detector.py:380; test_storage_scanner.py:266; test_quarantine.py:185-207; test_cross_platform_capabilities.py:727; test_windows_inventory_status.py:466; test_forged_scan_event.py:47`
- **10. Description:** 1) Live Playwright test_e2e_browser.py:465 FAILS because the test seeds scan.completed via POST /api/v1/events (blocked from persisting file_scans by A10-02). 2) code/frontend/node_modules does not contain vitest, @testing-library/react, or jsdom listed in package.json, causing npx tsc --noEmit (exit 2, 21 errors) and npx vitest run (exit 1) to fail in the workspace. 3) All 5 HANDOFF_PROMPT §3C vacuous/weak tests remain unfixed (tautology assert sys.platform is not None; no-op _ = _os.name; silent return on mklink non-zero exit; 32 pytest.raises without match=/exc inspection across 14 files; operator-precedence bug at test_forged_scan_event.py:47).
- **11. Expected Behaviour:** E2E test triggers/persists authentic scans and passes cleanly with Playwright Chromium; frontend dev dependencies match package-lock.json so tsc and vitest pass; every assertion proves contract behavior with specific exception matching and explicit skips.
- **12. Actual Behaviour:** test_e2e_browser.py failed 1/1 in 32.60s; tsc failed exit 2; vitest failed exit 1; non-E2E pytest passed 627, skipped 7 (81% branch+stmt coverage; detector.py 57%, service.py 68%, windows.py 71%).
- **13. Root Cause:** A10-02 fix omitted updating test_e2e_browser.py; node_modules was not refreshed after Vitest adoption; HANDOFF_PROMPT §3C backlog remained unstarted.
- **14. Security / Reliability / User Impact:** CI E2E is broken at HEAD, local frontend verification is blocked without npm ci, and weak test assertions mask potential regressions.
- **15. Reproduction Steps / Evidence:** Executed pytest tests/test_e2e_browser.py -> FAILED lines 465 (1 failed in 32.60s). Executed npx tsc --noEmit -> exit 2 (21 errors missing vitest/@testing-library). Executed npx vitest run -> Startup Error missing vitest.
- **16. Relevant Tests:** `All 49 code/tests/*.py and 8 code/frontend/src/**/*.test.*`
- **17. Regression Test Exists:** Yes (the tests themselves exist and are defective/failing)
- **18. Previous Issue ID(s):** `A11-01, ISS-MNT-03`
- **19. New or Previously Known:** Previously Known + Live Regression (E2E failure + missing node_modules)
- **20. Dependencies / Blockers:** Requires fix for AUD-SEC-001 / E2E test seeding and approved npm ci in code/frontend.
- **21. Recommended Correction:** Update E2E flow alongside AUD-SEC-001; run npm ci in code/frontend (check dist reproducibility too); replace all 5 cited vacuous assertions, fix test_forged_scan_event.py:47 parentheses, add match=/exc checks on all 32 bare pytest.raises, convert silent conditional branches to explicit pytest.skip, and add targeted tests for uncovered OS/error branches.
- **22. Acceptance Criteria:** ruff, mypy (Windows+Linux), bandit -ll, all non-E2E pytest, test_e2e_browser.py, tsc --noEmit, biome check, vitest run, and vite build all pass with exit 0.
- **23. Suggested Verification:** Re-run full verification gate suite sequentially after fixes.
- **24. Estimated Effort / Blocks Release:** Medium (1 day) · Blocks Release: **YES**

### `AUD-DOC-001` — Overclaiming PDF/report/toast/UI strings (A11) and stale technical documentation across README and docs/

- **1. Issue ID:** `AUD-DOC-001`
- **2. Title:** Overclaiming PDF/report/toast/UI strings (A11) and stale technical documentation across README and docs/
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Incident PDF, CSV/Report Helpers, Frontend Copy & Project Documentation
- **7. Exact File Path(s):** `code/usb_analyzer/reports/common.py; code/usb_analyzer/reports/incident_pdf.py; code/frontend/src/App.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/dialogs/ThreatAlertDecisionDialog.tsx; code/frontend/src/components/dialogs/MitreMatrixDialog.tsx; README.md; docs/ARCHITECTURE.md; docs/CAPABILITY_MATRIX.md; docs/DEPLOYMENT.md; docs/SECURITY_THREAT_MODEL.md; docs/TROUBLESHOOTING.md; code/.env.example`
- **8. Relevant Symbol(s):** `classify_event_verdict, _summarize_single_device, csv_safe_cell, generate_incident_pdf, export_incident_report_pdf, pushToast, MitreMatrixDialog`
- **9. Line Range(s):** `reports/common.py:188-197,245,272,315,535-559; incident_pdf.py:809,1119-1128; api/main.py:1955-1962; App.tsx:260-266,1379; InspectionSection.tsx:152; MitreMatrixDialog.tsx:17-24,90; README.md:11,30,64-113; CAPABILITY_MATRIX.md:31,33; ARCHITECTURE.md:142`
- **10. Description:** 1) reports/common.py still emits 'Isolated & Blocked' when blocked is missing, 'Contained / Review', and 'Standard peripheral verified', and omits ';' neutralization in csv_safe_cell; incident_pdf.py:809 still labels blocked KPI 'Ports isolated' while mixing DB-wide store.count() with 500-event window KPIs. 2) UI still displays 'Real-Time Threat Decision' (App.tsx:1379/ThreatAlertDecisionDialog.tsx:109), 'Verified and authorized peripherals' (InspectionSection.tsx:152), pushToast 'Verified Safe'/'Threat Intercepted' on error/deletion toasts, and MITRE 'Partial' inflation + unconditional YARA-X rule counts. 3) Docs claim SameSite=Lax (code Strict), SQLite v3 / 8 tables (code v4 / 9 tables), 21 YARA rules / 36 KiB / 5 MiB tail (code 23 rules / 40 KiB / 1 GiB sliding window), cross-drive restore vs local target_dir, WS 1008 refresh vs 4401, 'Linux Pre-Driver', deleted static .service filenames, missing README bare-URL ticket note, and README .venv/code\.venv drift.
- **11. Expected Behaviour:** Reports, PDFs, toasts, and dialogs derive status strings strictly from contracts.py (never overclaiming port isolation or verification); PDF window KPIs state their 500-event scope; docs match HEAD implementation accurately.
- **12. Actual Behaviour:** Verified overclaiming strings and stale claims in every cited file.
- **13. Root Cause:** A11 documentation/UI wording items (§3B.2-4 of HANDOFF_PROMPT) were explicitly deferred.
- **14. Security / Reliability / User Impact:** Auditors, operators, and installers are given inaccurate security claims (e.g., claiming port isolation when dry-run/elevated-required, SameSite=Lax, pre-driver Linux blocking, or obsolete systemd filenames).
- **15. Reproduction Steps / Evidence:** Direct line-by-line source comparison against contracts.py, security.py, migrations.py, signatures.py, and deploy/linux/.
- **16. Relevant Tests:** `code/tests/test_reports.py; code/tests/test_report_and_contract_integrity.py`
- **17. Regression Test Exists:** Partial (test_report_and_contract_integrity.py only covers _summarize_single_device, missing classify_event_verdict and incident_pdf.py:809)
- **18. Previous Issue ID(s):** `A11-03..A11-12, ISS-DOC-01, NEW-13c`
- **19. New or Previously Known:** Previously Known (A11 open backlog)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Wire classify_event_verdict and incident_pdf.py to _BLOCK_ACTION_BY_STATUS / summary.ports_isolated vs threat counts and fix PDF 500-event KPI clarity; neutralize ';' in csv_safe_cell; fix UI toast titles, filter subtitles, dialog titles, and MITRE counts; sync README.md and all 5 docs/*.md files plus .env.example to HEAD truth.
- **22. Acceptance Criteria:** Zero overclaiming 'Blocked'/'Verified' fallback strings remain; PDF KPI matches window totals with explicit DB total annotation; all docs match HEAD schema/auth/YARA/deploy facts.
- **23. Suggested Verification:** Add classify_event_verdict and PDF label regression tests to test_report_and_contract_integrity.py and re-audit docs against code constants.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **No**

### `AUD-SEC-004` — WebSocket cookie auth lacks CSRF/cross-port isolation (A10-08) and browser sessions cannot be revoked/logged out (A10-09)

- **1. Issue ID:** `AUD-SEC-004`
- **2. Title:** WebSocket cookie auth lacks CSRF/cross-port isolation (A10-08) and browser sessions cannot be revoked/logged out (A10-09)
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** WebSocket & Session Management
- **7. Exact File Path(s):** `code/usb_analyzer/api/security.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `authenticate_websocket_connection, issue_session, renew_session, verify_session_cookie_and_csrf`
- **9. Line Range(s):** `security.py:430-533,660-711; api/main.py:741-803,889-908`
- **10. Description:** 1) A10-08: When SESSION_COOKIE_NAME is present on WebSocket upgrade, authenticate_websocket_connection verifies the cookie alone with no CSRF token check on upgrade/first frame; since cookies on loopback are host-scoped (Path=/), another local port can inherit the cookie and non-browser clients can spoof loopback Origin. 2) A10-09: No /auth/logout endpoint or server-side session revocation list exists, and renew_session() does not invalidate the superseded session token before its expiry.
- **11. Expected Behaviour:** WebSocket session auth binds a short-lived single-use WS ticket or first-frame CSRF token alongside Origin/Host validation; operators can log out / revoke active sessions and renewal invalidates superseded tokens.
- **12. Actual Behaviour:** probe_6 reproduced WS telemetry streaming ({'type':'connected'}) with session cookie alone and no CSRF token; grep confirmed zero logout routes.
- **13. Root Cause:** Stateless HMAC cookie design lacks a revocation/session-generation table and WS handshake CSRF check (left in HANDOFF_PROMPT §3A.5).
- **14. Security / Reliability / User Impact:** Multi-tenant or multi-service loopback hosts share WS telemetry cookie exposure; compromised cookies stay valid up to 1-12h unless .api_token on disk is rotated.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: ws_cookie_without_csrf_type='connected'; security.py inspection confirms no revocation set or logout handler.
- **16. Relevant Tests:** `code/tests/test_api_security.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-08, A10-09, ISS-SEC-04`
- **19. New or Previously Known:** Previously Known (A10-08 & A10-09 open backlog)
- **20. Dependencies / Blockers:** Requires coordinated frontend WS auth handshake + Logout action if implemented.
- **21. Recommended Correction:** Require first-frame CSRF/ephemeral WS ticket from authenticated REST session before streaming telemetry; add in-memory bounded revoked/active session ID store and POST /api/v1/auth/logout endpoint.
- **22. Acceptance Criteria:** WS without valid CSRF/WS-ticket closes 4401; POST /auth/logout and renew_session immediately invalidate prior cookie IDs.
- **23. Suggested Verification:** Add WS CSRF rejection and session revocation/logout tests in test_api_security.py and test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Small-Medium (4 hours) · Blocks Release: **No**

### `AUD-DB-003` — Backup filenames allow Windows reserved names, colons/ADS, trailing dots (A10-07); list_database_backups WAL & reparse mismatch

- **1. Issue ID:** `AUD-DB-003`
- **2. Title:** Backup filenames allow Windows reserved names, colons/ADS, trailing dots (A10-07); list_database_backups WAL & reparse mismatch
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Database Backup Filename Validation & Listing
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/core/database.py`
- **8. Relevant Symbol(s):** `_resolve_safe_backup_path, list_database_backups, DatabaseBackupManager.create_backup`
- **9. Line Range(s):** `api/main.py:434-463,1650-1676; database.py:1008,1109-1159`
- **10. Description:** 1) A10-07: _resolve_safe_backup_path accepts Windows reserved device names (NUL, CON.db, COM1.db), alternate data streams (good.db:hid), trailing dots (backup..db), and control chars. 2) list_database_backups uses path.is_symlink() rather than _is_reparse_point() and _readonly_uri uses immutable=1, so backups with uncheckpointed -wal sidecars list as integrity='ok' yet fail HTTP 422 on restore; create_backup does not run unexpected_schema_objects().
- **11. Expected Behaviour:** Backup filenames allow only safe [A-Za-z0-9._-] characters without reserved Windows device stems, leading/trailing dots/spaces, or colons; backup listing reflects exact restore usability and skips NTFS junctions.
- **12. Actual Behaviour:** probe_5_a10_07_backup_names accepted all 7 hostile names ('NUL'->'NUL.db', 'CON.db', 'COM1.db', 'good.db:hid'->'good.db:hid.db', 'backup.'->'backup..db').
- **13. Root Cause:** Validation checks only '/', '\\', '..', and Path.name equality; A10-07 remained unstarted in HANDOFF_PROMPT §3A.2.
- **14. Security / Reliability / User Impact:** Malicious/accidental filenames can create hidden NTFS alternate data streams, trigger Win32 reserved device behavior, or produce confusing restore 422 errors after listing 'ok'.
- **15. Reproduction Steps / Evidence:** probe_5_a10_07_backup_names verified all 7 invalid names passed _resolve_safe_backup_path without HTTPException.
- **16. Relevant Tests:** `code/tests/test_database.py; code/tests/test_data_integrity_api.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-07`
- **19. New or Previously Known:** Previously Known (A10-07 explicitly unfixed)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Restrict backup filenames to ^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$ with no '..' and reject Windows reserved stems (CON/PRN/AUX/NUL/COM1-9/LPT1-9); detect uncheckpointed -wal and NTFS junctions in list_database_backups().
- **22. Acceptance Criteria:** POST /database/backup and /database/restore return HTTP 400 for NUL, CON.db, COM1, good.db:hid, backup., leading/trailing spaces, creating zero files.
- **23. Suggested Verification:** Add parameterized invalid-backup-name tests in test_data_integrity_api.py.
- **24. Estimated Effort / Blocks Release:** Small (1-2 hours) · Blocks Release: **No**

### `AUD-SCAN-003` — Windows Defender CLI discovery prefers untrusted PATH via shutil.which (A10-11) & AV errors omit classification impact

- **1. Issue ID:** `AUD-SCAN-003`
- **2. Title:** Windows Defender CLI discovery prefers untrusted PATH via shutil.which (A10-11) & AV errors omit classification impact
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Opt-In Host AV Probe
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/analyzer.py; code/usb_analyzer/storage_scanner/scanner.py`
- **8. Relevant Symbol(s):** `_find_windows_defender_cli, run_host_antivirus_scan, _Scanner._analyze`
- **9. Line Range(s):** `analyzer.py:862-936; scanner.py:841-874`
- **10. Description:** _find_windows_defender_cli calls shutil.which('MpCmdRun.exe') BEFORE checking canonical %ProgramFiles%\Windows Defender\MpCmdRun.exe and %ProgramData%\Microsoft\Windows Defender\Platform paths (A10-11). Additionally, Host AV timeouts/errors (only run when opt-in USB_ANALYZER_HOST_AV_SCAN_ENABLED=true) only append scan_notes without marking coverage incomplete or testing enabled-mode integration.
- **11. Expected Behaviour:** Trusted system directories (%ProgramFiles%, %ProgramData%\Microsoft\Windows Defender\Platform latest) are resolved strictly before (or instead of) PATH lookups; clamscan/MpCmdRun invocations are unit-tested.
- **12. Actual Behaviour:** shutil.which('MpCmdRun.exe') is evaluated first at analyzer.py:914; if a writable PATH entry contains MpCmdRun.exe, USB Analyzer executes it when opt-in host AV scan is enabled.
- **13. Root Cause:** Resolution order prioritizes PATH lookup over fixed OS installation paths.
- **14. Security / Reliability / User Impact:** Local PATH planting vulnerability when optional Host AV scanning is enabled; zero test coverage on actual enabled host_av_scan_enabled=True path.
- **15. Reproduction Steps / Evidence:** Source inspection of analyzer.py:913-918; coverage report shows analyzer.py:869-903 is 0% covered.
- **16. Relevant Tests:** `code/tests/test_storage_scanner.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-11, ISS-FUT-01`
- **19. New or Previously Known:** Previously Known (A10-11 backlog; clamscan '--' fixed)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Remove/demote shutil.which('MpCmdRun.exe') behind canonical %ProgramFiles% / %ProgramData% platform checks (and similarly resolve clamscan from trusted locations if desired), and add mocked unit tests for host_av_scan_enabled=True.
- **22. Acceptance Criteria:** Defender resolution picks ProgramFiles/ProgramData over PATH-planted MpCmdRun.exe; unit tests cover MpCmdRun, clamscan '--', timeout, and threat exit code.
- **23. Suggested Verification:** Add host AV binary preference & mocked subprocess tests in test_storage_scanner.py.
- **24. Estimated Effort / Blocks Release:** Small (2 hours) · Blocks Release: **No**

### `AUD-SEC-005` — Legacy USB_ANALYZER_ALLOW_TESTSERVER=1 backdoor & __module__ test-awareness checks remain active (A10-10)

- **1. Issue ID:** `AUD-SEC-005`
- **2. Title:** Legacy USB_ANALYZER_ALLOW_TESTSERVER=1 backdoor & __module__ test-awareness checks remain active (A10-10)
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Host Middleware, Enforcement Status Probe & Mounted Volume Helper
- **7. Exact File Path(s):** `code/usb_analyzer/api/security.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `_is_testserver_allowed, _probe_cfgmgr32_status, _resolve_mounted_volumes, _HOST_HEADER_RE`
- **9. Line Range(s):** `security.py:72-74,151-168; enforcement.py:83; api/main.py:429`
- **10. Description:** 1) _is_testserver_allowed() still accepts legacy env var USB_ANALYZER_ALLOW_TESTSERVER=1 even when Settings.allow_testserver_origin=False (reproduced HTTP 200 with Host: testserver). 2) _probe_cfgmgr32_status() and _resolve_mounted_volumes() still branch behavior via __module__ inspection. 3) allow_dev_origins widens Host header ports to 5173/4173, and _HOST_HEADER_RE accepts zero-padded ports (08000).
- **11. Expected Behaviour:** Origin/Host allowances depend exclusively on typed Settings fields (no legacy raw os.environ backdoor), internal helpers avoid __module__ test magic, and dev origin ports do not widen Host validation.
- **12. Actual Behaviour:** probe_6 verified setting USB_ANALYZER_ALLOW_TESTSERVER=1 bypasses allow_testserver_origin=False; code contains __module__ checks at enforcement.py:83 & api/main.py:429.
- **13. Root Cause:** Backward-compatibility shim for USB_ANALYZER_ALLOW_TESTSERVER and monkeypatch helpers left after C2.
- **14. Security / Reliability / User Impact:** Unexpected environment inheritance bypasses Host validation; __module__ magic creates fragile coupling between production logic and mock paths.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: a10_10_legacy_env_testserver_status=200 when allow_testserver_origin=False.
- **16. Relevant Tests:** `code/tests/test_api.py; code/tests/test_api_security.py; code/tests/test_process_lifecycle.py`
- **17. Regression Test Exists:** No (test_process_lifecycle.py:453 only checks core/ service.py, missing api/security.py)
- **18. Previous Issue ID(s):** `A10-10`
- **19. New or Previously Known:** Previously Known (A10-10 partial fix)
- **20. Dependencies / Blockers:** Verify no test depends on legacy USB_ANALYZER_ALLOW_TESTSERVER before removing.
- **21. Recommended Correction:** Remove os.environ.get('USB_ANALYZER_ALLOW_TESTSERVER') from security.py:160, replace __module__ checks with explicit DI/args, and keep dev ports out of Host allowlist when API listens on api_port.
- **22. Acceptance Criteria:** Setting USB_ANALYZER_ALLOW_TESTSERVER=1 no longer disables Host validation when allow_testserver_origin=False; zero raw os.environ backdoors remain in security.py.
- **23. Suggested Verification:** Update test_api_security.py to assert USB_ANALYZER_ALLOW_TESTSERVER=1 alone yields HTTP 421.
- **24. Estimated Effort / Blocks Release:** Small (1-2 hours) · Blocks Release: **No**

### `AUD-SEC-006` — GET /capabilities writes directories/spool DB on disk, ACL Edge Fallbacks, & Global Notifier Singleton

- **1. Issue ID:** `AUD-SEC-006`
- **2. Title:** GET /capabilities writes directories/spool DB on disk, ACL Edge Fallbacks, & Global Notifier Singleton
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Capabilities Probe, Token ACLs & Notification Settings
- **7. Exact File Path(s):** `code/usb_analyzer/core/capabilities.py; code/usb_analyzer/core/config.py; code/usb_analyzer/service.py; code/usb_analyzer/core/windows_notifier.py`
- **8. Relevant Symbol(s):** `_probe_quarantine, _probe_event_queue_health, restrict_path_permissions, ensure_api_token, ensure_private_data_dir, send_desktop_notification`
- **9. Line Range(s):** `capabilities.py:959,1095; config.py:277,389-390; service.py:77,146-149; windows_notifier.py:51`
- **10. Description:** 1) GET /api/v1/capabilities violates read-only GET invariant by creating quarantine_dir (`mkdir`) and opening event_spool.db read-write (`OfflineEventSpool` DDL) when missing. 2) restrict_path_permissions returns silently if win32security ImportError occurs and icacls.exe is absent; ensure_private_data_dir suppresses PermissionError/OSError on data_dir; os.link loser returns existing token without verifying/tightening target ACLs. 3) windows_notifier reads global get_settings().disable_notifications singleton rather than per-app runtime settings; config.py only runs expanduser() when path.is_absolute() (missing '~/...').
- **11. Expected Behaviour:** GET /capabilities probes filesystem/spool paths read-only without creating missing directories or databases; ACL helper fails closed if neither win32security nor icacls is available; notifier respects runtime settings.
- **12. Actual Behaviour:** probe_6 verified caps_get_created_quarantine_dir=True on first GET /capabilities call.
- **13. Root Cause:** _probe_quarantine reuses directory initialization helper instead of checking parent writability read-only; capabilities.py instantiates OfflineEventSpool to count pending rows.
- **14. Security / Reliability / User Impact:** Unexpected filesystem mutations during GET health/capability probes and edge-case silent ACL degradation.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: caps_get_created_quarantine_dir=True; source inspection of capabilities.py:959,1095, config.py:389-390, windows_notifier.py:51.
- **16. Relevant Tests:** `code/tests/test_capabilities_truth.py; code/tests/test_windows_notifier.py; code/tests/test_api_security.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-SEC-02, NEW-13b`
- **19. New or Previously Known:** New / Residual refinement
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Make _probe_quarantine and _probe_event_queue_health strictly read-only (`?mode=ro` if spool exists, `os.access` on existing/parent dir otherwise); fail closed if ACL backend missing on Windows; pass disable_notifications into notifier.
- **22. Acceptance Criteria:** GET /capabilities creates zero files or directories in a clean data_dir; tilde paths expand consistently.
- **23. Suggested Verification:** Add assertion in test_capabilities_truth.py that collect_system_capabilities leaves missing dirs/spool untouched.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **No**

### `AUD-PERF-001` — A11 /summary & /capabilities slowdown, unpooled SQLite probes, event-loop sync I/O, and static/dist CRLF gitattributes drift

- **1. Issue ID:** `AUD-PERF-001`
- **2. Title:** A11 /summary & /capabilities slowdown, unpooled SQLite probes, event-loop sync I/O, and static/dist CRLF gitattributes drift
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `PARTIAL`
- **6. Affected Component:** API Performance, Asyncio Event Loop Hygiene, Git Packaging
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/core/capabilities.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/api/security.py; .gitattributes`
- **8. Relevant Symbol(s):** `_sync_policy_mode, _assess_monitor_liveness, _content_security_policy, isolate_file_to_quarantine, authenticate_websocket_connection, create_database_backup, restore_database_backup, lifespan, get_system_summary`
- **9. Line Range(s):** `api/main.py:322-335,565-615,633-658,829-885,890-908,1484-1495,1683-1755; capabilities.py:177-208,1054,1095; .gitattributes`
- **10. Description:** 1) /summary & /capabilities execute _sync_policy_mode -> refresh_shared_state opening extra unpooled SQLite connections; /capabilities double-parses service_pids.json, runs 3-4 psutil calls (incl. cmdline()), opens heartbeat DB + spool DB, and runs PRAGMA integrity_check; /summary loads up to 10,000 events + 10,000 quarantine rows into Python; frontend fires 11 parallel requests incl. verifyEventsIntegrity() on every refresh. 2) Sync file/DB calls remain inside async def handlers (_content_security_policy dist_index_path.stat() on every HTTP request, _sync_policy_mode on /quarantine, authenticate_websocket_connection, backup/restore path checks, lifespan purge_older_than). 3) .gitattributes converts static/dist HTML/JS/CSS to CRLF on Windows checkout, causing size/hash mismatch vs fresh Vite build.
- **11. Expected Behaviour:** /summary & /capabilities avoid redundant SQLite/psutil/10k-row scans; async routes offload blocking I/O and cache static CSP; tracked built dist assets preserve LF binary fidelity.
- **12. Actual Behaviour:** probe_6 measured /capabilities=44.07ms & /summary=16.41ms even on a 0-event DB; vite build comparison found CRLF vs LF diff on index.html (31B), JS (33B), CSS (1B).
- **13. Root Cause:** Additive Wave 1-2 features added per-request SQLite/process checks on hot polling paths without caching or SQL aggregation; .gitattributes did not mark dist/** eol=lf.
- **14. Security / Reliability / User Impact:** Under 1,250+ events and 11-request polls, UI refresh latencies compound into seconds (blocking A11 modal closes); Windows checkouts alter dist asset hashes.
- **15. Reproduction Steps / Evidence:** Source inspection + probe_6 timing + offline Vite build LF_NORMALIZED_MATCH=True vs raw SHA-256 diff.
- **16. Relevant Tests:** `code/tests/test_benchmarks.py; code/tests/test_e2e_browser.py`
- **17. Regression Test Exists:** No (no API latency regression or event-loop blocking test)
- **18. Previous Issue ID(s):** `A11-02, ISS-ARCH-02`
- **19. New or Previously Known:** Previously Known (A11-02 + residual ARCH-02 + new dist CRLF finding)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Aggregate summary recent telemetry/device states with SQL queries instead of fetching 10,000 records, debounce verifyEventsIntegrity() and PRAGMA integrity_check, read service_pids.json once in _assess_monitor_liveness, cache _content_security_policy() across requests unless file mtime changes cleanly off loop (or once at startup), offload sync calls in WS/quarantine/backup/lifespan, and add eol=lf rule for code/usb_analyzer/api/static/dist/** in .gitattributes.
- **22. Acceptance Criteria:** Zero sync DB/disk calls on asyncio event loop in hot routes; /summary with 10k rows responds <50ms; Windows checkout dist matches vite build byte-for-byte.
- **23. Suggested Verification:** Add asyncio loop-blocking guard & 10k-event /summary benchmark test in test_benchmarks.py; verify git checkout LF stability.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **No**

### `AUD-FE-002` — Frontend WCAG 3:1 dark/light UI contrast failures, WCAG 2.5.3 Label-in-Name mismatches, mobile inert gap & reduced-motion Chart animation

- **1. Issue ID:** `AUD-FE-002`
- **2. Title:** Frontend WCAG 3:1 dark/light UI contrast failures, WCAG 2.5.3 Label-in-Name mismatches, mobile inert gap & reduced-motion Chart animation
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Frontend CSS Contrast Tokens & Accessibility / UX Edge Cases
- **7. Exact File Path(s):** `code/frontend/src/styles/console.css; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/ActivityTimelineCard.tsx; code/frontend/src/components/OverviewSection.tsx; code/frontend/src/App.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/SettingsDialog.tsx`
- **8. Relevant Symbol(s):** `console.css checkbox/input/metric-bar tokens, CustomMenu ariaLabel, ActivityTimelineCard, #app-main-wrap, OverviewSection ShieldCheck, ScrollRegion`
- **9. Line Range(s):** `console.css:81-82,777,1038,2323-2351,2771,2853-2880; InspectionSection.tsx:456-470; WhitelistPolicyCard.tsx:51-70,84; App.tsx:519,611-617,1002,1030,1113; ActivityTimelineCard.tsx:65-118; OverviewSection.tsx:424-430,626; DeviceInspectionDialog.tsx:511`
- **10. Description:** 1) CSS contrast <3:1 for non-text UI components: dark checkbox fill/focus outline 2.07:1, unchecked border 2.01-2.28:1, form input borders 2.28-2.62:1, search border 1.23-1.27:1, dark metric bars 1.77-2.24:1, empty donut 2.21:1. 2) CustomMenu ariaLabel violates WCAG 2.5.3 Label-in-Name on Verdict and Policy menus. 3) #app-main-wrap lacks inert when mobile sidebar is open; WhitelistPolicyCard table and DeviceInspectionDialog <pre> lack tabIndex=0; ActivityTimelineCard Chart.js omits prefers-reduced-motion; InspectionSection/ActivityTimeline gliders lack ResizeObserver. 4) OverviewSection renders ShieldCheck icon on API Unreachable/Awaiting Data and keeps stale cached cap.sub when offline; App.tsx lacks pagination reset on purge and abort on analytics range change.
- **11. Expected Behaviour:** UI borders/controls/bars achieve >=3:1 contrast; CustomMenu accessible names start with visible labels; mobile overlay traps focus via inert; Chart.js honors prefers-reduced-motion; offline Overview shows honest icons/clear stale text.
- **12. Actual Behaviour:** Contrast calculations & component source inspection confirmed all listed defects.
- **13. Root Cause:** CSS theme polish and a11y fixes in Wave 1 focused on text contrast and 5 modal wrappers, missing secondary component contrast ratios and menus.
- **14. Security / Reliability / User Impact:** Reduced visibility in Dark Mode / low-vision accessibility barriers, voice-control Label-in-Name failures on CustomMenus, focus escape behind mobile drawer.
- **15. Reproduction Steps / Evidence:** Source inspection + WCAG relative luminance contrast calculations on console.css tokens.
- **16. Relevant Tests:** `code/tests/test_e2e_browser.py; code/frontend/src/App.test.tsx`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-OPT-01, ISS-UI-02, ISS-UI-05, NEW-13c`
- **19. New or Previously Known:** Previously Known (remaining sub-items from ISS-OPT-01 & NEW-13c)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Adjust dark/light border and metric bar color tokens to >=3:1; align CustomMenu aria-labels with visible prefixes; bind inert on #app-main-wrap when mobileOpen; disable Chart.js animation when prefers-reduced-motion matches; fix offline Overview icon & subtext.
- **22. Acceptance Criteria:** Automated WCAG contrast assertions and Vitest/Playwright checks verify >=3:1 UI component contrast, Label-in-Name match, mobile inert focus containment, and reduced-motion charts.
- **23. Suggested Verification:** Verify CSS contrast via Playwright computed styles and add Vitest a11y assertions.
- **24. Estimated Effort / Blocks Release:** Small-Medium (4 hours) · Blocks Release: **No**

### `AUD-DOC-002` — Audit execution side-effect: read-only audit subagent invoked create_app() without env override, migrating local host DB v3 -> v4

- **1. Issue ID:** `AUD-DOC-002`
- **2. Title:** Audit execution side-effect: read-only audit subagent invoked create_app() without env override, migrating local host DB v3 -> v4
- **3. Severity:** P4 - Informational
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_PASS`
- **6. Affected Component:** Local Host State / Audit Process Observation
- **7. Exact File Path(s):** `data/usb_analyzer.db; code/.env`
- **8. Relevant Symbol(s):** `ApiRuntime, create_app, EventStore.__init__, migrate_database`
- **9. Line Range(s):** `code/usb_analyzer/api/main.py:560-561; code/.env:2`
- **10. Description:** During initial repository audit exploration at 2026-12-07T17:41:57Z, subagent dd3efbf1 executed create_app() without explicit Settings/env isolation to enumerate FastAPI routes. Because code/.env sets USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db, create_app() opened the local host database and ran idempotent schema migration v3 -> v4 (creating empty event_chain_anchors table; existing 67 events, 21 audit_log, 2 whitelist, 1 scan rows preserved). Two subsequent guarded pytest runs (task-3889 & task-3895) confirmed zero test suite isolation leaks.
- **11. Expected Behaviour:** Read-only audit inspections should inspect FastAPI routes statically or pass Settings pointing to a scratch directory, leaving host data/usb_analyzer.db untouched.
- **12. Actual Behaviour:** Host data/usb_analyzer.db mtime updated to 2026-12-07T17:41:57.636Z and user_version migrated 3 -> 4; git tracked working tree remains clean and all row counts/data preserved.
- **13. Root Cause:** Running api_main.create_app() in a direct ad-hoc Python command picks up code/.env unless overridden.
- **14. Security / Reliability / User Impact:** Low/Informational on local workspace only (schema upgrade is backward-compatible v3->v4 and confirmed zero data loss; incidentally demonstrated live v3->v4 migration integrity on real host telemetry).
- **15. Reproduction Steps / Evidence:** Step 1 read-only check showed user_version=3 (2026-12-05); transcript check proved dd3efbf1 ran create_app() at 17:41:38Z matching mtime 17:41:57.636Z; guarded pytest runs task-3889 & task-3895 confirmed zero test suite DB leaks.
- **16. Relevant Tests:** `code/tests/conftest.py`
- **17. Regression Test Exists:** Yes (conftest.py & test_e2e_browser.py protect pytest runs cleanly)
- **18. Previous Issue ID(s):** `N/A`
- **19. New or Previously Known:** New Audit Observation
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Include a safety backup note if the operator needs a v3 copy (no code bug; create_app() worked as designed when invoked against code/.env).
- **22. Acceptance Criteria:** Documented transparently in 02_REPOSITORY_STATE_AND_METHOD.md and 19_AGENT_HANDOFFS_AND_TOOL_LOG.md.
- **23. Suggested Verification:** Verified zero test suite DB writes via sqlite3.connect hook in task-3889 and task-3895.
- **24. Estimated Effort / Blocks Release:** None (documentation note) · Blocks Release: **No**

---

## 3. Historical `ISS-*` Reconciliation (`49 / 49` Accounted)

| ID | Orig. Severity | Claim (`REMEDIATION_TRACEABILITY.md`) | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ISS-CRIT-01` | Critical | Fixed & Verified | `PARTIAL` | `AUD-SEC-003`, `AUD-HID-001` | Default balanced + startup console baseline enrollment resolved startup lockout; balanced includes HID category; however POST /devices/block still lacks confirm_console_hid (A10-04) and tracker cache/spoof gaps remain. |
| `ISS-CRIT-02` | Critical | Fixed & Verified | `VERIFIED_PASS` | — | expected_serials set across shared (VID, PID) entries verified passing in test_fingerprint.py and test_device_monitor.py. |
| `ISS-CRIT-03` | Critical | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | x64 ctypes signatures added and loop starts/stops cleanly, but wndproc/WM_INPUT path (57% module coverage) remains unexercised unless USB_ANALYZER_LIVE_HID_TESTS=1; tracker disconnect leak remains. |
| `ISS-CRIT-04` | Critical | Fixed & Verified | `VERIFIED_FAIL` | `AUD-LINUX-001` | Uses 0.5s polling (not pyudev/wake pipe), ignores hotplug permission_denied, permanently exits _read_loop on select() dead FD bug (L790-794), and has 0 Linux kernel execution. |
| `ISS-SEC-01` | Critical (Scope) | Delivered + Documented Scope Boundary | `PARTIAL` | `AUD-DOC-001` | SetupAPI speeds Windows discovery; capabilities.py Linux string fixed, but docs/CAPABILITY_MATRIX.md:31 still overclaims 'Linux Pre-Driver Port Authorization'; kernel pre-driver remains out of user-space scope. |
| `ISS-SEC-02` | High | Fixed & Verified | `PARTIAL` | `AUD-SEC-006` | O_EXCL fd write+DACL and in-memory token cache implemented (C3), but config.py:389-390 falls through silently if win32security & icacls both fail, os.link loser lacks ACL check, and data_dir PermissionError suppressed. |
| `ISS-SEC-03` | High | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | hDevice==0 software isolation works, but detect_spoofed_identity returns False for 'port:'/'bus:'/'synthesized:'/'a&b&c' serials and Session-0 string cites nonexistent 'desktop HID helper'. |
| `ISS-SEC-04` | Medium | Fixed & Verified | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | GET /auth/session read-only, POST launch-ticket+session, Host 421, SameSite=Strict, and failure-only rate limit implemented; WS cookie CSRF (A10-08), logout/revocation (A10-09), and legacy USB_ANALYZER_ALLOW_TESTSERVER=1 (A10-10) remain. |
| `ISS-FUNC-01` | High | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-SEC-002`, `AUD-SEC-001` | Unified DDL & NEW-02 commit-before-unlink fixed; however A10-12 reconcile arbitrary unlink, A10-01 forward-slash UNC bypass, and A10-02 Monitor C5 recorded-scan 403 break remain. |
| `ISS-FUNC-02` | High | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | SetupAPI CM_Get_Parent resolves USB parent and /devices/block|allow canonicalizes SCSI\DISK; however StorageScanService._scan block_threat, /storage/scan -> /quarantine C5, whitelist reconcile, and NTFS folder mounts remain broken. |
| `ISS-FUNC-03` | High | Fixed & Verified | `VERIFIED_PASS` | — | _probe_cfgmgr32_status skips enable when already started and detects disconnected/missing cleanly (Windows mocked & prior host logs; hardware pnputil test requires admin). |
| `ISS-FUNC-04` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-DOC-001` | 12s WhitelistDialog reset & Device/Clear/Settings/Backup modal error surfacing fixed; however phantom device_class still present, FileForensicDialog footer Close leaks isolateError, and InspectionSection matches '(unreadable)' sha256. |
| `ISS-FUNC-05` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DB-002`, `AUD-DB-003`, `AUD-PERF-001` | Staged backup restore + safety backup + v>4 check implemented and Settings confirms destructive actions; however A10-03 chain verification on restore, A10-07 backup filenames, and purge PDF/anchor issues remain. |
| `ISS-DET-01` | High | Fixed & Verified | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002` | Streaming 1 MiB sliding window, MS-OVBA decompression, ZIP bomb/ZipSlip, and 40 KiB ISO header fixed; however A10-06 TAR 1 TiB skip DoS, trailing corrupt TAR clean verdict, and SVI EXCLUDED->SAFE bypass remain. |
| `ISS-DET-02` | High | Fixed & Verified | `VERIFIED_PASS` | — | HEURISTIC_SCORE_CAP=79 + PE checks + WinVerifyTrust prevent bare PE from confirmed_malicious; KeystrokeDynamicsTracker gates medium/high alerts on cadence/is_robotic and rate. |
| `ISS-ARCH-01` | Medium | Fixed & Verified | `PARTIAL` | `AUD-SEC-001`, `AUD-SCAN-002`, `AUD-WIN-001` | SQLite policy_settings syncs mode, blocked_device_ids, console_hid, and monitor_heartbeat (though 1s cache TTL & StorageScanService manifests / BadUsbDetector trackers / Monitor->DB scan persistence remain split-brain). |
| `ISS-ARCH-02` | High | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | Most mutation routes use asyncio.to_thread + scan_mutex, but lifespan, WS auth, _content_security_policy().stat(), _sync_policy_mode in /quarantine, and backup/restore prechecks still run sync I/O on event loop. |
| `ISS-ARCH-03` | Low-Med | Fixed & Verified | `VERIFIED_PASS` | — | PEP 562 lazy __getattr__ / create_app factory eliminates import-time side effects (verified in test_api_security.py:652). |
| `ISS-PERF-01` | High | Fixed & Verified | `VERIFIED_PASS` | — | SetupAPI + cfgmgr32 enumeration and async check_and_reschedule_async implemented (unit tested; live WMI/SetupAPI fallback edge at windows.py:501 noted under AUD-WIN-001). |
| `ISS-PERF-02` | Low | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | SignatureEngine and 15s AV probe cached on ApiRuntime, but new process/heartbeat/DB checks keep /capabilities at 44.07ms empty DB and slower under load (A11). |
| `ISS-PERF-03` | Low | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | add_many + composite indexes + get_summary_counts implemented; /summary still loads 10,000 events & 10,000 quarantine rows for Python aggregation. |
| `ISS-REL-01` | Medium | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | Service lock + cmdline+create_time verification prevent duplicate monitor spawn and PID reuse; however _terminate_pid_tree still uses Windows TerminateProcess skipping graceful flush. |
| `ISS-REL-02` | Medium | Fixed & Verified | `VERIFIED_PASS` | — | Boot logs separated and mid-scan unplug sets cancelled=True / partially_scanned cleanly. |
| `ISS-REL-03` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-DB-003` | create_backup deletes WAL sidecars and restore_file commits RESTORED before unlinking .quar (fixing NEW-02); however delete_record unlinks before commit without lock and _reconcile_restoring lacks validation (A10-12). |
| `ISS-REL-04` | High | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | cfgmgr32 bitmask probe + exit codes 5/3010/1641 + EN/DE/FR/ES access-denied tokens fixed primary path; fallback _verify_device_state regex/tokens remain English-only. |
| `ISS-XPLAT-01` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | Zero real Linux kernel, udev, evdev, udisks2, or systemd execution performed; CI ubuntu-latest omits --extra linux. |
| `ISS-XPLAT-02` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | .service.in templates render paths cleanly and preserve EnvironmentFile precedence; install.sh rollback and schema < 3 check defects remain; never executed on Linux systemd. |
| `ISS-XPLAT-03` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | ReadWritePaths=/sys removed in templates; udisks2 0700 mount/scan/quarantine ACL constraint documented as unverified on desktop Linux. |
| `ISS-XPLAT-04` | Med-High | Fixed & Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | pyudev.Monitor wait_for_change, sys_path fix, dm-10 exact match, and probe_linux_discovery_capability implemented in code, tested with mocks only (no real Linux run; wait_for_change returns immediately if no monitor & no stop_event). |
| `ISS-DEP-01` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | PowerShell/bash scripts, bootstrap fingerprint+rollback, and Inno script authored and AST/syntax checked, but schema < 3 checks & rollback gaps remain and real install/upgrade/uninstall never ran. |
| `ISS-DEP-02` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001` | start/stop .bat now source usb_analyzer_layout.cmd and stop Scheduled Tasks; however start .bat omits --since, install_service.ps1 produces unbracketed ::1 URL, and schema < 3 check persists. |
| `ISS-DEP-03` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001`, `AUD-TEST-001` | Added bash -n, PS AST, LF check, wheel check; however ci.yml omits Python 3.11/3.12, '--extra linux', wheel install smoke test, and currently fails E2E at HEAD. |
| `ISS-UI-01` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Primary text/button AA ratios fixed, but Settings checkboxes (2.07:1), input borders (1.23-2.62:1), dark metric bars (1.77-2.24:1), and empty donut (2.21:1) still fail 3:1. |
| `ISS-UI-02` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | inert on collapsed <aside> & mobile opener focus return implemented; #app-main-wrap still lacks inert while mobile drawer is open. |
| `ISS-UI-03` | High | Fixed & Verified | `VERIFIED_PASS` | — | useRetainedValue keeps <dialog> mounted across close animation so dialog.close() restores focus cleanly (all 5 wrappers verified). |
| `ISS-UI-04` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | ScrollRegion wraps main tables/dialogs with tabIndex=0; Settings backup row wraps; WhitelistPolicyCard & DeviceInspectionDialog <pre> still lack tabIndex=0. |
| `ISS-UI-05` | Low-Med | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002` | Search debounce/seq guard, 4401 renew, 1008 forbidden stop, and ToastStack popover fixed; CustomMenu Label-in-Name (WCAG 2.5.3) & handleRangeChange un-aborted fetch remain. |
| `ISS-DOC-01` | Medium | Fixed & Verified | `VERIFIED_FAIL` | `AUD-DOC-001` | README/docs lag behind HEAD: cite SameSite=Lax, SQLite v3/8 tables, 21 YARA rules, cross-drive restore, WS 1008 refresh, Pre-Driver Linux, deleted .service units, and omit bare-URL ticket note in README. |
| `ISS-DOC-02` | Low-Med | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | .env.example path hazard resolved via commented paths and tested; README still mixes code\.venv and .\venv, and 21 new Settings keys are undocumented in .env.example. |
| `ISS-MNT-01` | Low | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | Shared helpers extracted, but classify_event_verdict still hard-codes 'Isolated & Blocked' / 'Contained / Review' instead of using _BLOCK_ACTION_BY_STATUS. |
| `ISS-MNT-02` | Low | Fixed & Verified | `VERIFIED_PASS` | — | __version__ == 0.2.0 unified across package metadata and runtime; bare except Exception narrowed cleanly. |
| `ISS-MNT-03` | Medium | Fixed & Verified | `VERIFIED_FAIL` | `AUD-TEST-001` | Backend coverage reaches 81% (627 passed, 7 skipped) across non-E2E suite, but E2E fails, local Vitest unavailable, 5 HANDOFF vacuous tests + 32 bare pytest.raises remain, and detector.py stays 57%. |
| `ISS-OPT-01` | Low (Enh) | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Dark Mode theme system & FOUC script complete; remaining contrast <3:1 on checkboxes/bars/borders and missing Chart.js prefers-reduced-motion in ActivityTimelineCard. |
| `ISS-OPT-02` | Low (Enh) | Fixed & Verified | `VERIFIED_PASS` | — | ConfirmActionDialog wraps Purge/Restore, BackupResultDialog checks integrity, sound persists, >10k banner & backup truncation caption implemented. |
| `ISS-OPT-03` | Low (Enh) | Fixed & Verified | `VERIFIED_PASS` | — | pyproject.toml updated cleanly; uv lock --check resolved 77 packages exit 0. |
| `ISS-FUT-01` | Info (Opt) | Delivered + Documented Scope Boundary | `PARTIAL` | `AUD-SCAN-003` | clamscan '--' & honest capabilities implemented, but shutil.which('MpCmdRun.exe') precedence bug (A10-11) & 0% enabled-mode tests remain. |
| `ISS-FUT-02` | Info (Fut) | Delivered + Documented Scope Boundary | `ACCEPTED_LIMITATION` | `AUD-HID-001` | Session-0 DEGRADED telemetry works and interactive task mode is default; detector.py:540 text still refers to nonexistent desktop helper. |
| `ISS-FUT-03` | Info (Fut) | Delivered + Documented Scope Boundary | `ACCEPTED_LIMITATION` | `AUD-DOC-001` | Intentionally post-enumeration de-authorization; CAPABILITY_MATRIX.md:31 still mislabels it Pre-Driver. |
| `ISS-FUT-04` | Info (Fut) | Delivered + Documented Scope Boundary | `VERIFIED_PASS` | — | Pure-Python MS-CFB/OVBA decompression & Windows WinVerifyTrust Authenticode evidence implemented cleanly. |

---

## 4. Historical `NEW-*` Reconciliation (`20 / 20` Unique Identifiers Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `NEW-01` | P0 - Critical | `VERIFIED_PASS` | — | GET /auth/session is strictly read-only probe; launch requires POST /auth/launch-ticket -> POST /auth/session with one-time hashed ticket in #launch=. |
| `NEW-02` | P0 - Critical | `VERIFIED_PASS` | — | Commits RESTORING -> RESTORED before unlinking .quar and rolls back target without deleting .quar. |
| `NEW-03` | P0 - Critical | `PARTIAL` | `AUD-SEC-003`, `AUD-WIN-001`, `AUD-HID-001` | Startup baseline order, BALANCED HID category, & cadence gating fixed; however A10-04 confirm_console_hid, reconcile_whitelist_entry bugs, & Windows HID tracker leak remain. |
| `NEW-04` | P0 (Linux) | `PARTIAL` | `AUD-LINUX-001` | Fixed in source (passes sys_path directly & falls back to parent for flat bus fixtures); NOT verified on a real Linux kernel. |
| `NEW-05` | P0 - Critical | `PARTIAL` | `AUD-DB-002`, `AUD-DB-001`, `AUD-DB-003` | Staged verification + safety backup + atomic os.replace + 422 mapping fixed; however A10-03 chain verification, A10-07 filename validation, and A10-12 reconcile validation remain open. |
| `NEW-06` | P1 - High | `PARTIAL` | `AUD-FE-001` | 12s reset, .seg-glider ResizeObserver, and async loadConnected race fixed; dead device_class input/submit remains. |
| `NEW-07` | P1 - High | `PARTIAL` | `AUD-SEC-001`, `AUD-WIN-001`, `AUD-FE-001` | C5 recorded-scan quarantine & /devices/block|allow canonicalization added, but A10-02 broke Monitor -> DB recorded scans (403 on quarantine), StorageScanService block_threat passes raw SCSI\DISK, and VolumePresence is unused. |
| `NEW-08` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | Refactored across Windows & Linux scripts, but stale <3 schema checks, incomplete rollbacks, unbracketed ::1, & zero VM verification remain. |
| `NEW-08a` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | Layout file aligns %LOCALAPPDATA%, bootstrap fingerprints venvs, uninstall safely defaults IDNO; schema <3 check, incomplete rollback, --since omission & ::1 URL remain; ISCC/installer untested. |
| `NEW-08b` | P1 - High | `VERIFIED_PASS` | — | Sources usb_analyzer_layout.cmd and executes schtasks /End before service stop (requires elevation if tasks run elevated). |
| `NEW-08c` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | .service.in templates render custom paths and remove /sys WritePaths; install.sh mutates env/conf before rollback & checks schema <3; never run on Linux. |
| `NEW-09` | P1 - High | `PARTIAL` | `AUD-DOC-001` | .env.example path hazard fixed (tested by test_deploy_static.py) & disable_notifications added to Settings; README still mixes .venv paths & .env.example omits 21 Settings fields. |
| `NEW-10` | P1 - High | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | Host 421 middleware, allow_dev_origins=False default, and safe ?toast_action= dialog-only flow fixed; legacy USB_ANALYZER_ALLOW_TESTSERVER=1, WS CSRF, and logout remain. |
| `NEW-10b` | P1 - High | `VERIFIED_PASS` | — | CORS/Origin strictly validated per C2 & allow_dev_origins defaults False. |
| `NEW-11` | P1 - High | `PARTIAL` | `AUD-WIN-001` | dm-10 exact match fixed in linux.py and missing target_dir returns clean 404/target_dir_missing; Windows NTFS folder mounts still fail _is_reparse_point & SYSTEMDRIVE. |
| `NEW-12` | P1 - High | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002`, `AUD-SCAN-003` | 1 MiB sliding window, MS-OVBA, HEURISTIC_SCORE_CAP=79, Authenticode & FileForensicDialog bindings fixed; A10-06 TAR DoS, trailing corrupt TAR clean, SVI EXCLUDED->SAFE, and A10-11 AV PATH remain. |
| `NEW-13` | P2 - Medium | `PARTIAL` | `AUD-WIN-001`, `AUD-PERF-001`, `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` | Most sub-items fixed; TerminateProcess, async loop I/O, contrast, and report/PDF/UI wording remain open. |
| `NEW-13a` | P1 - Medium | `PARTIAL` | `AUD-WIN-001`, `AUD-SEC-001` | Duplicate monitor lock, cmdline+create_time, policy_settings shared sync, & LOWER() session_allows fixed; TerminateProcess & Monitor->DB scan persistence remain. |
| `NEW-13b` | P1-P2 | `PARTIAL` | `AUD-PERF-001`, `AUD-HID-001`, `AUD-WIN-001` | Token mtime/size cache, O_EXCL write, & lazy app factory fixed; async loop I/O, spoof prefix bypass, English fallback pnputil, & Windows HID tracker leak remain. |
| `NEW-13c` | P2 - Medium | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` | ToastStack popover, 5 Modal wrappers, WS 4401/1008, Settings ConfirmActionDialog, & CSV whitespace fixed; refreshAll modal wait, phantom device_class, contrast, PDF/report overclaims & KPI mismatch remain. |

---

## 5. Security Review `A10-*` Reconciliation (`13 / 13` Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `A10-01` | P1 - High | `PARTIAL` | `AUD-SEC-002` | Backslash \\..., 8.3 names, Startup, and dangling junctions rejected; forward-slash UNC/admin shares (//127.0.0.1/c$/Windows) STILL bypass _is_non_local_windows_path & _is_protected, and frontend regex still admits \\server\share. |
| `A10-02` | P0/P1 | `PARTIAL` | `AUD-SEC-001`, `AUD-TEST-001` | Public POST /events no longer writes file_scans/file_analyses (forged C5 blocked), BUT legitimate Monitor scans also go through POST /events and now fail persistence, breaking /storage/results, C5 quarantine, & test_e2e_browser.py:465. |
| `A10-03` | P1 - High | `PARTIAL` | `AUD-DB-002` | Triggers & views rejected cleanly via unexpected_schema_objects; HOWEVER verify_chain() is NOT called or surfaced on restore (HTTP 200 on broken chain reproduced) and foreign base tables are allowed. |
| `A10-04` | P1 - High | `VERIFIED_FAIL` | `AUD-SEC-003` | Unimplemented: operator_action=True bypasses protect_initial_console_hid and executes OS block immediately on enrolled keyboard. |
| `A10-05` | P1 - High | `VERIFIED_PASS` | — | Fixed in 1cf3b4d: SlidingWindowRateLimiter tracks failed auth proofs only; reproduced valid token & launch-ticket getting 200 after 35 failed 429s. |
| `A10-06` | P1 - High | `VERIFIED_FAIL` | `AUD-SCAN-001` | Unfixed: _inspect_tar uses tarfile r|* tf.next() seeking without Deadline/size guard (12.18s overrun on 64 MiB .tar.gz vs 0.05s budget) and trailing corrupt TAR headers after a valid entry classify 'clean'. |
| `A10-07` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DB-003` | Unfixed: NUL, CON.db, COM1.db, good.db:hid, backup., backup.db. all accepted by _resolve_safe_backup_path. |
| `A10-08` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: WS upgrade accepts cookie alone without CSRF token and streams Telemetry connected event. |
| `A10-09` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: no logout route or revocation list; renewed old cookies stay valid until expires_at. |
| `A10-10` | P2 - Medium | `PARTIAL` | `AUD-SEC-005` | PYTEST_CURRENT_TEST removed, but legacy USB_ANALYZER_ALLOW_TESTSERVER=1 still bypasses allow_testserver_origin=False (reproduced 200) & __module__ branches remain. |
| `A10-11` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SCAN-003` | clamscan '--' fixed, but _find_windows_defender_cli still calls shutil.which('MpCmdRun.exe') first at line 914. |
| `A10-12` | P0 - Critical | `VERIFIED_FAIL` | `AUD-DB-001` | Unfixed: reproduced deletion of external file outside quarantine_dir when a restoring DB row points outside vault. |
| `A10-13` | P2 - Medium | `VERIFIED_PASS` | — | Fixed in 0e4c7cb: zero literal bidi chars (uses \N{RIGHT-TO-LEFT OVERRIDE}), Bandit -r usb_analyzer -ll passes exit 0 with 0 Medium/High issues. |

---

## 6. Acceptance Review `A11-*` Reconciliation (`12 / 12` Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `A11-01` | P1 - High | `VERIFIED_FAIL` | `AUD-FE-001`, `AUD-TEST-001` | Every modal handler still awaits refreshAll() before onClose(); E2E currently fails at line 465 from A10-02 regression. |
| `A11-02` | P2 - Medium | `PARTIAL` | `AUD-PERF-001` | Capabilities=44.07ms, Summary=16.41ms on 0-event DB, but redundant SQLite connects, 3-4 psutil calls, and 10k-row reads persist. |
| `A11-03` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | README.md:30 still claims 'HttpOnly; SameSite=Lax cookie'. |
| `A11-04` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | README.md, ARCHITECTURE.md, CAPABILITY_MATRIX.md, SECURITY_THREAT_MODEL.md, TROUBLESHOOTING.md all cite v3/8 tables. |
| `A11-05` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs cite 21 rules (18+3), 36 KiB header, 5 MiB tail vs 23 rules (20+3), 40 KiB header, 1 GiB sliding window. |
| `A11-06` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs still say 'cross-drive' and 'unlinks before committing'; code requires validated local target_dir & commits before source unlink. |
| `A11-07` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | CAPABILITY_MATRIX.md:31 still claims 'Linux Pre-Driver' contradicting capabilities.py post-enumeration wording. |
| `A11-08` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | CAPABILITY_MATRIX.md:33 cites usb-analyzer-api.service instead of *.service.in & usb-analyzer.env.in. |
| `A11-09` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | 3 docs claim WS 1008 triggers refresh; code uses 4401 for auth renewal and 1008 for policy violation. |
| `A11-10` | P3 - Low | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs retain legacy point-in-time timings & README:30 lacks bare-URL launch-ticket note. |
| `A11-11` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | common.py:190,192,315 & incident_pdf.py:809 still emit 'Isolated & Blocked', 'Contained / Review', 'Standard peripheral verified', 'Ports isolated'. |
| `A11-12` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001`, `AUD-FE-001` | InspectionSection.tsx:152 ('Verified and authorized peripherals'), App.tsx:1379/ThreatAlertDecisionDialog.tsx:109 ('Real-Time Threat Decision'), and pushToast misleading defaults persist. |
