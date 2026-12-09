# 06 — Database Integrity, Recovery, Quarantine, and Reports Audit

## 1. Schema v4 & Migrations (`core/migrations.py`, `core/database.py`)

- **Schema Version:** `SCHEMA_VERSION = 4` (`migrations.py:36`).
- **Tables (`9`):** `events`, `whitelist`, `session_allows`, `policy_settings`, `quarantine_records` (expanded with `state_changed_at`, `source_removed`, `restore_target`, `last_error`, `scan_id`, `file_analysis_id`, `authorization`), `file_scans`, `file_analyses`, `audit_log`, `event_chain_anchors` (`event_id`, `anchored_prev_hash`, `deleted_count`, `last_deleted_event_id`, `reason`, `audit_id`, `created_at`).
- **Observed Schema Migration on Real DB (`AUD-DOC-002`):** `v3 -> v4` migration on host `data/usb_analyzer.db` (`67` events, `21` audit logs, `1` scan, `3` file analyses, `2` whitelist) preserved every row non-destructively.

### Integrity & Data-Design Findings (`AUD-DB-002`)
1. **`_backfill_event_hashes()` Hash-Chain Laundering (`migrations.py:184-225`):** When migrating legacy DBs (`< v3`), if any `events` row has `record_hash IS NULL` (including tampered backups with one row nulled), `_backfill_event_hashes` recomputes and overwrites `prev_hash` and `record_hash` from that row onward.
2. **Retention Purge + Chain Anchors (`database.py:641-721`):** `purge_older_than(days)` deletes expired events and writes `anchored_prev_hash = row["prev_hash"]` blindly (`669-670`) **without verifying that the link being cut was valid**. Pre-existing middle-row deletions get silently anchored into `valid=True` (`anchored_gaps` incremented). Furthermore, `EventsIntegrityResponse` (`schemas.py:126-131`) drops `anchored_gaps`, `errors`, and `first_broken_id`; `POST /system/retention/purge` (`api/main.py:1831`) writes a redundant second `audit_log` entry; and `EventStore.clear()` (`723-728`) empties `events` without clearing `event_chain_anchors`.
3. **Zero Foreign Keys Despite `PRAGMA foreign_keys = ON`:** `sqlite_connection()` (`migrations.py:95`) enables foreign keys, yet zero tables declare `REFERENCES` constraints. `DatabaseBackupManager` raw `sqlite3.connect` calls omit `PRAGMA foreign_keys = ON`.
4. **`audit_log` Unchained:** `audit_log` (`migrations.py:384-399`) has no `prev_hash`/`record_hash` chain and no integrity verifier.

---

## 2. Backup, Listing & Restore Pipeline (`NEW-05`, `C6`, `A10-03`, `A10-07`)

### Positives Verified (`VERIFIED_PASS` parts)
- **`create_backup()` (`database.py:1109-1159`):** Online SQLite `backup()` into `.tmp`, converts `PRAGMA journal_mode=DELETE`, fsyncs, verifies read-only (`integrity_check=="ok"`, `user_version`, `missing_schema_objects`), atomically promotes via `os.replace`, and unlinks `-wal`/`-shm` sidecars (`ISS-REL-03` resolved for backup creation).
- **Staged Restore & Rollback (`database.py:1167-1377`):** `restore_backup_detailed()` validates candidate read-only (`lstat`, rejects symlinks/reparse `0x400`, checks `SQLite format 3`, rejects uncheckpointed `-wal`, enforces `0 <= user_version <= 4`, rejects `TRIGGER`/`VIEW` via `unexpected_schema_objects`), checks free space, stages temp DB, migrates & checkpoints staged copy, takes a pre-restore safety backup, replaces via `os.replace`, verifies post-replace, and rolls back on failure. `InvalidBackupError` maps cleanly to `HTTP 422` (`api/main.py:1788-1800`), `DatabaseLockedError` to `423`, `InsufficientStorageError` to `507`.

### Critical/Medium Failures Verified
1. **`A10-03` Follow-Up Unfixed (`AUD-DB-002`):** Neither `DatabaseBackupManager.restore_backup_detailed()` nor `POST /database/restore` calls `verify_chain()`, nor does `RestoreReport`/`DatabaseRestoreResponse` expose event-chain status. Probe `probe_4` restored a tampered-chain backup (`tampered_chain.db`) returning **`HTTP 200 {"status":"ok", "integrity":"ok"}`**, while subsequent `GET /events/integrity` reported `valid=False`. Moreover, `unexpected_schema_objects` (`migrations.py:162-169`) checks `type IN ('trigger', 'view')` only, allowing unknown base/virtual `table` entries.
2. **In-Process-Only Restore Lock (`api/main.py:1761`):** `store.write_lock()` synchronizes `EventStore` only; it does not lock `WhitelistStore`, `QuarantineVault`, or detached Monitor processes between `_checkpoint_live()` and `_replace_live()`.
3. **`A10-07` Unfixed Backup Filenames (`AUD-DB-003`):** `_resolve_safe_backup_path` (`api/main.py:434-463`) accepted `NUL` (`NUL.db`), `CON.db`, `COM1.db`, `good.db:hid` (`good.db:hid.db`), `good:hid.db`, `backup.` (`backup..db`), and `backup.db.` (`backup.db..db`) in `probe_5`. `list_database_backups` (`api/main.py:1660`) uses `is_symlink()` (misses NTFS junctions) and marks `-wal` backups `"ok"` (`&immutable=1`) even though restore rejects them with `422`. `create_backup` also skips `unexpected_schema_objects()`.

---

## 3. Quarantine Vault State Machine & Path Hardening (`NEW-02`, `A10-01`, `A10-12`, `C1`, `C5`)

### Fixed State Machine Mechanics
- **`isolate_file()` (`quarantine.py:668-872`) & `restore_file()` (`932-1105`) — `VERIFIED_PASS` for `NEW-02`:** Commits `PENDING`, writes `<id>.quar.partial` via `O_EXCL | O_CREAT` + fsync, verifies SHA-256, `os.replace`, re-verifies SHA-256, commits `QUARANTINED`, then deletes source. On restore: verifies `.quar` SHA-256, commits `RESTORING`, writes `.qrestore` (`O_EXCL` + fsync), verifies, moves non-clobberingly, commits `RESTORED` with retry, and **only after commit** unlinks `.quar`.

### Remaining Critical/High Defects
1. **`AUD-DB-001` (`A10-12`) Arbitrary External Delete in `reconcile()`:** `_reconcile_restoring()` (`1266-1311`) and `_reconcile_pending()` (`1229-1264`) read `rec.quarantine_path` and `rec.restore_target` from SQLite without verifying containment inside `quarantine_dir` or calling `_validate_restore_dir`. In `probe_4`, inserting a `status='restoring'` record pointing `quarantine_path` outside `quarantine_dir` caused `vault.reconcile()` to delete the external file permanently. Meanwhile, `delete_record()` (`1130`) still unlinks `.quar` *before* `_transition -> DELETED` with no concurrency lock against `restore_file()`.
2. **`AUD-SEC-002` (`A10-01`) Forward-Slash UNC Bypass & Frontend Mismatch:** `_is_non_local_windows_path()` (`quarantine.py:150-152`) checks `text.startswith("\\\\")` only. `//127.0.0.1/c$/Windows`, `//localhost/admin$/System32`, and `//?/UNC/127.0.0.1/c$/Windows` evaluate `_is_non_local=False` and `_is_protected=False` against `C:\Windows` (`probe_2`, `probe_final`). Frontend `QuarantineConfirmDialog.tsx:40` still permits `\\server\share` client-side.
3. **`AUD-SEC-001` & `AUD-WIN-001` Break `C5` Recorded-Scan Quarantine:** Because Monitor `StorageScanService` events go through `POST /events` (which stopped writing `file_scans`/`file_analyses` per `A10-02`), and UASP `/storage/scan` saves `SCSI\DISK` while `/quarantine` canonicalizes to `USB\VID_...`, `C5` recorded-scan authorization fails `HTTP 403` (`probe_1`).
4. **`VolumePresence` Dead Contract (`contracts.py:184-190`):** Exported in Python and TypeScript, never computed or returned anywhere.

---

## 4. Reports & Incident PDF (`A11`, `reports/common.py`, `reports/incident_pdf.py`)

- **CSV Neutralization (`common.py:535-559`):** Neutralizes leading `=`, `+`, `@`, non-numeric `-`, `\t`, `\r`, `\n`, and embedded `\r`/`\n` (tested in `test_report_and_contract_integrity.py`). **Gap:** `;` is not escaped (semicolon CSV locale injection), nor leading `\v`/`\f` without formula triggers.
- **Persistent Overclaims (`AUD-DOC-001` / `A11-11`):**
  - `reports/common.py:190` `classify_event_verdict()` emits `"Blocked (Elevate for PnP Disable)"` when `blocked is False` and `"Isolated & Blocked"` when `blocked` is omitted; `:192` emits `"Contained / Review"` (ignoring `_BLOCK_ACTION_BY_STATUS`).
  - `reports/common.py:315` `_summarize_single_device()` fallback emits `"Standard peripheral verified"` without verification evidence.
  - `reports/incident_pdf.py:809` hardcodes `"Ports isolated"` under `BLOCKED` KPI count, AND `api/main.py:1955-1962` pairs full-DB `store.count()` in `"EVENTS & SCANS"` alongside 500-event window KPIs (`CONNECTED`, `CRITICAL ALERTS`, `Scans`, `Flagged`, `BLOCKED`, chart) with zero window label.
