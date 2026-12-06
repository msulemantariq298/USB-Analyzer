# 05 — Database and Data-Integrity Report

Scope: NEW-02 (quarantine restore data loss), NEW-05 (destructive DB restore), the event hash chain under
retention, schema migration safety, and the quarantine/volume relationship (NEW-07).
Implementation owner: A2. Independent verification: orchestrator (own script, not A2's tests).

## 1. Data-preservation rules followed during this work

* No test, script or verification touched the user's real database, quarantine vault, settings or logs.
  Every check used a fresh `tempfile` / `tmp_path` directory with synthetic data.
* The live database was never dropped, reset, re-initialised or overwritten for backup testing.
* No destructive git command was run.

## 2. NEW-05 — database restore can no longer destroy the live database

**Root cause.** The old restore replaced the live file with the chosen backup before establishing that the backup
was a valid, migratable database, so a bad or future-schema file could leave the application with no usable data.

**Fix** (`core/database.py`, `DatabaseBackupManager`). Restore is a staged, verified, reversible transaction:

1. `inspect_candidate` opens the candidate **read-only** and checks it is a SQLite database, passes
   `PRAGMA integrity_check`, and has a `user_version` this build can handle (a *future* version is refused).
2. The candidate is copied to a staging file; the staged copy is migrated and re-verified. The live file is untouched.
3. A **pre-restore safety backup** of the live database is created (only if a live database exists).
4. The live database is checkpointed (`wal_checkpoint(TRUNCATE)`), stale `-wal`/`-shm` sidecars are removed, and the
   staged file replaces the live file atomically.
5. The result is verified; on any failure `_rollback` restores the safety backup. `_rollback` unlinks the live file
   only in the case where no live database existed before the restore began.

The API returns sanitized, specific errors and records a failed attempt in the audit log without altering the live
database.

**Verification (executed, orchestrator script, isolated temp dir):**

| Check | Result |
| :--- | :--- |
| Backup with `user_version = 999` is refused | PASS (`InvalidBackupError`) |
| A file that is not SQLite is refused | PASS (`InvalidBackupError`) |
| A backup with corrupted pages is refused | PASS (`InvalidBackupError`) |
| Live DB is **byte-identical** (SHA-256) after each refused restore | PASS ×3 |
| A valid backup restores and content matches the backup | PASS |

Additional automated coverage by A2: `tests/test_data_integrity_restore.py`, `tests/test_data_integrity_migrations.py`,
`tests/test_data_integrity_api.py`.

## 3. Event hash chain and retention

**Root cause (found by A2).** `purge_older_than` re-hashed the surviving events starting from the genesis value, so any
earlier tampering with a surviving row was given a fresh, valid hash — retention *laundered* tampering.

**Fix.** Survivors are never re-hashed. Each survivor whose predecessor was purged gets an `event_chain_anchors` row that
records the purged predecessor's hash; `verify_chain` accepts a gap only if the survivor's stored `prev_hash` equals the
anchored value and reports the number of `anchored_gaps`. `event_chain_anchors` is an additive table (documented in
`03_ARCHITECTURE_AND_CONTRACT_CHANGES.md`).

**Verification (executed):**

| Check | Result |
| :--- | :--- |
| Chain valid before tampering | PASS |
| Tampering with a surviving row detected before purge | PASS |
| After purging older events the tampering is **still detected** (`valid = False`, `first_broken_id` set) | PASS |
| A legitimate purge on an untampered chain still verifies (`valid = True`, `anchored_gaps = 1`) | PASS |

## 4. NEW-02 — quarantine restore can no longer lose the only verified copy

**Root cause.** Restore removed the vault copy before the database recorded the restore, so a failure at the final
commit could leave the file restored nowhere and the vault empty.

**Fix** (`storage_scanner/quarantine.py`). A state machine `PENDING → QUARANTINED → RESTORING → RESTORED / FAILED`
(plus `DELETED`) with crash reconciliation at startup. Restore order is: copy with exclusive create → verify SHA-256 and
size → commit `restored` → **only then** delete the vault copy. If the commit fails, the restored copy is removed, the
record is reverted to `quarantined`, and the vault copy is kept. A cleanup failure after a committed restore is reported
and never fatal.

**Verification (executed, with an injected `sqlite3.OperationalError` at the RESTORED commit):**

| Check | Result |
| :--- | :--- |
| Failure injected at the RESTORED transition surfaces as `QuarantineOperationError` | PASS |
| Vault copy still present with the correct bytes | PASS |
| Record returned to `quarantined` | PASS |
| No half-restored file left at the target | PASS |
| A subsequent normal restore succeeds and the restored bytes are correct | PASS |

Total for sections 2–4: **23 of 23 checks passed** (orchestrator script, run against the committed code).

## 5. NEW-07 — quarantine and restore without a mounted volume

**Problem.** After a port block the volume disappears; Isolate and Restore then failed with HTTP 403 because the backend
required the file to live under a *currently mounted* USB volume.

**Fix (contract C5).** A source file is authorized by either a currently mounted verified USB volume **or** a recorded
scan row (`scan_id` / `file_analysis_id`) whose SHA-256 the vault re-verifies against the file. Restore uses the original
path only when its volume is mounted and verified; otherwise the operator must supply a `target_dir`, which the vault
validates (absolute, exists, not the application data directory, not a protected path).

**Security property preserved:** a file with *no* recorded scan and no mounted volume is still refused with 403.

**Verification (executed, `tests/test_data_integrity_api.py::test_quarantine_and_restore_work_with_no_mounted_volume`):**
unrecorded file → 403 and untouched; recorded file → 201 `authorization = recorded_scan`; restore with no destination →
409 asking for `target_dir`; data directory as destination → 403; missing directory → 404; valid directory → 200 and the
restored bytes equal the original; restoring twice → 409.

**UASP identity (found and fixed by the orchestrator).** The Block, Allow and Isolate endpoints refused a UASP device's
`SCSI\DISK…` node with HTTP 400 while accepting the same device over USB Mass Storage. They now map a refused id to its
physical USB parent through the live inventory (`canonicalize_usb_parent_id`) and still refuse unmapped or
injection-shaped ids. Covered by `tests/test_uasp_device_identity_api.py` (12 tests, fake inventory).

**Not implemented:** the four-way volume-presence classification (`mounted` / `previously_mounted` / `disconnected` /
`blocked`) named in the prompt. `VolumePresence` is defined in `core/contracts.py` but no endpoint returns it; the
behavioural requirement (operate without the drive mounted, with a verified record) is met, the presence *label* is not.
Listed in `09_REMAINING_ISSUES.md`.

## 6. Limits of this verification

* Single-process, single-machine SQLite on Windows. Behaviour under concurrent writers from separate processes during a
  restore was not stress-tested.
* Disk-full and power-loss behaviour was not exercised on real media; the failure-injection tests simulate errors.
* No migration from a real historical user database was run (the user's database was deliberately never touched).
  Migration behaviour rests on `tests/test_data_integrity_migrations.py`, not on any real user data.
