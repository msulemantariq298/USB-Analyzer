# 06 — Phase B Database, Restore & Quarantine Integrity Report

## Issues Addressed
- **`AUD-SEC-002` (`A10-01` Backend) — `code/usb_analyzer/storage_scanner/quarantine.py`:**
  - `_is_non_local_windows_path` & `_strip_win_namespace_prefix` normalize `/` -> `\`, blocking `//127.0.0.1/c$/Windows`, `//localhost/admin$`, `//?/`, `//./`, `/??/`, `//?/UNC/`, `\/`, and drive-relative `C:foo`.
  - `_validate_restore_dir` checks `_has_reparse_point_component` across parent paths and validates `_is_protected` on both raw and resolved paths.
  - Added `_is_removable_volume_mount_point` (`GetVolumeNameForVolumeMountPointW` -> `\\?\Volume{...}\` + `DRIVE_REMOVABLE`) supporting legitimate removable NTFS mount points while rejecting arbitrary directory junctions, symlinks, and `DRIVE_FIXED` mounts (`mypy --platform linux` `WinDLL` typing also guarded cleanly via `getattr`).
- **`AUD-DB-002` (`A10-03`) — `code/usb_analyzer/core/migrations.py`, `code/usb_analyzer/core/database.py`:**
  - Maintained `SCHEMA_VERSION = 4`; extended `unexpected_schema_objects` to reject triggers, views, AND any unexpected base/virtual tables outside `CANONICAL_TABLES`.
  - Guarded `_backfill_event_hashes` so it runs ONLY when migrating genuine legacy `< v2` databases without hash columns and zero hashed rows (never laundering NULL hashes).
  - Added `verify_chain_on_connection` and updated `restore_backup_detailed(..., allow_broken_chain=False)` to validate hash chains + `PRAGMA foreign_key_check` + `unexpected_schema_objects` on the staged DB before replacement (raising `InvalidBackupError(..., code="event_chain_invalid")` on broken chains; populating `chain_valid`, `broken_event_ids`, `anchored_gaps` on `RestoreReport`).
- **`AUD-DB-003` (`A10-07` DB Side) — `code/usb_analyzer/core/database.py`:**
  - Hardened `_connect_readonly` & `verify_database` via `lstat()` against symlinks/reparse points/sidecars and added `list_backups` / `list_database_backups` filtering out `-wal`/`-shm`/`-journal`/`.tmp`/reparse files.

## Verification (`db-quarantine-engineer` + cross-check)
- `116 passed in 16.34s` across `test_data_integrity_*`, `test_restore_*`, `test_database.py`, `test_quarantine.py`; `11 passed in 4.65s` across migrations/API tests.
- `ruff` clean; `mypy` clean after `quarantine.py` `WinDLL` Linux fix.
