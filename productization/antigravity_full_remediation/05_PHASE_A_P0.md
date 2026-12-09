# 05 — Phase A (P0) Execution Report (`AUD-DB-001`, `AUD-SEC-001`)

## Baseline Restoration
- Executed `npm ci` in `code/frontend/` (`NPM_CI_EXIT=0`, `package.json`/`package-lock.json` diff empty).
- Restored local frontend verification: `npx tsc --noEmit` (`Exit 0`) and `npx vitest run` (`8` files, `101 passed`, `Exit 0`).

## `AUD-DB-001` — Quarantine Reconciliation & Deletion Atomicity (`db-quarantine-engineer`)
- Added centralized `_resolve_vault_file` & `_validate_reconcile_restore_target` plus `_has_reparse_point_component` and `/`->`\` normalization in `code/usb_analyzer/storage_scanner/quarantine.py`.
- Protected `reconcile()`, `_reconcile_pending()`, and `_reconcile_restoring()` so out-of-vault paths, UNC/device spellings, `..` traversal, and symlinks/reparse points transition safely to `FAILED` (or `QUARANTINED` when safe vault copy remains intact on unsafe restore target) without ever probing or deleting host files.
- Guarded `quarantine_file`, `restore_file`, `delete_record`, and `reconcile` with `threading.RLock()` (`self._op_lock`), and reordered `delete_record` to commit `DELETED` state in SQLite **before** unlinking `.quar`.
- Verified `EventStore.save_scan_results` in `code/usb_analyzer/core/database.py` is transactional (`BEGIN IMMEDIATE`) and idempotent on `scan_id`.
- **Verification:** `73 passed in 15.88s` (`test_data_integrity_quarantine.py`, `test_quarantine.py`, `test_data_integrity_restore.py`), `ruff` & `mypy` clean.

## `AUD-SEC-001` — Trusted Monitor Scan Persistence (`backend-sec-architect`)
- Preserved `A10-02` public `POST /api/v1/events` rejection (never persists `file_scans`/`file_analyses`).
- Added optional `scan_store: EventStore | None = None` to `StorageScanService.__init__` (`code/usb_analyzer/storage_scanner/service.py`) persisting scan rows directly **before** `_publish_terminal_event` (catching `sqlite3.Error` explicitly).
- Wired `EventStore(settings.database_path)` into `StorageScanService` in both `code/usb_analyzer/device_monitor/windows.py:1792,1819-1823` and `code/usb_analyzer/device_monitor/linux.py:1353,1380-1384`.
- Repaired `code/tests/test_e2e_browser.py` (`374-413`) to run genuine `StorageScanService` scan flow instead of forged `POST /events`; fixed operator precedence in `code/tests/test_forged_scan_event.py:47`; added `code/tests/test_monitor_scan_persistence.py`.
- **Verification:** `17 passed in 40.72s` with `USB_ANALYZER_E2E_REQUIRE_BROWSER=1` (including full Playwright `test_e2e_browser.py`), `ruff` clean.
