# 03 — Dependency and Cross-Domain Integration Map

1. **Monitor Scan Persistence (`AUD-SEC-001` -> `AUD-WIN-001`, `AUD-FE-001`, `AUD-TEST-001`):**
   - `StorageScanService` writes trusted `file_scans`/`file_analyses` directly to `EventStore` (`scan_store`) **before** publishing `scan.completed` over `ApiEventClient`, preserving `A10-02` rejection on public `POST /api/v1/events`. Unblocks `Files` tab, C5 quarantine, and Playwright `test_e2e_browser.py:465`.
2. **Quarantine & Restore Validation (`AUD-DB-001` <-> `AUD-SEC-002` <-> `AUD-DB-002` <-> `AUD-FE-001`):**
   - Normalized Windows UNC/forward-slash rejection in `quarantine.py` feeds both `QuarantineVault.reconcile()`, `restore_file()`, and frontend `QuarantineConfirmDialog.tsx`.
   - `DatabaseBackupManager.restore_backup_detailed()` verifies event hash chain before replacing live DB (and before `reconcile()`), exposing `chain_valid`, `broken_event_ids`, and `anchored_gaps` via `DatabaseRestoreResponse`.
3. **UASP Physical Identity (`AUD-WIN-001` -> `AUD-SEC-001`, `AUD-SEC-003`):**
   - `StorageScanService._scan()`, `PolicyEngine._disable()`, `PolicyEngine.reconcile_whitelist_entry()`, and `POST /api/v1/devices/block|allow` share canonical physical USB parent resolution while storing `alternate_device_ids` and `serial_number` so blocking, C5 quarantine, and serial-bound whitelist unblocking never orphan `SCSI\DISK` IDs.
4. **API Auth, Contracts & Frontend Sync (`AUD-SEC-003`, `AUD-SEC-004`, `AUD-FE-001`, `AUD-PERF-001`):**
   - Backend adds `SummaryDeviceItem.enforcement_status`, `DeviceActionRequest.confirm_console_hid` (`409` gate), `POST /api/v1/auth/logout`, and WS cookie first-frame `{type:"auth", csrf_token}` handshake prior to frontend Wave 3B updates.
   - `.gitattributes` updates `code/usb_analyzer/api/static/dist/**` before final Vite rebuild and CI freshness verification.
5. **Schema Policy Sync (`AUD-DB-002` -> `AUD-DEPLOY-001`, `AUD-DOC-001`):**
   - Keeping `SCHEMA_VERSION = 4` (`9` tables) keeps Windows `UsbAnalyzerDeploy.psm1:475`, Linux `install.sh:379` (`< 4` guards), and all docs synchronized.
