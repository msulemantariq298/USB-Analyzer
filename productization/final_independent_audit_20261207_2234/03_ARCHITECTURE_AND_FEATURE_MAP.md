# 03 — Architecture, Contracts, and Feature Dependency Map

## 1. Repository & Subsystem Inventory (`268` Tracked Files)

| Layer / Directory | Tracked Modules / Files | Lines / Count | Purpose |
| :--- | :--- | :---: | :--- |
| **Core Package (`usb_analyzer/core/`)** | `__init__.py`, `api_client.py` (217), `capabilities.py` (1,218), `config.py` (408), `contracts.py` (203), `database.py` (1,383), `events.py` (36), `logging_config.py` (147), `migrations.py` (501), `process_lifecycle.py` (281), `spool.py` (165), `win32_ctypes.py` (27), `windows_notifier.py` (68) | `13` modules | Config/ACLs, shared contracts C1-C7, SQLite v4 WAL event store, offline spool, capability truth, PID/heartbeat lifecycle, desktop notifications |
| **API Layer (`usb_analyzer/api/`)** | `main.py` (2,294), `schemas.py` (189), `security.py` (747), `static/dist/` (74 built SPA assets) | `3` modules + `74` assets | FastAPI REST+WebSocket host, Host/Origin/CSRF/session auth, launch-ticket bootstrap, Swagger UI & static dashboard serving |
| **Device Monitor (`usb_analyzer/device_monitor/`)** | `windows.py` (1,846), `linux.py` (1,407), `fingerprint.py` (504), `monitor.py` (914) | `5` modules | SetupAPI/cfgmgr32/WMI (Windows) & sysfs/pyudev/dm-LUKS (Linux) enumeration, hardware fingerprinting/spoof detection, polling/change loop |
| **HID Detector (`usb_analyzer/hid_detector/`)** | `detector.py` (1,418), `tracker.py` (290) | `3` modules | Windows Raw Input `WM_INPUT` + Linux `evdev` hashed keystroke cadence collector & BadUSB injection detector |
| **Policy & Enforcement (`usb_analyzer/policy/`)** | `enforcement.py` (606), `engine.py` (1,139), `models.py` (154), `store.py` (569) | `5` modules | `enforce`/`balanced`/`audit_only` decision engine, whitelist/session-allows/shared SQLite state, `pnputil`/`cfgmgr32` & Linux `sysfs` `authorized` blockers |
| **Storage Scanner (`usb_analyzer/storage_scanner/`)** | `analyzer.py` (1,483), `quarantine.py` (1,369), `scanner.py` (964), `service.py` (614), `signatures.py` (1,412), `rules/{usb_malware.yar (387), malware_hashes.txt (13)}` | `6` modules + `2` rule files | Read-only volume traversal, `1 MiB` sliding-window YARA-X (`23` reported / `24` total rules, `7` IOCs), ZIP/TAR/GZIP/BZ2/XZ/MS-OVBA/ADS/Authenticode/Host AV, reversible SHA-256 quarantine |
| **Reports (`usb_analyzer/reports/`)** | `common.py` (559), `incident_pdf.py` (1,134) | `3` modules | Telemetry summary, CSV formula-neutralized export, pure-Python PDF 1.4 Horchata/Loden/Pachino report generator |
| **Service CLI (`usb_analyzer/service.py`)** | `service.py` (855) | `1` module | CLI (`start`, `stop`, `open`, `open_dashboard`, `dashboard`, `status`, `launch-url`), atomic token creation, lock & process teardown |
| **Frontend SPA (`code/frontend/src/`)** | `App.tsx` (1,454), `api/client.ts` (623), `types/api.ts` (562), `hooks/useTelemetryWebSocket.ts` (217), `utils/{format (339), status (621)}`, `styles/console.css` (3,518), `11` layout/view components + `9` modal dialogs + `8` test files | `39` src files | React 19 + TypeScript + Chart.js + Lucide operator console |
| **Deploy & Scripts** | `deploy/common/{deploy_helpers.py, launcher_check.py}`, `deploy/windows/*` (10 files), `deploy/linux/*` (7 files), `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`, `code/scripts/run_all_checks.{ps1,sh}`, `.github/workflows/ci.yml` | `24` files | Windows Inno Setup + Scheduled Tasks + PowerShell helpers, Linux `.service.in` systemd + udev + bash installer/uninstaller |
| **Tests & Docs** | `code/tests/` (`49` `test_*.py` modules + `conftest.py` + `fixtures/`), `README.md`, `docs/*.md` (`5` files), `code/.env.example` | `58` files | Backend pytest (`634` tests w/ E2E), frontend Vitest (`8` suites), user/architecture/threat/deploy docs |

---

## 2. API Surface & Database Schema Inventory

- **FastAPI Routes (`42` total routes; `38` explicit `@fastapi_app.*` decorators + FastAPI `/docs`, `/redoc`, `/openapi.json` + `/docs/oauth2-redirect` + `/assets` mount):**
  - `24 GET` total (`16 AuthDep`: `/capabilities`, `/summary`, `/events`, `/events/integrity`, `/devices/connected`, `/scanner/rules`, `/storage/results`, `/quarantine`, `/audit`, `/database/backups`, `/policy/whitelist`, `/policy/status`, `/reports/incident/pdf`, `/reports/events.csv`, `/reports/events.json`, `/analytics/activity`; `4` open SPA/probe: `/`, `/favicon.ico`, `/api/v1/health`, `/api/v1/auth/session`; plus `4` OpenAPI/Swagger routes).
  - `14 POST` total (`2` auth: `/auth/launch-ticket` requiring API token, `/auth/session` requiring ticket/token/cookie+Origin; `12 AuthDep`: `/events`, `/devices/block`, `/devices/allow`, `/devices/scan`, `/storage/scan`, `/quarantine`, `/quarantine/{record_id}/restore`, `/database/backup`, `/database/restore`, `/system/retention/purge`, `/policy/whitelist`, `/policy/mode`).
  - `3 DELETE` (`AuthDep`): `/events`, `/quarantine/{record_id}`, `/policy/whitelist/{entry_id}`.
  - `1 WEBSOCKET`: `/api/v1/ws/telemetry` (origin/Host guarded `1008`, session cookie or first-frame token `4401`).
- **Database Schema (`SCHEMA_VERSION = 4` in `code/usb_analyzer/core/migrations.py`, `9` tables):**
  - `events`, `whitelist`, `session_allows`, `policy_settings`, `quarantine_records` (+v4 state machine columns), `file_scans`, `file_analyses`, `audit_log`, `event_chain_anchors` (new in v4), plus composite indexes (`idx_events_device_time`, `idx_events_sev_type_time`, `idx_quarantine_status_created`, `idx_anchors_event`).

---

## 3. Feature-to-Stack Dependency Matrix

| Feature | Frontend Entry | API Route | Service / Core | DB Tables | OS Integration | Tests & Docs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Session Auth & Launch** | `client.ts` (`takeLaunchTicketFromLocation`) | `POST /auth/launch-ticket`, `POST`/`GET /auth/session` | `api/security.py`, `service.py` | — (in-memory tickets, `.api_token`) | `win32security` / `icacls` / `0600` | `test_api_security.py`, `test_api.py`, `client.test.ts` (docs drift `SameSite=Lax`) |
| **USB Device Discovery** | `OverviewSection`, `InspectionSection` (`Devices`) | `GET /devices/connected`, `POST /devices/scan`, `GET /summary` | `monitor.py`, `windows.py`, `linux.py`, `fingerprint.py` | `events`, `policy_settings` (heartbeat) | Windows SetupAPI/cfgmgr32/WMI; Linux sysfs/`pyudev`/mounts | `test_windows_*`, `test_linux_*`, `test_fingerprint.py`, `test_device_monitor.py` |
| **HID / BadUSB Defense** | `ThreatAlertDecisionDialog`, `CommandSidebar` | `POST /devices/block`, `POST /devices/allow`, `GET /capabilities` | `hid_detector/{detector,tracker}.py`, `policy/engine.py` | `events`, `policy_settings` (`console_hid_*`) | Windows `WM_INPUT` (`user32.dll`); Linux `evdev` (`/dev/input/event*`) | `test_hid_detector.py` (57% cov), `test_hid_lockout_regressions.py` |
| **Policy & Containment** | `WhitelistDialog`, `WhitelistPolicyCard`, `DeviceInspectionDialog` | `GET/POST/DELETE /policy/*`, `POST /devices/{block,allow}` | `policy/{engine,store,enforcement,models}.py` | `whitelist`, `session_allows`, `policy_settings`, `audit_log` | Windows `pnputil` + `cfgmgr32`; Linux `/sys/bus/usb/devices/*/authorized` | `test_policy.py`, `test_windows_enforcement_results.py`, `test_uasp_device_identity_api.py` |
| **Storage Scan & YARA/AV** | `InspectionSection` (`Files`), `FileForensicDialog` | `POST /storage/scan`, `GET /storage/results`, `GET /scanner/rules` | `storage_scanner/{service,scanner,signatures,analyzer}.py` | `events`, `file_scans`, `file_analyses` | Win32 ADS, `WinVerifyTrust`, Defender/ClamAV CLI | `test_scanner_*`, `test_signatures.py`, `test_storage_*` (**Monitor broken `AUD-SEC-001`**) |
| **Quarantine Vault** | `InspectionSection` (`Quarantine Vault`), `QuarantineConfirmDialog` | `GET/POST /quarantine`, `POST /restore`, `DELETE /{id}` | `storage_scanner/quarantine.py` | `quarantine_records`, `file_scans`, `file_analyses`, `audit_log` | Windows reparse checks / ACLs; POSIX `0600` | `test_quarantine.py`, `test_data_integrity_quarantine.py`, `test_restore_target_hardening.py` |
| **DB Integrity & Recovery** | `SettingsDialog`, `BackupResultDialog`, `ConfirmActionDialog` | `GET /events/integrity`, `GET/POST /database/*`, `POST /system/retention/purge` | `core/database.py`, `core/migrations.py` | All `9` tables | SQLite WAL online backup + `os.replace` | `test_database.py`, `test_data_integrity_{api,migrations,restore}.py`, `test_restore_rejects_foreign_schema_objects.py` |
| **Telemetry & Reporting** | `InspectionSection`, `ActivityTimelineCard`, `ToastStack` | `GET /events`, `DELETE /events`, `GET /analytics/activity`, `GET /reports/*`, `WS /ws/telemetry` | `reports/{common,incident_pdf}.py`, `core/api_client.py`, `core/spool.py` | `events`, `audit_log`, `file_*`, `event_spool.db` | Offline spool DB, Windows Toast (opt-out env) | `test_reports.py`, `test_report_and_contract_integrity.py`, `test_e2e_browser.py` (**E2E FAIL**) |

---

## 4. Shared Architectural Contracts (`core/contracts.py`) Audit

| Contract (`contracts.py`) | Expected Role | Verification Finding |
| :--- | :--- | :--- |
| **`EnforcementStatus`** (`10` values) & **`EnforcementResult`** (`L20-64, 70-96`) | Distinguish requested, attempted, reboot, unverified, elevation-required, unavailable, and OS-confirmed blocks; prevent false `"blocked": true` | Backend blockers & `PolicyEngine` use `EnforcementResult` cleanly; **GAP:** `GET /api/v1/summary` (`api/main.py:864-878`) omits `enforcement_status` on `SummaryDevice`, causing `status.ts:175-186` to collapse `"Isolated"`, `block_requires_reboot`, `block_pending`, and `unavailable` into `"unverified"`. Also `reports/common.py:190` and `incident_pdf.py:809` still bypass `_BLOCK_ACTION_BY_STATUS`. |
| **`ScanClassification`** (`8` values, `L109-163`) | Enforce `normalize_scan_classification()` mapping unknowns to `error` (never `clean`) and aggregate via `worst_scan_classification()` | Core scanner & API results honor C4; **GAP 1:** `StorageScanService` (`service.py:44`) puts `EXCLUDED` into `_SAFE_AGGREGATES` (`verdict="SAFE"` on `System Volume Information`); **GAP 2:** Trailing corrupt TAR -> `clean` (`AUD-SCAN-001`); **GAP 3:** `InspectionSection.tsx:962-972` collapses `"untrusted"` into `"SUSPICIOUS"`. |
| **`QuarantineState`** (`6` values, `L166-181`) | State transitions `pending -> quarantined -> restoring -> restored/deleted/failed` | `quarantine_file()` & `restore_file()` (`NEW-02`) follow C1 safely; **GAP:** `delete_record()` unlinks before commit without a lock, and `_reconcile_restoring()` trusts unvalidated SQLite paths (`A10-12`). |
| **`VolumePresence`** (`4` values, `L184-190`) | Represent `mounted` / `previously_mounted` / `disconnected` / `blocked` volume states | **`VERIFIED_FAIL` (Dead Contract):** Exported in `contracts.py:200` and mirrored in `frontend/src/types/api.ts:73`, **never imported, populated, or read anywhere in backend or frontend**. |

---

## 5. Primary Structural Weaknesses & Architectural Coupling

1. **Broken Split-Process Storage Scan Persistence (`AUD-SEC-001`):** Fixing `A10-02` (`c3f77a3`) severed the only path (`POST /api/v1/events` -> `_persist_scan_if_completed`) by which the Monitor daemon persisted `StorageScanService` findings into SQLite `file_scans`/`file_analyses`, leaving `StorageScanService` writing `scan.completed` into an unpersisted event sink.
2. **Process-Local State Split Across API & Monitor:** While `PolicyEngine` successfully shared mode/blocked/console-HID state via SQLite `policy_settings`, `StorageScanService` (`_volume_manifests`, `_last_scan_times`) and `BadUsbDetector` (`_recent_hid_devices`, `_trackers_by_device`) remain process-local in-memory structures, causing scan diffing and tracker state divergence between API and Monitor.
3. **Weak Cross-Process Write Locking on DB Restore:** `api/main.py:1761` holds `EventStore._lock` in-process during `restore_backup_detailed()`, providing no file/OS lock against concurrent `WhitelistStore`, `QuarantineVault`, or detached Monitor writes between checkpoint and `os.replace()`.
4. **Short-Circuit Parent Canonicalization (`AUD-WIN-001`):** Returning early on `USBSTOR\` / `&MI_xx` in `_ensure_enforceable_device_id()` (`api/main.py:415`), ignoring canonicalization in `StorageScanService` (`SCSI\DISK`) and `POST /policy/whitelist`, and storing `serial_number=None` in `_blocked` create brittle asymmetric behavior between physical parent `USB\...` and storage child `SCSI\DISK...` / `USBSTOR\...`.
5. **Unpooled Connection Explosion & Async Blocking (`AUD-PERF-001`):** `sqlite_connection()` opens/configures/commits/closes a fresh SQLite connection on every policy/heartbeat/summary query, compounding hot-route overhead and leaving synchronous disk/SQLite calls inside `async def` handlers (`_content_security_policy`, WS auth, `/quarantine`, backups, `lifespan`).
