# USB Analyzer v0.2.0 — System Architecture

This document describes the implemented software architecture of **USB Analyzer** (`APP_VERSION = "0.2.0"`, SQLite `SCHEMA_VERSION = 2`) as verified in `code/usb_analyzer/` and `code/frontend/`.

---

## 1. High-Level Component Topology

```text
+-----------------------------------------------------------------------------+
|                        Endpoint Hardware & OS Layer                         |
|  Windows: WMI (Win32_PnPEntity / Win32_DeviceChangeEvent / Win32_DiskDrive) |
|           Raw Input (WM_INPUT + GetRawInputDeviceInfoW), pnputil.exe        |
|  Linux  : sysfs (/sys/bus/usb/devices) + pyudev, evdev (/dev/input/event*)  |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                     Device Monitor Process (Out-of-Process)                 |
|  usb_analyzer.device_monitor.windows  |  usb_analyzer.device_monitor.linux  |
|                                                                             |
|  1. Hardware Fingerprinting (fingerprint.py)                                |
|     - Extracts VID, PID, Revision, Composite MI_xx, real vs synthesized S/N |
|     - Checks KNOWN_ATTACKER_SIGNATURES & serial-spoofing vs WhitelistStore  |
|  2. Policy Evaluation (policy/engine.py, policy/enforcement.py)             |
|     - enforce | balanced | audit_only -> WindowsPnpUtilBlocker/LinuxSysfs   |
|  3. BadUsbDetector (hid_detector/detector.py, tracker.py)                   |
|     - Salted BLAKE2b scancode hashing + IKI timing sliding window           |
|  4. StorageScanService (storage_scanner/service.py, scanner.py, analyzer.py)|
|     - Incremental manifest diff + read-only 2-worker ThreadPoolExecutor     |
|     - VirusTotal yara-x (19 rules), 7 IOC hashes, Shannon entropy, PE/Magic |
+--------------------------------------+--------------------------------------+
                                       |
                                       v  ResilientEventSink + ApiEventClient
                        +--------------+--------------+
                        |                             |  (on HTTP 5xx/429 or
                        |  HTTP POST /api/v1/events   |   connection failure)
                        |  (X-API-Token header)       v
                        |               +-----------------------------+
                        |               | OfflineEventSpool (SQLite)  |
                        |               | spool/event_spool.db (FIFO) |
                        |               | max 5000 events / 10 MiB    |
                        |               +-----------------------------+
                        v
+-----------------------------------------------------------------------------+
|                   FastAPI Server (usb_analyzer.api.main)                    |
|  Uvicorn ASGI (127.0.0.1:8000)                                              |
|  - Origin / Sec-Fetch-Site / Security Header Middleware (api/security.py)   |
|  - Session Cookie (HttpOnly; SameSite=Lax) + X-CSRF-Token & X-API-Token     |
|  - Authenticated WebSocket Hub (/api/v1/ws/telemetry)                       |
|  - QuarantineVault (O_EXCL + fsync + SHA-256 verification)                  |
|  - Report Builders (CSV formula-safe export, JSON, Vector PDF-1.4)          |
|  - Static File Host (/assets + / -> code/usb_analyzer/api/static/dist/)     |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                SQLite v2 Persistence (data/usb_analyzer.db)                 |
|  WAL mode (PRAGMA journal_mode=WAL, synchronous=NORMAL, foreign_keys=ON)    |
|  Tables: events, file_scans, file_analyses, quarantine_records, audit_log,  |
|          whitelist, policy_settings, session_allows                         |
+-----------------------------------------------------------------------------+
```

---

## 2. Module Responsibilities

| Package / Module | Purpose |
| :--- | :--- |
| `usb_analyzer.core.config` | Deterministic path resolution (`Settings`, `USB_ANALYZER_*` env vars, `.env` loading, repo-root vs OS app-data fallback) |
| `usb_analyzer.core.migrations` | Idempotent DDL migrations (`SCHEMA_VERSION = 2`), `sqlite_connection()` using `contextlib.closing` + explicit commit/rollback, SHA-256 `compute_record_hash()` |
| `usb_analyzer.core.database` | `EventStore` (events, pagination, chain verification, scan summaries, file analyses, audit logs, retention pruning) & `DatabaseBackupManager` (online `sqlite3.Connection.backup()`, integrity checks) |
| `usb_analyzer.core.spool` & `api_client` | Bounded FIFO `OfflineEventSpool` (`event_spool.db`) + `ResilientEventSink` with exponential backoff (`0.2s` base, `2.0s` cap, `3` attempts) |
| `usb_analyzer.core.capabilities` | Runtime truthfulness probe (`collect_system_capabilities`) inspecting OS, privileges, WMI/pyudev/evdev, YARA-X, AV binaries, DB health, spool depth, and WebSocket count |
| `usb_analyzer.core.logging_config` | Structured JSON file logging (`5 MiB` rotation, `5` backups) + console formatting |
| `usb_analyzer.device_monitor` | OS inventory providers (`windows.py`, `linux.py`), polling/event diffing (`monitor.py`), identity & spoof fingerprinting (`fingerprint.py`) |
| `usb_analyzer.hid_detector` | `WindowsRawInputBackend`, `LinuxEvdevBackend`, `NullHidBackend`, per-device attribution, and `KeystrokeDynamicsTracker` |
| `usb_analyzer.storage_scanner` | `SignatureEngine` (`yara-x` + bounded ZIP inspection), static `analyzer.py`, read-only `scanner.py`, async worker `StorageScanService`, reversible `QuarantineVault` |
| `usb_analyzer.policy` | `PolicyEngine` (`enforce`, `balanced`, `audit_only`), `WhitelistStore`, `WindowsPnpUtilBlocker`, `LinuxSysfsBlocker` |
| `usb_analyzer.api` | FastAPI `create_app()`, `ApiRuntime`, `security.py`, `schemas.py`, `ConnectionManager`, static Vite `dist/` hosting |
| `usb_analyzer.reports` | Telemetry aggregation, verdict classification, formula-safe CSV builder, pure-Python PDF-1.4 vector report generator |
| `usb_analyzer.service` | Cross-platform detached service manager (`start`, `stop`, `status`, `open`), PID tracking (`service_pids.json`), `.api_token` bootstrap |

---

## 3. SQLite v2 Persistence Schema

All connections open with `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, and `PRAGMA synchronous = NORMAL` inside `sqlite_connection()` (`contextlib.closing` + explicit `commit()` / `rollback()`).

### Tables (`code/usb_analyzer/core/migrations.py`)

1. **`events`**:
   - Columns: `id` (PK), `time`, `device_id`, `source`, `severity`, `event_type`, `details` (JSON), `scan_id`, `app_version`, `prev_hash`, `record_hash`.
   - Indexes: `idx_events_time (time DESC)`, `idx_events_device_id`, `idx_events_severity`, `idx_events_event_type`, `idx_events_scan_id`.
   - Inserts execute inside `BEGIN IMMEDIATE`, chaining `prev_hash` from the latest `rowid` (`GENESIS_HASH = "0" * 64` for genesis) and computing canonical SHA-256 `record_hash`.
   - Retention pruning (`EventStore.purge_older_than(days)`) deletes expired rows, re-anchors surviving events from `GENESIS_HASH`, and logs an `events.purge` row in `audit_log`.
2. **`file_scans`**:
   - Columns: `scan_id` (PK), `event_id`, `device_id`, `volume_path`, `started_at`, `completed_at`, `files_scanned`, `flagged_count`, `max_risk_score`, `volume_risk_level`, `rule_set_version`, `errors_json`.
   - Indexes: `idx_file_scans_device_id`, `idx_file_scans_started_at`.
3. **`file_analyses`**:
   - Columns: `id` (PK), `scan_id`, `device_id`, `path`, `size_bytes`, `sha256`, `md5`, `file_type`, `entropy`, `risk_score`, `risk_level`, `classification`, `confidence`, `flags_json`, `risk_factors_json`, `metadata_json`, `yara_matches_json`, `change_status`, `scanned_at`.
   - Indexes: `idx_file_analyses_scan_id`, `idx_file_analyses_device_id`, `idx_file_analyses_risk_score`, `idx_file_analyses_sha256`.
4. **`quarantine_records`**:
   - Columns: `id` (PK), `original_path`, `original_filename`, `volume_path`, `device_id`, `quarantine_path` (`UNIQUE`), `sha256`, `size_bytes`, `quarantined_at`, `threat_classification`, `confidence`, `evidence_json`, `reason`, `status` (`quarantined` | `restored` | `deleted`), `restored_at`, `deleted_at`.
   - Indexes: `idx_quarantine_status`, `idx_quarantine_device_id`.
5. **`audit_log`**:
   - Columns: `id` (PK), `time`, `actor`, `action`, `target_type`, `target_id`, `status`, `details_json`.
   - Indexes: `idx_audit_log_time`, `idx_audit_log_action`.
6. **`whitelist`**:
   - Columns: `id` (PK), `name`, `serial_number`, `vendor_id`, `product_id`, `device_id`, `created_at`, `notes`.
   - Indexes: `idx_whitelist_serial`, `idx_whitelist_vid_pid`, `idx_whitelist_device_id`.
7. **`policy_settings`**:
   - Key/value persistence (`policy_mode`) shared across API and monitor processes.
8. **`session_allows`**:
   - Columns: `device_id` (PK), `granted_at`. Stores temporary "Let It Run" overrides with automatic startup/read TTL expiration (`session_ttl_hours = 24.0`) and removal on device disconnect.

---

## 4. Offline FIFO Event Spool (`OfflineEventSpool`)

When the API server is unavailable or overloaded (`httpx.TransportError`, HTTP `429`, or HTTP `5xx`), `ResilientEventSink` preserves events in `<spool_dir>/event_spool.db`:
- **Bounded Capacity**: `max_events = 5000`, `max_bytes = 10 * 1024 * 1024` (10 MiB). When full, oldest rows (`ORDER BY seq ASC`) are evicted first (`FIFO`), and individual oversized payloads exceeding `max_bytes` are rejected rather than crashing the monitor.
- **Strict FIFO Flush Ordering**: On subsequent `add()` calls, if `spool.count() > 0`, `ResilientEventSink` flushes spooled batches (`flush_batch_size = 50`) first (`peek` -> `POST /api/v1/events` -> `ack`). If backlog remains, new events enqueue behind the backlog so out-of-order delivery cannot occur.
- **Health Surface**: Exposed via `/api/v1/capabilities` under `event_queue_health` (`ACTIVE` when `0` pending; `DEGRADED` when `spooled_events > 0`).

---

## 5. Windows COM STA Isolation (`WindowsDeviceInventoryService`)

Windows WMI (`wmi` + `pywin32`) COM proxies are thread-affine and fail or leak across arbitrary Python threads unless isolated:
- `WindowsDeviceInventoryService` binds the `wmi` module on the creator thread and executes WMI queries (`Win32_PnPEntity`, `Win32_DiskDrive`, `Win32_DiskDriveToDiskPartition`, `Win32_LogicalDiskToPartition`) inside `_execute_in_com_sta()` on a dedicated single-worker `ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-wmi-sta")`.
- Each STA invocation calls `pythoncom.CoInitialize()`, executes the query, forces two `gc.collect()` passes to release COM wrappers before teardown, and calls `pythoncom.CoUninitialize()`.
- Hardware arrival/removal uses a hybrid daemon thread (`usb-wmi-events`) watching `Win32_DeviceChangeEvent` (`EventType = 2 OR 3`) with a `0.15s` debounce window; if the WMI event subscription fails, it degrades gracefully to interval polling (`1.0s` default) with a `30.0s` retry cooldown.

---

## 6. FastAPI Endpoints & Frontend Dashboard Architecture

### HTTP & WebSocket Routes (`prefix = /api/v1`)

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /` | None (Origin/Fetch guard) | Serves prebuilt React bundle `static/dist/index.html` (`503` if UI bundle is not built) |
| `GET /favicon.ico` | None | Serves inline Loden Green SVG shield icon |
| `GET /api/v1/health` | None | Returns `status`, `app_version`, `schema_version`, `database_ok`, `integrity` |
| `GET /api/v1/auth/session` | Same-origin / non-cross-site | Sets `HttpOnly; SameSite=Lax` cookie `usb_analyzer_session` and returns HMAC-bound `csrf_token` |
| `GET /api/v1/capabilities` | Read-only | Returns live `SystemCapabilities` across all 9 subsystems |
| `GET /api/v1/summary` | Read-only | Aggregates full event store telemetry, device posture, health score, and activity buckets |
| `GET /api/v1/analytics/activity` | Read-only | Time-bucketed activity counts (`range=1h\|24h\|7d\|30d`) |
| `GET /api/v1/events` | Read-only | Paginated, filtered events (`limit`, `offset`, `severity`, `search`, `event_type`) + `X-Total-Count` |
| `GET /api/v1/events/integrity` | Read-only | Runs `EventStore.verify_chain()` across stored events |
| `POST /api/v1/events` | Required | Persists device event, updates `file_scans`/`file_analyses`, broadcasts via WebSocket |
| `DELETE /api/v1/events?confirm=true` | Required + Rate-limited | Clears events after explicit `confirm=true` and records `events.clear` in `audit_log` |
| `GET /api/v1/devices/connected` | Read-only | Live OS USB inventory via WMI STA or Linux `udev`/`sysfs` |
| `POST /api/v1/devices/scan` | Required + Rate-limited | Syncs live connected USB devices into `events` |
| `POST /api/v1/devices/block` | Required + Rate-limited | Validates USB device ID and invokes `PolicyEngine.block_threat()` |
| `POST /api/v1/devices/allow` | Required + Rate-limited | Grants temporary `session_allows` override and re-enables port |
| `GET /api/v1/scanner/rules` | Read-only | Lists active YARA-X rules, `rule_set_version`, and `hash_ioc_count` |
| `POST /api/v1/storage/scan` | Required + Rate-limited | Synchronously scans verified mounted removable USB paths (blocks host/reparse paths with `403`) |
| `GET /api/v1/storage/results` | Read-only | Queries relational `file_scans` and `file_analyses` tables |
| `GET /api/v1/quarantine` | Required | Lists `QuarantineRecord` entries |
| `POST /api/v1/quarantine` | Required + Rate-limited | Isolates file from verified removable root into `QuarantineVault` (`403` in `audit_only`) |
| `POST /api/v1/quarantine/{record_id}/restore` | Required + Rate-limited | Verifies SHA-256 and restores `.quar` artifact to non-existing path on mounted USB root |
| `DELETE /api/v1/quarantine/{record_id}` | Required + Rate-limited | Permanently deletes `.quar` artifact from vault (never touches original path) |
| `GET /api/v1/audit` | Required | Lists operator and system audit trail (`audit_log`) |
| `POST /api/v1/database/backup` | Required + Rate-limited | Creates verified online SQLite backup in `<data_dir>/backups/` |
| `GET /api/v1/policy/whitelist` | Read-only | Lists whitelist entries |
| `POST /api/v1/policy/whitelist` | Required + Rate-limited | Adds/updates whitelist entry and broadcasts `whitelist_updated` |
| `DELETE /api/v1/policy/whitelist/{entry_id}` | Required + Rate-limited | Deletes whitelist entry |
| `GET /api/v1/policy/status` | Read-only | Returns active `mode` and `whitelist_count` |
| `POST /api/v1/policy/mode` | Required + Rate-limited | Persists policy mode (`enforce`, `balanced`, `audit_only`) in SQLite |
| `GET /api/v1/reports/events.csv` | Read-only | Formula-safe UTF-8 BOM CSV export (events + file analyses) |
| `GET /api/v1/reports/events.json` | Read-only | JSON forensic export |
| `GET /api/v1/reports/incident/pdf` | Read-only | Zero-dependency vector PDF-1.4 incident report |
| `WS /api/v1/ws/telemetry` | Origin + Cookie or 1st-frame auth | Real-time telemetry & in-app alert push (`ping`/`pong` keepalive) |

### Frontend (`code/frontend/`)
- Built with **React 19**, **TypeScript 5.7** (`strict: true`), **Vite 6**, **Chart.js 4.4**, **Lucide React**, and locally bundled `@fontsource/montserrat` and `@fontsource/jetbrains-mono` WOFF2 fonts (`vite.config.ts` outputs to `../usb_analyzer/api/static/dist`).
- Enforces Biome security rules (`noDangerouslySetInnerHtml`, `noDangerouslySetInnerHtmlWithChildren`) and zero external CDN requests (`test_dashboard.py` verifies `dist/index.html` and assets).
- Navigation sections: **Overview**, **Hardware & Files** (`Devices`, `Event Log`, `Files`, `Quarantine`, `Audit Trail` tabs), **Activity & Health**, **Quarantine Vault**, **Whitelist**, **Threat Matrix** (MITRE ATT&CK modal), and **Settings** (Policy Mode, System Capabilities, Online DB Backup).
