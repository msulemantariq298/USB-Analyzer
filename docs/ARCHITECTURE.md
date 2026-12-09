# USB Analyzer v0.2.0 — System Architecture

This document describes the implemented software architecture of **USB Analyzer** (`APP_VERSION = "0.2.0"`, SQLite `SCHEMA_VERSION = 4`) as verified in `code/usb_analyzer/` and `code/frontend/`.

---

## 1. High-Level Component Topology

```text
+-----------------------------------------------------------------------------+
|                        Endpoint Hardware & OS Layer                         |
|  Windows: SetupAPI + cfgmgr32 + WMI Win32_DeviceChangeEvent / WMI fallback  |
|           Raw Input (WM_INPUT + GetRawInputDeviceInfoW), pnputil + cfgmgr32 |
|  Linux  : pyudev netlink + sysfs (/sys/bus/usb/devices) + LUKS /dev/mapper  |
|           evdev hot-plug (/dev/input/event*)                                |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                     Device Monitor Process (Out-of-Process)                 |
|  usb_analyzer.device_monitor.windows  |  usb_analyzer.device_monitor.linux  |
|                                                                             |
|  1. Hardware Fingerprinting & UASP/USBSTOR Consolidation (fingerprint.py)   |
|     - Extracts VID, PID, Revision, Composite MI_xx, real vs synthesized S/N |
|     - Resolves canonical parent USB node across USBSTOR / SCSI\DISK / LUKS  |
|     - Checks KNOWN_ATTACKER_SIGNATURES & expected_serials spoofing rules    |
|     - Flags serial_omitted_or_placeholder on empty/placeholder serials      |
|  2. Policy Evaluation (policy/engine.py, policy/enforcement.py)             |
|     - balanced (default) | enforce | audit_only -> Windows/Linux blockers   |
|     - Console HID baseline safeguard & live SQLite policy_mode / heartbeat  |
|  3. BadUsbDetector (hid_detector/detector.py, tracker.py)                   |
|     - Salted BLAKE2b scancode hashing + hDevice == 0 isolated to            |
|       "SOFTWARE\\UNATTRIBUTED_INPUT"                                        |
|     - Adaptive IKI sliding window + 8-key short robotic burst detection     |
|  4. StorageScanService (storage_scanner/service.py, scanner.py, analyzer.py)|
|     - Async queued volume inspection + read-only ThreadPoolExecutor         |
|     - yara-x (23+1 rules), 7 IOC hashes, 1 MiB->1 GiB stream, OVBA/TAR, AV  |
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
|  Uvicorn ASGI (127.0.0.1:8000, asyncio.to_thread offload for blocking I/O)  |
|  - Strict Loopback Origin / Port / Fetch-Metadata Guard (api/security.py)   |
|  - HMAC TTL Session Cookie (HttpOnly; SameSite=Strict) + X-CSRF-Token / API |
|  - 37 /api/v1 routes (18 GET, 15 POST incl. /auth/logout, 3 DELETE, 1 WS)     |
|  - QuarantineVault (O_EXCL + fsync + SHA-256 + local target_dir restore)    |
|  - Report Builders (CSV formula-safe export, JSON, Vector PDF-1.4)          |
|  - Static File Host (/assets + / -> code/usb_analyzer/api/static/dist/)     |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                SQLite v4 Persistence (data/usb_analyzer.db)                 |
|  WAL mode (PRAGMA journal_mode=WAL, synchronous=NORMAL, foreign_keys=ON)    |
|  Downgrade guard raises RuntimeError if DB user_version > SCHEMA_VERSION (4)|
|  9 Tables: events, file_scans, file_analyses, quarantine_records,           |
|            audit_log, whitelist, policy_settings, session_allows,           |
|            event_chain_anchors                                              |
+-----------------------------------------------------------------------------+
```

---

## 2. Module Responsibilities

| Package / Module | Purpose |
| :--- | :--- |
| `usb_analyzer.core.config` | Deterministic path resolution (`Settings`, `USB_ANALYZER_*` env vars, safe `balanced` default, restrictive `win32security` SID DACLs + `icacls` fallback) |
| `usb_analyzer.core.migrations` | Idempotent DDL migrations (`SCHEMA_VERSION = 4`), `CANONICAL_TABLES` (`9` tables), schema downgrade guard (`RuntimeError`), composite indexes, `sqlite_connection()`, SHA-256 `compute_record_hash()` |
| `usb_analyzer.core.database` | `EventStore` (parameterized `json_each` `add_many`, pagination, full-DB `get_summary_counts`, chain verify, anchored retention purge) & `DatabaseBackupManager` (WAL-checkpointed clean backup, staged hash-chain restore verification) |
| `usb_analyzer.core.spool` & `api_client` | Bounded FIFO `OfflineEventSpool` (`event_spool.db`) + `ResilientEventSink` with exponential backoff (`0.2s` base, `2.0s` cap, `3` attempts) |
| `usb_analyzer.core.capabilities` | Truthful capability probe (`collect_system_capabilities`) inspecting OS, privileges, SetupAPI/WMI/`pyudev`/`evdev`, YARA-X, AV binaries, DB health, monitor heartbeat (`monitor_heartbeat`), spool depth, and WebSocket count |
| `usb_analyzer.core.logging_config` | Separated JSON rotating logs (`usb-analyzer-api.log`, `monitor.log`, `5 MiB` x `5`) + boot logs + console formatting |
| `usb_analyzer.device_monitor` | OS inventory providers (`windows.py` SetupAPI/`cfgmgr32`/WMI STA, `linux.py` `pyudev`/sysfs/LUKS), polling/event diffing (`monitor.py`), identity & spoof fingerprinting (`fingerprint.py`) |
| `usb_analyzer.hid_detector` | x64-typed `WindowsRawInputBackend`, hot-plug `LinuxEvdevBackend`, `NullHidBackend`, `"SOFTWARE\\UNATTRIBUTED_INPUT"` (`hDevice == 0`) isolation, `KeystrokeDynamicsTracker` |
| `usb_analyzer.storage_scanner` | `SignatureEngine` (`yara-x` `23` detection + `1` internal rule, `_HEADER_BYTES = 40 KiB` for ISO-9660, `1 MiB` sliding-window streaming up to `1 GiB`, MS-OVBA macro extraction, bounded `.zip`/`.tar`/`.tgz`/`.tar.bz2`/`.tar.xz`/OOXML with corrupt TAR tail failure, encrypted/corrupt fail-closed flagging), `scanner.py` (NTFS ADS, offline Authenticode metadata, excluded folders never emit `"SAFE"`, opt-in Host AV `MpCmdRun.exe`/`clamscan`), `StorageScanService` (`_state_lock` guarded async queue), `QuarantineVault` |
| `usb_analyzer.policy` | `PolicyEngine` (`balanced`, `enforce`, `audit_only`, wired `console_hid_self_protect`), `WhitelistStore`, `WindowsPnpUtilBlocker` (`pnputil` + `cfgmgr32`), `LinuxSysfsBlocker` |
| `usb_analyzer.api` | FastAPI `create_app()`, `ApiRuntime` (cached `SignatureEngine`, `15s` TTL AV probe, `scan_mutex`), `asyncio.to_thread` offload, `security.py`, `schemas.py`, `ConnectionManager`, static Vite `dist/` |
| `usb_analyzer.reports` | Telemetry aggregation (`classify_file_risk_verdict`, `format_scan_file_csv_row`), formula-safe CSV builder, pure-Python PDF-1.4 vector report generator |
| `usb_analyzer.service` | Cross-platform detached service manager (`start`, `stop`, `status`, `open`) with fail-closed PID cmdline verification on shutdown (`service_pids.json`), `.api_token` bootstrap |

---

## 3. SQLite v4 Persistence Schema

All connections open with `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, and `PRAGMA synchronous = NORMAL` inside `sqlite_connection()` (`contextlib.closing` + explicit `commit()` / `rollback()`). Opening a database created by a newer schema (`user_version > 4`) raises `RuntimeError` rather than silently downgrading.

### Tables (`code/usb_analyzer/core/migrations.py`, `9` Canonical Tables)

1. **`events`**: `id`, `time`, `device_id`, `source`, `severity`, `event_type`, `details`, `scan_id`, `app_version`, `prev_hash`, `record_hash`. Indexes: `idx_events_time`, `idx_events_device_id`, `idx_events_severity`, `idx_events_event_type`, `idx_events_scan_id`, plus v3 composite indexes `idx_events_device_time (LOWER(device_id), time DESC)` and `idx_events_sev_type_time (severity, event_type, time DESC)`. Batch inserts (`EventStore.add_many`) use parameterized `json_each(?)` lookups and canonical SHA-256 hash chaining.
2. **`file_scans`**: `scan_id`, `event_id`, `device_id`, `volume_path`, `started_at`, `completed_at`, `files_scanned`, `flagged_count`, `max_risk_score`, `volume_risk_level`, `rule_set_version`, `errors_json`. Indexes: `idx_file_scans_device_id`, `idx_file_scans_started_at`.
3. **`file_analyses`**: `id`, `scan_id`, `device_id`, `path`, `size_bytes`, `sha256`, `md5`, `file_type`, `entropy`, `risk_score`, `risk_level`, `classification`, `confidence`, `flags_json`, `risk_factors_json`, `metadata_json`, `yara_matches_json`, `change_status`, `scanned_at`. Indexes: `idx_file_analyses_scan_id`, `idx_file_analyses_device_id`, `idx_file_analyses_risk_score`, `idx_file_analyses_sha256`.
4. **`quarantine_records`**: `id`, `original_path`, `original_filename`, `volume_path`, `device_id`, `quarantine_path` (`UNIQUE`), `sha256`, `size_bytes`, `quarantined_at`, `threat_classification`, `confidence`, `evidence_json`, `reason`, `status` (`pending` | `quarantined` | `restoring` | `restored` | `deleted` | `failed`), `restored_at`, `deleted_at`, plus v4 state-machine columns (`state_changed_at`, `source_removed`, `restore_target`, `last_error`, `scan_id`, `file_analysis_id`, `authorization`). Indexes: `idx_quarantine_status`, `idx_quarantine_device_id`, plus v3 composite `idx_quarantine_status_created (status, quarantined_at DESC)`. Managed solely by `migrations.py`.
5. **`audit_log`**: `id`, `time`, `actor`, `action`, `target_type`, `target_id`, `status`, `details_json`. Indexes: `idx_audit_log_time`, `idx_audit_log_action`.
6. **`whitelist`**: `id`, `name`, `serial_number`, `vendor_id`, `product_id`, `device_id`, `created_at`, `notes`.
7. **`policy_settings`**: Generic key/value metadata shared across API & monitor processes (`policy_mode`, `monitor_heartbeat`).
8. **`session_allows`**: Temporary "Let It Run" overrides with automatic TTL expiration (`session_ttl_hours = 24.0`) and removal on disconnect.
9. **`event_chain_anchors`**: `id`, `created_at`, `event_id`, `anchored_prev_hash`, `deleted_count`, `reason` (added in v4 to preserve verifiable SHA-256 chain continuity across retention purges without re-hashing surviving events).

---

## 4. Windows SetupAPI + `cfgmgr32` & WMI COM STA Event Fallback

- Primary discovery uses Win32 `setupapi.dll` + `cfgmgr32.dll` (`_collect_devices_setupapi`, bypassing slow WMI inventory polling) alongside `CM_Get_Parent` ancestor walking for UASP `SCSI\DISK` & `USBSTOR` volumes and NTFS folder mounts.
- Hardware arrival/removal uses WMI `Win32_DeviceChangeEvent` inside a COM STA background thread (`usb-wmi-events`) with a `0.15s` debounce window and automatic interval polling fallback (`1.0s` default) when WMI notifications are unavailable.
- Port enforcement via `WindowsPnpUtilBlocker` probes `cfgmgr32` `CM_Locate_DevNodeW` / `CM_Get_DevNode_Status` before/after execution and validates multi-locale failure tokens.

---

## 5. FastAPI Endpoints & Frontend Console Architecture

### HTTP & WebSocket Routes (`prefix = /api/v1`, `37` routes: `18 GET + 15 POST + 3 DELETE + 1 WS`)

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /`, `/favicon.ico`, `/assets/*` | Origin/Fetch guard | Serves offline Vite bundle + local WOFF2 fonts (bare `/` shows `"Session required"` without a ticket or valid cookie) |
| `GET /api/v1/health` | Unauthenticated liveness | Returns `status`, `app_version`, `schema_version`, `database_ok`, `integrity` |
| `GET /api/v1/auth/session` | Same-origin / non-cross-site | Read-only probe of the current session; never sets a cookie |
| `POST /api/v1/auth/launch-ticket` | API token | Mints a one-time launch ticket (default TTL 120 s) used to open `/#launch=<ticket>` |
| `POST /api/v1/auth/session` | Launch ticket, API token, or valid session | Redeems `#launch=<ticket>` (single use) or renews the session; sets the HMAC TTL-bound `HttpOnly; SameSite=Strict` cookie + `csrf_token` |
| `POST /api/v1/auth/logout` | Required (`AuthDep`) | Revokes the active cookie session, clears the session cookie, and closes its WebSockets (`4401`) |
| `GET /api/v1/capabilities` | Required (`AuthDep`) | Live `SystemCapabilities` (uses cached `SignatureEngine` & 15s AV probe + `monitor_heartbeat`) |
| `GET /api/v1/summary`, `/analytics/activity` | Required (`AuthDep`) | Full-DB telemetry summary (`store.get_summary_counts()`) + chart buckets |
| `GET /api/v1/events`, `/events/integrity` | Required (`AuthDep`) | Paginated filtered events (`limit <= 2000`, case-insensitive `LIKE %search%` matching across device ID/type/details) + hash chain check |
| `POST /api/v1/events`, `DELETE /api/v1/events?confirm=true` | Required + Rate-limited on DELETE | Ingests telemetry & broadcasts over WS / clears log with `audit_log` entry |
| `GET /api/v1/devices/connected`, `POST /devices/{scan,block,allow}` | Required | Live USB discovery & explicit PnP/sysfs enforcement / temporary session allow |
| `GET /api/v1/scanner/rules`, `/storage/results`, `POST /storage/scan` | Required | Lists YARA-X rules & scan analyses / runs serialized (`scan_mutex`) removable media scan |
| `GET /api/v1/quarantine`, `POST /quarantine`, `POST /quarantine/{id}/restore`, `DELETE /quarantine/{id}` | Required + Rate-limited | Reversible isolation vault (`QUARANTINED`/`RESTORED` committed before unlink) with validated local-directory `target_dir` restore |
| `GET /api/v1/audit` | Required | Lists operator and system audit trail (`audit_log`) |
| `GET /api/v1/database/backups`, `POST /database/backup`, `POST /database/restore` | Required | Lists `<data_dir>/backups/*.db`, creates clean WAL-checkpointed backup, restores verified backup (rejecting broken hash chains with HTTP `422` unless `allow_broken_chain=true`, and hardening backup filenames) |
| `POST /api/v1/system/retention/purge` | Required + Rate-limited | Purges events older than `retention_days` (`1..3650`), records `event_chain_anchors` & audit trail |
| `GET/POST/DELETE /api/v1/policy/{whitelist,status,mode}` | Required | Whitelist CRUD & live SQLite policy mode synchronization (`enforce`/`balanced`/`audit_only`) |
| `GET /api/v1/reports/{events.csv,events.json,incident/pdf}` | Required (`AuthDep`) | Authenticated Blob-downloaded CSV (formula-safe), JSON, and PDF-1.4 incident reports (with truthful `EnforcementStatus` wording & window disclosures) |
| `WS /api/v1/ws/telemetry` | Origin + Cookie/CSRF or API token | Real-time telemetry stream (`{type: "auth", csrf_token}` 1st-frame handshake for browser sessions; `4401` on auth failure/renewal/logout; `1008` on Host/Origin/Fetch policy violation) |

### Frontend (`code/frontend/`)
- React 19 + TypeScript 5.7 (`strict: true`) + Vite 6 + Chart.js 4.4 + Lucide React + `@fontsource/montserrat` & `@fontsource/jetbrains-mono` local WOFF2 fonts (`code/usb_analyzer/api/static/dist`).
- Enforces Biome `noDangerouslySetInnerHtml`, preserves failed modal errors inline without closing dialogs, provides Light/Dark/System theme persistence (`localStorage` + `matchMedia` + `<meta name="color-scheme">`), first-run onboarding guide, WCAG 2.2 AA contrast (`#b92b17` danger fill `6.14:1` white text; `#f0422a` Pachino Red accent with `#0b140f` dark ink `4.92:1`; dark `--loden-text: #8ad4ac` `7.60:1`–`9.61:1`), `inert` collapsed sidebar, `.table-responsive` scroll wrappers, and settings controls for SQLite backup/restore & event retention cleanup.
