# 12 — Performance, Resource Boundaries, Concurrency, and Runtime Reliability Audit

## 1. Realistic Worst-Case Boundary Analysis (Section 14)

| Boundary Scenario | Current Implementation Limit / Behavior | Classification | Evidence |
| :--- | :--- | :---: | :--- |
| **Thousands of files (`>1,000` / `100k`)** | Bounded by `scan_max_files = 100,000` & `scan_analysis_limit = 1,000` (worst-first rank kept in `file_analyses`; `files_analysis_truncated` set). | **Performance Concern** | `core/config.py:148-151`, `scanner.py:294-340` *(note: files beyond top 1,000 are not in SQLite `file_analyses` -> C5 recorded-scan auth unavailable for truncated low-score files)*. |
| **Large files (`>16 MiB`..`1 GiB`) & Multi-GB ISOs** | Streams `1 MiB` sliding windows (`64 KiB` overlap) with `Deadline` check per chunk; caps at `1 GiB` clearing hashes & marking `partially_scanned` + `FLAG_DISK_IMAGE`. | **VERIFIED_PASS (Reproducible)** | `signatures.py:677-793`, `analyzer.py:421-428`. |
| **Extremely large TAR declared members (`A10-06`)** | `tarfile` `mode="r|*"` `tf.next()` executes CPython `_Stream.seek()` skipping unread member bytes in `10 KiB` chunks with **zero `Deadline`, `CancelToken`, or size cap**; PAX/`L`/`K` headers allocate `_block(self.size)` eagerly. | **Reproducible Defect (`AUD-SCAN-001`)** | `probe_3`: `64 MiB` `.tar.gz` with `0.05s` budget took **`12.179s` (243x overrun)**! |
| **Corrupted archives** | Encrypted/corrupt ZIP (`<0` or EOCD) marks `unable_to_scan`; **valid first TAR entry + trailing garbage returns `None` (`clean`)**; `tarfile` 513th corrupt entry swallowed; `_proc_gnusparse_10` raises unhandled `ValueError`. | **Reproducible Defect (`AUD-SCAN-001`)** | `probe_3`: `trailing_corrupt.tar` -> **`clean` (`flags=[]`)**. |
| **Nested archives (`0`-byte fanout)** | `archive_max_depth = 3` (`512` members/level), but `ctx.members_scanned` is per-archive rather than global — `512^2` tiny members spin until 300s `file_time_budget_seconds`. | **Potential Defect (Code Analysis)** | `signatures.py:1016, 1062, 1144`. |
| **Excluded folder bypass (`System Volume Information`)** | Folder name excluded at any depth; `StorageScanService` classifies `EXCLUDED` inside `_SAFE_AGGREGATES` (`verdict="SAFE"`). | **Reproducible Defect (`AUD-SCAN-002`)** | `probe_7`: `System Volume Information\evil.ps1` -> **`SAFE` / `Verified Clean`**. |
| **Disconnected USB drives mid-scan** | `not root.exists()` cancels scan (`cancelled=True`, never `clean`); mid-scan unmount sets `volume_disconnected`. | **VERIFIED_PASS** | `scanner.py:581-585, 614-618`. *(Entry stat `OSError` at `:604-607` omits directory/225 tag -> `clean`.)* |
| **NTFS folder mount points** | Rejected by `_is_reparse_point` (`0x400`) & `SYSTEMDRIVE` check across API, scanner, service, and quarantine. | **Potential Defect (`AUD-WIN-001`)** | `windows.py:678-688`, `scanner.py:942-946`, `api/main.py:384-392`. |
| **Windows UASP `SCSI\DISK` & `pnputil` failure** | `StorageScanService` auto-block passes raw `SCSI\DISK` -> `UNAVAILABLE`; `reconcile_whitelist_entry` orphans `SCSI\DISK` & ignores serial-bound blocked rows. | **Reproducible Defect (`AUD-WIN-001`)** | `probe_final` + `storage_scanner/service.py:531`. |
| **Worker termination / Service Stop** | `service.py:585` invokes Win32 `TerminateProcess` (and `UsbAnalyzerDeploy.psm1:346` uses `Stop-Process -Force`), skipping monitor `finally:` heartbeat `"stopped"` & spool flush. | **Reproducible Defect (Source Confirmed)** | `service.py:585`, `windows.py:1744-1763, 1828-1835`. |
| **Process crash mid-quarantine/restore** | `QuarantineVault` transitions `PENDING`/`RESTORING` safely **on normal flows**, **but** `reconcile()` trusts unvalidated SQLite `quarantine_path` (`A10-12`); `delete_record` unlinks pre-commit without lock. | **Reproducible Defect (`AUD-DB-001`)** | `probe_4`: external file deleted during `vault.reconcile()`. |
| **Database contention during DB restore** | `api/main.py:1761` locks `EventStore._lock` in-process only; concurrent `WhitelistStore`, `QuarantineVault`, or detached Monitor processes are NOT locked between checkpoint & `os.replace`. | **Potential Defect (`AUD-DB-002`)** | `api/main.py:1761`, `database.py:1200-1201`. |

---

## 2. API Latency & Async Event-Loop Blocking Analysis (`AUD-PERF-001` / `A11-02`)

- **Measured Latency (`probe_6`, 0-event empty DB):** `GET /api/v1/capabilities` = **`44.07 ms`**; `GET /api/v1/summary` = **`16.41 ms`** (plus creates `quarantine_dir` on disk during `GET`!). Under 1,250+ events and modal-triggered 11-request `runCoreRefresh`, delays compound to multiple seconds, directly contributing to the A11 >5s modal-hide timeout when `App.tsx` handlers `await refreshAll()`.
- **Root Causes on Hot Endpoints:**
  1. **Unpooled Fresh SQLite Connects:** `sqlite_connection()` (`migrations.py:87-102`) executes `sqlite3.connect()` + WAL/synchronous/temp_store PRAGMAs + `commit()`/`close()` on every single read helper. `_sync_policy_mode(rt)` (`api/main.py:322-335`) invokes `refresh_shared_state()` cleanly after 1s TTL -> opening `1–2` extra SQLite connections on `/summary` and `/capabilities`.
  2. **`/capabilities` Multi-Probe Tax (`capabilities.py:177-208, 1054, 1095`):** Executes `read_monitor_heartbeat()` (SQLite connect), double JSON parse of `service_pids.json`, `3–4` separate `psutil.Process` calls (`cmdline()`, `create_time()`), `PRAGMA integrity_check`, and `OfflineEventSpool(spool_dir)` (if `event_spool.db` exists: DDL + `COUNT(*)`), plus Linux `/proc/self/mountinfo` & `os.access` scans.
  3. **`/summary` 10,000-Row Fetch (`api/main.py:836-840`):** Loads up to `10,000` `DeviceEvent` models and `10,000` `QuarantineRecord` models into Python on every poll despite SQL `get_summary_counts()` already existing.
  4. **Sync Calls Still Inside `async def` Handlers:**
     - `security_headers_and_origin_guard` (`api/main.py:650-651`) -> `_content_security_policy()` executes `dist_index_path.stat()` on the event loop on **every** HTTP request.
     - `isolate_file_to_quarantine` (`1484-1489`) runs `_sync_policy_mode(rt)` synchronously before `to_thread`.
     - `websocket_telemetry_endpoint` (`890-899`) -> `authenticate_websocket_connection` (`security.py:660-705`) executes synchronous `.api_token` `stat()` / rotation (`ensure_api_token` + `icacls`/`win32security`) on the event loop.
     - `create_database_backup` (`1689-1691, 1735`) & `restore_database_backup` (`1749-1751`) execute synchronous `resolve()`, `mkdir()`, `is_file()`, and `stat()` on the event loop.
     - `lifespan` (`565-615`) executes startup `purge_older_than()` and shutdown `storage_scan_service.close()` / `inventory_service.close()` synchronously.
- **Positive Reliability Gains Kept Intact:**
  - Duplicate Monitor spawn blocked by `service_lock` (`process_lifecycle.py`) & `RUNNING`/`STALLED` check (`service.py:478`).
  - `WS 4401` retry-once (`renewedSinceLastAuth`) + single-flight `sessionPromise` in `client.ts` prevents 11x `401` stampedes and infinite WS reconnect storms (`ISS-UI-05`).
  - `storage_scanner/service.py` uses bounded `ThreadPoolExecutor` + `_reschedule_lock` offloading volume snapshots off `monitor.py` poll loop (`ISS-PERF-01`).
