# USB Analyzer v0.2.0 — Performance Comparison Report

All measurements below were captured on the target Windows 11 Home laptop (Python `3.14.7`) comparing baseline bottlenecks recorded in the post-implementation audit against current `0.2.0` execution.

---

## Measured Before-vs-After Benchmarks

| Benchmark Operation | Pre-Remediation Baseline | Remediated `v0.2.0` Measurement | Speedup / Change | Verification Source |
| :--- | :--- | :--- | :--- | :--- |
| **Windows Live USB Inventory** | `4.76 s–6.85 s` (`WMI` query) / **`4391.0 ms`** live `use_setupapi=False` WMI baseline | **`30.86 ms`** (`_collect_devices_setupapi()` live on host `3` USB devices) | **`142.3x` faster** (`-99.3%` latency) | Live Windows hardware run (`windows.py`) |
| **`/api/v1/capabilities` Probe** | `~191.42 ms` (recompiled YARA-X per call) | **`23.66 ms`** cold / **`5.03 ms`** cached (`SignatureEngine` + `15s` TTL AV cache) | **`~38x` faster** cached | Live Windows run (`capabilities.py`, `ApiRuntime`) |
| **Storage Malware Scan (`10 MiB`, `10` files)** | `< 1.0 s` target | **`581.25 ms`** (`test_benchmarks.py` + standalone timing run with `21` YARA-X rules) | **Within `< 1.0 s` SLA** | `test_benchmarks.py`, live timing run |
| **SQLite Event Ingestion (`add_many`)** | `~92 events/sec` single-connection opens | **`223.35 ms` for `2,000` events** (`~8,955 events/sec`, parameterized `json_each` + `BEGIN IMMEDIATE` batch) | **`~97x` higher throughput** | Live `EventStore.add_many()` timing run |
| **SQLite Hash-Chain Verification (`2,000` events)** | Full scan | **`35.71 ms`** (`chain_valid: true`) | Sub-`40 ms` full verification | `EventStore.verify_chain()` + `test_benchmarks.py` |
| **Full-Store Telemetry Summary (`2,000` events)** | `10,000` row memory cap drift | **`50.47 ms`** (`summarize_telemetry` + SQLite `get_summary_counts()` exact totals) | Exact DB counts + fast aggregation | Live run + `test_benchmarks.py` |
| **Vite 6 Production Frontend Build** | Offline React bundle | **`2.35 s`** clean build (`dist/index.html` + font/CSS/JS chunk assets, `0` CDN links) | Fast repeatable build | `npm run build` (`code/frontend`) |

---

## Concurrency & Loop Non-Blocking Fixes (`ISS-PERF-01`, `ISS-ARCH-02`)

- **Async Threadpool Offload (`api/main.py`)**: Blocking synchronous SQLite reads/writes, SetupAPI enumeration, storage scanning, Quarantine copy/verify/restore, backup/restore, `pnputil` device blocking/allowing, whitelist mutations, and report generation are offloaded with `asyncio.to_thread(...)`, preventing Uvicorn event-loop stalls for WebSocket keepalives and UI queries. Concurrent `/storage/scan` requests serialize sink draining cleanly via `ApiRuntime.scan_mutex`.
- **Non-Blocking Monitor Rescans (`device_monitor/monitor.py`, `storage_scanner/service.py`)**: Uses `StorageScanService.check_and_reschedule_async` with `_state_lock` protection on `_volume_manifests` and `_last_scan_times` so incremental volume snapshot diffing runs cleanly in worker threads without pausing device polling.
- **UI Search & Abort Hygiene (`App.tsx`, `client.ts`)**: Debounces event search (`180 ms`) and cancels stale fetches via `AbortController`.
