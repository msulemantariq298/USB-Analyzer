"""Performance regression benchmarks for storage scanning, hash-chain verification, and telemetry summary."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.migrations import GENESIS_HASH, compute_record_hash
from usb_analyzer.reports.common import summarize_telemetry
from usb_analyzer.storage_scanner.service import StorageScanService
from usb_analyzer.storage_scanner.signatures import SignatureEngine


class _BenchSink:
    def __init__(self) -> None:
        self.events: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        self.events.append(event)
        return event


def test_benchmark_storage_scan_10mb_under_one_second(tmp_path: Path) -> None:
    volume_dir = tmp_path / "usb_bench_vol"
    volume_dir.mkdir()
    sample_file = volume_dir / "archive_payload.bin"
    # Deterministic 10 MiB payload (chunked write)
    chunk = (b"USB_ANALYZER_BENCHMARK_BLOCK_0123456789ABCDEF" * 24000)[: 1024 * 1024]
    with open(sample_file, "wb") as handle:
        for _ in range(10):
            handle.write(chunk)
    assert sample_file.stat().st_size == 10 * 1024 * 1024

    # Warm YARA-X bundle cache once before timing volume scan throughput
    SignatureEngine()

    # Best-of-3 (see test_storage_scanner throughput test): noise only slows runs down, a real
    # regression slows all of them, so min() keeps the 1.0 s bound meaningful without flaking.
    timings: list[float] = []
    for _ in range(3):
        sink = _BenchSink()
        with StorageScanService(event_sink=sink, max_workers=1) as svc:
            start = time.perf_counter()
            details = svc.scan_volume_now(r"USBSTOR\DISK\BENCH_10MB", str(volume_dir))
            timings.append(time.perf_counter() - start)
        assert details["files_scanned"] == 1
        assert details["file_analyses"][0]["size"] == 10 * 1024 * 1024

    best = min(timings)
    assert best < 1.0, (
        f"10 MB StorageScanService.scan_volume_now() best-of-3 took {best:.3f}s "
        f"(all runs: {timings}; limit < 1.0s)"
    )


def _seed_chained_events_fast(db_path: Path, count: int) -> None:
    """Seed ``count`` hash-chained events in a single transaction for benchmark setup."""
    base_time = datetime.now(UTC) - timedelta(minutes=30)
    prev_hash = GENESIS_HASH
    rows: list[tuple[str, str, str, str, str, str, str, str | None, str, str, str]] = []

    for idx in range(count):
        event_id = str(uuid4())
        ts = (base_time + timedelta(seconds=idx)).isoformat()
        device_id = rf"USB\VID_0951&PID_1666\BENCH_{idx % 20:02d}"
        source = "device-monitor" if idx % 3 else "storage-scanner"
        severity = "warning" if idx % 17 == 0 else ("critical" if idx % 53 == 0 else "info")
        event_type = "scan.completed" if idx % 10 == 0 else "device.connected"
        details_json = (
            '{"flagged":[],"files_scanned":2,"flagged_count":0,"max_risk_score":0}'
            if event_type == "scan.completed"
            else '{"name":"Bench Flash Drive","vendor_id":"0951","product_id":"1666"}'
        )
        rec_hash = compute_record_hash(
            prev_hash=prev_hash,
            event_id=event_id,
            time_iso=ts,
            device_id=device_id,
            source=source,
            severity=severity,
            event_type=event_type,
            details_json=details_json,
            scan_id=None,
            app_version="0.2.0",
        )
        rows.append((
            event_id,
            ts,
            device_id,
            source,
            severity,
            event_type,
            details_json,
            None,
            "0.2.0",
            prev_hash,
            rec_hash,
        ))
        prev_hash = rec_hash

    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.executemany(
            """
            INSERT INTO events (
                id, time, device_id, source, severity, event_type, details,
                scan_id, app_version, prev_hash, record_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )


def test_benchmark_verify_chain_and_summarize_telemetry_2000_events(tmp_path: Path) -> None:
    db_path = tmp_path / "bench_events.db"
    store = EventStore(db_path)
    _seed_chained_events_fast(db_path, 2000)

    events = store.list_paginated(limit=2000, offset=0)
    assert len(events) == 2000

    start = time.perf_counter()
    chain_result = store.verify_chain()
    summary = summarize_telemetry(events)
    elapsed = time.perf_counter() - start

    assert chain_result["valid"] is True
    assert chain_result["checked_count"] == 2000
    assert summary.total_events == 2000
    assert elapsed < 0.5, (
        f"verify_chain() + summarize_telemetry() on 2,000 events took {elapsed:.3f}s (limit < 0.5s)"
    )

    # Verify paginated search/filter SQL query remains fast without regression
    start_query = time.perf_counter()
    filtered = store.list_paginated(limit=50, offset=100, severity=EventSeverity.INFO, search="0951")
    filtered_count = store.count(severity=EventSeverity.INFO, search="0951")
    query_elapsed = time.perf_counter() - start_query
    assert len(filtered) == 50
    assert filtered_count > 1500
    assert query_elapsed < 0.25, f"Filtered paginated query took {query_elapsed:.3f}s"
