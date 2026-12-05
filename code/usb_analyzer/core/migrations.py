"""Idempotent SQLite schema migrations, connection management, and hash-chain utilities."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_VERSION = 3
GENESIS_HASH = "0" * 64


@contextmanager
def sqlite_connection(
    database_path: Path | str,
    *,
    timeout: float = 10.0,
) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection wrapped in ``contextlib.closing`` with explicit commit/rollback."""
    with closing(sqlite3.connect(database_path, timeout=timeout)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
        except BaseException:
            connection.rollback()
            raise
        else:
            connection.commit()


def compute_record_hash(
    *,
    prev_hash: str,
    event_id: str,
    time_iso: str,
    device_id: str,
    source: str,
    severity: str,
    event_type: str,
    details_json: str,
    scan_id: str | None = None,
    app_version: str | None = None,
) -> str:
    """Compute canonical SHA-256 hash chaining this event record to ``prev_hash``."""
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "id": event_id,
            "time": time_iso,
            "device_id": device_id,
            "source": source,
            "severity": severity,
            "event_type": event_type,
            "details": details_json,
            "scan_id": scan_id or "",
            "app_version": app_version or "",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _existing_columns(connection: sqlite3.Connection, table_name: str) -> set[str]:
    rows = connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row["name"] if isinstance(row, sqlite3.Row) else row[1]) for row in rows}


def _backfill_event_hashes(connection: sqlite3.Connection) -> None:
    """Populate tamper-evident hash chain for legacy pre-v2 events lacking hashes."""
    rows = connection.execute(
        """
        SELECT rowid, id, time, device_id, source, severity, event_type,
               details, scan_id, app_version, prev_hash, record_hash
        FROM events
        ORDER BY rowid ASC
        """
    ).fetchall()
    if not rows:
        return

    any_unhashed = any(row["record_hash"] is None for row in rows)
    if not any_unhashed:
        return

    prev_hash = GENESIS_HASH
    for row in rows:
        existing_record_hash = row["record_hash"]
        if existing_record_hash is not None and row["prev_hash"] == prev_hash:
            prev_hash = str(existing_record_hash)
            continue

        record_hash = compute_record_hash(
            prev_hash=prev_hash,
            event_id=str(row["id"]),
            time_iso=str(row["time"]),
            device_id=str(row["device_id"]),
            source=str(row["source"]),
            severity=str(row["severity"]),
            event_type=str(row["event_type"]),
            details_json=str(row["details"]),
            scan_id=str(row["scan_id"]) if row["scan_id"] is not None else None,
            app_version=str(row["app_version"]) if row["app_version"] is not None else None,
        )
        connection.execute(
            "UPDATE events SET prev_hash = ?, record_hash = ? WHERE rowid = ?",
            (prev_hash, record_hash, row["rowid"]),
        )
        prev_hash = record_hash


def migrate_database(connection: sqlite3.Connection) -> int:
    """Apply idempotent schema migrations up to ``SCHEMA_VERSION`` and return the active version."""
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")

    current_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if current_version > SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {current_version} is newer than supported version "
            f"{SCHEMA_VERSION}; upgrade USB Analyzer before opening this database."
        )

    # Core tables (v0/v1 + v2 columns)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            time TEXT NOT NULL,
            device_id TEXT NOT NULL,
            source TEXT NOT NULL,
            severity TEXT NOT NULL,
            event_type TEXT NOT NULL,
            details TEXT NOT NULL,
            scan_id TEXT,
            app_version TEXT,
            prev_hash TEXT,
            record_hash TEXT
        )
        """
    )

    event_cols = _existing_columns(connection, "events")
    for col_name, col_def in (
        ("scan_id", "TEXT"),
        ("app_version", "TEXT"),
        ("prev_hash", "TEXT"),
        ("record_hash", "TEXT"),
    ):
        if col_name not in event_cols:
            connection.execute(f"ALTER TABLE events ADD COLUMN {col_name} {col_def}")

    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(time DESC)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_device_id ON events(device_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_events_scan_id ON events(scan_id)")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_device_time ON events(LOWER(device_id), time DESC)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_sev_type_time ON events(severity, event_type, time DESC)"
    )

    # Policy / Whitelist tables
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS whitelist (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            serial_number TEXT,
            vendor_id TEXT,
            product_id TEXT,
            device_id TEXT,
            created_at TEXT NOT NULL,
            notes TEXT
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_whitelist_serial ON whitelist(serial_number)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_whitelist_vid_pid ON whitelist(vendor_id, product_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_whitelist_device_id ON whitelist(device_id)")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS policy_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS session_allows (
            device_id TEXT PRIMARY KEY,
            granted_at TEXT NOT NULL
        )
        """
    )

    # Schema v2 relational tables
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS file_scans (
            scan_id TEXT PRIMARY KEY,
            event_id TEXT,
            device_id TEXT NOT NULL,
            volume_path TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            flagged_count INTEGER NOT NULL DEFAULT 0,
            max_risk_score INTEGER NOT NULL DEFAULT 0,
            volume_risk_level TEXT,
            rule_set_version TEXT,
            errors_json TEXT NOT NULL DEFAULT '[]'
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_scans_device_id ON file_scans(device_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_scans_started_at ON file_scans(started_at DESC)")

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS file_analyses (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT,
            md5 TEXT,
            file_type TEXT,
            entropy REAL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            risk_level TEXT,
            classification TEXT,
            confidence TEXT,
            flags_json TEXT NOT NULL DEFAULT '[]',
            risk_factors_json TEXT NOT NULL DEFAULT '[]',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            yara_matches_json TEXT NOT NULL DEFAULT '[]',
            change_status TEXT,
            scanned_at TEXT NOT NULL
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_analyses_scan_id ON file_analyses(scan_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_analyses_device_id ON file_analyses(device_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_analyses_risk_score ON file_analyses(risk_score DESC)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_file_analyses_sha256 ON file_analyses(sha256)")

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS quarantine_records (
            id TEXT PRIMARY KEY,
            original_path TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            volume_path TEXT,
            device_id TEXT NOT NULL,
            quarantine_path TEXT NOT NULL UNIQUE,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            quarantined_at TEXT NOT NULL,
            threat_classification TEXT,
            confidence TEXT,
            evidence_json TEXT NOT NULL DEFAULT '[]',
            reason TEXT,
            status TEXT NOT NULL DEFAULT 'quarantined',
            restored_at TEXT,
            deleted_at TEXT
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine_records(status)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_quarantine_device_id ON quarantine_records(device_id)")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_quarantine_status_created ON quarantine_records(status, quarantined_at DESC)"
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            time TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT,
            status TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_time ON audit_log(time DESC)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action)")

    if current_version < SCHEMA_VERSION:
        _backfill_event_hashes(connection)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    return SCHEMA_VERSION
