"""Versioned, transactional SQLite schema migrations, connection management, and hash-chain utilities.

Migration model
---------------
* ``PRAGMA user_version`` records the schema version. It is only ever raised by a
  migration step, inside the same ``BEGIN IMMEDIATE`` transaction that applied the
  step, so an interrupted migration rolls back completely (SQLite DDL is
  transactional) and leaves the previous version in place.
* Every step is idempotent (``CREATE ... IF NOT EXISTS``, column-existence checks),
  so re-running a step after an interruption, or against a database that an older
  non-transactional build partially migrated, is safe.
* Rows are never dropped and tables are never recreated. Legacy column values
  (for example ``quarantine_records.status`` of ``quarantined``/``restored``/
  ``deleted``) remain valid.
* A database whose ``user_version`` is newer than :data:`SCHEMA_VERSION` is refused.

Schema history
--------------
* ``0`` - legacy builds: ``events`` (7 columns) plus whitelist/policy tables, no version.
* ``2`` - hash-chained events, relational scans/analyses, quarantine and audit tables.
* ``3`` - composite query indexes.
* ``4`` - quarantine state-machine columns (``state_changed_at``, ``source_removed``,
  ``restore_target``, ``last_error``, ``scan_id``, ``file_analysis_id``,
  ``authorization``) and ``event_chain_anchors`` for retention-safe hash chains.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_VERSION = 4
GENESIS_HASH = "0" * 64

# Minimum structure a database must have, keyed by the schema version that introduced it.
# Used to validate restore candidates *before* any migration touches them.
_EVENTS_CORE_COLUMNS = frozenset({"id", "time", "device_id", "source", "severity", "event_type", "details"})
REQUIRED_SCHEMA_BY_VERSION: dict[int, dict[str, frozenset[str]]] = {
    0: {"events": _EVENTS_CORE_COLUMNS},
    2: {
        "events": _EVENTS_CORE_COLUMNS | {"scan_id", "app_version", "prev_hash", "record_hash"},
        "whitelist": frozenset({"id", "name", "serial_number", "vendor_id", "product_id", "device_id"}),
        "policy_settings": frozenset({"key", "value"}),
        "session_allows": frozenset({"device_id", "granted_at"}),
        "file_scans": frozenset({"scan_id", "device_id", "volume_path", "started_at"}),
        "file_analyses": frozenset({"id", "scan_id", "device_id", "path", "sha256", "risk_score"}),
        "quarantine_records": frozenset(
            {"id", "original_path", "device_id", "quarantine_path", "sha256", "size_bytes", "status"}
        ),
        "audit_log": frozenset({"id", "time", "actor", "action", "target_type", "status", "details_json"}),
    },
    4: {
        "quarantine_records": frozenset(
            {
                "state_changed_at",
                "source_removed",
                "restore_target",
                "last_error",
                "scan_id",
                "file_analysis_id",
                "authorization",
            }
        ),
        "event_chain_anchors": frozenset(
            {"id", "created_at", "event_id", "anchored_prev_hash", "deleted_count", "reason"}
        ),
    },
}

# Canonical base tables created by migrations.py. Any table outside this allowlist
# (and outside SQLite's internal ``sqlite_*`` namespace) is rejected on restore.
# Referential links across v4 tables (such as ``file_scans.event_id``,
# ``file_analyses.scan_id``, ``quarantine_records.scan_id``, and polymorphic
# ``audit_log.target_id``) are enforced at the application/repository layer rather than
# rigid DDL ``REFERENCES`` clauses so v2-v4 fixtures and standalone scan records remain
# compatible; ``PRAGMA foreign_keys = ON`` and ``PRAGMA foreign_key_check`` are still
# enabled and verified on connections.
CANONICAL_TABLES: frozenset[str] = frozenset().union(
    *(tables.keys() for tables in REQUIRED_SCHEMA_BY_VERSION.values())
)


def required_schema_for_version(version: int) -> dict[str, frozenset[str]]:
    """Return the cumulative ``{table: required_columns}`` a database at ``version`` must have."""
    merged: dict[str, set[str]] = {}
    for introduced_at, tables in sorted(REQUIRED_SCHEMA_BY_VERSION.items()):
        if introduced_at > version:
            break
        for table, columns in tables.items():
            merged.setdefault(table, set()).update(columns)
    return {table: frozenset(cols) for table, cols in merged.items()}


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


def _existing_tables(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {str(row[0]) for row in rows}


def missing_schema_objects(connection: sqlite3.Connection, version: int) -> list[str]:
    """Return human-readable ``table`` / ``table.column`` names missing for ``version``."""
    tables = _existing_tables(connection)
    missing: list[str] = []
    for table, columns in sorted(required_schema_for_version(version).items()):
        if table not in tables:
            missing.append(table)
            continue
        present = _existing_columns(connection, table)
        missing.extend(f"{table}.{col}" for col in sorted(columns - present))
    return missing


def unexpected_schema_objects(connection: sqlite3.Connection) -> list[str]:
    """Return triggers, views, and unexpected tables outside the canonical schema allowlist.

    The application creates no triggers, views, or tables outside :data:`CANONICAL_TABLES`
    (plus SQLite internal ``sqlite_*`` tables), so any found in a restore candidate is
    foreign code or unexpected schema (including virtual/shadow tables) that must be
    rejected before restore (A10-03 / AUD-DB-002).
    """
    rows = connection.execute(
        "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view', 'table')"
    ).fetchall()
    unexpected: list[str] = []
    for row in rows:
        obj_type = str(row[0])
        obj_name = str(row[1])
        if obj_type == "table" and (obj_name.startswith("sqlite_") or obj_name in CANONICAL_TABLES):
            continue
        unexpected.append(f"{obj_type} {obj_name}")
    return sorted(unexpected)


def read_user_version(connection: sqlite3.Connection) -> int:
    row = connection.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def _add_missing_columns(connection: sqlite3.Connection, table: str, columns: tuple[tuple[str, str], ...]) -> None:
    present = _existing_columns(connection, table)
    for col_name, col_def in columns:
        if col_name not in present:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def _backfill_event_hashes(connection: sqlite3.Connection, *, before_version: int | None = None) -> None:
    """Populate tamper-evident hash chain ONLY for authentic legacy pre-v2 events lacking hashes.

    Never re-hashes or launders NULL ``record_hash`` / ``prev_hash`` values in a v2+
    database or in a partially hashed table; broken or nulled rows must remain invalid so
    chain verification detects them.
    """
    version = read_user_version(connection) if before_version is None else before_version
    if version >= 2:
        return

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

    if not all(row["record_hash"] is None and row["prev_hash"] is None for row in rows):
        return

    prev_hash = GENESIS_HASH
    for row in rows:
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


def _migrate_to_v3(connection: sqlite3.Connection) -> None:
    """Baseline schema used by v2/v3 builds (idempotent; also upgrades legacy v0 databases)."""
    before_version = read_user_version(connection)
    events_exists = "events" in _existing_tables(connection)
    existing_event_cols = _existing_columns(connection, "events") if events_exists else set()
    had_hash_columns = "record_hash" in existing_event_cols or "prev_hash" in existing_event_cols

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
    _add_missing_columns(
        connection,
        "events",
        (
            ("scan_id", "TEXT"),
            ("app_version", "TEXT"),
            ("prev_hash", "TEXT"),
            ("record_hash", "TEXT"),
        ),
    )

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

    if before_version < 2 and not had_hash_columns:
        _backfill_event_hashes(connection, before_version=before_version)


def _migrate_to_v4(connection: sqlite3.Connection) -> None:
    """Quarantine state machine columns and retention-safe event-chain anchors (idempotent)."""
    _add_missing_columns(
        connection,
        "quarantine_records",
        (
            ("state_changed_at", "TEXT"),
            ("source_removed", "INTEGER"),  # NULL for legacy rows (unknown), 0/1 otherwise
            ("restore_target", "TEXT"),
            ("last_error", "TEXT"),
            ("scan_id", "TEXT"),
            ("file_analysis_id", "TEXT"),
            ("authorization", "TEXT"),
        ),
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS event_chain_anchors (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            event_id TEXT NOT NULL,
            anchored_prev_hash TEXT NOT NULL,
            deleted_count INTEGER NOT NULL DEFAULT 0,
            last_deleted_event_id TEXT,
            reason TEXT NOT NULL,
            audit_id TEXT
        )
        """
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_event_chain_anchors_event ON event_chain_anchors(event_id)")


MigrationStep = Callable[[sqlite3.Connection], None]

# Ordered (target_version, description, step). Each step must be idempotent.
MIGRATIONS: tuple[tuple[int, str, MigrationStep], ...] = (
    (3, "baseline: hash-chained events, policy, scans, quarantine, audit tables", _migrate_to_v3),
    (4, "quarantine state machine columns and event-chain retention anchors", _migrate_to_v4),
)


def _run_in_transaction(connection: sqlite3.Connection, step: Callable[[], None]) -> None:
    connection.execute("BEGIN IMMEDIATE")
    try:
        step()
    except BaseException:
        connection.rollback()
        raise
    connection.commit()


def migrate_database(connection: sqlite3.Connection) -> int:
    """Apply versioned, transactional, idempotent migrations up to ``SCHEMA_VERSION``.

    Returns the active schema version. Raises ``RuntimeError`` for a database created
    by a newer build (``user_version > SCHEMA_VERSION``).
    """
    if connection.in_transaction:
        connection.commit()
    current_version = read_user_version(connection)
    if current_version > SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {current_version} is newer than supported version "
            f"{SCHEMA_VERSION}; upgrade USB Analyzer before opening this database."
        )

    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")

    for target_version, _description, step in MIGRATIONS:
        if current_version >= target_version:
            continue

        def _apply(step: MigrationStep = step, target_version: int = target_version) -> None:
            # Re-read under the write lock: another process may have migrated meanwhile.
            locked_version = read_user_version(connection)
            if locked_version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {locked_version} is newer than supported version {SCHEMA_VERSION}"
                )
            if locked_version >= target_version:
                return
            step(connection)
            connection.execute(f"PRAGMA user_version = {int(target_version)}")

        _run_in_transaction(connection, _apply)
        current_version = read_user_version(connection)

    # Self-heal: recreate any missing current-schema object (idempotent, never drops data).
    if missing_schema_objects(connection, SCHEMA_VERSION):

        def _repair() -> None:
            for _target, _description, step in MIGRATIONS:
                step(connection)

        _run_in_transaction(connection, _repair)

    return SCHEMA_VERSION
