"""SQLite persistence repository and backup utilities for USB Analyzer."""

from __future__ import annotations

import builtins
import errno
import json
import logging
import os
import shutil
import sqlite3
import stat
import time
from collections.abc import Iterable, Iterator
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from usb_analyzer.core.config import APP_VERSION
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.migrations import (
    GENESIS_HASH,
    SCHEMA_VERSION,
    compute_record_hash,
    migrate_database,
    missing_schema_objects,
    read_user_version,
    sqlite_connection,
    unexpected_schema_objects,
)

logger = logging.getLogger(__name__)


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_to_event(row: sqlite3.Row) -> DeviceEvent:
    return DeviceEvent(
        id=row["id"],
        time=row["time"],
        device_id=row["device_id"],
        source=row["source"],
        severity=row["severity"],
        event_type=row["event_type"],
        details=json.loads(row["details"]),
    )


def _normalize_event_filters(
    *,
    severity: EventSeverity | str | None = None,
    search: str | None = None,
    event_type: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    sev_val: str | None = None
    if severity is not None and str(severity).strip():
        sev_val = severity.value if isinstance(severity, EventSeverity) else str(severity).strip().lower()

    type_val: str | None = event_type.strip() if event_type is not None and event_type.strip() else None

    search_pattern: str | None = None
    if search is not None and search.strip():
        search_pattern = f"%{_escape_like(search.strip().lower())}%"

    return sev_val, type_val, search_pattern


def _parse_iso_utc(raw_time: str) -> datetime:
    parsed = datetime.fromisoformat(raw_time)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def verify_chain_on_connection(connection: sqlite3.Connection) -> dict[str, Any]:
    """Verify SHA-256 hash-chain continuity on an open SQLite connection.

    Retention purges record an ``event_chain_anchors`` row for every surviving event
    whose predecessor was purged; such a gap is accepted (and counted in
    ``anchored_gaps``) only if the survivor's stored ``prev_hash`` equals the anchored
    value. Survivors are never re-hashed, so tampering cannot be laundered by a purge.

    Note: Hash chaining provides tamper-evidence against accidental corruption or
    unprivileged SQL edits; it does not provide hardware-enforced immutability against
    privileged local root/SYSTEM attackers who can rewrite the entire database.
    """
    rows = connection.execute(
        """
        SELECT id, time, device_id, source, severity, event_type, details,
               scan_id, app_version, prev_hash, record_hash
        FROM events
        ORDER BY rowid ASC
        """
    ).fetchall()
    anchors: dict[str, set[str]] = {}
    has_anchors_table = (
        connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'event_chain_anchors'"
        ).fetchone()
        is not None
    )
    if has_anchors_table:
        for anchor_event_id, anchor_prev_hash in connection.execute(
            "SELECT event_id, anchored_prev_hash FROM event_chain_anchors"
        ).fetchall():
            anchors.setdefault(str(anchor_event_id), set()).add(str(anchor_prev_hash))

    expected_prev = GENESIS_HASH
    broken_ids: list[str] = []
    errors: list[dict[str, str]] = []
    checked_count = 0
    anchored_gaps = 0

    for (
        raw_id,
        raw_time,
        raw_device_id,
        raw_source,
        raw_severity,
        raw_event_type,
        raw_details,
        raw_scan_id,
        raw_app_version,
        row_prev,
        row_hash,
    ) in rows:
        checked_count += 1
        row_id = str(raw_id)

        prev_ok = row_prev == expected_prev
        if not prev_ok and row_prev and str(row_prev) in anchors.get(row_id, set()):
            prev_ok = True
            anchored_gaps += 1

        reason: str | None = None
        if not row_hash or not row_prev:
            reason = "missing_hash"
        elif not prev_ok:
            reason = "prev_hash_mismatch"
        else:
            expected_hash = compute_record_hash(
                prev_hash=str(row_prev),
                event_id=row_id,
                time_iso=str(raw_time),
                device_id=str(raw_device_id),
                source=str(raw_source),
                severity=str(raw_severity),
                event_type=str(raw_event_type),
                details_json=str(raw_details),
                scan_id=str(raw_scan_id) if raw_scan_id is not None else None,
                app_version=str(raw_app_version) if raw_app_version is not None else None,
            )
            if str(row_hash) != expected_hash:
                reason = "record_hash_mismatch"

        if reason is not None:
            broken_ids.append(row_id)
            errors.append({"id": row_id, "reason": reason})

        expected_prev = str(row_hash) if row_hash else ""

    return {
        "valid": len(broken_ids) == 0,
        "checked_count": checked_count,
        "broken_ids": broken_ids,
        "head_hash": expected_prev if checked_count > 0 else GENESIS_HASH,
        "anchored_gaps": anchored_gaps,
        "errors": errors,
        "first_broken_id": broken_ids[0] if broken_ids else None,
    }


class EventStore:
    """SQLite persistence for auditable analyzer events, scans, and audit logs."""

    def __init__(self, database_path: Path | str) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self._lock, sqlite_connection(self.database_path) as connection:
            migrate_database(connection)

    def get_schema_version(self) -> int:
        with sqlite_connection(self.database_path) as connection:
            row = connection.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row is not None else 0

    def integrity_check(self) -> tuple[bool, str]:
        with sqlite_connection(self.database_path) as connection:
            row = connection.execute("PRAGMA integrity_check").fetchone()
            result = str(row[0]) if row is not None else "unknown"
            return (result.lower() == "ok", result)

    def add(
        self,
        event: DeviceEvent,
        *,
        scan_id: str | None = None,
        app_version: str | None = APP_VERSION,
    ) -> DeviceEvent:
        """Persist an event idempotently with tamper-evident SHA-256 hash chaining."""
        event_id = str(event.id)
        time_iso = event.time.isoformat()
        severity_val = event.severity.value
        details_json = json.dumps(event.details, sort_keys=True)
        resolved_scan_id = scan_id
        if resolved_scan_id is None and isinstance(event.details, dict) and event.details.get("scan_id"):
            resolved_scan_id = str(event.details["scan_id"])

        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()

            if existing is not None:
                stored_event = _row_to_event(existing)
                if stored_event != event:
                    raise ValueError(f"Event ID {event.id} already exists with different data")
                return stored_event

            last_row = connection.execute(
                "SELECT record_hash FROM events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = (
                str(last_row["record_hash"])
                if last_row is not None and last_row["record_hash"]
                else GENESIS_HASH
            )
            record_hash = compute_record_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                time_iso=time_iso,
                device_id=event.device_id,
                source=event.source,
                severity=severity_val,
                event_type=event.event_type,
                details_json=details_json,
                scan_id=resolved_scan_id,
                app_version=app_version,
            )

            connection.execute(
                """
                INSERT INTO events (
                    id, time, device_id, source, severity, event_type, details,
                    scan_id, app_version, prev_hash, record_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    time_iso,
                    event.device_id,
                    event.source,
                    severity_val,
                    event.event_type,
                    details_json,
                    resolved_scan_id,
                    app_version,
                    prev_hash,
                    record_hash,
                ),
            )
            row = connection.execute(
                "SELECT * FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()

        if row is None:
            raise RuntimeError(f"Event {event.id} was not persisted")
        return _row_to_event(row)

    def list(self, limit: int = 100) -> list[DeviceEvent]:
        """Return latest events up to ``limit`` ordered newest-first."""
        return self.list_paginated(limit=limit, offset=0)

    def count(
        self,
        *,
        severity: EventSeverity | str | None = None,
        search: str | None = None,
        event_type: str | None = None,
    ) -> int:
        """Return count of stored events matching optional filters."""
        sev_val, type_val, search_pattern = _normalize_event_filters(
            severity=severity,
            search=search,
            event_type=event_type,
        )
        with sqlite_connection(self.database_path) as connection:
            if sev_val is None and type_val is None and search_pattern is None:
                row = connection.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
            else:
                row = connection.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM events
                    WHERE (? IS NULL OR LOWER(severity) = ?)
                      AND (? IS NULL OR event_type = ?)
                      AND (
                          ? IS NULL
                          OR LOWER(device_id) LIKE ? ESCAPE '\\'
                          OR LOWER(source) LIKE ? ESCAPE '\\'
                          OR LOWER(event_type) LIKE ? ESCAPE '\\'
                          OR LOWER(details) LIKE ? ESCAPE '\\'
                      )
                    """,
                    (
                        sev_val,
                        sev_val,
                        type_val,
                        type_val,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                    ),
                ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_paginated(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: EventSeverity | str | None = None,
        search: str | None = None,
        event_type: str | None = None,
    ) -> builtins.list[DeviceEvent]:
        """Query events with pagination and optional severity, event_type, and search filtering."""
        if limit < 0:
            raise ValueError("limit must be non-negative")
        if offset < 0:
            raise ValueError("offset must be non-negative")

        sev_val, type_val, search_pattern = _normalize_event_filters(
            severity=severity,
            search=search,
            event_type=event_type,
        )
        with sqlite_connection(self.database_path) as connection:
            if sev_val is None and type_val is None and search_pattern is None:
                rows = connection.execute(
                    """
                    SELECT * FROM events
                    ORDER BY time DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM events
                    WHERE (? IS NULL OR LOWER(severity) = ?)
                      AND (? IS NULL OR event_type = ?)
                      AND (
                          ? IS NULL
                          OR LOWER(device_id) LIKE ? ESCAPE '\\'
                          OR LOWER(source) LIKE ? ESCAPE '\\'
                          OR LOWER(event_type) LIKE ? ESCAPE '\\'
                          OR LOWER(details) LIKE ? ESCAPE '\\'
                      )
                    ORDER BY time DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (
                        sev_val,
                        sev_val,
                        type_val,
                        type_val,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                        search_pattern,
                        limit,
                        offset,
                    ),
                ).fetchall()
        return [_row_to_event(row) for row in rows]

    def get_device_events(self, device_id: str, limit: int = 100) -> builtins.list[DeviceEvent]:
        """Return events associated with a specific device ID (case-insensitive exact match)."""
        if limit < 0:
            raise ValueError("limit must be non-negative")
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT * FROM events
                WHERE LOWER(device_id) = LOWER(?)
                ORDER BY time DESC, rowid DESC
                LIMIT ?
                """,
                (device_id, limit),
            ).fetchall()
        return [_row_to_event(row) for row in rows]

    @contextmanager
    def write_lock(self) -> Iterator[None]:
        """Hold this store's in-process write lock (used to serialize a database restore)."""
        with self._lock:
            yield

    def verify_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash-chain continuity across stored events."""
        with sqlite_connection(self.database_path) as connection:
            return verify_chain_on_connection(connection)

    def save_scan_results(
        self,
        scan_id: str,
        event_id: str | None,
        device_id: str,
        volume_path: str,
        details: dict[str, Any],
    ) -> None:
        """Persist normalized scan summary and per-file forensic findings."""
        now_iso = datetime.now(UTC).isoformat()
        started_at = str(details.get("started_at") or now_iso)
        completed_at = str(details.get("completed_at") or now_iso)
        files_scanned = int(details.get("files_scanned") or 0)
        flagged_count = int(details.get("flagged_count") or 0)
        max_risk_score = int(details.get("max_risk_score") or 0)
        volume_risk_level = str(details.get("volume_risk_level") or "clean")
        rule_set_version = (
            str(details["rule_set_version"]) if details.get("rule_set_version") is not None else None
        )
        errors_json = json.dumps(details.get("errors") or [])

        analyses = details.get("file_analyses")
        if analyses is None:
            analyses = details.get("flagged") or []

        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO file_scans (
                    scan_id, event_id, device_id, volume_path, started_at, completed_at,
                    files_scanned, flagged_count, max_risk_score, volume_risk_level,
                    rule_set_version, errors_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    event_id = COALESCE(excluded.event_id, file_scans.event_id),
                    device_id = excluded.device_id,
                    volume_path = excluded.volume_path,
                    completed_at = excluded.completed_at,
                    files_scanned = excluded.files_scanned,
                    flagged_count = excluded.flagged_count,
                    max_risk_score = excluded.max_risk_score,
                    volume_risk_level = excluded.volume_risk_level,
                    rule_set_version = COALESCE(excluded.rule_set_version, file_scans.rule_set_version),
                    errors_json = excluded.errors_json
                """,
                (
                    scan_id,
                    event_id,
                    device_id,
                    volume_path,
                    started_at,
                    completed_at,
                    files_scanned,
                    flagged_count,
                    max_risk_score,
                    volume_risk_level,
                    rule_set_version,
                    errors_json,
                ),
            )

            if isinstance(analyses, list):
                for item in analyses:
                    if not isinstance(item, dict):
                        continue
                    rel_path = str(item.get("path") or "")
                    analysis_id = str(item.get("id") or uuid5(NAMESPACE_URL, f"{scan_id}:{rel_path}"))
                    raw_size = item.get("size_bytes")
                    if raw_size is None:
                        raw_size = item.get("size", 0)
                    size_bytes = int(raw_size or 0)
                    entropy_val = item.get("entropy")
                    entropy = float(entropy_val) if entropy_val is not None else None
                    scanned_at = str(item.get("scanned_at") or completed_at)

                    connection.execute(
                        """
                        INSERT INTO file_analyses (
                            id, scan_id, device_id, path, size_bytes, sha256, md5,
                            file_type, entropy, risk_score, risk_level, classification,
                            confidence, flags_json, risk_factors_json, metadata_json,
                            yara_matches_json, change_status, scanned_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            size_bytes = excluded.size_bytes,
                            sha256 = excluded.sha256,
                            md5 = excluded.md5,
                            file_type = excluded.file_type,
                            entropy = excluded.entropy,
                            risk_score = excluded.risk_score,
                            risk_level = excluded.risk_level,
                            classification = excluded.classification,
                            confidence = excluded.confidence,
                            flags_json = excluded.flags_json,
                            risk_factors_json = excluded.risk_factors_json,
                            metadata_json = excluded.metadata_json,
                            yara_matches_json = excluded.yara_matches_json,
                            change_status = excluded.change_status,
                            scanned_at = excluded.scanned_at
                        """,
                        (
                            analysis_id,
                            scan_id,
                            device_id,
                            rel_path,
                            size_bytes,
                            str(item["sha256"]) if item.get("sha256") else None,
                            str(item["md5"]) if item.get("md5") else None,
                            str(item["file_type"]) if item.get("file_type") else None,
                            entropy,
                            int(item.get("risk_score") or 0),
                            str(item["risk_level"]) if item.get("risk_level") else None,
                            str(item["classification"]) if item.get("classification") else None,
                            str(item["confidence"]) if item.get("confidence") else None,
                            json.dumps(item.get("flags") or []),
                            json.dumps(item.get("risk_factors") or []),
                            json.dumps(item.get("metadata") or {}),
                            json.dumps(item.get("yara_matches") or []),
                            str(item["change_status"]) if item.get("change_status") else None,
                            scanned_at,
                        ),
                    )

    def list_file_scans(
        self,
        *,
        device_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> builtins.list[dict[str, Any]]:
        """List stored volume scan summaries ordered newest-first."""
        with sqlite_connection(self.database_path) as connection:
            if device_id:
                rows = connection.execute(
                    """
                    SELECT * FROM file_scans
                    WHERE LOWER(device_id) = LOWER(?)
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (device_id, limit, offset),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM file_scans
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["errors"] = json.loads(item.pop("errors_json") or "[]")
            results.append(item)
        return results

    def list_file_analyses(
        self,
        *,
        scan_id: str | None = None,
        device_id: str | None = None,
        min_risk_score: int | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> builtins.list[dict[str, Any]]:
        """List per-file analysis findings with optional scan, device, and risk filters."""
        norm_scan_id = scan_id if scan_id else None
        norm_device_id = device_id if device_id else None
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT * FROM file_analyses
                WHERE (? IS NULL OR scan_id = ?)
                  AND (? IS NULL OR LOWER(device_id) = LOWER(?))
                  AND (? IS NULL OR risk_score >= ?)
                ORDER BY risk_score DESC, scanned_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (
                    norm_scan_id,
                    norm_scan_id,
                    norm_device_id,
                    norm_device_id,
                    min_risk_score,
                    min_risk_score,
                    limit,
                    offset,
                ),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["flags"] = json.loads(item.pop("flags_json") or "[]")
            item["risk_factors"] = json.loads(item.pop("risk_factors_json") or "[]")
            item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
            item["yara_matches"] = json.loads(item.pop("yara_matches_json") or "[]")
            results.append(item)
        return results

    def log_audit_action(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str | None = None,
        status: str = "ok",
        details: dict[str, Any] | None = None,
    ) -> str:
        """Record an operator or system action in ``audit_log`` and return its record ID."""
        record_id = str(uuid4())
        now_iso = datetime.now(UTC).isoformat()
        details_json = json.dumps(details or {}, sort_keys=True)
        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO audit_log (id, time, actor, action, target_type, target_id, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (record_id, now_iso, actor, action, target_type, target_id, status, details_json),
            )
        return record_id

    def list_audit_log(self, *, limit: int = 100, offset: int = 0) -> builtins.list[dict[str, Any]]:
        """List audit log records newest-first."""
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log ORDER BY time DESC, rowid DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json") or "{}")
            results.append(item)
        return results

    def purge_older_than(self, days: int) -> int:
        """Delete events older than ``days`` while keeping the hash chain verifiable.

        Surviving rows are **not** re-hashed (re-hashing would silently launder any prior
        tampering). Instead, every survivor whose predecessor was purged gets an
        ``event_chain_anchors`` row recording its stored ``prev_hash``; ``verify_chain``
        accepts exactly that gap. The purge, its anchors, and an ``events.purge`` audit
        row commit atomically. Audit log rows are never purged.
        """
        if days < 0:
            raise ValueError("days must be zero or positive")
        if days == 0:
            return 0

        cutoff = datetime.now(UTC) - timedelta(days=days)
        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            chain = verify_chain_on_connection(connection)
            if not chain["valid"]:
                broken_count = len(chain.get("broken_ids") or [])
                raise ValueError(
                    f"Refusing retention purge on a broken event hash chain ({broken_count} broken event(s))"
                )
            rows = connection.execute("SELECT id, time, prev_hash FROM events ORDER BY rowid ASC").fetchall()
            expired_ids: list[str] = []
            anchors: list[tuple[str, str, int, str]] = []
            run_length = 0
            last_deleted_id = ""
            for row in rows:
                if _parse_iso_utc(str(row["time"])) < cutoff:
                    expired_ids.append(str(row["id"]))
                    run_length += 1
                    last_deleted_id = str(row["id"])
                    continue
                if run_length and row["prev_hash"]:
                    anchors.append((str(row["id"]), str(row["prev_hash"]), run_length, last_deleted_id))
                run_length = 0
            if not expired_ids:
                return 0

            connection.executemany(
                "DELETE FROM events WHERE id = ?",
                [(eid,) for eid in expired_ids],
            )

            audit_id = str(uuid4())
            now_iso = datetime.now(UTC).isoformat()
            connection.executemany(
                """
                INSERT INTO event_chain_anchors (
                    id, created_at, event_id, anchored_prev_hash, deleted_count,
                    last_deleted_event_id, reason, audit_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (str(uuid4()), now_iso, event_id, prev_hash, count, last_id, "retention_purge", audit_id)
                    for event_id, prev_hash, count, last_id in anchors
                ],
            )
            connection.execute(
                """
                INSERT INTO audit_log (id, time, actor, action, target_type, target_id, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    now_iso,
                    "system",
                    "events.purge",
                    "events",
                    None,
                    "ok",
                    json.dumps(
                        {
                            "deleted": len(expired_ids),
                            "retention_days": days,
                            "cutoff": cutoff.isoformat(),
                            "chain_anchors": [
                                {"event_id": event_id, "anchored_prev_hash": prev_hash, "deleted_before": count}
                                for event_id, prev_hash, count, _last in anchors
                            ],
                        },
                        sort_keys=True,
                    ),
                ),
            )
            return len(expired_ids)

    def clear(self) -> int:
        """Delete all persisted events from the store and return the number of deleted rows."""
        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("DELETE FROM events")
            return cursor.rowcount

    def get_summary_counts(self) -> dict[str, Any]:
        """Return exact SQL-aggregated telemetry counts without full Python row materialization."""
        with sqlite_connection(self.database_path) as connection:
            total_events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            sev_rows = connection.execute(
                "SELECT LOWER(severity) AS sev, COUNT(*) AS cnt FROM events GROUP BY LOWER(severity)"
            ).fetchall()
            type_rows = connection.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM events GROUP BY event_type"
            ).fetchall()
            distinct_devices = int(
                connection.execute("SELECT COUNT(DISTINCT device_id) FROM events").fetchone()[0]
            )
            try:
                flagged_row = connection.execute(
                    """
                    SELECT COALESCE(SUM(
                        CASE
                            WHEN event_type = 'scan.completed' THEN COALESCE(
                                CASE WHEN json_type(details, '$.flagged') = 'array' THEN json_array_length(details, '$.flagged') END,
                                CAST(json_extract(details, '$.flagged_count') AS INTEGER),
                                0
                            )
                            WHEN event_type = 'scan.threat_detected' THEN COALESCE(
                                CASE WHEN json_type(details, '$.flagged_files') = 'array' THEN json_array_length(details, '$.flagged_files') END,
                                1
                            )
                            ELSE 0
                        END
                    ), 0)
                    FROM events
                    WHERE event_type IN ('scan.completed', 'scan.threat_detected')
                    """
                ).fetchone()
                flagged_files = int(flagged_row[0]) if flagged_row is not None else 0
            except sqlite3.OperationalError:
                flagged_files = 0
                for row in connection.execute(
                    "SELECT event_type, details FROM events WHERE event_type IN ('scan.completed', 'scan.threat_detected')"
                ).fetchall():
                    det = json.loads(row["details"]) if row["details"] else {}
                    if row["event_type"] == "scan.completed":
                        if isinstance(det.get("flagged"), list):
                            flagged_files += len(det["flagged"])
                        elif isinstance(det.get("flagged_count"), int):
                            flagged_files += int(det["flagged_count"])
                    else:
                        flagged_files += len(det["flagged_files"]) if isinstance(det.get("flagged_files"), list) else 1
        return {
            "total_events": total_events,
            "distinct_devices": distinct_devices,
            "flagged_files": flagged_files,
            "by_severity": {str(r["sev"]): int(r["cnt"]) for r in sev_rows},
            "by_event_type": {str(r["event_type"]): int(r["cnt"]) for r in type_rows},
        }

    def list_device_summary_events(self) -> builtins.list[DeviceEvent]:
        """Return per-device latest and verdict-relevant events across all devices (bounded in SQL)."""
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                WITH ranked AS (
                    SELECT id, time, device_id, source, severity, event_type, details,
                           ROW_NUMBER() OVER (PARTITION BY device_id ORDER BY time DESC, rowid DESC) AS rn_dev,
                           ROW_NUMBER() OVER (PARTITION BY device_id, event_type ORDER BY time DESC, rowid DESC) AS rn_type
                    FROM events
                )
                SELECT id, time, device_id, source, severity, event_type, details
                FROM ranked
                WHERE rn_dev = 1
                   OR (rn_type = 1 AND event_type IN (
                       'device.connected', 'device.disconnected', 'device.allowed', 'policy.allowed',
                       'device.blocked', 'device.spoofed_identity', 'device.attack_hardware',
                       'hid.injection_detected', 'policy.violation', 'device.suspicious', 'scan.completed'
                   ))
                ORDER BY time DESC, id DESC
                """
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def add_many(
        self,
        events: Iterable[DeviceEvent],
        *,
        app_version: str | None = APP_VERSION,
    ) -> builtins.list[DeviceEvent]:
        """Persist multiple events inside one atomic hash-chained SQLite transaction."""
        batch = list(events)
        if not batch:
            return []

        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            last_row = connection.execute(
                "SELECT record_hash FROM events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = (
                str(last_row["record_hash"])
                if last_row is not None and last_row["record_hash"]
                else GENESIS_HASH
            )

            existing_ids = {
                str(r["id"]): r
                for r in connection.execute(
                    "SELECT * FROM events WHERE id IN (SELECT value FROM json_each(?))",
                    (json.dumps([str(ev.id) for ev in batch]),),
                ).fetchall()
            }

            to_insert: list[tuple[Any, ...]] = []
            seen_in_batch: dict[str, DeviceEvent] = {}
            persisted: builtins.list[DeviceEvent] = []

            for event in batch:
                event_id = str(event.id)
                if event_id in existing_ids:
                    stored_event = _row_to_event(existing_ids[event_id])
                    if stored_event != event:
                        raise ValueError(f"Event ID {event.id} already exists with different data")
                    persisted.append(stored_event)
                    continue
                if event_id in seen_in_batch:
                    if seen_in_batch[event_id] != event:
                        raise ValueError(f"Event ID {event.id} already exists with different data")
                    persisted.append(seen_in_batch[event_id])
                    continue

                time_iso = event.time.isoformat()
                severity_val = event.severity.value
                details_json = json.dumps(event.details, sort_keys=True)
                resolved_scan_id = (
                    str(event.details["scan_id"])
                    if isinstance(event.details, dict) and event.details.get("scan_id")
                    else None
                )
                record_hash = compute_record_hash(
                    prev_hash=prev_hash,
                    event_id=event_id,
                    time_iso=time_iso,
                    device_id=event.device_id,
                    source=event.source,
                    severity=severity_val,
                    event_type=event.event_type,
                    details_json=details_json,
                    scan_id=resolved_scan_id,
                    app_version=app_version,
                )
                to_insert.append(
                    (
                        event_id,
                        time_iso,
                        event.device_id,
                        event.source,
                        severity_val,
                        event.event_type,
                        details_json,
                        resolved_scan_id,
                        app_version,
                        prev_hash,
                        record_hash,
                    )
                )
                prev_hash = record_hash
                seen_in_batch[event_id] = event
                persisted.append(event)

            if to_insert:
                connection.executemany(
                    """
                    INSERT INTO events (
                        id, time, device_id, source, severity, event_type, details,
                        scan_id, app_version, prev_hash, record_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    to_insert,
                )
            return persisted


SQLITE_HEADER = b"SQLite format 3\x00"
_SQLITE_FULL = 13
_SQLITE_BUSY = 5
_SQLITE_LOCKED = 6


class DatabaseRestoreError(Exception):
    """Base class for backup/restore failures. ``public_message`` is safe to show to clients.

    ``public_message`` never contains absolute paths, tracebacks or SQL; at most the
    backup file *name*. ``code`` is a stable machine-readable identifier and
    ``http_status`` the status the API maps it to.
    """

    code = "restore_failed"
    http_status = 500

    def __init__(self, public_message: str, *, code: str | None = None) -> None:
        super().__init__(public_message)
        self.public_message = public_message
        if code is not None:
            self.code = code


class InvalidBackupError(DatabaseRestoreError, ValueError):
    """The candidate is not a usable USB Analyzer backup. Live database untouched (422)."""

    code = "invalid_backup"
    http_status = 422


class DatabaseLockedError(DatabaseRestoreError):
    """The live database is in use and could not be safely replaced. Live database untouched (423)."""

    code = "database_locked"
    http_status = 423


class InsufficientStorageError(DatabaseRestoreError):
    """Not enough disk space to stage or back up. Live database untouched (507)."""

    code = "insufficient_storage"
    http_status = 507


class RestoreRolledBackError(DatabaseRestoreError):
    """Replacement happened but post-restore verification failed; the safety backup was put back."""

    code = "restore_rolled_back"
    http_status = 500


class RestoreRollbackFailedError(DatabaseRestoreError):
    """Replacement failed verification and the automatic rollback also failed (operator action needed)."""

    code = "rollback_failed"
    http_status = 500


@dataclass(frozen=True)
class RestoreReport:
    """Outcome of a successful :meth:`DatabaseBackupManager.restore_backup_detailed`."""

    restored_from: str
    source_schema_version: int
    schema_version: int
    integrity: str
    migrated: bool
    safety_backup: Path | None
    event_count: int
    removed_sidecars: tuple[str, ...] = field(default_factory=tuple)
    chain_valid: bool = True
    broken_event_ids: list[str] = field(default_factory=list)
    anchored_gaps: int = 0


def _fsync_file(path: Path) -> None:
    # Windows FlushFileBuffers requires write access, so open read-write (no truncation).
    fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_directory(path: Path) -> None:
    """Best-effort directory fsync so renames are durable (no-op on Windows)."""
    if os.name == "nt":
        return
    with suppress(OSError):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _sqlite_error_code(exc: BaseException) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return int(code) & 0xFF if isinstance(code, int) else None


def _is_disk_full(exc: BaseException) -> bool:
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return True
    if isinstance(exc, sqlite3.Error):
        return _sqlite_error_code(exc) == _SQLITE_FULL or "disk is full" in str(exc).lower()
    return False


def _is_locked(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.Error):
        return _sqlite_error_code(exc) in {_SQLITE_BUSY, _SQLITE_LOCKED} or "locked" in str(exc).lower()
    return False


def _sidecars(path: Path) -> tuple[Path, Path, Path]:
    return Path(f"{path}-wal"), Path(f"{path}-shm"), Path(f"{path}-journal")


_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


def _is_backup_sidecar_name(name: str) -> bool:
    return name.lower().endswith(_SIDECAR_SUFFIXES)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


class DatabaseBackupManager:
    """WAL-aware online SQLite backup and fail-safe restore (contract C6).

    Restore never writes to the live database until a staged, migrated and verified copy
    exists and a pre-restore safety backup has been taken. Any failure before the final
    ``os.replace`` leaves the live database byte-identical; a failure after it restores
    the safety backup.
    """

    def __init__(
        self,
        database_path: Path | str,
        *,
        lock_timeout: float = 5.0,
        replace_retries: int = 5,
        replace_retry_delay: float = 0.05,
    ) -> None:
        self.database_path = Path(database_path)
        self.lock_timeout = lock_timeout
        self.replace_retries = max(1, replace_retries)
        self.replace_retry_delay = replace_retry_delay

    # ------------------------------------------------------------------ inspection
    @staticmethod
    def _read_header(path: Path) -> bytes:
        with open(path, "rb") as handle:
            return handle.read(100)

    @classmethod
    def _readonly_uri(cls, path: Path) -> str:
        uri = f"{path.resolve().as_uri()}?mode=ro"
        header = cls._read_header(path)
        # WAL-mode files (header bytes 18/19 == 2) would make a read-only connection create
        # -wal/-shm sidecars next to the backup. Candidates with WAL content are refused
        # before this point, so ``immutable`` is exact and leaves the directory untouched.
        if len(header) >= 20 and (header[18] == 2 or header[19] == 2):
            uri += "&immutable=1"
        return uri

    def _connect_readonly(self, path: Path) -> sqlite3.Connection:
        try:
            st = path.lstat()
        except OSError as exc:
            raise InvalidBackupError(f"Backup '{path.name}' cannot be accessed") from exc
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
            raise InvalidBackupError(f"Backup '{path.name}' is a symlink or reparse point")
        if not stat.S_ISREG(st.st_mode):
            raise InvalidBackupError(f"Backup '{path.name}' is not a regular file")
        connection = sqlite3.connect(self._readonly_uri(path), uri=True, timeout=self.lock_timeout)
        connection.row_factory = sqlite3.Row
        return connection

    def verify_database(self, db_path: Path | str | None = None, *, read_only: bool = False) -> dict[str, Any]:
        """Run ``PRAGMA integrity_check`` and read schema version on target SQLite file.

        Never raises for an unreadable/corrupt file: returns ``ok=False`` with a short
        ``integrity`` reason instead.
        """
        target = Path(db_path) if db_path is not None else self.database_path
        try:
            st = target.lstat()
        except FileNotFoundError:
            return {
                "ok": False,
                "integrity": "missing",
                "schema_version": 0,
                "path": str(target),
            }
        except OSError as exc:
            return {
                "ok": False,
                "integrity": f"unreadable ({type(exc).__name__})",
                "schema_version": 0,
                "path": str(target),
            }
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
            return {
                "ok": False,
                "integrity": "symlink_or_reparse_point",
                "schema_version": 0,
                "path": str(target),
            }
        if not stat.S_ISREG(st.st_mode):
            return {
                "ok": False,
                "integrity": "not_regular_file",
                "schema_version": 0,
                "path": str(target),
            }
        if _is_backup_sidecar_name(target.name):
            return {
                "ok": False,
                "integrity": "sqlite_sidecar",
                "schema_version": 0,
                "path": str(target),
            }
        wal = Path(f"{target}-wal")
        try:
            if wal.exists() and wal.stat().st_size > 0:
                return {
                    "ok": False,
                    "integrity": "wal_incomplete",
                    "schema_version": 0,
                    "path": str(target),
                }
        except OSError:
            return {
                "ok": False,
                "integrity": "wal_incomplete",
                "schema_version": 0,
                "path": str(target),
            }
        try:
            if read_only:
                with closing(self._connect_readonly(target)) as conn:
                    integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
                    schema_version = read_user_version(conn)
            else:
                with sqlite_connection(target) as connection:
                    integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
                    schema_version = read_user_version(connection)
        except (sqlite3.Error, OSError, InvalidBackupError) as exc:
            return {
                "ok": False,
                "integrity": f"unreadable ({type(exc).__name__})",
                "schema_version": 0,
                "path": str(target),
            }
        return {
            "ok": integrity.lower() == "ok",
            "integrity": integrity,
            "schema_version": schema_version,
            "path": str(target),
        }

    def list_backups(self, backups_dir: Path | str, *, verify: bool = True) -> list[dict[str, Any]]:
        """Enumerate valid backup ``.db`` files, excluding sidecars and symlinks/reparse points."""
        directory = Path(backups_dir)
        try:
            dir_st = directory.lstat()
        except OSError:
            return []
        if stat.S_ISLNK(dir_st.st_mode) or (getattr(dir_st, "st_file_attributes", 0) & 0x400):
            return []
        if not stat.S_ISDIR(dir_st.st_mode):
            return []
        try:
            resolved_dir = directory.resolve(strict=True)
        except OSError:
            return []

        items: list[dict[str, Any]] = []
        try:
            entries = list(directory.iterdir())
        except OSError:
            return []

        for entry in entries:
            name = entry.name
            if _is_backup_sidecar_name(name):
                continue
            if name.startswith(".") and name.endswith(".tmp"):
                continue
            if entry.suffix.lower() != ".db":
                continue
            try:
                st = entry.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                resolved_entry = entry.resolve(strict=True)
            except OSError:
                continue
            if resolved_entry.parent != resolved_dir:
                continue

            if verify:
                verdict = self.verify_database(entry, read_only=True)
                schema_version = int(verdict["schema_version"])
                integrity = str(verdict["integrity"])
                ok = bool(verdict["ok"])
            else:
                schema_version = 0
                integrity = "unverified"
                ok = True

            items.append(
                {
                    "filename": name,
                    "path": str(entry),
                    "size_bytes": int(st.st_size),
                    "mtime": float(st.st_mtime),
                    "modified_at": datetime.fromtimestamp(st.st_mtime, tz=UTC),
                    "schema_version": schema_version,
                    "integrity": integrity,
                    "ok": ok,
                }
            )

        items.sort(key=lambda item: (-float(item["mtime"]), str(item["filename"])))
        return items

    def list_database_backups(self, backups_dir: Path | str, *, verify: bool = True) -> list[dict[str, Any]]:
        """Alias for :meth:`list_backups`."""
        return self.list_backups(backups_dir, verify=verify)

    def inspect_candidate(self, backup_path: Path | str) -> dict[str, Any]:
        """Validate a restore candidate **read-only**; raise :class:`InvalidBackupError` if unusable."""
        source = Path(backup_path)
        name = source.name
        try:
            st = source.lstat()
        except FileNotFoundError as exc:
            raise InvalidBackupError(f"Backup '{name}' does not exist", code="backup_not_found") from exc
        except OSError as exc:
            raise InvalidBackupError(f"Backup '{name}' cannot be accessed") from exc
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise InvalidBackupError(f"Backup '{name}' is a symlink or reparse point")
        if not stat.S_ISREG(st.st_mode):
            raise InvalidBackupError(f"Backup '{name}' is not a regular file")
        try:
            header = self._read_header(source)
        except OSError as exc:
            raise InvalidBackupError(f"Backup '{name}' is not readable") from exc
        if len(header) < 100 or not header.startswith(SQLITE_HEADER):
            raise InvalidBackupError(f"Backup '{name}' is not a SQLite database")
        for suffix, label in (("-wal", "uncheckpointed WAL sidecar"), ("-journal", "uncheckpointed rollback journal sidecar")):
            sidecar = Path(f"{source}{suffix}")
            try:
                if sidecar.exists() and sidecar.stat().st_size > 0:
                    raise InvalidBackupError(f"Backup '{name}' has an {label} and is incomplete")
            except OSError as exc:
                raise InvalidBackupError(f"Backup '{name}' has an unreadable {suffix} sidecar") from exc

        try:
            with closing(self._connect_readonly(source)) as conn:
                integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
                integrity = "; ".join(str(r[0]) for r in integrity_rows[:5]) or "unknown"
                if integrity.lower() != "ok":
                    raise InvalidBackupError(f"Backup '{name}' failed the SQLite integrity check")
                version = read_user_version(conn)
                if version > SCHEMA_VERSION:
                    raise InvalidBackupError(
                        f"Backup '{name}' uses schema version {version}, newer than supported version "
                        f"{SCHEMA_VERSION}",
                        code="unsupported_schema_version",
                    )
                if version < 0:
                    raise InvalidBackupError(f"Backup '{name}' has an invalid schema version")
                missing = missing_schema_objects(conn, version)
                if missing:
                    shown = ", ".join(missing[:6])
                    raise InvalidBackupError(
                        f"Backup '{name}' is missing required schema objects: {shown}",
                        code="schema_incomplete",
                    )
                foreign = unexpected_schema_objects(conn)
                if foreign:
                    raise InvalidBackupError(
                        f"Backup '{name}' contains unexpected triggers or views or foreign tables "
                        f"({', '.join(foreign[:4])}); refusing to restore it",
                        code="schema_unexpected_objects",
                    )
                conn.execute("PRAGMA foreign_keys = ON")
                fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_violations:
                    raise InvalidBackupError(
                        f"Backup '{name}' failed foreign-key consistency check",
                        code="foreign_key_violation",
                    )
        except InvalidBackupError:
            raise
        except sqlite3.Error as exc:
            raise InvalidBackupError(f"Backup '{name}' is not a readable SQLite database") from exc
        return {"schema_version": version, "integrity": integrity, "size_bytes": st.st_size}

    # ------------------------------------------------------------------ backup
    def create_backup(self, destination: Path | str) -> Path:
        """Create a verified, self-contained single-file backup via the SQLite online backup API.

        The backup API reads through the live WAL, so committed-but-uncheckpointed
        transactions are included. The copy is written to a temp file, switched to
        rollback-journal mode, fsynced, verified read-only (integrity, schema version,
        required tables) and only then atomically renamed into place.
        """
        if not self.database_path.exists():
            raise FileNotFoundError(f"Source database does not exist: {self.database_path}")

        dest = Path(destination)
        if _is_backup_sidecar_name(dest.name):
            raise ValueError("Backup destination must not be a SQLite sidecar (-wal, -shm, -journal)")
        if (dest.exists() or dest.is_symlink()) and _is_reparse_or_symlink(dest):
            raise ValueError("Backup destination must not be a symlink or reparse point")
        live_resolved = self.database_path.resolve()
        dest_resolved = dest.resolve()
        if dest_resolved == live_resolved or dest_resolved in {p.resolve() for p in _sidecars(live_resolved)}:
            raise ValueError("Backup destination must not be the live database or its sidecars")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(dest.parent):
            raise ValueError("Backup destination directory must not be a symlink or reparse point")
        tmp_dest = dest.with_name(f".{dest.name}.{uuid4().hex}.tmp")

        try:
            with (
                closing(sqlite3.connect(self.database_path, timeout=15.0)) as src_conn,
                closing(sqlite3.connect(tmp_dest, timeout=15.0)) as dst_conn,
            ):
                source_version = read_user_version(src_conn)
                src_conn.backup(dst_conn)
                dst_conn.execute("PRAGMA journal_mode=DELETE")
                dst_conn.commit()
            _fsync_file(tmp_dest)

            check = self.verify_database(tmp_dest, read_only=True)
            if not check["ok"]:
                raise ValueError(f"Created backup failed PRAGMA integrity_check: {check['integrity']}")
            if int(check["schema_version"]) != source_version:
                raise ValueError("Created backup schema version does not match the live database")
            with closing(self._connect_readonly(tmp_dest)) as verify_conn:
                missing = missing_schema_objects(verify_conn, min(source_version, SCHEMA_VERSION))
            if missing:
                raise ValueError(f"Created backup is missing schema objects: {', '.join(missing[:6])}")
            os.replace(tmp_dest, dest)
            _fsync_directory(dest.parent)
            for sidecar in (*_sidecars(dest), *_sidecars(tmp_dest)):
                with suppress(OSError):
                    sidecar.unlink(missing_ok=True)
        except BaseException:
            for cleanup in (tmp_dest, *_sidecars(tmp_dest)):
                with suppress(OSError):
                    cleanup.unlink(missing_ok=True)
            raise

        return dest

    # ------------------------------------------------------------------ restore
    def restore_backup(
        self,
        backup_path: Path | str,
        *,
        safety_backup_dir: Path | str | None = None,
        allow_broken_chain: bool = False,
    ) -> Path:
        """Fail-safe restore (see :meth:`restore_backup_detailed`); returns the live database path."""
        self.restore_backup_detailed(
            backup_path,
            safety_backup_dir=safety_backup_dir,
            allow_broken_chain=allow_broken_chain,
        )
        return self.database_path

    def restore_backup_detailed(
        self,
        backup_path: Path | str,
        *,
        safety_backup_dir: Path | str | None = None,
        allow_broken_chain: bool = False,
    ) -> RestoreReport:
        """Restore ``backup_path`` over the live database following contract C6.

        1. Validate the candidate read-only (type, header, integrity, version, schema).
        2. Copy it to a staging file next to the live DB and migrate/verify the copy only
           (including hash-chain verification unless ``allow_broken_chain=True``).
        3. Take a WAL-consistent pre-restore safety backup of the live DB.
        4. Checkpoint+truncate the live WAL (refuse if busy), ``os.replace`` staged -> live,
           remove stale sidecars, verify. A post-replacement failure restores the safety copy.
        """
        source = Path(backup_path)
        live = self.database_path
        candidate = self.inspect_candidate(source)
        if live.exists() and source.resolve() == live.resolve():
            raise InvalidBackupError("The live database cannot be restored onto itself")

        live.parent.mkdir(parents=True, exist_ok=True)
        staged = live.with_name(f".{live.name}.restore-{uuid4().hex}.tmp")
        safety_dir = Path(safety_backup_dir) if safety_backup_dir is not None else live.parent / "backups"
        safety_backup: Path | None = None

        # ---- Phase 1: everything here leaves the live database byte-identical.
        try:
            self._ensure_free_space(live.parent, int(candidate["size_bytes"]) * 2 + self._live_size())
            self._stage_copy(source, staged)
            migrated = self._migrate_staged(staged)
            self._verify_staged(staged, allow_broken_chain=allow_broken_chain)
            if live.exists():
                safety_backup = self._create_safety_backup(safety_dir)
            self._checkpoint_live()
            self._replace_live(staged)
        except DatabaseRestoreError:
            self._cleanup(staged)
            raise
        except BaseException as exc:
            self._cleanup(staged)
            if _is_disk_full(exc):
                raise InsufficientStorageError(
                    "Not enough disk space to restore the backup; the live database was not changed"
                ) from exc
            if _is_locked(exc):
                raise DatabaseLockedError(
                    "The live database is busy; close other USB Analyzer processes and retry. "
                    "The live database was not changed"
                ) from exc
            if isinstance(exc, (OSError, sqlite3.Error, RuntimeError, ValueError)):
                raise DatabaseRestoreError(
                    f"Restore of '{source.name}' failed before replacing the live database; "
                    "the live database was not changed"
                ) from exc
            raise
        self._cleanup(staged)

        # ---- Phase 2: the staged file is now the live database.
        try:
            removed = self._remove_stale_sidecars()
            post = self._verify_live_after_restore()
            if not allow_broken_chain and not post["chain_valid"]:
                raise RuntimeError("Restored database failed event hash-chain verification")
        except BaseException as exc:
            logger.exception("Post-restore verification failed; rolling back to the safety backup")
            self._rollback(safety_backup)
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise RestoreRolledBackError(
                f"Restore of '{source.name}' failed verification; the previous database was restored"
            ) from exc

        chain_valid = bool(post["chain_valid"])
        integrity_out = str(post["integrity"]) if chain_valid else "chain_invalid"
        return RestoreReport(
            restored_from=source.name,
            source_schema_version=int(candidate["schema_version"]),
            schema_version=int(post["schema_version"]),
            integrity=integrity_out,
            migrated=migrated,
            safety_backup=safety_backup,
            event_count=int(post["event_count"]),
            removed_sidecars=removed,
            chain_valid=chain_valid,
            broken_event_ids=list(post["broken_event_ids"]),
            anchored_gaps=int(post["anchored_gaps"]),
        )

    # ---- restore helpers (separate methods so tests can inject failures) ----
    def _live_size(self) -> int:
        try:
            return int(self.database_path.stat().st_size)
        except OSError:
            return 0

    @staticmethod
    def _ensure_free_space(directory: Path, required_bytes: int) -> None:
        try:
            free = shutil.disk_usage(directory).free
        except OSError:
            return
        if free < required_bytes + 1024 * 1024:
            raise InsufficientStorageError(
                "Not enough disk space to restore the backup; the live database was not changed"
            )

    def _stage_copy(self, source: Path, staged: Path) -> None:
        with (
            closing(self._connect_readonly(source)) as src_conn,
            closing(sqlite3.connect(staged, timeout=self.lock_timeout)) as dst_conn,
        ):
            src_conn.backup(dst_conn)
            dst_conn.commit()

    def _migrate_staged(self, staged: Path) -> bool:
        with closing(sqlite3.connect(staged, timeout=self.lock_timeout)) as conn:
            conn.row_factory = sqlite3.Row
            before = read_user_version(conn)
            migrate_database(conn)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.commit()
        for sidecar in _sidecars(staged)[:2]:
            with suppress(OSError):
                sidecar.unlink(missing_ok=True)
        _fsync_file(staged)
        return before != SCHEMA_VERSION

    def _verify_staged(self, staged: Path, *, allow_broken_chain: bool = False) -> dict[str, Any]:
        with closing(sqlite3.connect(staged, timeout=self.lock_timeout)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            version = read_user_version(conn)
            missing = missing_schema_objects(conn, SCHEMA_VERSION)
            unexpected = unexpected_schema_objects(conn)
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            chain = verify_chain_on_connection(conn)
        if integrity.lower() != "ok" or version != SCHEMA_VERSION or missing or unexpected or fk_violations:
            raise InvalidBackupError("The migrated backup copy failed verification", code="staged_verification_failed")
        if not chain["valid"] and not allow_broken_chain:
            broken = chain["broken_ids"]
            raise InvalidBackupError(
                f"Backup failed event hash-chain verification ({len(broken)} broken event(s))",
                code="event_chain_invalid",
            )
        return chain

    def _create_safety_backup(self, safety_dir: Path) -> Path:
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        return self.create_backup(safety_dir / f"pre_restore_{stamp}_{uuid4().hex[:8]}.db")

    def _checkpoint_live(self) -> None:
        if not self.database_path.exists():
            return
        with closing(sqlite3.connect(self.database_path, timeout=self.lock_timeout)) as conn:
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if row is not None and int(row[0]) != 0:
            raise DatabaseLockedError(
                "The live database is busy (WAL checkpoint blocked); retry when other operations finish. "
                "The live database was not changed"
            )

    def _replace_live(self, staged: Path) -> None:
        last_exc: OSError | None = None
        for attempt in range(self.replace_retries):
            try:
                os.replace(staged, self.database_path)
            except PermissionError as exc:  # Windows sharing violation: file held open elsewhere
                last_exc = exc
                time.sleep(self.replace_retry_delay * (2**attempt))
                continue
            _fsync_directory(self.database_path.parent)
            return
        raise DatabaseLockedError(
            "The live database file is held open by another process; the live database was not changed"
        ) from last_exc

    def _remove_stale_sidecars(self) -> tuple[str, ...]:
        removed: list[str] = []
        for sidecar in _sidecars(self.database_path):
            if not sidecar.exists():
                continue
            try:
                sidecar.unlink()
                removed.append(sidecar.name)
            except OSError as exc:
                if sidecar.name.endswith("-wal") and sidecar.stat().st_size > 0:
                    raise RuntimeError("A non-empty stale WAL sidecar could not be removed") from exc
                logger.warning("Could not remove stale sidecar %s: %s", sidecar.name, exc)
        return tuple(removed)

    def _verify_live_after_restore(self) -> dict[str, Any]:
        with sqlite_connection(self.database_path, timeout=self.lock_timeout) as conn:
            migrate_database(conn)
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            version = read_user_version(conn)
            missing = missing_schema_objects(conn, SCHEMA_VERSION)
            unexpected = unexpected_schema_objects(conn)
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            chain = verify_chain_on_connection(conn)
            event_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        if integrity.lower() != "ok" or version != SCHEMA_VERSION or missing or unexpected or fk_violations:
            raise RuntimeError(f"Restored database failed verification (integrity={integrity}, version={version})")
        return {
            "integrity": integrity,
            "schema_version": version,
            "event_count": event_count,
            "chain_valid": bool(chain["valid"]),
            "broken_event_ids": list(chain["broken_ids"]),
            "anchored_gaps": int(chain["anchored_gaps"]),
        }

    def _rollback(self, safety_backup: Path | None) -> None:
        live = self.database_path
        try:
            if safety_backup is None:
                live.unlink(missing_ok=True)
            else:
                tmp = live.with_name(f".{live.name}.rollback-{uuid4().hex}.tmp")
                try:
                    shutil.copyfile(safety_backup, tmp)
                    _fsync_file(tmp)
                    os.replace(tmp, live)
                finally:
                    with suppress(OSError):
                        tmp.unlink(missing_ok=True)
            for sidecar in _sidecars(live):
                with suppress(OSError):
                    sidecar.unlink(missing_ok=True)
            if safety_backup is not None:
                check = self.verify_database(live)
                if not check["ok"]:
                    raise RuntimeError("Rolled-back database failed integrity check")
        except Exception as exc:
            name = safety_backup.name if safety_backup is not None else "none"
            raise RestoreRollbackFailedError(
                f"Restore failed and automatic rollback also failed; restore the safety backup '{name}' manually"
            ) from exc

    @staticmethod
    def _cleanup(path: Path) -> None:
        for candidate in (path, *_sidecars(path)):
            with suppress(OSError):
                candidate.unlink(missing_ok=True)
