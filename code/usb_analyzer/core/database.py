"""SQLite persistence repository and backup utilities for USB Analyzer."""

from __future__ import annotations

import builtins
import json
import os
import sqlite3
from collections.abc import Iterable
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from usb_analyzer.core.config import APP_VERSION
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.migrations import (
    GENESIS_HASH,
    compute_record_hash,
    migrate_database,
    sqlite_connection,
)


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

    def verify_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash-chain continuity across stored events.

        Note: Hash chaining provides tamper-evidence against accidental corruption or
        unprivileged SQL edits; it does not provide hardware-enforced immutability against
        privileged local root/SYSTEM attackers who can rewrite the entire database.
        """
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT id, time, device_id, source, severity, event_type, details,
                       scan_id, app_version, prev_hash, record_hash
                FROM events
                ORDER BY rowid ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        broken_ids: list[str] = []
        checked_count = 0

        for row in rows:
            checked_count += 1
            row_id = str(row["id"])
            row_prev = row["prev_hash"]
            row_hash = row["record_hash"]

            if row_prev != expected_prev or not row_hash:
                broken_ids.append(row_id)
            else:
                expected_hash = compute_record_hash(
                    prev_hash=str(row_prev),
                    event_id=row_id,
                    time_iso=str(row["time"]),
                    device_id=str(row["device_id"]),
                    source=str(row["source"]),
                    severity=str(row["severity"]),
                    event_type=str(row["event_type"]),
                    details_json=str(row["details"]),
                    scan_id=str(row["scan_id"]) if row["scan_id"] is not None else None,
                    app_version=str(row["app_version"]) if row["app_version"] is not None else None,
                )
                if str(row_hash) != expected_hash:
                    broken_ids.append(row_id)

            expected_prev = str(row_hash) if row_hash else ""

        return {
            "valid": len(broken_ids) == 0,
            "checked_count": checked_count,
            "broken_ids": broken_ids,
            "head_hash": expected_prev if checked_count > 0 else GENESIS_HASH,
        }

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
        """Delete events older than ``days``, re-anchor remaining hash chain, and audit the purge."""
        if days < 0:
            raise ValueError("days must be zero or positive")
        if days == 0:
            return 0

        cutoff = datetime.now(UTC) - timedelta(days=days)
        with self._lock, sqlite_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute("SELECT id, time FROM events ORDER BY rowid ASC").fetchall()
            expired_ids = [
                str(row["id"])
                for row in rows
                if _parse_iso_utc(str(row["time"])) < cutoff
            ]
            if not expired_ids:
                return 0

            connection.executemany(
                "DELETE FROM events WHERE id = ?",
                [(eid,) for eid in expired_ids],
            )

            # Re-anchor the surviving hash chain from GENESIS_HASH after retention pruning
            remaining = connection.execute(
                """
                SELECT rowid, id, time, device_id, source, severity, event_type, details, scan_id, app_version
                FROM events
                ORDER BY rowid ASC
                """
            ).fetchall()
            prev_hash = GENESIS_HASH
            for rem in remaining:
                rec_hash = compute_record_hash(
                    prev_hash=prev_hash,
                    event_id=str(rem["id"]),
                    time_iso=str(rem["time"]),
                    device_id=str(rem["device_id"]),
                    source=str(rem["source"]),
                    severity=str(rem["severity"]),
                    event_type=str(rem["event_type"]),
                    details_json=str(rem["details"]),
                    scan_id=str(rem["scan_id"]) if rem["scan_id"] is not None else None,
                    app_version=str(rem["app_version"]) if rem["app_version"] is not None else None,
                )
                connection.execute(
                    "UPDATE events SET prev_hash = ?, record_hash = ? WHERE rowid = ?",
                    (prev_hash, rec_hash, rem["rowid"]),
                )
                prev_hash = rec_hash

            connection.execute(
                """
                INSERT INTO audit_log (id, time, actor, action, target_type, target_id, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()),
                    datetime.now(UTC).isoformat(),
                    "system",
                    "events.purge",
                    "events",
                    None,
                    "ok",
                    json.dumps({"deleted": len(expired_ids), "retention_days": days}),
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
        return {
            "total_events": total_events,
            "distinct_devices": distinct_devices,
            "by_severity": {str(r["sev"]): int(r["cnt"]) for r in sev_rows},
            "by_event_type": {str(r["event_type"]): int(r["cnt"]) for r in type_rows},
        }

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


class DatabaseBackupManager:
    """Safe online SQLite backup export and integrity-checked restore manager."""

    def __init__(self, database_path: Path | str) -> None:
        self.database_path = Path(database_path)

    def verify_database(self, db_path: Path | str | None = None, *, read_only: bool = False) -> dict[str, Any]:
        """Run ``PRAGMA integrity_check`` and read schema version on target SQLite file."""
        target = Path(db_path) if db_path is not None else self.database_path
        if not target.exists():
            return {
                "ok": False,
                "integrity": "missing",
                "schema_version": 0,
                "path": str(target),
            }
        if read_only:
            uri = f"{target.resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=10.0)) as conn:
                integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
                schema_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        else:
            with sqlite_connection(target) as connection:
                integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
                schema_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        return {
            "ok": integrity.lower() == "ok",
            "integrity": integrity,
            "schema_version": schema_version,
            "path": str(target),
        }

    def create_backup(self, destination: Path | str) -> Path:
        """Create a self-contained single-file online SQLite backup via ``backup()``."""
        if not self.database_path.exists():
            raise FileNotFoundError(f"Source database does not exist: {self.database_path}")

        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = dest.with_name(f".{dest.name}.{uuid4().hex}.tmp")

        try:
            with (
                closing(sqlite3.connect(self.database_path, timeout=15.0)) as src_conn,
                closing(sqlite3.connect(tmp_dest, timeout=15.0)) as dst_conn,
            ):
                src_conn.backup(dst_conn)
                dst_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                dst_conn.execute("PRAGMA journal_mode=DELETE")
                dst_conn.commit()

            check = self.verify_database(tmp_dest, read_only=True)
            if not check["ok"]:
                raise ValueError(f"Created backup failed PRAGMA integrity_check: {check['integrity']}")
            os.replace(tmp_dest, dest)
            for sidecar in (f"{dest}-wal", f"{dest}-shm", f"{tmp_dest}-wal", f"{tmp_dest}-shm"):
                with suppress(OSError):
                    Path(sidecar).unlink(missing_ok=True)
        except BaseException:
            for cleanup in (tmp_dest, Path(f"{tmp_dest}-wal"), Path(f"{tmp_dest}-shm")):
                with suppress(OSError):
                    cleanup.unlink(missing_ok=True)
            raise

        return dest

    def restore_backup(self, backup_path: Path | str) -> Path:
        """Restore from a verified backup file after confirming ``PRAGMA integrity_check``."""
        source = Path(backup_path)
        if not source.exists():
            raise FileNotFoundError(f"Backup file does not exist: {source}")

        check = self.verify_database(source)
        if not check["ok"]:
            raise ValueError(f"Backup database failed PRAGMA integrity_check: {check['integrity']}")

        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with (
            closing(sqlite3.connect(source, timeout=15.0)) as src_conn,
            closing(sqlite3.connect(self.database_path, timeout=15.0)) as dst_conn,
        ):
            dst_conn.row_factory = sqlite3.Row
            src_conn.backup(dst_conn)
            migrate_database(dst_conn)
            dst_conn.commit()

        post_check = self.verify_database(self.database_path)
        if not post_check["ok"]:
            raise RuntimeError(f"Restored database failed PRAGMA integrity_check: {post_check['integrity']}")

        return self.database_path
