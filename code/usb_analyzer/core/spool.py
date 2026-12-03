"""Bounded persistent offline event spool for resilient monitor-to-API delivery."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from uuid import UUID

from usb_analyzer.core.config import get_settings
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.migrations import sqlite_connection


class OfflineEventSpool:
    """Size- and count-bounded SQLite spool storing events while the API is offline."""

    def __init__(
        self,
        spool_dir: Path | str | None = None,
        *,
        max_events: int = 5000,
        max_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least 1")
        if max_bytes < 1:
            raise ValueError("max_bytes must be greater than zero")

        self.spool_dir = Path(spool_dir) if spool_dir is not None else get_settings().spool_dir
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.spool_dir / "event_spool.db"
        self.max_events = max_events
        self.max_bytes = max_bytes
        self._lock = RLock()
        self._initialize()

    def _initialize(self) -> None:
        with self._lock, sqlite_connection(self.db_path) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS spooled_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    payload_json TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_spooled_events_id ON spooled_events(event_id)"
            )

    def enqueue(self, event: DeviceEvent) -> bool:
        """Persist an event in FIFO order, evicting oldest items if bounded capacity is reached."""
        payload_json = event.model_dump_json()
        payload_bytes = len(payload_json.encode("utf-8"))
        if payload_bytes > self.max_bytes:
            return False

        event_id = str(event.id)
        now_iso = datetime.now(UTC).isoformat()

        with self._lock, sqlite_connection(self.db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM spooled_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                return False

            stats = connection.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM spooled_events"
            ).fetchone()
            current_count = int(stats["cnt"]) if stats is not None else 0
            current_bytes = int(stats["total_bytes"]) if stats is not None else 0

            while current_count >= self.max_events or (
                current_bytes + payload_bytes > self.max_bytes and current_count > 0
            ):
                oldest = connection.execute(
                    "SELECT seq, payload_bytes FROM spooled_events ORDER BY seq ASC LIMIT 1"
                ).fetchone()
                if oldest is None:
                    break
                connection.execute("DELETE FROM spooled_events WHERE seq = ?", (oldest["seq"],))
                current_count -= 1
                current_bytes -= int(oldest["payload_bytes"])

            connection.execute(
                """
                INSERT INTO spooled_events (event_id, payload_json, payload_bytes, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (event_id, payload_json, payload_bytes, now_iso),
            )
        return True

    def peek(self, limit: int = 50) -> list[DeviceEvent]:
        """Return up to ``limit`` oldest spooled events without removing them."""
        if limit <= 0:
            return []
        with self._lock, sqlite_connection(self.db_path) as connection:
            rows = connection.execute(
                "SELECT payload_json FROM spooled_events ORDER BY seq ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [DeviceEvent.model_validate_json(str(row["payload_json"])) for row in rows]

    def ack(self, event_ids: Iterable[UUID | str]) -> int:
        """Atomically remove acknowledged events from the spool and return removed count."""
        normalized_ids = [str(eid) for eid in event_ids]
        if not normalized_ids:
            return 0
        with self._lock, sqlite_connection(self.db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.executemany(
                "DELETE FROM spooled_events WHERE event_id = ?",
                [(eid,) for eid in normalized_ids],
            )
            return cursor.rowcount

    def pop(self, limit: int = 1) -> list[DeviceEvent]:
        """Atomically read and remove up to ``limit`` oldest spooled events."""
        if limit <= 0:
            return []
        with self._lock, sqlite_connection(self.db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT seq, payload_json FROM spooled_events ORDER BY seq ASC LIMIT ?",
                (limit,),
            ).fetchall()
            if not rows:
                return []
            connection.executemany(
                "DELETE FROM spooled_events WHERE seq = ?",
                [(row["seq"],) for row in rows],
            )
        return [DeviceEvent.model_validate_json(str(row["payload_json"])) for row in rows]

    def count(self) -> int:
        """Return number of currently spooled events."""
        with self._lock, sqlite_connection(self.db_path) as connection:
            row = connection.execute("SELECT COUNT(*) AS cnt FROM spooled_events").fetchone()
        return int(row["cnt"]) if row is not None else 0

    def size_bytes(self) -> int:
        """Return total serialized payload bytes currently queued in the spool."""
        with self._lock, sqlite_connection(self.db_path) as connection:
            row = connection.execute(
                "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM spooled_events"
            ).fetchone()
        return int(row["total_bytes"]) if row is not None else 0

    def clear(self) -> int:
        """Remove all spooled events and return deleted count."""
        with self._lock, sqlite_connection(self.db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("DELETE FROM spooled_events")
            return cursor.rowcount
