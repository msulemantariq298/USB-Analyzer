import json
import sqlite3
from pathlib import Path
from typing import Iterable

from usb_analyzer.core.events import DeviceEvent


class EventStore:
    """SQLite persistence for auditable analyzer events."""

    def __init__(self, database_path: Path | str) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    time TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_time ON events(time DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_device_id ON events(device_id)"
            )

    def add(self, event: DeviceEvent) -> DeviceEvent:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO events
                    (id, time, device_id, source, severity, event_type, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                (
                    str(event.id),
                    event.time.isoformat(),
                    event.device_id,
                    event.source,
                    event.severity.value,
                    event.event_type,
                    json.dumps(event.details),
                ),
            )
            row = connection.execute(
                "SELECT * FROM events WHERE id = ?",
                (str(event.id),),
            ).fetchone()

        if row is None:
            raise RuntimeError(f"Event {event.id} was not persisted")

        stored_event = DeviceEvent(
            id=row["id"],
            time=row["time"],
            device_id=row["device_id"],
            source=row["source"],
            severity=row["severity"],
            event_type=row["event_type"],
            details=json.loads(row["details"]),
        )
        if stored_event != event:
            raise ValueError(f"Event ID {event.id} already exists with different data")
        return stored_event

    def list(self, limit: int = 100) -> list[DeviceEvent]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM events ORDER BY time DESC LIMIT ?",
                (limit,),
            ).fetchall()

        return [
            DeviceEvent(
                id=row["id"],
                time=row["time"],
                device_id=row["device_id"],
                source=row["source"],
                severity=row["severity"],
                event_type=row["event_type"],
                details=json.loads(row["details"]),
            )
            for row in rows
        ]

    def clear(self) -> int:
        """Delete all persisted events from the store and return the number of deleted rows."""
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM events")
            return cursor.rowcount

    def add_many(self, events: Iterable[DeviceEvent]) -> None:
        for event in events:
            self.add(event)
