"""Schema migration safety and retention-safe hash chain integrity."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from usb_analyzer.core import migrations as migrations_mod
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.migrations import SCHEMA_VERSION, migrate_database, missing_schema_objects

_LEGACY_EVENT = (
    "11111111-1111-4111-8111-111111111111",
    "2026-01-01T00:00:00+00:00",
    "usb:legacy",
    "monitor",
    "info",
    "device.connected",
    json.dumps({"name": "legacy"}),
)


def _build_v0(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "CREATE TABLE events (id TEXT PRIMARY KEY, time TEXT NOT NULL, device_id TEXT NOT NULL, "
            "source TEXT NOT NULL, severity TEXT NOT NULL, event_type TEXT NOT NULL, details TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE whitelist (id TEXT PRIMARY KEY, name TEXT NOT NULL, serial_number TEXT, vendor_id TEXT, "
            "product_id TEXT, device_id TEXT, created_at TEXT NOT NULL, notes TEXT)"
        )
        conn.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)", _LEGACY_EVENT)
        conn.execute("INSERT INTO whitelist VALUES ('w1', 'Kingston', 'SN', '0951', '1666', NULL, '2026-01-01', NULL)")
        conn.commit()


def _build_v2_or_v3(path: Path, version: int) -> None:
    _build_v0(path)
    with closing(sqlite3.connect(path)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        migrations_mod._migrate_to_v3(conn)
        if version == 2:  # v2 predates the composite indexes added in v3
            conn.execute("DROP INDEX idx_events_device_time")
            conn.execute("DROP INDEX idx_events_sev_type_time")
            conn.execute("DROP INDEX idx_quarantine_status_created")
        for status in ("quarantined", "restored", "deleted"):
            conn.execute(
                "INSERT INTO quarantine_records (id, original_path, original_filename, volume_path, device_id, "
                "quarantine_path, sha256, size_bytes, quarantined_at, status) "
                "VALUES (?, 'E:\\\\a.exe', 'a.exe', 'E:\\\\', 'USB\\\\X', ?, ?, 4, '2026-01-01', ?)",
                (f"q-{status}", f"/vault/{status}.quar", "a" * 64, status),
            )
        conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()


@pytest.mark.parametrize("version", [0, 2, 3])
def test_migrates_each_historical_schema_preserving_rows(tmp_path: Path, version: int) -> None:
    db = tmp_path / f"v{version}.db"
    if version == 0:
        _build_v0(db)
    else:
        _build_v2_or_v3(db, version)

    store = EventStore(db)
    assert store.get_schema_version() == SCHEMA_VERSION
    with closing(sqlite3.connect(db)) as conn:
        assert missing_schema_objects(conn, SCHEMA_VERSION) == []
        assert conn.execute("SELECT name FROM whitelist").fetchall() == [("Kingston",)]
        if version:
            rows = conn.execute("SELECT id, status, source_removed, last_error FROM quarantine_records ORDER BY id")
            assert rows.fetchall() == [
                ("q-deleted", "deleted", None, None),
                ("q-quarantined", "quarantined", None, None),
                ("q-restored", "restored", None, None),
            ]
    assert [str(e.id) for e in store.list()] == [_LEGACY_EVENT[0]]
    assert store.verify_chain()["valid"] is True
    # Idempotent: running again is a no-op.
    with closing(sqlite3.connect(db)) as conn:
        conn.row_factory = sqlite3.Row
        assert migrate_database(conn) == SCHEMA_VERSION


def test_interrupted_migration_rolls_back_and_can_resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "v3.db"
    _build_v2_or_v3(db, 3)

    def _half_step(conn: sqlite3.Connection) -> None:
        conn.execute("ALTER TABLE quarantine_records ADD COLUMN state_changed_at TEXT")
        raise RuntimeError("power loss mid-migration")

    steps = tuple(
        (target, desc, _half_step if target == 4 else step) for target, desc, step in migrations_mod.MIGRATIONS
    )
    monkeypatch.setattr(migrations_mod, "MIGRATIONS", steps)
    with pytest.raises(RuntimeError, match="power loss"), closing(sqlite3.connect(db)) as conn:
        conn.row_factory = sqlite3.Row
        migrate_database(conn)

    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        cols = {r[1] for r in conn.execute("PRAGMA table_info(quarantine_records)")}
        assert "state_changed_at" not in cols, "partial DDL must roll back"
        assert conn.execute("SELECT COUNT(*) FROM quarantine_records").fetchone()[0] == 3

    monkeypatch.undo()
    assert EventStore(db).get_schema_version() == SCHEMA_VERSION


def test_newer_schema_is_refused_without_modification(tmp_path: Path) -> None:
    db = tmp_path / "future.db"
    EventStore(db)
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("PRAGMA user_version = 999")
        conn.commit()
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    with pytest.raises(RuntimeError, match="newer than supported"):
        EventStore(db)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before


def _ev(days_ago: float, tag: str) -> DeviceEvent:
    return DeviceEvent(
        time=datetime.now(UTC) - timedelta(days=days_ago),
        device_id=f"usb:{tag}",
        source="test",
        event_type="device.connected",
        details={"tag": tag},
    )


def _hashes(db: Path) -> dict[str, str]:
    with closing(sqlite3.connect(db)) as conn:
        return {str(r[0]): str(r[1]) for r in conn.execute("SELECT id, record_hash FROM events")}


def test_retention_purge_anchors_chain_without_rehashing(tmp_path: Path) -> None:
    db = tmp_path / "chain.db"
    store = EventStore(db)
    events = [_ev(200, "old1"), _ev(150, "old2"), _ev(1, "new1"), _ev(120, "old-middle"), _ev(0, "new2")]
    store.add_many(events)
    audit_id = store.log_audit_action("operator", "manual", "test")
    before = _hashes(db)

    assert store.purge_older_than(90) == 3
    after = _hashes(db)
    assert after == {k: v for k, v in before.items() if k in after}, "survivors must not be re-hashed"
    result = store.verify_chain()
    assert result["valid"] is True
    assert result["anchored_gaps"] == 2  # one prefix gap and one middle gap
    assert result["checked_count"] == 2

    audits = store.list_audit_log()
    assert any(a["id"] == audit_id for a in audits), "audit rows survive event purges"
    purge_rows = [a for a in audits if a["action"] == "events.purge"]
    assert len(purge_rows) == 1 and len(purge_rows[0]["details"]["chain_anchors"]) == 2

    # New events still chain on correctly after a purge.
    store.add(_ev(0, "after-purge"))
    assert store.verify_chain()["valid"] is True


def test_purge_does_not_launder_prior_tampering(tmp_path: Path) -> None:
    db = tmp_path / "tamper.db"
    store = EventStore(db)
    old, keep, keep2 = _ev(200, "old"), _ev(1, "keep"), _ev(0, "keep2")
    store.add_many([old, keep, keep2])
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE events SET severity = 'critical' WHERE id = ?", (str(keep2.id),))
        conn.commit()
    assert store.verify_chain()["broken_ids"] == [str(keep2.id)]

    with pytest.raises(ValueError, match="broken event hash chain"):
        store.purge_older_than(90)
    assert len(store.list(limit=10)) == 3
    result = store.verify_chain()
    assert result["valid"] is False
    assert result["broken_ids"] == [str(keep2.id)]
    assert result["errors"] == [{"id": str(keep2.id), "reason": "record_hash_mismatch"}]
    assert result["first_broken_id"] == str(keep2.id)


def test_unanchored_deletion_is_reported_precisely(tmp_path: Path) -> None:
    db = tmp_path / "deleted.db"
    store = EventStore(db)
    a, b, c = _ev(3, "a"), _ev(2, "b"), _ev(1, "c")
    store.add_many([a, b, c])
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("DELETE FROM events WHERE id = ?", (str(b.id),))
        conn.commit()
    result = store.verify_chain()
    assert result["valid"] is False
    assert result["errors"] == [{"id": str(c.id), "reason": "prev_hash_mismatch"}]
    assert result["anchored_gaps"] == 0
