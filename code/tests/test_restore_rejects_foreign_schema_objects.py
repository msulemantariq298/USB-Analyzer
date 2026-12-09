"""A10-03: a restore candidate carrying triggers or views must be refused and the live DB left untouched."""

from __future__ import annotations

import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from usb_analyzer.core.database import DatabaseBackupManager, EventStore, InvalidBackupError


def _live(tmp_path: Path) -> tuple[EventStore, DatabaseBackupManager]:
    store = EventStore(tmp_path / "live.db")
    return store, DatabaseBackupManager(tmp_path / "live.db")


@pytest.mark.parametrize(
    "ddl",
    [
        "CREATE TRIGGER evil AFTER INSERT ON events BEGIN DELETE FROM audit_log; END",
        "CREATE VIEW sneaky AS SELECT id FROM events",
        "CREATE TABLE foreign_stash (id TEXT PRIMARY KEY, secret TEXT)",
        "CREATE VIRTUAL TABLE foreign_fts USING fts5(content)",
    ],
)
def test_candidate_with_trigger_or_view_is_rejected(tmp_path: Path, ddl: str) -> None:
    _store, manager = _live(tmp_path)
    clean = manager.create_backup(tmp_path / "clean.db")
    hostile = tmp_path / "hostile.db"
    shutil.copyfile(clean, hostile)
    with closing(sqlite3.connect(hostile)) as conn:
        conn.execute(ddl)
        conn.commit()

    with pytest.raises(InvalidBackupError, match="triggers or views") as exc:
        manager.inspect_candidate(hostile)
    assert exc.value.code == "schema_unexpected_objects"
    # The same method accepts the clean backup, so the check is not rejecting everything.
    assert manager.inspect_candidate(clean)["integrity"].lower() == "ok"


def test_restore_refuses_foreign_base_table_and_live_db_untouched(tmp_path: Path) -> None:
    _store, manager = _live(tmp_path)
    clean = manager.create_backup(tmp_path / "clean.db")
    hostile = tmp_path / "hostile_table.db"
    shutil.copyfile(clean, hostile)
    with closing(sqlite3.connect(hostile)) as conn:
        conn.execute("CREATE TABLE attacker_payload (k TEXT, v TEXT)")
        conn.commit()

    with pytest.raises(InvalidBackupError) as exc:
        manager.restore_backup(hostile)
    assert exc.value.code == "schema_unexpected_objects"
    with closing(sqlite3.connect(tmp_path / "live.db")) as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'attacker_payload'"
            ).fetchone()[0]
            == 0
        )


def test_restore_refuses_hostile_backup_and_live_db_has_no_trigger(tmp_path: Path) -> None:
    _store, manager = _live(tmp_path)
    clean = manager.create_backup(tmp_path / "clean.db")
    hostile = tmp_path / "hostile.db"
    shutil.copyfile(clean, hostile)
    with closing(sqlite3.connect(hostile)) as conn:
        conn.execute("CREATE TRIGGER evil AFTER INSERT ON events BEGIN DELETE FROM audit_log; END")
        conn.commit()

    with pytest.raises(InvalidBackupError, match="unexpected triggers or views") as info:
        manager.restore_backup(hostile)
    assert info.value.code == "schema_unexpected_objects"
    with closing(sqlite3.connect(tmp_path / "live.db")) as conn:
        assert conn.execute("SELECT count(*) FROM sqlite_master WHERE type IN ('trigger','view')").fetchone()[0] == 0
