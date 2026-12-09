"""Contract C6: fail-safe database restore with failure injection (NEW-05)."""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from usb_analyzer.core import database as database_mod
from usb_analyzer.core.database import (
    DatabaseBackupManager,
    DatabaseLockedError,
    DatabaseRestoreError,
    EventStore,
    InsufficientStorageError,
    InvalidBackupError,
    RestoreRolledBackError,
)
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.migrations import SCHEMA_VERSION


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _event(tag: str) -> DeviceEvent:
    return DeviceEvent(device_id=f"usb:{tag}", source="test", event_type="device.connected", details={"tag": tag})


def _event_ids(db: Path) -> set[str]:
    with closing(sqlite3.connect(db)) as conn:
        return {str(r[0]) for r in conn.execute("SELECT id FROM events")}


@pytest.fixture
def env(tmp_path: Path) -> dict[str, object]:
    live = tmp_path / "data" / "usb_analyzer.db"
    store = EventStore(live)
    backup_event = _event("in-backup")
    store.add(backup_event)
    backups = tmp_path / "data" / "backups"
    mgr = DatabaseBackupManager(live, lock_timeout=0.3, replace_retries=2, replace_retry_delay=0.01)
    backup = mgr.create_backup(backups / "good.db")
    production_event = _event("production-only")
    store.add(production_event)
    return {
        "live": live,
        "store": store,
        "mgr": mgr,
        "backup": backup,
        "backups": backups,
        "backup_event": backup_event,
        "production_event": production_event,
    }


def _assert_live_untouched(env: dict[str, object], before: str) -> None:
    live = env["live"]
    assert isinstance(live, Path)
    assert _sha(live) == before, "live database bytes changed by a failed restore"
    assert str(env["production_event"].id) in _event_ids(live)  # type: ignore[attr-defined]
    leftovers = [p.name for p in live.parent.iterdir() if ".restore-" in p.name]
    assert leftovers == []


def _write_variant(env: dict[str, object], name: str, sql: list[str]) -> Path:
    src = env["backup"]
    assert isinstance(src, Path)
    dest = src.with_name(name)
    shutil.copyfile(src, dest)
    with closing(sqlite3.connect(dest)) as conn:
        for stmt in sql:
            conn.execute(stmt)
        conn.commit()
    return dest


def test_valid_restore_creates_safety_backup_and_replaces_atomically(env: dict[str, object]) -> None:
    mgr, live, backups = env["mgr"], env["live"], env["backups"]
    assert isinstance(mgr, DatabaseBackupManager) and isinstance(live, Path) and isinstance(backups, Path)
    report = mgr.restore_backup_detailed(env["backup"], safety_backup_dir=backups)  # type: ignore[arg-type]

    ids = _event_ids(live)
    assert str(env["backup_event"].id) in ids  # type: ignore[attr-defined]
    assert str(env["production_event"].id) not in ids  # type: ignore[attr-defined]
    assert report.schema_version == SCHEMA_VERSION and report.integrity == "ok"
    assert report.safety_backup is not None and report.safety_backup.name.startswith("pre_restore_")
    # The safety backup holds the pre-restore production rows.
    assert str(env["production_event"].id) in _event_ids(report.safety_backup)  # type: ignore[attr-defined]
    assert EventStore(live).verify_chain()["valid"] is True


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (b"this is not a database at all" * 20, "invalid_backup"),
        (b"SQLite format 3\x00" + os.urandom(8192), "invalid_backup"),
    ],
)
def test_invalid_and_random_files_are_rejected_without_touching_live(
    env: dict[str, object], payload: bytes, code: str
) -> None:
    live, backups, mgr = env["live"], env["backups"], env["mgr"]
    assert isinstance(live, Path) and isinstance(backups, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    bad = backups / "bad.db"
    bad.write_bytes(payload)
    with pytest.raises(InvalidBackupError) as info:
        mgr.restore_backup(bad)
    assert info.value.code == code
    assert str(backups) not in info.value.public_message
    _assert_live_untouched(env, before)


def test_corrupted_pages_are_rejected(env: dict[str, object]) -> None:
    live, mgr, backup = env["live"], env["mgr"], env["backup"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager) and isinstance(backup, Path)
    before = _sha(live)
    corrupt = backup.with_name("corrupt.db")
    data = bytearray(backup.read_bytes())
    page = 4096 if len(data) > 8192 else 1024
    data[page + 8 : page + 600] = os.urandom(592)
    corrupt.write_bytes(bytes(data))
    with pytest.raises(InvalidBackupError, match=r"integrity check|SQLite database") as info:
        mgr.restore_backup(corrupt)
    assert info.value.public_message
    _assert_live_untouched(env, before)


def test_future_user_version_never_overwrites_live(env: dict[str, object]) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    future = _write_variant(env, "future.db", ["PRAGMA user_version = 999"])
    with pytest.raises(InvalidBackupError) as info:
        mgr.restore_backup(future)
    assert info.value.code == "unsupported_schema_version"
    _assert_live_untouched(env, before)


def test_missing_table_and_missing_column_are_rejected(env: dict[str, object]) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    no_table = _write_variant(env, "no_table.db", ["DROP TABLE audit_log"])
    with pytest.raises(InvalidBackupError) as info:
        mgr.restore_backup(no_table)
    assert info.value.code == "schema_incomplete" and "audit_log" in info.value.public_message
    no_column = _write_variant(env, "no_column.db", ["ALTER TABLE quarantine_records DROP COLUMN last_error"])
    with pytest.raises(InvalidBackupError) as info2:
        mgr.restore_backup(no_column)
    assert "quarantine_records.last_error" in info2.value.public_message
    _assert_live_untouched(env, before)


def test_older_supported_legacy_schema_is_staged_and_migrated(env: dict[str, object], tmp_path: Path) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    legacy = tmp_path / "legacy_v0.db"
    with closing(sqlite3.connect(legacy)) as conn:
        conn.execute(
            "CREATE TABLE events (id TEXT PRIMARY KEY, time TEXT NOT NULL, device_id TEXT NOT NULL, "
            "source TEXT NOT NULL, severity TEXT NOT NULL, event_type TEXT NOT NULL, details TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO events VALUES ('11111111-1111-4111-8111-111111111111', '2026-01-01T00:00:00+00:00', "
            "'usb:legacy', 'monitor', 'info', 'device.connected', '{}')"
        )
        conn.commit()
    legacy_hash = _sha(legacy)
    report = mgr.restore_backup_detailed(legacy)
    assert report.source_schema_version == 0 and report.migrated is True
    assert report.schema_version == SCHEMA_VERSION
    assert _sha(legacy) == legacy_hash, "restore candidate must never be modified"
    assert _event_ids(live) == {"11111111-1111-4111-8111-111111111111"}
    assert EventStore(live).verify_chain()["valid"] is True


def test_locked_live_database_is_refused(env: dict[str, object]) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    holder = sqlite3.connect(live, timeout=0.1)
    try:
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("INSERT INTO policy_settings (key, value) VALUES ('lock', 'held')")
        with pytest.raises(DatabaseLockedError) as info:
            mgr.restore_backup(env["backup"])  # type: ignore[arg-type]
        assert info.value.http_status == 423
    finally:
        holder.rollback()
        holder.close()
    _assert_live_untouched(env, before)


def test_disk_full_during_staging(env: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)

    def _full(source: Path, staged: Path) -> None:
        staged.write_bytes(b"partial")
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(mgr, "_stage_copy", _full)
    with pytest.raises(InsufficientStorageError) as info:
        mgr.restore_backup(env["backup"])  # type: ignore[arg-type]
    assert info.value.http_status == 507
    _assert_live_untouched(env, before)


def test_failure_during_os_replace_leaves_live_identical(
    env: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    real_replace = os.replace

    def _replace(src: object, dst: object) -> None:
        if Path(str(dst)) == live:
            raise OSError(errno.EIO, "simulated I/O error")
        real_replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(database_mod.os, "replace", _replace)
    with pytest.raises(DatabaseRestoreError) as info:
        mgr.restore_backup(env["backup"])  # type: ignore[arg-type]
    assert "not changed" in info.value.public_message
    _assert_live_untouched(env, before)

    def _sharing_violation(src: object, dst: object) -> None:
        if Path(str(dst)) == live:
            raise PermissionError(errno.EACCES, "file in use")
        real_replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(database_mod.os, "replace", _sharing_violation)
    with pytest.raises(DatabaseLockedError, match="held open by another process") as info:
        mgr.restore_backup(env["backup"])  # type: ignore[arg-type]
    assert info.value.http_status == 423
    _assert_live_untouched(env, before)


def test_post_replace_verification_failure_rolls_back(env: dict[str, object], monkeypatch: pytest.MonkeyPatch) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    ids_before = _event_ids(live)

    def _boom() -> dict[str, object]:
        raise RuntimeError("simulated verification failure")

    monkeypatch.setattr(mgr, "_verify_live_after_restore", _boom)
    with pytest.raises(RestoreRolledBackError, match="previous database was restored") as info:
        mgr.restore_backup(env["backup"])  # type: ignore[arg-type]
    assert info.value.http_status == 500
    assert _event_ids(live) == ids_before
    assert mgr.verify_database(live)["ok"] is True


def test_uncheckpointed_wal_sidecar_is_captured_in_safety_backup(env: dict[str, object]) -> None:
    live, mgr, store, backups = env["live"], env["mgr"], env["store"], env["backups"]
    assert (
        isinstance(live, Path)
        and isinstance(mgr, DatabaseBackupManager)
        and isinstance(store, EventStore)
        and isinstance(backups, Path)
    )
    wal_only = _event("wal-only")
    wal_copy = live.with_name("saved-wal")
    with closing(sqlite3.connect(live)) as keeper:
        keeper.execute("PRAGMA wal_autocheckpoint=0")
        keeper.execute("BEGIN")
        keeper.execute("SELECT COUNT(*) FROM events").fetchone()
        store.add(wal_only)
        assert Path(f"{live}-wal").stat().st_size > 0
        # Live backup while keeper holds an active transaction must read committed WAL frames directly
        live_safety = mgr._create_safety_backup(backups)
        assert str(wal_only.id) in _event_ids(live_safety)
        shutil.copyfile(f"{live}-wal", wal_copy)
    shutil.copyfile(wal_copy, f"{live}-wal")  # also verify crash-left WAL frames during restore
    assert Path(f"{live}-wal").stat().st_size > 0
    assert str(wal_only.id) in _event_ids(live)

    report = mgr.restore_backup_detailed(env["backup"])  # type: ignore[arg-type]
    assert report.safety_backup is not None
    assert str(wal_only.id) in _event_ids(report.safety_backup)
    assert str(wal_only.id) not in _event_ids(live)
    assert not Path(f"{live}-wal").exists() or Path(f"{live}-wal").stat().st_size == 0
    assert mgr.verify_database(live)["ok"] is True


def test_backup_candidate_with_wal_content_is_rejected(env: dict[str, object]) -> None:
    live, mgr, backup = env["live"], env["mgr"], env["backup"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager) and isinstance(backup, Path)
    before = _sha(live)
    Path(f"{backup}-wal").write_bytes(b"\x00" * 64)
    with pytest.raises(InvalidBackupError, match="uncheckpointed WAL sidecar"):
        mgr.restore_backup(backup)
    _assert_live_untouched(env, before)


def test_listing_verification_does_not_create_sidecars_or_raise(env: dict[str, object]) -> None:
    backups, mgr = env["backups"], env["mgr"]
    assert isinstance(backups, Path) and isinstance(mgr, DatabaseBackupManager)
    junk = backups / "junk.db"
    junk.write_bytes(b"garbage")
    assert mgr.verify_database(junk, read_only=True)["ok"] is False
    assert mgr.verify_database(env["backup"], read_only=True)["ok"] is True  # type: ignore[arg-type]
    assert sorted(p.name for p in backups.iterdir() if p.name.endswith(("-wal", "-shm"))) == []


def test_tampered_hash_chain_restore_is_rejected_without_touching_live(env: dict[str, object]) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    tampered = _write_variant(
        env,
        "tampered_chain.db",
        ["UPDATE events SET severity = 'critical'"],
    )
    with pytest.raises(InvalidBackupError) as info:
        mgr.restore_backup_detailed(tampered)
    assert info.value.code == "event_chain_invalid"
    _assert_live_untouched(env, before)


@pytest.mark.parametrize("downgrade_v0", [False, True])
def test_nulled_record_hash_is_never_laundered_and_fails_restore(
    env: dict[str, object], downgrade_v0: bool
) -> None:
    live, mgr = env["live"], env["mgr"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    before = _sha(live)
    stmts = ["UPDATE events SET record_hash = NULL, prev_hash = NULL"]
    if downgrade_v0:
        stmts.append("PRAGMA user_version = 0")
    nulled = _write_variant(env, f"nulled_{downgrade_v0}.db", stmts)
    with pytest.raises(InvalidBackupError) as info:
        mgr.restore_backup_detailed(nulled)
    assert info.value.code == "event_chain_invalid"
    _assert_live_untouched(env, before)


def test_allow_broken_chain_restores_with_honest_report(env: dict[str, object]) -> None:
    live, mgr, backup_event = env["live"], env["mgr"], env["backup_event"]
    assert isinstance(live, Path) and isinstance(mgr, DatabaseBackupManager)
    tampered = _write_variant(
        env,
        "tampered_allowed.db",
        ["UPDATE events SET severity = 'critical'"],
    )
    report = mgr.restore_backup_detailed(tampered, allow_broken_chain=True)
    assert report.chain_valid is False
    assert report.integrity == "chain_invalid"
    assert report.broken_event_ids == [str(backup_event.id)]  # type: ignore[attr-defined]


def test_list_backups_excludes_sidecars_temps_and_reparse_points(env: dict[str, object], tmp_path: Path) -> None:
    backups, mgr = env["backups"], env["mgr"]
    assert isinstance(backups, Path) and isinstance(mgr, DatabaseBackupManager)

    # Create WAL/SHM/journal sidecars and temp file alongside the valid backup
    for suffix in ("-wal", "-shm", "-journal"):
        (backups / f"good.db{suffix}").write_bytes(b"sidecar-bytes")
        (backups / f"orphan.db{suffix}").write_bytes(b"orphan-sidecar")
    (backups / ".hidden.db.tmp").write_bytes(b"tmp")

    outside = tmp_path / "outside_backup.db"
    shutil.copyfile(env["backup"], outside)  # type: ignore[arg-type]
    symlink_db = backups / "symlink_evil.db"
    try:
        symlink_db.symlink_to(outside)
    except OSError:
        symlink_db = None  # type: ignore[assignment]

    try:
        listing = mgr.list_backups(backups)
        names = [item["filename"] for item in listing]
        assert "good.db" in names
        assert not any(n.endswith(("-wal", "-shm", "-journal", ".tmp")) for n in names)
        assert "symlink_evil.db" not in names
        if symlink_db is not None:
            assert mgr.verify_database(symlink_db, read_only=True)["ok"] is False
        assert mgr.verify_database(backups / "good.db-wal", read_only=True)["ok"] is False
    finally:
        if symlink_db is not None and symlink_db.is_symlink():
            symlink_db.unlink(missing_ok=True)
