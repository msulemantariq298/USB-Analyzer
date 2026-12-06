import json
import logging
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from usb_analyzer.core.config import (
    APP_VERSION,
    Settings,
    clear_settings_cache,
    get_default_data_dir,
    get_repo_root,
    get_settings,
)
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
from usb_analyzer.core.migrations import SCHEMA_VERSION
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry
from usb_analyzer.policy.store import WhitelistStore


def test_event_store_round_trips_events(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    event = DeviceEvent(
        device_id="usb:test",
        source="test",
        severity=EventSeverity.WARNING,
        event_type="device.flagged",
        details={"reason": "unknown"},
    )

    store.add(event)

    result = store.list()
    assert len(result) == 1
    assert result[0] == event


def test_event_store_accepts_repeated_identical_event_id(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    event = DeviceEvent(
        device_id="usb:test",
        source="test",
        event_type="scan.completed",
    )

    assert store.add(event) == event
    assert store.add(event) == event
    assert store.list() == [event]


def test_event_store_rejects_reused_id_with_different_data(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "events.db")
    event = DeviceEvent(
        device_id="usb:test",
        source="test",
        event_type="scan.completed",
    )
    conflicting_event = event.model_copy(update={"event_type": "scan.failed"})

    store.add(event)

    with pytest.raises(ValueError, match="already exists with different data"):
        store.add(conflicting_event)


def test_deterministic_config_paths_independent_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("USB_ANALYZER_DATA_DIR", raising=False)
    monkeypatch.delenv("USB_ANALYZER_DATABASE_PATH", raising=False)
    monkeypatch.delenv("USB_ANALYZER_QUARANTINE_DIR", raising=False)
    monkeypatch.delenv("USB_ANALYZER_LOG_DIR", raising=False)
    monkeypatch.delenv("USB_ANALYZER_SPOOL_DIR", raising=False)
    monkeypatch.delenv("USB_ANALYZER_AUTH_TOKEN_PATH", raising=False)
    clear_settings_cache()

    repo_root = get_repo_root()
    assert repo_root is not None
    expected_data = (repo_root / "data").resolve()

    other_cwd = tmp_path / "anywhere_else"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    assert get_default_data_dir() == expected_data

    cfg = get_settings()
    assert cfg.app_version == APP_VERSION
    assert cfg.data_dir == expected_data
    assert cfg.database_path == expected_data / "usb_analyzer.db"
    assert cfg.quarantine_dir == expected_data / "quarantine"
    assert cfg.log_dir == expected_data / "logs"
    assert cfg.spool_dir == expected_data / "spool"
    assert cfg.auth_token_path == expected_data / ".api_token"

    monkeypatch.setenv("USB_ANALYZER_POLICY_MODE", "balanced")
    clear_settings_cache()
    balanced_cfg = get_settings()
    assert balanced_cfg.policy_mode == "balanced"

    with pytest.raises(ValueError, match="Unsupported policy_mode"):
        Settings(policy_mode="invalid_mode")


def test_schema_v2_migration_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE events (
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
        conn.execute(
            """
            INSERT INTO events (id, time, device_id, source, severity, event_type, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "11111111-1111-4111-8111-111111111111",
                "2026-11-23T05:12:53+00:00",
                r"USB\VID_0BDA&PID_0129\20100201396000000",
                "device-monitor",
                "info",
                "device.connected",
                json.dumps({"name": "Card Reader"}),
            ),
        )
        conn.commit()

    store = EventStore(db_path)
    assert store.get_schema_version() == SCHEMA_VERSION
    ok, _ = store.integrity_check()
    assert ok is True

    e2 = DeviceEvent(
        device_id=r"USB\VID_0951&PID_1666\SN1",
        source="device-monitor",
        severity=EventSeverity.INFO,
        event_type="device.connected",
        details={"name": "Kingston"},
    )
    e3 = DeviceEvent(
        device_id=r"USB\VID_0951&PID_1666\SN1",
        source="policy-engine",
        severity=EventSeverity.WARNING,
        event_type="policy.violation",
        details={"reason": "test"},
    )
    store.add(e2)
    store.add(e3)

    verification = store.verify_chain()
    assert verification["valid"] is True
    assert verification["checked_count"] == 3
    assert verification["broken_ids"] == []

    # Simulate unprivileged SQLite payload tampering
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE events SET severity = 'info' WHERE id = ?",
            (str(e3.id),),
        )
        conn.commit()

    tampered = store.verify_chain()
    assert tampered["valid"] is False
    assert tampered["checked_count"] == 3
    assert tampered["broken_ids"] == [str(e3.id)]


def test_event_store_repository_queries_scans_audit_and_retention(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "repo.db")
    now = datetime.now(UTC)
    old_event = DeviceEvent(
        time=now - timedelta(days=120),
        device_id=r"USB\VID_1234&PID_0001\OLD",
        source="device-monitor",
        severity=EventSeverity.INFO,
        event_type="device.connected",
        details={"name": "Old Thumb Drive"},
    )
    warn_event = DeviceEvent(
        time=now - timedelta(minutes=5),
        device_id=r"USB\VID_1234&PID_0002\FLASH1",
        source="storage-scanner",
        severity=EventSeverity.WARNING,
        event_type="scan.completed",
        details={"summary": "Suspicious script payload.ps1"},
    )
    crit_event = DeviceEvent(
        time=now,
        device_id=r"USB\VID_1234&PID_0002\FLASH1",
        source="policy-engine",
        severity=EventSeverity.CRITICAL,
        event_type="device.blocked",
        details={"reason": "Malware detected"},
    )
    store.add_many([old_event, warn_event, crit_event])

    assert store.count() == 3
    assert store.count(severity="warning") == 1
    assert store.count(search="payload.ps1") == 1

    page1 = store.list_paginated(limit=2, offset=0)
    page2 = store.list_paginated(limit=2, offset=2)
    assert [e.id for e in page1] == [crit_event.id, warn_event.id]
    assert [e.id for e in page2] == [old_event.id]

    dev_events = store.get_device_events(r"usb\vid_1234&pid_0002\flash1")
    assert [e.id for e in dev_events] == [crit_event.id, warn_event.id]

    store.save_scan_results(
        scan_id="scan-001",
        event_id=str(warn_event.id),
        device_id=warn_event.device_id,
        volume_path="E:\\",
        details={
            "files_scanned": 2,
            "flagged_count": 1,
            "max_risk_score": 45,
            "volume_risk_level": "suspicious",
            "rule_set_version": "yara-x-0.2.0",
            "file_analyses": [
                {
                    "path": "payload.ps1",
                    "size": 256,
                    "sha256": "a" * 64,
                    "md5": "b" * 32,
                    "file_type": "Text / Script",
                    "entropy": 5.2,
                    "risk_score": 45,
                    "risk_level": "suspicious",
                    "classification": "medium_suspicious",
                    "confidence": "medium",
                    "flags": ["risky_extension"],
                    "risk_factors": [{"indicator": "risky_extension", "points": 20}],
                    "metadata": {"extension": ".ps1"},
                    "yara_matches": [{"rule": "Suspicious_PS"}],
                    "change_status": "new",
                }
            ],
        },
    )
    scans = store.list_file_scans()
    assert len(scans) == 1
    assert scans[0]["scan_id"] == "scan-001"
    assert scans[0]["max_risk_score"] == 45

    analyses = store.list_file_analyses(scan_id="scan-001", min_risk_score=40)
    assert len(analyses) == 1
    assert analyses[0]["path"] == "payload.ps1"
    assert analyses[0]["yara_matches"] == [{"rule": "Suspicious_PS"}]

    audit_id = store.log_audit_action("operator", "manual_scan", "volume", "E:\\")
    audits = store.list_audit_log()
    assert any(a["id"] == audit_id for a in audits)

    purged = store.purge_older_than(90)
    assert purged == 1
    assert store.count() == 2
    assert store.verify_chain()["valid"] is True


def test_database_backup_and_integrity_checked_restore(tmp_path: Path) -> None:
    db_path = tmp_path / "live.db"
    backup_path = tmp_path / "backups" / "live.bak.db"
    store = EventStore(db_path)
    original = DeviceEvent(device_id="usb:bak", source="test", event_type="device.connected")
    store.add(original)

    mgr = DatabaseBackupManager(db_path)
    created = mgr.create_backup(backup_path)
    assert created.exists()
    assert mgr.verify_database(created)["ok"] is True

    store.clear()
    assert store.count() == 0

    mgr.restore_backup(created)
    assert store.count() == 1
    assert store.list()[0] == original

    corrupt_path = tmp_path / "corrupt.db"
    corrupt_path.write_bytes(b"not a valid sqlite database")
    with pytest.raises((ValueError, sqlite3.DatabaseError)):
        mgr.restore_backup(corrupt_path)


def test_whitelist_store_strict_filtering_and_expired_sessions(tmp_path: Path) -> None:
    db_path = tmp_path / "wl.db"
    WhitelistStore(db_path, session_ttl_hours=24)

    # Seed expired session + fresh session
    expired_time = (datetime.now(UTC) - timedelta(hours=30)).isoformat()
    fresh_time = datetime.now(UTC).isoformat()
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "INSERT INTO session_allows (device_id, granted_at) VALUES (?, ?)",
            ("USB\\VID_1111&PID_2222\\OLD", expired_time),
        )
        conn.execute(
            "INSERT INTO session_allows (device_id, granted_at) VALUES (?, ?)",
            ("USB\\VID_1111&PID_2222\\NEW", fresh_time),
        )
        conn.commit()

    # Startup cleanup purges stale session automatically
    reopened = WhitelistStore(db_path, session_ttl_hours=24)
    assert reopened.is_device_allowed_session("USB\\VID_1111&PID_2222\\OLD") is False
    assert reopened.is_device_allowed_session("USB\\VID_1111&PID_2222\\NEW") is True

    # Strict matching: no missing-field bypass, no substring device_id bypass
    entry = WhitelistEntry(
        name="Exact Device",
        serial_number="SN-EXACT",
        vendor_id="0951",
        product_id="1666",
        device_id=r"USB\VID_0951&PID_1666\SN-EXACT",
    )
    reopened.add(entry)
    assert (
        reopened.find_match(
            serial_number="SN-EXACT",
            vendor_id="0951",
            product_id="1666",
            device_id=r"USB\VID_0951&PID_1666\SN-EXACT",
        )
        is not None
    )
    # Missing device_id or substring must NOT match
    assert reopened.find_match(serial_number="SN-EXACT", vendor_id="0951", product_id="1666") is None
    assert (
        reopened.find_match(
            serial_number="SN-EXACT",
            vendor_id="0951",
            product_id="1666",
            device_id=r"USB\VID_0951&PID_1666\SN-EXACT-SPOOF",
        )
        is None
    )

    reopened.set_policy_mode(PolicyMode.AUDIT_ONLY)
    assert reopened.get_policy_mode() == PolicyMode.AUDIT_ONLY
    audit_id = reopened.record_audit_action("tester", "test.action", "whitelist", str(entry.id))
    assert audit_id


def test_rotating_logging_configuration_bounds_files(tmp_path: Path) -> None:
    test_logger = logging.getLogger("usb_analyzer.test_logging")
    log_dir = tmp_path / "logs"
    configure_logging(
        "unit_test",
        log_dir=log_dir,
        level="INFO",
        max_bytes=512,
        backup_count=2,
        console=False,
        target_logger=test_logger,
    )
    try:
        for idx in range(25):
            test_logger.info("Structured rotating log entry %d %s", idx, "x" * 60)
        log_file = log_dir / "unit_test.log"
        assert log_file.exists()
        assert (log_dir / "unit_test.log.1").exists()
        last_line = log_file.read_text(encoding="utf-8").strip().splitlines()[-1]
        parsed = json.loads(last_line)
        assert parsed["service"] == "unit_test"
        assert parsed["level"] == "INFO"
    finally:
        close_managed_handlers(test_logger)


def test_schema_v3_downgrade_guard_clean_backup_and_batch_ingest(tmp_path: Path) -> None:
    import sqlite3
    from contextlib import closing

    from usb_analyzer.core.database import DatabaseBackupManager, EventStore
    from usb_analyzer.core.events import DeviceEvent, EventSeverity

    db_path = tmp_path / "v3.db"
    store = EventStore(db_path)
    assert store.get_schema_version() == SCHEMA_VERSION

    batch = [
        DeviceEvent(
            device_id=f"USB\\VID_0951&PID_1666\\BATCH_{i:03d}",
            source="test",
            severity=EventSeverity.INFO,
            event_type="device.connected",
            details={"idx": i},
        )
        for i in range(50)
    ]
    persisted = store.add_many(batch)
    assert len(persisted) == 50
    assert store.verify_chain()["valid"] is True
    assert store.get_summary_counts()["total_events"] == 50

    backup_dir = tmp_path / "backups"
    backup_file = DatabaseBackupManager(db_path).create_backup(backup_dir / "snap.db")
    assert backup_file.is_file()
    assert not (backup_dir / "snap.db-wal").exists()
    assert not (backup_dir / "snap.db-shm").exists()

    # Future schema version must fail explicitly rather than corrupting newer data
    with closing(sqlite3.connect(backup_file)) as conn, conn:
        conn.execute("PRAGMA user_version = 999")
    with pytest.raises(RuntimeError, match="newer than supported version"):
        EventStore(backup_file)
