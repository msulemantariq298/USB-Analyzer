"""API behaviour for fail-safe DB restore (C6) and quarantine without a mounted volume (C5)."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token
from usb_analyzer.core.database import DatabaseBackupManager, DatabaseLockedError
from usb_analyzer.core.events import DeviceEvent

DEVICE = "USBSTOR\\DISK&VEN_TEST\\QVOL_01"


def _headers() -> dict[str, str]:
    return {"X-API-Token": load_api_token(api_main.settings)}


def _live() -> Path:
    return Path(api_main.event_store.database_path)


def _backups() -> Path:
    path = Path(api_main.settings.data_dir) / "backups"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _events_snapshot() -> list[tuple[str, str]]:
    with closing(sqlite3.connect(_live())) as conn:
        return [(str(r[0]), str(r[1])) for r in conn.execute("SELECT id, record_hash FROM events ORDER BY rowid")]


def _failed_restore_audits() -> int:
    return sum(
        1
        for row in api_main.event_store.list_audit_log(limit=1000)
        if row["action"] == "database.restore" and row["status"] == "failed"
    )


def test_restore_rejections_are_sanitized_and_leave_live_identical(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(api_main.app)
    api_main.event_store.add(DeviceEvent(device_id="usb:prod", source="test", event_type="device.connected"))
    good = DatabaseBackupManager(_live()).create_backup(_backups() / "good.db")
    before = _events_snapshot()
    failed_before = _failed_restore_audits()

    (_backups() / "junk.db").write_bytes(b"not sqlite" * 50)
    future = _backups() / "future.db"
    shutil.copyfile(good, future)
    with closing(sqlite3.connect(future)) as conn:
        conn.execute("PRAGMA user_version = 999")
        conn.commit()

    for name in ("junk.db", "future.db"):
        resp = client.post("/api/v1/database/restore", json={"filename": name}, headers=_headers())
        assert resp.status_code == 422, resp.text
        detail = resp.json()["detail"]
        assert name in detail
        assert str(api_main.settings.data_dir) not in detail and "Traceback" not in detail
    # Manager-level tests prove byte identity; through the API only failure audit rows are added.
    assert _events_snapshot() == before
    assert _failed_restore_audits() == failed_before + 2

    def _locked(self: DatabaseBackupManager) -> None:
        raise DatabaseLockedError("The live database is busy; the live database was not changed")

    monkeypatch.setattr(DatabaseBackupManager, "_checkpoint_live", _locked)
    resp = client.post("/api/v1/database/restore", json={"filename": "good.db"}, headers=_headers())
    assert resp.status_code == 423
    assert _events_snapshot() == before


def test_restore_success_reports_safety_backup_and_reconciliation() -> None:
    client = TestClient(api_main.app)
    api_main.event_store.add(DeviceEvent(device_id="usb:keep", source="test", event_type="device.connected"))
    resp = client.post("/api/v1/database/backup", json={"filename": "snap.db"}, headers=_headers())
    assert resp.status_code == 200
    resp = client.post("/api/v1/database/restore", json={"filename": "snap.db"}, headers=_headers())
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["safety_backup"].startswith("pre_restore_")
    assert (_backups() / data["safety_backup"]).is_file()
    assert isinstance(data["quarantine_reconciliation"], dict)
    listing = client.get("/api/v1/database/backups", headers=_headers()).json()
    assert any(item["filename"] == data["safety_backup"] for item in listing)


def test_quarantine_and_restore_work_with_no_mounted_volume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(api_main.app)
    usb = tmp_path / "usb_blocked"
    usb.mkdir()
    sample = usb / "dropper.ps1"
    sample.write_bytes(b"malicious payload")
    unrecorded = usb / "other.ps1"
    unrecorded.write_bytes(b"other")
    api_main.event_store.save_scan_results(
        scan_id="scan-c5",
        event_id=None,
        device_id=DEVICE,
        volume_path=str(usb),
        details={
            "file_analyses": [
                {"path": "dropper.ps1", "sha256": hashlib.sha256(b"malicious payload").hexdigest(), "risk_score": 95}
            ]
        },
    )
    monkeypatch.setattr(api_main, "get_mounted_usb_volumes", lambda: [])

    resp = client.post(
        "/api/v1/quarantine", json={"source_path": str(unrecorded), "device_id": DEVICE}, headers=_headers()
    )
    assert resp.status_code == 403
    assert unrecorded.exists()

    resp = client.post(
        "/api/v1/quarantine",
        json={"source_path": str(sample), "device_id": DEVICE, "scan_id": "scan-c5"},
        headers=_headers(),
    )
    assert resp.status_code == 201, resp.text
    rec = resp.json()
    assert rec["authorization"] == "recorded_scan" and rec["status"] == "quarantined"
    assert not sample.exists()

    # No mounted volume and no target_dir: the operator must choose a destination.
    resp = client.post(f"/api/v1/quarantine/{rec['id']}/restore", headers=_headers())
    assert resp.status_code == 409
    assert "target_dir" in resp.json()["detail"]
    # The application data directory is never a valid destination.
    resp = client.post(
        f"/api/v1/quarantine/{rec['id']}/restore",
        json={"target_dir": str(api_main.settings.data_dir)},
        headers=_headers(),
    )
    assert resp.status_code == 403
    resp = client.post(
        f"/api/v1/quarantine/{rec['id']}/restore",
        json={"target_dir": str(tmp_path / "missing")},
        headers=_headers(),
    )
    assert resp.status_code == 404

    dest = tmp_path / "analyst_folder"
    dest.mkdir()
    resp = client.post(
        f"/api/v1/quarantine/{rec['id']}/restore", json={"target_dir": str(dest)}, headers=_headers()
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "restored"
    assert (dest / "dropper.ps1").read_bytes() == b"malicious payload"

    resp = client.post(
        f"/api/v1/quarantine/{rec['id']}/restore", json={"target_dir": str(dest)}, headers=_headers()
    )
    assert resp.status_code == 409


def test_restore_rejects_broken_event_chain_by_default_and_allows_override() -> None:
    client = TestClient(api_main.app)
    api_main.event_store.clear()
    ev = DeviceEvent(device_id="usb:chain", source="test", event_type="device.connected")
    api_main.event_store.add(ev)
    backup_path = DatabaseBackupManager(_live()).create_backup(_backups() / "tampered_api.db")
    with closing(sqlite3.connect(backup_path)) as conn:
        conn.execute("UPDATE events SET severity = 'critical' WHERE id = ?", (str(ev.id),))
        conn.commit()

    before = _events_snapshot()
    rejected = client.post(
        "/api/v1/database/restore",
        json={"filename": "tampered_api.db"},
        headers=_headers(),
    )
    assert rejected.status_code == 422, rejected.text
    assert _events_snapshot() == before

    forced = client.post(
        "/api/v1/database/restore",
        json={"filename": "tampered_api.db", "allow_broken_chain": True},
        headers=_headers(),
    )
    assert forced.status_code == 200, forced.text
    fdata = forced.json()
    assert fdata["chain_valid"] is False
    assert fdata["integrity"] == "chain_invalid"
    assert fdata["broken_event_ids"] == [str(ev.id)]
    assert fdata["anchored_gaps"] == 0
