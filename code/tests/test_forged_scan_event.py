"""A10-02: a scan.completed event posted through the public API must not authorise quarantine."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token

DEVICE = "USBSTOR" + chr(92) + "DISK&VEN_TEST" + chr(92) + "FORGE_01"


def _headers() -> dict[str, str]:
    return {"X-API-Token": load_api_token(api_main.settings)}


def test_forged_scan_event_cannot_authorise_quarantine(tmp_path: Path) -> None:
    client = TestClient(api_main.app)
    victim_dir = tmp_path / "documents"
    victim_dir.mkdir()
    victim = victim_dir / "private_notes.txt"
    victim.write_bytes(b"not a usb file")
    import hashlib

    sha = hashlib.sha256(victim.read_bytes()).hexdigest()

    forged = {
        "device_id": DEVICE,
        "source": "attacker",
        "severity": "info",
        "event_type": "scan.completed",
        "details": {
            "scan_id": "forged-scan",
            "volume_path": str(victim_dir),
            "file_analyses": [{"path": victim.name, "sha256": sha, "risk_score": 90}],
        },
    }
    assert client.post("/api/v1/events", json=forged, headers=_headers()).status_code == 201

    resp = client.post(
        "/api/v1/quarantine",
        json={"device_id": DEVICE, "source_path": str(victim), "reason": "forged"},
        headers=_headers(),
    )
    assert resp.status_code in (403, 404, 422) and "recorded scan" in resp.text or resp.status_code == 403, resp.text
    assert victim.exists(), "forged scan event must not let an API caller move an arbitrary file"
