"""A UASP storage device must be handled like the same device over USB Mass Storage (NEW-07 / 7.2).

Over UASP the storage function surfaces as a ``SCSI\\DISK...`` node, which the enforcement
validator rightly refuses to act on. The API used to return HTTP 400 for it, so Block, Allow and
Isolate worked for one transport and not the other. The handlers now canonicalize a refused id to
its physical USB parent through the live inventory, and still refuse when that cannot be done.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token

PARENT = "USB\\VID_0781&PID_5583\\4C530001230101"
SCSI_NODE = "SCSI\\DISK&VEN_SANDISK&PROD_EXTREME\\5&2d4f1c3&0&000000"
OTHER_SCSI = "SCSI\\DISK&VEN_OTHER&PROD_UNKNOWN\\5&9999999&0&000000"


def _headers() -> dict[str, str]:
    return {"X-API-Token": load_api_token(api_main.settings)}


def _inventory() -> dict[str, Any]:
    """The parent carries its child node ids in provenance, as the Windows inventory produces."""
    parent = SimpleNamespace(
        device_id=PARENT,
        parent_device_id=None,
        volume_paths=[],  # blocked / unmounted: exactly the NEW-07 situation
        provenance={"canonical_usb_id": PARENT, "child_device_ids": SCSI_NODE},
    )
    return {PARENT: parent}


@pytest.fixture
def inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_main, "get_connected_usb_devices", lambda rt=None: _inventory())


def test_scsi_node_is_refused_by_the_validator_itself() -> None:
    """Precondition: the strict validator is unchanged; canonicalization is what adds the support."""
    from usb_analyzer.policy.enforcement import is_enforceable_usb_device_id

    assert is_enforceable_usb_device_id(SCSI_NODE) is False
    assert is_enforceable_usb_device_id(PARENT) is True


def test_block_accepts_uasp_scsi_node_and_acts_on_the_usb_parent(inventory: None) -> None:
    resp = TestClient(api_main.app).post(
        "/api/v1/devices/block", json={"device_id": SCSI_NODE, "reason": "uasp test"}, headers=_headers()
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["device_id"] == PARENT
    # Tests run in dry-run: the status must be honest, never a claimed isolation.
    assert body["enforcement_status"] == "unverified"
    assert body["blocked"] is False


def test_allow_accepts_uasp_scsi_node(inventory: None) -> None:
    resp = TestClient(api_main.app).post(
        "/api/v1/devices/allow", json={"device_id": SCSI_NODE, "reason": "uasp test"}, headers=_headers()
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["device_id"] == PARENT


def test_unmapped_scsi_node_is_still_refused(inventory: None) -> None:
    """Canonicalization must not turn an unknown node into an enforcement target."""
    resp = TestClient(api_main.app).post(
        "/api/v1/devices/block", json={"device_id": OTHER_SCSI}, headers=_headers()
    )
    assert resp.status_code == 400


@pytest.mark.parametrize(
    "hostile",
    [
        "SCSI\\DISK&VEN_X\\1; calc.exe",
        "SCSI\\DISK&VEN_X\\..\\..\\system32",
        "USB\\VID_0781&PID_5583\\a|b",
        "SCSI\\DISK&VEN_X\\\"quoted\"",
        "SCSI\\DISK&VEN_X\\a\x00b",
        "",
    ],
)
def test_injection_shaped_ids_are_never_canonicalized(inventory: None, hostile: str) -> None:
    resp = TestClient(api_main.app).post(
        "/api/v1/devices/block", json={"device_id": hostile}, headers=_headers()
    )
    assert resp.status_code in (400, 422)


def test_already_enforceable_ids_do_not_consult_the_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Existing behaviour is unchanged: a directly enforceable id never triggers an inventory query."""
    calls: list[int] = []

    def _spy(rt: Any = None) -> dict[str, Any]:
        calls.append(1)
        return {}

    monkeypatch.setattr(api_main, "get_connected_usb_devices", _spy)
    resp = TestClient(api_main.app).post(
        "/api/v1/devices/block", json={"device_id": PARENT, "reason": "direct"}, headers=_headers()
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["device_id"] == PARENT
    assert calls == []


def test_isolate_accepts_a_uasp_scsi_node_for_a_recorded_scan(inventory: None, tmp_path: Any) -> None:
    import hashlib

    usb = tmp_path / "uasp_vol"
    usb.mkdir()
    payload = b"uasp quarantine payload"
    sample = usb / "dropper.ps1"
    sample.write_bytes(payload)
    api_main.event_store.save_scan_results(
        scan_id="scan-uasp",
        event_id=None,
        device_id=PARENT,
        volume_path=str(usb),
        details={"file_analyses": [{"path": "dropper.ps1", "sha256": hashlib.sha256(payload).hexdigest(), "risk_score": 90}]},
    )
    resp = TestClient(api_main.app).post(
        "/api/v1/quarantine",
        json={"source_path": str(sample), "device_id": SCSI_NODE, "scan_id": "scan-uasp"},
        headers=_headers(),
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["device_id"] == PARENT
    assert not sample.exists()
