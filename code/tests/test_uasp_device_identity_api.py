"""A UASP storage device must be handled like the same device over USB Mass Storage (NEW-07 / 7.2).

Over UASP the storage function surfaces as a ``SCSI\\DISK...`` node, which the enforcement
validator rightly refuses to act on. The API used to return HTTP 400 for it, so Block, Allow and
Isolate worked for one transport and not the other. The handlers now canonicalize a refused id to
its physical USB parent through the live inventory, and still refuse when that cannot be done.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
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


def test_policy_engine_uasp_block_and_whitelist_reconcile_clears_all_ids(tmp_path: Path) -> None:
    from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus
    from usb_analyzer.policy.engine import PolicyEngine
    from usb_analyzer.policy.models import PolicyMode, WhitelistEntry
    from usb_analyzer.policy.store import WhitelistStore

    class FakeResultBlocker:
        def __init__(self) -> None:
            self.disable_calls: list[str] = []
            self.enable_calls: list[str] = []

        def disable_device_result(self, device_id: str) -> EnforcementResult:
            self.disable_calls.append(device_id)
            return EnforcementResult(EnforcementStatus.BLOCKED_ACTIVE_PORT, "Disabled", device_id)

        def enable_device_result(self, device_id: str) -> EnforcementResult:
            self.enable_calls.append(device_id)
            return EnforcementResult(EnforcementStatus.UNBLOCKED_ACTIVE_PORT, "Enabled", device_id)

    store = WhitelistStore(tmp_path / "uasp_policy.db")
    blocker = FakeResultBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE, inventory_provider=_inventory)

    decision, block_ev = engine.block_threat(SCSI_NODE, "Malware on UASP drive", threat_type="storage_malware")
    assert decision.device_id == PARENT
    assert block_ev.device_id == PARENT
    assert blocker.disable_calls == [PARENT]

    records = engine.blocked_device_records()
    assert PARENT.casefold() in records
    assert SCSI_NODE.casefold() in records
    assert records[PARENT.casefold()]["serial_number"] == "4C530001230101"
    assert SCSI_NODE in records[PARENT.casefold()]["alternate_device_ids"]
    assert PARENT in records[SCSI_NODE.casefold()]["alternate_device_ids"]

    # Reconcile by child SCSI_NODE OR serial/VID/PID -> unblocks PARENT and removes BOTH IDs
    entry = WhitelistEntry(
        name="Trusted SanDisk Extreme",
        vendor_id="0781",
        product_id="5583",
        serial_number="4C530001230101",
    )
    results = engine.reconcile_whitelist_entry(entry)
    assert len(results) == 1
    assert results[0].status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT
    assert blocker.enable_calls == [PARENT]
    assert PARENT not in engine.blocked_device_ids
    assert SCSI_NODE not in engine.blocked_device_ids
    assert engine.blocked_device_records() == {}

    # Also test matching by alternate child device_id directly
    engine.block_threat(SCSI_NODE, "Re-block UASP", threat_type="storage_malware")
    child_entry = WhitelistEntry(name="Match by child ID", device_id=SCSI_NODE)
    results2 = engine.reconcile_whitelist_entry(child_entry)
    assert len(results2) == 1
    assert blocker.enable_calls == [PARENT, PARENT]
    assert engine.blocked_device_records() == {}


def test_is_protected_console_hid_checks_alternate_and_child_ids(tmp_path: Path) -> None:
    from usb_analyzer.policy.engine import PolicyEngine
    from usb_analyzer.policy.models import PolicyMode
    from usb_analyzer.policy.store import WhitelistStore

    parent_kbd = r"USB\VID_046D&PID_C31C\KBD_001"
    mi_kbd = r"USB\VID_046D&PID_C31C&MI_00\7&1&0&0000"
    hid_kbd = r"HID\VID_046D&PID_C31C&MI_00\8&1&0&0000"
    inv = {
        parent_kbd: SimpleNamespace(
            device_id=parent_kbd,
            parent_device_id=None,
            provenance={"canonical_usb_id": parent_kbd, "child_device_ids": f"{mi_kbd}|{hid_kbd}"},
        )
    }
    engine = PolicyEngine(store=WhitelistStore(tmp_path / "hid.db"), mode=PolicyMode.ENFORCE)
    engine.update_inventory(inv)
    engine.enroll_console_hid(parent_kbd, vendor_id="046D", product_id="C31C", serial_number="KBD_001")

    assert engine.is_protected_console_hid(parent_kbd) is True
    assert engine.is_protected_console_hid(hid_kbd) is True
    assert engine.is_protected_console_hid(mi_kbd) is True
    assert engine.is_protected_console_hid(r"USB\VID_9999&PID_0001\UNRELATED", alternate_device_ids=[hid_kbd]) is True


def test_storage_scan_canonicalizes_uasp_scsi_node_for_quarantine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    usb = tmp_path / "uasp_vol"
    usb.mkdir()
    sample = usb / "dropper.ps1"
    sample.write_text("Invoke-Expression 'bad'\n", encoding="utf-8")

    inv = {
        PARENT: SimpleNamespace(
            device_id=PARENT,
            parent_device_id=None,
            volume_paths=[],
            provenance={"canonical_usb_id": PARENT, "child_device_ids": SCSI_NODE},
        ),
        SCSI_NODE: SimpleNamespace(
            device_id=SCSI_NODE,
            parent_device_id=PARENT,
            volume_paths=[str(usb)],
            provenance={"canonical_usb_id": PARENT, "parent_usb_id": PARENT},
        ),
    }
    monkeypatch.setattr(api_main, "get_connected_usb_devices", lambda rt=None: inv)

    client = TestClient(api_main.app)
    scan_resp = client.post(
        "/api/v1/storage/scan",
        json={"device_id": SCSI_NODE, "volume_path": str(usb)},
        headers=_headers(),
    )
    assert scan_resp.status_code == 200, scan_resp.text
    scanned = scan_resp.json()["results"]
    assert len(scanned) == 1
    assert scanned[0]["device_id"] == PARENT
    scan_id = scanned[0]["scan_id"]

    # Both the child SCSI_NODE and canonical PARENT work cleanly with /quarantine against the recorded scan.
    quar_resp = client.post(
        "/api/v1/quarantine",
        json={"source_path": str(sample), "device_id": SCSI_NODE, "scan_id": scan_id},
        headers=_headers(),
    )
    assert quar_resp.status_code == 201, quar_resp.text
    assert quar_resp.json()["device_id"] == PARENT
    assert not sample.exists()


def test_storage_scan_rejects_ancestor_reparse_point_component(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    usb = tmp_path / "usb_root"
    sub = usb / "nested_junc" / "payload"
    sub.mkdir(parents=True)
    monkeypatch.setattr(
        api_main,
        "get_mounted_usb_volumes",
        lambda rt=None: [(PARENT, usb)],
    )
    monkeypatch.setattr(
        api_main,
        "_has_reparse_point_component",
        lambda path, **kwargs: "nested_junc" in str(path),
    )

    resp = TestClient(api_main.app).post(
        "/api/v1/storage/scan",
        json={"volume_path": str(sub)},
        headers=_headers(),
    )
    assert resp.status_code == 403
    assert "reparse point" in resp.json()["detail"].lower()


def test_cross_device_storage_scan_and_quarantine_are_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    usb_a = tmp_path / "usb_a"
    usb_b = tmp_path / "usb_b"
    usb_a.mkdir()
    usb_b.mkdir()
    (usb_b / "other.ps1").write_text("Invoke-Expression 'bad'\n", encoding="utf-8")

    dev_a = r"USB\VID_0951&PID_1666\DEV_A"
    dev_b = r"USB\VID_0951&PID_1666\DEV_B"
    monkeypatch.setattr(
        api_main,
        "get_mounted_usb_volumes",
        lambda rt=None: [(dev_a, usb_a), (dev_b, usb_b)],
    )

    client = TestClient(api_main.app)
    scan_resp = client.post(
        "/api/v1/storage/scan",
        json={"device_id": dev_a, "volume_path": str(usb_b)},
        headers=_headers(),
    )
    assert scan_resp.status_code == 403

    quar_resp = client.post(
        "/api/v1/quarantine",
        json={"source_path": str(usb_b / "other.ps1"), "device_id": dev_a, "reason": "Cross-drive"},
        headers=_headers(),
    )
    assert quar_resp.status_code == 403
    assert (usb_b / "other.ps1").exists()


def test_disconnected_uasp_unblock_uses_persisted_blocked_record(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus
    from usb_analyzer.policy.engine import PolicyEngine
    from usb_analyzer.policy.models import PolicyMode
    from usb_analyzer.policy.store import WhitelistStore

    class FakeBlocker:
        def __init__(self) -> None:
            self.enable_calls: list[str] = []

        def disable_device_result(self, device_id: str) -> EnforcementResult:
            return EnforcementResult(EnforcementStatus.BLOCKED_ACTIVE_PORT, "Disabled", device_id)

        def enable_device_result(self, device_id: str) -> EnforcementResult:
            self.enable_calls.append(device_id)
            return EnforcementResult(EnforcementStatus.UNBLOCKED_ACTIVE_PORT, "Enabled", device_id)

    blocker = FakeBlocker()
    engine = PolicyEngine(store=WhitelistStore(tmp_path / "uasp_disconn.db"), blocker=blocker, mode=PolicyMode.ENFORCE)
    engine.update_inventory(_inventory())
    engine.block_threat(SCSI_NODE, "Malware on UASP drive", threat_type="storage_malware")

    # Simulate physical disconnect / parent disabled so live inventory is now empty.
    engine.update_inventory({})
    monkeypatch.setattr(api_main, "get_connected_usb_devices", lambda rt=None: {})

    unblock_res = engine.unblock_device_result(SCSI_NODE, reason="Operator cleared")
    assert unblock_res.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT
    assert blocker.enable_calls == [PARENT]
    assert engine.blocked_device_records() == {}


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS directory junctions are Windows-only")
def test_storage_scan_rejects_unmocked_real_junction_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    usb = tmp_path / "usb_real"
    usb.mkdir()
    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "secret.bin").write_bytes(b"secret")
    junc = usb / "nested_real_junc"
    cmd_exe = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "cmd.exe"
    mk = subprocess.run(  # noqa: S603 - fixed local Windows cmd.exe mklink /J
        [str(cmd_exe), "/c", "mklink", "/J", str(junc), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if mk.returncode != 0:
        pytest.skip(f"NTFS directory junctions unavailable: {mk.stderr or mk.stdout}")
    try:
        monkeypatch.setattr(api_main, "get_mounted_usb_volumes", lambda rt=None: [(PARENT, usb)])
        resp = TestClient(api_main.app).post(
            "/api/v1/storage/scan",
            json={"volume_path": str(junc)},
            headers=_headers(),
        )
        assert resp.status_code == 403
        assert "reparse point" in resp.json()["detail"].lower()
    finally:
        if junc.exists():
            junc.rmdir()
