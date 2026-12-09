import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token
from usb_analyzer.core.events import EventSeverity
from usb_analyzer.policy.enforcement import (
    MockDeviceBlocker,
    WindowsPnpUtilBlocker,
    is_enforceable_usb_device_id,
    is_valid_windows_usb_device_id,
)
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry
from usb_analyzer.policy.store import WhitelistStore


class SpyBlocker:
    """Tracks every disable/enable call for strict enforcement vs audit-only tests."""

    def __init__(self, should_succeed: bool = True) -> None:
        self.should_succeed = should_succeed
        self.disable_calls: list[str] = []
        self.enable_calls: list[str] = []

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        self.disable_calls.append(device_id)
        if self.should_succeed:
            return True, f"Disabled {device_id}"
        return False, f"Failed {device_id}"

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        self.enable_calls.append(device_id)
        if self.should_succeed:
            return True, f"Enabled {device_id}"
        return False, f"Failed {device_id}"


def test_whitelist_entry_matches() -> None:
    entry = WhitelistEntry(
        name="Kingston DataTraveler",
        serial_number="0014D12345678",
        vendor_id="0951",
        product_id="1666",
        device_id="USB\\VID_0951&PID_1666\\0014D12345678",
    )

    assert entry.matches(
        serial_number="0014D12345678",
        vendor_id="0951",
        product_id="1666",
        device_id="USB\\VID_0951&PID_1666\\0014D12345678",
    )
    assert entry.matches(
        serial_number="0014d12345678",
        vendor_id="0951",
        product_id="1666",
        device_id="usb\\vid_0951&pid_1666\\0014d12345678",
    )

    assert not entry.matches(serial_number="0014D12345678", vendor_id="0951", product_id="1666", device_id=None)
    assert not entry.matches(serial_number="0014D12345678", vendor_id="0951", product_id="1666", device_id="   ")
    assert not entry.matches(serial_number=None, vendor_id="0951", product_id="1666", device_id=entry.device_id)
    assert not entry.matches(serial_number="0014D12345678", vendor_id=None, product_id="1666", device_id=entry.device_id)
    assert not entry.matches(serial_number="0014D12345678", vendor_id="0951", product_id="", device_id=entry.device_id)

    assert not entry.matches(
        serial_number="0014D12345678",
        vendor_id="0951",
        product_id="1666",
        device_id="USB\\VID_0951",
    )
    assert not entry.matches(
        serial_number="0014D12345678",
        vendor_id="0951",
        product_id="1666",
        device_id="USB\\VID_0951&PID_1666\\0014D12345678_EXTRA",
    )

    assert not entry.matches(
        serial_number="DIFFERENT_SERIAL",
        vendor_id="0951",
        product_id="1666",
        device_id=entry.device_id,
    )
    assert not entry.matches(
        serial_number="0014D12345678",
        vendor_id="0951",
        product_id="9999",
        device_id=entry.device_id,
    )

    empty_rule = WhitelistEntry(name="Empty Rule")
    assert not empty_rule.matches(
        serial_number="ANY",
        vendor_id="0951",
        product_id="1666",
        device_id="USB\\VID_0951&PID_1666\\ANY",
    )


def test_whitelist_store_crud(tmp_path: Path) -> None:
    db_path = tmp_path / "test_whitelist.db"
    store = WhitelistStore(db_path)

    entry1 = WhitelistEntry(
        name="Admin Flash Drive",
        serial_number="SN12345",
        vendor_id="1234",
        product_id="5678",
    )
    store.add(entry1)

    items = store.list()
    assert len(items) == 1
    assert items[0].name == "Admin Flash Drive"

    fetched = store.get(entry1.id)
    assert fetched is not None
    assert fetched.serial_number == "SN12345"

    matched = store.find_match(serial_number="SN12345", vendor_id="1234", product_id="5678")
    assert matched is not None
    assert matched.id == entry1.id

    assert store.find_match(serial_number="UNKNOWN_SN") is None

    assert store.remove(entry1.id)
    assert len(store.list()) == 0
    assert not store.remove(entry1.id)


def test_policy_engine_allow_whitelisted(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "test.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    entry = WhitelistEntry(name="Approved Keyboard", serial_number="KB-999")
    store.add(entry)

    decision, events = engine.evaluate_device(
        device_id="USB\\VID_046D&PID_C31C\\KB-999",
        serial_number="KB-999",
        device_type="Keyboard",
    )

    assert decision.allowed is True
    assert decision.action == "allow"
    assert len(blocker.blocked_devices) == 0
    assert len(events) == 1
    assert events[0].event_type == "device.allowed"
    assert events[0].severity == EventSeverity.INFO


def test_policy_engine_block_unauthorized_enforce_mode(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "test.db")
    blocker = MockDeviceBlocker(should_succeed=True)
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    for dev_id, dev_type in (
        ("USB\\VID_DEAD&PID_BEEF\\BADDEVICE1", "Unrecognized USB Peripheral"),
        ("USB\\VID_046D&PID_C31C\\KBD_UNLISTED", "Keyboard"),
        ("USB\\VID_0951&PID_1666\\DRIVE_UNLISTED", "USB Storage Drive"),
    ):
        decision, events = engine.evaluate_device(
            device_id=dev_id,
            serial_number=dev_id.rsplit("\\", 1)[-1],
            device_type=dev_type,
        )
        assert decision.allowed is False
        assert decision.action == "block"
        assert decision.blocked_successfully is True
        assert dev_id in blocker.blocked_devices
        event_types = [e.event_type for e in events]
        assert "device.blocked" in event_types
        assert "policy.violation" in event_types


def test_policy_engine_balanced_mode_profiles(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "balanced.db")
    blocker = SpyBlocker(should_succeed=True)
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.BALANCED)

    kbd_decision, kbd_events = engine.evaluate_device(
        device_id="USB\\VID_046D&PID_C31C\\KBD_01",
        serial_number="KBD_01",
        device_type="Keyboard",
    )
    assert kbd_decision.allowed is True
    assert kbd_decision.action == "allow_balanced"
    assert kbd_events[0].event_type == "device.allowed"
    assert len(blocker.disable_calls) == 0

    drive_decision, _ = engine.evaluate_device(
        device_id="USB\\VID_0951&PID_1666\\DRV_01",
        serial_number="DRV_01",
        device_type="USB Storage Drive",
    )
    assert drive_decision.allowed is True
    assert drive_decision.action == "allow_balanced"

    unrec_id = "USB\\VID_DEAD&PID_CAFE\\WEIRD_GADGET"
    unrec_decision, unrec_events = engine.evaluate_device(
        device_id=unrec_id,
        serial_number="WEIRD_GADGET",
        device_type="Unrecognized USB Peripheral",
    )
    assert unrec_decision.allowed is False
    assert unrec_decision.action == "block"
    assert unrec_id in blocker.disable_calls
    assert any(e.event_type == "device.blocked" for e in unrec_events)

    threat_id = "USB\\VID_0951&PID_1666\\INFECTED_01"
    t_decision, t_event = engine.block_threat(threat_id, "Malware found", threat_type="storage_malware")
    assert t_decision.blocked_successfully is True
    assert threat_id in blocker.disable_calls
    assert t_event.event_type == "device.blocked"


def test_policy_engine_audit_only_mode_never_calls_blocker(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "test.db")
    blocker = SpyBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.AUDIT_ONLY)

    device_id = "USB\\VID_1111&PID_2222\\UNKNOWN"
    decision, events = engine.evaluate_device(
        device_id=device_id,
        serial_number="UNKNOWN",
        device_type="USB Storage Drive",
    )

    assert decision.allowed is True
    assert decision.action == "audit_violation"
    assert decision.blocked_successfully is False
    assert blocker.disable_calls == []
    assert len(events) == 1
    assert events[0].event_type == "policy.violation"
    assert events[0].severity == EventSeverity.WARNING

    t_decision, t_event = engine.block_threat(device_id, "Detected test malware", threat_type="storage_malware")
    assert t_decision.action == "audit_violation"
    assert t_decision.blocked_successfully is False
    assert blocker.disable_calls == []
    assert t_event.event_type == "policy.violation"
    assert t_event.severity == EventSeverity.CRITICAL


def test_policy_engine_block_threat(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "test.db")
    blocker = MockDeviceBlocker(should_succeed=True)
    engine = PolicyEngine(store=store, blocker=blocker)

    device_id = "USB\\VID_0001&PID_0002\\MALWARE"
    decision, event = engine.block_threat(
        device_id=device_id,
        reason="Malicious autorun.inf with Trojan payload detected",
        threat_type="storage_malware",
    )

    assert decision.allowed is False
    assert decision.blocked_successfully is True
    assert device_id in blocker.blocked_devices
    assert event.event_type == "device.blocked"
    assert event.severity == EventSeverity.CRITICAL

    success, _ = engine.unblock_device(device_id)
    assert success is True
    assert device_id not in blocker.blocked_devices


def test_policy_api_endpoints() -> None:
    client = TestClient(api_main.app)
    token = load_api_token(api_main.settings)
    headers = {"X-API-Token": token}

    status_resp = client.get("/api/v1/policy/status", headers=headers)
    assert status_resp.status_code == 200
    assert "mode" in status_resp.json()

    new_entry = {
        "name": "Secure USB Test",
        "serial_number": "TEST_SERIAL_001",
        "vendor_id": "AAAA",
        "product_id": "BBBB",
        "notes": "Testing API",
    }

    # Unauthenticated reads and mutations rejected with 401
    assert client.get("/api/v1/policy/status").status_code == 401
    assert client.get("/api/v1/policy/whitelist").status_code == 401
    assert client.post("/api/v1/policy/whitelist", json=new_entry).status_code == 401
    assert client.post("/api/v1/policy/mode", json={"mode": "balanced"}).status_code == 401

    create_resp = client.post("/api/v1/policy/whitelist", json=new_entry, headers=headers)
    assert create_resp.status_code == 201
    entry_id = create_resp.json()["id"]

    list_resp = client.get("/api/v1/policy/whitelist", headers=headers)
    assert list_resp.status_code == 200
    entries = list_resp.json()
    assert any(e["id"] == entry_id for e in entries)

    for mode_val in ("balanced", "audit_only", "enforce"):
        mode_resp = client.post("/api/v1/policy/mode", json={"mode": mode_val}, headers=headers)
        assert mode_resp.status_code == 200
        assert mode_resp.json()["mode"] == mode_val

    assert client.delete(f"/api/v1/policy/whitelist/{entry_id}").status_code == 401

    del_resp = client.delete(f"/api/v1/policy/whitelist/{entry_id}", headers=headers)
    assert del_resp.status_code == 204

    del_again = client.delete(f"/api/v1/policy/whitelist/{entry_id}", headers=headers)
    assert del_again.status_code == 404


def test_windows_pnputil_blocker_detects_access_denied_on_zero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["pnputil"],
            returncode=0,
            stdout="Microsoft PnP Utility\n\nFailed to disable device:  USB\\VID_0BDA&PID_0129\\001\nAccess is denied.\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    blocker = WindowsPnpUtilBlocker(dry_run=False, status_probe=lambda _d: None)
    ok, msg = blocker.disable_device(r"USB\VID_0BDA&PID_0129\001")
    assert ok is False
    assert "access is denied" in msg.lower()


def test_windows_pnputil_blocker_refuses_non_usb_and_verifies_post_status(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "/disable-device" in cmd:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Disabled device successfully.", stderr="")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout="Instance ID: USB\\VID_0BDA&PID_0129\\001\nStatus: Started\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    for bad_id in (
        r"PCI\VEN_10DE&DEV_2684\4&12345&0&0008",
        r"SCSI\DISK&VEN_NVME\4&1234&0",
        r"USB\ROOT_HUB30\4&24F1D31E&6&0",
        r"USB\VID_1234\..\EVIL",
        "",
    ):
        assert is_valid_windows_usb_device_id(bad_id) is False
        assert is_enforceable_usb_device_id(bad_id) is False
        for dry in (True, False):
            blocker = WindowsPnpUtilBlocker(dry_run=dry, status_probe=lambda _d: None)
            ok, msg = blocker.disable_device(bad_id)
            assert ok is False
            assert "refused" in msg.lower()

    assert calls == []

    blocker = WindowsPnpUtilBlocker(dry_run=False, status_probe=lambda _d: None)
    ok, msg = blocker.disable_device(r"USB\VID_0BDA&PID_0129\001")
    assert ok is False
    assert "still reports status" in msg.lower()
    assert len(calls) == 2


def test_whitelist_store_policy_mode_and_session_allow(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "policy_sync.db")
    assert store.get_policy_mode() is None

    assert store.set_policy_mode(PolicyMode.BALANCED) == PolicyMode.BALANCED
    assert store.get_policy_mode() == PolicyMode.BALANCED

    assert store.set_policy_mode(PolicyMode.AUDIT_ONLY) == PolicyMode.AUDIT_ONLY
    assert store.get_policy_mode() == PolicyMode.AUDIT_ONLY

    dev_id = r"USB\VID_1234&PID_5678\SN_TEMP"
    assert store.is_device_allowed_session(dev_id) is False
    store.allow_device_session(dev_id)
    assert store.is_device_allowed_session(dev_id) is True
    store.clear_device_session(dev_id)
    assert store.is_device_allowed_session(dev_id) is False


def test_windows_pnputil_blocker_skips_already_enabled_and_uses_cfgmgr32_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from usb_analyzer.policy import enforcement as enf_mod

    called = False

    def unexpected_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(args=["pnputil"], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(enf_mod, "_probe_cfgmgr32_status", lambda _dev_id: "started")
    monkeypatch.setattr(subprocess, "run", unexpected_run)
    blocker = WindowsPnpUtilBlocker(dry_run=False)
    ok, msg = blocker.enable_device(r"USB\VID_0BDA&PID_0129\001")
    assert ok is True
    assert "already enabled" in msg.lower()
    assert called is False

    # Disconnected node returns clean failure without noisy pnputil spawn
    monkeypatch.setattr(enf_mod, "_probe_cfgmgr32_status", lambda _dev_id: "disconnected")
    ok_missing, msg_missing = blocker.enable_device(r"USB\VID_0BDA&PID_0129\001")
    assert ok_missing is False
    assert "disconnected" in msg_missing.lower()
    assert called is False

    # cfgmgr32 locale-independent Disabled verification overrideslocalized pnputil stdout
    monkeypatch.setattr(enf_mod, "_probe_cfgmgr32_status", lambda _dev_id: "disabled")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(args=cmd, returncode=0, stdout="OK", stderr=""),
    )
    ok_dis, msg_dis = blocker.disable_device(r"USB\VID_0BDA&PID_0129\001")
    assert ok_dis is True
    assert "Verified Status: Disabled" in msg_dis


def test_windows_pnputil_blocker_multilocale_and_cfgmgr32_reboot(monkeypatch: pytest.MonkeyPatch) -> None:
    from usb_analyzer.core.contracts import EnforcementStatus
    from usb_analyzer.policy import enforcement as enf_mod

    dev = r"USB\VID_0BDA&PID_0129\001"
    for msg in ("0x80070005", "Acceso denegado", "Accesso negato"):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda cmd, *_a, m=msg, **_k: subprocess.CompletedProcess(cmd, 0, stdout=m, stderr=""),
        )
        res = WindowsPnpUtilBlocker(status_probe=lambda _d: None).disable_device_result(dev)
        assert res.status == EnforcementStatus.BLOCK_REQUIRES_ELEVATION

    # cfgmgr32 DN_NEED_RESTART / CM_PROB_NEED_RESTART overrides localized pnputil output
    monkeypatch.setattr(enf_mod, "_probe_cfgmgr32_status", lambda _d: "reboot_required")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: subprocess.CompletedProcess(cmd, 0, stdout="Erfolg", stderr=""),
    )
    res_reboot = WindowsPnpUtilBlocker().disable_device_result(dev)
    assert res_reboot.status == EnforcementStatus.BLOCK_REQUIRES_REBOOT
