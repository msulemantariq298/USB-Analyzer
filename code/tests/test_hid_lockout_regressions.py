"""NEW-03 keyboard/mouse self-lockout regressions + truthful enforcement status (contracts C1/C7).

Every test uses a fake blocker: nothing here can touch the real keyboard or mouse.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.device_monitor.monitor import DeviceMonitor, UsbDevice
from usb_analyzer.hid_detector.detector import BadUsbDetector, HidKeystrokeEvent, NullHidBackend
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry, is_console_hid_candidate
from usb_analyzer.policy.store import WhitelistStore

# --------------------------------------------------------------------------- helpers


class FakeBlocker:
    """Records calls; never touches hardware."""

    def __init__(self, disable_msg: tuple[bool, str] | None = None, enable_ok: bool = True) -> None:
        self.disable_calls: list[str] = []
        self.enable_calls: list[str] = []
        self._disable_msg = disable_msg
        self._enable_ok = enable_ok

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        self.disable_calls.append(device_id)
        return self._disable_msg or (True, f"Disabled {device_id}")

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        self.enable_calls.append(device_id)
        return (True, f"Enabled {device_id}") if self._enable_ok else (False, "Access is denied.")


class ResultBlocker(FakeBlocker):
    """Blocker exposing the C7 ``*_result`` methods (preferred by the engine)."""

    def disable_device_result(self, device_id: str) -> EnforcementResult:
        self.disable_calls.append(device_id)
        return EnforcementResult(EnforcementStatus.BLOCKED_ACTIVE_PORT, "confirmed disabled", device_id)

    def enable_device_result(self, device_id: str) -> EnforcementResult:
        self.enable_calls.append(device_id)
        return EnforcementResult(EnforcementStatus.UNBLOCKED_ACTIVE_PORT, "confirmed enabled", device_id)


class FakeSink:
    def __init__(self) -> None:
        self.events: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        self.events.append(event)
        return event

    def of(self, event_type: str) -> list[DeviceEvent]:
        return [e for e in self.events if e.event_type == event_type]


class SeqProvider:
    def __init__(self, snapshots: list[dict[str, UsbDevice]]) -> None:
        self.snapshots = snapshots
        self.calls = 0

    def list_devices(self) -> dict[str, UsbDevice]:
        snap = self.snapshots[min(self.calls, len(self.snapshots) - 1)]
        self.calls += 1
        return snap


class StepStop:
    """Deterministic stop event: allows exactly ``polls`` poll cycles (no wall-clock timing)."""

    def __init__(self, polls: int) -> None:
        self.remaining = polls

    def is_set(self) -> bool:
        return self.remaining < 0

    def wait(self, _timeout: float | None = None) -> bool:
        self.remaining -= 1
        return self.remaining < 0

    def set(self) -> None:
        self.remaining = -1


def _run_monitor(engine: PolicyEngine, snapshots: list[dict[str, UsbDevice]], detector: BadUsbDetector | None = None) -> FakeSink:
    sink = FakeSink()
    monitor = DeviceMonitor(
        provider=SeqProvider(snapshots),
        event_sink=sink,
        interval_seconds=0.01,
        policy_engine=engine,
        hid_detector=detector,
    )
    monitor.run(StepStop(len(snapshots) - 1), populate_initial=True)  # type: ignore[arg-type]
    return sink


def _engine(tmp_path: Path, mode: PolicyMode, blocker: Any, name: str = "p.db") -> PolicyEngine:
    return PolicyEngine(store=WhitelistStore(tmp_path / name), blocker=blocker, mode=mode, state_refresh_seconds=0.0)


def _robotic_burst(detector: BadUsbDetector, *, start: float, n: int = 30, iki: float = 0.006, **source: Any) -> None:
    for i in range(n):
        detector.on_keystroke(key_name=f"k{i % 17}", timestamp=start + i * iki, **source)


def _keyboard(dev_id: str, *, serial_synth: bool = False, port: str | None = None, dtype: str = "Keyboard", **kw: Any) -> UsbDevice:
    return UsbDevice(
        device_id=dev_id,
        name=kw.pop("name", "USB Keyboard"),
        device_type=dtype,
        serial_is_synthesized=serial_synth,
        port_location=port,
        **kw,
    )


# --------------------------------------------------------------------------- confidence model


def test_fast_human_typist_with_natural_variance_never_blocks(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    kbd = r"USB\VID_046D&PID_C31C\FASTTYPIST"
    detector.register_hid_device(kbd, "Keyboard")  # newly attached, not enrolled: worst case
    rng = random.Random(1337)  # noqa: S311 - deterministic test timing, not crypto
    t = 100.0
    for i in range(600):
        # ~22 chars/s bursts (very fast human) with natural human variance (CV ~0.4)
        t += min(0.25, max(0.012, rng.gauss(0.045, 0.018)))
        detector.on_keystroke(key_name=f"k{rng.randrange(40)}", timestamp=t, device_id=kbd)
        if i % 40 == 39:
            t += rng.uniform(0.3, 1.2)  # word / thought pauses
    assert blocker.disable_calls == []
    assert not [e for e in sink.of("hid.injection_detected") if e.details["confidence_level"] == "high"]


def test_short_burst_alone_is_medium_and_never_blocks(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    dev = r"USB\VID_1234&PID_0001\SHORTBURST"
    detector.register_hid_device(dev, "Keyboard")
    _robotic_burst(detector, start=10.0, n=10, iki=0.004, device_id=dev)  # 10 robotic keys, then stops
    alerts = sink.of("hid.injection_detected")
    assert alerts and all(e.details["confidence_level"] == "medium" for e in alerts)
    assert blocker.disable_calls == []
    gated = sink.of("policy.violation")
    assert gated and gated[0].details["enforcement_status"] == "detection_only"
    assert gated[0].details["blocked"] is False


def test_nkro_chording_keyboard_is_not_injection(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    dev = r"USB\VID_FEED&PID_6060\NKRO_STENO"
    detector.register_hid_device(dev, "NKRO Keyboard")
    t = 50.0
    for chord in range(40):
        for k in range(7):  # 7 keys pressed near-simultaneously
            detector.on_keystroke(key_name=f"c{(chord + k) % 23}", timestamp=t + k * 0.002, device_id=dev)
        t += 0.012 + 0.18  # chord, then ~180 ms before the next stroke
    assert blocker.disable_calls == []
    assert not [e for e in sink.of("hid.injection_detected") if e.details["confidence_level"] == "high"]


def test_scripted_injection_from_newly_attached_unknown_device_blocks_in_enforce(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    dev = r"USB\VID_1209&PID_2301\UNKNOWN_SCRIPTED"
    detector.register_hid_device(dev, "Generic Keyboard")
    _robotic_burst(detector, start=20.0, device_id=dev)
    high = [e for e in sink.of("hid.injection_detected") if e.details["confidence_level"] == "high"]
    assert high and high[0].details["context"]["newly_attached"] is True
    assert high[0].details["confidence"] >= 0.85
    assert blocker.disable_calls == [dev]
    blocked = sink.of("device.blocked")[0]
    assert blocked.details["enforcement_status"] == "blocked_active_port"
    assert blocked.details["blocked"] is True
    assert dev in engine.blocked_device_ids


def test_balanced_mode_blocks_new_device_but_only_alerts_long_attached(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.BALANCED, blocker)
    sink = FakeSink()
    new_dev = r"USB\VID_1209&PID_2301\BAL_NEW"
    old_dev = r"USB\VID_1209&PID_2302\BAL_OLD"
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    detector.register_hid_device(new_dev, "New")
    _robotic_burst(detector, start=30.0, device_id=new_dev)
    assert blocker.disable_calls == [new_dev]

    old_detector = BadUsbDetector(
        sink, policy_engine=engine, backend=NullHidBackend("test"), new_device_window_seconds=0.0
    )
    old_detector.register_hid_device(old_dev, "Long attached")
    _robotic_burst(old_detector, start=40.0, device_id=old_dev)
    assert old_dev not in blocker.disable_calls
    gated = [e for e in sink.of("policy.violation") if e.device_id == old_dev]
    assert gated and gated[-1].details["enforcement_status"] == "detection_only"


# --------------------------------------------------------------------------- protected console devices


def test_protected_console_keyboard_with_robotic_signal_is_alerted_not_blocked(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    kbd = _keyboard(r"USB\VID_046D&PID_C31C\CONSOLE_SN_1", name="Console Keyboard")
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    _run_monitor(engine, [{kbd.device_id: kbd}], detector)
    assert engine.is_protected_console_hid(kbd.device_id)

    _robotic_burst(detector, start=60.0, device_id=kbd.device_id)
    assert blocker.disable_calls == []
    violation = [e for e in sink.of("policy.violation") if e.details.get("console_hid_protected")]
    assert violation, "a robotic signal on a protected device must still raise an alert"
    assert violation[0].details["enforcement_status"] == "detection_only"
    assert violation[0].details["blocked"] is False
    assert "Isolated" not in violation[0].details["action_taken"]


def test_barcode_scanner_burst_on_enrolled_device_is_alert_only(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    scanner = _keyboard(r"USB\VID_05E0&PID_1200\SCANNER01", name="Barcode Scanner")
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    _run_monitor(engine, [{scanner.device_id: scanner}], detector)
    for burst in range(3):  # three 13-digit scans + Enter at a fixed 8 ms cadence
        _robotic_burst(detector, start=70.0 + burst * 5, n=14, iki=0.008, device_id=scanner.device_id)
    assert blocker.disable_calls == []
    assert sink.of("hid.injection_detected")


def test_strong_identity_whitelisted_scanner_is_not_auto_blocked(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    dev = r"USB\VID_05E0&PID_1200\SCANNER_WL"
    engine.store.add(WhitelistEntry(name="Front desk scanner", device_id=dev))
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    detector.register_hid_device(dev, "Scanner")
    _robotic_burst(detector, start=80.0, device_id=dev)
    assert blocker.disable_calls == []
    assert any(e.details.get("context", {}).get("whitelisted_strong_identity") for e in sink.of("hid.injection_detected"))


def test_generic_hid_class_00_keyboard_is_protected_and_balanced_admitted(tmp_path: Path) -> None:
    generic = UsbDevice(
        device_id=r"USB\VID_258A&PID_0049\6&2B1C3D4&0&3",
        name="USB Input Device",
        pnp_class="HIDClass",
        service="HidUsb",
        device_type="Human Interface Device (HID)",
        serial_is_synthesized=True,
        port_location="Port_#0003.Hub_#0001",
    )
    assert is_console_hid_candidate("Unrecognized USB Peripheral", hardware_ids=(r"USB\Class_03&SubClass_01",))
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    _run_monitor(engine, [{generic.device_id: generic}])
    assert blocker.disable_calls == []
    assert engine.is_protected_console_hid(generic.device_id)

    bal_blocker = FakeBlocker()
    bal = _engine(tmp_path, PolicyMode.BALANCED, bal_blocker, name="bal.db")
    late = UsbDevice(
        device_id=r"USB\VID_258A&PID_0049\6&999&0&4",
        name="USB Input Device",
        pnp_class="HIDClass",
        device_type="Unrecognized USB Peripheral",
    )
    _run_monitor(bal, [{}, {late.device_id: late}])
    assert bal_blocker.disable_calls == []


def test_composite_wireless_receiver_is_protected_and_raw_input_maps_to_it(tmp_path: Path) -> None:
    receiver = UsbDevice(
        device_id=r"USB\VID_046D&PID_C52B\5&3A1B2C&0&2",
        name="Logitech Unifying Receiver",
        device_type="Keyboard & Mouse",
        hardware_ids=(r"USB\VID_046D&PID_C52B&MI_00", r"USB\VID_046D&PID_C52B&MI_01"),
        serial_is_synthesized=True,
        port_location="Port_#0002.Hub_#0001",
    )
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    _run_monitor(engine, [{receiver.device_id: receiver}], detector)
    assert engine.is_protected_console_hid(receiver.device_id)
    for i in range(30):  # Raw Input reports the HID child interface path, not the USB parent
        detector._on_backend_event(
            HidKeystrokeEvent(
                timestamp=90.0 + i * 0.005,
                key_token=f"t{i % 11}",
                device_path=r"HID\VID_046D&PID_C52B&MI_00\8&1F2E3D&0&0000",
                vendor_id="046D",
                product_id="C52B",
                attribution_method="windows_raw_input_hdevice",
            )
        )
    assert blocker.disable_calls == []
    assert any(e.device_id == receiver.device_id for e in sink.of("hid.injection_detected"))


def test_multiple_identical_keyboards_tracked_separately_and_never_blamed_arbitrarily(tmp_path: Path) -> None:
    kbd_a = _keyboard(r"USB\VID_413C&PID_2113\6&111&0&1", serial_synth=True, port="Port_#0001.Hub_#0001")
    kbd_b = _keyboard(r"USB\VID_413C&PID_2113\6&222&0&2", serial_synth=True, port="Port_#0002.Hub_#0001")
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = FakeSink()
    detector = BadUsbDetector(sink, policy_engine=engine, backend=NullHidBackend("test"))
    _run_monitor(engine, [{kbd_a.device_id: kbd_a, kbd_b.device_id: kbd_b}], detector)
    assert engine.is_protected_console_hid(kbd_a.device_id)
    assert engine.is_protected_console_hid(kbd_b.device_id)
    assert len(engine.console_enrollments()) == 2

    _robotic_burst(detector, start=100.0, vendor_id="413C", product_id="2113", device_path=r"HID\VID_413C&PID_2113\7&X&0&0000")
    assert blocker.disable_calls == []
    alerts = sink.of("hid.injection_detected")
    assert alerts and all(e.details["attribution_quality"] == "ambiguous" for e in alerts)
    assert all(e.device_id not in (kbd_a.device_id, kbd_b.device_id) for e in alerts)


def test_missing_serial_keyboard_replug_same_port_stays_protected_other_port_admitted(tmp_path: Path) -> None:
    port1 = _keyboard(r"USB\VID_1A2C&PID_0E24\6&AAA&0&1", serial_synth=True, port="Port_#0001.Hub_#0001")
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    same_port_new_instance = _keyboard(r"USB\VID_1A2C&PID_0E24\6&BBB&0&1", serial_synth=True, port="Port_#0001.Hub_#0001")
    other_port = _keyboard(r"USB\VID_1A2C&PID_0E24\6&CCC&0&4", serial_synth=True, port="Port_#0004.Hub_#0001")
    _run_monitor(
        engine,
        [{port1.device_id: port1}, {}, {same_port_new_instance.device_id: same_port_new_instance}, {}, {other_port.device_id: other_port}],
    )
    assert blocker.disable_calls == []  # never locked out
    assert engine.is_protected_console_hid(same_port_new_instance.device_id)  # re-associated by port identity
    assert not engine.is_protected_console_hid(other_port.device_id)  # model-level only: admitted, not protected


def test_replugged_trusted_keyboard_stays_protected_across_processes(tmp_path: Path) -> None:
    kbd = _keyboard(r"USB\VID_04D9&PID_0169\TRUSTED_SN_77")
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    sink = _run_monitor(engine, [{kbd.device_id: kbd}, {}, {kbd.device_id: kbd}])
    assert blocker.disable_calls == []
    reconnect = [e for e in sink.of("device.allowed") if e.details.get("console_reassociated")]
    assert reconnect

    # A second engine on the same DB (= the API process) sees the persisted enrollment.
    api_side = PolicyEngine(store=WhitelistStore(tmp_path / "p.db"), blocker=FakeBlocker(), mode=PolicyMode.ENFORCE)
    assert api_side.is_protected_console_hid(kbd.device_id.lower())


def test_attack_signature_console_device_at_startup_is_enrolled_before_any_block(tmp_path: Path) -> None:
    calls: list[str] = []

    class RecordingEngine(PolicyEngine):
        def enroll_console_hid(self, device_id: str, **kw: Any) -> str:
            calls.append("enroll")
            return super().enroll_console_hid(device_id, **kw)

        def evaluate_device(self, device_id: str, **kw: Any):  # type: ignore[no-untyped-def]
            calls.append("evaluate")
            return super().evaluate_device(device_id, **kw)

        def block_threat(self, device_id: str, reason: str, **kw: Any):  # type: ignore[no-untyped-def]
            calls.append("block_threat")
            return super().block_threat(device_id, reason, **kw)

    blocker = FakeBlocker()
    engine = RecordingEngine(store=WhitelistStore(tmp_path / "o.db"), blocker=blocker, mode=PolicyMode.ENFORCE)
    # Operator's only keyboard happens to share a known attack-hardware VID/PID (Teensy).
    teensy_kbd = _keyboard(r"USB\VID_16C0&PID_0486\HOBBY_KBD_1", name="Custom Teensy Keyboard")
    sink = _run_monitor(engine, [{teensy_kbd.device_id: teensy_kbd}])
    assert "enroll" in calls and "block_threat" in calls
    assert calls.index("enroll") < calls.index("block_threat"), calls  # NEW-03 ordering guarantee
    assert blocker.disable_calls == []
    alerts = sink.of("device.attack_hardware")
    assert alerts, "a suspicious startup device must still be reported"
    safeguard = [e for e in sink.events if e.details.get("console_hid_protected") and e.event_type == "policy.violation"]
    assert safeguard and safeguard[0].details["enforcement_status"] == "detection_only"


# --------------------------------------------------------------------------- recovery / shared state


def test_whitelist_recovery_reenables_blocked_device_and_persists(tmp_path: Path) -> None:
    blocker = ResultBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    dev = r"USB\VID_0951&PID_1666\RECOVER_ME"
    decision, event = engine.block_threat(dev, "test", threat_type="storage_malware")
    assert event.details["enforcement_status"] == "blocked_active_port"
    assert dev in engine.blocked_device_ids

    results = engine.reconcile_whitelist_entry(WhitelistEntry(name="ok", device_id=dev))
    assert [r.status for r in results] == [EnforcementStatus.UNBLOCKED_ACTIVE_PORT]
    assert blocker.enable_calls == [dev]
    assert dev not in engine.blocked_device_ids
    fresh = PolicyEngine(store=WhitelistStore(tmp_path / "p.db"), blocker=FakeBlocker())
    assert dev not in fresh.blocked_device_ids


def test_failed_unblock_keeps_truthful_state(tmp_path: Path) -> None:
    blocker = FakeBlocker(enable_ok=False)
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    dev = r"USB\VID_0951&PID_1666\STUCK"
    engine.block_threat(dev, "test", threat_type="storage_malware")
    result = engine.unblock_device_result(dev)
    assert result.status == EnforcementStatus.UNBLOCK_FAILED
    assert dev in engine.blocked_device_ids


def test_shared_blocked_state_and_mode_between_processes(tmp_path: Path) -> None:
    monitor_side = _engine(tmp_path, PolicyMode.ENFORCE, FakeBlocker())
    api_side = _engine(tmp_path, PolicyMode.ENFORCE, FakeBlocker())
    dev = r"USB\VID_ABCD&PID_0001\SHARED"
    monitor_side.block_threat(dev, "x", threat_type="storage_malware")
    assert dev.lower() in api_side.blocked_device_ids  # case-insensitive membership
    api_side.unblock_device_result(dev)
    assert dev not in monitor_side.blocked_device_ids
    api_side.store.set_policy_mode(PolicyMode.AUDIT_ONLY)
    assert monitor_side.sync_mode_from_store(force=True) == PolicyMode.AUDIT_ONLY


def test_session_allow_lookup_is_case_insensitive(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "s.db")
    store.allow_device_session(r"USB\VID_ABCD&PID_0001\MiXeD")
    assert store.is_device_allowed_session(r"usb\vid_abcd&pid_0001\mixed")
    store.clear_device_session(r"USB\VID_ABCD&PID_0001\MIXED")
    assert not store.is_device_allowed_session(r"USB\VID_ABCD&PID_0001\MiXeD")


def test_audit_only_is_detection_only_and_never_calls_blocker(tmp_path: Path) -> None:
    blocker = FakeBlocker()
    engine = _engine(tmp_path, PolicyMode.AUDIT_ONLY, blocker)
    decision, event = engine.block_threat(r"USB\VID_1111&PID_2222\A", "x", threat_type="storage_malware")
    assert blocker.disable_calls == []
    assert event.details["enforcement_status"] == "detection_only"
    assert event.details["blocked"] is False


@pytest.mark.parametrize(
    ("legacy", "status"),
    [
        ((False, "Access is denied."), "block_requires_elevation"),
        ((True, "[DRY-RUN] would disable"), "unverified"),
        ((False, "pnputil failed: device busy"), "block_failed"),
    ],
)
def test_engine_block_status_truthfulness(tmp_path: Path, legacy: tuple[bool, str], status: str) -> None:
    engine = _engine(tmp_path, PolicyMode.ENFORCE, FakeBlocker(disable_msg=legacy))
    decision, event = engine.block_threat(r"USB\VID_1111&PID_2222\T", "x", threat_type="storage_malware")
    assert event.details["enforcement_status"] == status
    assert event.details["blocked"] is False
    assert decision.blocked_successfully is False
    assert "Hardware Blocked" not in event.details["action_taken"]
    assert r"USB\VID_1111&PID_2222\T" not in engine.blocked_device_ids


# --------------------------------------------------------------------------- API


def _api_client(monkeypatch: pytest.MonkeyPatch, blocker: Any) -> tuple[TestClient, dict[str, str], Any]:
    from usb_analyzer.api import main as api_main
    from usb_analyzer.api.security import load_api_token

    monkeypatch.setattr(api_main.policy_engine, "blocker", blocker)
    return TestClient(api_main.app), {"X-API-Token": load_api_token(api_main.settings)}, api_main


def test_api_block_access_denied_is_truthful(monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = FakeBlocker(disable_msg=(False, "Failed to disable device. Access is denied."))
    client, headers, _ = _api_client(monkeypatch, blocker)
    dev = r"USB\VID_9999&PID_7777\DENIED"
    resp = client.post("/api/v1/devices/block", json={"device_id": dev}, headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["enforcement_status"] == "block_requires_elevation"
    assert data["blocked"] is False
    assert blocker.disable_calls == [dev]
    events = client.get("/api/v1/events", headers=headers).json()
    blocked_events = [e for e in events if e["device_id"] == dev and e["event_type"] == "device.blocked"]
    assert blocked_events
    details = blocked_events[0]["details"]
    assert details["enforcement_status"] == "block_requires_elevation"
    assert details["blocked"] is False
    assert details["action_taken"] != "Isolated & Disabled"
    assert "Isolated" not in details["action_taken"]


def test_api_block_then_allow_recovers_and_whitelist_reenables(monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = ResultBlocker()
    client, headers, api_main = _api_client(monkeypatch, blocker)
    dev = r"USB\VID_9999&PID_7777\RECOVERY"
    data = client.post("/api/v1/devices/block", json={"device_id": dev}, headers=headers).json()
    assert data["enforcement_status"] == "blocked_active_port" and data["blocked"] is True
    assert dev in api_main.policy_engine.blocked_device_ids

    allow = client.post("/api/v1/devices/allow", json={"device_id": dev}, headers=headers).json()
    assert allow["enforcement_status"] == "unblocked_active_port"
    assert allow["port_enabled"] is True
    assert blocker.enable_calls == [dev]
    assert dev not in api_main.policy_engine.blocked_device_ids

    # Whitelisting a blocked device re-enables it.
    dev2 = r"USB\VID_9999&PID_7777\WL_RECOVERY"
    client.post("/api/v1/devices/block", json={"device_id": dev2}, headers=headers)
    resp = client.post("/api/v1/policy/whitelist", json={"name": "approved", "device_id": dev2}, headers=headers)
    assert resp.status_code == 201
    assert dev2 in blocker.enable_calls
    assert dev2 not in api_main.policy_engine.blocked_device_ids
    status = client.get("/api/v1/policy/status", headers=headers).json()
    assert dev2 not in status["blocked_devices"]


def test_session_allowed_blocked_device_reenables_on_reconnect(tmp_path: Path) -> None:
    blocker = ResultBlocker()
    engine = _engine(tmp_path, PolicyMode.ENFORCE, blocker)
    dev = r"USB\VID_046D&PID_C077\6&5346CD6&0&1"

    engine.block_threat(dev, "Blocked before unplug", threat_type="policy_violation")
    assert dev in engine.blocked_device_ids

    engine.store.allow_device_session(dev)
    decision, events = engine.evaluate_device(dev, vendor_id="046D", product_id="C077", serial_number="6&5346CD6&0&1")
    assert decision.allowed is True
    assert decision.action == "allow_session"
    assert decision.enforcement_status == "unblocked_active_port"
    assert blocker.enable_calls == [dev]
    assert dev not in engine.blocked_device_ids
    assert events and events[0].details.get("reenabled_after_session_allow") is True
