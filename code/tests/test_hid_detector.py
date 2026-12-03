from pathlib import Path
from types import SimpleNamespace

from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.hid_detector.detector import (
    BadUsbDetector,
    HidKeystrokeEvent,
    LinuxEvdevBackend,
    NullHidBackend,
    parse_raw_input_device_path,
)
from usb_analyzer.hid_detector.tracker import InjectionAlert, KeystrokeDynamicsTracker
from usb_analyzer.policy.enforcement import MockDeviceBlocker
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode
from usb_analyzer.policy.store import WhitelistStore


def _simulate_keystroke_burst(
    detector: BadUsbDetector,
    payload: str = "powershell -w hidden -nop",
    delay_per_char_seconds: float = 0.004,
    *,
    device_id: str | None = None,
) -> InjectionAlert | None:
    """Test-only helper calling detector.on_keystroke() directly."""
    start = 3000.0
    alert = None
    for idx, ch in enumerate(payload):
        res = detector.on_keystroke(
            key_name=ch,
            timestamp=start + (idx * delay_per_char_seconds),
            device_id=device_id,
        )
        if res is not None:
            alert = res
    return alert


def test_keystroke_dynamics_human_typing():
    tracker = KeystrokeDynamicsTracker(window_size=10, burst_threshold_cps=20.0)

    current_time = 1000.0
    delays = [0.18, 0.22, 0.15, 0.30, 0.19, 0.25, 0.17, 0.21, 0.28, 0.16]
    keys = "hello_test"

    alert = None
    for key, delay in zip(keys, delays, strict=True):
        current_time += delay
        res = tracker.record_keystroke(key, timestamp=current_time)
        if res:
            alert = res

    assert alert is None


def test_single_key_auto_repeat_hold_does_not_false_positive():
    tracker = KeystrokeDynamicsTracker(window_size=15, burst_threshold_cps=22.0)

    # Holding Backspace or 'a' at 33ms (30 CPS) or even 25ms (40 CPS) must NOT trigger BadUSB alert
    current_time = 1500.0
    for _ in range(30):
        current_time += 0.025
        assert tracker.record_keystroke("Backspace", timestamp=current_time) is None

    # Explicit OS auto-repeat events must also be ignored even with distinct timestamps
    assert tracker.record_keystroke("x", timestamp=current_time + 0.002, is_auto_repeat=True) is None


def test_scenario_3_keystroke_injection_badusb_and_privacy():
    tracker = KeystrokeDynamicsTracker(window_size=15, burst_threshold_cps=20.0)

    # BadUSB injection typing varied shell payload at 5ms IKI (200 CPS)
    injection_payload = "cmd /c powershell -w hidden!"
    current_time = 2000.0
    alert = None
    for ch in injection_payload:
        current_time += 0.005
        res = tracker.record_keystroke(ch, timestamp=current_time)
        if res:
            alert = res

    assert alert is not None
    assert alert.characters_per_second >= 20.0
    assert alert.average_iki_ms <= 10.0
    assert alert.is_robotic is True
    assert alert.distinct_key_transitions >= 6
    assert alert.confidence >= 0.8
    assert "BadUSB" in alert.summary
    assert alert.evidence["cps"] >= 20.0
    assert alert.evidence["distinct_key_transitions"] >= 6

    # Privacy invariant: plaintext typed characters are never stored or echoed in alert/evidence
    serialized = repr(alert)
    assert "powershell" not in serialized
    assert "hidden" not in serialized


class FakeSink:
    def __init__(self):
        self.events: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        self.events.append(event)
        return event


def test_badusb_detector_attributing_and_blocking(tmp_path: Path):
    sink = FakeSink()
    store = WhitelistStore(tmp_path / "test.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    detector = BadUsbDetector(event_sink=sink, policy_engine=engine, backend=NullHidBackend("test"))

    badusb_id = "USB\\VID_16C0&PID_05DF\\DIGISPARK_ATTACKER_001"
    detector.register_hid_device(badusb_id, "Digispark BadUSB")

    alert = _simulate_keystroke_burst(detector, payload="cmd /c powershell whoami", delay_per_char_seconds=0.004)

    assert alert is not None
    assert len(sink.events) == 2
    event_types = [e.event_type for e in sink.events]
    assert "hid.injection_detected" in event_types
    assert "device.blocked" in event_types

    injection_event = next(e for e in sink.events if e.event_type == "hid.injection_detected")
    assert injection_event.device_id == badusb_id
    assert injection_event.severity == EventSeverity.CRITICAL
    assert injection_event.details["evidence"]["distinct_key_transitions"] >= 6
    assert "powershell" not in repr(injection_event.details)
    assert badusb_id in blocker.blocked_devices


def test_badusb_per_device_isolation_between_internal_and_usb_keyboard(tmp_path: Path):
    sink = FakeSink()
    store = WhitelistStore(tmp_path / "iso.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    class FakeActiveBackend:
        name = "windows_raw_input"
        per_device_attribution = True

        def __init__(self):
            self.cb = None
            self.active = False

        def start(self, on_event):
            self.cb = on_event
            self.active = True
            return True

        def stop(self):
            self.active = False

        def get_status(self):
            return {
                "status": "ACTIVE" if self.active else "INACTIVE",
                "per_device_attribution": self.active,
                "backend": self.name,
                "detail": "fake active",
            }

    backend = FakeActiveBackend()
    detector = BadUsbDetector(event_sink=sink, policy_engine=engine, backend=backend)

    assert detector.get_capability_status()["status"] == "INACTIVE"
    assert detector.get_capability_status()["per_device_attribution"] is False

    assert detector.start_listener() is True
    cap = detector.get_capability_status()
    assert cap["status"] == "ACTIVE"
    assert cap["per_device_attribution"] is True

    ducky_id = r"USB\VID_03EB&PID_2042\DUCKY_PORT_2"
    detector.register_hid_device(ducky_id, "Rubber Ducky")

    # Interleave slow human keystrokes on internal laptop keyboard with fast BadUSB injection on USB Ducky
    t = 5000.0
    for idx, ch in enumerate("powershell -w hidden -e AAAA"):
        backend.cb(
            HidKeystrokeEvent(
                timestamp=t + idx * 0.25,
                key_token=f"int_{ch}",
                device_path=r"HID\INTC816&COL01\3&10839A5C&0&0000",
                attribution_method="windows_raw_input_hdevice",
            )
        )
        backend.cb(
            HidKeystrokeEvent(
                timestamp=t + idx * 0.004,
                key_token=f"usb_{ch}",
                device_path=r"HID\VID_03EB&PID_2042&MI_00\7&123456&0&0000",
                vendor_id="03EB",
                product_id="2042",
                attribution_method="windows_raw_input_hdevice",
            )
        )

    assert ducky_id in blocker.blocked_devices
    detector.stop_listener()
    assert detector.get_capability_status()["status"] == "INACTIVE"


def test_linux_evdev_backend_honest_unavailable_on_missing_or_permission_denied():
    # Missing evdev package
    class MissingEvdevBackend(LinuxEvdevBackend):
        def _load_evdev(self):
            raise ImportError("No module named 'evdev'")

    backend_missing = MissingEvdevBackend(evdev_module=object())
    detector_missing = BadUsbDetector(event_sink=FakeSink(), backend=backend_missing)
    assert detector_missing.start_listener() is False
    cap_missing = detector_missing.get_capability_status()
    assert cap_missing["status"] == "UNAVAILABLE"
    assert cap_missing["per_device_attribution"] is False

    # PermissionError reading /dev/input/event*
    fake_evdev = SimpleNamespace(
        list_devices=lambda: ["/dev/input/event0"],
        ecodes=SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28),
        InputDevice=lambda _path: (_ for _ in ()).throw(PermissionError("Permission denied")),
    )
    backend_perm = LinuxEvdevBackend(evdev_module=fake_evdev)
    detector_perm = BadUsbDetector(event_sink=FakeSink(), backend=backend_perm)
    assert detector_perm.start_listener() is False
    cap_perm = detector_perm.get_capability_status()
    assert cap_perm["status"] == "UNAVAILABLE"
    assert "permission denied" in cap_perm["detail"].lower()


def test_parse_raw_input_device_path():
    parsed = parse_raw_input_device_path(
        r"\\?\HID#VID_046D&PID_C31C&MI_00#7&1234567&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"
    )
    assert parsed["vendor_id"] == "046D"
    assert parsed["product_id"] == "C31C"
    assert parsed["instance_id"] == "7&1234567&0&0000"
    assert parsed["pnp_id"] == r"HID\VID_046D&PID_C31C&MI_00\7&1234567&0&0000"
