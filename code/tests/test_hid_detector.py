from pathlib import Path
from types import SimpleNamespace

import pytest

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

    # Keystrokes carry the hardware attribution a real backend supplies (Raw Input hDevice /
    # evdev phys). Unattributed input is covered separately below and must never block.
    alert = _simulate_keystroke_burst(
        detector,
        payload="cmd /c powershell whoami",
        delay_per_char_seconds=0.004,
        device_id=badusb_id,
    )

    assert alert is not None
    assert alert.confidence_level == "high"
    event_types = [e.event_type for e in sink.events]
    assert "hid.injection_detected" in event_types
    assert "device.blocked" in event_types

    high_event = next(
        e for e in sink.events
        if e.event_type == "hid.injection_detected" and e.details["confidence_level"] == "high"
    )
    assert high_event.device_id == badusb_id
    assert high_event.severity == EventSeverity.CRITICAL
    assert high_event.details["evidence"]["distinct_key_transitions"] >= 6
    assert high_event.details["context"]["newly_attached"] is True
    assert "powershell" not in repr([e.details for e in sink.events])
    assert badusb_id in blocker.blocked_devices
    blocked_ev = next(e for e in sink.events if e.event_type == "device.blocked")
    assert blocked_ev.details["enforcement_status"] == "blocked_active_port"
    assert blocked_ev.details["blocked"] is True


def test_unattributed_robotic_burst_never_blames_recent_device(tmp_path: Path):
    """Input with no device attribution must not be pinned on the last registered keyboard."""
    sink = FakeSink()
    store = WhitelistStore(tmp_path / "unattr.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)
    detector = BadUsbDetector(event_sink=sink, policy_engine=engine, backend=NullHidBackend("test"))
    detector.register_hid_device(r"USB\VID_046D&PID_C31C\REAL_KBD", "Real keyboard")

    alert = _simulate_keystroke_burst(detector, payload="cmd /c powershell whoami", delay_per_char_seconds=0.004)
    assert alert is not None and alert.confidence_level == "high"
    assert blocker.blocked_devices == []
    assert all(e.event_type == "hid.injection_detected" for e in sink.events)
    assert all(e.device_id == r"USB\UNKNOWN_HID_DEVICE" for e in sink.events)
    assert all(e.details["enforcement_status"] == "detection_only" for e in sink.events)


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


def test_software_unattributed_keystrokes_never_block_physical_keyboard(tmp_path: Path):
    sink = FakeSink()
    store = WhitelistStore(tmp_path / "sw.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)
    detector = BadUsbDetector(event_sink=sink, policy_engine=engine, backend=NullHidBackend("test"))

    physical_kbd = r"USB\VID_046D&PID_C31C\REAL_PHYSICAL_KBD"
    detector.register_hid_device(physical_kbd, "Logitech Physical Keyboard")

    t = 4000.0
    for idx, ch in enumerate("powershell -w hidden -nop -enc"):
        detector._on_backend_event(
            HidKeystrokeEvent(
                timestamp=t + idx * 0.004,
                key_token=f"tok_{ch}",
                device_path=None,
                vendor_id=None,
                product_id=None,
                attribution_method="software_or_unattributed",
            )
        )

    assert physical_kbd not in blocker.blocked_devices
    assert blocker.blocked_devices == []
    assert any(
        e.event_type == "hid.injection_detected" and e.device_id == "SOFTWARE\\UNATTRIBUTED_INPUT"
        for e in sink.events
    )


def test_short_robotic_8_key_payload_detected():
    tracker = KeystrokeDynamicsTracker(window_size=15, burst_threshold_cps=22.0)
    t = 100.0
    alert = None
    for ch in "win+rcmd":
        t += 0.005
        alert = tracker.record_keystroke(ch, timestamp=t) or alert
    assert alert is not None
    assert alert.is_robotic is True


def test_linux_evdev_backend_hotplug_discovery(tmp_path: Path):
    import sys

    del tmp_path
    sent_events = []

    class FakeDev:
        def __init__(self, path: str, fd: int, events_to_emit):
            self.path = path
            self.fd = fd
            self.phys = "usb-0000:00:14.0-1.4/input0"
            self.uniq = "HOTPLUG_01"
            self.info = SimpleNamespace(vendor=0x03EB, product=0x2042)
            self.name = "Hotplugged BadUSB"
            self._events = list(events_to_emit)

        def capabilities(self, verbose: bool = False):
            del verbose
            return {1: [30, 28]}

        def read(self):
            items, self._events = self._events, []
            return items

        def close(self):
            self.fd = -1

    hotplug_dev = FakeDev(
        "/dev/input/event9",
        99,
        [SimpleNamespace(type=1, code=30 + i, value=1) for i in range(4)],
    )
    list_calls = 0

    def fake_list_devices():
        nonlocal list_calls
        list_calls += 1
        return [] if list_calls == 1 else ["/dev/input/event9"]

    fake_evdev = SimpleNamespace(
        list_devices=fake_list_devices,
        ecodes=SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28),
        InputDevice=lambda _p: hotplug_dev,
    )
    fake_select = SimpleNamespace(select=lambda r, _w, _x, _t=None: ([r[0]] if r else [], [], []))

    backend = LinuxEvdevBackend(
        evdev_module=fake_evdev,
        select_module=fake_select,
        hotplug_rescan_seconds=0.05,
    )
    # Bypass Linux platform check by providing evdev_module
    assert backend.start(sent_events.append) is True
    import time

    deadline = time.monotonic() + 1.0
    while len(sent_events) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)
    backend.stop()
    assert len(sent_events) >= 4
    assert sent_events[0].vendor_id == "03EB"
    assert sent_events[0].product_id == "2042"
    assert sys.platform is not None


def test_windows_raw_input_backend_live_start_stop():
    import os
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows Raw Input backend only exists on Windows")
    if os.environ.get("USB_ANALYZER_LIVE_HID_TESTS") != "1":
        pytest.skip(
            "Live Raw Input test is opt-in (USB_ANALYZER_LIVE_HID_TESTS=1): it registers a sink on the "
            "operator's real desktop keyboard (observe-only, RIDEV_INPUTSINK, never blocks input)"
        )
    from usb_analyzer.hid_detector.detector import WindowsRawInputBackend

    backend = WindowsRawInputBackend()
    started = backend.start(lambda _ev: None)
    status = backend.get_status()
    assert started is True
    assert status["status"] in ("ACTIVE", "DEGRADED")
    assert status["backend"] == "windows_raw_input"
    backend.stop()
    assert backend.get_status()["status"] == "INACTIVE"


def test_linux_evdev_attribution_uses_inventory_device_id_resolver():
    """evdev keystrokes must carry the inventory-form id (USB/1-1.2/VID&PID/serial), not a phys-derived one."""
    inventory_id = "USB/1-1.2/VID_03EB&PID_2042/SERIAL01"
    resolved_paths: list[str] = []

    def resolver(path: str) -> str | None:
        resolved_paths.append(path)
        return inventory_id

    sent: list[HidKeystrokeEvent] = []
    backend = LinuxEvdevBackend(evdev_module=object(), device_id_resolver=resolver)
    backend._on_event = sent.append
    dev = SimpleNamespace(
        path="/dev/input/event7",
        phys="usb-xhci-hcd.0.auto-1.2/input0",  # hyphenated controller: phys parsing would break
        uniq="HID_UNIQ_DIFFERS",
        info=SimpleNamespace(vendor=0x03EB, product=0x2042),
        name="kbd",
    )
    ecodes = SimpleNamespace(EV_KEY=1)
    for code in (30, 31, 32):
        backend._emit_evdev_event(SimpleNamespace(type=1, code=code, value=1), dev, ecodes)
    assert [e.device_id for e in sent] == [inventory_id] * 3
    assert resolved_paths == ["/dev/input/event7"]  # resolved once per node, cached
    assert all("HID_UNIQ" not in (e.device_id or "") for e in sent)
