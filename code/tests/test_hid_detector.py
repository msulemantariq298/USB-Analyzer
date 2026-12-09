from pathlib import Path
from types import SimpleNamespace
from typing import Any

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


def test_linux_evdev_backend_hotplug_discovery():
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
    assert list_calls >= 2
    assert len(sent_events) >= 4
    assert sent_events[0].vendor_id == "03EB"
    assert sent_events[0].product_id == "2042"
    assert sent_events[0].device_path == "/dev/input/event9"
    assert sent_events[0].device_name == "Hotplugged BadUSB"
    assert sent_events[0].attribution_method == "linux_evdev"
    assert len({ev.key_token for ev in sent_events[:4]}) == 4
    assert backend.get_status()["status"] == "INACTIVE"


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


def test_linux_evdev_select_error_drops_only_dead_fd_and_surfaces_hotplug_permission_denied() -> None:
    import time

    sent_events: list[HidKeystrokeEvent] = []

    class FakeDev:
        def __init__(self, path: str, fd: int, events_to_emit: list[Any]) -> None:
            self.path = path
            self.fd = fd
            self.info = SimpleNamespace(vendor=0x046D, product=0xC31C)
            self.name = f"Fake {path}"
            self._events = list(events_to_emit)
            self.closed = False

        def capabilities(self, verbose: bool = False) -> dict[int, list[int]]:
            del verbose
            return {1: [30, 28]}

        def read(self) -> list[Any]:
            items, self._events = self._events, []
            return items

        def close(self) -> None:
            self.closed = True
            self.fd = -1

    dead_dev = FakeDev("/dev/input/event1", 101, [])
    live_dev = FakeDev(
        "/dev/input/event2",
        102,
        [SimpleNamespace(type=1, code=30 + i, value=1) for i in range(3)],
    )
    backend: LinuxEvdevBackend

    phase = {"scan": 0, "dead_fd": False}

    def fake_list_devices() -> list[str]:
        phase["scan"] += 1
        if phase["scan"] == 1:
            return ["/dev/input/event1", "/dev/input/event2"]
        if phase["scan"] == 2:
            return ["/dev/input/event1", "/dev/input/event2", "/dev/input/event3"]
        return ["/dev/input/event2"]

    def fake_input_device(path: str) -> FakeDev:
        if path == "/dev/input/event1":
            return dead_dev
        if path == "/dev/input/event2":
            return live_dev
        raise PermissionError("Permission denied")

    def fake_select(r: list[int], _w: list[int], _x: list[int], _t: float | None = None) -> tuple[list[int], list[int], list[int]]:
        if 101 in r:
            if len(r) == 1:
                raise OSError(9, "Bad file descriptor")
            phase["dead_fd"] = True
            raise OSError(9, "Bad file descriptor")
        if 102 in r:
            return ([102], [], [])
        return ([], [], [])

    fake_evdev = SimpleNamespace(
        list_devices=fake_list_devices,
        ecodes=SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28),
        InputDevice=fake_input_device,
    )
    backend = LinuxEvdevBackend(
        evdev_module=fake_evdev,
        select_module=SimpleNamespace(select=fake_select),
        hotplug_rescan_seconds=0.05,
        device_id_resolver=lambda p: f"USB/1-1/VID_046D&PID_C31C/{p.rsplit('/', 1)[-1]}",
    )
    backend._device_id_cache["/dev/input/event1"] = "cached_1"

    assert backend.start(sent_events.append) is True
    deadline = time.monotonic() + 1.5
    while len(sent_events) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)

    assert dead_dev.closed is True
    assert "/dev/input/event1" not in backend._device_id_cache
    assert len(sent_events) == 3

    # Wait for hotplug scan #2 which hits PermissionError on /dev/input/event3 -> DEGRADED
    deadline = time.monotonic() + 1.0
    while backend.get_status()["status"] != "DEGRADED" and time.monotonic() < deadline:
        time.sleep(0.02)
    degraded_status = backend.get_status()
    assert degraded_status["status"] == "DEGRADED"
    assert "not readable" in degraded_status["detail"].lower()

    backend.stop()
    assert backend.get_status()["status"] == "INACTIVE"


def test_linux_evdev_uses_pyudev_monitor_fd_in_select() -> None:
    import time

    sent: list[HidKeystrokeEvent] = []
    udev_polls = {"count": 0}
    mon_closed = {"closed": False}

    class FakeDev:
        def __init__(self, path: str, fd: int) -> None:
            self.path = path
            self.fd = fd
            self.info = SimpleNamespace(vendor=0x03EB, product=0x2042)
            self.name = "Udev Hotplug Kbd"
            self._events = [SimpleNamespace(type=1, code=30, value=1)]

        def capabilities(self, verbose: bool = False) -> dict[int, list[int]]:
            del verbose
            return {1: [30, 28]}

        def read(self) -> list[Any]:
            items, self._events = self._events, []
            return items

        def close(self) -> None:
            self.fd = -1

    hot_dev = FakeDev("/dev/input/event8", 208)
    list_calls = {"n": 0}

    def fake_list_devices() -> list[str]:
        list_calls["n"] += 1
        return [] if list_calls["n"] == 1 else ["/dev/input/event8"]

    class FakeMonitor:
        def filter_by(self, subsystem: str) -> None:
            assert subsystem == "input"

        def start(self) -> None:
            return None

        def fileno(self) -> int:
            return 777

        def poll(self, timeout: float = 0) -> Any:
            del timeout
            udev_polls["count"] += 1
            return object() if udev_polls["count"] == 1 else None

        def close(self) -> None:
            mon_closed["closed"] = True

    fake_pyudev = SimpleNamespace(
        Context=lambda: object(),
        Monitor=SimpleNamespace(from_netlink=lambda _ctx: FakeMonitor()),
    )

    def fake_select(r: list[int], _w: list[int], _x: list[int], _t: float | None = None) -> tuple[list[int], list[int], list[int]]:
        if 208 in r:
            return ([208], [], [])
        if 777 in r and udev_polls["count"] == 0:
            return ([777], [], [])
        time.sleep(0.01)
        return ([], [], [])

    backend = LinuxEvdevBackend(
        evdev_module=SimpleNamespace(
            list_devices=fake_list_devices,
            ecodes=SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28),
            InputDevice=lambda _p: hot_dev,
        ),
        select_module=SimpleNamespace(select=fake_select),
        pyudev_module=fake_pyudev,
        hotplug_rescan_seconds=60.0,  # large interval: hotplug must arrive via pyudev FD, not timer
    )
    assert backend.start(sent.append) is True
    deadline = time.monotonic() + 1.0
    while not sent and time.monotonic() < deadline:
        time.sleep(0.01)
    backend.stop()
    assert len(sent) == 1
    assert mon_closed["closed"] is True


def test_badusb_detector_evicts_trackers_on_disconnect_and_ttl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    del tmp_path
    clock = {"now": 1000.0}
    monkeypatch.setattr("usb_analyzer.hid_detector.detector.time.monotonic", lambda: clock["now"])

    detector = BadUsbDetector(
        event_sink=FakeSink(),
        backend=NullHidBackend("test"),
        tracker_ttl_seconds=10.0,
        max_device_trackers=16,
    )
    kbd_id = r"USB\VID_046D&PID_C31C\KBD_EVICT"
    detector.register_hid_device(kbd_id, "Logitech", vendor_id="046D", product_id="C31C")
    detector.on_keystroke(
        "a",
        timestamp=clock["now"],
        device_path=r"HID\VID_046D&PID_C31C&MI_00\7&123&0&0000",
        vendor_id="046D",
        product_id="C31C",
        attribution_method="windows_raw_input_hdevice",
    )
    assert len(detector._trackers_by_device) == 1
    detector.unregister_hid_device(kbd_id)
    assert detector._trackers_by_device == {}

    # TTL eviction removes stale trackers on new keystroke activity
    detector.on_keystroke("a", timestamp=clock["now"], device_id="USB\\VID_1111&PID_2222\\STALE")
    assert "usb\\vid_1111&pid_2222\\stale" in detector._trackers_by_device
    clock["now"] += 20.0
    detector.on_keystroke("b", timestamp=clock["now"], device_id="USB\\VID_1111&PID_3333\\FRESH")
    assert "usb\\vid_1111&pid_2222\\stale" not in detector._trackers_by_device
    assert "usb\\vid_1111&pid_3333\\fresh" in detector._trackers_by_device


def test_windows_raw_input_session0_wording_is_truthful() -> None:
    import inspect

    from usb_analyzer.hid_detector import detector as det_mod

    src = inspect.getsource(det_mod.WindowsRawInputBackend._run_message_loop)
    assert "interactive desktop HID helper" not in src
    assert "DEGRADED" in src
    assert "scheduled-task" in src


def test_parse_raw_input_device_path_and_null_backend() -> None:
    from usb_analyzer.hid_detector.detector import parse_raw_input_device_path

    parsed = parse_raw_input_device_path(
        r"\\?\HID#VID_046D&PID_C31C&MI_00#7&1234abcd&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"
    )
    assert parsed == {
        "pnp_id": r"HID\VID_046D&PID_C31C&MI_00\7&1234abcd&0&0000",
        "vendor_id": "046D",
        "product_id": "C31C",
        "instance_id": "7&1234abcd&0&0000",
    }

    nt_parsed = parse_raw_input_device_path(r"\??\ROOT#RDP_KBD#0000")
    assert nt_parsed["pnp_id"] == r"ROOT\RDP_KBD\0000"
    assert nt_parsed["vendor_id"] is None and nt_parsed["product_id"] is None

    empty_parsed = parse_raw_input_device_path("   ")
    assert empty_parsed["pnp_id"] is None and empty_parsed["instance_id"] is None

    null_backend = NullHidBackend("explicit reason")
    assert null_backend.start(lambda _ev: None) is False
    null_backend.stop()
    assert null_backend.get_status() == {
        "status": "UNAVAILABLE",
        "per_device_attribution": False,
        "backend": "null",
        "detail": "explicit reason",
    }


def test_linux_evdev_backend_reports_error_on_crash_or_dead_thread() -> None:
    class CrashEvdev:
        ecodes = SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28)

        @staticmethod
        def list_devices() -> list[str]:
            return []

    def crashing_open_udev() -> tuple[Any, int | None]:
        raise RuntimeError("boom udev")

    backend = LinuxEvdevBackend(
        evdev_module=CrashEvdev(),
        device_id_resolver=lambda _dev: "usb:1",
    )
    backend._open_udev_monitor = crashing_open_udev  # type: ignore[method-assign]
    assert backend.start(lambda _ev: None) is True
    assert backend._thread is not None
    backend._thread.join(timeout=2.0)
    status = backend.get_status()
    assert status["status"] == "ERROR"
    assert "boom udev" in str(status["last_error"])

    # Even if status stayed ACTIVE before an unstopped thread died cleanly, get_status detects the dead thread
    backend._status = "ACTIVE"
    backend._stop_event.clear()
    status_dead = backend.get_status()
    assert status_dead["status"] == "ERROR"
    backend.stop()
