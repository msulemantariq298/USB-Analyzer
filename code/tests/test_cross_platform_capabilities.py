"""Cross-platform capability probing, Linux udev/sysfs/evdev contracts, and monitor lifecycle tests."""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from usb_analyzer.core import capabilities as cap_mod
from usb_analyzer.core.config import Settings, clear_settings_cache
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.device_monitor import linux as linux_mon
from usb_analyzer.device_monitor.linux import LinuxUdevProvider
from usb_analyzer.hid_detector.detector import (
    BadUsbDetector,
    LinuxEvdevBackend,
    NullHidBackend,
    get_default_hid_backend,
)
from usb_analyzer.policy.enforcement import LinuxSysfsBlocker, get_platform_blocker
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode
from usb_analyzer.policy.store import WhitelistStore
from usb_analyzer.storage_scanner.signatures import SignatureEngine


class _RecordingSink:
    def __init__(self) -> None:
        self.events: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        self.events.append(event)
        return event


def _make_settings(tmp_path: Path, *, policy_mode: str = "enforce") -> Settings:
    return Settings(
        data_dir=tmp_path,
        database_path=tmp_path / "usb_analyzer.db",
        quarantine_dir=tmp_path / "quarantine",
        log_dir=tmp_path / "logs",
        spool_dir=tmp_path / "spool",
        auth_token_path=tmp_path / ".api_token",
        policy_mode=policy_mode,
        # conftest enables dry-run process-wide; capability truth for REAL enforcement is tested here.
        enforcement_dry_run=False,
    )


def test_detect_os_platform_and_is_process_admin_cross_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cap_mod, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(cap_mod, "sys", SimpleNamespace(platform="win32"))
    assert cap_mod.detect_os_platform() == "windows"

    fake_shell32 = SimpleNamespace(IsUserAnAdmin=lambda: 1)
    monkeypatch.setattr(cap_mod, "ctypes", SimpleNamespace(windll=SimpleNamespace(shell32=fake_shell32)))
    assert cap_mod.is_process_admin() is True

    fake_shell32_nonadmin = SimpleNamespace(IsUserAnAdmin=lambda: 0)
    monkeypatch.setattr(cap_mod, "ctypes", SimpleNamespace(windll=SimpleNamespace(shell32=fake_shell32_nonadmin)))
    assert cap_mod.is_process_admin() is False

    monkeypatch.setattr(cap_mod, "os", SimpleNamespace(name="posix", geteuid=lambda: 0))
    monkeypatch.setattr(cap_mod, "sys", SimpleNamespace(platform="linux"))
    assert cap_mod.detect_os_platform() == "linux"
    assert cap_mod.is_process_admin() is True

    monkeypatch.setattr(cap_mod, "os", SimpleNamespace(name="posix", geteuid=lambda: 1000))
    assert cap_mod.is_process_admin() is False

    monkeypatch.setattr(cap_mod, "sys", SimpleNamespace(platform="darwin"))
    assert cap_mod.detect_os_platform() == "darwin"


def test_collect_system_capabilities_windows_honest_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_settings(tmp_path)
    store = EventStore(cfg.database_path)
    sig_engine = SignatureEngine()

    monkeypatch.setattr(cap_mod, "detect_os_platform", lambda: "windows")
    monkeypatch.setattr(cap_mod, "_find_pnputil_path", lambda: r"C:\Windows\System32\pnputil.exe")
    monkeypatch.setattr(
        cap_mod,
        "probe_antivirus_capabilities",
        lambda: {
            "status": "DEGRADED",
            "engine": "windows_defender",
            "binary_path": r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            "integrated_in_scan_pipeline": False,
            "os_realtime_block_detection": True,
            "detail": "Windows Defender real-time OS monitoring active.",
        },
    )

    real_find_spec = cap_mod.importlib.util.find_spec

    def _win_find_spec(name: str) -> object | None:
        if name in {"wmi", "pythoncom", "win32com"}:
            return object()
        return real_find_spec(name)

    monkeypatch.setattr(cap_mod.importlib.util, "find_spec", _win_find_spec)
    monkeypatch.setattr(cap_mod, "ctypes", SimpleNamespace(WinDLL=object(), WINFUNCTYPE=object()))

    # 1. Non-admin enforce, no detached monitor running
    monkeypatch.setattr(cap_mod, "is_process_admin", lambda: False)
    caps_non_admin = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=False,
        websocket_client_count=2,
    )
    assert caps_non_admin.os_platform == "windows"
    assert caps_non_admin.is_admin is False
    # Libraries are present but no monitor is watching: on-demand inventory only => DEGRADED.
    assert caps_non_admin.device_monitoring.status == cap_mod.CapabilityState.DEGRADED
    assert caps_non_admin.device_monitoring.metadata["monitor_state"] == "absent"
    assert caps_non_admin.storage_scanner.status == cap_mod.CapabilityState.ACTIVE
    assert caps_non_admin.hid_monitoring.status == cap_mod.CapabilityState.INACTIVE
    assert caps_non_admin.hid_monitoring.per_device_attribution is False
    assert caps_non_admin.enforcement.status == cap_mod.CapabilityState.DEGRADED
    assert caps_non_admin.enforcement.can_block_ports is False
    assert caps_non_admin.quarantine.status == cap_mod.CapabilityState.ACTIVE
    assert caps_non_admin.antivirus_integration.status == cap_mod.CapabilityState.DEGRADED
    assert caps_non_admin.database_health.status == cap_mod.CapabilityState.ACTIVE
    assert caps_non_admin.event_queue_health.status == cap_mod.CapabilityState.ACTIVE
    assert caps_non_admin.websocket_health.active_clients == 2

    # 2. Admin + monitor active + audit_only disables enforcement and quarantine mutations
    monkeypatch.setattr(cap_mod, "is_process_admin", lambda: True)
    caps_audit = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="audit_only",
        signature_engine=sig_engine,
        monitor_active=True,
    )
    assert caps_audit.enforcement.status == cap_mod.CapabilityState.INACTIVE
    assert caps_audit.enforcement.can_block_ports is False
    assert caps_audit.quarantine.status == cap_mod.CapabilityState.INACTIVE
    assert caps_audit.device_monitoring.status == cap_mod.CapabilityState.ACTIVE
    assert caps_audit.hid_monitoring.status == cap_mod.CapabilityState.DEGRADED
    # No heartbeat evidence: per-device attribution is never claimed.
    assert caps_audit.hid_monitoring.per_device_attribution is False

    # 3. Admin + enforce + active HID detector + missing pnputil
    class _ActiveHid:
        def get_capability_status(self) -> dict[str, Any]:
            return {
                "status": "ACTIVE",
                "per_device_attribution": True,
                "backend": "windows_raw_input",
                "detail": "Raw Input active",
                "monitored_devices": 1,
            }

    caps_admin = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        hid_detector=_ActiveHid(),  # type: ignore[arg-type]
        monitor_active=True,
    )
    assert caps_admin.enforcement.status == cap_mod.CapabilityState.ACTIVE
    assert caps_admin.enforcement.can_block_ports is True
    assert caps_admin.hid_monitoring.status == cap_mod.CapabilityState.ACTIVE
    assert caps_admin.hid_monitoring.verified is True

    monkeypatch.setattr(cap_mod, "_find_pnputil_path", lambda: None)
    monkeypatch.setattr(cap_mod.importlib.util, "find_spec", lambda _name: None)
    caps_unavailable = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=False,
    )
    assert caps_unavailable.device_monitoring.status == cap_mod.CapabilityState.UNAVAILABLE
    assert caps_unavailable.enforcement.status == cap_mod.CapabilityState.UNAVAILABLE


def test_collect_system_capabilities_linux_and_unsupported_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_settings(tmp_path)
    store = EventStore(cfg.database_path)
    sig_engine = SignatureEngine()

    sysfs_root = tmp_path / "sys_usb"
    sysfs_root.mkdir()
    input_dir = tmp_path / "dev_input"
    input_dir.mkdir()
    event0 = input_dir / "event0"
    event0.write_text("", encoding="utf-8")

    # Non-empty offline spool triggers DEGRADED event_queue_health
    spool = OfflineEventSpool(cfg.spool_dir)
    spool.enqueue(DeviceEvent(device_id="USB/1-1/VID_0951&PID_1666", source="test", event_type="device.connected"))

    monkeypatch.setattr(cap_mod, "detect_os_platform", lambda: "linux")
    monkeypatch.setattr(cap_mod, "LINUX_USB_SYSFS_ROOT", sysfs_root)
    monkeypatch.setattr(cap_mod, "LINUX_INPUT_DEV_DIR", input_dir)
    monkeypatch.setattr(
        cap_mod,
        "probe_antivirus_capabilities",
        lambda: {
            "status": "UNAVAILABLE",
            "engine": "none",
            "binary_path": None,
            "integrated_in_scan_pipeline": False,
            "os_realtime_block_detection": False,
            "detail": "No AV CLI detected.",
        },
    )

    real_access = cap_mod.os.access

    def _readable_evdev(path: Any, mode: int) -> bool:
        if Path(path) == event0:
            return True
        return real_access(path, mode)

    monkeypatch.setattr(cap_mod.os, "access", _readable_evdev)

    # 1. Full Linux capabilities with pyudev + evdev + root
    monkeypatch.setattr(cap_mod.importlib.util, "find_spec", lambda name: object() if name in {"pyudev", "evdev"} else None)
    monkeypatch.setattr(cap_mod, "is_process_admin", lambda: True)
    linux_root = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=False,
    )
    assert linux_root.os_platform == "linux"
    assert linux_root.device_monitoring.status == cap_mod.CapabilityState.DEGRADED  # monitor_active=False
    assert linux_root.enforcement.status == cap_mod.CapabilityState.ACTIVE
    assert linux_root.enforcement.can_block_ports is True
    assert linux_root.hid_monitoring.status == cap_mod.CapabilityState.INACTIVE
    assert linux_root.antivirus_integration.status == cap_mod.CapabilityState.UNAVAILABLE
    assert linux_root.event_queue_health.status == cap_mod.CapabilityState.DEGRADED
    assert linux_root.event_queue_health.spooled_events == 1

    # 2. Missing pyudev falls back to sysfs (DEGRADED), missing evdev -> UNAVAILABLE, non-root -> DEGRADED enforcement
    monkeypatch.setattr(cap_mod.importlib.util, "find_spec", lambda _name: None)
    monkeypatch.setattr(cap_mod, "is_process_admin", lambda: False)
    linux_degraded = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=True,
    )
    assert linux_degraded.device_monitoring.status == cap_mod.CapabilityState.DEGRADED
    assert linux_degraded.hid_monitoring.status == cap_mod.CapabilityState.UNAVAILABLE
    assert linux_degraded.enforcement.status == cap_mod.CapabilityState.DEGRADED
    assert linux_degraded.enforcement.can_block_ports is False

    # 3. evdev present, monitor running, but /dev/input/event0 unreadable -> UNAVAILABLE
    monkeypatch.setattr(cap_mod.importlib.util, "find_spec", lambda name: object() if name == "evdev" else None)
    monkeypatch.setattr(cap_mod.os, "access", lambda _path, _mode: False)
    linux_perm_denied = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="audit_only",
        signature_engine=sig_engine,
        monitor_active=True,
    )
    assert linux_perm_denied.hid_monitoring.status == cap_mod.CapabilityState.UNAVAILABLE
    assert "input" in linux_perm_denied.hid_monitoring.detail.lower()
    assert linux_perm_denied.enforcement.status == cap_mod.CapabilityState.INACTIVE

    # 4. Missing sysfs root -> device monitoring & enforcement UNAVAILABLE
    monkeypatch.setattr(cap_mod, "LINUX_USB_SYSFS_ROOT", tmp_path / "missing_sysfs")
    linux_no_sysfs = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=False,
    )
    assert linux_no_sysfs.device_monitoring.status == cap_mod.CapabilityState.UNAVAILABLE
    assert linux_no_sysfs.enforcement.status == cap_mod.CapabilityState.UNAVAILABLE

    # 5. Unsupported OS -> UNSUPPORTED
    monkeypatch.setattr(cap_mod, "detect_os_platform", lambda: "darwin")
    unsupported = cap_mod.collect_system_capabilities(
        settings=cfg,
        event_store=store,
        policy_mode="enforce",
        signature_engine=sig_engine,
        monitor_active=False,
    )
    assert unsupported.device_monitoring.status == cap_mod.CapabilityState.UNSUPPORTED
    assert unsupported.hid_monitoring.status == cap_mod.CapabilityState.UNSUPPORTED
    assert unsupported.enforcement.status == cap_mod.CapabilityState.UNSUPPORTED


def test_platform_factory_selection_across_nt_posix(monkeypatch: pytest.MonkeyPatch) -> None:
    from usb_analyzer.hid_detector import detector as det_mod
    from usb_analyzer.policy import enforcement as enf_mod

    monkeypatch.setattr(enf_mod, "os", SimpleNamespace(name="nt"))
    assert type(get_platform_blocker(dry_run=True)).__name__ == "WindowsPnpUtilBlocker"

    monkeypatch.setattr(enf_mod, "os", SimpleNamespace(name="posix"))
    blocker = get_platform_blocker(dry_run=True)
    assert isinstance(blocker, LinuxSysfsBlocker)
    assert blocker.dry_run is True

    monkeypatch.setattr(det_mod, "os", SimpleNamespace(name="nt"))
    assert type(get_default_hid_backend()).__name__ == "WindowsRawInputBackend"

    monkeypatch.setattr(det_mod, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(det_mod, "sys", SimpleNamespace(platform="linux"))
    assert isinstance(get_default_hid_backend(), LinuxEvdevBackend)

    monkeypatch.setattr(det_mod, "sys", SimpleNamespace(platform="darwin"))
    assert isinstance(get_default_hid_backend(), NullHidBackend)


def test_linux_udev_provider_pyudev_and_sysfs_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sysfs_root = tmp_path / "sys_bus_usb"
    sysfs_root.mkdir()
    port_dir = sysfs_root / "1-1"
    port_dir.mkdir()
    (port_dir / "idVendor").write_text("0951\n", encoding="utf-8")
    (port_dir / "idProduct").write_text("1666\n", encoding="utf-8")
    (port_dir / "serial").write_text("SN_UDEV_01\n", encoding="utf-8")
    (port_dir / "manufacturer").write_text("Kingston\n", encoding="utf-8")
    (port_dir / "product").write_text("DataTraveler\n", encoding="utf-8")
    (port_dir / "bDeviceClass").write_text("08\n", encoding="utf-8")
    (port_dir / "authorized").write_text("0\n", encoding="utf-8")

    monkeypatch.setattr(linux_mon, "_collect_sysfs_interfaces", lambda _root, _name: ([], ()))
    monkeypatch.setattr(linux_mon, "_find_mount_points_for_sysfs", lambda _p: set())

    class _FakeUdevDev:
        def __init__(self, sys_name: str, sys_path: Path, props: dict[str, Any]) -> None:
            self.sys_name = sys_name
            self.sys_path = str(sys_path)
            self._props = props
            self.attributes: dict[str, Any] = {}

        def get(self, key: str) -> Any:
            return self._props.get(key)

    fake_ctx = SimpleNamespace(
        list_devices=lambda **_kwargs: [
            _FakeUdevDev("usb1", sysfs_root / "usb1", {"ID_VENDOR_ID": "1d6b", "ID_MODEL_ID": "0002"}),
            _FakeUdevDev(
                "1-1",
                port_dir,
                {
                    "ID_VENDOR_ID": b"0951",
                    "ID_MODEL_ID": b"1666",
                    "ID_SERIAL_SHORT": b"SN_UDEV_01",
                    "ID_VENDOR": "Kingston",
                    "ID_MODEL": "DataTraveler",
                },
            ),
        ]
    )

    provider = LinuxUdevProvider(sysfs_root=sysfs_root)
    provider._udev_context = fake_ctx
    devs = provider.list_devices()
    expected_id = "USB/1-1/VID_0951&PID_1666/SN_UDEV_01"
    assert list(devs.keys()) == [expected_id]
    assert devs[expected_id].status == "Blocked"
    assert devs[expected_id].provenance["inventory_source"] == "linux_pyudev"

    # Error in pyudev context falls back transparently to sysfs enumeration
    provider._udev_context = SimpleNamespace(
        list_devices=lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("udev socket lost"))
    )
    fallback_devs = provider.list_devices()
    assert list(fallback_devs.keys()) == [expected_id]
    assert fallback_devs[expected_id].provenance["inventory_source"] == "linux_sysfs"


def test_linux_sysfs_blocker_dry_run_permission_and_readback_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sysfs_root = tmp_path / "sysfs_usb"
    port_dir = sysfs_root / "1-3"
    port_dir.mkdir(parents=True)
    auth_file = port_dir / "authorized"
    auth_file.write_text("1\n", encoding="utf-8")

    dry_blocker = LinuxSysfsBlocker(sysfs_root=str(sysfs_root), dry_run=True)
    ok_dry, msg_dry = dry_blocker.disable_device("USB/1-3/VID_0951&PID_1666/SN1")
    assert ok_dry is True
    assert "[DryRun]" in msg_dry
    assert auth_file.read_text(encoding="utf-8").strip() == "1"

    real_blocker = LinuxSysfsBlocker(sysfs_root=str(sysfs_root), dry_run=False)

    # Simulate kernel driver refusing sysfs write (readback remains "1")
    orig_write = Path.write_text
    monkeypatch.setattr(Path, "write_text", lambda self, *_a, **_kw: 2 if self == auth_file else orig_write(self, *_a, **_kw))
    ok_mismatch, msg_mismatch = real_blocker.disable_device("USB/1-3/VID_0951&PID_1666/SN1")
    assert ok_mismatch is False
    assert "verification failed" in msg_mismatch.lower()

    # Simulate PermissionError when non-root tries writing sysfs
    def _raise_perm(self: Path, *_a: Any, **_kw: Any) -> int:
        if self == auth_file:
            raise PermissionError("Operation not permitted")
        return orig_write(self, *_a, **_kw)

    monkeypatch.setattr(Path, "write_text", _raise_perm)
    ok_perm, msg_perm = real_blocker.disable_device("USB/1-3/VID_0951&PID_1666/SN1")
    assert ok_perm is False
    assert "sysfs write error" in msg_perm.lower()


def test_linux_evdev_backend_and_badusb_detector_full_lifecycle(tmp_path: Path) -> None:
    sysfs_root = tmp_path / "sysfs"
    port_dir = sysfs_root / "1-2"
    port_dir.mkdir(parents=True)
    (port_dir / "authorized").write_text("1\n", encoding="utf-8")

    sink = _RecordingSink()
    store = WhitelistStore(tmp_path / "evdev.db")
    blocker = LinuxSysfsBlocker(sysfs_root=str(sysfs_root), dry_run=False)
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    # Non-Linux rejection without injected evdev module
    native_backend = LinuxEvdevBackend()
    if not sys.platform.startswith("linux"):
        assert native_backend.start(lambda _ev: None) is False
        assert native_backend.get_status()["status"] == "UNAVAILABLE"

    # Build realistic mock evdev keyboard + mouse devices
    ecodes = SimpleNamespace(EV_KEY=1, KEY_A=30, KEY_ENTER=28)
    burst_events = [SimpleNamespace(type=1, code=30 + i, value=1) for i in range(18)]
    burst_events.append(SimpleNamespace(type=1, code=30, value=2))  # auto-repeat ignored
    delivered_all = threading.Event()

    class _FakeInputDevice:
        def __init__(self, path: str) -> None:
            self.path = path
            self.closed = False
            self.fd = 101 if path.endswith("event3") else 102
            self.name = "Digispark BadUSB Keyboard" if path.endswith("event3") else "USB Mouse"
            self.phys = "usb-0000:00:14.0-1.2/input0"
            self.uniq = "DUCKY_LINUX_01"
            self.info = SimpleNamespace(vendor=0x16C0, product=0x05DF)
            self._sent = False

        def capabilities(self, verbose: bool = False) -> dict[int, list[int]]:
            del verbose
            if self.path.endswith("event3"):
                return {1: [28, 30, 31, 32]}
            return {1: [272, 273]}  # mouse buttons only

        def read(self) -> list[Any]:
            if not self._sent:
                self._sent = True
                delivered_all.set()
                return list(burst_events)
            return []

        def close(self) -> None:
            self.closed = True

    created_devs: dict[str, _FakeInputDevice] = {}

    def _open_dev(path: str) -> _FakeInputDevice:
        dev = _FakeInputDevice(path)
        created_devs[path] = dev
        return dev

    fake_evdev = SimpleNamespace(
        list_devices=lambda: ["/dev/input/event2", "/dev/input/event3"],
        ecodes=ecodes,
        InputDevice=_open_dev,
    )
    fake_select = SimpleNamespace(
        select=lambda rlist, _w, _x, _timeout: ([rlist[0]], [], []) if rlist and not created_devs["/dev/input/event3"]._sent else ([], [], [])
    )

    backend = LinuxEvdevBackend(evdev_module=fake_evdev, select_module=fake_select)
    detector = BadUsbDetector(event_sink=sink, policy_engine=engine, backend=backend)
    badusb_id = "USB/1-2/VID_16C0&PID_05DF/DUCKY_LINUX_01"
    detector.register_hid_device(
        badusb_id,
        "Digispark BadUSB Keyboard",
        vendor_id="16C0",
        product_id="05DF",
        serial_number="DUCKY_LINUX_01",
    )

    assert detector.start_listener() is True
    assert created_devs["/dev/input/event2"].closed is True  # non-keyboard closed immediately
    assert detector.get_capability_status()["status"] == "ACTIVE"
    assert detector.get_capability_status()["per_device_attribution"] is True

    # Feed rapid keystrokes directly at fixed 4ms intervals (since mock read delivers batch in <1ms, also verify real timestamp cadence)
    assert delivered_all.wait(timeout=2.0)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not any(e.event_type == "hid.injection_detected" for e in sink.events):
        time.sleep(0.02)

    detector.stop_listener()
    assert created_devs["/dev/input/event3"].closed is True
    assert detector.get_capability_status()["status"] == "INACTIVE"
    assert any(e.event_type == "hid.injection_detected" for e in sink.events)
    assert any(e.event_type == "device.blocked" for e in sink.events)
    assert (port_dir / "authorized").read_text(encoding="utf-8").strip() == "0"


def test_linux_monitor_startup_and_teardown_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("USB_ANALYZER_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("USB_ANALYZER_DATABASE_PATH", str(tmp_path / "linux_mon.db"))
    monkeypatch.setenv("USB_ANALYZER_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("USB_ANALYZER_SPOOL_DIR", str(tmp_path / "spool"))
    monkeypatch.setenv("USB_ANALYZER_AUTH_TOKEN_PATH", str(tmp_path / ".api_token"))
    clear_settings_cache()

    calls: dict[str, Any] = {
        "hid_started": False,
        "hid_stopped": False,
        "scan_closed": False,
        "flushed": False,
        "run_monitor_args": None,
    }

    class _FakeApiClient:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeApiClient:
            return self

        def __exit__(self, *_exc: Any) -> None:
            return None

    class _FakeSink:
        def __init__(self, _client: Any, spool: Any = None) -> None:
            self.spool = spool

        def __enter__(self) -> _FakeSink:
            return self

        def __exit__(self, *_exc: Any) -> None:
            return None

        def add(self, event: DeviceEvent) -> DeviceEvent:
            return event

        def flush_spooled(self) -> int:
            calls["flushed"] = True
            return 0

    class _FakeHidDetector:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def start_listener(self) -> bool:
            calls["hid_started"] = True
            return True

        def stop_listener(self) -> None:
            calls["hid_stopped"] = True

    class _FakeScanService:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeScanService:
            return self

        def __exit__(self, *_exc: Any) -> None:
            calls["scan_closed"] = True

    def _fake_run_monitor(
        provider: Any,
        sink: Any,
        stop_event: threading.Event,
        interval: float,
        **kwargs: Any,
    ) -> None:
        del sink
        calls["run_monitor_args"] = {
            "provider": provider,
            "interval": interval,
            "kwargs": kwargs,
        }
        stop_event.set()

    # Signal handler helper works cleanly and restores original handlers
    test_stop = threading.Event()
    prev = linux_mon._install_signal_handlers(test_stop)
    assert signal.SIGINT in prev
    handler = signal.getsignal(signal.SIGINT)
    assert callable(handler)
    handler(signal.SIGINT, None)
    assert test_stop.is_set()
    linux_mon._restore_signal_handlers(prev)

    monkeypatch.setattr(sys, "argv", ["linux_monitor", "--interval", "0.25"])
    monkeypatch.setattr(linux_mon, "LinuxUdevProvider", lambda: SimpleNamespace(list_devices=lambda: {}))
    monkeypatch.setattr(linux_mon, "ApiEventClient", _FakeApiClient)
    monkeypatch.setattr(linux_mon, "ResilientEventSink", _FakeSink)
    monkeypatch.setattr(linux_mon, "BadUsbDetector", _FakeHidDetector)
    monkeypatch.setattr(linux_mon, "StorageScanService", _FakeScanService)
    monkeypatch.setattr(linux_mon, "run_monitor", _fake_run_monitor)

    linux_mon.main()

    assert calls["hid_started"] is True
    assert calls["hid_stopped"] is True
    assert calls["scan_closed"] is True
    assert calls["flushed"] is True
    assert calls["run_monitor_args"] is not None
    assert calls["run_monitor_args"]["interval"] == 0.25
    assert calls["run_monitor_args"]["kwargs"]["populate_initial"] is True
    assert logging.getLogger("usb_analyzer").handlers == []


def test_monitor_heartbeat_and_capabilities_sync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import os
    from threading import Event

    from usb_analyzer.device_monitor.monitor import DeviceMonitor
    from usb_analyzer.policy.engine import PolicyEngine
    from usb_analyzer.policy.models import PolicyMode
    from usb_analyzer.policy.store import WhitelistStore

    cfg = _make_settings(tmp_path)
    store = EventStore(cfg.database_path)
    wl_store = WhitelistStore(cfg.database_path)
    wl_store.set_policy_mode(PolicyMode.BALANCED)

    engine = PolicyEngine(store=wl_store, mode=PolicyMode.BALANCED)
    fake_hid = SimpleNamespace(
        get_capability_status=lambda: {
            "status": "UNAVAILABLE",
            "backend": "windows_raw_input",
            "per_device_attribution": False,
            "monitored_devices": 0,
            "detail": "Running in Session-0 service without interactive desktop HWND",
        }
    )

    class _OnceProvider:
        def __init__(self, stop_ev: Event) -> None:
            self._stop = stop_ev
            self._calls = 0

        def list_devices(self) -> dict[str, Any]:
            self._calls += 1
            if self._calls == 1:
                wl_store.set_policy_mode(PolicyMode.ENFORCE)
            if self._calls >= 2:
                self._stop.set()
            return {}

    stop_ev = Event()
    sink = SimpleNamespace(add=lambda ev: ev)
    monitor = DeviceMonitor(
        provider=_OnceProvider(stop_ev),
        event_sink=sink,
        interval_seconds=0.01,
        policy_engine=engine,
        hid_detector=fake_hid,  # type: ignore[arg-type]
    )
    monitor.run(stop_ev, populate_initial=False)

    # Policy mode dynamically synchronized from store on poll cycle
    assert engine.mode == PolicyMode.ENFORCE
    raw_hb = json.loads(wl_store.get_setting("monitor_heartbeat") or "{}")
    assert raw_hb["status"] == "stopped"
    assert raw_hb["hid"]["status"] == "UNAVAILABLE"

    # Simulate live running heartbeat read by /capabilities
    wl_store.set_setting(
        "monitor_heartbeat",
        json.dumps(
            {
                "pid": os.getpid(),
                "status": "running",
                "updated_at": raw_hb["updated_at"],
                "hid": fake_hid.get_capability_status(),
            }
        ),
    )
    monkeypatch.setattr(cap_mod, "detect_os_platform", lambda: "windows")
    monkeypatch.setattr(cap_mod, "ctypes", SimpleNamespace(WinDLL=object(), WINFUNCTYPE=object()))
    caps = cap_mod.collect_system_capabilities(settings=cfg, event_store=store, policy_mode="enforce")
    assert caps.device_monitoring.metadata["monitor_process_running"] is True
    assert caps.hid_monitoring.status == cap_mod.CapabilityState.UNAVAILABLE
    assert "Session-0" in caps.hid_monitoring.detail


def test_win32_ctypes_helpers_cross_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate win32_ctypes helpers work both with Windows ctypes APIs and when absent."""
    from usb_analyzer.core.win32_ctypes import get_last_win32_error, load_windll

    # Simulate non-Windows ctypes where WinDLL and get_last_error are undefined.
    monkeypatch.setattr(
        "usb_analyzer.core.win32_ctypes.ctypes",
        SimpleNamespace(),
    )
    assert get_last_win32_error() == 0
    with pytest.raises(OSError, match=r"WinDLL is unavailable.*kernel32"):
        load_windll("kernel32")

    # Simulate Windows ctypes where WinDLL and get_last_error exist.
    calls: list[tuple[str, bool]] = []

    def _fake_windll(name: str, use_last_error: bool = False) -> dict[str, Any]:
        calls.append((name, use_last_error))
        return {"dll": name, "use_last_error": use_last_error}

    monkeypatch.setattr(
        "usb_analyzer.core.win32_ctypes.ctypes",
        SimpleNamespace(WinDLL=_fake_windll, get_last_error=lambda: 123),
    )
    assert load_windll("user32") == {"dll": "user32", "use_last_error": True}
    assert load_windll("cfgmgr32", use_last_error=False) == {
        "dll": "cfgmgr32",
        "use_last_error": False,
    }
    assert calls == [("user32", True), ("cfgmgr32", False)]
    assert get_last_win32_error() == 123
