import secrets
import sys
from pathlib import Path
from threading import Event
from unittest.mock import Mock, call

import httpx
import pytest

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.device_monitor import linux as linux_monitor
from usb_analyzer.device_monitor import monitor as monitor_mod
from usb_analyzer.device_monitor import windows as windows_monitor
from usb_analyzer.device_monitor.monitor import (
    DeviceMonitor,
    UsbDevice,
    diff_devices,
    is_usb_device_id,
)
from usb_analyzer.device_monitor.windows import (
    WindowsDeviceInventoryService,
    WindowsWmiProvider,
    extract_parent_key,
)


def test_is_usb_device_id_accepts_usb_device_and_storage_ids() -> None:
    assert is_usb_device_id(r"USB\VID_1234&PID_ABCD\SERIAL")
    assert is_usb_device_id(r"USBSTOR\DISK&VEN_DEMO&PROD_DRIVE\123")
    assert is_usb_device_id("USB/1-1/VID_0951&PID_1666/SN0951")
    assert not is_usb_device_id(r"BTHENUM\DEV_1234")
    assert not is_usb_device_id(r"PCI\VEN_10DE&DEV_2684\1234")


def test_diff_devices_creates_connect_and_disconnect_events() -> None:
    connected = UsbDevice(
        device_id=r"USB\VID_1234&PID_ABCD\SERIAL",
        name="Demo USB drive",
        manufacturer="Example",
        pnp_class="DiskDrive",
        volume_paths=("E:\\",),
        parent_device_id=r"USB\ROOT_HUB30\4&111&0",
        port_location="Port_#0001.Hub_#0001",
    )
    disconnected = UsbDevice(device_id=r"USBSTOR\DISK&VEN_DEMO\OLD")

    events = diff_devices(
        {disconnected.device_id: disconnected},
        {connected.device_id: connected},
    )

    assert [event.event_type for event in events] == [
        "device.connected",
        "device.disconnected",
    ]
    assert events[0].source == "device-monitor"
    assert events[0].details["vendor_id"] == "1234"
    assert events[0].details["product_id"] == "ABCD"
    assert events[0].details["volume_paths"] == ["E:\\"]
    assert events[0].details["serial_is_synthesized"] is False
    assert events[0].details["confidence"] == 1.0
    assert "provenance" in events[0].details
    assert events[0].details["parent_device_id"] == r"USB\ROOT_HUB30\4&111&0"
    assert events[0].details["port_location"] == "Port_#0001.Hub_#0001"
    assert events[1].device_id == disconnected.device_id


def test_diff_devices_ignores_unchanged_inventory() -> None:
    device = UsbDevice(device_id=r"USB\VID_1234&PID_ABCD\SERIAL")

    assert diff_devices({device.device_id: device}, {device.device_id: device}) == []


def test_monitor_persists_inventory_changes(tmp_path) -> None:
    device = UsbDevice(
        device_id=r"USB\VID_1234&PID_ABCD\SERIAL",
        name="Demo USB drive",
    )

    class ChangingProvider:
        calls = 0

        def list_devices(self):
            self.calls += 1
            return {} if self.calls == 1 else {device.device_id: device}

    provider = ChangingProvider()
    store = EventStore(tmp_path / "events.db")
    stop_event = Mock(spec=Event)
    stop_event.wait.side_effect = [False, True]

    DeviceMonitor(provider, store, interval_seconds=0.01).run(stop_event)

    saved_events = store.list()
    assert len(saved_events) == 1
    assert saved_events[0].event_type == "device.connected"
    assert saved_events[0].device_id == device.device_id


def test_monitor_rejects_non_positive_interval(tmp_path) -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        DeviceMonitor(object(), EventStore(tmp_path / "events.db"), interval_seconds=0)


def test_monitor_schedules_newly_mounted_volume(tmp_path) -> None:
    class ChangingProvider:
        calls = 0
        device_id = r"USBSTOR\DISK&VEN_DEMO\SERIAL"

        def list_devices(self):
            self.calls += 1
            volume_paths = () if self.calls == 1 else ("E:\\",)
            device = UsbDevice(
                device_id=self.device_id,
                volume_paths=volume_paths,
            )
            return {self.device_id: device}

    provider = ChangingProvider()
    event_store = EventStore(tmp_path / "events.db")
    scheduler = Mock()
    stop_event = Mock(spec=Event)
    stop_event.wait.side_effect = [False, True]

    DeviceMonitor(
        provider,
        event_store,
        interval_seconds=0.01,
        storage_scan_scheduler=scheduler,
    ).run(stop_event)

    scheduler.schedule.assert_called_once_with(provider.device_id, "E:\\")


def test_monitor_populate_initial_schedules_mounted_volumes(tmp_path) -> None:
    device = UsbDevice(
        device_id=r"USBSTOR\DISK&VEN_DEMO\SERIAL_INIT",
        name="Preconnected Flash Drive",
        device_type="USB Storage Drive",
        volume_paths=("F:\\",),
    )

    class StaticProvider:
        def list_devices(self):
            return {device.device_id: device}

    scheduler = Mock()
    stop_event = Mock(spec=Event)
    stop_event.wait.return_value = True

    DeviceMonitor(
        StaticProvider(),
        EventStore(tmp_path / "events.db"),
        interval_seconds=0.01,
        storage_scan_scheduler=scheduler,
    ).run(stop_event, populate_initial=True)

    scheduler.schedule.assert_called_once_with(device.device_id, "F:\\")


def test_monitor_survives_transient_event_sink_network_error_and_recovers() -> None:
    device = UsbDevice(device_id=r"USB\VID_1234&PID_ABCD\SERIAL_RETRY", name="Demo")

    class ChangingProvider:
        calls = 0

        def list_devices(self):
            self.calls += 1
            return {} if self.calls == 1 else {device.device_id: device}

    class FlakySink:
        def __init__(self):
            self.calls = 0
            self.delivered = []

        def add(self, event):
            self.calls += 1
            if self.calls == 1:
                raise httpx.ConnectError("API momentarily unavailable")
            self.delivered.append(event)
            return event

    sink = FlakySink()
    stop_event = Mock(spec=Event)
    stop_event.wait.side_effect = [False, False, True]

    DeviceMonitor(ChangingProvider(), sink, interval_seconds=0.01).run(stop_event)

    assert len(sink.delivered) == 1
    assert sink.delivered[0].device_id == device.device_id


def test_monitor_with_resilient_sink_survives_multi_call_outage_and_recovers(
    tmp_path: Path,
) -> None:
    dev1 = UsbDevice(device_id=r"USB\VID_0951&PID_1666\SN_OUTAGE_1", name="Drive 1")
    dev2 = UsbDevice(device_id=r"USB\VID_0951&PID_1666\SN_OUTAGE_2", name="Drive 2")

    class ScriptedProvider:
        def __init__(self) -> None:
            self.calls = 0

        def list_devices(self):
            self.calls += 1
            if self.calls == 1:
                return {}
            if self.calls == 2:
                return {dev1.device_id: dev1}
            if self.calls == 3:
                return {dev2.device_id: dev2}
            return {dev2.device_id: dev2}

    event_store = EventStore(tmp_path / "events.db")
    spool = OfflineEventSpool(tmp_path / "spool")
    api_state: dict[str, object] = {
        "mode": "connect_error",
        "seen_tokens": [],
        "delivered_order": [],
    }

    def transport_handler(request: httpx.Request) -> httpx.Response:
        seen_tokens = api_state["seen_tokens"]
        assert isinstance(seen_tokens, list)
        seen_tokens.append(request.headers.get("X-API-Token"))
        if api_state["mode"] == "connect_error":
            raise httpx.ConnectError("API unreachable", request=request)
        if api_state["mode"] == "http_503":
            return httpx.Response(status_code=503, request=request)
        payload = DeviceEvent.model_validate_json(request.read())
        delivered_order = api_state["delivered_order"]
        assert isinstance(delivered_order, list)
        delivered_order.append((payload.event_type, payload.device_id))
        accepted = event_store.add(payload)
        return httpx.Response(
            status_code=201,
            content=accepted.model_dump_json().encode("utf-8"),
            request=request,
        )

    expected_token = secrets.token_hex(16)
    client = ApiEventClient(
        "http://usb-analyzer.test",
        "/api/v1",
        transport=httpx.MockTransport(transport_handler),
        api_token=expected_token,
    )

    class PhaseControlStop:
        def __init__(self) -> None:
            self.step = 0

        def is_set(self) -> bool:
            return False

        def wait(self, _timeout: float | None = None) -> bool:
            self.step += 1
            if self.step == 1:
                api_state["mode"] = "connect_error"
                return False
            if self.step == 2:
                api_state["mode"] = "http_503"
                return False
            if self.step == 3:
                api_state["mode"] = "online"
                return False
            return True

    with ResilientEventSink(
        client,
        spool=spool,
        max_attempts=2,
        base_backoff_seconds=0.0,
        max_backoff_seconds=0.0,
    ) as resilient_sink:
        DeviceMonitor(
            ScriptedProvider(),
            resilient_sink,
            interval_seconds=0.01,
        ).run(PhaseControlStop())  # type: ignore[arg-type]

        assert resilient_sink.spooled_count() == 0

    stored = list(reversed(event_store.list()))
    expected_sequence = [
        ("device.connected", dev1.device_id),
        ("device.connected", dev2.device_id),
        ("device.disconnected", dev1.device_id),
    ]
    assert api_state["delivered_order"] == expected_sequence
    assert [(e.event_type, e.device_id) for e in stored] == expected_sequence
    seen_tokens = api_state["seen_tokens"]
    assert isinstance(seen_tokens, list)
    assert all(tok == expected_token for tok in seen_tokens)


def test_monitor_recovers_from_transient_provider_errors_with_bounded_backoff() -> None:
    existing = UsbDevice(device_id=r"USB\VID_046D&PID_C31C\EXISTING", name="Keyboard")
    attached = UsbDevice(device_id=r"USB\VID_0951&PID_1666\NEW_FLASH", name="Flash")

    class FlakyProvider:
        def __init__(self) -> None:
            self.calls = 0

        def list_devices(self):
            self.calls += 1
            if self.calls == 1:
                raise OSError("WMI provider initializing")
            if self.calls == 2:
                return {existing.device_id: existing}
            if self.calls == 3:
                raise RuntimeError("Transient COM RPC timeout")
            if self.calls == 4:
                raise OSError("Transient udev enumeration error")
            if self.calls == 5:
                raise OSError("Still busy")
            return {existing.device_id: existing, attached.device_id: attached}

    delivered: list[DeviceEvent] = []

    class RecordingSink:
        def add(self, event: DeviceEvent) -> DeviceEvent:
            delivered.append(event)
            return event

    stop_event = Mock(spec=Event)
    stop_event.wait.side_effect = [False, False, False, False, False, True]

    DeviceMonitor(
        FlakyProvider(),
        RecordingSink(),
        interval_seconds=0.01,
        max_backoff_seconds=0.03,
    ).run(stop_event)

    assert [(e.event_type, e.device_id) for e in delivered] == [
        ("device.connected", attached.device_id),
    ]
    assert stop_event.wait.call_args_list == [
        call(0.01),
        call(0.01),
        call(0.01),
        call(0.02),
        call(0.03),
        call(0.01),
    ]


def test_monitor_tracks_identical_usb_instances_independently_across_attach_detach(
    tmp_path: Path,
) -> None:
    class FakeWmiObj:
        def __init__(self, **props) -> None:
            self.__dict__.update(props)
            self._assoc: dict[str, list] = {}

        def set_associations(self, name: str, items: list) -> None:
            self._assoc[name] = items

        def associators(self, name: str) -> list:
            return self._assoc.get(name, [])

    class ScriptedWmiConn:
        def __init__(self) -> None:
            self.stage = 0

        def query(self, _wql: str) -> list:
            return self._snapshots[self.stage][0]

        def Win32_DiskDrive(self) -> list:
            return self._snapshots[self.stage][1]

    parent_a = r"USB\VID_0951&PID_1666\SN_IDENTICAL_A"
    parent_b = r"USB\VID_0951&PID_1666\SN_IDENTICAL_B"
    disk_a = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_IDENTICAL_A&0"
    disk_b = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_IDENTICAL_B&0"

    assert extract_parent_key(parent_a) == ("0951", "1666", "sn_identical_a")
    assert extract_parent_key(parent_b) == ("0951", "1666", "sn_identical_b")

    ent_pa = FakeWmiObj(
        PNPDeviceID=parent_a,
        Name="USB Mass Storage Device",
        Manufacturer="Kingston",
        PNPClass="USB",
        Service="USBSTOR",
        HardwareID=[r"USB\VID_0951&PID_1666"],
        LocationInfo="Port_#0001.Hub_#0001",
    )
    ent_pb = FakeWmiObj(
        PNPDeviceID=parent_b,
        Name="USB Mass Storage Device",
        Manufacturer="Kingston",
        PNPClass="USB",
        Service="USBSTOR",
        HardwareID=[r"USB\VID_0951&PID_1666"],
        LocationInfo="Port_#0002.Hub_#0001",
    )
    ent_da = FakeWmiObj(
        PNPDeviceID=disk_a,
        Name="Kingston DataTraveler 3.0",
        PNPClass="DiskDrive",
        Service="disk",
        HardwareID=[],
        ParentDeviceID=parent_a,
    )
    ent_db = FakeWmiObj(
        PNPDeviceID=disk_b,
        Name="Kingston DataTraveler 3.0",
        PNPClass="DiskDrive",
        Service="disk",
        HardwareID=[],
        ParentDeviceID=parent_b,
    )

    part_a = FakeWmiObj()
    part_a.set_associations("Win32_LogicalDiskToPartition", [FakeWmiObj(DeviceID="E:")])
    wmi_da = FakeWmiObj(PNPDeviceID=disk_a)
    wmi_da.set_associations("Win32_DiskDriveToDiskPartition", [part_a])

    part_b = FakeWmiObj()
    part_b.set_associations("Win32_LogicalDiskToPartition", [FakeWmiObj(DeviceID="F:")])
    wmi_db = FakeWmiObj(PNPDeviceID=disk_b)
    wmi_db.set_associations("Win32_DiskDriveToDiskPartition", [part_b])

    conn = ScriptedWmiConn()
    conn._snapshots = [
        ([], []),  # Initial empty
        ([ent_pa, ent_da], [wmi_da]),  # Attach A
        ([ent_pa, ent_da, ent_pb, ent_db], [wmi_da, wmi_db]),  # Attach B alongside A
        ([ent_pb, ent_db], [wmi_db]),  # Detach A while B stays mounted
        ([ent_pa, ent_da, ent_pb, ent_db], [wmi_da, wmi_db]),  # Re-attach A
    ]

    provider = object.__new__(WindowsWmiProvider)
    provider._connection = conn

    store = EventStore(tmp_path / "events.db")
    scheduler = Mock()

    class StepStop:
        def __init__(self) -> None:
            self.step = 0

        def is_set(self) -> bool:
            return False

        def wait(self, _timeout: float | None = None) -> bool:
            self.step += 1
            if self.step < len(conn._snapshots):
                conn.stage = self.step
                return False
            return True

    DeviceMonitor(
        provider,
        store,
        interval_seconds=0.01,
        storage_scan_scheduler=scheduler,
    ).run(StepStop())  # type: ignore[arg-type]

    observed = [(e.event_type, e.device_id) for e in reversed(store.list())]
    assert observed == [
        ("device.connected", disk_a),
        ("device.connected", parent_a),
        ("device.connected", disk_b),
        ("device.connected", parent_b),
        ("device.disconnected", disk_a),
        ("device.disconnected", parent_a),
        ("device.connected", disk_a),
        ("device.connected", parent_a),
    ]
    assert scheduler.schedule.call_args_list == [
        call(parent_a, "E:\\"),
        call(parent_b, "F:\\"),
        call(parent_a, "E:\\"),
    ]


def test_monitor_throttles_storage_rescan_checks_below_cooldown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    device = UsbDevice(
        device_id=r"USBSTOR\DISK&VEN_DEMO\SERIAL_THROTTLE",
        name="Drive",
        volume_paths=("E:\\",),
    )

    class StaticProvider:
        def list_devices(self):
            return {device.device_id: device}

    clock = {"now": 100.0}
    monkeypatch.setattr(monitor_mod.time, "monotonic", lambda: clock["now"])

    scheduler = Mock()
    stop_event = Mock(spec=Event)

    def advance_clock(_timeout: float | None = None) -> bool:
        if clock["now"] == 100.0:
            clock["now"] = 100.5  # Below 2.0s cooldown -> skipped
            return False
        if clock["now"] == 100.5:
            clock["now"] = 101.2  # Still below 2.0s cooldown -> skipped
            return False
        if clock["now"] == 101.2:
            clock["now"] = 102.1  # Past 2.0s cooldown -> checked once
            return False
        return True

    stop_event.wait.side_effect = advance_clock

    DeviceMonitor(
        StaticProvider(),
        EventStore(tmp_path / "events.db"),
        interval_seconds=0.01,
        storage_scan_scheduler=scheduler,
        rescan_check_interval_seconds=2.0,
    ).run(stop_event, populate_initial=True)

    scheduler.schedule.assert_called_once_with(device.device_id, "E:\\")
    scheduler.check_and_reschedule.assert_called_once_with(device.device_id, "E:\\")


def test_windows_provider_wait_for_change_hybrid_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    svc = object.__new__(WindowsDeviceInventoryService)
    svc._wmi_module = Mock()
    svc._persistent = False
    svc._closed = False
    svc._executor = None
    svc._change_event = Event()
    svc._watcher_stop = Event()
    svc._watcher_thread = None
    svc._watcher_lock = windows_monitor.Lock()
    svc._watcher_failed = True
    svc._watcher_retry_after = 9e18

    provider = object.__new__(WindowsWmiProvider)
    provider._connection = None
    provider._inventory_service = svc

    # 1. Fallback honors stop_event immediately without sleeping for full timeout
    stop_now = Event()
    stop_now.set()
    assert provider.wait_for_change(5.0, stop_event=stop_now) is False

    # 2. Hybrid change event triggers wakeup promptly with debounce
    svc._watcher_failed = False
    svc._watcher_retry_after = 0.0
    monkeypatch.setattr(svc, "_ensure_watcher_started", lambda: True)
    svc._change_event.set()
    active_stop = Event()
    assert provider.wait_for_change(2.0, stop_event=active_stop, debounce_seconds=0.01) is True

    # 3. DeviceMonitor works cleanly with a provider exposing wait_for_change
    dev = UsbDevice(device_id=r"USB\VID_1234&PID_ABCD\HYBRID_DEV", name="Hybrid USB")

    class HybridProvider:
        def __init__(self) -> None:
            self.calls = 0
            self.waits = 0

        def list_devices(self):
            self.calls += 1
            return {} if self.calls == 1 else {dev.device_id: dev}

        def wait_for_change(self, _timeout: float, stop: Event) -> bool:
            self.waits += 1
            if self.waits >= 2:
                stop.set()
                return False
            return True

    hybrid_provider = HybridProvider()
    store = EventStore(tmp_path / "hybrid.db")
    monitor_stop = Event()
    DeviceMonitor(hybrid_provider, store, interval_seconds=1.0).run(monitor_stop)

    assert hybrid_provider.waits == 2
    assert [e.device_id for e in store.list()] == [dev.device_id]


@pytest.mark.parametrize("platform_mod", ["linux", "windows"])
def test_monitor_mains_wire_logging_token_and_resilient_sink(
    platform_mod: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = get_settings()
    captured: dict[str, object] = {}

    class DummyProvider:
        def list_devices(self):
            return {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    class DummyDetector:
        def __init__(self, event_sink, policy_engine=None) -> None:
            captured["detector_sink"] = event_sink
            captured["detector_policy"] = policy_engine

        def start_listener(self) -> None:
            captured["listener_started"] = True

        def stop_listener(self) -> None:
            captured["listener_stopped"] = True

    class DummyScanService:
        def __init__(self, event_sink, policy_engine=None, scan_store=None) -> None:
            captured["scanner_sink"] = event_sink
            captured["scanner_policy"] = policy_engine
            captured["scanner_scan_store"] = scan_store

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            captured["scanner_closed"] = True

    def fake_run_monitor(
        provider,
        event_sink,
        stop_event,
        interval,
        *,
        storage_scan_scheduler=None,
        policy_engine=None,
        hid_detector=None,
        populate_initial=False,
    ) -> None:
        captured["monitor_sink"] = event_sink
        captured["monitor_interval"] = interval
        captured["monitor_populate_initial"] = populate_initial
        assert isinstance(event_sink, ResilientEventSink)
        assert event_sink.spool.spool_dir == settings.spool_dir
        # Enqueue an offline event in spool and ensure shutdown flushes/handles it without crashing
        ev = DeviceEvent(device_id="usb:shutdown_test", source="monitor", event_type="device.connected")
        event_sink.spool.enqueue(ev)
        stop_event.set()

    def noop_flush(self, *, max_batches=None) -> int:
        del max_batches
        captured["shutdown_flushed"] = True
        return 0

    monkeypatch.setattr(sys, "argv", ["usb-monitor", "--interval", "0.25"])
    monkeypatch.setattr(ResilientEventSink, "flush_spooled", noop_flush)

    if platform_mod == "linux":
        monkeypatch.setattr(linux_monitor, "LinuxUdevProvider", DummyProvider)
        monkeypatch.setattr(linux_monitor, "LinuxSysfsBlocker", lambda: Mock())
        monkeypatch.setattr(linux_monitor, "BadUsbDetector", DummyDetector)
        monkeypatch.setattr(linux_monitor, "StorageScanService", DummyScanService)
        monkeypatch.setattr(linux_monitor, "run_monitor", fake_run_monitor)
        linux_monitor.main()
    else:
        monkeypatch.setattr(windows_monitor, "WindowsWmiProvider", DummyProvider)
        monkeypatch.setattr(windows_monitor, "BadUsbDetector", DummyDetector)
        monkeypatch.setattr(windows_monitor, "StorageScanService", DummyScanService)
        monkeypatch.setattr(windows_monitor, "run_monitor", fake_run_monitor)
        windows_monitor.main()

    assert (settings.log_dir / "monitor.log").is_file()
    assert settings.auth_token_path.is_file()
    assert len(settings.auth_token_path.read_text(encoding="utf-8").strip()) >= 16
    assert captured["detector_sink"] is captured["monitor_sink"]
    assert captured["scanner_sink"] is captured["monitor_sink"]
    assert isinstance(captured["scanner_scan_store"], EventStore)
    assert captured["listener_started"] is True
    assert captured["listener_stopped"] is True
    assert captured["scanner_closed"] is True
    assert captured["shutdown_flushed"] is True
    assert captured["monitor_interval"] == 0.25
    assert captured["monitor_populate_initial"] is True


def test_monitor_schedules_uasp_scsi_volume_under_canonical_usb_parent(tmp_path: Path) -> None:
    parent_id = r"USB\VID_04E8&PID_61F5\S6XNNS0T12345"
    uasp_disk = r"SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\7&2A12B34&0&000000"
    parent_dev = UsbDevice(device_id=parent_id, name="Samsung PSSD T7", serial_number="S6XNNS0T12345")
    scsi_dev = UsbDevice(
        device_id=uasp_disk,
        name="Samsung PSSD T7 SCSI Disk Device",
        volume_paths=("G:\\",),
        parent_device_id=parent_id,
        serial_number="S6XNNS0T12345",
        provenance={"canonical_usb_id": parent_id, "node_role": "uasp_disk"},
    )

    class UaspProvider:
        calls = 0

        def list_devices(self):
            self.calls += 1
            return {} if self.calls == 1 else {parent_id: parent_dev, uasp_disk: scsi_dev}

    scheduler = Mock()
    stop_event = Mock(spec=Event)
    stop_event.wait.side_effect = [False, True]

    DeviceMonitor(
        UaspProvider(),
        EventStore(tmp_path / "uasp.db"),
        interval_seconds=0.01,
        storage_scan_scheduler=scheduler,
    ).run(stop_event)

    scheduler.schedule.assert_called_once_with(parent_id, "G:\\")
