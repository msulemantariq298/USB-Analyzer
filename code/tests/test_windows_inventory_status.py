"""Behavioral tests for Windows USB inventory status, fallback, identity and native error handling.

All tests use fake SetupAPI / cfgmgr32 / WMI layers; the single live test is read-only.
"""

from __future__ import annotations

import ctypes
import os

import pytest

from usb_analyzer.device_monitor import windows as win
from usb_analyzer.device_monitor.windows import (
    InventoryEnumerationError,
    InventoryResult,
    InventoryStatus,
    SetupApiError,
    WindowsDeviceInventoryService,
    _ClassEnumeration,
    _NativeApi,
    _NativeSetupApiBackend,
    _SetupApiEntity,
    collect_inventory_setupapi,
)
from usb_analyzer.policy.enforcement import canonicalize_usb_parent_id, is_valid_windows_usb_device_id

# ---------------------------------------------------------------------------------------
# Fake SetupAPI backend
# ---------------------------------------------------------------------------------------


class FakeBackend:
    def __init__(
        self,
        classes: dict[str, list[_SetupApiEntity]] | None = None,
        *,
        class_errors: dict[str, Exception] | None = None,
        class_results: dict[str, _ClassEnumeration] | None = None,
        volumes: dict[str, tuple[str, ...]] | None = None,
        volume_errors: tuple[str, ...] = (),
    ) -> None:
        self.classes = classes or {}
        self.class_errors = class_errors or {}
        self.class_results = class_results or {}
        self.volumes = volumes or {}
        self.volume_errors = volume_errors
        self.volume_requests: list[set[str]] = []

    def enumerate_class(self, enumerator: str) -> _ClassEnumeration:
        if enumerator in self.class_errors:
            raise self.class_errors[enumerator]
        if enumerator in self.class_results:
            return self.class_results[enumerator]
        return _ClassEnumeration(enumerator, tuple(self.classes.get(enumerator, ())))

    def volume_paths(self, disk_ids: set[str]) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...]]:
        self.volume_requests.append(set(disk_ids))
        return {k: v for k, v in self.volumes.items() if k in disk_ids}, self.volume_errors


def ent(device_id: str, **kw: object) -> _SetupApiEntity:
    return _SetupApiEntity(DeviceID=device_id, PNPDeviceID=device_id, **kw)  # type: ignore[arg-type]


KBD = r"USB\VID_046D&PID_C31C\6&1111111&0&1"


def _simple_backend() -> FakeBackend:
    return FakeBackend({"USB": [ent(KBD, Name="USB Composite Device", HardwareID=(r"USB\VID_046D&PID_C31C",))]})


# ---------------------------------------------------------------------------------------
# Enumeration failure states (never a silent empty inventory)
# ---------------------------------------------------------------------------------------


def test_complete_and_genuinely_empty_inventory_are_distinguished() -> None:
    complete = collect_inventory_setupapi(_simple_backend())
    assert complete.status == InventoryStatus.COMPLETE
    assert KBD in complete.devices
    assert complete.is_complete

    empty = collect_inventory_setupapi(FakeBackend({}))
    assert empty.status == InventoryStatus.NO_DEVICES
    assert empty.devices == {}
    assert empty.is_complete
    assert empty.errors == ()


def test_access_denied_on_usb_class_is_reported_not_empty() -> None:
    backend = FakeBackend(class_errors={"USB": SetupApiError("SetupDiGetClassDevsW(USB)", 5)})
    result = collect_inventory_setupapi(backend)
    assert result.status == InventoryStatus.ACCESS_DENIED
    assert "ERROR_ACCESS_DENIED" in result.errors[0]
    assert not result.usable


def test_other_usb_class_failure_is_device_query_failed() -> None:
    backend = FakeBackend(class_errors={"USB": SetupApiError("SetupDiGetClassDevsW(USB)", 87)})
    assert collect_inventory_setupapi(backend).status == InventoryStatus.DEVICE_QUERY_FAILED

    aborted = FakeBackend(
        class_results={"USB": _ClassEnumeration("USB", (ent(KBD),), ("SetupDiEnumDeviceInfo failed",), aborted=True)}
    )
    result = collect_inventory_setupapi(aborted)
    assert result.status == InventoryStatus.DEVICE_QUERY_FAILED
    assert result.devices == {}


def test_api_unavailable_when_dlls_cannot_load(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> object:
        raise OSError("setupapi.dll not found")

    monkeypatch.setattr(win, "_default_setupapi_backend", boom)
    result = collect_inventory_setupapi()
    assert result.status == InventoryStatus.API_UNAVAILABLE
    assert "setupapi.dll" in result.errors[0]


def test_secondary_class_or_volume_failure_is_partial_with_data() -> None:
    backend = _simple_backend()
    backend.class_errors["USBSTOR"] = SetupApiError("SetupDiGetClassDevsW(USBSTOR)", 31)
    result = collect_inventory_setupapi(backend)
    assert result.status == InventoryStatus.PARTIAL
    assert KBD in result.devices
    assert result.usable and not result.is_complete

    disk = r"USBSTOR\DISK&VEN_K&PROD_DT\SN1&0"
    vol_backend = FakeBackend(
        {"USB": [ent(r"USB\VID_0951&PID_1666\SN1")], "USBSTOR": [ent(disk, ParentDeviceID=r"USB\VID_0951&PID_1666\SN1")]},
        volume_errors=("FindFirstVolumeW failed: ERROR_ACCESS_DENIED (5)",),
    )
    assert collect_inventory_setupapi(vol_backend).status == InventoryStatus.PARTIAL


def test_legacy_collect_raises_instead_of_returning_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    failed = InventoryResult({}, InventoryStatus.ACCESS_DENIED, "windows_setupapi", ("denied",))
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: failed)
    with pytest.raises(InventoryEnumerationError) as info:
        win._collect_devices_setupapi()
    assert info.value.result.status == InventoryStatus.ACCESS_DENIED
    assert isinstance(info.value, RuntimeError)


# ---------------------------------------------------------------------------------------
# Service: WMI fallback only on failure
# ---------------------------------------------------------------------------------------


def _bare_service(wmi_module: object | None) -> WindowsDeviceInventoryService:
    svc = object.__new__(WindowsDeviceInventoryService)
    svc._use_setupapi = True
    svc._wmi_module = wmi_module
    svc._executor = None
    svc._last_result = None
    svc._run_in_sta = lambda fn: fn()  # type: ignore[method-assign]
    return svc


class FakeWmiModule:
    def __init__(self, devices_entities: list[object] | None = None, *, fail: Exception | None = None) -> None:
        self.calls = 0
        self.entities = devices_entities or []
        self.fail = fail

    def WMI(self) -> object:  # noqa: N802 - mirrors the wmi module API
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        entities = self.entities

        class _Conn:
            def query(self, _q: str) -> list[object]:
                return entities

            def Win32_DiskDrive(self) -> list[object]:  # noqa: N802
                return []

        return _Conn()


def test_wmi_fallback_not_used_on_success_or_genuine_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    wmi = FakeWmiModule()
    svc = _bare_service(wmi)
    ok = collect_inventory_setupapi(_simple_backend())
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: ok)
    assert KBD in svc.list_devices()
    assert svc.last_enumeration_status == InventoryStatus.COMPLETE

    empty = InventoryResult({}, InventoryStatus.NO_DEVICES, "windows_setupapi")
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: empty)
    assert svc.list_devices() == {}
    assert svc.last_enumeration_status == InventoryStatus.NO_DEVICES
    assert wmi.calls == 0


def test_wmi_fallback_used_when_setupapi_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    wmi = FakeWmiModule([ent(KBD, Name="Keyboard")])
    svc = _bare_service(wmi)
    failed = InventoryResult({}, InventoryStatus.ACCESS_DENIED, "windows_setupapi", ("denied",))
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: failed)

    result = svc.enumerate_devices()
    assert wmi.calls == 1
    assert result.status == InventoryStatus.FALLBACK_USED
    assert result.primary_status == InventoryStatus.ACCESS_DENIED
    assert result.source == "windows_wmi"
    assert KBD in result.devices


def test_all_backends_failing_raises_instead_of_empty_dict(monkeypatch: pytest.MonkeyPatch) -> None:
    svc = _bare_service(FakeWmiModule(fail=RuntimeError("OLE error 0x80070005 Access is denied")))
    failed = InventoryResult({}, InventoryStatus.DEVICE_QUERY_FAILED, "windows_setupapi", ("enum failed",))
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: failed)

    with pytest.raises(InventoryEnumerationError) as info:
        svc.list_devices()
    assert info.value.result.status == InventoryStatus.FAILED
    assert svc.last_enumeration_status == InventoryStatus.FAILED
    assert any("enum failed" in e for e in info.value.result.errors)

    no_wmi = _bare_service(None)
    with pytest.raises(InventoryEnumerationError, match=r"USB inventory enumeration failed.*enum failed") as no_wmi_info:
        no_wmi.list_devices()
    assert no_wmi_info.value.result.status == InventoryStatus.FAILED


def test_partial_setupapi_kept_when_fallback_also_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    svc = _bare_service(FakeWmiModule(fail=RuntimeError("WMI broken")))
    partial = InventoryResult(
        collect_inventory_setupapi(_simple_backend()).devices, InventoryStatus.PARTIAL, "windows_setupapi", ("HID failed",)
    )
    monkeypatch.setattr(win, "collect_inventory_setupapi", lambda backend=None: partial)
    assert KBD in svc.list_devices()
    assert svc.last_enumeration_status == InventoryStatus.PARTIAL


# ---------------------------------------------------------------------------------------
# Identity: composite, UASP, USBSTOR, twins, missing serials
# ---------------------------------------------------------------------------------------


def test_composite_mi_children_fold_into_parent_without_duplicates() -> None:
    mi0 = r"USB\VID_046D&PID_C31C&MI_00\7&AAAA&0&0000"
    mi1 = r"USB\VID_046D&PID_C31C&MI_01\7&AAAA&0&0001"
    hid = r"HID\VID_046D&PID_C31C&MI_00\8&1111&0&0000"
    backend = FakeBackend({
        "USB": [
            ent(KBD, Name="USB Composite Device", Service="usbccgp"),
            ent(mi0, Name="USB Input Device", PNPClass="HIDClass", ParentDeviceID=KBD),
            ent(mi1, Name="USB Input Device", PNPClass="HIDClass", ParentDeviceID=KBD),
        ],
        "HID": [ent(hid, Name="HID Keyboard Device", PNPClass="Keyboard", ParentDeviceID=mi0, RootUsbAncestorID=KBD)],
    })
    devices = collect_inventory_setupapi(backend).devices
    assert list(devices) == [KBD]
    parent = devices[KBD]
    assert parent.device_type == "Keyboard"
    children = parent.provenance["child_device_ids"].split("|")
    assert set(children) == {mi0, mi1, hid}
    for child in (mi0, mi1, hid):
        assert canonicalize_usb_parent_id(child, inventory=devices) == KBD


def test_uasp_scsi_disk_and_usbstor_under_composite_resolve_to_usb_parent() -> None:
    uasp_parent = r"USB\VID_04E8&PID_61F5\S6XNNS0T12345"
    uasp_disk = r"SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\7&2A12B34&0&000000"
    comp = r"USB\VID_0781&PID_5583\4C530001"
    comp_mi = r"USB\VID_0781&PID_5583&MI_00\7&BBBB&0&0000"
    stor = r"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\7&CCCC&0"
    nvme = r"SCSI\DISK&VEN_NVME&PROD_SAMSUNG\5&9999&0&000000"
    backend = FakeBackend({
        "USB": [
            ent(uasp_parent, Service="UASPStor", Name="UAS Mass Storage Device"),
            ent(comp, Service="usbccgp"),
            ent(comp_mi, Service="USBSTOR", ParentDeviceID=comp),
        ],
        "USBSTOR": [ent(stor, PNPClass="DiskDrive", ParentDeviceID=comp_mi, RootUsbAncestorID=comp)],
        "SCSI": [
            ent(uasp_disk, PNPClass="DiskDrive", ParentDeviceID=uasp_parent, RootUsbAncestorID=uasp_parent),
            ent(nvme, PNPClass="DiskDrive", ParentDeviceID=r"PCI\VEN_144D&DEV_A808\4&1&0"),
        ],
    })
    devices = collect_inventory_setupapi(backend).devices
    assert nvme not in devices  # non-USB SCSI disks are filtered out
    assert devices[uasp_disk].provenance["canonical_usb_id"] == uasp_parent
    assert devices[uasp_disk].provenance["node_role"] == "uasp_disk"
    assert devices[uasp_disk].serial_number == "S6XNNS0T12345"
    # USBSTOR whose direct parent is an MI_ interface maps to the composite parent, not the interface
    assert devices[stor].provenance["canonical_usb_id"] == comp
    assert devices[stor].parent_device_id == comp_mi
    for child, parent in ((uasp_disk, uasp_parent), (stor, comp), (comp_mi, comp)):
        resolved = canonicalize_usb_parent_id(child, inventory=devices)
        assert resolved == parent
        assert is_valid_windows_usb_device_id(resolved)


def _twin_backend(parent_a: str, parent_b: str, disk_a: str, disk_b: str, *, link_parents: bool) -> FakeBackend:
    def stor(disk: str, parent: str) -> _SetupApiEntity:
        if link_parents:
            return ent(disk, PNPClass="DiskDrive", ParentDeviceID=parent, RootUsbAncestorID=parent)
        return ent(disk, PNPClass="DiskDrive")

    return FakeBackend(
        {
            "USB": [ent(parent_a, Service="USBSTOR"), ent(parent_b, Service="USBSTOR")],
            "USBSTOR": [stor(disk_a, parent_a), stor(disk_b, parent_b)],
        },
        volumes={disk_a.casefold(): ("E:\\",), disk_b.casefold(): ("C:\\Mounts\\B\\", "F:\\")},
    )


def test_two_identical_drives_with_distinct_serials_map_their_own_volumes() -> None:
    pa, pb = r"USB\VID_0951&PID_1666\SN_DRIVE_A", r"USB\VID_0951&PID_1666\SN_DRIVE_B"
    da, db = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_DRIVE_A&0", r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_DRIVE_B&0"
    for linked in (True, False):  # with parent links, and via unique-serial fallback without them
        backend = _twin_backend(pa, pb, da, db, link_parents=linked)
        devices = collect_inventory_setupapi(backend).devices
        assert backend.volume_requests == [{da.casefold(), db.casefold()}]
        assert devices[da].volume_paths == ("E:\\",)
        assert devices[db].volume_paths == ("C:\\Mounts\\B\\", "F:\\")
        assert devices[da].provenance["canonical_usb_id"] == pa
        assert devices[db].provenance["canonical_usb_id"] == pb
        assert devices[pa].serial_number == "SN_DRIVE_A" and devices[pb].serial_number == "SN_DRIVE_B"


def test_two_identical_drives_without_serials_never_cross_link() -> None:
    pa, pb = r"USB\VID_0951&PID_1666\6&AAA111&0&1", r"USB\VID_0951&PID_1666\6&BBB222&0&2"
    da, db = r"USBSTOR\DISK&VEN_K&PROD_DT&REV_1.00\7&111&0", r"USBSTOR\DISK&VEN_K&PROD_DT&REV_1.00\7&222&0"

    linked = collect_inventory_setupapi(_twin_backend(pa, pb, da, db, link_parents=True)).devices
    assert linked[da].provenance["canonical_usb_id"] == pa
    assert linked[db].provenance["canonical_usb_id"] == pb
    assert linked[da].volume_paths == ("E:\\",) and linked[db].volume_paths != linked[da].volume_paths
    assert linked[pa].serial_is_synthesized and linked[pb].serial_is_synthesized

    unlinked = collect_inventory_setupapi(_twin_backend(pa, pb, da, db, link_parents=False)).devices
    # No parent link and no factory serial: refuse to guess rather than pick the wrong twin.
    assert "canonical_usb_id" not in unlinked[da].provenance
    assert unlinked[da].provenance["parent_resolution"] == "unresolved"
    assert unlinked[da].volume_paths == ("E:\\",)


def test_identical_twins_with_duplicate_serial_do_not_use_serial_fallback() -> None:
    pa, pb = r"USB\VID_0951&PID_1666\DUPSERIAL", r"USB\VID_0951&PID_1666\6&BBB222&0&2"
    # Windows gives the second unit a synthesized ID; only one parent owns DUPSERIAL.
    da, db = r"USBSTOR\DISK&VEN_K&PROD_DT\DUPSERIAL&0", r"USBSTOR\DISK&VEN_K&PROD_DT\DUPSERIAL&1"
    devices = collect_inventory_setupapi(_twin_backend(pa, pb, da, db, link_parents=True)).devices
    assert devices[da].provenance["canonical_usb_id"] == pa
    assert devices[db].provenance["canonical_usb_id"] == pb  # explicit parent link wins over serial


def test_twin_composite_interfaces_without_parent_links_stay_separate(monkeypatch: pytest.MonkeyPatch) -> None:
    from usb_analyzer.policy import enforcement as enf

    monkeypatch.setattr(enf, "_live_usb_parent_lookup", lambda _dev_id: None)
    ka, kb = r"USB\VID_046D&PID_C31C\6&1&0&1", r"USB\VID_046D&PID_C31C\6&2&0&2"
    mi = r"USB\VID_046D&PID_C31C&MI_00\7&AAAA&0&0000"
    devices = collect_inventory_setupapi(FakeBackend({"USB": [ent(ka), ent(kb), ent(mi)]})).devices
    assert set(devices) == {ka, kb, mi}
    assert devices[mi].provenance["parent_resolution"] == "unresolved"
    # Two candidate parents share VID/PID: never guess by VID/PID alone.
    assert canonicalize_usb_parent_id(mi, inventory=devices) is None


# ---------------------------------------------------------------------------------------
# Native ctypes layer: INVALID_HANDLE_VALUE, GetLastError mapping, list always destroyed
# ---------------------------------------------------------------------------------------


class _Fn:
    """Callable stub that accepts ctypes ``argtypes``/``restype`` assignment."""

    def __init__(self, impl):  # type: ignore[no-untyped-def]
        self.impl = impl
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):  # type: ignore[no-untyped-def]
        return self.impl(*args)


class _FakeDll:
    def __init__(self, **fns):  # type: ignore[no-untyped-def]
        for name, impl in fns.items():
            setattr(self, name, _Fn(impl))


def _fake_api(*, class_devs, enum_info, instance_id, last_error):  # type: ignore[no-untyped-def]
    destroyed: list[object] = []
    setupapi = _FakeDll(
        SetupDiGetClassDevsW=class_devs,
        SetupDiEnumDeviceInfo=enum_info,
        SetupDiGetDeviceInstanceIdW=instance_id,
        SetupDiGetDeviceRegistryPropertyW=lambda *a: 0,
        SetupDiDestroyDeviceInfoList=lambda h: destroyed.append(h) or 1,
    )

    def _status(st, prob, _inst, _flags):  # type: ignore[no-untyped-def]
        st._obj.value = 0
        prob._obj.value = 0
        return 0

    cfgmgr32 = _FakeDll(CM_Get_Parent=lambda *a: 0x0D, CM_Get_Device_IDW=lambda *a: 0x0D, CM_Get_DevNode_Status=_status)
    api = _NativeApi(setupapi=setupapi, cfgmgr32=cfgmgr32, kernel32=_FakeDll(), get_last_error=last_error)
    return _NativeSetupApiBackend(api), destroyed


def test_native_invalid_handle_maps_get_last_error() -> None:
    invalid = ctypes.c_void_p(-1).value
    backend, destroyed = _fake_api(
        class_devs=lambda *a: invalid, enum_info=None, instance_id=None, last_error=lambda: 5
    )
    with pytest.raises(SetupApiError) as info:
        backend.enumerate_class("USB")
    assert info.value.inventory_status == InventoryStatus.ACCESS_DENIED
    assert destroyed == []  # an invalid handle must never be passed to SetupDiDestroyDeviceInfoList

    backend_null, _ = _fake_api(class_devs=lambda *a: None, enum_info=None, instance_id=None, last_error=lambda: 13)
    with pytest.raises(SetupApiError) as info_null:
        backend_null.enumerate_class("USB")
    assert info_null.value.inventory_status == InventoryStatus.DEVICE_QUERY_FAILED


def test_native_enumeration_error_is_partial_and_list_destroyed() -> None:
    state = {"err": 0}

    def enum_info(_h, idx, devinfo_ref):  # type: ignore[no-untyped-def]
        if idx == 0:
            devinfo_ref._obj.DevInst = 42
            return 1
        state["err"] = 31  # ERROR_GEN_FAILURE, not ERROR_NO_MORE_ITEMS
        return 0

    def instance_id(_h, _d, buf, _n, _req):  # type: ignore[no-untyped-def]
        buf.value = KBD
        return 1

    backend, destroyed = _fake_api(
        class_devs=lambda *a: 0x1234, enum_info=enum_info, instance_id=instance_id, last_error=lambda: state["err"]
    )
    result = backend.enumerate_class("USB")
    assert [e.PNPDeviceID for e in result.entities] == [KBD]
    assert result.entities[0].Status == "OK"
    assert result.aborted is True
    assert "Win32 error 31" in result.errors[0]
    assert destroyed == [0x1234]


def test_native_no_more_items_is_clean_and_exception_still_destroys_list() -> None:
    backend, destroyed = _fake_api(
        class_devs=lambda *a: 0x99, enum_info=lambda *a: 0, instance_id=None, last_error=lambda: 259
    )
    clean = backend.enumerate_class("HID")
    assert clean.entities == () and clean.errors == () and clean.aborted is False
    assert destroyed == [0x99]

    def explode(*_a):  # type: ignore[no-untyped-def]
        raise RuntimeError("driver fault")

    def enum_one(_h, idx, ref):  # type: ignore[no-untyped-def]
        ref._obj.DevInst = 1
        return 1 if idx == 0 else 0

    backend2, destroyed2 = _fake_api(class_devs=lambda *a: 0x77, enum_info=enum_one, instance_id=explode, last_error=lambda: 259)
    with pytest.raises(RuntimeError, match="driver fault"):
        backend2.enumerate_class("USB")
    assert destroyed2 == [0x77]


# ---------------------------------------------------------------------------------------
# Read-only live check (Windows only): types and consistency, never device state changes
# ---------------------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Live SetupAPI enumeration requires Windows")
def test_live_setupapi_inventory_is_consistent_read_only() -> None:
    result = collect_inventory_setupapi()
    assert isinstance(result, InventoryResult)
    assert result.status in (InventoryStatus.COMPLETE, InventoryStatus.NO_DEVICES, InventoryStatus.PARTIAL)
    for key, dev in result.devices.items():
        assert key == dev.device_id
        canonical = dev.provenance.get("canonical_usb_id")
        if canonical:
            assert is_valid_windows_usb_device_id(canonical)
        assert dev.provenance.get("inventory_source") == "windows_setupapi"
