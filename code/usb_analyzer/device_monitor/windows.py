import argparse
import ctypes
import gc
import importlib.util
import logging
import os
import re
import signal
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from dataclasses import dataclass
from enum import StrEnum
from threading import Event, Lock, Thread
from typing import Any, Protocol, TypeVar

import httpx

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
from usb_analyzer.core.process_lifecycle import watch_stop_signal
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.core.win32_ctypes import get_last_win32_error, load_windll
from usb_analyzer.device_monitor.fingerprint import (
    extract_fingerprint,
    extract_serial_number,
    infer_device_category,
    infer_friendly_name,
    is_placeholder_serial,
    is_synthesized_serial,
)
from usb_analyzer.device_monitor.monitor import DeviceProvider, UsbDevice, run_monitor
from usb_analyzer.hid_detector.detector import BadUsbDetector
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.store import WhitelistStore
from usb_analyzer.service import ensure_api_token
from usb_analyzer.storage_scanner.service import StorageScanService

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

_USB_PNP_WQL = (
    "SELECT DeviceID, PNPDeviceID, Name, Manufacturer, PNPClass, Service, HardwareID, Status "
    "FROM Win32_PnPEntity "
    "WHERE Present = TRUE AND ("
    "PNPDeviceID LIKE 'USB%' OR PNPDeviceID LIKE 'USBSTOR%' OR PNPDeviceID LIKE 'HID%' OR PNPDeviceID LIKE 'SCSI%DISK%'"
    ")"
)
_DEVICE_CHANGE_WQL = "SELECT * FROM Win32_DeviceChangeEvent WHERE EventType = 2 OR EventType = 3"
_VID_RE = re.compile(r"VID_([0-9A-F]{4})", re.IGNORECASE)
_PID_RE = re.compile(r"PID_([0-9A-F]{4})", re.IGNORECASE)
_ZERO_GUID = "{00000000-0000-0000-FFFF-FFFFFFFFFFFF}"
# Separator for multi-valued provenance strings. ``|`` never appears in a valid PnP instance ID.
PROVENANCE_ID_SEPARATOR = "|"


# --------------------------------------------------------------------------------------
# Inventory status contract
# --------------------------------------------------------------------------------------


class InventoryStatus(StrEnum):
    """Truthful outcome of one Windows USB inventory enumeration."""

    COMPLETE = "complete"  # enumeration finished and found >= 1 USB device
    NO_DEVICES = "no_devices"  # enumeration finished; genuinely no USB devices present
    PARTIAL = "partial"  # some secondary queries failed; inventory may be incomplete
    API_UNAVAILABLE = "api_unavailable"  # SetupAPI/cfgmgr32 (or WMI) could not be loaded
    ACCESS_DENIED = "access_denied"  # the OS refused the device query (ERROR_ACCESS_DENIED)
    DEVICE_QUERY_FAILED = "device_query_failed"  # the device query failed for another reason
    FALLBACK_USED = "fallback_used"  # SetupAPI failed/partial; the WMI fallback produced the inventory
    FAILED = "failed"  # every available backend failed; no trustworthy inventory


# Statuses whose device map is a complete picture of what is attached (safe to diff for removals).
COMPLETE_INVENTORY_STATUSES = frozenset({
    InventoryStatus.COMPLETE,
    InventoryStatus.NO_DEVICES,
    InventoryStatus.FALLBACK_USED,
})


@dataclass(frozen=True)
class InventoryResult:
    """Devices plus the status/errors of the enumeration that produced them."""

    devices: dict[str, UsbDevice]
    status: InventoryStatus
    source: str = "none"
    errors: tuple[str, ...] = ()
    primary_status: InventoryStatus | None = None  # SetupAPI status when the WMI fallback was needed
    elapsed_ms: float = 0.0

    @property
    def is_complete(self) -> bool:
        """True when ``devices`` is a complete inventory (absence of a device means removal)."""
        return self.status in COMPLETE_INVENTORY_STATUSES

    @property
    def usable(self) -> bool:
        """True when ``devices`` may be returned to callers (complete, or partial with data)."""
        return self.is_complete or (self.status == InventoryStatus.PARTIAL and bool(self.devices))

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "source": self.source,
            "device_count": len(self.devices),
            "errors": list(self.errors),
            "primary_status": self.primary_status.value if self.primary_status else None,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


class InventoryEnumerationError(RuntimeError):
    """Raised by ``list_devices`` when no trustworthy inventory could be produced.

    Subclasses ``RuntimeError`` so existing callers that catch ``RuntimeError`` (API
    inventory helpers) and ``Exception`` (monitor poll loop, which then keeps the previous
    inventory instead of emitting false removal events) keep working.
    """

    def __init__(self, result: InventoryResult) -> None:
        detail = "; ".join(result.errors) or "no further detail"
        super().__init__(f"USB inventory enumeration {result.status.value}: {detail}")
        self.result = result


_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_DATA = 13
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_NO_MORE_ITEMS = 259
_WIN32_ERROR_NAMES = {
    2: "ERROR_FILE_NOT_FOUND",
    5: "ERROR_ACCESS_DENIED",
    6: "ERROR_INVALID_HANDLE",
    8: "ERROR_NOT_ENOUGH_MEMORY",
    13: "ERROR_INVALID_DATA",
    87: "ERROR_INVALID_PARAMETER",
    122: "ERROR_INSUFFICIENT_BUFFER",
    259: "ERROR_NO_MORE_ITEMS",
    1168: "ERROR_NOT_FOUND",
}


def describe_win32_error(code: int) -> str:
    name = _WIN32_ERROR_NAMES.get(int(code))
    return f"{name} ({code})" if name else f"Win32 error {code}"


class SetupApiError(OSError):
    """A SetupAPI/cfgmgr32 call failed; carries the GetLastError code and mapped status."""

    def __init__(self, operation: str, code: int) -> None:
        self.operation = operation
        self.win32_error = int(code)
        super().__init__(f"{operation} failed: {describe_win32_error(self.win32_error)}")

    @property
    def inventory_status(self) -> InventoryStatus:
        if self.win32_error == _ERROR_ACCESS_DENIED:
            return InventoryStatus.ACCESS_DENIED
        return InventoryStatus.DEVICE_QUERY_FAILED


# --------------------------------------------------------------------------------------
# Native SetupAPI / cfgmgr32 / kernel32 layer
# --------------------------------------------------------------------------------------


@dataclass
class _SetupApiEntity:
    """Lightweight PnP entity duck-typed cleanly to WMI Win32_PnPEntity records."""

    DeviceID: str
    PNPDeviceID: str
    Name: str | None = None
    Manufacturer: str | None = None
    PNPClass: str | None = None
    Service: str | None = None
    HardwareID: tuple[str, ...] = ()
    Status: str = "OK"
    ParentDeviceID: str | None = None
    LocationInfo: str | None = None
    ContainerId: str | None = None
    RootUsbAncestorID: str | None = None


@dataclass(frozen=True)
class _ClassEnumeration:
    """Result of enumerating one PnP enumerator (USB, USBSTOR, SCSI, HID)."""

    enumerator: str
    entities: tuple[_SetupApiEntity, ...] = ()
    errors: tuple[str, ...] = ()
    aborted: bool = False  # enumeration stopped early for a reason other than ERROR_NO_MORE_ITEMS


class SetupApiBackend(Protocol):
    """Low-level enumeration layer (native ctypes implementation, or a fake in unit tests)."""

    def enumerate_class(self, enumerator: str) -> _ClassEnumeration:
        """Enumerate present devices of one enumerator. Raises SetupApiError if the class cannot be opened."""

    def volume_paths(self, disk_ids: set[str]) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...]]:
        """Map casefolded disk PnP IDs to mount paths. Returns (paths, errors)."""


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("ClassGuid", _GUID),
        ("DevInst", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),  # ULONG_PTR
    ]


class _SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", _GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),  # ULONG_PTR
    ]


class _STORAGE_DEVICE_NUMBER(ctypes.Structure):
    _fields_ = [
        ("DeviceType", wintypes.DWORD),
        ("DeviceNumber", wintypes.DWORD),
        ("PartitionNumber", wintypes.DWORD),
    ]


_DIGCF_PRESENT = 0x00000002
_DIGCF_ALLCLASSES = 0x00000004
_DIGCF_DEVICEINTERFACE = 0x00000010
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080
_CR_SUCCESS = 0
_DN_HAS_PROBLEM = 0x00000400
_CM_PROB_DISABLED = 22
_DEVICE_ID_BUFFER_CHARS = 512  # MAX_DEVICE_ID_LEN is 200
_MAX_REG_PROPERTY_BYTES = 64 * 1024
_MAX_DEVICES_PER_CLASS = 4096
_MAX_ANCESTOR_HOPS = 8
_SPDRP_DEVICEDESC = 0x00
_SPDRP_HARDWAREID = 0x01
_SPDRP_SERVICE = 0x04
_SPDRP_CLASS = 0x07
_SPDRP_MFG = 0x0B
_SPDRP_FRIENDLYNAME = 0x0C
_SPDRP_LOCATION_INFORMATION = 0x0D
_SETUPAPI_ENUMERATORS = ("USB", "USBSTOR", "SCSI", "HID")
# Losing the USB enumerator would drop every parent device and fabricate removals: fatal.
_CRITICAL_ENUMERATORS = frozenset({"USB"})


def _is_invalid_handle(handle: Any) -> bool:
    return handle is None or handle in (0, -1) or handle == _INVALID_HANDLE_VALUE


def _is_usb_device_node(device_id: str | None) -> bool:
    """True for a physical USB device node (not a root hub, not a composite MI_xx interface)."""
    if not device_id:
        return False
    upper = device_id.upper()
    return upper.startswith("USB\\") and "ROOT_HUB" not in upper and "&MI_" not in upper


def _guid_disk() -> _GUID:
    return _GUID(0x53F56307, 0xB6BF, 0x11D0, (ctypes.c_ubyte * 8)(0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0x9E, 0xFB))


@dataclass
class _NativeApi:
    setupapi: Any
    cfgmgr32: Any
    kernel32: Any
    get_last_error: Callable[[], int] = get_last_win32_error


_NATIVE_API_LOCK = Lock()
_NATIVE_API_CACHE: _NativeApi | None = None


def _configure_native_signatures(setupapi: Any, cfgmgr32: Any, kernel32: Any) -> None:
    """Declare exact x64-safe ctypes signatures (BOOL is a 4-byte int, handles are pointers)."""
    p_devinfo = ctypes.POINTER(_SP_DEVINFO_DATA)
    p_iface = ctypes.POINTER(_SP_DEVICE_INTERFACE_DATA)
    p_dword = ctypes.POINTER(wintypes.DWORD)

    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiEnumDeviceInfo.argtypes = [ctypes.c_void_p, wintypes.DWORD, p_devinfo]
    setupapi.SetupDiEnumDeviceInfo.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [ctypes.c_void_p, p_devinfo, wintypes.LPWSTR, wintypes.DWORD, p_dword]
    setupapi.SetupDiGetDeviceInstanceIdW.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [
        ctypes.c_void_p,
        p_devinfo,
        wintypes.DWORD,
        p_dword,
        ctypes.c_void_p,
        wintypes.DWORD,
        p_dword,
    ]
    setupapi.SetupDiGetDeviceRegistryPropertyW.restype = wintypes.BOOL
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_GUID),
        wintypes.DWORD,
        p_iface,
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p,
        p_iface,
        ctypes.c_void_p,
        wintypes.DWORD,
        p_dword,
        p_devinfo,
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL

    cfgmgr32.CM_Get_Parent.argtypes = [p_dword, wintypes.DWORD, wintypes.ULONG]
    cfgmgr32.CM_Get_Parent.restype = wintypes.DWORD
    cfgmgr32.CM_Get_Device_IDW.argtypes = [wintypes.DWORD, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
    cfgmgr32.CM_Get_Device_IDW.restype = wintypes.DWORD
    cfgmgr32.CM_Get_DevNode_Status.argtypes = [
        ctypes.POINTER(wintypes.ULONG),
        ctypes.POINTER(wintypes.ULONG),
        wintypes.DWORD,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_DevNode_Status.restype = wintypes.DWORD

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        p_dword,
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
    kernel32.FindFirstVolumeW.restype = wintypes.HANDLE
    kernel32.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
    kernel32.FindNextVolumeW.restype = wintypes.BOOL
    kernel32.FindVolumeClose.argtypes = [wintypes.HANDLE]
    kernel32.FindVolumeClose.restype = wintypes.BOOL
    kernel32.GetVolumePathNamesForVolumeNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, p_dword]
    kernel32.GetVolumePathNamesForVolumeNameW.restype = wintypes.BOOL


def _load_native_api() -> _NativeApi:
    """Load and configure SetupAPI/cfgmgr32/kernel32 once per process (raises OSError/AttributeError)."""
    global _NATIVE_API_CACHE
    if os.name != "nt":
        raise OSError("SetupAPI is only available on Windows")
    with _NATIVE_API_LOCK:
        if _NATIVE_API_CACHE is None:
            setupapi = load_windll("setupapi")
            cfgmgr32 = load_windll("cfgmgr32")
            kernel32 = load_windll("kernel32")
            _configure_native_signatures(setupapi, cfgmgr32, kernel32)
            _NATIVE_API_CACHE = _NativeApi(setupapi=setupapi, cfgmgr32=cfgmgr32, kernel32=kernel32)
        return _NATIVE_API_CACHE


def _read_setupapi_reg_prop(
    setupapi: Any,
    hdevinfo: Any,
    devinfo: Any,
    prop_code: int,
) -> str | tuple[str, ...] | None:
    """Read a REG_SZ / REG_MULTI_SZ device registry property; None when absent or unreadable."""
    reg_type = wintypes.DWORD()
    req_size = wintypes.DWORD()
    # First call sizes the buffer; it fails with ERROR_INSUFFICIENT_BUFFER (or ERROR_INVALID_DATA if absent).
    setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo),
        prop_code,
        ctypes.byref(reg_type),
        None,
        0,
        ctypes.byref(req_size),
    )
    size = int(req_size.value)
    if size <= 0 or size > _MAX_REG_PROPERTY_BYTES:
        return None
    buf = (ctypes.c_ubyte * size)()
    if not setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo),
        prop_code,
        ctypes.byref(reg_type),
        buf,
        size,
        ctypes.byref(req_size),
    ):
        return None
    raw = bytes(buf)
    if reg_type.value == 7:  # REG_MULTI_SZ
        return tuple(s for s in raw.decode("utf-16-le", errors="ignore").split("\x00") if s)
    if reg_type.value in (1, 2):  # REG_SZ / REG_EXPAND_SZ
        return raw.decode("utf-16-le", errors="ignore").rstrip("\x00")
    return None


class _NativeSetupApiBackend:
    """ctypes implementation of :class:`SetupApiBackend` (read-only queries only)."""

    def __init__(self, api: _NativeApi) -> None:
        self._api = api

    # -- cfgmgr32 helpers -------------------------------------------------------------
    def _get_parent(self, devinst: int) -> tuple[str | None, int | None]:
        cfgmgr32 = self._api.cfgmgr32
        parent_inst = wintypes.DWORD()
        if cfgmgr32.CM_Get_Parent(ctypes.byref(parent_inst), devinst, 0) != _CR_SUCCESS:
            return None, None
        pbuf = ctypes.create_unicode_buffer(_DEVICE_ID_BUFFER_CHARS)
        if cfgmgr32.CM_Get_Device_IDW(parent_inst.value, pbuf, _DEVICE_ID_BUFFER_CHARS, 0) != _CR_SUCCESS:
            return None, None
        return pbuf.value or None, int(parent_inst.value)

    def _find_usb_ancestor(self, direct_parent: str | None, parent_inst: int | None) -> str | None:
        cur_id, cur_inst = direct_parent, parent_inst
        for _ in range(_MAX_ANCESTOR_HOPS):
            if not cur_id or cur_inst is None:
                return None
            if _is_usb_device_node(cur_id):
                return cur_id
            cur_id, cur_inst = self._get_parent(cur_inst)
        return None

    def _devnode_status(self, devinst: int) -> str:
        status = wintypes.ULONG()
        problem = wintypes.ULONG()
        cr = self._api.cfgmgr32.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem), devinst, 0)
        if cr != _CR_SUCCESS:
            return "Unknown"
        if status.value & _DN_HAS_PROBLEM:
            if problem.value == _CM_PROB_DISABLED:
                return "Disabled"
            return f"Error (Code {problem.value})"
        return "OK"

    # -- SetupAPI enumeration -----------------------------------------------------------
    def enumerate_class(self, enumerator: str) -> _ClassEnumeration:
        api = self._api
        setupapi = api.setupapi
        hdev = setupapi.SetupDiGetClassDevsW(None, enumerator, None, _DIGCF_PRESENT | _DIGCF_ALLCLASSES)
        if _is_invalid_handle(hdev):
            raise SetupApiError(f"SetupDiGetClassDevsW({enumerator})", api.get_last_error())

        entities: list[_SetupApiEntity] = []
        errors: list[str] = []
        aborted = False
        try:
            devinfo = _SP_DEVINFO_DATA()
            devinfo.cbSize = ctypes.sizeof(_SP_DEVINFO_DATA)
            id_buf = ctypes.create_unicode_buffer(_DEVICE_ID_BUFFER_CHARS)
            idx = 0
            while True:
                if idx >= _MAX_DEVICES_PER_CLASS:
                    errors.append(f"{enumerator}: stopped after {_MAX_DEVICES_PER_CLASS} devices")
                    aborted = True
                    break
                if not setupapi.SetupDiEnumDeviceInfo(hdev, idx, ctypes.byref(devinfo)):
                    code = int(api.get_last_error())
                    if code not in (0, _ERROR_NO_MORE_ITEMS):
                        errors.append(
                            f"SetupDiEnumDeviceInfo({enumerator}, index {idx}) failed: {describe_win32_error(code)}"
                        )
                        aborted = True
                    break
                idx += 1
                req = wintypes.DWORD()
                if not setupapi.SetupDiGetDeviceInstanceIdW(
                    hdev, ctypes.byref(devinfo), id_buf, _DEVICE_ID_BUFFER_CHARS, ctypes.byref(req)
                ):
                    errors.append(
                        f"SetupDiGetDeviceInstanceIdW({enumerator}, index {idx - 1}) failed: "
                        f"{describe_win32_error(int(api.get_last_error()))}"
                    )
                    continue
                inst_id = id_buf.value
                if not inst_id or "ROOT_HUB" in inst_id.upper():
                    continue

                devinst = int(devinfo.DevInst)
                direct_parent, parent_inst = self._get_parent(devinst)
                # USB device nodes only need their direct parent; children resolve their USB ancestor.
                usb_ancestor = None if enumerator == "USB" else self._find_usb_ancestor(direct_parent, parent_inst)
                # Drop non-USB SCSI/HID nodes before the (comparatively costly) registry property reads.
                if not _filter_setupapi_entity(
                    enumerator, _SetupApiEntity(DeviceID=inst_id, PNPDeviceID=inst_id, RootUsbAncestorID=usb_ancestor)
                ):
                    continue

                friendly = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_FRIENDLYNAME)
                desc = None if friendly else _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_DEVICEDESC)
                mfg = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_MFG)
                cls_name = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_CLASS)
                svc = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_SERVICE)
                hw = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_HARDWAREID)
                loc = _read_setupapi_reg_prop(setupapi, hdev, devinfo, _SPDRP_LOCATION_INFORMATION)

                name = friendly or desc
                hw_tuple = hw if isinstance(hw, tuple) else ((hw,) if isinstance(hw, str) else ())
                entities.append(
                    _SetupApiEntity(
                        DeviceID=inst_id,
                        PNPDeviceID=inst_id,
                        Name=name if isinstance(name, str) and name else None,
                        Manufacturer=mfg if isinstance(mfg, str) else None,
                        PNPClass=cls_name if isinstance(cls_name, str) else None,
                        Service=svc if isinstance(svc, str) else None,
                        HardwareID=hw_tuple,
                        Status=self._devnode_status(devinst),
                        ParentDeviceID=direct_parent,
                        LocationInfo=loc if isinstance(loc, str) else None,
                        RootUsbAncestorID=usb_ancestor,
                    )
                )
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hdev)
        return _ClassEnumeration(enumerator, tuple(entities), tuple(errors), aborted)

    # -- Volume association -------------------------------------------------------------
    def _storage_device_number(self, handle: Any) -> tuple[int, int] | None:
        kernel32 = self._api.kernel32
        sdn = _STORAGE_DEVICE_NUMBER()
        returned = wintypes.DWORD()
        if not kernel32.DeviceIoControl(
            handle,
            _IOCTL_STORAGE_GET_DEVICE_NUMBER,
            None,
            0,
            ctypes.byref(sdn),
            ctypes.sizeof(sdn),
            ctypes.byref(returned),
            None,
        ):
            return None
        return int(sdn.DeviceType), int(sdn.DeviceNumber)

    def _open_for_query(self, path: str) -> Any:
        # Zero desired access: device-number IOCTLs need no read rights; share read|write.
        handle = self._api.kernel32.CreateFileW(path, 0, 3, None, 3, 0, None)
        return None if _is_invalid_handle(handle) else handle

    def volume_paths(self, disk_ids: set[str]) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...]]:
        """Map USBSTOR / UASP disk PnP IDs to mount points via disk device numbers.

        Each physical disk has a unique (DeviceType, DeviceNumber), so two identical
        drives (same VID/PID, same or missing serial) never share volumes.
        """
        if not disk_ids:
            return {}, ()
        api = self._api
        setupapi, kernel32 = api.setupapi, api.kernel32
        errors: list[str] = []
        guid_disk = _guid_disk()

        disk_key_to_pnp_cf: dict[tuple[int, int], str] = {}
        hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid_disk), None, None, _DIGCF_PRESENT | _DIGCF_DEVICEINTERFACE)
        if _is_invalid_handle(hdev):
            code = int(api.get_last_error())
            return {}, (f"SetupDiGetClassDevsW(GUID_DEVINTERFACE_DISK) failed: {describe_win32_error(code)}",)
        try:
            iface_data = _SP_DEVICE_INTERFACE_DATA()
            iface_data.cbSize = ctypes.sizeof(_SP_DEVICE_INTERFACE_DATA)
            cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            id_buf = ctypes.create_unicode_buffer(_DEVICE_ID_BUFFER_CHARS)
            idx = 0
            while idx < _MAX_DEVICES_PER_CLASS and setupapi.SetupDiEnumDeviceInterfaces(
                hdev, None, ctypes.byref(guid_disk), idx, ctypes.byref(iface_data)
            ):
                idx += 1
                req = wintypes.DWORD()
                setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(iface_data), None, 0, ctypes.byref(req), None)
                if req.value <= 4 or req.value > _MAX_REG_PROPERTY_BYTES:
                    continue
                detail_buf = (ctypes.c_ubyte * req.value)()
                ctypes.cast(detail_buf, ctypes.POINTER(ctypes.c_uint32))[0] = cb_detail
                devinfo = _SP_DEVINFO_DATA()
                devinfo.cbSize = ctypes.sizeof(_SP_DEVINFO_DATA)
                if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hdev, ctypes.byref(iface_data), detail_buf, req.value, ctypes.byref(req), ctypes.byref(devinfo)
                ):
                    continue
                id_req = wintypes.DWORD()
                if not setupapi.SetupDiGetDeviceInstanceIdW(
                    hdev, ctypes.byref(devinfo), id_buf, _DEVICE_ID_BUFFER_CHARS, ctypes.byref(id_req)
                ):
                    continue
                pnp_cf = id_buf.value.casefold()
                if pnp_cf not in disk_ids:
                    continue
                dev_path = bytes(detail_buf)[4:].decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
                handle = self._open_for_query(dev_path)
                if handle is None:
                    errors.append(f"Could not open disk interface for {id_buf.value}")
                    continue
                try:
                    key = self._storage_device_number(handle)
                finally:
                    kernel32.CloseHandle(handle)
                if key is not None:
                    disk_key_to_pnp_cf[key] = pnp_cf
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hdev)

        if not disk_key_to_pnp_cf:
            return {}, tuple(errors)

        paths_by_device: dict[str, set[str]] = {}
        vol_buf = ctypes.create_unicode_buffer(1024)
        hfind = kernel32.FindFirstVolumeW(vol_buf, 1024)
        if _is_invalid_handle(hfind):
            code = int(api.get_last_error())
            errors.append(f"FindFirstVolumeW failed: {describe_win32_error(code)}")
            return {}, tuple(errors)
        try:
            while True:
                vol_guid = vol_buf.value
                # Open the volume without the trailing backslash for IOCTL_STORAGE_GET_DEVICE_NUMBER.
                handle = self._open_for_query(vol_guid.rstrip("\\"))
                if handle is not None:
                    try:
                        key = self._storage_device_number(handle)
                    finally:
                        kernel32.CloseHandle(handle)
                    matched_pnp = disk_key_to_pnp_cf.get(key) if key is not None else None
                    if matched_pnp:
                        for mount in self._volume_mount_points(vol_guid):
                            paths_by_device.setdefault(matched_pnp, set()).add(mount)
                if not kernel32.FindNextVolumeW(hfind, vol_buf, 1024):
                    break
        finally:
            kernel32.FindVolumeClose(hfind)

        return {dev_id: tuple(sorted(mounts)) for dev_id, mounts in paths_by_device.items()}, tuple(errors)

    def _volume_mount_points(self, vol_guid: str) -> list[str]:
        kernel32 = self._api.kernel32
        needed = wintypes.DWORD(0)
        kernel32.GetVolumePathNamesForVolumeNameW(vol_guid, None, 0, ctypes.byref(needed))
        if needed.value <= 1 or needed.value > 32768:
            return []
        pbuf = ctypes.create_unicode_buffer(needed.value)
        if not kernel32.GetVolumePathNamesForVolumeNameW(vol_guid, pbuf, needed.value, ctypes.byref(needed)):
            return []
        raw_mounts = ctypes.wstring_at(pbuf, needed.value)
        return [mp.strip() for mp in raw_mounts.split("\x00") if mp.strip()]


def _default_setupapi_backend() -> SetupApiBackend:
    return _NativeSetupApiBackend(_load_native_api())


def _filter_setupapi_entity(enumerator: str, entity: _SetupApiEntity) -> bool:
    """Keep USB-attached nodes only: drop root hubs, non-USB SCSI disks and non-USB HID nodes."""
    upper_id = entity.PNPDeviceID.upper()
    if "ROOT_HUB" in upper_id:
        return False
    if enumerator == "SCSI":
        return upper_id.startswith("SCSI\\DISK") and bool(entity.RootUsbAncestorID)
    if enumerator == "HID":
        return "VID_" in upper_id or bool(entity.RootUsbAncestorID)
    return True


def collect_inventory_setupapi(backend: SetupApiBackend | None = None) -> InventoryResult:
    """Enumerate USB, USBSTOR, USB-HID and UASP SCSI devices via SetupAPI with a truthful status.

    Never raises for enumeration problems: the returned :class:`InventoryResult` says whether
    the inventory is complete, empty, partial, or failed (and why).
    """
    started = time.perf_counter()

    def _done(devices: dict[str, UsbDevice], status: InventoryStatus, errors: Iterable[str]) -> InventoryResult:
        return InventoryResult(
            devices=devices,
            status=status,
            source="windows_setupapi",
            errors=tuple(errors),
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
        )

    if backend is None:
        try:
            backend = _default_setupapi_backend()
        except (OSError, AttributeError) as exc:
            return _done({}, InventoryStatus.API_UNAVAILABLE, (f"SetupAPI unavailable: {exc}",))

    entities: list[_SetupApiEntity] = []
    seen_cf: set[str] = set()
    errors: list[str] = []
    partial = False

    for enumerator in _SETUPAPI_ENUMERATORS:
        critical = enumerator in _CRITICAL_ENUMERATORS
        try:
            cls_result = backend.enumerate_class(enumerator)
        except SetupApiError as exc:
            errors.append(str(exc))
            if critical:
                return _done({}, exc.inventory_status, errors)
            partial = True
            continue
        except (OSError, AttributeError, ValueError, ctypes.ArgumentError) as exc:
            errors.append(f"{enumerator} enumeration failed: {exc}")
            if critical:
                return _done({}, InventoryStatus.DEVICE_QUERY_FAILED, errors)
            partial = True
            continue

        if cls_result.errors:
            errors.extend(cls_result.errors)
            if critical and cls_result.aborted:
                return _done({}, InventoryStatus.DEVICE_QUERY_FAILED, errors)
            partial = True

        for entity in cls_result.entities:
            inst_cf = entity.PNPDeviceID.casefold()
            if inst_cf in seen_cf or not _filter_setupapi_entity(enumerator, entity):
                continue
            seen_cf.add(inst_cf)
            entities.append(entity)

    disk_targets = {
        e.PNPDeviceID.casefold() for e in entities if e.PNPDeviceID.upper().startswith(("USBSTOR\\", "SCSI\\DISK"))
    }
    volume_paths: dict[str, tuple[str, ...]] = {}
    if disk_targets:
        try:
            volume_paths, vol_errors = backend.volume_paths(disk_targets)
        except (OSError, AttributeError, ValueError, ctypes.ArgumentError) as exc:
            volume_paths, vol_errors = {}, (f"Volume association failed: {exc}",)
        if vol_errors:
            errors.extend(vol_errors)
            partial = True

    devices = _consolidate_usb_entities(entities, volume_paths, inventory_source="windows_setupapi")
    status = InventoryStatus.COMPLETE if devices else InventoryStatus.NO_DEVICES
    if partial:
        status = InventoryStatus.PARTIAL
    return _done(devices, status, errors)


def _collect_devices_setupapi() -> dict[str, UsbDevice]:
    """Backward-compatible SetupAPI enumeration returning only devices.

    Raises :class:`InventoryEnumerationError` instead of silently returning an empty or
    truncated inventory when the enumeration did not succeed.
    """
    result = collect_inventory_setupapi()
    if not result.usable:
        raise InventoryEnumerationError(result)
    return dict(result.devices)


def extract_parent_key(device_id: str) -> tuple[str, str, str]:
    """Build a collision-free composite key (vid, pid, serial_or_instance) for a USB PnP device."""
    vid_match = _VID_RE.search(device_id)
    pid_match = _PID_RE.search(device_id)
    vid = vid_match.group(1).upper() if vid_match else ""
    pid = pid_match.group(1).upper() if pid_match else ""
    parts = device_id.strip().split("\\")
    instance = parts[2].strip().casefold() if len(parts) >= 3 and parts[2].strip() else device_id.strip().casefold()
    return (vid, pid, instance)


def _execute_in_com_sta(fn: Callable[[], _T]) -> _T:
    """Execute a callable inside a COM-initialized scope and release COM proxies before CoUninitialize."""
    import pythoncom

    initialized = False
    try:
        pythoncom.CoInitialize()
        initialized = True
    except (OSError, RuntimeError, Exception) as exc:  # noqa: BLE001 - pythoncom.com_error inherits Exception directly
        # RPC_E_CHANGED_MODE means thread already entered another apartment; never CoUninitialize it.
        logger.debug("pythoncom.CoInitialize skipped: %s", exc)

    try:
        return fn()
    finally:
        gc.collect()
        gc.collect()
        if initialized:
            try:
                pythoncom.CoUninitialize()
            except Exception as exc:  # noqa: BLE001 - pythoncom.com_error inherits Exception directly
                logger.debug("pythoncom.CoUninitialize failed: %s", exc)


def _collect_devices_from_connection(connection: Any) -> dict[str, UsbDevice]:
    """Query Win32_PnPEntity and Win32_DiskDrive from an active WMI connection into UsbDevice objects."""
    entities = list(connection.query(_USB_PNP_WQL))
    usb_query_ids: set[str] = set()
    for entity in entities:
        dev_id = _string_value(entity, "PNPDeviceID") or _string_value(entity, "DeviceID")
        if (
            dev_id
            and dev_id.upper().startswith(("USB\\", "USBSTOR\\", "SCSI\\DISK"))
            and "ROOT_HUB" not in dev_id.upper()
        ):
            usb_query_ids.add(dev_id.casefold())

    volume_paths_by_device = _usb_volume_paths_by_device(connection, usb_query_ids)
    return _consolidate_usb_entities(entities, volume_paths_by_device, inventory_source="windows_wmi")


def _join_ids(ids: Iterable[str]) -> str:
    return PROVENANCE_ID_SEPARATOR.join(sorted(set(ids), key=str.casefold))


def _consolidate_usb_entities(
    entities: Any,
    volume_paths_by_device: dict[str, tuple[str, ...]],
    *,
    inventory_source: str = "windows_wmi",
) -> dict[str, UsbDevice]:
    """Consolidate composite USB, HID, USBSTOR, and UASP SCSI PnP entities into canonical UsbDevices.

    Identity rules:
      * one ``UsbDevice`` per physical USB device node (``USB\\VID_xxxx&PID_xxxx\\<instance>``);
        composite ``MI_xx`` interfaces and HID collections are folded into it and listed in
        ``provenance["child_device_ids"]``;
      * storage functions (``USBSTOR\\...`` LUNs and UASP ``SCSI\\DISK...``) stay separate
        entries because they carry the volume paths, but record the physical parent in
        ``provenance["canonical_usb_id"]``;
      * parents are matched by explicit PnP parent links first; VID/PID-only matching is used
        solely when exactly one candidate exists, so identical twins never cross-link.
    """
    props_by_id: dict[str, dict[str, str | None]] = {}
    usb_entities: list[tuple[Any, str]] = []
    scsi_entities: list[tuple[Any, str]] = []
    hid_entities: list[tuple[Any, str]] = []

    for entity in entities:
        device_id = _string_value(entity, "PNPDeviceID") or _string_value(entity, "DeviceID")
        if not device_id:
            continue
        upper_id = device_id.upper()
        props_by_id[device_id.casefold()] = _extract_pnp_properties(entity)

        if upper_id.startswith(("USB\\", "USBSTOR\\")):
            if "ROOT_HUB" in upper_id:
                continue
            usb_entities.append((entity, device_id))
        elif upper_id.startswith("SCSI\\DISK"):
            scsi_entities.append((entity, device_id))
        elif upper_id.startswith("HID\\"):
            hid_entities.append((entity, device_id))

    parents: dict[tuple[str, str, str], tuple[Any, str]] = {}
    parents_by_device_id: dict[str, tuple[str, str, str]] = {}
    parents_by_vid_pid: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    children: list[tuple[Any, str, str, str]] = []
    standalone: list[tuple[Any, str]] = []

    for entity, device_id in usb_entities:
        vid_match = _VID_RE.search(device_id)
        pid_match = _PID_RE.search(device_id)
        if vid_match and pid_match and not device_id.upper().startswith("USBSTOR\\"):
            vid = vid_match.group(1).upper()
            pid = pid_match.group(1).upper()
            if "&MI_" in device_id.upper():
                children.append((entity, device_id, vid, pid))
            else:
                p_key = extract_parent_key(device_id)
                parents[p_key] = (entity, device_id)
                parents_by_device_id[device_id.casefold()] = p_key
                parents_by_vid_pid.setdefault((vid, pid), []).append(p_key)
        else:
            standalone.append((entity, device_id))

    # Build child -> parent associations using DEVPKEY_Device_Parent first, then serial/container/unique fallback
    children_by_parent_key: dict[tuple[str, str, str], list[tuple[Any, str]]] = {}
    child_id_to_parent_id: dict[str, str] = {}
    unmatched_children: list[tuple[Any, str]] = []

    for c_entity, c_dev_id, vid, pid in children:
        c_props = props_by_id.get(c_dev_id.casefold(), {})
        c_parent_prop = c_props.get("parent_device_id")
        matched_key: tuple[str, str, str] | None = None

        # 1. Exact DEVPKEY_Device_Parent match
        if c_parent_prop and c_parent_prop.casefold() in parents_by_device_id:
            matched_key = parents_by_device_id[c_parent_prop.casefold()]
        elif not c_parent_prop or _is_usb_device_node(c_parent_prop):
            # Only guess when the parent link is unknown (or points at a USB node we did not see).
            candidates = parents_by_vid_pid.get((vid, pid), [])
            c_key = extract_parent_key(c_dev_id)
            # 2. Matching instance/serial segment
            for cand in candidates:
                if cand[2] == c_key[2]:
                    matched_key = cand
                    break
            # 3. Matching non-zero ContainerId
            if matched_key is None:
                c_container = c_props.get("container_id")
                if c_container and c_container.upper() != _ZERO_GUID:
                    for cand in candidates:
                        _, p_dev_id = parents[cand]
                        p_container = props_by_id.get(p_dev_id.casefold(), {}).get("container_id")
                        if p_container and p_container.casefold() == c_container.casefold():
                            matched_key = cand
                            break
            # 4. Unique (vid, pid) fallback (never used for identical twins)
            if matched_key is None and len(candidates) == 1:
                matched_key = candidates[0]

        if matched_key is not None:
            children_by_parent_key.setdefault(matched_key, []).append((c_entity, c_dev_id))
            _, resolved_parent_id = parents[matched_key]
            child_id_to_parent_id[c_dev_id.casefold()] = resolved_parent_id
        else:
            unmatched_children.append((c_entity, c_dev_id))

    def _resolve_usb_parent(start_parent: str | None, explicit_ancestor: str | None) -> str | None:
        """Walk PnP parent links to the physical USB device node (composite parent for MI_xx)."""
        cur_parent = start_parent
        for _ in range(_MAX_ANCESTOR_HOPS):
            if not cur_parent:
                break
            cur_cf = cur_parent.casefold()
            if cur_cf in parents_by_device_id:
                return parents[parents_by_device_id[cur_cf]][1]
            if cur_cf in child_id_to_parent_id:
                return child_id_to_parent_id[cur_cf]
            if _is_usb_device_node(cur_parent):
                return cur_parent
            cur_parent = props_by_id.get(cur_cf, {}).get("parent_device_id")
        if explicit_ancestor:
            anc_cf = explicit_ancestor.casefold()
            if anc_cf in child_id_to_parent_id:
                return child_id_to_parent_id[anc_cf]
            if _is_usb_device_node(explicit_ancestor):
                return explicit_ancestor
        return None

    # Map HID metadata accurately per physical parent instance
    hid_info_by_parent_id: dict[str, dict[str, set[str]]] = {}
    hid_info_by_vid_pid: dict[tuple[str, str], dict[str, set[str]]] = {}
    child_ids_by_parent_id: dict[str, set[str]] = {}

    for _, c_dev_id, _, _ in children:
        parent_id = child_id_to_parent_id.get(c_dev_id.casefold())
        if parent_id:
            child_ids_by_parent_id.setdefault(parent_id.casefold(), set()).add(c_dev_id)

    for h_entity, h_dev_id in hid_entities:
        h_name = _string_value(h_entity, "Name")
        h_class = _string_value(h_entity, "PNPClass")
        h_props = props_by_id.get(h_dev_id.casefold(), {})
        root_usb_id = _resolve_usb_parent(h_props.get("parent_device_id"), getattr(h_entity, "RootUsbAncestorID", None))
        if root_usb_id and root_usb_id.casefold() not in parents_by_device_id:
            root_usb_id = None

        if root_usb_id:
            entry = hid_info_by_parent_id.setdefault(root_usb_id.casefold(), {"names": set(), "classes": set()})
            if h_name:
                entry["names"].add(h_name)
            if h_class:
                entry["classes"].add(h_class)
            child_ids_by_parent_id.setdefault(root_usb_id.casefold(), set()).add(h_dev_id)
        else:
            vm = _VID_RE.search(h_dev_id)
            pm = _PID_RE.search(h_dev_id)
            if vm and pm:
                vp = (vm.group(1).upper(), pm.group(1).upper())
                # Only attach by bare (vid, pid) when unambiguous (exactly 1 parent with that VID/PID)
                if len(parents_by_vid_pid.get(vp, ())) == 1:
                    entry = hid_info_by_vid_pid.setdefault(vp, {"names": set(), "classes": set()})
                    if h_name:
                        entry["names"].add(h_name)
                    if h_class:
                        entry["classes"].add(h_class)

    devices: dict[str, UsbDevice] = {}
    parent_hw_by_device_id: dict[str, set[str]] = {}
    parents_by_serial: dict[str, set[str]] = {}

    # 1. Consolidate composite devices under their distinct physical parent
    for p_key, (entity, device_id) in parents.items():
        p_props = props_by_id.get(device_id.casefold(), {})
        extra_info: dict[str, set[str]] = {"names": set(), "classes": set()}
        for src in (
            hid_info_by_parent_id.get(device_id.casefold()),
            hid_info_by_vid_pid.get((p_key[0], p_key[1])),
        ):
            if src:
                extra_info["names"].update(src["names"])
                extra_info["classes"].update(src["classes"])

        sub_children = children_by_parent_key.get(p_key, [])
        vol_set = set(volume_paths_by_device.get(device_id.casefold(), ()))
        hw_ids = set(_string_sequence(entity, "HardwareID"))

        for c_entity, c_dev_id in sub_children:
            vol_set.update(volume_paths_by_device.get(c_dev_id.casefold(), ()))
            hw_ids.update(_string_sequence(c_entity, "HardwareID"))
            c_name = _string_value(c_entity, "Name")
            if c_name:
                extra_info["names"].add(c_name)
            c_class = _string_value(c_entity, "PNPClass")
            if c_class:
                extra_info["classes"].add(c_class)

        parent_hw_by_device_id[device_id.casefold()] = set(hw_ids)
        parent_serial = extract_serial_number(device_id)
        if parent_serial and not is_synthesized_serial(parent_serial):
            parents_by_serial.setdefault(parent_serial.casefold(), set()).add(device_id)

        raw_name = _string_value(entity, "Name")
        raw_class = _string_value(entity, "PNPClass")
        raw_service = _string_value(entity, "Service")
        raw_mfg = _string_value(entity, "Manufacturer")
        sorted_hw = tuple(sorted(hw_ids))

        category = infer_device_category(
            device_id=device_id,
            name=raw_name,
            pnp_class=raw_class,
            service=raw_service,
            hardware_ids=sorted_hw,
            sub_names=extra_info["names"],
            sub_classes=extra_info["classes"],
        )
        friendly = infer_friendly_name(
            device_id=device_id,
            name=raw_name,
            manufacturer=raw_mfg,
            device_category=category,
            sub_names=extra_info["names"],
        )
        fp = extract_fingerprint(
            device_id=device_id,
            hardware_ids=sorted_hw,
            pnp_class=raw_class,
            service=raw_service,
            name=friendly,
            manufacturer=raw_mfg,
            sub_names=extra_info["names"],
            sub_classes=extra_info["classes"],
        )

        provenance = dict(fp.provenance)
        provenance["inventory_source"] = inventory_source
        provenance["node_role"] = "usb_device"
        child_ids = child_ids_by_parent_id.get(device_id.casefold())
        if child_ids:
            provenance["child_device_ids"] = _join_ids(child_ids)
        if p_props.get("location_info"):
            provenance["port_location"] = str(p_props["location_info"])

        devices[device_id] = UsbDevice(
            device_id=device_id,
            name=friendly,
            manufacturer=raw_mfg,
            pnp_class=raw_class or category,
            service=raw_service,
            hardware_ids=sorted_hw,
            status=_string_value(entity, "Status"),
            volume_paths=tuple(sorted(vol_set)),
            serial_number=fp.serial_number,
            device_type=category,
            parent_device_id=p_props.get("parent_device_id"),
            port_location=p_props.get("location_info"),
            serial_is_synthesized=fp.serial_is_synthesized,
            confidence=fp.confidence,
            provenance=provenance,
        )

    # 2. Unmatched child interfaces (parent not enumerated, or ambiguous between identical twins)
    for entity, device_id in unmatched_children:
        c_props = props_by_id.get(device_id.casefold(), {})
        vol = volume_paths_by_device.get(device_id.casefold(), ())
        hw_seq = _string_sequence(entity, "HardwareID")
        raw_name = _string_value(entity, "Name")
        raw_class = _string_value(entity, "PNPClass")
        raw_service = _string_value(entity, "Service")
        raw_mfg = _string_value(entity, "Manufacturer")

        category = infer_device_category(
            device_id=device_id,
            name=raw_name,
            pnp_class=raw_class,
            service=raw_service,
            hardware_ids=hw_seq,
        )
        friendly = infer_friendly_name(
            device_id=device_id,
            name=raw_name,
            manufacturer=raw_mfg,
            device_category=category,
        )
        fp = extract_fingerprint(
            device_id=device_id,
            hardware_ids=hw_seq,
            pnp_class=raw_class,
            service=raw_service,
            name=friendly,
            manufacturer=raw_mfg,
        )
        provenance = dict(fp.provenance)
        provenance["inventory_source"] = inventory_source
        provenance["node_role"] = "usb_interface"
        provenance["parent_resolution"] = "unresolved"
        devices[device_id] = UsbDevice(
            device_id=device_id,
            name=friendly,
            manufacturer=raw_mfg,
            pnp_class=raw_class,
            service=raw_service,
            hardware_ids=hw_seq,
            status=_string_value(entity, "Status"),
            volume_paths=vol,
            serial_number=fp.serial_number,
            device_type=category,
            parent_device_id=c_props.get("parent_device_id"),
            port_location=c_props.get("location_info"),
            serial_is_synthesized=fp.serial_is_synthesized,
            confidence=fp.confidence,
            provenance=provenance,
        )

    # Promote validated USB-parented UASP SCSI disks (SCSI\DISK...) alongside USBSTOR storage nodes
    storage_usb_parent: dict[str, str] = {}
    for entity, scsi_id in scsi_entities:
        s_props = props_by_id.get(scsi_id.casefold(), {})
        resolved = _resolve_usb_parent(s_props.get("parent_device_id"), getattr(entity, "RootUsbAncestorID", None))
        if resolved is not None:
            storage_usb_parent[scsi_id.casefold()] = resolved
            standalone.append((entity, scsi_id))

    # 3. Standalone devices (USBSTOR LUNs and UASP SCSI USB disk drives)
    for entity, device_id in standalone:
        s_props = props_by_id.get(device_id.casefold(), {})
        vol = volume_paths_by_device.get(device_id.casefold(), ())
        hw_ids = set(_string_sequence(entity, "HardwareID"))
        is_scsi = device_id.upper().startswith("SCSI\\DISK")
        direct_parent = s_props.get("parent_device_id")
        canonical_usb_id = storage_usb_parent.get(device_id.casefold()) or _resolve_usb_parent(
            direct_parent, getattr(entity, "RootUsbAncestorID", None)
        )
        resolution = "pnp_parent" if canonical_usb_id else "unresolved"
        if canonical_usb_id is None:
            # No parent link: fall back to the serial only when exactly one parent carries it.
            serial_hint = extract_serial_number(device_id)
            if serial_hint and not is_synthesized_serial(serial_hint):
                owners = parents_by_serial.get(serial_hint.casefold(), set())
                if len(owners) == 1:
                    canonical_usb_id = next(iter(owners))
                    resolution = "unique_serial_match"

        if canonical_usb_id:
            hw_ids.update(parent_hw_by_device_id.get(canonical_usb_id.casefold(), ()))
            hw_ids.add(canonical_usb_id)
            parent_usb_dev = devices.get(canonical_usb_id)
            if parent_usb_dev is not None:
                existing_children = [
                    c for c in parent_usb_dev.provenance.get("child_device_ids", "").split(PROVENANCE_ID_SEPARATOR) if c
                ]
                parent_usb_dev.provenance["child_device_ids"] = _join_ids([*existing_children, device_id])
        parent_id = canonical_usb_id if is_scsi else (direct_parent or canonical_usb_id)

        parent_serial_hint = extract_serial_number(canonical_usb_id) if canonical_usb_id else None
        explicit_serial = (
            parent_serial_hint
            if (
                is_scsi
                and parent_serial_hint
                and not is_synthesized_serial(parent_serial_hint)
                and not is_placeholder_serial(parent_serial_hint)
            )
            else None
        )

        sorted_hw = tuple(sorted(hw_ids))
        raw_name = _string_value(entity, "Name")
        raw_class = _string_value(entity, "PNPClass")
        raw_service = _string_value(entity, "Service")
        raw_mfg = _string_value(entity, "Manufacturer")

        category = infer_device_category(
            device_id=device_id,
            name=raw_name,
            pnp_class=raw_class,
            service=raw_service,
            hardware_ids=sorted_hw,
        )
        friendly = infer_friendly_name(
            device_id=device_id,
            name=raw_name,
            manufacturer=raw_mfg,
            device_category=category,
        )
        fp = extract_fingerprint(
            device_id=device_id,
            hardware_ids=sorted_hw,
            pnp_class=raw_class,
            service=raw_service,
            name=friendly,
            manufacturer=raw_mfg,
            explicit_serial=explicit_serial,
        )
        provenance = dict(fp.provenance)
        provenance["inventory_source"] = inventory_source
        provenance["node_role"] = "uasp_disk" if is_scsi else "usb_storage_lun"
        provenance["parent_resolution"] = resolution
        if canonical_usb_id:
            provenance["canonical_usb_id"] = canonical_usb_id
        if s_props.get("location_info"):
            provenance["port_location"] = str(s_props["location_info"])

        devices[device_id] = UsbDevice(
            device_id=device_id,
            name=friendly,
            manufacturer=raw_mfg,
            pnp_class=raw_class,
            service=raw_service,
            hardware_ids=sorted_hw,
            status=_string_value(entity, "Status"),
            volume_paths=vol,
            serial_number=fp.serial_number,
            device_type=category,
            parent_device_id=parent_id,
            port_location=s_props.get("location_info"),
            serial_is_synthesized=fp.serial_is_synthesized,
            confidence=fp.confidence,
            provenance=provenance,
        )

    return devices


def _wait_sleep_or_stop(timeout_seconds: float, stop_event: Event | None) -> bool:
    """Wait up to timeout_seconds while honoring real Event stop signals without mutating mocks."""
    if timeout_seconds <= 0:
        return stop_event is not None and stop_event.is_set() is True
    if stop_event is not None:
        if stop_event.is_set() is True:
            return True
        if type(stop_event) is Event:
            return bool(stop_event.wait(timeout_seconds))
    time.sleep(timeout_seconds)
    return stop_event is not None and stop_event.is_set() is True


_WMI_ACCESS_DENIED_MARKERS = ("access is denied", "access denied", "-2147024891", "0x80070005", "-2147217405")


def _classify_wmi_failure(exc: BaseException) -> InventoryStatus:
    text = f"{exc!r} {exc}".lower()
    if any(marker in text for marker in _WMI_ACCESS_DENIED_MARKERS):
        return InventoryStatus.ACCESS_DENIED
    return InventoryStatus.DEVICE_QUERY_FAILED


class WindowsDeviceInventoryService:
    """Thread-safe COM STA inventory service ensuring CoInitialize/CoUninitialize cleanup.

    ``list_devices()`` keeps its ``dict[str, UsbDevice]`` contract; ``enumerate_devices()``
    returns the full :class:`InventoryResult` and ``last_enumeration_status`` /
    ``last_enumeration_result`` expose the outcome of the most recent enumeration.
    """

    def __init__(self, persistent: bool = False, use_setupapi: bool = True) -> None:
        if os.name != "nt":
            raise OSError("WindowsDeviceInventoryService can only run on Windows")
        self._use_setupapi = use_setupapi
        if importlib.util.find_spec("wmi") is None and not use_setupapi:
            raise RuntimeError(
                "The WMI dependency is missing; install the project dependencies "
                'with `python -m pip install -e ".[dev]"`'
            )
        wmi_mod: Any = None
        if importlib.util.find_spec("wmi") is not None:
            import wmi as imported_wmi  # Initialize module-level COM wrappers outside transient STA worker threads

            wmi_mod = imported_wmi

        self._wmi_module: Any = wmi_mod
        self._persistent = persistent
        self._closed = False
        self._executor: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-wmi-sta")
            if persistent
            else None
        )
        self._change_event = Event()
        self._watcher_stop = Event()
        self._watcher_thread: Thread | None = None
        self._watcher_lock = Lock()
        self._watcher_failed = False
        self._watcher_retry_after = 0.0
        self._last_result: InventoryResult | None = None

    def _run_in_sta(self, fn: Callable[[], _T]) -> _T:
        if self._executor is not None:
            return self._executor.submit(_execute_in_com_sta, fn).result()
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-wmi-sta") as pool:
            return pool.submit(_execute_in_com_sta, fn).result()

    @property
    def last_enumeration_result(self) -> InventoryResult | None:
        return getattr(self, "_last_result", None)

    @property
    def last_enumeration_status(self) -> InventoryStatus | None:
        result = self.last_enumeration_result
        return result.status if result is not None else None

    def _collect_wmi_inventory(self) -> InventoryResult:
        started = time.perf_counter()
        wmi_mod = getattr(self, "_wmi_module", None)
        if wmi_mod is None:
            return InventoryResult(
                devices={},
                status=InventoryStatus.API_UNAVAILABLE,
                source="windows_wmi",
                errors=("WMI dependency (pywin32 / wmi) is not installed",),
            )

        def _query() -> dict[str, UsbDevice]:
            conn = wmi_mod.WMI()
            return _collect_devices_from_connection(conn)

        try:
            devices = self._run_in_sta(_query)
        except Exception as exc:  # noqa: BLE001 - pywintypes.com_error / x_wmi inherit Exception directly
            return InventoryResult(
                devices={},
                status=_classify_wmi_failure(exc),
                source="windows_wmi",
                errors=(f"WMI enumeration failed: {exc}",),
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )
        return InventoryResult(
            devices=devices,
            status=InventoryStatus.COMPLETE if devices else InventoryStatus.NO_DEVICES,
            source="windows_wmi",
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
        )

    def enumerate_devices(self) -> InventoryResult:
        """Enumerate devices: fast SetupAPI path, WMI fallback only when SetupAPI fails or is partial."""
        primary: InventoryResult | None = None
        if getattr(self, "_use_setupapi", True):
            primary = collect_inventory_setupapi()
            if primary.status in (InventoryStatus.COMPLETE, InventoryStatus.NO_DEVICES):
                return self._record(primary)

        fallback = self._collect_wmi_inventory()
        if primary is None:
            # SetupAPI disabled by configuration: WMI is the primary source.
            return self._record(fallback)

        combined_errors = primary.errors + fallback.errors
        if fallback.is_complete:
            result = InventoryResult(
                devices=fallback.devices,
                status=InventoryStatus.FALLBACK_USED,
                source="windows_wmi",
                errors=combined_errors,
                primary_status=primary.status,
                elapsed_ms=primary.elapsed_ms + fallback.elapsed_ms,
            )
        elif primary.status == InventoryStatus.PARTIAL and primary.devices:
            result = InventoryResult(
                devices=primary.devices,
                status=InventoryStatus.PARTIAL,
                source=primary.source,
                errors=combined_errors,
                primary_status=primary.status,
                elapsed_ms=primary.elapsed_ms + fallback.elapsed_ms,
            )
        else:
            result = InventoryResult(
                devices={},
                status=InventoryStatus.FAILED,
                source="none",
                errors=combined_errors,
                primary_status=primary.status,
                elapsed_ms=primary.elapsed_ms + fallback.elapsed_ms,
            )
        return self._record(result)

    def _record(self, result: InventoryResult) -> InventoryResult:
        previous = getattr(self, "_last_result", None)
        self._last_result = result
        if previous is None or previous.status != result.status:
            if result.status in (InventoryStatus.COMPLETE, InventoryStatus.NO_DEVICES):
                if previous is not None:
                    logger.info("USB inventory enumeration recovered (%s via %s)", result.status, result.source)
            else:
                logger.warning(
                    "USB inventory enumeration status %s (source %s, primary %s): %s",
                    result.status,
                    result.source,
                    result.primary_status,
                    "; ".join(result.errors) or "no detail",
                )
        return result

    def list_devices(self) -> dict[str, UsbDevice]:
        """Return the current inventory; raises InventoryEnumerationError instead of a false empty dict."""
        result = self.enumerate_devices()
        if not result.usable:
            raise InventoryEnumerationError(result)
        return dict(result.devices)

    def wait_for_device_change(self, timeout_ms: int = 1000) -> bool:
        """Wait for a WMI Win32_DeviceChangeEvent (arrival/removal). Returns True if triggered."""
        wmi_mod = self._wmi_module
        if wmi_mod is None:
            raise RuntimeError("The WMI dependency is unavailable for device change watching")

        def _watch() -> bool:
            conn = wmi_mod.WMI()
            watcher = conn.watch_for(raw_wql=_DEVICE_CHANGE_WQL)
            try:
                watcher(timeout_ms=timeout_ms)
                return True
            except wmi_mod.x_wmi_timed_out:
                return False

        return self._run_in_sta(_watch)

    def _run_wmi_event_loop(self) -> None:
        wmi_mod = self._wmi_module
        if wmi_mod is None:
            raise RuntimeError("The WMI dependency is unavailable for background event watching")
        conn = wmi_mod.WMI()
        watcher = conn.watch_for(raw_wql=_DEVICE_CHANGE_WQL)
        try:
            while not self._watcher_stop.is_set():
                try:
                    watcher(timeout_ms=250)
                    # Arrival (EventType 2) and removal (EventType 3) both wake the poller.
                    self._change_event.set()
                except wmi_mod.x_wmi_timed_out:
                    continue
        finally:
            del watcher
            del conn

    def _watch_device_changes_loop(self) -> None:
        import pythoncom

        initialized = False
        try:
            try:
                pythoncom.CoInitialize()
                initialized = True
            except Exception as exc:  # noqa: BLE001 - pythoncom.com_error inherits Exception directly
                logger.debug("WMI event watcher CoInitialize skipped: %s", exc)

            self._run_wmi_event_loop()
        except Exception as exc:  # noqa: BLE001 - COM/WMI failures fall back to interval polling
            logger.warning(
                "Win32_DeviceChangeEvent watcher unavailable (%s); falling back to interval polling",
                exc,
            )
            self._watcher_failed = True
            self._watcher_retry_after = time.monotonic() + 30.0
        finally:
            gc.collect()
            gc.collect()
            if initialized:
                try:
                    pythoncom.CoUninitialize()
                except Exception as exc:  # noqa: BLE001 - pythoncom.com_error inherits Exception directly
                    logger.debug("WMI event watcher CoUninitialize failed: %s", exc)

    def _ensure_watcher_started(self) -> bool:
        with self._watcher_lock:
            if self._closed or self._watcher_stop.is_set():
                return False
            if self._watcher_failed:
                if time.monotonic() < self._watcher_retry_after:
                    return False
                self._watcher_failed = False

            if self._watcher_thread is None or not self._watcher_thread.is_alive():
                self._watcher_thread = Thread(
                    target=self._watch_device_changes_loop,
                    name="usb-wmi-events",
                    daemon=True,
                )
                self._watcher_thread.start()
            return True

    def wait_for_change(
        self,
        timeout_seconds: float = 1.0,
        stop_event: Event | None = None,
        debounce_seconds: float = 0.15,
    ) -> bool:
        """Hybrid Win32_DeviceChangeEvent wait with debounce and clean interval fallback.

        Returning ``False`` on timeout still lets the caller poll, so a removal whose event
        raced the PnP tree update is caught on the next interval poll.
        """
        if timeout_seconds <= 0:
            return False
        if stop_event is not None and stop_event.is_set() is True:
            return False

        if not self._ensure_watcher_started() or self._watcher_failed:
            _wait_sleep_or_stop(timeout_seconds, stop_event)
            return False

        deadline = time.monotonic() + timeout_seconds
        while not self._watcher_failed and not self._watcher_stop.is_set():
            if stop_event is not None and stop_event.is_set() is True:
                return False
            if self._change_event.is_set():
                self._change_event.clear()
                if debounce_seconds > 0:
                    _wait_sleep_or_stop(debounce_seconds, stop_event)
                    if stop_event is not None and stop_event.is_set() is True:
                        return False
                    self._change_event.clear()
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._change_event.wait(timeout=min(remaining, 0.1))

        remaining = deadline - time.monotonic()
        if remaining > 0 and not self._watcher_stop.is_set():
            _wait_sleep_or_stop(remaining, stop_event)
        return False

    def close(self) -> None:
        self._closed = True
        self._watcher_stop.set()
        self._change_event.set()
        if self._watcher_thread is not None and self._watcher_thread.is_alive():
            self._watcher_thread.join(timeout=2.0)
        self._watcher_thread = None
        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None

    def __enter__(self) -> "WindowsDeviceInventoryService":
        self._closed = False
        self._watcher_stop.clear()
        self._change_event.clear()
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-wmi-sta")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


class WindowsWmiProvider(DeviceProvider):
    """Enumerate currently present USB PnP entities through Windows WMI safely."""

    def __init__(self, inventory_service: WindowsDeviceInventoryService | None = None) -> None:
        if os.name != "nt":
            raise OSError("The Windows WMI device monitor can only run on Windows")
        self._connection: Any = None
        self._inventory_service = inventory_service or WindowsDeviceInventoryService(persistent=False)

    def list_devices(self) -> dict[str, UsbDevice]:
        injected_conn = getattr(self, "_connection", None)
        if injected_conn is not None:
            return _collect_devices_from_connection(injected_conn)
        return self._inventory_service.list_devices()

    def enumerate_devices(self) -> InventoryResult:
        """Return the full inventory result (devices + status + errors)."""
        injected_conn = getattr(self, "_connection", None)
        if injected_conn is not None:
            devices = _collect_devices_from_connection(injected_conn)
            return InventoryResult(
                devices=devices,
                status=InventoryStatus.COMPLETE if devices else InventoryStatus.NO_DEVICES,
                source="windows_wmi",
            )
        return self._inventory_service.enumerate_devices()

    @property
    def last_enumeration_status(self) -> InventoryStatus | None:
        svc = getattr(self, "_inventory_service", None)
        return getattr(svc, "last_enumeration_status", None) if svc is not None else None

    def wait_for_change(
        self,
        timeout_seconds: float = 1.0,
        stop_event: Event | None = None,
        debounce_seconds: float = 0.15,
    ) -> bool:
        """Wait for a hardware arrival/removal event up to timeout_seconds."""
        if timeout_seconds <= 0:
            return False
        if stop_event is not None and stop_event.is_set() is True:
            return False
        if getattr(self, "_connection", None) is not None:
            _wait_sleep_or_stop(timeout_seconds, stop_event)
            return False
        svc = getattr(self, "_inventory_service", None)
        if svc is not None and hasattr(svc, "wait_for_change"):
            return bool(
                svc.wait_for_change(
                    timeout_seconds,
                    stop_event=stop_event,
                    debounce_seconds=debounce_seconds,
                )
            )
        _wait_sleep_or_stop(timeout_seconds, stop_event)
        return False

    def close(self) -> None:
        svc = getattr(self, "_inventory_service", None)
        if svc is not None:
            svc.close()

    def __enter__(self) -> "WindowsWmiProvider":
        svc = getattr(self, "_inventory_service", None)
        if svc is not None:
            svc.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


def _extract_pnp_properties(entity: Any) -> dict[str, str | None]:
    parent_id = _string_value(entity, "ParentDeviceID")
    location_info = _string_value(entity, "LocationInfo")
    container_id = _string_value(entity, "ContainerId")

    if parent_id is not None or location_info is not None:
        return {
            "parent_device_id": parent_id,
            "location_info": location_info,
            "container_id": container_id,
        }

    get_props = getattr(entity, "GetDeviceProperties", None)
    if callable(get_props):
        props = None
        try:
            props, _ = get_props([
                "DEVPKEY_Device_Parent",
                "DEVPKEY_Device_LocationInfo",
                "DEVPKEY_Device_ContainerId",
            ])
            for prop in props or ():
                key_name = getattr(prop, "KeyName", "")
                data = getattr(prop, "Data", None)
                if data is None:
                    continue
                if key_name == "DEVPKEY_Device_Parent":
                    parent_id = str(data)
                elif key_name == "DEVPKEY_Device_LocationInfo":
                    location_info = str(data)
                elif key_name == "DEVPKEY_Device_ContainerId":
                    container_id = str(data)
        except Exception as exc:  # noqa: BLE001 - WMI GetDeviceProperties raises pywintypes.com_error
            logger.debug("GetDeviceProperties failed for PnP entity: %s", exc)
        finally:
            del props

    return {
        "parent_device_id": parent_id,
        "location_info": location_info,
        "container_id": container_id,
    }


def _usb_volume_paths_by_device(
    connection: Any,
    device_ids: set[str],
) -> dict[str, tuple[str, ...]]:
    requested_ids = {device_id.casefold() for device_id in device_ids}
    paths_by_device: dict[str, set[str]] = {}
    for disk in connection.Win32_DiskDrive():
        device_id = _string_value(disk, "PNPDeviceID")
        if device_id is None or device_id.casefold() not in requested_ids:
            continue

        volume_paths = paths_by_device.setdefault(device_id.casefold(), set())
        for partition in disk.associators("Win32_DiskDriveToDiskPartition"):
            for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                drive_id = _string_value(logical_disk, "DeviceID") or _string_value(logical_disk, "Name")
                if not drive_id:
                    continue
                cleaned = drive_id.strip()
                if len(cleaned) == 2 and cleaned[1] == ":":
                    volume_paths.add(f"{cleaned}\\")
                elif "\\" in cleaned or "/" in cleaned:
                    volume_paths.add(cleaned if cleaned.endswith(("\\", "/")) else f"{cleaned}\\")

    return {
        device_id: tuple(sorted(paths))
        for device_id, paths in paths_by_device.items()
    }


def _string_value(entity: Any, property_name: str) -> str | None:
    value = getattr(entity, property_name, None)
    if value is None:
        return None
    return str(value)


def _string_sequence(entity: Any, property_name: str) -> tuple[str, ...]:
    value = getattr(entity, property_name, None)
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value if item is not None)


def _install_signal_handlers(stop_event: Event) -> dict[int, Any]:
    """Register SIGINT/SIGTERM/SIGBREAK handlers on main thread to trigger graceful shutdown."""
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, Any] = {}

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; stopping USB Analyzer Windows device monitor", signum)
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            previous[sig] = signal.getsignal(sig)
            signal.signal(sig, _handle_signal)
        except (OSError, ValueError):
            continue
    return previous


def _restore_signal_handlers(previous: dict[int, Any]) -> None:
    for sig, prev_handler in previous.items():
        try:
            signal.signal(sig, prev_handler)
        except (OSError, ValueError):
            continue


def main() -> None:
    parser = argparse.ArgumentParser(description="Monitor Windows USB device changes")
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="seconds between WMI inventory checks (default: 1.0)",
    )
    args = parser.parse_args()
    settings = get_settings()
    configure_logging("monitor", log_dir=settings.log_dir, level=settings.log_level)

    stop_event = Event()
    prev_signals = _install_signal_handlers(stop_event)
    try:
        ensure_api_token(settings.auth_token_path)
        policy_store = WhitelistStore(settings.database_path)
        scan_store = EventStore(settings.database_path)
        effective_mode = policy_store.get_policy_mode() or settings.policy_mode
        policy_engine = PolicyEngine(
            store=policy_store,
            mode=effective_mode,
            protect_initial_console_hid=settings.console_hid_self_protect,
        )
        logger.info(
            "Starting USB Analyzer Windows device monitor; API base URL: %s, Policy mode: %s",
            settings.api_base_url,
            effective_mode,
        )
        spool = OfflineEventSpool(settings.spool_dir)
        try:
            with (
                WindowsWmiProvider() as provider,
                ApiEventClient(
                    base_url=settings.api_base_url,
                    api_prefix=settings.api_prefix,
                    timeout_seconds=settings.api_timeout_seconds,
                    api_token_path=settings.auth_token_path,
                ) as api_client,
                ResilientEventSink(api_client, spool=spool) as resilient_sink,
            ):
                hid_detector = BadUsbDetector(event_sink=resilient_sink, policy_engine=policy_engine)
                hid_detector.start_listener()
                try:
                    with (
                        StorageScanService(
                            resilient_sink,
                            policy_engine=policy_engine,
                            scan_store=scan_store,
                        ) as scan_service,
                        watch_stop_signal(settings, stop_event),
                    ):
                        run_monitor(
                            provider,
                            resilient_sink,
                            stop_event,
                            args.interval,
                            storage_scan_scheduler=scan_service,
                            policy_engine=policy_engine,
                            hid_detector=hid_detector,
                            populate_initial=True,
                        )
                finally:
                    hid_detector.stop_listener()
                    try:
                        flushed = resilient_sink.flush_spooled()
                        if flushed:
                            logger.info("Flushed %d pending spooled event(s) during shutdown", flushed)
                    except (httpx.HTTPError, OSError) as exc:
                        logger.debug("Deferred spooled event flush during shutdown: %s", exc)
        except KeyboardInterrupt:
            logger.info("Stopping USB Analyzer Windows device monitor")
            stop_event.set()
        logger.info("USB Analyzer Windows device monitor stopped")
    finally:
        _restore_signal_handlers(prev_signals)
        close_managed_handlers()


if __name__ == "__main__":
    main()
