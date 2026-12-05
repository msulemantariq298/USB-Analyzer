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
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from dataclasses import dataclass
from threading import Event, Lock, Thread
from typing import Any, TypeVar

import httpx

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import get_settings
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.device_monitor.fingerprint import (
    extract_fingerprint,
    extract_serial_number,
    infer_device_category,
    infer_friendly_name,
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


def _read_setupapi_reg_prop(
    setupapi: Any,
    hdevinfo: Any,
    devinfo: Any,
    prop_code: int,
) -> str | tuple[str, ...] | None:
    reg_type = ctypes.c_uint32()
    req_size = ctypes.c_uint32()
    setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo),
        prop_code,
        ctypes.byref(reg_type),
        None,
        0,
        ctypes.byref(req_size),
    )
    if req_size.value == 0:
        return None
    buf = (ctypes.c_ubyte * req_size.value)()
    if not setupapi.SetupDiGetDeviceRegistryPropertyW(
        hdevinfo,
        ctypes.byref(devinfo),
        prop_code,
        ctypes.byref(reg_type),
        buf,
        req_size.value,
        ctypes.byref(req_size),
    ):
        return None
    raw = bytes(buf)
    if reg_type.value == 7:  # REG_MULTI_SZ
        return tuple(s for s in raw.decode("utf-16-le", errors="ignore").split("\x00") if s)
    if reg_type.value in (1, 2):  # REG_SZ / REG_EXPAND_SZ
        return raw.decode("utf-16-le", errors="ignore").rstrip("\x00")
    return None


def _setupapi_volume_paths_by_device(target_disk_ids: set[str]) -> dict[str, tuple[str, ...]]:
    """Map USBSTOR / UASP SCSI disk PnP IDs to mounted drive letters and NTFS folder paths via Win32."""
    if os.name != "nt" or not target_disk_ids:
        return {}

    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _SP_DEVINFO_DATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("ClassGuid", _GUID),
            ("DevInst", ctypes.c_uint32),
            ("Reserved", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class _SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("InterfaceClassGuid", _GUID),
            ("Flags", ctypes.c_uint32),
            ("Reserved", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class _STORAGE_DEVICE_NUMBER(ctypes.Structure):
        _fields_ = [
            ("DeviceType", wintypes.DWORD),
            ("DeviceNumber", wintypes.DWORD),
            ("PartitionNumber", wintypes.DWORD),
        ]

    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_GUID),
        ctypes.c_uint32,
        ctypes.POINTER(_SP_DEVICE_INTERFACE_DATA),
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = ctypes.c_bool
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(_SP_DEVINFO_DATA),
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = ctypes.c_bool
    setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_SP_DEVINFO_DATA),
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    setupapi.SetupDiGetDeviceInstanceIdW.restype = ctypes.c_bool
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.restype = ctypes.c_bool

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
        ctypes.POINTER(wintypes.DWORD),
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
    kernel32.GetVolumePathNamesForVolumeNameW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetVolumePathNamesForVolumeNameW.restype = wintypes.BOOL

    invalid_handle = ctypes.c_void_p(-1).value
    ioctl_get_dev_num = 0x002D1080
    guid_disk = _GUID(0x53F56307, 0xB6BF, 0x11D0, (ctypes.c_ubyte * 8)(0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0x9E, 0xFB))

    disk_key_to_pnp_cf: dict[tuple[int, int], str] = {}
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid_disk), None, None, 0x12)  # DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    if hdev and hdev != invalid_handle:
        try:
            iface_data = _SP_DEVICE_INTERFACE_DATA()
            iface_data.cbSize = ctypes.sizeof(_SP_DEVICE_INTERFACE_DATA)
            idx = 0
            while setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid_disk), idx, ctypes.byref(iface_data)):
                idx += 1
                req = ctypes.c_uint32()
                setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(iface_data), None, 0, ctypes.byref(req), None)
                if req.value <= 4:
                    continue
                detail_buf = (ctypes.c_ubyte * req.value)()
                cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
                ctypes.cast(detail_buf, ctypes.POINTER(ctypes.c_uint32))[0] = cb_detail
                devinfo = _SP_DEVINFO_DATA()
                devinfo.cbSize = ctypes.sizeof(_SP_DEVINFO_DATA)
                if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hdev,
                    ctypes.byref(iface_data),
                    detail_buf,
                    req.value,
                    ctypes.byref(req),
                    ctypes.byref(devinfo),
                ):
                    continue
                id_buf = ctypes.create_unicode_buffer(512)
                id_req = ctypes.c_uint32()
                if not setupapi.SetupDiGetDeviceInstanceIdW(hdev, ctypes.byref(devinfo), id_buf, 512, ctypes.byref(id_req)):
                    continue
                pnp_cf = id_buf.value.casefold()
                if pnp_cf not in target_disk_ids:
                    continue
                dev_path = bytes(detail_buf)[4:].decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
                fh = kernel32.CreateFileW(dev_path, 0, 3, None, 3, 0, None)
                if fh not in (None, 0, -1, invalid_handle):
                    try:
                        sdn = _STORAGE_DEVICE_NUMBER()
                        br = wintypes.DWORD()
                        if kernel32.DeviceIoControl(
                            fh,
                            ioctl_get_dev_num,
                            None,
                            0,
                            ctypes.byref(sdn),
                            ctypes.sizeof(sdn),
                            ctypes.byref(br),
                            None,
                        ):
                            disk_key_to_pnp_cf[(int(sdn.DeviceType), int(sdn.DeviceNumber))] = pnp_cf
                    finally:
                        kernel32.CloseHandle(fh)
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hdev)

    if not disk_key_to_pnp_cf:
        return {}

    paths_by_device: dict[str, set[str]] = {}
    vol_buf = ctypes.create_unicode_buffer(1024)
    hfind = kernel32.FindFirstVolumeW(vol_buf, 1024)
    if hfind not in (None, 0, -1, invalid_handle):
        try:
            while True:
                vol_guid = vol_buf.value
                # Open volume root without trailing backslash for IOCTL_STORAGE_GET_DEVICE_NUMBER
                vol_target = vol_guid.rstrip("\\")
                fh = kernel32.CreateFileW(vol_target, 0, 3, None, 3, 0, None)
                if fh not in (None, 0, -1, invalid_handle):
                    try:
                        sdn = _STORAGE_DEVICE_NUMBER()
                        br = wintypes.DWORD()
                        if kernel32.DeviceIoControl(
                            fh,
                            ioctl_get_dev_num,
                            None,
                            0,
                            ctypes.byref(sdn),
                            ctypes.sizeof(sdn),
                            ctypes.byref(br),
                            None,
                        ):
                            matched_pnp = disk_key_to_pnp_cf.get((int(sdn.DeviceType), int(sdn.DeviceNumber)))
                            if matched_pnp:
                                needed = wintypes.DWORD(0)
                                kernel32.GetVolumePathNamesForVolumeNameW(vol_guid, None, 0, ctypes.byref(needed))
                                if needed.value > 1:
                                    pbuf = ctypes.create_unicode_buffer(needed.value)
                                    if kernel32.GetVolumePathNamesForVolumeNameW(
                                        vol_guid,
                                        pbuf,
                                        needed.value,
                                        ctypes.byref(needed),
                                    ):
                                        raw_mounts = ctypes.wstring_at(pbuf, needed.value)
                                        for mp in raw_mounts.split("\x00"):
                                            mp_clean = mp.strip()
                                            if mp_clean:
                                                paths_by_device.setdefault(matched_pnp, set()).add(mp_clean)
                    finally:
                        kernel32.CloseHandle(fh)

                if not kernel32.FindNextVolumeW(hfind, vol_buf, 1024):
                    break
        finally:
            kernel32.FindVolumeClose(hfind)

    return {dev_id: tuple(sorted(mounts)) for dev_id, mounts in paths_by_device.items()}


def _collect_devices_setupapi() -> dict[str, UsbDevice]:
    """Enumerate Windows USB, USBSTOR, USB-HID, and UASP SCSI devices via native SetupAPI."""
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    cfgmgr32 = ctypes.WinDLL("cfgmgr32", use_last_error=True)

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _SP_DEVINFO_DATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("ClassGuid", _GUID),
            ("DevInst", ctypes.c_uint32),
            ("Reserved", ctypes.POINTER(ctypes.c_ulong)),
        ]

    setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiEnumDeviceInfo.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_SP_DEVINFO_DATA)]
    setupapi.SetupDiEnumDeviceInfo.restype = ctypes.c_bool
    setupapi.SetupDiGetDeviceInstanceIdW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_SP_DEVINFO_DATA),
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    setupapi.SetupDiGetDeviceInstanceIdW.restype = ctypes.c_bool
    setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_SP_DEVINFO_DATA),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    setupapi.SetupDiGetDeviceRegistryPropertyW.restype = ctypes.c_bool
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.restype = ctypes.c_bool

    cfgmgr32.CM_Get_Parent.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint32]
    cfgmgr32.CM_Get_Parent.restype = ctypes.c_uint32
    cfgmgr32.CM_Get_Device_IDW.argtypes = [ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
    cfgmgr32.CM_Get_Device_IDW.restype = ctypes.c_uint32
    cfgmgr32.CM_Get_DevNode_Status.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    cfgmgr32.CM_Get_DevNode_Status.restype = ctypes.c_uint32

    invalid_handle = ctypes.c_void_p(-1).value
    dn_has_problem = 0x00000400
    cm_prob_disabled = 22

    def _get_parent_id(devinst: int) -> tuple[str | None, int | None]:
        parent_inst = ctypes.c_uint32()
        if cfgmgr32.CM_Get_Parent(ctypes.byref(parent_inst), devinst, 0) != 0:
            return None, None
        pbuf = ctypes.create_unicode_buffer(512)
        if cfgmgr32.CM_Get_Device_IDW(parent_inst.value, pbuf, 512, 0) != 0:
            return None, None
        return pbuf.value, int(parent_inst.value)

    def _find_usb_ancestor(devinst: int) -> tuple[str | None, str | None]:
        direct_parent, cur_inst = _get_parent_id(devinst)
        ancestor = direct_parent
        hops = 0
        while cur_inst and ancestor and hops < 8:
            up = ancestor.upper()
            if up.startswith("USB\\") and "ROOT_HUB" not in up and "&MI_" not in up:
                return direct_parent, ancestor
            next_parent, next_inst = _get_parent_id(cur_inst)
            if not next_parent or not next_inst:
                break
            if next_parent.upper().startswith("USB\\") and "ROOT_HUB" not in next_parent.upper() and "&MI_" not in next_parent.upper():
                return direct_parent, next_parent
            ancestor = next_parent
            cur_inst = next_inst
            hops += 1
        return direct_parent, None

    entities: list[_SetupApiEntity] = []
    seen_cf: set[str] = set()
    disk_targets: set[str] = set()
    id_buf = ctypes.create_unicode_buffer(512)

    for enumerator in ("USB", "USBSTOR", "SCSI", "HID"):
        hdev = setupapi.SetupDiGetClassDevsW(None, enumerator, None, 0x06)  # DIGCF_PRESENT | DIGCF_ALLCLASSES
        if not hdev or hdev == invalid_handle:
            continue
        try:
            devinfo = _SP_DEVINFO_DATA()
            devinfo.cbSize = ctypes.sizeof(_SP_DEVINFO_DATA)
            idx = 0
            while setupapi.SetupDiEnumDeviceInfo(hdev, idx, ctypes.byref(devinfo)):
                idx += 1
                req = ctypes.c_uint32()
                if not setupapi.SetupDiGetDeviceInstanceIdW(hdev, ctypes.byref(devinfo), id_buf, 512, ctypes.byref(req)):
                    continue
                inst_id = id_buf.value
                if not inst_id:
                    continue
                inst_cf = inst_id.casefold()
                if inst_cf in seen_cf:
                    continue
                upper_id = inst_id.upper()
                if "ROOT_HUB" in upper_id:
                    continue

                direct_parent, usb_ancestor = _find_usb_ancestor(devinfo.DevInst)
                if enumerator == "SCSI":
                    if not upper_id.startswith("SCSI\\DISK") or usb_ancestor is None:
                        continue
                elif enumerator == "HID" and "VID_" not in upper_id and usb_ancestor is None:
                    continue

                seen_cf.add(inst_cf)
                if upper_id.startswith(("USBSTOR\\", "SCSI\\DISK")):
                    disk_targets.add(inst_cf)

                st_flags = ctypes.c_uint32()
                prob_code = ctypes.c_uint32()
                status_text = "OK"
                if cfgmgr32.CM_Get_DevNode_Status(ctypes.byref(st_flags), ctypes.byref(prob_code), devinfo.DevInst, 0) == 0:
                    if prob_code.value == cm_prob_disabled:
                        status_text = "Disabled"
                    elif st_flags.value & dn_has_problem:
                        status_text = f"Error (Code {prob_code.value})"

                friendly = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x0C)  # SPDRP_FRIENDLYNAME
                desc = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x00)      # SPDRP_DEVICEDESC
                mfg = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x0B)       # SPDRP_MFG
                cls_name = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x07)  # SPDRP_CLASS
                svc = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x04)       # SPDRP_SERVICE
                hw = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x01)        # SPDRP_HARDWAREID
                loc = _read_setupapi_reg_prop(setupapi, hdev, devinfo, 0x0D)       # SPDRP_LOCATION_INFORMATION

                hw_tuple = hw if isinstance(hw, tuple) else ((hw,) if isinstance(hw, str) else ())
                entities.append(
                    _SetupApiEntity(
                        DeviceID=inst_id,
                        PNPDeviceID=inst_id,
                        Name=str(friendly or desc) if (friendly or desc) else None,
                        Manufacturer=str(mfg) if isinstance(mfg, str) else None,
                        PNPClass=str(cls_name) if isinstance(cls_name, str) else None,
                        Service=str(svc) if isinstance(svc, str) else None,
                        HardwareID=hw_tuple,
                        Status=status_text,
                        ParentDeviceID=direct_parent,
                        LocationInfo=str(loc) if isinstance(loc, str) else None,
                        RootUsbAncestorID=usb_ancestor,
                    )
                )
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hdev)

    volume_paths = _setupapi_volume_paths_by_device(disk_targets) if disk_targets else {}
    return _consolidate_usb_entities(entities, volume_paths, inventory_source="windows_setupapi")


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


def _consolidate_usb_entities(
    entities: Any,
    volume_paths_by_device: dict[str, tuple[str, ...]],
    *,
    inventory_source: str = "windows_wmi",
) -> dict[str, UsbDevice]:
    """Consolidate composite USB, HID, USBSTOR, and UASP SCSI PnP entities into canonical UsbDevices."""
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
        else:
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
            # 4. Unique (vid, pid) fallback
            if matched_key is None and len(candidates) == 1:
                matched_key = candidates[0]

        if matched_key is not None:
            children_by_parent_key.setdefault(matched_key, []).append((c_entity, c_dev_id))
            _, resolved_parent_id = parents[matched_key]
            child_id_to_parent_id[c_dev_id.casefold()] = resolved_parent_id
        else:
            unmatched_children.append((c_entity, c_dev_id))

    # Map HID metadata accurately per physical parent instance
    hid_info_by_parent_id: dict[str, dict[str, set[str]]] = {}
    hid_info_by_vid_pid: dict[tuple[str, str], dict[str, set[str]]] = {}

    for h_entity, h_dev_id in hid_entities:
        h_name = _string_value(h_entity, "Name")
        h_class = _string_value(h_entity, "PNPClass")
        h_props = props_by_id.get(h_dev_id.casefold(), {})
        direct_parent = h_props.get("parent_device_id")

        root_usb_id: str | None = None
        if direct_parent:
            dp_cf = direct_parent.casefold()
            if dp_cf in parents_by_device_id:
                root_usb_id = parents[parents_by_device_id[dp_cf]][1]
            elif dp_cf in child_id_to_parent_id:
                root_usb_id = child_id_to_parent_id[dp_cf]

        if root_usb_id:
            entry = hid_info_by_parent_id.setdefault(root_usb_id.casefold(), {"names": set(), "classes": set()})
            if h_name:
                entry["names"].add(h_name)
            if h_class:
                entry["classes"].add(h_class)
        else:
            vm = _VID_RE.search(h_dev_id)
            pm = _PID_RE.search(h_dev_id)
            if vm and pm:
                vp = (vm.group(1).upper(), pm.group(1).upper())
                # Only attach by bare (vid, pid) when unambiguous (at most 1 parent with that VID/PID)
                if len(parents_by_vid_pid.get(vp, ())) <= 1:
                    entry = hid_info_by_vid_pid.setdefault(vp, {"names": set(), "classes": set()})
                    if h_name:
                        entry["names"].add(h_name)
                    if h_class:
                        entry["classes"].add(h_class)

    devices: dict[str, UsbDevice] = {}
    parent_hw_by_device_id: dict[str, set[str]] = {}
    parent_hw_by_serial: dict[str, set[str]] = {}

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
        if parent_serial:
            parent_hw_by_serial.setdefault(parent_serial.casefold(), set()).update(hw_ids)
            parent_hw_by_serial[parent_serial.casefold()].add(device_id)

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

    # 2. Unmatched child interfaces (e.g. mock test units or unlinked composite endpoints)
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
    scsi_usb_parent: dict[str, str] = {}
    for entity, scsi_id in scsi_entities:
        explicit_ancestor = getattr(entity, "RootUsbAncestorID", None)
        s_props = props_by_id.get(scsi_id.casefold(), {})
        resolved_usb_parent: str | None = explicit_ancestor
        cur_parent = s_props.get("parent_device_id")
        hops = 0
        while resolved_usb_parent is None and cur_parent and hops < 8:
            cur_cf = cur_parent.casefold()
            if cur_cf in parents_by_device_id:
                resolved_usb_parent = parents[parents_by_device_id[cur_cf]][1]
                break
            if cur_cf in child_id_to_parent_id:
                resolved_usb_parent = child_id_to_parent_id[cur_cf]
                break
            up_parent = cur_parent.upper()
            if up_parent.startswith("USB\\") and "ROOT_HUB" not in up_parent and "&MI_" not in up_parent:
                resolved_usb_parent = cur_parent
                break
            cur_parent = props_by_id.get(cur_cf, {}).get("parent_device_id")
            hops += 1
        if resolved_usb_parent is not None:
            scsi_usb_parent[scsi_id.casefold()] = resolved_usb_parent
            standalone.append((entity, scsi_id))

    # 3. Standalone devices (e.g. USBSTOR and UASP SCSI USB disk drives)
    for entity, device_id in standalone:
        s_props = props_by_id.get(device_id.casefold(), {})
        vol = volume_paths_by_device.get(device_id.casefold(), ())
        hw_ids = set(_string_sequence(entity, "HardwareID"))
        parent_id = scsi_usb_parent.get(device_id.casefold()) or s_props.get("parent_device_id")
        canonical_usb_id: str | None = None

        if parent_id and parent_id.casefold() in parent_hw_by_device_id:
            hw_ids.update(parent_hw_by_device_id[parent_id.casefold()])
            hw_ids.add(parent_id)
            canonical_usb_id = parent_id
        else:
            serial_hint = extract_serial_number(device_id)
            if serial_hint and serial_hint.casefold() in parent_hw_by_serial:
                hw_ids.update(parent_hw_by_serial[serial_hint.casefold()])
                for candidate in parent_hw_by_serial[serial_hint.casefold()]:
                    if candidate.upper().startswith("USB\\") and "&MI_" not in candidate.upper():
                        canonical_usb_id = candidate
                        break
            elif parent_id and parent_id.upper().startswith("USB\\") and "ROOT_HUB" not in parent_id.upper():
                hw_ids.add(parent_id)
                canonical_usb_id = parent_id

        parent_serial_hint = extract_serial_number(canonical_usb_id) if canonical_usb_id else None
        explicit_serial = (
            parent_serial_hint
            if (device_id.upper().startswith("SCSI\\DISK") and parent_serial_hint)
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


class WindowsDeviceInventoryService:
    """Thread-safe COM STA inventory service ensuring CoInitialize/CoUninitialize cleanup."""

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

    def _run_in_sta(self, fn: Callable[[], _T]) -> _T:
        if self._executor is not None:
            return self._executor.submit(_execute_in_com_sta, fn).result()
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-wmi-sta") as pool:
            return pool.submit(_execute_in_com_sta, fn).result()

    def list_devices(self) -> dict[str, UsbDevice]:
        if self._use_setupapi:
            try:
                return _collect_devices_setupapi()
            except OSError as exc:
                logger.debug("SetupAPI enumeration failed (%s); falling back to WMI", exc)

        wmi_mod = self._wmi_module
        if wmi_mod is None:
            raise RuntimeError(
                "The WMI dependency is missing; install the project dependencies "
                'with `python -m pip install -e ".[dev]"`'
            )

        def _query() -> dict[str, UsbDevice]:
            conn = wmi_mod.WMI()
            return _collect_devices_from_connection(conn)

        return self._run_in_sta(_query)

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
        """Hybrid Win32_DeviceChangeEvent wait with debounce and clean interval fallback."""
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
                    with StorageScanService(resilient_sink, policy_engine=policy_engine) as scan_service:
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
