import contextlib
import os

import pytest

from usb_analyzer.device_monitor.windows import (
    WindowsDeviceInventoryService,
    WindowsWmiProvider,
    _execute_in_com_sta,
    extract_parent_key,
)


class FakeWmiObject:
    def __init__(self, **properties) -> None:
        self.__dict__.update(properties)
        self._associations = {}

    def set_associations(self, association_class: str, objects: list) -> None:
        self._associations[association_class] = objects

    def associators(self, association_class: str) -> list:
        return self._associations.get(association_class, [])


class FakeWmiConnection:
    def __init__(self, entities: list, disks: list) -> None:
        self.entities = entities
        self.disks = disks
        self.disk_queries = 0
        self.last_query = ""

    def query(self, query: str) -> list:
        assert "Win32_PnPEntity" in query
        self.last_query = query
        return self.entities

    def Win32_DiskDrive(self) -> list:
        self.disk_queries += 1
        return self.disks


def test_provider_maps_usb_disk_partitions_to_drive_roots() -> None:
    device_id = r"USBSTOR\DISK&VEN_DEMO&PROD_DRIVE\SERIAL"
    entity = FakeWmiObject(
        PNPDeviceID=device_id,
        Name="Demo USB drive",
        Manufacturer="Example",
        PNPClass="DiskDrive",
        Service="disk",
        HardwareID=[],
        Status="OK",
    )
    logical_disk = FakeWmiObject(DeviceID="E:")
    partition = FakeWmiObject()
    partition.set_associations("Win32_LogicalDiskToPartition", [logical_disk])
    usb_disk = FakeWmiObject(PNPDeviceID=device_id)
    usb_disk.set_associations("Win32_DiskDriveToDiskPartition", [partition])
    unrelated_disk = FakeWmiObject(PNPDeviceID=r"SCSI\DISK\OTHER")
    unrelated_disk.set_associations("Win32_DiskDriveToDiskPartition", [])
    connection = FakeWmiConnection([entity], [usb_disk, unrelated_disk])
    provider = object.__new__(WindowsWmiProvider)
    provider._connection = connection

    devices = provider.list_devices()

    assert devices[device_id].volume_paths == ("E:\\",)
    assert connection.disk_queries == 1
    assert "PNPDeviceID LIKE 'USB%'" in connection.last_query


def test_provider_leaves_device_without_mounted_volume_unscannable() -> None:
    device_id = r"USBSTOR\DISK&VEN_DEMO&PROD_DRIVE\SERIAL"
    entity = FakeWmiObject(
        PNPDeviceID=device_id,
        Name="Demo USB drive",
        HardwareID=[],
    )
    usb_disk = FakeWmiObject(PNPDeviceID=device_id)
    usb_disk.set_associations("Win32_DiskDriveToDiskPartition", [])
    connection = FakeWmiConnection([entity], [usb_disk])
    provider = object.__new__(WindowsWmiProvider)
    provider._connection = connection

    devices = provider.list_devices()

    assert devices[device_id].volume_paths == ()


def test_extract_parent_key_prevents_identical_vid_pid_collision() -> None:
    k1 = extract_parent_key(r"USB\VID_0951&PID_1666\SN_ALPHA")
    k2 = extract_parent_key(r"USB\VID_0951&PID_1666\SN_BETA")
    assert k1 != k2
    assert k1 == ("0951", "1666", "sn_alpha")
    assert k2 == ("0951", "1666", "sn_beta")


def test_two_identical_usb_flash_drives_do_not_collide() -> None:
    parent_a = r"USB\VID_0951&PID_1666\SN_DRIVE_A"
    parent_b = r"USB\VID_0951&PID_1666\SN_DRIVE_B"
    disk_a = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_DRIVE_A&0"
    disk_b = r"USBSTOR\DISK&VEN_KINGSTON&PROD_DT\SN_DRIVE_B&0"

    entities = [
        FakeWmiObject(
            PNPDeviceID=parent_a,
            Name="USB Mass Storage Device",
            Manufacturer="Kingston",
            PNPClass="USB",
            Service="USBSTOR",
            HardwareID=[r"USB\VID_0951&PID_1666"],
            LocationInfo="Port_#0001.Hub_#0001",
            ParentDeviceID=r"USB\ROOT_HUB30\4&1111&0",
        ),
        FakeWmiObject(
            PNPDeviceID=parent_b,
            Name="USB Mass Storage Device",
            Manufacturer="Kingston",
            PNPClass="USB",
            Service="USBSTOR",
            HardwareID=[r"USB\VID_0951&PID_1666"],
            LocationInfo="Port_#0002.Hub_#0001",
            ParentDeviceID=r"USB\ROOT_HUB30\4&1111&0",
        ),
        FakeWmiObject(
            PNPDeviceID=disk_a,
            Name="Kingston DataTraveler 3.0",
            PNPClass="DiskDrive",
            Service="disk",
            HardwareID=[],
            ParentDeviceID=parent_a,
        ),
        FakeWmiObject(
            PNPDeviceID=disk_b,
            Name="Kingston DataTraveler 3.0",
            PNPClass="DiskDrive",
            Service="disk",
            HardwareID=[],
            ParentDeviceID=parent_b,
        ),
    ]

    part_a = FakeWmiObject()
    part_a.set_associations("Win32_LogicalDiskToPartition", [FakeWmiObject(DeviceID="E:")])
    wmi_disk_a = FakeWmiObject(PNPDeviceID=disk_a)
    wmi_disk_a.set_associations("Win32_DiskDriveToDiskPartition", [part_a])

    part_b = FakeWmiObject()
    part_b.set_associations("Win32_LogicalDiskToPartition", [FakeWmiObject(DeviceID="F:")])
    wmi_disk_b = FakeWmiObject(PNPDeviceID=disk_b)
    wmi_disk_b.set_associations("Win32_DiskDriveToDiskPartition", [part_b])

    connection = FakeWmiConnection(entities, [wmi_disk_a, wmi_disk_b])
    provider = object.__new__(WindowsWmiProvider)
    provider._connection = connection

    devices = provider.list_devices()

    assert parent_a in devices
    assert parent_b in devices
    assert disk_a in devices
    assert disk_b in devices
    assert devices[parent_a].serial_number == "SN_DRIVE_A"
    assert devices[parent_b].serial_number == "SN_DRIVE_B"
    assert devices[parent_a].port_location == "Port_#0001.Hub_#0001"
    assert devices[parent_b].port_location == "Port_#0002.Hub_#0001"
    assert devices[disk_a].volume_paths == ("E:\\",)
    assert devices[disk_b].volume_paths == ("F:\\",)
    assert devices[disk_a].parent_device_id == parent_a
    assert devices[disk_b].parent_device_id == parent_b


def test_two_identical_composite_keyboards_match_their_own_interfaces() -> None:
    kbd_a = r"USB\VID_046D&PID_C31C\6&1111111&0&1"
    kbd_b = r"USB\VID_046D&PID_C31C\6&2222222&0&2"
    mi_a = r"USB\VID_046D&PID_C31C&MI_00\7&AAAAAA&0&0000"
    mi_b = r"USB\VID_046D&PID_C31C&MI_00\7&BBBBBB&0&0000"

    entities = [
        FakeWmiObject(
            PNPDeviceID=kbd_a,
            Name="USB Composite Device",
            Manufacturer="Logitech",
            PNPClass="USB",
            Service="usbccgp",
            HardwareID=[r"USB\VID_046D&PID_C31C"],
            LocationInfo="Port_#0001.Hub_#0001",
        ),
        FakeWmiObject(
            PNPDeviceID=kbd_b,
            Name="USB Composite Device",
            Manufacturer="Logitech",
            PNPClass="USB",
            Service="usbccgp",
            HardwareID=[r"USB\VID_046D&PID_C31C"],
            LocationInfo="Port_#0002.Hub_#0001",
        ),
        FakeWmiObject(
            PNPDeviceID=mi_a,
            Name="USB Input Device",
            PNPClass="HIDClass",
            Service="HidUsb",
            HardwareID=[r"USB\VID_046D&PID_C31C&MI_00"],
            ParentDeviceID=kbd_a,
        ),
        FakeWmiObject(
            PNPDeviceID=mi_b,
            Name="USB Input Device",
            PNPClass="HIDClass",
            Service="HidUsb",
            HardwareID=[r"USB\VID_046D&PID_C31C&MI_00"],
            ParentDeviceID=kbd_b,
        ),
        FakeWmiObject(
            PNPDeviceID=r"HID\VID_046D&PID_C31C&MI_00\8&1111&0&0000",
            Name="HID Keyboard Device",
            PNPClass="Keyboard",
            ParentDeviceID=mi_a,
        ),
        FakeWmiObject(
            PNPDeviceID=r"HID\VID_046D&PID_C31C&MI_00\8&2222&0&0000",
            Name="HID Keyboard Device",
            PNPClass="Keyboard",
            ParentDeviceID=mi_b,
        ),
    ]

    connection = FakeWmiConnection(entities, [])
    provider = object.__new__(WindowsWmiProvider)
    provider._connection = connection

    devices = provider.list_devices()

    assert kbd_a in devices
    assert kbd_b in devices
    assert devices[kbd_a].device_type == "Keyboard"
    assert devices[kbd_b].device_type == "Keyboard"
    assert devices[kbd_a].serial_is_synthesized is True
    assert devices[kbd_b].serial_is_synthesized is True
    assert devices[kbd_a].confidence < 1.0


def test_com_sta_wrapper_always_calls_co_uninitialize_on_error(monkeypatch) -> None:
    calls: list[str] = []

    class FakePythonCom:
        @staticmethod
        def CoInitialize():
            calls.append("init")

        @staticmethod
        def CoUninitialize():
            calls.append("uninit")

    import sys
    monkeypatch.setitem(sys.modules, "pythoncom", FakePythonCom)

    def boom():
        raise RuntimeError("WMI query failed")

    with contextlib.suppress(RuntimeError):
        _execute_in_com_sta(boom)

    assert calls == ["init", "uninit"]
    assert callable(WindowsDeviceInventoryService.list_devices)


def test_uasp_scsi_disk_resolves_usb_parent_and_ntfs_folder_mount() -> None:
    usb_parent = r"USB\VID_04E8&PID_61F5\S6XNNS0T12345"
    uasp_disk = r"SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\6&2A12B34&0&000000"
    nvme_disk = r"SCSI\DISK&VEN_NVME&PROD_SAMSUNG_SSD\5&9999&0&000000"

    entities = [
        FakeWmiObject(
            PNPDeviceID=usb_parent,
            Name="USB Attached SCSI (UAS) Mass Storage Device",
            Manufacturer="Samsung",
            PNPClass="USB",
            Service="UASPStor",
            HardwareID=[r"USB\VID_04E8&PID_61F5"],
            LocationInfo="Port_#0003.Hub_#0001",
            ParentDeviceID=r"USB\ROOT_HUB30\4&1111&0",
        ),
        FakeWmiObject(
            PNPDeviceID=uasp_disk,
            Name="Samsung PSSD T7 SCSI Disk Device",
            PNPClass="DiskDrive",
            Service="disk",
            HardwareID=[r"SCSI\DISK&VEN_SAMSUNG"],
            ParentDeviceID=usb_parent,
        ),
        FakeWmiObject(
            PNPDeviceID=nvme_disk,
            Name="Internal NVMe Disk",
            PNPClass="DiskDrive",
            Service="disk",
            HardwareID=[],
            ParentDeviceID=r"PCI\VEN_10DE&DEV_0001\4&123&0",
        ),
    ]

    part_uasp = FakeWmiObject()
    part_uasp.set_associations(
        "Win32_LogicalDiskToPartition",
        [FakeWmiObject(DeviceID=r"C:\Mounts\SamsungT7")],
    )
    wmi_uasp = FakeWmiObject(PNPDeviceID=uasp_disk)
    wmi_uasp.set_associations("Win32_DiskDriveToDiskPartition", [part_uasp])

    connection = FakeWmiConnection(entities, [wmi_uasp])
    provider = object.__new__(WindowsWmiProvider)
    provider._connection = connection

    devices = provider.list_devices()

    assert uasp_disk in devices
    assert nvme_disk not in devices
    uasp_dev = devices[uasp_disk]
    assert uasp_dev.parent_device_id == usb_parent
    assert uasp_dev.provenance["canonical_usb_id"] == usb_parent
    assert uasp_dev.serial_number == "S6XNNS0T12345"
    assert uasp_dev.volume_paths == ("C:\\Mounts\\SamsungT7\\",)
    assert r"USB\VID_04E8&PID_61F5" in uasp_dev.hardware_ids


@pytest.mark.skipif(os.name != "nt", reason="Live SetupAPI inventory requires Windows (read-only)")
def test_live_windows_setupapi_inventory_runs_under_500ms() -> None:
    import time

    with WindowsWmiProvider() as provider:
        t0 = time.perf_counter()
        devices = provider.list_devices()
        elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"Expected <0.5s SetupAPI inventory, took {elapsed:.3f}s"
    assert isinstance(devices, dict)
