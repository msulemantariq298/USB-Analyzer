from pathlib import Path

from usb_analyzer.device_monitor.linux import (
    LinuxUdevProvider,
    _block_matches_device,
    _classify_usb_classes,
    enumerate_sysfs_devices,
)
from usb_analyzer.policy.enforcement import LinuxSysfsBlocker, extract_linux_usb_port


def test_linux_sysfs_enumeration(tmp_path: Path):
    sysfs_root = tmp_path / "sys_bus_usb_devices"
    sysfs_root.mkdir()

    # Create mock USB flash drive device folder: 1-1
    dev1 = sysfs_root / "1-1"
    dev1.mkdir()
    (dev1 / "idVendor").write_text("0951\n")
    (dev1 / "idProduct").write_text("1666\n")
    (dev1 / "serial").write_text("SN09511666TEST\n")
    (dev1 / "manufacturer").write_text("Kingston\n")
    (dev1 / "product").write_text("DataTraveler 3.0\n")
    (dev1 / "bDeviceClass").write_text("08\n")
    (dev1 / "authorized").write_text("1\n")

    # Create mock HID Keyboard: 1-2
    dev2 = sysfs_root / "1-2"
    dev2.mkdir()
    (dev2 / "idVendor").write_text("046D\n")
    (dev2 / "idProduct").write_text("C31C\n")
    (dev2 / "serial").write_text("LOGIKBD_99\n")
    (dev2 / "manufacturer").write_text("Logitech\n")
    (dev2 / "product").write_text("USB Keyboard\n")
    (dev2 / "bDeviceClass").write_text("03\n")
    (dev2 / "authorized").write_text("1\n")

    # Root hub (should be skipped) and folder missing idVendor/idProduct
    root_hub = sysfs_root / "usb1"
    root_hub.mkdir()
    (root_hub / "idVendor").write_text("1d6b\n")
    (root_hub / "idProduct").write_text("0002\n")
    (root_hub / "bDeviceClass").write_text("09\n")
    (sysfs_root / "usb_controller").mkdir()

    devices = enumerate_sysfs_devices(sysfs_root)
    assert len(devices) == 2

    kingston_id = "USB/1-1/VID_0951&PID_1666/SN09511666TEST"
    assert kingston_id in devices
    k_dev = devices[kingston_id]
    assert k_dev.manufacturer == "Kingston"
    assert k_dev.name == "DataTraveler 3.0"
    assert k_dev.pnp_class == "Mass Storage"
    assert k_dev.serial_number == "SN09511666TEST"
    assert k_dev.port_location == "1-1"
    assert k_dev.status == "Authorized"

    logi_id = "USB/1-2/VID_046D&PID_C31C/LOGIKBD_99"
    assert logi_id in devices
    l_dev = devices[logi_id]
    assert l_dev.name == "USB Keyboard"
    assert l_dev.pnp_class == "Human Interface Device (HID)"
    assert l_dev.device_type == "Keyboard"

    provider = LinuxUdevProvider(sysfs_root=sysfs_root)
    provider._udev_context = None
    res = provider.list_devices()
    assert len(res) == 2


def test_linux_sysfs_enumeration_hub_topology_and_interface_class(tmp_path: Path, monkeypatch):
    sysfs_root = tmp_path / "sysfs_hub"
    sysfs_root.mkdir()

    hub = sysfs_root / "1-1"
    hub.mkdir()
    (hub / "idVendor").write_text("1A86\n")
    (hub / "idProduct").write_text("8098\n")
    (hub / "product").write_text("Generic USB Hub\n")
    (hub / "bDeviceClass").write_text("09\n")
    (hub / "authorized").write_text("1\n")

    child = sysfs_root / "1-1.2"
    child.mkdir()
    (child / "idVendor").write_text("046D\n")
    (child / "idProduct").write_text("C077\n")
    (child / "product").write_text("USB Optical Mouse\n")
    (child / "bDeviceClass").write_text("00\n")
    (child / "authorized").write_text("1\n")

    # Simulate Linux sysfs 1-1.2:1.0 interface directory without creating NTFS-invalid colon dir on Windows
    def fake_collect(_root: Path, port_name: str):
        if port_name == "1-1.2":
            return (
                [{"class": "03", "subclass": "01", "protocol": "02", "name": "HID Mouse"}],
                ("00",),
            )
        return ([], ())

    monkeypatch.setattr("usb_analyzer.device_monitor.linux._collect_sysfs_interfaces", fake_collect)

    devices = enumerate_sysfs_devices(sysfs_root)
    hub_id = "USB/1-1/VID_1A86&PID_8098"
    mouse_id = "USB/1-1.2/VID_046D&PID_C077"
    assert hub_id in devices
    assert mouse_id in devices
    assert devices[mouse_id].parent_device_id == hub_id
    assert devices[mouse_id].port_location == "1-1.2"
    assert devices[mouse_id].serial_number is None
    assert devices[mouse_id].confidence < 1.0
    assert devices[mouse_id].pnp_class == "Human Interface Device (HID)"
    assert devices[mouse_id].device_type == "Mouse"

    pnp_cls, sub_names, _ = _classify_usb_classes(
        "00",
        [{"class": "03", "subclass": "01", "protocol": "01", "name": None}],
    )
    assert pnp_cls == "Human Interface Device (HID)"
    assert "HID Keyboard Device" in sub_names


def test_linux_sysfs_blocker_real_ids_non_collision_and_validation(tmp_path: Path):
    sysfs_root = tmp_path / "sysfs_blocker_test"
    sysfs_root.mkdir()

    for port_name in ("1", "1-1", "1-10"):
        folder = sysfs_root / port_name
        folder.mkdir()
        (folder / "authorized").write_text("1\n")

    blocker = LinuxSysfsBlocker(sysfs_root=str(sysfs_root), dry_run=False)

    # Real Linux provider ID format parses port "1-1" cleanly without colliding with "1" or "1-10"
    real_id = "USB/1-1/VID_0951&PID_1666/SN09511666TEST"
    assert extract_linux_usb_port(real_id) == "1-1"
    success, msg = blocker.disable_device(real_id)
    assert success is True
    assert "Written 0" in msg
    assert (sysfs_root / "1-1" / "authorized").read_text().strip() == "0"
    assert (sysfs_root / "1" / "authorized").read_text().strip() == "1"
    assert (sysfs_root / "1-10" / "authorized").read_text().strip() == "1"

    # Re-enable works cleanly too
    ok_enable, _ = blocker.enable_device("1-1")
    assert ok_enable is True
    assert (sysfs_root / "1-1" / "authorized").read_text().strip() == "1"

    # Missing port fails cleanly
    ok_missing, msg_missing = blocker.disable_device("USB/1-9/VID_0951&PID_1666/SN_MISSING")
    assert ok_missing is False
    assert "not found" in msg_missing.lower()

    # Non-USB, root hub, and path traversal IDs are strictly refused
    for invalid_id in (
        "PCI/0000:00:1f.6",
        "nvme0n1",
        "usb1",
        "../etc/passwd",
        "USB/../../etc/authorized",
        "USB\\VID_0951&PID_1666\\SN09511666TEST",
        "1-1:1.0",
    ):
        assert extract_linux_usb_port(invalid_id) is None
        ok_bad, msg_bad = blocker.disable_device(invalid_id)
        assert ok_bad is False
        assert "refused" in msg_bad.lower()


def test_block_matches_device_avoids_prefix_collision() -> None:
    assert _block_matches_device("/dev/sda1", "sda") is True
    assert _block_matches_device("/dev/sda", "sda") is True
    assert _block_matches_device("/dev/nvme0n1p1", "nvme0n1") is True
    assert _block_matches_device("/dev/sdab1", "sda") is False


def test_linux_luks_holder_mount_lookup_and_netlink_wait(tmp_path: Path, monkeypatch) -> None:
    from usb_analyzer.device_monitor import linux as linux_mod

    fake_sys_block = tmp_path / "sys_class_block"
    holders = fake_sys_block / "sdb" / "sdb1" / "holders"
    holders.mkdir(parents=True)
    (holders / "dm-0").mkdir()
    dm_dir = fake_sys_block / "dm-0" / "dm"
    dm_dir.mkdir(parents=True)
    (dm_dir / "name").write_text("luks_usb_vault\n", encoding="utf-8")

    usb_sysfs = tmp_path / "sys_usb" / "1-3"
    (usb_sysfs / "block" / "sdb").mkdir(parents=True)

    fake_mounts = tmp_path / "mounts"
    fake_mounts.write_text("/dev/mapper/luks_usb_vault /media/user/Vault\\040USB ext4 rw 0 0\n", encoding="utf-8")

    orig_path = linux_mod.Path

    def mapped_path(p: str | Path) -> Path:
        s = str(p)
        if s == "/proc/mounts":
            return fake_mounts
        if s == "/sys/class/block":
            return fake_sys_block
        return orig_path(p)

    monkeypatch.setattr(linux_mod, "Path", mapped_path)
    mounts = linux_mod._find_mount_points_for_sysfs(usb_sysfs)
    assert "/media/user/Vault USB" in mounts
