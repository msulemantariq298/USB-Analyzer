from pathlib import Path

from usb_analyzer.core.contracts import EnforcementStatus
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


def test_block_matches_device_is_exact_not_prefix() -> None:
    # NEW-11: the old helper treated any digit/"p<digit>" suffix as a match, so /dev/dm-10
    # matched dm-1 and a host volume could be attributed to a USB device. Partitions and
    # holders are now enumerated explicitly from sysfs, so matching is exact by kernel name.
    assert _block_matches_device("/dev/sda", "sda") is True
    assert _block_matches_device("/dev/sda1", "sda1") is True
    assert _block_matches_device("/dev/dm-1", "dm-1") is True
    assert _block_matches_device("/dev/dm-10", "dm-1") is False
    assert _block_matches_device("/dev/sda1", "sda") is False
    assert _block_matches_device("/dev/nvme0n1p1", "nvme0n1") is False
    assert _block_matches_device("/dev/sdab1", "sda") is False
    assert _block_matches_device("", "sda") is False


def test_linux_luks_holder_mount_lookup(tmp_path: Path, monkeypatch) -> None:
    """LUKS on a USB partition: sdb1 -> holders/dm-0 whose slaves/ is exactly sdb1."""
    from tests.test_linux_sysfs_tree import COLON_ESCAPE, SysfsTree
    from usb_analyzer.device_monitor import linux as linux_mod

    monkeypatch.setattr(linux_mod, "_COLON_ESCAPE", COLON_ESCAPE)
    tree = SysfsTree(root=tmp_path / "root")
    usb_vpath = tree.usb_storage("1-3", "sdb", major_minor="8:16", partitions={"sdb1": "8:17"},
                                 vid="0951", pid="1666", serial="SN1")
    tree.dm("dm-0", major_minor="253:0", dm_name="luks_usb_vault", uuid="CRYPT-LUKS2-1234-luks_usb_vault",
            slaves=["sdb1"])
    # dm-10 is a host volume whose name shares the "dm-1" prefix family; it must never leak in.
    tree.host_disk("/sys/devices/pci0000:00/0000:00:1d.0/nvme/nvme0", "nvme0n1", major_minor="259:0",
                   partitions={"nvme0n1p1": "259:1"})
    tree.dm("dm-10", major_minor="253:10", dm_name="luks_home", uuid="CRYPT-LUKS2-99-luks_home",
            slaves=["nvme0n1p1"])
    tree.mount("/dev/mapper/luks_usb_vault", "/media/user/Vault USB", major_minor="253:0")
    tree.mount("/dev/mapper/luks_home", "/home", major_minor="253:10")
    tree.write_mount_tables()

    device_dir = tree.path(tree.usb_paths["1-3"])
    assert usb_vpath.endswith("/block/sdb")
    mounts = linux_mod._find_mount_points_for_sysfs(device_dir, tree.layout)
    assert mounts == {"/media/user/Vault USB"}

    # Holder without a verifiable slaves/ relationship is not attributed (was attributed before).
    import shutil

    shutil.rmtree(tree.path("/sys/devices/virtual/block/dm-0/slaves"))
    assert linux_mod._find_mount_points_for_sysfs(device_dir, tree.layout) == set()


def _blocker_fixture(tmp_path: Path) -> tuple[LinuxSysfsBlocker, Path]:
    sysfs_root = tmp_path / "sysfs_usb"
    port_dir = sysfs_root / "1-3"
    port_dir.mkdir(parents=True)
    auth_file = port_dir / "authorized"
    auth_file.write_text("1\n", encoding="utf-8")
    return LinuxSysfsBlocker(sysfs_root=str(sysfs_root), dry_run=False), auth_file


DEV_ID = "USB/1-3/VID_0951&PID_1666/SN1"


def test_sysfs_blocker_result_success_and_unblock(tmp_path: Path) -> None:
    blocker, auth_file = _blocker_fixture(tmp_path)
    res = blocker.disable_device_result(DEV_ID)
    assert res.status == EnforcementStatus.BLOCKED_ACTIVE_PORT
    assert res.succeeded and res.device_id == DEV_ID
    assert auth_file.read_text(encoding="utf-8").strip() == "0"
    res_on = blocker.enable_device_result(DEV_ID)
    assert res_on.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT
    assert auth_file.read_text(encoding="utf-8").strip() == "1"


def test_sysfs_blocker_result_permission_denied(tmp_path: Path, monkeypatch) -> None:
    blocker, auth_file = _blocker_fixture(tmp_path)
    original = Path.write_text

    def _deny(self: Path, *args, **kwargs):
        if self == auth_file:
            raise PermissionError(13, "Permission denied", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", _deny)
    res = blocker.disable_device_result(DEV_ID)
    assert res.status == EnforcementStatus.BLOCK_REQUIRES_ELEVATION
    assert not res.succeeded
    assert blocker.disable_device(DEV_ID)[0] is False
    assert "sysfs write error" in blocker.disable_device(DEV_ID)[1].lower()
    assert blocker.enable_device_result(DEV_ID).status == EnforcementStatus.UNBLOCK_FAILED


def test_sysfs_blocker_result_missing_node_and_invalid_id(tmp_path: Path) -> None:
    blocker, _ = _blocker_fixture(tmp_path)
    missing = blocker.disable_device_result("USB/1-9/VID_0951&PID_1666/SN_MISSING")
    assert missing.status == EnforcementStatus.UNAVAILABLE
    assert "not found" in missing.message.lower()
    invalid = blocker.disable_device_result("../etc/passwd")
    assert invalid.status == EnforcementStatus.UNAVAILABLE
    assert "refused" in invalid.message.lower()


def test_sysfs_blocker_result_readback_mismatch_is_unverified(tmp_path: Path, monkeypatch) -> None:
    blocker, auth_file = _blocker_fixture(tmp_path)
    original = Path.write_text
    # Kernel accepted the write call but the attribute still reads "1" (e.g. driver refused).
    monkeypatch.setattr(Path, "write_text", lambda self, *a, **k: 2 if self == auth_file else original(self, *a, **k))
    res = blocker.disable_device_result(DEV_ID)
    assert res.status == EnforcementStatus.UNVERIFIED
    assert not res.succeeded
    assert "verification failed" in res.message.lower()
    assert blocker.disable_device(DEV_ID)[0] is False


def test_sysfs_blocker_result_dry_run_is_unverified(tmp_path: Path) -> None:
    _, auth_file = _blocker_fixture(tmp_path)
    dry = LinuxSysfsBlocker(sysfs_root=str(auth_file.parent.parent), dry_run=True)
    res = dry.disable_device_result(DEV_ID)
    assert res.status == EnforcementStatus.UNVERIFIED
    assert not res.succeeded
    assert auth_file.read_text(encoding="utf-8").strip() == "1"
    ok, msg = dry.disable_device(DEV_ID)  # legacy wrapper keeps its historical dry-run True
    assert ok is True and "[DryRun]" in msg


def test_linux_udev_provider_wait_for_change_blocks_on_stop_event_without_monitor(tmp_path: Path) -> None:
    from threading import Event

    provider = LinuxUdevProvider(sysfs_root=tmp_path)
    provider._udev_context = None
    provider._udev_monitor = None

    waits: list[float | None] = []

    class RecordingStopEvent:
        def __init__(self) -> None:
            self._set = False

        def is_set(self) -> bool:
            return self._set

        def wait(self, timeout: float | None = None) -> bool:
            waits.append(timeout)
            return False

    stop_ev = RecordingStopEvent()
    assert provider.wait_for_change(timeout_seconds=0.42, stop_event=stop_ev) is False  # type: ignore[arg-type]
    assert waits == [0.42]

    # Real Event stop signal returns promptly when set
    real_stop = Event()
    real_stop.set()
    assert provider.wait_for_change(timeout_seconds=5.0, stop_event=real_stop) is False
