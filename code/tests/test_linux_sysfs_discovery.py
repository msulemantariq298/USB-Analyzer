"""Linux USB discovery against realistic sysfs/procfs fixture trees (see test_linux_sysfs_tree.py).

Fixture-based only: pyudev, netlink, evdev, LUKS and LVM were NOT exercised on real Linux
hardware by these tests.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.test_linux_sysfs_tree import COLON_ESCAPE, PCI_XHCI, SysfsTree, UsbIface
from usb_analyzer.device_monitor import linux as linux_mod
from usb_analyzer.device_monitor.linux import (
    LinuxUdevProvider,
    _block_matches_device,
    _collect_sysfs_interfaces,
    build_usb_ownership_index,
    enumerate_sysfs_devices,
    parse_mountinfo,
    parse_proc_mounts,
    probe_linux_discovery_capability,
    resolve_block_device_usb_port,
    resolve_input_event_usb_device_id,
    resolve_usb_block_stack,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "sysfs"
RECEIVER_ID = "USB/1-2/VID_046D&PID_C52B/RCV0001"


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SysfsTree:
    monkeypatch.setattr(linux_mod, "_COLON_ESCAPE", COLON_ESCAPE)
    return SysfsTree(root=tmp_path / "linux_root")


class _FakeUdevDevice:
    def __init__(self, sys_name: str, sys_path: Path, props: dict[str, Any] | None = None) -> None:
        self.sys_name = sys_name
        self.sys_path = str(sys_path)
        self._props = props or {}
        self.attributes: dict[str, Any] = {}

    def get(self, key: str, default: Any = None) -> Any:
        return self._props.get(key, default)


def _pyudev_provider(tree: SysfsTree, devices: list[_FakeUdevDevice]) -> LinuxUdevProvider:
    provider = LinuxUdevProvider(layout=tree.layout)
    provider._udev_context = SimpleNamespace(list_devices=lambda **_kw: list(devices))
    return provider


def _udev_devices_for(tree: SysfsTree) -> list[_FakeUdevDevice]:
    """What pyudev yields for subsystem=usb, DEVTYPE=usb_device: canonical /sys/devices paths."""
    return [_FakeUdevDevice(port, tree.path(vpath)) for port, vpath in sorted(tree.usb_paths.items())]


def _build_receiver(tree: SysfsTree) -> None:
    tree.usb_device(
        "1-2",
        vid="046d",
        pid="c52b",
        serial="RCV0001",
        manufacturer="Logitech",
        product="USB Receiver",
        interfaces=[
            UsbIface("03", "01", "01", None),  # MI_00 boot keyboard
            UsbIface("03", "01", "02", None),  # MI_01 boot mouse
            UsbIface("03", "00", "00", None),  # MI_02 vendor HID++
        ],
    )
    tree.input_event("1-2", 0, "0003:046D:C52B.0001", 5, 3)
    tree.input_event("1-2", 1, "0003:046D:C52B.0002", 6, 4)


# ---------------------------------------------------------------------------
# NEW-04: interface enumeration on canonical paths
# ---------------------------------------------------------------------------


def test_pyudev_canonical_path_enumerates_composite_receiver_interfaces(tree: SysfsTree) -> None:
    _build_receiver(tree)
    tree.write_mount_tables()
    # The root hub and an interface node are yielded too; both must be ignored.
    udev = _udev_devices_for(tree) + [
        _FakeUdevDevice("1-2:1.0", tree.path(f"{tree.usb_paths['1-2']}/1-2:1.0")),
    ]
    devices = _pyudev_provider(tree, udev).list_devices()

    assert list(devices) == [RECEIVER_ID]
    receiver = devices[RECEIVER_ID]
    assert receiver.hardware_ids == (
        "USB\\VID_046D&PID_C52B",
        "USB\\VID_046D&PID_C52B&MI_00",
        "USB\\VID_046D&PID_C52B&MI_01",
        "USB\\VID_046D&PID_C52B&MI_02",
    )
    assert receiver.pnp_class == "Human Interface Device (HID)"
    assert receiver.provenance["inventory_source"] == "linux_pyudev"
    assert receiver.provenance["usb_interfaces"] == "1-2:1.0=03/01/01,1-2:1.1=03/01/02,1-2:1.2=03/00/00"
    assert receiver.provenance["input_events"] == "event3,event4"
    assert receiver.device_type == "Keyboard & Mouse"


def test_collect_interfaces_from_device_dir_and_exact_port_match(tree: SysfsTree) -> None:
    tree.usb_device("1-1", vid="0951", pid="1666", interfaces=[UsbIface("08", "06", "50")])
    tree.usb_device("1-10", vid="1234", pid="5678", interfaces=[UsbIface("03", "01", "01")])
    device_dir = tree.path(tree.usb_paths["1-1"])

    descriptors, tags = _collect_sysfs_interfaces(device_dir, "1-1")
    assert [d["class"] for d in descriptors] == ["08"]
    assert tags == ("00",)

    # The old bug: passing the parent (usb1) of a canonical device path found nothing; the
    # parent form must now look into the named child device directory instead.
    descriptors_from_parent, _ = _collect_sysfs_interfaces(device_dir.parent, "1-1")
    assert [d["class"] for d in descriptors_from_parent] == ["08"]
    # "1-1" never picks up "1-10:1.0".
    assert all(d["sysfs_name"].startswith("1-1:") for d in descriptors_from_parent)


def test_sysfs_bus_view_mirrored_without_symlinks(tree: SysfsTree) -> None:
    _build_receiver(tree)
    tree.usb_device("1-1", vid="0951", pid="1666", serial="KS01", product="DataTraveler 3.0",
                    interfaces=[UsbIface("08", "06", "50")])
    tree.mirror_bus_view()
    tree.write_mount_tables()

    devices = enumerate_sysfs_devices(layout=tree.layout)
    assert sorted(devices) == ["USB/1-1/VID_0951&PID_1666/KS01", RECEIVER_ID]
    assert devices[RECEIVER_ID].hardware_ids[1:] == (
        "USB\\VID_046D&PID_C52B&MI_00",
        "USB\\VID_046D&PID_C52B&MI_01",
        "USB\\VID_046D&PID_C52B&MI_02",
    )
    assert devices["USB/1-1/VID_0951&PID_1666/KS01"].pnp_class == "Mass Storage"
    assert all(d.provenance["inventory_source"] == "linux_sysfs" for d in devices.values())


def test_sysfs_bus_view_real_symlinks(tree: SysfsTree) -> None:
    _build_receiver(tree)
    tree.link_bus_view()  # skips explicitly when the host cannot create symlinks
    tree.write_mount_tables()

    devices = enumerate_sysfs_devices(layout=tree.layout)
    assert list(devices) == [RECEIVER_ID]
    assert "USB\\VID_046D&PID_C52B&MI_01" in devices[RECEIVER_ID].hardware_ids


def test_root_hubs_excluded_but_spoofed_external_hub_kept(tree: SysfsTree) -> None:
    tree.root_hub(1)
    tree.root_hub(2, controller="/sys/devices/pci0000:00/0000:00:14.0")
    # An external device claiming the Linux Foundation root-hub identity is still a peripheral.
    tree.usb_device("2-1", vid="1d6b", pid="0002", dev_class="09", interfaces=[UsbIface("09", "00", "00")])
    tree.mirror_bus_view()
    tree.write_mount_tables()

    devices = enumerate_sysfs_devices(layout=tree.layout)
    assert list(devices) == ["USB/2-1/VID_1D6B&PID_0002"]
    assert devices["USB/2-1/VID_1D6B&PID_0002"].pnp_class == "USB Hub"

    udev = _udev_devices_for(tree)
    assert {d.sys_name for d in udev} >= {"usb1", "usb2"}
    assert list(_pyudev_provider(tree, udev).list_devices()) == ["USB/2-1/VID_1D6B&PID_0002"]


def test_malformed_and_incomplete_records_do_not_crash(tree: SysfsTree) -> None:
    tree.usb_device("1-1", vid="0951", pid="1666", serial="OK1")
    tree.mirror_bus_view()
    bus = tree.path("/sys/bus/usb/devices")
    (bus / "1-4").mkdir()  # enumeration race: attributes not populated yet
    (bus / "1-4" / "idVendor").write_text("0951\n", encoding="utf-8")
    (bus / "1-5").mkdir()
    (bus / "1-5" / "idVendor").write_text("zz!\n", encoding="utf-8")
    (bus / "1-5" / "idProduct").write_text("0001\n", encoding="utf-8")
    (bus / "1-6").write_text("not a directory\n", encoding="utf-8")
    (bus / "usb_controller").mkdir()
    tree.write_mount_tables()

    provider = LinuxUdevProvider(layout=tree.layout)
    provider._udev_context = None
    devices = provider.list_devices()
    assert list(devices) == ["USB/1-1/VID_0951&PID_1666/OK1"]
    status = provider.get_discovery_status()
    assert any(rec.startswith("1-4:") for rec in status["incomplete_records"])
    assert any(rec.startswith("1-5:") for rec in status["incomplete_records"])


def test_hostile_serial_cannot_make_device_unblockable(tree: SysfsTree) -> None:
    from usb_analyzer.policy.enforcement import extract_linux_usb_port

    tree.usb_device("1-3", vid="16c0", pid="05df", serial="../..\\evil/serial")
    tree.mirror_bus_view()
    tree.write_mount_tables()
    devices = enumerate_sysfs_devices(layout=tree.layout)
    (device_id,) = devices
    assert devices[device_id].serial_number == "../..\\evil/serial"
    assert extract_linux_usb_port(device_id) == "1-3"


def test_hub_child_storage_not_attributed_to_hub(tree: SysfsTree) -> None:
    tree.usb_device("1-1", vid="05e3", pid="0608", dev_class="09", product="USB2.0 Hub",
                    interfaces=[UsbIface("09", "00", "00")])
    tree.usb_storage("1-1.2", "sdb", major_minor="8:16", partitions={"sdb1": "8:17"},
                     vid="0781", pid="5583", serial="SD123")
    tree.mount("/dev/sdb1", "/media/user/SANDISK", major_minor="8:17", fstype="vfat")
    tree.write_mount_tables()

    devices = _pyudev_provider(tree, _udev_devices_for(tree)).list_devices()
    hub = devices["USB/1-1/VID_05E3&PID_0608"]
    stick = devices["USB/1-1.2/VID_0781&PID_5583/SD123"]
    assert hub.volume_paths == ()
    assert stick.volume_paths == ("/media/user/SANDISK",)
    assert stick.parent_device_id == hub.device_id
    assert stick.provenance["block_devices"] == "sdb,sdb1"


# ---------------------------------------------------------------------------
# NEW-11: exact block / device-mapper relationships
# ---------------------------------------------------------------------------


def _build_storage_world(tree: SysfsTree) -> None:
    # Host NVMe (root fs + a host LUKS volume dm-10) and host SATA disk.
    tree.host_disk("/sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0", "nvme0n1",
                   major_minor="259:0", partitions={"nvme0n1p1": "259:1", "nvme0n1p2": "259:2", "nvme0n1p3": "259:3",
                                                    "nvme0n1p4": "259:4"})
    tree.host_disk("/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block", "sda",
                   major_minor="8:0", partitions={"sda1": "8:1"})
    # USB stick 1-1: LUKS on sdb1 -> dm-1 ("luks-usb").
    tree.usb_storage("1-1", "sdb", major_minor="8:16", partitions={"sdb1": "8:17"},
                     vid="0951", pid="1666", serial="KS01", product="DataTraveler 3.0")
    # USB disk 1-3: LVM PV on sdc1 -> dm-2 ("vg_usb-lv_data"); sdc2 + host nvme0n1p4 -> dm-3 (mixed VG).
    tree.usb_storage("1-3", "sdc", major_minor="8:32", partitions={"sdc1": "8:33", "sdc2": "8:34"},
                     vid="0bc2", pid="231a", serial="NA8XYZ", product="Expansion")
    # USB disk 1-4: LVM on LUKS: sdd1 -> dm-4 (CRYPT) -> dm-5 (LVM).
    tree.usb_storage("1-4", "sdd", major_minor="8:48", partitions={"sdd1": "8:49"},
                     vid="04e8", pid="61f5", serial="S6XNNS0", product="Portable SSD T5")
    tree.dm("dm-1", major_minor="253:1", dm_name="luks-usb", uuid="CRYPT-LUKS2-0f1e2d3c-luks-usb", slaves=["sdb1"])
    tree.dm("dm-10", major_minor="253:10", dm_name="luks-home", uuid="CRYPT-LUKS2-aa55-luks-home", slaves=["nvme0n1p3"])
    tree.dm("dm-2", major_minor="253:2", dm_name="vg_usb-lv_data", uuid="LVM-abcDEF", slaves=["sdc1"])
    tree.dm("dm-3", major_minor="253:3", dm_name="vg_mixed-lv", uuid="LVM-mixed", slaves=["sdc2", "nvme0n1p4"])
    tree.dm("dm-4", major_minor="253:4", dm_name="luks-ssd", uuid="CRYPT-LUKS2-77-luks-ssd", slaves=["sdd1"])
    tree.dm("dm-5", major_minor="253:5", dm_name="vg_ssd-lv_root", uuid="LVM-ssdroot", slaves=["dm-4"])

    tree.mount("/dev/mapper/luks-home", "/home", major_minor="253:10")
    tree.mount("/dev/sda1", "/srv/data", major_minor="8:1")
    tree.mount("/dev/mapper/luks-usb", "/media/user/USB Vault", major_minor="253:1")
    tree.mount("/dev/mapper/luks-usb", "/srv/bind-sub", major_minor="253:1", root="/projects")
    tree.mount("/dev/mapper/vg_usb-lv_data", "/media/user/lv data", major_minor="253:2", fstype="xfs")
    tree.mount("/dev/mapper/vg_mixed-lv", "/mnt/mixed", major_minor="253:3")
    tree.mount("/dev/mapper/vg_ssd-lv_root", "/media/user/ssd", major_minor="253:5")


def _ids(devices: dict[str, Any]) -> dict[str, Any]:
    return {d.port_location: d for d in devices.values()}


@pytest.mark.parametrize("table", ["mountinfo", "mounts"])
def test_usb_volumes_luks_lvm_and_host_isolation(tree: SysfsTree, table: str) -> None:
    _build_storage_world(tree)
    tree.write_mount_tables(mountinfo=table == "mountinfo", mounts=True)

    provider = _pyudev_provider(tree, _udev_devices_for(tree))
    by_port = _ids(provider.list_devices())

    if table == "mountinfo":
        # mountinfo exposes the bind root (/projects), so the subdirectory bind mount is skipped.
        assert by_port["1-1"].volume_paths == ("/media/user/USB Vault",)
    else:
        # /proc/mounts has no root field: a bind mount is indistinguishable from a second mount.
        assert by_port["1-1"].volume_paths == ("/media/user/USB Vault", "/srv/bind-sub")
    assert by_port["1-1"].provenance["block_stack"] == "dm-1:CRYPT"
    assert by_port["1-3"].volume_paths == ("/media/user/lv data",)
    assert by_port["1-3"].provenance["mixed_block_holders"] == "dm-3"
    assert by_port["1-4"].volume_paths == ("/media/user/ssd",)
    assert by_port["1-4"].provenance["block_devices"] == "dm-4,dm-5,sdd,sdd1"

    every_usb_volume = {p for d in by_port.values() for p in d.volume_paths}
    for host_mount in ("/home", "/srv/data", "/mnt/mixed", "/"):
        assert host_mount not in every_usb_volume
    status = provider.get_discovery_status()
    assert status["mount_table_source"] == table
    assert "dm-3" in status["mixed_block_holders"]


def test_dm1_never_matches_dm10(tree: SysfsTree) -> None:
    _build_storage_world(tree)
    # /proc/mounts using kernel names only (no device numbers): dm-10 is the host volume.
    tree.write_mount_tables(mountinfo=False, mounts=False)
    proc_mounts = tree.path("/proc/mounts")
    proc_mounts.parent.mkdir(parents=True, exist_ok=True)
    proc_mounts.write_text(
        "/dev/dm-10 /home ext4 rw 0 0\n/dev/dm-1 /media/usb ext4 rw 0 0\n", encoding="utf-8"
    )
    by_port = _ids(_pyudev_provider(tree, _udev_devices_for(tree)).list_devices())
    assert by_port["1-1"].volume_paths == ("/media/usb",)

    assert _block_matches_device("/dev/dm-10", "dm-1") is False
    assert _block_matches_device("/dev/dm-1", "dm-1") is True
    assert _block_matches_device("/dev/sdab1", "sda") is False
    assert _block_matches_device("/dev/sda1", "sda") is False  # partitions are enumerated explicitly


def test_block_stack_resolution_and_reverse_lookup(tree: SysfsTree) -> None:
    _build_storage_world(tree)
    tree.mirror_bus_view()
    disks = {"sdc": tree.path(tree.block_paths["sdc"])}
    owned, mixed = resolve_usb_block_stack(disks, tree.layout)
    assert sorted(owned) == ["dm-2", "sdc", "sdc1", "sdc2"]
    assert mixed == ["dm-3"]

    index = build_usb_ownership_index(tree.layout)
    assert index["dm-1"] == "1-1"
    assert index["dm-5"] == "1-4"
    assert "dm-10" not in index and "nvme0n1p3" not in index and "sda1" not in index and "dm-3" not in index

    assert resolve_block_device_usb_port("/dev/sdb1", tree.layout) == "1-1"
    assert resolve_block_device_usb_port("dm-5", tree.layout) == "1-4"
    assert resolve_block_device_usb_port("dm-10", tree.layout) is None
    assert resolve_block_device_usb_port("nvme0n1p2", tree.layout) is None
    assert resolve_block_device_usb_port("../etc", tree.layout) is None


def test_reverse_lookup_through_class_block_symlinks(tree: SysfsTree) -> None:
    _build_storage_world(tree)
    tree.link_class_block()  # skips explicitly without symlink privilege
    assert resolve_block_device_usb_port("sdb1", tree.layout) == "1-1"
    assert resolve_block_device_usb_port("sdc1", tree.layout) == "1-3"
    assert resolve_block_device_usb_port("dm-1", tree.layout) == "1-1"
    assert resolve_block_device_usb_port("dm-3", tree.layout) is None  # spans USB + NVMe
    assert resolve_block_device_usb_port("sda1", tree.layout) is None


def test_dev_mapper_symlink_resolves_to_dm_node(tree: SysfsTree) -> None:
    _build_storage_world(tree)
    tree.mkdir("/dev/mapper")
    tree.path("/dev/dm-1").write_text("", encoding="utf-8")  # stands in for the block special file
    tree.require_link("/dev/mapper/renamed-usb", "/dev/dm-1")
    proc = tree.path("/proc/mounts")
    proc.parent.mkdir(parents=True, exist_ok=True)
    proc.write_text("/dev/mapper/renamed-usb /media/renamed ext4 rw 0 0\n", encoding="utf-8")
    by_port = _ids(_pyudev_provider(tree, _udev_devices_for(tree)).list_devices())
    assert by_port["1-1"].volume_paths == ("/media/renamed",)


# ---------------------------------------------------------------------------
# Mount table parsing
# ---------------------------------------------------------------------------


def test_parse_static_mountinfo_fixture() -> None:
    entries = parse_mountinfo((FIXTURE_DIR / "mountinfo_usb_stack.txt").read_text(encoding="utf-8"))
    by_mp = {e.mount_point: e for e in entries}
    vault = by_mp["/media/user/USB Vault"]
    assert vault.source == "/dev/mapper/luks-usb"
    assert vault.major_minor == "253:1"
    assert vault.root == "/"
    tabbed = by_mp["/media/user/tab\there\\back"]
    assert tabbed.fstype == "vfat"
    assert tabbed.source == "/dev/sdb1"
    bind = by_mp["/srv/bind sub"]
    assert bind.root == "/projects/a b"
    assert "/proc" in by_mp
    # malformed line (no separator) is skipped, optional fields of any count are tolerated
    assert all(e.mount_point != "garbage" for e in entries)
    assert by_mp["/media/multi"].fstype == "exfat"


def test_parse_proc_mounts_escapes() -> None:
    entries = parse_proc_mounts("/dev/sdb1 /media/a\\040b vfat rw 0 0\nbroken\n")
    assert [(e.source, e.mount_point, e.fstype) for e in entries] == [("/dev/sdb1", "/media/a b", "vfat")]


# ---------------------------------------------------------------------------
# HID / evdev USB parent resolution
# ---------------------------------------------------------------------------


def test_input_event_resolves_to_inventory_device_id(tree: SysfsTree) -> None:
    _build_receiver(tree)
    tree.usb_device("1-1", vid="0951", pid="1666", serial="KS01")
    tree.mirror_bus_view()
    tree.write_mount_tables()
    inventory = enumerate_sysfs_devices(layout=tree.layout)
    assert resolve_input_event_usb_device_id("/dev/input/event3", tree.layout) == RECEIVER_ID
    assert resolve_input_event_usb_device_id("event4", tree.layout) == RECEIVER_ID
    assert RECEIVER_ID in inventory
    assert resolve_input_event_usb_device_id("/dev/input/event0", tree.layout) is None  # i8042 / not USB
    assert resolve_input_event_usb_device_id("/dev/input/mouse0", tree.layout) is None


def test_input_event_resolves_through_class_input_symlink(tree: SysfsTree) -> None:
    _build_receiver(tree)
    vpath = f"{tree.usb_paths['1-2']}/1-2:1.0/0003:046D:C52B.0001/input/input5/event3"
    tree.require_link("/sys/class/input/event3", vpath)
    assert resolve_input_event_usb_device_id("/dev/input/event3", tree.layout) == RECEIVER_ID


# ---------------------------------------------------------------------------
# Degraded / non-root honesty
# ---------------------------------------------------------------------------


def test_unreadable_attributes_report_degraded(tree: SysfsTree, monkeypatch: pytest.MonkeyPatch) -> None:
    tree.usb_device("1-1", vid="0951", pid="1666", serial="KS01")
    tree.mirror_bus_view()
    tree.write_mount_tables()
    provider = LinuxUdevProvider(layout=tree.layout)
    provider._udev_context = None
    provider.list_devices()
    assert provider.get_discovery_status()["status"] == "ACTIVE"

    original = Path.read_text

    def _deny(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name in {"authorized", "mountinfo", "mounts"}:
            raise PermissionError(13, "Permission denied", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _deny)
    devices = provider.list_devices()
    (device,) = devices.values()
    assert device.status == "Unknown"  # never claims "Authorized" when it could not read the attribute
    status = provider.get_discovery_status()
    assert status["status"] == "DEGRADED"
    assert status["unreadable_count"] >= 1
    assert status["mount_table_source"] == "unavailable"
    assert "mount table unreadable" in status["detail"]


def test_missing_sysfs_reports_unavailable(tmp_path: Path) -> None:
    provider = LinuxUdevProvider(sysfs_root=tmp_path / "no_sysfs")
    provider._udev_context = None
    assert provider.list_devices() == {}
    assert provider.get_discovery_status()["status"] == "UNAVAILABLE"


def test_probe_reports_unreadable_evdev_nodes(tree: SysfsTree, monkeypatch: pytest.MonkeyPatch) -> None:
    tree.usb_device("1-1", vid="0951", pid="1666")
    tree.mirror_bus_view()
    tree.write_mount_tables()
    input_dir = tree.mkdir("/dev/input")
    for name in ("event0", "event3", "mouse0"):
        (input_dir / name).write_text("", encoding="utf-8")

    real_access = linux_mod.os.access
    monkeypatch.setattr(
        linux_mod.os,
        "access",
        lambda p, mode: False if Path(p).name == "event3" else real_access(p, mode),
    )
    probe = probe_linux_discovery_capability(tree.layout)
    assert probe["input_event_nodes"] == 2
    assert probe["input_event_nodes_readable"] == 1
    assert probe["evdev_access"] == "partial"
    assert probe["status"] == "DEGRADED"
    assert "unreadable" in probe["detail"]


def test_wait_for_change_without_netlink_polls(tmp_path: Path) -> None:
    import threading

    provider = LinuxUdevProvider(sysfs_root=tmp_path)
    provider._pyudev_mod = None
    stop = threading.Event()
    assert provider.wait_for_change(0.01, stop_event=stop) is False
    assert provider.get_discovery_status()["netlink_events"] is False


def test_wait_for_change_debounces_event_burst(tmp_path: Path) -> None:
    import socket
    import threading

    # A socketpair stands in for the netlink socket (select() on Windows only accepts sockets).
    left, right = socket.socketpair()
    try:
        queue = ["usb add 1-1", "usb add 1-1:1.0", "block add sdb", "block add sdb1"]

        class _FakeMonitor:
            def fileno(self) -> int:
                return left.fileno()

            def poll(self, timeout: float = 0) -> Any:
                del timeout
                if queue:
                    return queue.pop(0)
                left.setblocking(False)
                try:
                    left.recv(64)  # consume the readiness byte like libudev consumes the datagram
                except BlockingIOError:
                    pass
                return None

        provider = LinuxUdevProvider(sysfs_root=tmp_path)
        provider._udev_monitor = _FakeMonitor()
        right.send(b"x")
        stop = threading.Event()
        assert provider.wait_for_change(1.0, stop_event=stop, debounce_seconds=0.01) is True
        assert queue == []  # whole burst drained into one re-enumeration
        assert provider.wait_for_change(0.05, stop_event=stop) is False
    finally:
        left.close()
        right.close()


def test_main_module_constructs_default_layout() -> None:
    provider = LinuxUdevProvider()
    assert provider.layout.usb_devices_dir == Path("/sys/bus/usb/devices")
    assert provider.layout.mountinfo_path == Path("/proc/self/mountinfo")
    assert str(PCI_XHCI).startswith("/sys/devices/")
