"""Realistic on-disk Linux sysfs/procfs/devfs fixture trees for Linux discovery tests.

The builder lays out the same hierarchy the kernel exposes:

    /sys/devices/pci0000:00/0000:00:14.0/usb1                      (root hub, devpath 0)
    /sys/devices/pci0000:00/0000:00:14.0/usb1/1-1                  (USB device)
    /sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0          (interface)
    .../1-1/1-1:1.0/host2/target2:0:0/2:0:0:0/block/sdb/sdb1       (disk + partition)
    /sys/devices/virtual/block/dm-0/{dm/name,dm/uuid,slaves/,holders/}
    /sys/bus/usb/devices/1-1  -> ../../../devices/.../usb1/1-1     (symlink view)
    /proc/self/mountinfo, /proc/mounts, /dev/mapper/<name> -> ../dm-0

Host limitations (stated, not hidden):

* NTFS cannot store ':' in file names. On Windows the builder stores ':' as ``%3A`` and the
  tests set ``linux._COLON_ESCAPE`` accordingly; on Linux CI the real names are used.
* Creating symlinks on Windows needs a privilege. ``link()`` returns False when that fails;
  symlink-only tests call ``pytest.skip("symlink privilege unavailable")`` and every behaviour
  is also covered by a non-symlink variant (canonical pyudev paths, mirrored bus view, the
  top-down ownership index).

This is fixture-based verification only; it is not a substitute for a real Linux host.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from usb_analyzer.device_monitor import linux as linux_mod
from usb_analyzer.device_monitor.linux import LinuxSysfsLayout

COLON_ESCAPE = "%3A" if os.name == "nt" else None
PCI_XHCI = "/sys/devices/pci0000:00/0000:00:14.0"


@dataclass
class UsbIface:
    cls: str
    subclass: str
    protocol: str
    name: str | None = None


@dataclass
class SysfsTree:
    root: Path
    escape: str | None = COLON_ESCAPE
    block_paths: dict[str, str] = field(default_factory=dict)  # kernel name -> canonical vpath
    usb_paths: dict[str, str] = field(default_factory=dict)  # port -> canonical vpath
    _next_scsi_host: int = 2
    _mountinfo: list[str] = field(default_factory=list)
    _mounts: list[str] = field(default_factory=list)

    @property
    def layout(self) -> LinuxSysfsLayout:
        return LinuxSysfsLayout.under(self.root)

    # -- path helpers -------------------------------------------------------
    def enc(self, name: str) -> str:
        return name.replace(":", self.escape) if self.escape else name

    def path(self, vpath: str) -> Path:
        parts = [p for p in vpath.strip("/").split("/") if p]
        return self.root.joinpath(*(self.enc(p) for p in parts))

    def mkdir(self, vpath: str) -> Path:
        target = self.path(vpath)
        target.mkdir(parents=True, exist_ok=True)
        return target

    def write(self, vpath: str, **attrs: str | None) -> Path:
        directory = self.mkdir(vpath)
        for key, value in attrs.items():
            if value is None:
                continue
            (directory / key).write_text(f"{value}\n", encoding="utf-8")
        return directory

    def link(self, link_vpath: str, target_vpath: str) -> bool:
        """Create a relative symlink like the kernel's; False when the host forbids it."""
        link = self.path(link_vpath)
        target = self.path(target_vpath)
        link.parent.mkdir(parents=True, exist_ok=True)
        rel = os.path.relpath(target, link.parent)
        try:
            os.symlink(rel, link, target_is_directory=target.is_dir() or not target.exists())
        except (OSError, NotImplementedError):
            return False
        return True

    def require_link(self, link_vpath: str, target_vpath: str) -> None:
        if not self.link(link_vpath, target_vpath):
            pytest.skip("symlink privilege unavailable")

    def name_entry(self, dir_vpath: str, name: str, target_vpath: str | None = None) -> None:
        """Directory entry such as ``holders/dm-0``: a symlink when possible, else a placeholder dir."""
        entry_vpath = f"{dir_vpath}/{name}"
        if target_vpath is not None and self.link(entry_vpath, target_vpath):
            return
        self.mkdir(entry_vpath)

    # -- USB topology -------------------------------------------------------
    def root_hub(self, bus: int = 1, controller: str = PCI_XHCI) -> str:
        vpath = f"{controller}/usb{bus}"
        self.write(
            vpath,
            idVendor="1d6b",
            idProduct="0002",
            bDeviceClass="09",
            devpath="0",
            busnum=str(bus),
            product="xHCI Host Controller",
            manufacturer="Linux 6.8.0 xhci-hcd",
            authorized="1",
            authorized_default="1",
        )
        self.write(f"{vpath}/{bus}-0:1.0", bInterfaceNumber="00", bInterfaceClass="09", bInterfaceSubClass="00",
                   bInterfaceProtocol="00")
        self.usb_paths[f"usb{bus}"] = vpath
        return vpath

    def usb_device(
        self,
        port: str,
        *,
        vid: str,
        pid: str,
        serial: str | None = None,
        manufacturer: str | None = None,
        product: str | None = None,
        dev_class: str = "00",
        authorized: str = "1",
        interfaces: list[UsbIface] | None = None,
        controller: str = PCI_XHCI,
    ) -> str:
        bus = int(port.split("-", 1)[0])
        root_vpath = self.usb_paths.get(f"usb{bus}") or self.root_hub(bus, controller)
        if "." in port:
            parent = self.usb_paths[port.rsplit(".", 1)[0]]
        else:
            parent = root_vpath
        vpath = f"{parent}/{port}"
        self.write(
            vpath,
            idVendor=vid,
            idProduct=pid,
            serial=serial,
            manufacturer=manufacturer,
            product=product,
            bDeviceClass=dev_class,
            authorized=authorized,
            devpath=port.split("-", 1)[1],
            busnum=str(bus),
            bNumInterfaces=f"{len(interfaces or []):2d}",
        )
        for index, iface in enumerate(interfaces or []):
            self.write(
                f"{vpath}/{port}:1.{index}",
                bInterfaceNumber=f"{index:02x}",
                bAlternateSetting=" 0",
                bInterfaceClass=iface.cls,
                bInterfaceSubClass=iface.subclass,
                bInterfaceProtocol=iface.protocol,
                interface=iface.name,
                authorized="1",
            )
        self.usb_paths[port] = vpath
        return vpath

    def usb_storage(
        self,
        port: str,
        disk: str,
        *,
        major_minor: str,
        partitions: dict[str, str] | None = None,
        **device_kwargs: object,
    ) -> str:
        if port not in self.usb_paths:
            self.usb_device(
                port,
                interfaces=[UsbIface("08", "06", "50", None)],
                **device_kwargs,  # type: ignore[arg-type]
            )
        host = self._next_scsi_host
        self._next_scsi_host += 1
        scsi = f"{self.usb_paths[port]}/{port}:1.0/host{host}/target{host}:0:0/{host}:0:0:0"
        self.write(scsi, vendor="Generic", model="Flash Disk", type="0")
        return self._disk(f"{scsi}/block/{disk}", disk, major_minor, partitions, removable="1")

    def host_disk(self, vpath_parent: str, disk: str, *, major_minor: str, partitions: dict[str, str] | None = None) -> str:
        return self._disk(f"{vpath_parent}/{disk}", disk, major_minor, partitions, removable="0")

    def _disk(self, vpath: str, disk: str, major_minor: str, partitions: dict[str, str] | None, removable: str) -> str:
        self.write(vpath, dev=major_minor, removable=removable, size="60437492", ro="0")
        self.mkdir(f"{vpath}/holders")
        self.mkdir(f"{vpath}/slaves")
        self.mkdir(f"{vpath}/queue")
        self.block_paths[disk] = vpath
        for number, (part, part_dev) in enumerate((partitions or {}).items(), start=1):
            part_vpath = f"{vpath}/{part}"
            self.write(part_vpath, dev=part_dev, partition=str(number), start="2048", size="1024000")
            self.mkdir(f"{part_vpath}/holders")
            self.block_paths[part] = part_vpath
        return vpath

    def dm(self, name: str, *, major_minor: str, dm_name: str, uuid: str, slaves: list[str]) -> str:
        vpath = f"/sys/devices/virtual/block/{name}"
        self.write(vpath, dev=major_minor, removable="0", size="1000000", ro="0")
        self.write(f"{vpath}/dm", name=dm_name, uuid=uuid, suspended="0")
        self.mkdir(f"{vpath}/holders")
        self.mkdir(f"{vpath}/slaves")
        self.block_paths[name] = vpath
        for slave in slaves:
            self.name_entry(f"{vpath}/slaves", slave, self.block_paths.get(slave))
            if slave in self.block_paths:
                self.name_entry(f"{self.block_paths[slave]}/holders", name, vpath)
        return vpath

    def input_event(self, port: str, iface_index: int, hid_id: str, input_n: int, event_n: int) -> str:
        vpath = f"{self.usb_paths[port]}/{port}:1.{iface_index}/{hid_id}/input/input{input_n}/event{event_n}"
        self.write(vpath, dev=f"13:{64 + event_n}")
        self.write(f"{self.usb_paths[port]}/{port}:1.{iface_index}/{hid_id}/input/input{input_n}", name="Logitech USB Receiver")
        return vpath

    # -- class / bus views --------------------------------------------------
    def mirror_bus_view(self) -> None:
        """Non-symlink bus view: copy each device subtree into /sys/bus/usb/devices/<name>."""
        bus_dir = self.mkdir("/sys/bus/usb/devices")
        for port, vpath in self.usb_paths.items():
            shutil.copytree(self.path(vpath), bus_dir / self.enc(port), dirs_exist_ok=True)

    def link_bus_view(self) -> None:
        self.mkdir("/sys/bus/usb/devices")
        for port, vpath in self.usb_paths.items():
            self.require_link(f"/sys/bus/usb/devices/{port}", vpath)
            for child in self.path(vpath).iterdir():
                name = linux_mod._decode_sysfs_name(child.name) if self.escape else child.name
                if ":" in name and name.startswith(f"{port}:"):
                    self.require_link(f"/sys/bus/usb/devices/{name}", f"{vpath}/{name}")

    def link_class_block(self) -> None:
        for name, vpath in self.block_paths.items():
            self.require_link(f"/sys/class/block/{name}", vpath)

    # -- mount tables --------------------------------------------------------
    def mount(self, source: str, mount_point: str, *, major_minor: str, fstype: str = "ext4", root: str = "/") -> None:
        mount_id = 30 + len(self._mountinfo)
        esc_mp = escape_mount(mount_point)
        esc_src = escape_mount(source)
        self._mountinfo.append(
            f"{mount_id} 25 {major_minor} {escape_mount(root)} {esc_mp} rw,nosuid,nodev,relatime shared:{mount_id} "
            f"- {fstype} {esc_src} rw,errors=remount-ro"
        )
        self._mounts.append(f"{esc_src} {esc_mp} {fstype} rw,nosuid,nodev,relatime 0 0")

    def write_mount_tables(self, *, mountinfo: bool = True, mounts: bool = True) -> None:
        base = [
            "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw",
            "23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw",
            "24 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw",
            "25 22 0:5 / /dev rw,nosuid,relatime shared:3 - devtmpfs udev rw,size=8012345k",
        ]
        base_mounts = [
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0",
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0",
            "udev /dev devtmpfs rw,nosuid,relatime,size=8012345k 0 0",
        ]
        if mountinfo:
            target = self.path("/proc/self/mountinfo")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("\n".join(base + self._mountinfo) + "\n", encoding="utf-8")
        if mounts:
            target = self.path("/proc/mounts")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("\n".join(base_mounts + self._mounts) + "\n", encoding="utf-8")


def escape_mount(value: str) -> str:
    return (
        value.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012")
    )


@pytest.fixture
def sysfs_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SysfsTree:
    monkeypatch.setattr(linux_mod, "_COLON_ESCAPE", COLON_ESCAPE)
    return SysfsTree(root=tmp_path / "linux_root")


def test_builder_lays_out_kernel_hierarchy(sysfs_tree: SysfsTree) -> None:
    sysfs_tree.usb_device("1-1", vid="0951", pid="1666", interfaces=[UsbIface("08", "06", "50")])
    canonical = sysfs_tree.path(f"{PCI_XHCI}/usb1/1-1/1-1:1.0")
    assert canonical.is_dir()
    assert (canonical / "bInterfaceClass").read_text(encoding="utf-8").strip() == "08"
    assert (sysfs_tree.path(f"{PCI_XHCI}/usb1") / "devpath").read_text(encoding="utf-8").strip() == "0"
    if os.name == "nt":
        assert canonical.name == "1-1%3A1.0"
    else:
        assert canonical.name == "1-1:1.0"


def test_mount_escape_round_trip() -> None:
    assert escape_mount("/media/a b\tc\\d") == "/media/a\\040b\\011c\\134d"
    assert linux_mod._unescape_mount_field(escape_mount("/media/a b\tc\\d\ne")) == "/media/a b\tc\\d\ne"
