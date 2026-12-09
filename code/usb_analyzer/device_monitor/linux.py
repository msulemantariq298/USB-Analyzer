"""Linux USB discovery: pyudev / sysfs inventory, block-stack volume mapping, and HID parent resolution.

Sysfs model used throughout this module (kernel ABI, ``Documentation/ABI/stable/sysfs-bus-usb``):

* USB devices live at canonical paths such as
  ``/sys/devices/pci0000:00/0000:00:14.0/usb1/1-1`` and are also reachable through the
  ``/sys/bus/usb/devices/1-1`` symlink. Root hubs are named ``usbN`` (``devpath`` ``0``).
* Interfaces are *children* of the device directory: ``1-1/1-1:1.0``, ``1-1/1-1:1.1``
  (``bInterfaceClass`` / ``bInterfaceSubClass`` / ``bInterfaceProtocol`` /
  ``bInterfaceNumber``). They also appear as siblings in ``/sys/bus/usb/devices``.
* Storage: ``1-1/1-1:1.0/host2/target2:0:0/2:0:0:0/block/sdb`` with partitions as
  ``block/sdb/sdb1`` (each has a ``partition`` attribute and a ``dev`` ``major:minor``).
* Stacked devices: ``sdb1/holders/dm-0`` and ``/sys/devices/virtual/block/dm-0/{dm/name,
  dm/uuid,slaves/sdb1}`` (LUKS ``CRYPT-*`` and LVM ``LVM-*`` both use device-mapper).
* Input: ``1-2/1-2:1.0/0003:046D:C31C.0001/input/input7/event5``.

Every association between a USB device and a block device / mount / input node is made by
exact identifier (sysfs name or ``major:minor``) and by a verified parent/child relationship
in sysfs, never by string prefix. A device-mapper / md holder is attributed to a USB device
only when *all* of its slaves are owned by that USB device, so host (NVMe/SATA) volumes and
mixed host+USB stacks are never presented as USB volumes.
"""

import argparse
import importlib
import importlib.util
import logging
import os
import re
import signal
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event
from typing import Any

import httpx

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
from usb_analyzer.core.process_lifecycle import watch_stop_signal
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.device_monitor.fingerprint import (
    USB_DEVICE_CLASSES,
    extract_fingerprint,
    infer_device_category,
    infer_friendly_name,
)
from usb_analyzer.device_monitor.monitor import DeviceProvider, UsbDevice, run_monitor
from usb_analyzer.hid_detector.detector import BadUsbDetector
from usb_analyzer.policy.enforcement import LinuxSysfsBlocker
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.store import WhitelistStore
from usb_analyzer.service import ensure_api_token
from usb_analyzer.storage_scanner.service import StorageScanService

logger = logging.getLogger(__name__)

LINUX_USB_SYSFS_ROOT = "/sys/bus/usb/devices"
_LINUX_ROOT_HUB_RE = re.compile(r"^usb[0-9]+$", re.IGNORECASE)
_LINUX_PORT_RE = re.compile(r"^[0-9]+-[0-9]+(?:\.[0-9]+)*$")
_LINUX_INTERFACE_RE = re.compile(r"^([0-9]+-[0-9]+(?:\.[0-9]+)*):([0-9]+)\.([0-9]+)$")
_BLOCK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
_EVENT_NAME_RE = re.compile(r"^event[0-9]+$")
_INPUT_NAME_RE = re.compile(r"^input[0-9]+$")
_HEX_ID_RE = re.compile(r"^[0-9A-Fa-f]{1,4}$")
_MAJOR_MINOR_RE = re.compile(r"^[0-9]+:[0-9]+$")
_MOUNT_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_MAX_SUBTREE_DEPTH = 12
_MAX_STACK_DEPTH = 8
_MAX_RECORDED_PATHS = 25

# Capability state strings (identical to ``core.capabilities.CapabilityState`` values).
_STATE_ACTIVE = "ACTIVE"
_STATE_DEGRADED = "DEGRADED"
_STATE_UNAVAILABLE = "UNAVAILABLE"

# Test seam: hosts that cannot store ':' in file names (Windows test runners) build sysfs
# fixture trees with this token in place of ':' (e.g. ``1-1%3A1.0``). Production leaves it None.
_COLON_ESCAPE: str | None = None


def _decode_sysfs_name(name: str) -> str:
    if _COLON_ESCAPE:
        return name.replace(_COLON_ESCAPE, ":")
    return name


@dataclass(frozen=True)
class LinuxSysfsLayout:
    """Locations of the kernel pseudo-filesystems (overridable so fixture trees can be used)."""

    sys_root: Path = Path("/sys")
    proc_root: Path = Path("/proc")
    dev_root: Path = Path("/dev")
    usb_devices_override: Path | None = None

    @classmethod
    def under(cls, root: str | Path) -> "LinuxSysfsLayout":
        """Layout for a fixture tree containing ``sys/``, ``proc/`` and ``dev/``."""
        base = Path(root)
        return cls(sys_root=base / "sys", proc_root=base / "proc", dev_root=base / "dev")

    @property
    def usb_devices_dir(self) -> Path:
        return self.usb_devices_override or (self.sys_root / "bus" / "usb" / "devices")

    @property
    def class_block_dir(self) -> Path:
        return self.sys_root / "class" / "block"

    @property
    def virtual_block_dir(self) -> Path:
        return self.sys_root / "devices" / "virtual" / "block"

    @property
    def class_input_dir(self) -> Path:
        return self.sys_root / "class" / "input"

    @property
    def mountinfo_path(self) -> Path:
        return self.proc_root / "self" / "mountinfo"

    @property
    def mounts_path(self) -> Path:
        return self.proc_root / "mounts"

    @property
    def input_dev_dir(self) -> Path:
        return self.dev_root / "input"


def _layout_for(sysfs_root: str | Path | None, layout: LinuxSysfsLayout | None) -> LinuxSysfsLayout:
    if layout is not None:
        return layout
    if sysfs_root is None or str(sysfs_root) == LINUX_USB_SYSFS_ROOT:
        return LinuxSysfsLayout()
    return LinuxSysfsLayout(usb_devices_override=Path(sysfs_root))


@dataclass
class LinuxDiscoveryStatus:
    """Truthful health of the last Linux discovery pass (read by callers / capability probes)."""

    backend: str = "linux_sysfs"
    sysfs_available: bool = False
    devices_enumerated: int = 0
    unreadable_count: int = 0
    unreadable_paths: list[str] = field(default_factory=list)
    incomplete_records: list[str] = field(default_factory=list)
    mount_table_source: str = "unavailable"  # "mountinfo" | "mounts" | "unavailable"
    mixed_block_holders: list[str] = field(default_factory=list)
    netlink_events: bool = False

    def note_unreadable(self, path: Path, exc: OSError) -> None:
        self.unreadable_count += 1
        if len(self.unreadable_paths) < _MAX_RECORDED_PATHS:
            self.unreadable_paths.append(f"{path}: {exc.__class__.__name__}")

    def note_incomplete(self, name: str, reason: str) -> None:
        if len(self.incomplete_records) < _MAX_RECORDED_PATHS:
            self.incomplete_records.append(f"{name}: {reason}")

    @property
    def state(self) -> str:
        if not self.sysfs_available:
            return _STATE_UNAVAILABLE
        if self.unreadable_count or self.mount_table_source == "unavailable":
            return _STATE_DEGRADED
        return _STATE_ACTIVE

    def detail(self) -> str:
        if not self.sysfs_available:
            return "USB sysfs tree is not accessible; Linux USB discovery is unavailable."
        parts: list[str] = [f"{self.devices_enumerated} USB device(s) via {self.backend}"]
        if self.unreadable_count:
            parts.append(
                f"{self.unreadable_count} sysfs attribute(s)/directories unreadable (run with sufficient privileges)"
            )
        if self.mount_table_source == "unavailable":
            parts.append("mount table unreadable: USB volume paths cannot be resolved")
        if self.mixed_block_holders:
            parts.append(
                "block holders not verifiably owned by a single USB device were not attributed: "
                + ", ".join(self.mixed_block_holders)
            )
        if self.incomplete_records:
            parts.append(f"{len(self.incomplete_records)} incomplete USB record(s) skipped")
        if not self.netlink_events:
            parts.append("no udev netlink hot-plug events (interval polling)")
        return "; ".join(parts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.state,
            "detail": self.detail(),
            "backend": self.backend,
            "sysfs_available": self.sysfs_available,
            "devices_enumerated": self.devices_enumerated,
            "unreadable_count": self.unreadable_count,
            "unreadable_paths": list(self.unreadable_paths),
            "incomplete_records": list(self.incomplete_records),
            "mount_table_source": self.mount_table_source,
            "mixed_block_holders": list(self.mixed_block_holders),
            "netlink_events": self.netlink_events,
        }


# ---------------------------------------------------------------------------
# Low-level sysfs helpers
# ---------------------------------------------------------------------------


def _read_sysfs_attr(device_path: Path, attr_name: str, stats: LinuxDiscoveryStatus | None = None) -> str | None:
    """Read a sysfs attribute; None if missing/unreadable (unreadable is recorded in ``stats``)."""
    target = Path(device_path) / attr_name
    try:
        if target.is_file():
            return target.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        if stats is not None:
            stats.note_unreadable(target, exc)
    return None


def _list_dir_names(directory: Path, stats: LinuxDiscoveryStatus | None = None) -> list[str]:
    """Return decoded entry names of ``directory`` (sorted); [] when missing or unreadable."""
    try:
        if not directory.is_dir():
            return []
        return sorted(_decode_sysfs_name(child.name) for child in directory.iterdir())
    except OSError as exc:
        if stats is not None:
            stats.note_unreadable(directory, exc)
        return []


def _child_dir(parent: Path, decoded_name: str) -> Path | None:
    """Locate the on-disk child of ``parent`` whose decoded name is ``decoded_name``."""
    direct = parent / decoded_name
    if _COLON_ESCAPE is None or ":" not in decoded_name:
        return direct if direct.is_dir() else None
    encoded = parent / decoded_name.replace(":", _COLON_ESCAPE)
    return encoded if encoded.is_dir() else None


def _sanitize_id_component(value: str) -> str:
    """Make a USB serial safe to embed in the ``USB/<port>/VID&PID/<serial>`` device id.

    Path separators, control characters and ``..`` would otherwise make the id fail
    ``extract_linux_usb_port`` validation, i.e. a hostile serial could make a device
    impossible to block.
    """
    cleaned = "".join("_" if (ord(ch) < 32 or ch in "/\\\x7f") else ch for ch in value)
    return re.sub(r"\.{2,}", lambda m: "_" * len(m.group(0)), cleaned)


def _linux_usb_device_id(port_name: str, vid: str, pid: str, serial: str | None) -> str:
    device_id = f"USB/{port_name}/VID_{vid}&PID_{pid}"
    if serial:
        device_id += f"/{_sanitize_id_component(serial)}"
    return device_id


def _normalize_hex_id(raw: Any) -> str | None:
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    text = text.strip()
    if not _HEX_ID_RE.fullmatch(text):
        return None
    return text.upper().zfill(4)


def _clean_text(raw: Any) -> str | None:
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    text = text.strip()
    return text or None


def _is_root_hub(name: str, device_dir: Path | None = None, stats: LinuxDiscoveryStatus | None = None) -> bool:
    """Root hubs are kernel-named ``usbN`` (devpath ``0``); external hubs are real peripherals."""
    if _LINUX_ROOT_HUB_RE.match(name):
        return True
    return device_dir is not None and _read_sysfs_attr(device_dir, "devpath", stats) == "0"


# ---------------------------------------------------------------------------
# Interface descriptors and class classification
# ---------------------------------------------------------------------------


def _classify_usb_classes(
    dev_class: str | None,
    interface_descriptors: list[dict[str, str | None]],
) -> tuple[str | None, list[str], list[str]]:
    """Resolve human-readable PnP class, sub-names, and sub-classes from device/interface descriptors."""
    norm_dev_class = (dev_class or "").strip().upper().zfill(2) if dev_class else ""
    sub_names: list[str] = []
    sub_classes: list[str] = []
    detected_classes: set[str] = set()

    if norm_dev_class and norm_dev_class != "00":
        detected_classes.add(norm_dev_class)
        label = USB_DEVICE_CLASSES.get(norm_dev_class)
        if label:
            sub_classes.append(label)

    for iface in interface_descriptors:
        cls_code = (iface.get("class") or "").strip().upper().zfill(2) if iface.get("class") else ""
        proto = (iface.get("protocol") or "").strip().upper().zfill(2) if iface.get("protocol") else ""
        iface_name = iface.get("name")
        if iface_name:
            sub_names.append(iface_name)
        if cls_code:
            detected_classes.add(cls_code)
            if cls_code == "03" and proto == "01":
                sub_names.append("HID Keyboard Device")
                sub_classes.append("Keyboard")
            elif cls_code == "03" and proto == "02":
                sub_names.append("HID Mouse Device")
                sub_classes.append("Mouse")
            elif cls_code in USB_DEVICE_CLASSES:
                sub_classes.append(USB_DEVICE_CLASSES[cls_code])

    if "08" in detected_classes:
        pnp_class = "Mass Storage"
    elif "03" in detected_classes:
        pnp_class = "Human Interface Device (HID)"
    elif "09" in detected_classes:
        pnp_class = "USB Hub"
    elif "0E" in detected_classes:
        pnp_class = "Camera"
    elif "01" in detected_classes:
        pnp_class = "Audio"
    elif "E0" in detected_classes:
        pnp_class = "Bluetooth"
    elif norm_dev_class and norm_dev_class != "00":
        pnp_class = USB_DEVICE_CLASSES.get(norm_dev_class, norm_dev_class)
    else:
        pnp_class = None

    return pnp_class, sub_names, sub_classes


def _interface_dirs(directory: Path, port_name: str) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    try:
        children = list(directory.iterdir())
    except OSError:
        return found
    for child in children:
        name = _decode_sysfs_name(child.name)
        match = _LINUX_INTERFACE_RE.fullmatch(name)
        if match and match.group(1) == port_name:
            try:
                if child.is_dir():
                    found.append((name, child))
            except OSError:
                continue
    return found


def _collect_sysfs_interfaces(
    root: Path,
    port_name: str,
) -> tuple[list[dict[str, str | None]], tuple[str, ...]]:
    """Read interface descriptors (``<port>:<config>.<iface>``) for the USB device ``port_name``.

    ``root`` may be the device directory itself (canonical ``/sys/devices/.../1-1`` or the
    ``/sys/bus/usb/devices/1-1`` symlink), whose children are the interfaces, or a directory
    containing the interfaces as entries (the flat ``/sys/bus/usb/devices`` view). Only names
    that exactly match ``<port_name>:<n>.<m>`` are accepted (``1-1`` never matches ``1-10:1.0``).
    """
    root = Path(root)
    by_name: dict[str, Path] = {}
    if _decode_sysfs_name(root.name) == port_name:
        for name, path in _interface_dirs(root, port_name):
            by_name.setdefault(name, path)
        if not by_name:
            # Flat bus view where only sibling entries exist (e.g. minimal fixtures / old kernels).
            for name, path in _interface_dirs(root.parent, port_name):
                by_name.setdefault(name, path)
    else:
        for name, path in _interface_dirs(root, port_name):
            by_name.setdefault(name, path)
        device_dir = _child_dir(root, port_name)
        if device_dir is not None:
            for name, path in _interface_dirs(device_dir, port_name):
                by_name.setdefault(name, path)

    def _sort_key(item: tuple[str, Path]) -> tuple[int, int]:
        match = _LINUX_INTERFACE_RE.fullmatch(item[0])
        return (int(match.group(2)), int(match.group(3))) if match else (0, 0)

    descriptors: list[dict[str, str | None]] = []
    mi_tags: list[str] = []
    for name, child in sorted(by_name.items(), key=_sort_key):
        iface_num = _read_sysfs_attr(child, "bInterfaceNumber")
        if iface_num and len(iface_num) <= 2 and all(ch in "0123456789abcdefABCDEF" for ch in iface_num):
            mi_tags.append(iface_num.upper().zfill(2))
        descriptors.append({
            "class": _read_sysfs_attr(child, "bInterfaceClass"),
            "subclass": _read_sysfs_attr(child, "bInterfaceSubClass"),
            "protocol": _read_sysfs_attr(child, "bInterfaceProtocol"),
            "name": _read_sysfs_attr(child, "interface"),
            "sysfs_name": name,
        })

    return descriptors, tuple(dict.fromkeys(mi_tags))


# ---------------------------------------------------------------------------
# Mount table parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LinuxMountEntry:
    source: str
    mount_point: str
    fstype: str = ""
    major_minor: str | None = None
    root: str = "/"


def _unescape_mount_field(value: str) -> str:
    """Decode the kernel's octal escapes (``\\040`` space, ``\\011`` tab, ``\\012`` LF, ``\\134`` backslash)."""
    return _MOUNT_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo(text: str) -> list[LinuxMountEntry]:
    """Parse ``/proc/self/mountinfo`` (``proc(5)``); malformed lines are skipped."""
    entries: list[LinuxMountEntry] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 7:
            continue
        try:
            sep = fields.index("-", 6)
        except ValueError:
            continue
        post = fields[sep + 1 :]
        if not post:
            continue
        major_minor = fields[2] if _MAJOR_MINOR_RE.fullmatch(fields[2]) else None
        entries.append(
            LinuxMountEntry(
                source=_unescape_mount_field(post[1]) if len(post) > 1 else "",
                mount_point=_unescape_mount_field(fields[4]),
                fstype=post[0],
                major_minor=major_minor,
                root=_unescape_mount_field(fields[3]),
            )
        )
    return entries


def parse_proc_mounts(text: str) -> list[LinuxMountEntry]:
    """Parse ``/proc/mounts`` (``fstab(5)`` format); no device numbers or bind roots available."""
    entries: list[LinuxMountEntry] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        entries.append(
            LinuxMountEntry(
                source=_unescape_mount_field(parts[0]),
                mount_point=_unescape_mount_field(parts[1]),
                fstype=parts[2] if len(parts) > 2 else "",
            )
        )
    return entries


def read_mount_table(
    layout: LinuxSysfsLayout | None = None,
    stats: LinuxDiscoveryStatus | None = None,
) -> list[LinuxMountEntry]:
    """Read ``/proc/self/mountinfo`` (preferred) or ``/proc/mounts``."""
    lay = layout or LinuxSysfsLayout()
    for path, parser, source in (
        (lay.mountinfo_path, parse_mountinfo, "mountinfo"),
        (lay.mounts_path, parse_proc_mounts, "mounts"),
    ):
        try:
            text = path.read_text(encoding="utf-8", errors="surrogateescape")
        except FileNotFoundError:
            continue
        except OSError as exc:
            if stats is not None:
                stats.note_unreadable(path, exc)
            continue
        if stats is not None:
            stats.mount_table_source = source
        return parser(text)
    if stats is not None:
        stats.mount_table_source = "unavailable"
    return []


# ---------------------------------------------------------------------------
# Block device stacks (disk -> partitions -> holders: dm-crypt / LVM / md)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LinuxBlockNode:
    name: str
    kind: str  # "disk" | "partition" | "holder"
    dev: str | None = None  # "major:minor"
    dm_name: str | None = None
    dm_uuid: str | None = None
    slaves: tuple[str, ...] = ()


@dataclass(frozen=True)
class _UsbSubtree:
    disks: dict[str, Path]
    input_events: tuple[str, ...]


def _scan_usb_subtree(device_dir: Path, stats: LinuxDiscoveryStatus | None = None) -> _UsbSubtree:
    """Collect disks and evdev nodes below one USB device, excluding child USB devices (hub ports)."""
    disks: dict[str, Path] = {}
    events: list[str] = []
    device_dir = Path(device_dir)
    top_depth = len(device_dir.parts)

    def _onerror(exc: OSError) -> None:
        if stats is not None and not isinstance(exc, FileNotFoundError):
            stats.note_unreadable(Path(getattr(exc, "filename", "") or device_dir), exc)

    for current, dirs, _files in os.walk(device_dir, onerror=_onerror):
        current_path = Path(current)
        if len(current_path.parts) - top_depth >= _MAX_SUBTREE_DEPTH:
            dirs[:] = []
            continue
        decoded_current = _decode_sysfs_name(current_path.name)
        kept: list[str] = []
        for entry in dirs:
            decoded = _decode_sysfs_name(entry)
            if _LINUX_PORT_RE.fullmatch(decoded) or _LINUX_ROOT_HUB_RE.match(decoded):
                continue  # a downstream USB device owns its own subtree
            kept.append(entry)
        if decoded_current == "block" and current_path != device_dir:
            for entry in kept:
                decoded = _decode_sysfs_name(entry)
                if _BLOCK_NAME_RE.fullmatch(decoded):
                    disks[decoded] = current_path / entry
            dirs[:] = []
            continue
        if _INPUT_NAME_RE.fullmatch(decoded_current):
            events.extend(_decode_sysfs_name(e) for e in kept if _EVENT_NAME_RE.fullmatch(_decode_sysfs_name(e)))
        dirs[:] = kept
    return _UsbSubtree(disks=disks, input_events=tuple(sorted(set(events))))


def _locate_block_dir(name: str, layout: LinuxSysfsLayout) -> Path | None:
    if not _BLOCK_NAME_RE.fullmatch(name):
        return None
    for base in (layout.virtual_block_dir, layout.class_block_dir, layout.sys_root / "block"):
        candidate = base / name
        try:
            if candidate.is_dir():
                return candidate
        except OSError:
            continue
    return None


def _partitions_of(block_dir: Path, block_name: str, stats: LinuxDiscoveryStatus | None) -> dict[str, Path]:
    parts: dict[str, Path] = {}
    try:
        children = list(block_dir.iterdir())
    except OSError as exc:
        if stats is not None and not isinstance(exc, FileNotFoundError):
            stats.note_unreadable(block_dir, exc)
        return parts
    for child in children:
        name = _decode_sysfs_name(child.name)
        if not _BLOCK_NAME_RE.fullmatch(name) or not name.startswith(block_name) or name == block_name:
            continue
        try:
            if child.is_dir() and not child.is_symlink() and (child / "partition").is_file():
                parts[name] = child
        except OSError:
            continue
    return parts


def resolve_usb_block_stack(
    disks: dict[str, Path],
    layout: LinuxSysfsLayout | None = None,
    stats: LinuxDiscoveryStatus | None = None,
) -> tuple[dict[str, LinuxBlockNode], list[str]]:
    """Expand USB-owned disks into partitions and verified holders (dm-crypt/LUKS, LVM, md).

    Returns ``(owned_nodes, mixed_holders)``; a holder is owned only if every one of its
    ``slaves`` is already owned, so stacks that span host and USB devices are reported in
    ``mixed_holders`` and never attributed to the USB device.
    """
    lay = layout or LinuxSysfsLayout()
    owned: dict[str, LinuxBlockNode] = {}
    node_dirs: dict[str, Path] = {}

    def _add(name: str, path: Path, kind: str, **extra: Any) -> None:
        owned[name] = LinuxBlockNode(name=name, kind=kind, dev=_read_sysfs_attr(path, "dev", stats), **extra)
        node_dirs[name] = path
        for part_name, part_dir in _partitions_of(path, name, stats).items():
            if part_name not in owned:
                owned[part_name] = LinuxBlockNode(
                    name=part_name, kind="partition", dev=_read_sysfs_attr(part_dir, "dev", stats)
                )
                node_dirs[part_name] = part_dir

    for disk_name, disk_dir in sorted(disks.items()):
        _add(disk_name, disk_dir, "disk")

    pending: set[str] = set()
    scanned_holders: set[str] = set()

    def _queue_holders() -> None:
        for owner in list(owned):
            if owner in scanned_holders:
                continue
            scanned_holders.add(owner)
            for holder in _list_dir_names(node_dirs[owner] / "holders", stats):
                if _BLOCK_NAME_RE.fullmatch(holder) and holder not in owned:
                    pending.add(holder)

    _queue_holders()
    for _ in range(_MAX_STACK_DEPTH):
        progressed = False
        for holder in sorted(pending - set(owned)):
            holder_dir = _locate_block_dir(holder, lay)
            if holder_dir is None:
                continue
            slaves = tuple(_list_dir_names(holder_dir / "slaves", stats))
            if not slaves or any(slave not in owned for slave in slaves):
                continue
            _add(
                holder,
                holder_dir,
                "holder",
                dm_name=_read_sysfs_attr(holder_dir / "dm", "name", stats),
                dm_uuid=_read_sysfs_attr(holder_dir / "dm", "uuid", stats),
                slaves=slaves,
            )
            progressed = True
        _queue_holders()
        if not progressed:
            break
    mixed = sorted(pending - set(owned))
    return owned, mixed


def _mount_source_block_name(
    source: str,
    layout: LinuxSysfsLayout,
    dm_name_map: dict[str, str],
) -> str | None:
    """Map a mount source to an exact kernel block name (``sdb1``, ``dm-3``) or None."""
    if not source.startswith("/dev/"):
        return None
    rel = source[len("/dev/") :]
    if rel.startswith("mapper/"):
        mapped = dm_name_map.get(rel[len("mapper/") :])
        if mapped:
            return mapped
    elif "/" not in rel:
        return rel if _BLOCK_NAME_RE.fullmatch(rel) else None
    # udev symlinks (/dev/disk/by-uuid/..., /dev/<vg>/<lv>, /dev/mapper/<name> -> ../dm-N)
    candidate = layout.dev_root.joinpath(*rel.split("/"))
    try:
        if candidate.is_symlink():
            resolved = Path(os.path.realpath(candidate)).name
            return resolved if _BLOCK_NAME_RE.fullmatch(resolved) else None
    except OSError:
        return None
    return None


def _select_volume_paths(
    owned: dict[str, LinuxBlockNode],
    mount_table: Iterable[LinuxMountEntry],
    layout: LinuxSysfsLayout,
) -> set[str]:
    if not owned:
        return set()
    dev_numbers = {node.dev: node.name for node in owned.values() if node.dev}
    dm_name_map = {node.dm_name: node.name for node in owned.values() if node.dm_name}
    per_block: dict[str, list[LinuxMountEntry]] = {}
    for entry in mount_table:
        block: str | None = None
        if entry.major_minor and entry.major_minor in dev_numbers:
            block = dev_numbers[entry.major_minor]
        else:
            name = _mount_source_block_name(entry.source, layout, dm_name_map)
            if name is not None and name in owned:
                block = name
        if block is not None:
            per_block.setdefault(block, []).append(entry)

    volumes: set[str] = set()
    for entries in per_block.values():
        # Prefer mounts of the filesystem root; bind mounts of a subdirectory are only used
        # when the filesystem is not mounted at its root anywhere (avoids double scanning).
        roots = [e for e in entries if e.root == "/"]
        for entry in roots or entries:
            volumes.add(entry.mount_point)
    return volumes


def _usb_volumes(
    device_dir: Path,
    layout: LinuxSysfsLayout,
    mount_table: Iterable[LinuxMountEntry],
    stats: LinuxDiscoveryStatus | None,
    subtree: _UsbSubtree | None = None,
) -> tuple[set[str], dict[str, LinuxBlockNode], list[str]]:
    tree = subtree or _scan_usb_subtree(device_dir, stats)
    owned, mixed = resolve_usb_block_stack(tree.disks, layout, stats)
    return _select_volume_paths(owned, mount_table, layout), owned, mixed


def _block_matches_device(dev_spec: str, block_name: str) -> bool:
    """Exact kernel-name match of a ``/dev`` path against a block device name.

    Partitions and holders are enumerated explicitly from sysfs, so no prefix or suffix
    heuristics are needed (``/dev/dm-10`` never matches ``dm-1``; ``/dev/sda1`` does not
    match ``sda``).
    """
    if not dev_spec or not block_name:
        return False
    spec = dev_spec.strip()
    if spec.startswith("/dev/"):
        spec = spec[len("/dev/") :]
    return spec == block_name


def _find_mount_points_for_sysfs(device_path: Path, layout: LinuxSysfsLayout | None = None) -> set[str]:
    """Mount points of volumes owned by the USB device at ``device_path`` (incl. LUKS/LVM holders)."""
    lay = layout or LinuxSysfsLayout()
    mount_table = read_mount_table(lay)
    volumes, _owned, _mixed = _usb_volumes(Path(device_path), lay, mount_table, None)
    return volumes


# ---------------------------------------------------------------------------
# USB device record construction (shared by pyudev and sysfs backends)
# ---------------------------------------------------------------------------


def _build_usb_device(
    device_dir: Path,
    port_name: str,
    *,
    layout: LinuxSysfsLayout,
    mount_table: list[LinuxMountEntry],
    stats: LinuxDiscoveryStatus,
    inventory_source: str,
    prop: Callable[[str], Any] | None = None,
    attr: Callable[[str], Any] | None = None,
    default_pnp_class: str | None = None,
) -> UsbDevice | None:
    def _udev_prop(key: str) -> Any:
        if prop is None:
            return None
        try:
            return prop(key)
        except (KeyError, AttributeError, OSError, ValueError):
            return None

    def _udev_attr(key: str) -> Any:
        if attr is None:
            return None
        try:
            return attr(key)
        except (KeyError, AttributeError, OSError, ValueError):
            return None

    sysfs_vid = _read_sysfs_attr(device_dir, "idVendor", stats)
    sysfs_pid = _read_sysfs_attr(device_dir, "idProduct", stats)
    vid = _normalize_hex_id(sysfs_vid) or _normalize_hex_id(_udev_prop("ID_VENDOR_ID")) or _normalize_hex_id(
        _udev_attr("idVendor")
    )
    pid = _normalize_hex_id(sysfs_pid) or _normalize_hex_id(_udev_prop("ID_MODEL_ID")) or _normalize_hex_id(
        _udev_attr("idProduct")
    )
    if not vid or not pid:
        stats.note_incomplete(port_name, "missing or malformed idVendor/idProduct")
        return None

    # Prefer the raw sysfs strings so pyudev and sysfs backends produce identical device ids.
    serial = (
        _clean_text(_read_sysfs_attr(device_dir, "serial", stats))
        or _clean_text(_udev_prop("ID_SERIAL_SHORT"))
        or _clean_text(_udev_attr("serial"))
    )
    manufacturer = _clean_text(_read_sysfs_attr(device_dir, "manufacturer", stats)) or _clean_text(
        _udev_prop("ID_VENDOR")
    )
    product = _clean_text(_read_sysfs_attr(device_dir, "product", stats)) or _clean_text(_udev_prop("ID_MODEL"))
    dev_class = _read_sysfs_attr(device_dir, "bDeviceClass", stats)
    authorized = _read_sysfs_attr(device_dir, "authorized", stats)

    iface_descs, mi_tags = _collect_sysfs_interfaces(device_dir, port_name)
    pnp_class, sub_names, sub_classes = _classify_usb_classes(dev_class, iface_descs)

    hw_ids = [f"USB\\VID_{vid}&PID_{pid}"]
    if len(mi_tags) > 1:
        for tag in mi_tags:
            hw_ids.append(f"USB\\VID_{vid}&PID_{pid}&MI_{tag}")
    hw_tuple = tuple(hw_ids)

    device_id = _linux_usb_device_id(port_name, vid, pid, serial)

    subtree = _scan_usb_subtree(device_dir, stats)
    volume_paths, owned_blocks, mixed = _usb_volumes(device_dir, layout, mount_table, stats, subtree)
    for holder in mixed:
        if holder not in stats.mixed_block_holders:
            stats.mixed_block_holders.append(holder)
    if pnp_class is None and (volume_paths or subtree.disks):
        pnp_class = "Mass Storage"
    if pnp_class is None:
        pnp_class = default_pnp_class

    if authorized == "0":
        status = "Blocked"
    elif authorized is None and (device_dir / "authorized").exists():
        status = "Unknown"  # attribute present but unreadable: do not claim "Authorized"
    else:
        status = "Authorized"

    category = infer_device_category(
        device_id=device_id,
        name=product,
        pnp_class=pnp_class,
        service="usb",
        hardware_ids=hw_tuple,
        sub_names=sub_names,
        sub_classes=sub_classes,
    )
    friendly = product or infer_friendly_name(
        device_id=device_id,
        name=product,
        manufacturer=manufacturer,
        device_category=category,
        sub_names=sub_names,
    )
    fp = extract_fingerprint(
        device_id=device_id,
        hardware_ids=hw_tuple,
        pnp_class=pnp_class,
        service="usb",
        name=friendly,
        manufacturer=manufacturer,
        sub_names=sub_names,
        sub_classes=sub_classes,
        explicit_serial=serial,
    )
    provenance = dict(fp.provenance)
    provenance["inventory_source"] = inventory_source
    provenance["port_location"] = port_name
    if dev_class:
        provenance["bDeviceClass"] = dev_class.strip().upper().zfill(2)
    if iface_descs:
        provenance["usb_interfaces"] = ",".join(
            f"{d.get('sysfs_name')}={(d.get('class') or '??').upper()}/"
            f"{(d.get('subclass') or '??').upper()}/{(d.get('protocol') or '??').upper()}"
            for d in iface_descs
        )
    if owned_blocks:
        provenance["block_devices"] = ",".join(sorted(owned_blocks))
        stacked = sorted(
            f"{n.name}:{(n.dm_uuid or '').split('-', 1)[0] or 'holder'}"
            for n in owned_blocks.values()
            if n.kind == "holder"
        )
        if stacked:
            provenance["block_stack"] = ",".join(stacked)
    if mixed:
        provenance["mixed_block_holders"] = ",".join(mixed)
    if subtree.input_events:
        provenance["input_events"] = ",".join(subtree.input_events)

    return UsbDevice(
        device_id=device_id,
        name=friendly,
        manufacturer=manufacturer,
        pnp_class=pnp_class,
        service="usb",
        hardware_ids=hw_tuple,
        status=status,
        volume_paths=tuple(sorted(volume_paths)),
        serial_number=serial,
        device_type=category,
        port_location=port_name,
        serial_is_synthesized=fp.serial_is_synthesized,
        confidence=fp.confidence,
        provenance=provenance,
    )


def _link_hub_parents(pending: list[tuple[str, UsbDevice]]) -> dict[str, UsbDevice]:
    """Set ``parent_device_id`` for devices behind an enumerated external hub (1-1.2 -> 1-1)."""
    port_to_device_id = {port: dev.device_id for port, dev in pending}
    devices: dict[str, UsbDevice] = {}
    for port_name, dev in pending:
        parent_id: str | None = None
        if _LINUX_PORT_RE.fullmatch(port_name) and "." in port_name:
            parent_id = port_to_device_id.get(port_name.rsplit(".", 1)[0])
        devices[dev.device_id] = replace(dev, parent_device_id=parent_id) if parent_id else dev
    return devices


def enumerate_sysfs_devices(
    sysfs_root: str | Path = LINUX_USB_SYSFS_ROOT,
    *,
    layout: LinuxSysfsLayout | None = None,
    status: LinuxDiscoveryStatus | None = None,
) -> dict[str, UsbDevice]:
    """Enumerate connected USB devices from sysfs (``/sys/bus/usb/devices`` or a fixture tree)."""
    lay = _layout_for(sysfs_root, layout)
    stats = status if status is not None else LinuxDiscoveryStatus(backend="linux_sysfs")
    stats.backend = "linux_sysfs"
    root = lay.usb_devices_dir
    try:
        stats.sysfs_available = root.is_dir()
        entries = sorted(root.iterdir(), key=lambda p: _decode_sysfs_name(p.name)) if stats.sysfs_available else []
    except OSError as exc:
        stats.note_unreadable(root, exc)
        stats.sysfs_available = False
        entries = []
    if not stats.sysfs_available:
        return {}

    mount_table = read_mount_table(lay, stats)
    pending: list[tuple[str, UsbDevice]] = []
    for entry in entries:
        name = _decode_sysfs_name(entry.name)
        # Interface entries (1-1:1.0) and host-controller root hubs (usb1) are not peripherals.
        if ":" in name or _is_root_hub(name):
            continue
        try:
            if not entry.is_dir():
                continue
        except OSError as exc:
            stats.note_unreadable(entry, exc)
            continue
        if not _LINUX_PORT_RE.fullmatch(name) or _is_root_hub(name, entry, stats):
            continue
        try:
            dev = _build_usb_device(
                entry, name, layout=lay, mount_table=mount_table, stats=stats, inventory_source="linux_sysfs"
            )
        except OSError as exc:  # device vanished mid-read (hot-unplug race)
            stats.note_incomplete(name, f"read error: {exc}")
            continue
        if dev is not None:
            pending.append((name, dev))

    devices = _link_hub_parents(pending)
    stats.devices_enumerated = len(devices)
    return devices


# ---------------------------------------------------------------------------
# Reverse resolution: block device / evdev node -> owning USB device
# ---------------------------------------------------------------------------


def _usb_device_dir_from_canonical(path: Path, layout: LinuxSysfsLayout) -> Path | None:
    """Walk up a canonical ``/sys/devices/...`` path to the nearest USB device directory."""
    sys_root = Path(os.path.realpath(layout.sys_root))
    current = path
    for _ in range(64):
        name = _decode_sysfs_name(current.name)
        if _LINUX_ROOT_HUB_RE.match(name):
            return None
        if _LINUX_PORT_RE.fullmatch(name) and (current / "idVendor").is_file():
            return current
        if current == sys_root or current.parent == current:
            return None
        current = current.parent
    return None


def _symlink_resolved(path: Path) -> Path | None:
    try:
        if not path.exists():
            return None
        resolved = Path(os.path.realpath(path))
    except OSError:
        return None
    return resolved if resolved != Path(os.path.abspath(path)) else None


def build_usb_ownership_index(layout: LinuxSysfsLayout | None = None) -> dict[str, str]:
    """Map block names (incl. verified holders) and ``eventN`` names to their USB port name.

    Top-down index built from the USB device subtrees; works without following
    ``/sys/class`` symlinks. Ports behind hubs own only their own subtree.
    """
    lay = layout or LinuxSysfsLayout()
    index: dict[str, str] = {}
    for name in _list_dir_names(lay.usb_devices_dir):
        if ":" in name or not _LINUX_PORT_RE.fullmatch(name):
            continue
        device_dir = _child_dir(lay.usb_devices_dir, name)
        if device_dir is None:
            continue
        subtree = _scan_usb_subtree(device_dir)
        owned, _mixed = resolve_usb_block_stack(subtree.disks, lay)
        for block in owned:
            index.setdefault(block, name)
        for event in subtree.input_events:
            index.setdefault(event, name)
    return index


def resolve_block_device_usb_port(block_name: str, layout: LinuxSysfsLayout | None = None) -> str | None:
    """Return the USB port (e.g. ``1-1.2``) owning block device ``block_name``, or None for host devices.

    Device-mapper/md holders resolve only if all of their slaves belong to the same USB device.
    """
    lay = layout or LinuxSysfsLayout()
    name = Path(str(block_name)).name
    if not _BLOCK_NAME_RE.fullmatch(name):
        return None

    def _resolve(node: str, depth: int) -> str | None:
        if depth > _MAX_STACK_DEPTH:
            return None
        canonical = _symlink_resolved(lay.class_block_dir / node)
        if canonical is not None:
            usb_dir = _usb_device_dir_from_canonical(canonical, lay)
            if usb_dir is not None:
                return _decode_sysfs_name(usb_dir.name)
        holder_dir = _locate_block_dir(node, lay)
        if holder_dir is not None:
            slaves = _list_dir_names(holder_dir / "slaves")
            if slaves:
                ports = {_resolve(slave, depth + 1) for slave in slaves}
                if len(ports) == 1:
                    return ports.pop()
                return None
        return None

    port = _resolve(name, 0)
    if port is not None:
        return port
    return build_usb_ownership_index(lay).get(name)


def resolve_input_event_usb_device_id(event: str, layout: LinuxSysfsLayout | None = None) -> str | None:
    """Resolve ``/dev/input/eventN`` (or ``eventN``) to the inventory id ``USB/<port>/VID_x&PID_y[/serial]``.

    Uses the canonical sysfs ancestry of ``/sys/class/input/eventN`` (no ``phys`` string
    parsing), falling back to a top-down ownership index. Returns None for non-USB input
    devices (i8042, Bluetooth, uinput).
    """
    lay = layout or LinuxSysfsLayout()
    name = Path(str(event)).name
    if not _EVENT_NAME_RE.fullmatch(name):
        return None
    usb_dir: Path | None = None
    canonical = _symlink_resolved(lay.class_input_dir / name)
    if canonical is not None:
        usb_dir = _usb_device_dir_from_canonical(canonical, lay)
    if usb_dir is None:
        port = build_usb_ownership_index(lay).get(name)
        if port is None:
            return None
        usb_dir = _child_dir(lay.usb_devices_dir, port)
        if usb_dir is None:
            return None
    port_name = _decode_sysfs_name(usb_dir.name)
    vid = _normalize_hex_id(_read_sysfs_attr(usb_dir, "idVendor"))
    pid = _normalize_hex_id(_read_sysfs_attr(usb_dir, "idProduct"))
    if not vid or not pid:
        return None
    return _linux_usb_device_id(port_name, vid, pid, _clean_text(_read_sysfs_attr(usb_dir, "serial")))


def probe_linux_discovery_capability(layout: LinuxSysfsLayout | None = None) -> dict[str, Any]:
    """Side-effect-free probe of what this process can actually observe on Linux.

    Reports ``DEGRADED`` (not ``ACTIVE``) when the mount table or evdev nodes are unreadable,
    so callers never claim full monitoring for a non-root process lacking access.
    """
    lay = layout or LinuxSysfsLayout()
    stats = LinuxDiscoveryStatus(backend="linux_sysfs")
    try:
        stats.sysfs_available = lay.usb_devices_dir.is_dir() and os.access(lay.usb_devices_dir, os.R_OK | os.X_OK)
    except OSError:
        stats.sysfs_available = False
    read_mount_table(lay, stats)
    event_nodes: list[Path] = []
    try:
        if lay.input_dev_dir.is_dir():
            event_nodes = [p for p in lay.input_dev_dir.iterdir() if _EVENT_NAME_RE.fullmatch(p.name)]
    except OSError as exc:
        stats.note_unreadable(lay.input_dev_dir, exc)
    readable_events = [p for p in event_nodes if os.access(p, os.R_OK)]
    pyudev_available = importlib.util.find_spec("pyudev") is not None
    result = stats.as_dict()
    result.update({
        "pyudev_available": pyudev_available,
        "input_event_nodes": len(event_nodes),
        "input_event_nodes_readable": len(readable_events),
        "evdev_access": (
            "none_present" if not event_nodes else ("full" if len(readable_events) == len(event_nodes) else (
                "partial" if readable_events else "denied"
            ))
        ),
    })
    if stats.sysfs_available and event_nodes and len(readable_events) < len(event_nodes):
        result["status"] = _STATE_DEGRADED
        result["detail"] = (
            f"{result['detail']}; {len(event_nodes) - len(readable_events)} of {len(event_nodes)} "
            "/dev/input/event* nodes unreadable (HID timing coverage incomplete)"
        )
    if stats.sysfs_available and not pyudev_available and result["status"] == _STATE_ACTIVE:
        result["status"] = _STATE_DEGRADED
    return result


# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------


class LinuxUdevProvider(DeviceProvider):
    """Enumerate USB devices on Linux via pyudev or sysfs with netlink change events."""

    def __init__(
        self,
        sysfs_root: str | Path = LINUX_USB_SYSFS_ROOT,
        *,
        layout: LinuxSysfsLayout | None = None,
    ) -> None:
        self.sysfs_root = Path(sysfs_root)
        self.layout = _layout_for(sysfs_root, layout)
        self._pyudev_mod: Any = None
        self._udev_context: Any = None
        self._udev_monitor: Any = None
        self._monitor_failed_at: float | None = None
        self._last_status = LinuxDiscoveryStatus()
        try:
            pyudev = importlib.import_module("pyudev")
            self._pyudev_mod = pyudev
            self._udev_context = pyudev.Context()
        except ImportError:
            pass
        except (OSError, RuntimeError) as exc:  # libudev present but unusable
            logger.debug("pyudev context unavailable (%s); using sysfs enumeration", exc)

    def get_discovery_status(self) -> dict[str, Any]:
        """Health of the last ``list_devices`` pass (``status``: ACTIVE / DEGRADED / UNAVAILABLE)."""
        self._last_status.netlink_events = self._udev_monitor is not None
        return self._last_status.as_dict()

    def _ensure_monitor(self) -> Any:
        if self._udev_monitor is not None:
            return self._udev_monitor
        if self._pyudev_mod is None or self._udev_context is None:
            return None
        if self._monitor_failed_at is not None and time.monotonic() - self._monitor_failed_at < 30.0:
            return None
        try:
            monitor = self._pyudev_mod.Monitor.from_netlink(self._udev_context)
            # libudev ORs multiple subsystem matches: USB device/interface and block events.
            monitor.filter_by(subsystem="usb")
            monitor.filter_by(subsystem="block")
            monitor.start()
            self._udev_monitor = monitor
            self._monitor_failed_at = None
            return monitor
        except (OSError, RuntimeError, ValueError, AttributeError) as exc:
            logger.debug("pyudev netlink monitor unavailable (%s); using interval wait", exc)
            self._monitor_failed_at = time.monotonic()
            return None

    @staticmethod
    def _drain(monitor: Any) -> int:
        drained = 0
        while drained < 4096:
            try:
                if monitor.poll(timeout=0) is None:
                    break
            except (OSError, ValueError):
                break
            drained += 1
        return drained

    @staticmethod
    def _wait_timeout(timeout_seconds: float, stop_event: Event | None) -> bool:
        """Wait up to ``timeout_seconds`` honoring ``stop_event``; return True if stopped."""
        if timeout_seconds <= 0:
            return stop_event is not None and stop_event.is_set() is True
        if stop_event is not None:
            if stop_event.is_set() is True:
                return True
            if type(stop_event) is Event:
                return bool(stop_event.wait(timeout_seconds))
            # Support test mocks/custom Event-like objects while still blocking on real waits.
            return bool(stop_event.wait(timeout_seconds))
        time.sleep(timeout_seconds)
        return False

    def wait_for_change(
        self,
        timeout_seconds: float = 1.0,
        stop_event: Event | None = None,
        debounce_seconds: float = 0.15,
    ) -> bool:
        """Wait for a udev USB/block add/remove/change event; bursts (device + interfaces +
        partitions) are drained and debounced into a single re-enumeration."""
        if timeout_seconds <= 0:
            return False
        if stop_event is not None and stop_event.is_set():
            return False

        monitor = self._ensure_monitor()
        if monitor is None:
            self._wait_timeout(timeout_seconds, stop_event)
            return False

        import select

        deadline = time.monotonic() + timeout_seconds
        try:
            fd = monitor.fileno()
        except (OSError, AttributeError, ValueError):
            self._wait_timeout(timeout_seconds, stop_event)
            return False

        while not (stop_event is not None and stop_event.is_set()):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                readable, _, _ = select.select([fd], [], [], min(remaining, 0.2))
            except (OSError, ValueError) as exc:
                logger.debug("udev netlink select failed (%s); dropping monitor", exc)
                self._udev_monitor = None
                self._monitor_failed_at = time.monotonic()
                left = deadline - time.monotonic()
                if left > 0:
                    self._wait_timeout(left, stop_event)
                return False
            if readable:
                self._drain(monitor)
                if debounce_seconds > 0:
                    if self._wait_timeout(debounce_seconds, stop_event):
                        return False
                    self._drain(monitor)
                return True
        return False

    def list_devices(self) -> dict[str, UsbDevice]:
        if self._udev_context is not None:
            try:
                return self._list_devices_pyudev()
            except (OSError, RuntimeError, ValueError, KeyError, AttributeError) as exc:
                logger.debug("pyudev enumeration failed, falling back to sysfs: %s", exc)

        status = LinuxDiscoveryStatus(backend="linux_sysfs")
        devices = enumerate_sysfs_devices(self.sysfs_root, layout=self.layout, status=status)
        status.netlink_events = self._udev_monitor is not None
        self._last_status = status
        return devices

    def _list_devices_pyudev(self) -> dict[str, UsbDevice]:
        stats = LinuxDiscoveryStatus(backend="linux_pyudev", sysfs_available=True)
        mount_table = read_mount_table(self.layout, stats)
        pending: list[tuple[str, UsbDevice]] = []

        for dev in self._udev_context.list_devices(subsystem="usb", DEVTYPE="usb_device"):
            sys_name = _decode_sysfs_name(str(dev.sys_name))
            # Interface nodes carry ':' and are never peripherals in their own right.
            if ":" in sys_name or _is_root_hub(sys_name):
                continue
            # pyudev sys_path is the canonical /sys/devices/... path of the device itself;
            # its interfaces (<port>:<c>.<i>) and storage/input subtrees are its children.
            sys_path = Path(str(dev.sys_path))
            if _is_root_hub(sys_name, sys_path, stats):
                continue
            attributes = getattr(dev, "attributes", None)
            attr_get = getattr(attributes, "get", None) if attributes is not None else None
            usb_dev = _build_usb_device(
                sys_path,
                sys_name,
                layout=self.layout,
                mount_table=mount_table,
                stats=stats,
                inventory_source="linux_pyudev",
                prop=dev.get,
                attr=attr_get,
                default_pnp_class="USB Device",
            )
            if usb_dev is not None:
                pending.append((sys_name, usb_dev))

        devices = _link_hub_parents(pending)
        stats.devices_enumerated = len(devices)
        stats.netlink_events = self._udev_monitor is not None
        self._last_status = stats
        return devices


def _install_signal_handlers(stop_event: Event) -> dict[int, Any]:
    """Register SIGINT/SIGTERM handlers on main thread to trigger graceful shutdown."""
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, Any] = {}

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; stopping USB Analyzer Linux device monitor", signum)
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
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
    parser = argparse.ArgumentParser(description="Monitor Linux USB device changes")
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="seconds between sysfs / udev inventory checks (default: 1.0)",
    )
    args = parser.parse_args()
    settings = get_settings()
    configure_logging("monitor", log_dir=settings.log_dir, level=settings.log_level)

    stop_event = Event()
    prev_signals = _install_signal_handlers(stop_event)
    try:
        ensure_api_token(settings.auth_token_path)
        provider = LinuxUdevProvider()
        policy_store = WhitelistStore(settings.database_path)
        scan_store = EventStore(settings.database_path)
        effective_mode = policy_store.get_policy_mode() or settings.policy_mode
        policy_engine = PolicyEngine(
            store=policy_store,
            blocker=LinuxSysfsBlocker(),
            mode=effective_mode,
            protect_initial_console_hid=settings.console_hid_self_protect,
        )
        logger.info(
            "Starting USB Analyzer Linux device monitor; API base URL: %s, Policy mode: %s",
            settings.api_base_url,
            effective_mode,
        )
        spool = OfflineEventSpool(settings.spool_dir)
        try:
            with (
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
            logger.info("Stopping USB Analyzer Linux device monitor")
            stop_event.set()
        logger.info("USB Analyzer Linux device monitor stopped")
    finally:
        _restore_signal_handlers(prev_signals)
        close_managed_handlers()


if __name__ == "__main__":
    main()
