import argparse
import importlib
import logging
import os
import re
import signal
import threading
from pathlib import Path
from threading import Event
from typing import Any

import httpx

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import get_settings
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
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


def _read_sysfs_attr(device_path: Path, attr_name: str) -> str | None:
    target = device_path / attr_name
    try:
        if target.is_file():
            return target.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        pass
    return None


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


def _collect_sysfs_interfaces(
    root: Path,
    port_name: str,
) -> tuple[list[dict[str, str | None]], tuple[str, ...]]:
    """Inspect sysfs interface directories like 1-1:1.0 belonging to port_name."""
    prefix = f"{port_name}:"
    descriptors: list[dict[str, str | None]] = []
    mi_tags: list[str] = []

    try:
        candidates = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return descriptors, ()

    for child in candidates:
        if not child.name.startswith(prefix):
            continue
        iface_num = _read_sysfs_attr(child, "bInterfaceNumber")
        if iface_num and len(iface_num) <= 2 and all(ch in "0123456789abcdefABCDEF" for ch in iface_num):
            mi_tags.append(iface_num.upper().zfill(2))
        descriptors.append({
            "class": _read_sysfs_attr(child, "bInterfaceClass"),
            "subclass": _read_sysfs_attr(child, "bInterfaceSubClass"),
            "protocol": _read_sysfs_attr(child, "bInterfaceProtocol"),
            "name": _read_sysfs_attr(child, "interface"),
        })

    return descriptors, tuple(dict.fromkeys(mi_tags))


def enumerate_sysfs_devices(sysfs_root: str | Path = LINUX_USB_SYSFS_ROOT) -> dict[str, UsbDevice]:
    """Enumerate connected USB devices by inspecting sysfs (/sys/bus/usb/devices)."""
    devices: dict[str, UsbDevice] = {}
    root = Path(sysfs_root)
    if not root.is_dir():
        return devices

    port_to_device_id: dict[str, str] = {}
    pending_entries: list[tuple[str, str, UsbDevice]] = []

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        # Skip interface directories (1-1:1.0) and host controller root hubs (usb1, usb2)
        if ":" in entry.name or _LINUX_ROOT_HUB_RE.match(entry.name):
            continue

        vid = _read_sysfs_attr(entry, "idVendor")
        pid = _read_sysfs_attr(entry, "idProduct")
        if not vid or not pid:
            continue

        vid_norm = vid.strip().upper().zfill(4)
        pid_norm = pid.strip().upper().zfill(4)
        raw_serial = _read_sysfs_attr(entry, "serial")
        serial = raw_serial.strip() if raw_serial and raw_serial.strip() else None
        manufacturer = _read_sysfs_attr(entry, "manufacturer")
        product = _read_sysfs_attr(entry, "product")
        dev_class = _read_sysfs_attr(entry, "bDeviceClass")
        authorized = _read_sysfs_attr(entry, "authorized")

        iface_descs, mi_tags = _collect_sysfs_interfaces(root, entry.name)
        pnp_class, sub_names, sub_classes = _classify_usb_classes(dev_class, iface_descs)

        hw_ids = [f"USB\\VID_{vid_norm}&PID_{pid_norm}"]
        if len(mi_tags) > 1:
            for tag in mi_tags:
                hw_ids.append(f"USB\\VID_{vid_norm}&PID_{pid_norm}&MI_{tag}")
        hw_tuple = tuple(hw_ids)

        device_id = f"USB/{entry.name}/VID_{vid_norm}&PID_{pid_norm}"
        if serial:
            device_id += f"/{serial}"

        volume_paths = _find_mount_points_for_sysfs(entry)
        status = "Authorized" if authorized != "0" else "Blocked"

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
        provenance["inventory_source"] = "linux_sysfs"
        provenance["port_location"] = entry.name
        if dev_class:
            provenance["bDeviceClass"] = dev_class.strip().upper().zfill(2)

        dev = UsbDevice(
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
            port_location=entry.name,
            serial_is_synthesized=fp.serial_is_synthesized,
            confidence=fp.confidence,
            provenance=provenance,
        )
        port_to_device_id[entry.name] = device_id
        pending_entries.append((entry.name, device_id, dev))

    # Populate parent_device_id when plugged behind an enumerated hub port (e.g. 1-1.2 -> 1-1)
    for port_name, device_id, dev in pending_entries:
        parent_id: str | None = None
        if _LINUX_PORT_RE.match(port_name) and "." in port_name:
            parent_port = port_name.rsplit(".", 1)[0]
            parent_id = port_to_device_id.get(parent_port)
        if parent_id:
            devices[device_id] = UsbDevice(
                device_id=dev.device_id,
                name=dev.name,
                manufacturer=dev.manufacturer,
                pnp_class=dev.pnp_class,
                service=dev.service,
                hardware_ids=dev.hardware_ids,
                status=dev.status,
                volume_paths=dev.volume_paths,
                serial_number=dev.serial_number,
                device_type=dev.device_type,
                parent_device_id=parent_id,
                port_location=dev.port_location,
                serial_is_synthesized=dev.serial_is_synthesized,
                confidence=dev.confidence,
                provenance=dev.provenance,
            )
        else:
            devices[device_id] = dev

    return devices


def _block_matches_device(dev_spec: str, block_name: str) -> bool:
    spec_name = Path(dev_spec).name
    if spec_name == block_name:
        return True
    if spec_name.startswith(block_name):
        suffix = spec_name[len(block_name) :]
        return suffix.lstrip("p").isdigit()
    return False


def _find_mount_points_for_sysfs(device_path: Path) -> set[str]:
    """Find mount points associated with this USB device, including dm-crypt/LUKS holders."""
    mount_points: set[str] = set()
    proc_mounts = Path("/proc/mounts")
    if not proc_mounts.is_file():
        return mount_points

    block_names: set[str] = set()
    for root_dir, dirs, _ in os.walk(device_path):
        if "block" in dirs:
            block_dir = Path(root_dir) / "block"
            try:
                for b in block_dir.iterdir():
                    block_names.add(b.name)
            except OSError:
                pass

    if not block_names:
        return mount_points

    # Resolve any device-mapper / LUKS holders mapped over USB partitions (e.g. sda1 -> dm-0 -> /dev/mapper/...)
    mapper_aliases: set[str] = set()
    sys_class_block = Path("/sys/class/block")
    if sys_class_block.is_dir():
        pending_blocks = list(block_names)
        visited_blocks: set[str] = set()
        while pending_blocks:
            bname = pending_blocks.pop()
            if bname in visited_blocks:
                continue
            visited_blocks.add(bname)
            dm_name_file = sys_class_block / bname / "dm" / "name"
            if dm_name_file.is_file():
                try:
                    dm_name = dm_name_file.read_text(encoding="utf-8", errors="replace").strip()
                    if dm_name:
                        mapper_aliases.add(dm_name)
                except OSError:
                    pass
            # Collect holders from parent block and any partition subdirs (sda/sda1/holders/*)
            candidate_holder_dirs = [sys_class_block / bname / "holders"]
            try:
                for sub in (sys_class_block / bname).iterdir():
                    if sub.is_dir() and sub.name.startswith(bname):
                        candidate_holder_dirs.append(sub / "holders")
            except OSError:
                pass
            for holders_dir in candidate_holder_dirs:
                if holders_dir.is_dir():
                    try:
                        for holder in holders_dir.iterdir():
                            block_names.add(holder.name)
                            pending_blocks.append(holder.name)
                    except OSError:
                        pass

    try:
        for line in proc_mounts.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                dev_spec, mount_dir = parts[0], parts[1].replace("\\040", " ")
                spec_name = Path(dev_spec).name
                if any(_block_matches_device(dev_spec, b_name) for b_name in block_names) or (
                    dev_spec.startswith("/dev/mapper/") and spec_name in mapper_aliases
                ):
                    mount_points.add(mount_dir)
    except OSError:
        pass

    return mount_points


class LinuxUdevProvider(DeviceProvider):
    """Enumerate USB devices on Linux via pyudev or sysfs with netlink change events."""

    def __init__(self, sysfs_root: str | Path = LINUX_USB_SYSFS_ROOT) -> None:
        self.sysfs_root = Path(sysfs_root)
        self._pyudev_mod: Any = None
        self._udev_context: Any = None
        self._udev_monitor: Any = None
        try:
            pyudev = importlib.import_module("pyudev")
            self._pyudev_mod = pyudev
            self._udev_context = pyudev.Context()
        except ImportError:
            pass

    def _ensure_monitor(self) -> Any:
        if self._udev_monitor is not None:
            return self._udev_monitor
        if self._pyudev_mod is None or self._udev_context is None:
            return None
        try:
            monitor = self._pyudev_mod.Monitor.from_netlink(self._udev_context)
            monitor.filter_by(subsystem="usb")
            monitor.filter_by(subsystem="block")
            monitor.start()
            self._udev_monitor = monitor
            return monitor
        except (OSError, RuntimeError, ValueError, AttributeError) as exc:
            logger.debug("pyudev netlink monitor unavailable (%s); using interval wait", exc)
            return None

    def wait_for_change(
        self,
        timeout_seconds: float = 1.0,
        stop_event: Event | None = None,
        debounce_seconds: float = 0.15,
    ) -> bool:
        """Wait for a udev USB/block arrival/removal netlink event up to timeout_seconds."""
        if timeout_seconds <= 0:
            return False
        if stop_event is not None and stop_event.is_set():
            return False

        monitor = self._ensure_monitor()
        if monitor is None:
            if stop_event is not None:
                stop_event.wait(timeout_seconds)
            return False

        import select

        deadline = __import__("time").monotonic() + timeout_seconds
        try:
            fd = monitor.fileno()
        except (OSError, AttributeError, ValueError):
            if stop_event is not None:
                stop_event.wait(timeout_seconds)
            return False

        while not (stop_event is not None and stop_event.is_set()):
            remaining = deadline - __import__("time").monotonic()
            if remaining <= 0:
                return False
            readable, _, _ = select.select([fd], [], [], min(remaining, 0.2))
            if readable:
                # Drain queued udev netlink bursts during short debounce window
                while monitor.poll(timeout=0) is not None:
                    pass
                if debounce_seconds > 0:
                    if stop_event is not None and stop_event.wait(debounce_seconds):
                        return False
                    while monitor.poll(timeout=0) is not None:
                        pass
                return True
        return False

    def list_devices(self) -> dict[str, UsbDevice]:
        if self._udev_context is not None:
            try:
                return self._list_devices_pyudev()
            except (OSError, RuntimeError, ValueError, KeyError, AttributeError) as exc:
                logger.debug("pyudev enumeration failed, falling back to sysfs: %s", exc)

        return enumerate_sysfs_devices(self.sysfs_root)

    def _list_devices_pyudev(self) -> dict[str, UsbDevice]:
        devices: dict[str, UsbDevice] = {}
        port_to_device_id: dict[str, str] = {}
        pending: list[tuple[str, str, UsbDevice]] = []

        for dev in self._udev_context.list_devices(subsystem="usb", DEVTYPE="usb_device"):
            sys_name = str(dev.sys_name)
            if _LINUX_ROOT_HUB_RE.match(sys_name):
                continue

            vid = dev.get("ID_VENDOR_ID") or dev.attributes.get("idVendor")
            pid = dev.get("ID_MODEL_ID") or dev.attributes.get("idProduct")
            if not vid or not pid:
                continue

            vid_str = (vid.decode() if isinstance(vid, bytes) else str(vid)).strip().upper().zfill(4)
            pid_str = (pid.decode() if isinstance(pid, bytes) else str(pid)).strip().upper().zfill(4)

            serial = dev.get("ID_SERIAL_SHORT") or dev.attributes.get("serial")
            serial_str = serial.decode().strip() if isinstance(serial, bytes) else (str(serial).strip() if serial else None)
            if not serial_str:
                serial_str = None

            manufacturer = dev.get("ID_VENDOR") or _read_sysfs_attr(Path(dev.sys_path), "manufacturer")
            product = dev.get("ID_MODEL") or _read_sysfs_attr(Path(dev.sys_path), "product")

            sys_path = Path(dev.sys_path)
            dev_class = _read_sysfs_attr(sys_path, "bDeviceClass")
            authorized = _read_sysfs_attr(sys_path, "authorized")
            iface_descs, mi_tags = _collect_sysfs_interfaces(sys_path.parent, sys_name)
            pnp_class, sub_names, sub_classes = _classify_usb_classes(dev_class, iface_descs)

            hw_ids = [f"USB\\VID_{vid_str}&PID_{pid_str}"]
            if len(mi_tags) > 1:
                for tag in mi_tags:
                    hw_ids.append(f"USB\\VID_{vid_str}&PID_{pid_str}&MI_{tag}")
            hw_tuple = tuple(hw_ids)

            device_id = f"USB/{sys_name}/VID_{vid_str}&PID_{pid_str}"
            if serial_str:
                device_id += f"/{serial_str}"

            volume_paths = _find_mount_points_for_sysfs(sys_path)
            if pnp_class is None and volume_paths:
                pnp_class = "Mass Storage"

            category = infer_device_category(
                device_id=device_id,
                name=str(product) if product else None,
                pnp_class=pnp_class,
                service="usb",
                hardware_ids=hw_tuple,
                sub_names=sub_names,
                sub_classes=sub_classes,
            )
            friendly = str(product) if product else infer_friendly_name(
                device_id=device_id,
                manufacturer=str(manufacturer) if manufacturer else None,
                device_category=category,
                sub_names=sub_names,
            )
            fp = extract_fingerprint(
                device_id=device_id,
                hardware_ids=hw_tuple,
                pnp_class=pnp_class,
                service="usb",
                name=friendly,
                manufacturer=str(manufacturer) if manufacturer else None,
                sub_names=sub_names,
                sub_classes=sub_classes,
                explicit_serial=serial_str,
            )
            provenance = dict(fp.provenance)
            provenance["inventory_source"] = "linux_pyudev"
            provenance["port_location"] = sys_name
            if dev_class:
                provenance["bDeviceClass"] = dev_class.strip().upper().zfill(2)

            usb_dev = UsbDevice(
                device_id=device_id,
                name=friendly,
                manufacturer=str(manufacturer) if manufacturer else None,
                pnp_class=pnp_class or "USB Device",
                service="usb",
                hardware_ids=hw_tuple,
                status="Authorized" if authorized != "0" else "Blocked",
                volume_paths=tuple(sorted(volume_paths)),
                serial_number=serial_str,
                device_type=category,
                port_location=sys_name,
                serial_is_synthesized=fp.serial_is_synthesized,
                confidence=fp.confidence,
                provenance=provenance,
            )
            port_to_device_id[sys_name] = device_id
            pending.append((sys_name, device_id, usb_dev))

        for port_name, device_id, usb_dev in pending:
            parent_id: str | None = None
            if _LINUX_PORT_RE.match(port_name) and "." in port_name:
                parent_id = port_to_device_id.get(port_name.rsplit(".", 1)[0])
            if parent_id:
                devices[device_id] = UsbDevice(
                    device_id=usb_dev.device_id,
                    name=usb_dev.name,
                    manufacturer=usb_dev.manufacturer,
                    pnp_class=usb_dev.pnp_class,
                    service=usb_dev.service,
                    hardware_ids=usb_dev.hardware_ids,
                    status=usb_dev.status,
                    volume_paths=usb_dev.volume_paths,
                    serial_number=usb_dev.serial_number,
                    device_type=usb_dev.device_type,
                    parent_device_id=parent_id,
                    port_location=usb_dev.port_location,
                    serial_is_synthesized=usb_dev.serial_is_synthesized,
                    confidence=usb_dev.confidence,
                    provenance=usb_dev.provenance,
                )
            else:
                devices[device_id] = usb_dev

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
            logger.info("Stopping USB Analyzer Linux device monitor")
            stop_event.set()
        logger.info("USB Analyzer Linux device monitor stopped")
    finally:
        _restore_signal_handlers(prev_signals)
        close_managed_handlers()


if __name__ == "__main__":
    main()
