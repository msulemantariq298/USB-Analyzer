"""Authoritative host capability probing and runtime health diagnostics."""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
from contextlib import suppress
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from usb_analyzer.core.config import Settings, get_settings
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.core.migrations import SCHEMA_VERSION, sqlite_connection
from usb_analyzer.core.spool import OfflineEventSpool
from usb_analyzer.storage_scanner.analyzer import probe_antivirus_capabilities
from usb_analyzer.storage_scanner.signatures import SignatureEngine

if TYPE_CHECKING:
    from usb_analyzer.hid_detector.detector import BadUsbDetector

LINUX_USB_SYSFS_ROOT = Path("/sys/bus/usb/devices")
LINUX_INPUT_DEV_DIR = Path("/dev/input")


class CapabilityState(StrEnum):
    """Truthful operational states for security subsystems."""

    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class CapabilityItem(BaseModel):
    """Single verified subsystem capability report."""

    name: str
    status: CapabilityState
    mechanism: str
    detail: str
    verified: bool
    metadata: dict[str, Any] = Field(default_factory=dict)


class StorageScannerCapability(CapabilityItem):
    """Capability report for the YARA-X and static storage scanner."""

    yara_x_active: bool = False
    rule_count: int = 0
    rule_set_version: str = ""
    hash_ioc_count: int = 0


class HidMonitoringCapability(CapabilityItem):
    """Capability report for OS-native non-logging HID timing hooks."""

    per_device_attribution: bool = False
    backend: str = "null"


class EnforcementCapability(CapabilityItem):
    """Capability report for hardware port isolation/blocking."""

    backend: str = "unknown"
    can_block_ports: bool = False


class AntivirusCapability(CapabilityItem):
    """Capability report for host antivirus CLI/daemon detection."""

    engine: str = "none"
    probe_status: str = "UNAVAILABLE"
    binary_path: str | None = None
    integrated_in_scan_pipeline: bool = False
    os_realtime_block_detection: bool = False


class DatabaseHealthCapability(CapabilityItem):
    """Capability report for SQLite persistence and schema/integrity state."""

    schema_version: int = 0
    integrity_ok: bool = False


class EventQueueHealthCapability(CapabilityItem):
    """Capability report for offline event spooling backlog."""

    spooled_events: int = 0


class WebsocketHealthCapability(CapabilityItem):
    """Capability report for authenticated WebSocket telemetry streaming."""

    active_clients: int = 0


class SystemCapabilities(BaseModel):
    """Full host security capability and health snapshot."""

    os_platform: str
    app_version: str
    python_version: str
    is_admin: bool
    policy_mode: str
    device_monitoring: CapabilityItem
    storage_scanner: StorageScannerCapability
    hid_monitoring: HidMonitoringCapability
    enforcement: EnforcementCapability
    quarantine: CapabilityItem
    antivirus_integration: AntivirusCapability
    database_health: DatabaseHealthCapability
    event_queue_health: EventQueueHealthCapability
    websocket_health: WebsocketHealthCapability


def detect_os_platform() -> str:
    """Return normalized OS platform identifier ('windows', 'linux', or sys.platform)."""
    if os.name == "nt" or sys.platform == "win32":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def is_process_admin() -> bool:
    """Return True only when the current process holds Administrator/root privileges."""
    if os.name == "nt":
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return False
        try:
            return bool(windll.shell32.IsUserAnAdmin() != 0)
        except (AttributeError, OSError):
            return False

    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid):
        try:
            return int(geteuid()) == 0
        except OSError:
            return False
    return False


def _read_monitor_heartbeat(settings: Settings) -> dict[str, Any] | None:
    """Read monitor process heartbeat metadata from SQLite policy_settings if present."""
    if not settings.database_path.is_file():
        return None
    with suppress(sqlite3.Error, OSError, ValueError, TypeError):
        with sqlite_connection(settings.database_path) as connection:
            row = connection.execute(
                "SELECT value FROM policy_settings WHERE key = 'monitor_heartbeat'"
            ).fetchone()
        if row is not None and row["value"]:
            parsed = json.loads(str(row["value"]))
            if isinstance(parsed, dict):
                return parsed
    return None


def _is_heartbeat_fresh(heartbeat: dict[str, Any] | None, *, max_age_seconds: float = 20.0) -> bool:
    if not heartbeat or str(heartbeat.get("status") or "").lower() != "running":
        return False
    raw_pid = heartbeat.get("pid")
    if isinstance(raw_pid, int) and raw_pid > 0:
        from usb_analyzer.service import is_pid_running

        if not is_pid_running(raw_pid):
            return False
    updated_raw = heartbeat.get("updated_at")
    if isinstance(updated_raw, str) and updated_raw.strip():
        with suppress(ValueError):
            updated_dt = datetime.fromisoformat(updated_raw.strip())
            if updated_dt.tzinfo is None:
                updated_dt = updated_dt.replace(tzinfo=UTC)
            return (datetime.now(UTC) - updated_dt).total_seconds() <= max_age_seconds
    return False


def _detect_monitor_process_running(
    settings: Settings,
    *,
    heartbeat: dict[str, Any] | None = None,
) -> bool:
    """Check whether a detached monitor process is alive via PID tracking or fresh heartbeat."""
    from usb_analyzer.service import get_pid_file, get_stored_pids, is_pid_running

    pid_file = get_pid_file(settings)
    stored = get_stored_pids(pid_file)
    monitor_pid = stored.get("monitor_pid")
    if monitor_pid is not None and is_pid_running(monitor_pid):
        return True
    hb = heartbeat if heartbeat is not None else _read_monitor_heartbeat(settings)
    return _is_heartbeat_fresh(hb)


def _find_pnputil_path() -> str | None:
    which_hit = shutil.which("pnputil")
    if which_hit:
        return which_hit
    system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
    candidate = system_root / "System32" / "pnputil.exe"
    return str(candidate) if candidate.is_file() else None


def _probe_device_monitoring(os_platform: str, *, monitor_running: bool) -> CapabilityItem:
    if os_platform == "windows":
        has_wmi = importlib.util.find_spec("wmi") is not None
        has_com = (
            importlib.util.find_spec("pythoncom") is not None
            or importlib.util.find_spec("win32com") is not None
        )
        setupapi_ok = (
            getattr(ctypes, "WinDLL", None) is not None
            and getattr(ctypes, "Structure", None) is not None
        )
        if setupapi_ok and has_wmi and has_com:
            detail = (
                "Windows SetupAPI + cfgmgr32 fast PnP enumeration (and WMI/COM event watcher) is ready"
                + (" and detached monitor service is running." if monitor_running else " (on-demand API inventory ready; detached monitor process not started).")
            )
            return CapabilityItem(
                name="Device Monitoring",
                status=CapabilityState.ACTIVE,
                mechanism="Windows SetupAPI + cfgmgr32 + WMI Win32_DeviceChangeEvent",
                detail=detail,
                verified=True,
                metadata={
                    "backend": "windows_setupapi",
                    "wmi_available": True,
                    "monitor_process_running": monitor_running,
                },
            )
        if has_wmi and has_com:
            detail = (
                "Windows WMI (Win32_PnPEntity + Win32_DeviceChangeEvent) inventory is ready"
                + (" and detached monitor service is running." if monitor_running else " (on-demand API inventory ready; detached monitor process not started).")
            )
            return CapabilityItem(
                name="Device Monitoring",
                status=CapabilityState.ACTIVE,
                mechanism="Windows WMI (Win32_PnPEntity / Win32_DeviceChangeEvent)",
                detail=detail,
                verified=True,
                metadata={"backend": "windows_wmi", "monitor_process_running": monitor_running},
            )
        if setupapi_ok:
            return CapabilityItem(
                name="Device Monitoring",
                status=CapabilityState.DEGRADED,
                mechanism="Windows SetupAPI + cfgmgr32",
                detail="SetupAPI PnP enumeration active; optional WMI event packages unavailable.",
                verified=True,
                metadata={"backend": "windows_setupapi", "wmi_available": False, "monitor_process_running": monitor_running},
            )
        return CapabilityItem(
            name="Device Monitoring",
            status=CapabilityState.UNAVAILABLE,
            mechanism="Windows WMI / SetupAPI",
            detail="Required WMI/pywin32/SetupAPI interfaces are unavailable on this host.",
            verified=False,
            metadata={"backend": "windows_wmi", "monitor_process_running": monitor_running},
        )

    if os_platform == "linux":
        has_pyudev = importlib.util.find_spec("pyudev") is not None
        has_sysfs = LINUX_USB_SYSFS_ROOT.is_dir()
        if has_pyudev and has_sysfs:
            return CapabilityItem(
                name="Device Monitoring",
                status=CapabilityState.ACTIVE,
                mechanism="Linux pyudev + sysfs (/sys/bus/usb/devices)",
                detail=(
                    "Linux pyudev and sysfs USB enumeration are ready"
                    + (" and detached monitor service is running." if monitor_running else " (on-demand API inventory ready; detached monitor process not started).")
                ),
                verified=True,
                metadata={"backend": "linux_pyudev", "sysfs_available": True, "monitor_process_running": monitor_running},
            )
        if has_sysfs:
            return CapabilityItem(
                name="Device Monitoring",
                status=CapabilityState.DEGRADED,
                mechanism="Linux sysfs (/sys/bus/usb/devices)",
                detail="sysfs USB enumeration is ready, but optional python-pyudev package is not installed.",
                verified=True,
                metadata={"backend": "linux_sysfs", "sysfs_available": True, "monitor_process_running": monitor_running},
            )
        return CapabilityItem(
            name="Device Monitoring",
            status=CapabilityState.UNAVAILABLE,
            mechanism="Linux pyudev / sysfs",
            detail="/sys/bus/usb/devices is unavailable on this host.",
            verified=False,
            metadata={"backend": "linux_sysfs", "sysfs_available": False, "monitor_process_running": monitor_running},
        )

    return CapabilityItem(
        name="Device Monitoring",
        status=CapabilityState.UNSUPPORTED,
        mechanism=f"{os_platform} (unsupported)",
        detail=f"Hardware USB monitoring is only supported on Windows and Linux (current: {os_platform}).",
        verified=False,
        metadata={"backend": "unsupported"},
    )


def _probe_storage_scanner(signature_engine: SignatureEngine | None) -> StorageScannerCapability:
    try:
        engine = signature_engine or SignatureEngine()
        yara_active = bool(engine.yara_x_active)
        rule_count = len(engine.rules)
        rule_version = str(engine.rule_set_version)
        hash_count = len(engine.known_hashes)
        if yara_active and rule_count > 0:
            status = CapabilityState.ACTIVE
            verified = True
            detail = (
                f"VirusTotal YARA-X active with {rule_count} signature rule(s) and "
                f"{hash_count} malware hash IOC(s); read-only bounded scanning enforced."
            )
        elif rule_count > 0 or hash_count > 0:
            status = CapabilityState.DEGRADED
            verified = False
            detail = f"Partial scanner readiness: {rule_count} rule(s), {hash_count} hash IOC(s)."
        else:
            status = CapabilityState.UNAVAILABLE
            verified = False
            detail = "No YARA-X rules or malware hash IOCs are loaded."
    except (OSError, RuntimeError, ValueError) as exc:
        return StorageScannerCapability(
            name="Storage Scanner",
            status=CapabilityState.ERROR,
            mechanism="VirusTotal YARA-X + Static Analyzer",
            detail=f"Signature engine initialization failed: {exc}",
            verified=False,
        )

    meta = {
        "yara_x_active": yara_active,
        "rule_count": rule_count,
        "rule_set_version": rule_version,
        "hash_ioc_count": hash_count,
    }
    return StorageScannerCapability(
        name="Storage Scanner",
        status=status,
        mechanism="VirusTotal YARA-X + SHA-256/MD5 + Shannon Entropy + Magic Bytes",
        detail=detail,
        verified=verified,
        metadata=meta,
        yara_x_active=yara_active,
        rule_count=rule_count,
        rule_set_version=rule_version,
        hash_ioc_count=hash_count,
    )


def _probe_hid_monitoring(
    os_platform: str,
    *,
    hid_detector: BadUsbDetector | None,
    monitor_running: bool,
    monitor_heartbeat: dict[str, Any] | None = None,
) -> HidMonitoringCapability:
    if hid_detector is not None:
        raw = dict(hid_detector.get_capability_status())
        raw_status = str(raw.get("status") or "INACTIVE").upper()
        try:
            state = CapabilityState(raw_status)
        except ValueError:
            state = CapabilityState.UNAVAILABLE
        per_dev = bool(raw.get("per_device_attribution", False))
        backend = str(raw.get("backend") or "null")
        detail = str(raw.get("detail") or "HID detector status reported by active instance.")
        return HidMonitoringCapability(
            name="HID Keystroke Defense",
            status=state,
            mechanism=f"BadUSB Timing Analysis ({backend})",
            detail=detail,
            verified=(state == CapabilityState.ACTIVE),
            metadata={"backend": backend, "per_device_attribution": per_dev, "monitored_devices": raw.get("monitored_devices", 0)},
            per_device_attribution=per_dev,
            backend=backend,
        )

    hb_fresh = _is_heartbeat_fresh(monitor_heartbeat)
    hb_hid = monitor_heartbeat.get("hid") if (hb_fresh and isinstance(monitor_heartbeat, dict) and isinstance(monitor_heartbeat.get("hid"), dict)) else None
    hb_hid_status = str(hb_hid.get("status") or "").upper() if hb_hid else ""

    if os_platform == "windows":
        has_win_api = (
            getattr(ctypes, "WinDLL", None) is not None
            and getattr(ctypes, "WINFUNCTYPE", None) is not None
        )
        if not has_win_api:
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.UNAVAILABLE,
                mechanism="Windows Raw Input (WM_INPUT + GetRawInputDeviceInfoW)",
                detail="ctypes WinDLL/WINFUNCTYPE unavailable for Raw Input keyboard hook.",
                verified=False,
                metadata={"backend": "windows_raw_input", "per_device_attribution": False},
                per_device_attribution=False,
                backend="windows_raw_input",
            )
        if hb_hid and hb_hid_status in ("UNAVAILABLE", "ERROR"):
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState(hb_hid_status),
                mechanism="Windows Raw Input (WM_INPUT + GetRawInputDeviceInfoW)",
                detail=str(hb_hid.get("detail") or "Monitor service reported Windows Raw Input unavailable (likely Session-0 service isolation)."),
                verified=False,
                metadata={
                    "backend": str(hb_hid.get("backend") or "windows_raw_input"),
                    "per_device_attribution": bool(hb_hid.get("per_device_attribution", False)),
                    "monitor_process_running": True,
                    "heartbeat_status": hb_hid_status,
                },
                per_device_attribution=bool(hb_hid.get("per_device_attribution", False)),
                backend=str(hb_hid.get("backend") or "windows_raw_input"),
            )
        if monitor_running:
            detail_msg = (
                f"Monitor process active; Windows Raw Input hook reported {hb_hid_status or 'RUNNING'} "
                f"(per_device_attribution={bool(hb_hid.get('per_device_attribution', True)) if hb_hid else True})."
                if hb_hid
                else (
                    "Monitor process is running; Windows Raw Input timing hook executes in the "
                    "detached monitor process (API process cannot directly verify desktop session HWND pump)."
                )
            )
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.DEGRADED,
                mechanism="Windows Raw Input (WM_INPUT + GetRawInputDeviceInfoW)",
                detail=detail_msg,
                verified=False,
                metadata={
                    "backend": "windows_raw_input",
                    "per_device_attribution": bool(hb_hid.get("per_device_attribution", True)) if hb_hid else True,
                    "monitor_process_running": True,
                    **({"heartbeat_hid": hb_hid} if hb_hid else {}),
                },
                per_device_attribution=bool(hb_hid.get("per_device_attribution", True)) if hb_hid else True,
                backend="windows_raw_input",
            )
        return HidMonitoringCapability(
            name="HID Keystroke Defense",
            status=CapabilityState.INACTIVE,
            mechanism="Windows Raw Input (WM_INPUT + GetRawInputDeviceInfoW)",
            detail=(
                "Windows Raw Input (WM_INPUT) non-logging keyboard timing hook is supported on this host, "
                "but no HID listener is active in standalone API mode (start monitor service to activate)."
            ),
            verified=False,
            metadata={"backend": "windows_raw_input", "per_device_attribution": False, "monitor_process_running": False},
            per_device_attribution=False,
            backend="windows_raw_input",
        )

    if os_platform == "linux":
        has_evdev = importlib.util.find_spec("evdev") is not None
        if not has_evdev:
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.UNAVAILABLE,
                mechanism="Linux evdev (/dev/input/event*)",
                detail="python-evdev package is not installed; Linux HID timing capture unavailable.",
                verified=False,
                metadata={"backend": "linux_evdev", "per_device_attribution": False},
                per_device_attribution=False,
                backend="linux_evdev",
            )
        event_nodes = sorted(LINUX_INPUT_DEV_DIR.glob("event*")) if LINUX_INPUT_DEV_DIR.is_dir() else []
        if not event_nodes:
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.UNAVAILABLE,
                mechanism="Linux evdev (/dev/input/event*)",
                detail="No /dev/input/event* input nodes found on this host.",
                verified=False,
                metadata={"backend": "linux_evdev", "per_device_attribution": False},
                per_device_attribution=False,
                backend="linux_evdev",
            )
        readable = any(os.access(node, os.R_OK) for node in event_nodes)
        if not readable:
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.UNAVAILABLE,
                mechanism="Linux evdev (/dev/input/event*)",
                detail=(
                    "Permission denied reading /dev/input/event*; add service user to 'input' group "
                    "or grant CAP_DAC_READ_SEARCH."
                ),
                verified=False,
                metadata={"backend": "linux_evdev", "per_device_attribution": False},
                per_device_attribution=False,
                backend="linux_evdev",
            )
        if monitor_running:
            return HidMonitoringCapability(
                name="HID Keystroke Defense",
                status=CapabilityState.DEGRADED,
                mechanism="Linux evdev (/dev/input/event*)",
                detail=(
                    "Monitor process is running and /dev/input/event* is readable; "
                    "evdev hook executes inside the detached monitor process."
                ),
                verified=False,
                metadata={"backend": "linux_evdev", "per_device_attribution": True, "monitor_process_running": True},
                per_device_attribution=True,
                backend="linux_evdev",
            )
        return HidMonitoringCapability(
            name="HID Keystroke Defense",
            status=CapabilityState.INACTIVE,
            mechanism="Linux evdev (/dev/input/event*)",
            detail=(
                "Linux evdev /dev/input/event* is readable, but the HID timing listener is inactive "
                "in standalone API mode (start monitor service to activate)."
            ),
            verified=False,
            metadata={"backend": "linux_evdev", "per_device_attribution": False, "monitor_process_running": False},
            per_device_attribution=False,
            backend="linux_evdev",
        )

    return HidMonitoringCapability(
        name="HID Keystroke Defense",
        status=CapabilityState.UNSUPPORTED,
        mechanism="Unsupported Platform",
        detail=f"No native HID keystroke timing backend available on {os_platform}.",
        verified=False,
        metadata={"backend": "null", "per_device_attribution": False},
        per_device_attribution=False,
        backend="null",
    )


def _probe_enforcement(
    os_platform: str,
    *,
    is_admin: bool,
    policy_mode: str,
) -> EnforcementCapability:
    if os_platform == "windows":
        pnputil_path = _find_pnputil_path()
        mechanism = "Windows pnputil (/disable-device, post-connection PnP)"
        if policy_mode == "audit_only":
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.INACTIVE,
                mechanism=mechanism,
                detail=(
                    "Audit-only policy mode active: USB port blocking is disabled (observe and log only). "
                    "Note: Windows pnputil disables devices post-connection rather than blocking pre-driver."
                ),
                verified=True,
                metadata={"backend": "pnputil", "can_block_ports": False, "pnputil_path": pnputil_path},
                backend="pnputil",
                can_block_ports=False,
            )
        if pnputil_path is None:
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.UNAVAILABLE,
                mechanism=mechanism,
                detail="pnputil.exe was not found on PATH or System32; hardware port isolation is unavailable.",
                verified=False,
                metadata={"backend": "pnputil", "can_block_ports": False, "pnputil_path": None},
                backend="pnputil",
                can_block_ports=False,
            )
        if not is_admin:
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.DEGRADED,
                mechanism=mechanism,
                detail=(
                    "pnputil.exe is present, but Administrator privileges are required to disable/enable USB ports. "
                    "Without elevation, policy violations are logged and alerted only (Windows acts post-connection)."
                ),
                verified=True,
                metadata={"backend": "pnputil", "can_block_ports": False, "pnputil_path": pnputil_path},
                backend="pnputil",
                can_block_ports=False,
            )
        return EnforcementCapability(
            name="Port Enforcement",
            status=CapabilityState.ACTIVE,
            mechanism=mechanism,
            detail=(
                "pnputil.exe active with Administrator privileges. Note: Windows isolates USB devices "
                "post-connection (after initial PnP enumeration) rather than Linux pre-driver bus authorization."
            ),
            verified=True,
            metadata={"backend": "pnputil", "can_block_ports": True, "pnputil_path": pnputil_path},
            backend="pnputil",
            can_block_ports=True,
        )

    if os_platform == "linux":
        mechanism = "Linux sysfs USB authorization (/sys/bus/usb/devices/*/authorized, pre-driver)"
        sysfs_available = LINUX_USB_SYSFS_ROOT.is_dir()
        if policy_mode == "audit_only":
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.INACTIVE,
                mechanism=mechanism,
                detail="Audit-only policy mode active: Linux sysfs USB authorization writes are disabled.",
                verified=True,
                metadata={"backend": "linux_sysfs", "can_block_ports": False, "sysfs_available": sysfs_available},
                backend="linux_sysfs",
                can_block_ports=False,
            )
        if not sysfs_available:
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.UNAVAILABLE,
                mechanism=mechanism,
                detail="/sys/bus/usb/devices is not accessible on this Linux host.",
                verified=False,
                metadata={"backend": "linux_sysfs", "can_block_ports": False, "sysfs_available": False},
                backend="linux_sysfs",
                can_block_ports=False,
            )
        udev_writable = False
        if not is_admin:
            try:
                udev_writable = any(
                    os.access(auth_file, os.W_OK)
                    for auth_file in LINUX_USB_SYSFS_ROOT.glob("*/authorized")
                    if auth_file.is_file()
                )
            except OSError:
                udev_writable = False
        if not is_admin and not udev_writable:
            return EnforcementCapability(
                name="Port Enforcement",
                status=CapabilityState.DEGRADED,
                mechanism=mechanism,
                detail=(
                    "Linux sysfs pre-driver USB authorization requires root privileges (euid=0) "
                    "or udev write permissions on /sys/bus/usb/devices/*/authorized."
                ),
                verified=True,
                metadata={"backend": "linux_sysfs", "can_block_ports": False, "sysfs_available": True, "udev_writable": False},
                backend="linux_sysfs",
                can_block_ports=False,
            )
        return EnforcementCapability(
            name="Port Enforcement",
            status=CapabilityState.ACTIVE,
            mechanism=mechanism,
            detail=(
                "Linux sysfs pre-driver USB port authorization active via udev group write permissions."
                if udev_writable and not is_admin
                else "Linux sysfs pre-driver USB port authorization active with root privileges."
            ),
            verified=True,
            metadata={
                "backend": "linux_sysfs",
                "can_block_ports": True,
                "sysfs_available": True,
                "udev_writable": udev_writable or is_admin,
            },
            backend="linux_sysfs",
            can_block_ports=True,
        )

    return EnforcementCapability(
        name="Port Enforcement",
        status=CapabilityState.UNSUPPORTED,
        mechanism="Unsupported Platform",
        detail=f"Hardware port blocking is not supported on {os_platform}.",
        verified=False,
        metadata={"backend": "unsupported", "can_block_ports": False},
        backend="unsupported",
        can_block_ports=False,
    )


def _probe_quarantine(settings: Settings, *, policy_mode: str) -> CapabilityItem:
    qdir = settings.quarantine_dir
    mechanism = "Reversible QuarantineVault (O_EXCL + SHA-256 verification)"
    try:
        qdir.mkdir(parents=True, exist_ok=True)
        writable = qdir.is_dir() and os.access(qdir, os.W_OK | os.R_OK)
    except OSError as exc:
        return CapabilityItem(
            name="Quarantine Vault",
            status=CapabilityState.ERROR,
            mechanism=mechanism,
            detail=f"Quarantine directory '{qdir}' is inaccessible: {exc}",
            verified=False,
            metadata={"quarantine_dir": str(qdir)},
        )

    if not writable:
        return CapabilityItem(
            name="Quarantine Vault",
            status=CapabilityState.UNAVAILABLE,
            mechanism=mechanism,
            detail=f"Quarantine directory '{qdir}' is not writable.",
            verified=False,
            metadata={"quarantine_dir": str(qdir)},
        )

    if policy_mode == "audit_only":
        return CapabilityItem(
            name="Quarantine Vault",
            status=CapabilityState.INACTIVE,
            mechanism=mechanism,
            detail=f"Read-only audit mode active: vault at '{qdir}' refuses quarantine mutations.",
            verified=True,
            metadata={"quarantine_dir": str(qdir), "read_only_audit": True},
        )

    return CapabilityItem(
        name="Quarantine Vault",
        status=CapabilityState.ACTIVE,
        mechanism=mechanism,
        detail=f"Operator-controlled reversible quarantine vault ready at '{qdir}'.",
        verified=True,
        metadata={"quarantine_dir": str(qdir), "read_only_audit": False},
    )


def _probe_antivirus(
    settings: Settings | None = None,
    *,
    av_probe: dict[str, Any] | None = None,
) -> AntivirusCapability:
    probe = dict(av_probe) if av_probe is not None else probe_antivirus_capabilities()
    probe_status = str(probe.get("status") or "UNAVAILABLE").upper()
    engine = str(probe.get("engine") or "none")
    binary_path = probe.get("binary_path")
    opt_in_enabled = bool(settings.host_av_scan_enabled) if settings is not None else False
    integrated = bool(probe.get("integrated_in_scan_pipeline", False)) or (
        opt_in_enabled and probe_status == "AVAILABLE"
    )
    os_rt = bool(probe.get("os_realtime_block_detection", False))
    detail = str(probe.get("detail") or "")
    if integrated and not probe.get("integrated_in_scan_pipeline", False):
        detail = f"{detail} Opt-in host antivirus CLI triage enabled."

    if probe_status == "UNAVAILABLE":
        state = CapabilityState.UNAVAILABLE
        verified = False
    elif probe_status == "INACTIVE":
        state = CapabilityState.INACTIVE
        verified = True
    elif integrated:
        state = CapabilityState.ACTIVE
        verified = True
    elif os_rt:
        state = CapabilityState.DEGRADED
        verified = True
    else:
        state = CapabilityState.INACTIVE
        verified = True

    return AntivirusCapability(
        name="Host Antivirus Integration",
        status=state,
        mechanism=f"Host AV Probe ({engine})",
        detail=detail,
        verified=verified,
        metadata=dict(probe),
        engine=engine,
        probe_status=probe_status,
        binary_path=str(binary_path) if binary_path is not None else None,
        integrated_in_scan_pipeline=integrated,
        os_realtime_block_detection=os_rt,
    )


def _probe_database_health(settings: Settings, event_store: EventStore | None) -> DatabaseHealthCapability:
    try:
        if event_store is not None:
            schema_version = event_store.get_schema_version()
            integrity_ok, integrity_msg = event_store.integrity_check()
        else:
            check = DatabaseBackupManager(settings.database_path).verify_database()
            schema_version = int(check.get("schema_version", 0))
            integrity_ok = bool(check.get("ok", False))
            integrity_msg = str(check.get("integrity", "unknown"))
    except (OSError, ValueError) as exc:
        return DatabaseHealthCapability(
            name="Database Integrity",
            status=CapabilityState.ERROR,
            mechanism="SQLite WAL + SHA-256 Event Hash Chain",
            detail=f"Database health probe failed: {exc}",
            verified=False,
            schema_version=0,
            integrity_ok=False,
        )

    if integrity_ok and schema_version >= SCHEMA_VERSION:
        state = CapabilityState.ACTIVE
    elif integrity_ok:
        state = CapabilityState.DEGRADED
    else:
        state = CapabilityState.ERROR

    return DatabaseHealthCapability(
        name="Database Integrity",
        status=state,
        mechanism="SQLite WAL + SHA-256 Event Hash Chain",
        detail=f"SQLite schema v{schema_version}; PRAGMA integrity_check: {integrity_msg}.",
        verified=integrity_ok,
        metadata={"schema_version": schema_version, "integrity_ok": integrity_ok, "integrity": integrity_msg},
        schema_version=schema_version,
        integrity_ok=integrity_ok,
    )


def _probe_event_queue_health(settings: Settings) -> EventQueueHealthCapability:
    spool_db = settings.spool_dir / "event_spool.db"
    spooled_events = 0
    if spool_db.is_file():
        try:
            spooled_events = OfflineEventSpool(settings.spool_dir).count()
        except (OSError, ValueError) as exc:
            return EventQueueHealthCapability(
                name="Offline Event Spool",
                status=CapabilityState.ERROR,
                mechanism="SQLite FIFO OfflineEventSpool",
                detail=f"Failed reading offline spool: {exc}",
                verified=False,
                spooled_events=0,
            )

    state = CapabilityState.DEGRADED if spooled_events > 0 else CapabilityState.ACTIVE
    detail = (
        f"{spooled_events} buffered event(s) waiting for API flush."
        if spooled_events > 0
        else "Offline event spool empty (0 pending events)."
    )
    return EventQueueHealthCapability(
        name="Offline Event Spool",
        status=state,
        mechanism="SQLite FIFO OfflineEventSpool",
        detail=detail,
        verified=True,
        metadata={"spooled_events": spooled_events},
        spooled_events=spooled_events,
    )


def _probe_websocket_health(websocket_client_count: int) -> WebsocketHealthCapability:
    active = max(0, int(websocket_client_count))
    return WebsocketHealthCapability(
        name="Telemetry WebSocket",
        status=CapabilityState.ACTIVE,
        mechanism="Authenticated FastAPI WebSocket (/api/v1/ws/telemetry)",
        detail=f"{active} authenticated WebSocket client(s) connected.",
        verified=True,
        metadata={"active_clients": active},
        active_clients=active,
    )


def collect_system_capabilities(
    *,
    settings: Settings | None = None,
    event_store: EventStore | None = None,
    policy_mode: str | None = None,
    signature_engine: SignatureEngine | None = None,
    hid_detector: BadUsbDetector | None = None,
    websocket_client_count: int = 0,
    monitor_active: bool | None = None,
    av_probe: dict[str, Any] | None = None,
) -> SystemCapabilities:
    """Collect verified OS, privilege, scanner, HID, enforcement, and DB capabilities."""
    cfg = settings or get_settings()
    os_platform = detect_os_platform()
    is_admin = is_process_admin()
    resolved_mode = (policy_mode or cfg.policy_mode).strip().lower()
    monitor_hb = _read_monitor_heartbeat(cfg)
    monitor_running = (
        monitor_active
        if monitor_active is not None
        else _detect_monitor_process_running(cfg, heartbeat=monitor_hb)
    )

    return SystemCapabilities(
        os_platform=os_platform,
        app_version=cfg.app_version,
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        is_admin=is_admin,
        policy_mode=resolved_mode,
        device_monitoring=_probe_device_monitoring(os_platform, monitor_running=monitor_running),
        storage_scanner=_probe_storage_scanner(signature_engine),
        hid_monitoring=_probe_hid_monitoring(
            os_platform,
            hid_detector=hid_detector,
            monitor_running=monitor_running,
            monitor_heartbeat=monitor_hb,
        ),
        enforcement=_probe_enforcement(os_platform, is_admin=is_admin, policy_mode=resolved_mode),
        quarantine=_probe_quarantine(cfg, policy_mode=resolved_mode),
        antivirus_integration=_probe_antivirus(cfg, av_probe=av_probe),
        database_health=_probe_database_health(cfg, event_store),
        event_queue_health=_probe_event_queue_health(cfg),
        websocket_health=_probe_websocket_health(websocket_client_count),
    )
