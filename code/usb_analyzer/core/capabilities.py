"""Authoritative host capability probing and runtime health diagnostics."""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
from contextlib import closing, suppress
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from usb_analyzer.core.config import Settings, get_settings
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.core.migrations import SCHEMA_VERSION
from usb_analyzer.core.process_lifecycle import (
    HEARTBEAT_KEY,
    MONITOR_ABSENT,
    MONITOR_RUNNING,
    MONITOR_STALLED,
    MONITOR_STOPPED,
    MonitorLiveness,
    assess_monitor,
    is_heartbeat_fresh,
    read_monitor_heartbeat,
)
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
    """Read the monitor heartbeat from SQLite ``policy_settings`` (read-only)."""
    return read_monitor_heartbeat(settings)


def _is_heartbeat_fresh(
    heartbeat: dict[str, Any] | None, *, max_age_seconds: float | None = None
) -> bool:
    """Fresh = ``running`` status, recent (``monitor_heartbeat_max_age_seconds``) and PID alive."""
    limit = max_age_seconds if max_age_seconds is not None else get_settings().monitor_heartbeat_max_age_seconds
    from usb_analyzer.service import is_pid_running

    return is_heartbeat_fresh(heartbeat, max_age_seconds=float(limit), pid_alive=is_pid_running)


def _read_pid_file_once(pid_file: Path) -> tuple[int | None, float | None]:
    """Read ``monitor_pid`` and its recorded ``create_time`` in a single JSON read."""
    if not pid_file.is_file():
        return None, None
    try:
        data = json.loads(pid_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    raw_pid = data.get("monitor_pid")
    mon_pid: int | None = None
    if not isinstance(raw_pid, bool):
        if isinstance(raw_pid, int) and raw_pid > 0:
            mon_pid = raw_pid
        elif isinstance(raw_pid, str) and raw_pid.strip().isdigit():
            parsed = int(raw_pid.strip())
            if parsed > 0:
                mon_pid = parsed
    raw_ct = (data.get("create_times") or {}).get("monitor_pid") if isinstance(data.get("create_times"), dict) else None
    create_time = float(raw_ct) if isinstance(raw_ct, (int, float)) and not isinstance(raw_ct, bool) and raw_ct > 0 else None
    return mon_pid, create_time


def _assess_monitor_liveness(
    settings: Settings,
    *,
    heartbeat: dict[str, Any] | None = None,
    monitor_active: bool | None = None,
) -> MonitorLiveness:
    """Single source of truth for "is the monitor process running" (heartbeat + verified PID).

    ``monitor_active`` is an explicit caller override (tests, in-process monitors).
    """
    if monitor_active is not None:
        return MonitorLiveness(
            MONITOR_RUNNING if monitor_active else MONITOR_ABSENT,
            "override",
            None,
            None,
            "Monitor state supplied by caller.",
            heartbeat,
        )
    from usb_analyzer import service

    pid_file = service.get_pid_file(settings)
    mon_pid, expected_ct = _read_pid_file_once(pid_file)
    pid_cache: dict[int, bool] = {}

    def _pid_alive_cached(pid: int) -> bool:
        cached = pid_cache.get(pid)
        if cached is not None:
            return cached
        alive = bool(service.is_pid_running(pid))
        pid_cache[pid] = alive
        return alive

    tracked_alive = False
    if mon_pid is not None and _pid_alive_cached(mon_pid):
        tracked_alive = service.create_time_matches(mon_pid, expected_ct)

    return assess_monitor(
        settings,
        heartbeat=heartbeat,
        tracked_pid=mon_pid,
        tracked_pid_alive=tracked_alive,
        pid_alive=_pid_alive_cached,
    )


def _detect_monitor_process_running(
    settings: Settings,
    *,
    heartbeat: dict[str, Any] | None = None,
) -> bool:
    """True only when the monitor is running per a fresh heartbeat or a verified tracked PID."""
    hb = heartbeat if heartbeat is not None else _read_monitor_heartbeat(settings)
    return _assess_monitor_liveness(settings, heartbeat=hb).running


def _monitor_hint(liveness: MonitorLiveness | None) -> str:
    """Human sentence about the monitor, appended to details of monitor-dependent capabilities."""
    if liveness is None or liveness.running:
        return ""
    if liveness.state == MONITOR_STALLED:
        return f" Monitor is NOT confirmed running: {liveness.detail}"
    if liveness.state == MONITOR_STOPPED:
        return f" Monitor is not running: {liveness.detail}"
    return " Monitor process is not running (no live change detection or automatic enforcement)."


def _find_pnputil_path() -> str | None:
    from usb_analyzer.core.win32_ctypes import resolve_system32_executable

    return resolve_system32_executable("pnputil")


_INVENTORY_DEGRADED = frozenset({"partial", "fallback_used"})
_INVENTORY_UNAVAILABLE = frozenset({"api_unavailable"})
_INVENTORY_ERROR = frozenset({"access_denied", "device_query_failed", "failed"})
_STATE_RANK = {
    CapabilityState.ACTIVE: 0,
    CapabilityState.INACTIVE: 1,
    CapabilityState.DEGRADED: 2,
    CapabilityState.UNAVAILABLE: 3,
    CapabilityState.ERROR: 4,
}


def _worse_state(current: CapabilityState, candidate: CapabilityState) -> CapabilityState:
    """Return the more severe of two states (UNSUPPORTED is terminal and never overridden)."""
    if current == CapabilityState.UNSUPPORTED:
        return current
    return candidate if _STATE_RANK.get(candidate, 0) > _STATE_RANK.get(current, 0) else current


def _inventory_state(status: str) -> CapabilityState | None:
    """Map an A3 ``InventoryStatus`` value to the capability state it implies (None when healthy)."""
    if status in _INVENTORY_ERROR:
        return CapabilityState.ERROR
    if status in _INVENTORY_UNAVAILABLE:
        return CapabilityState.UNAVAILABLE
    if status in _INVENTORY_DEGRADED:
        return CapabilityState.DEGRADED
    return None


def _refine_device_monitoring(
    item: CapabilityItem,
    *,
    monitor: MonitorLiveness | None,
    inventory: dict[str, Any] | None,
    discovery: dict[str, Any] | None,
) -> CapabilityItem:
    """Fold monitor liveness, Windows inventory status and Linux discovery status into the item.

    Only ever downgrades: a healthy-looking library probe never outranks an observed failure.
    """
    state = item.status
    detail = item.detail
    metadata = dict(item.metadata)
    verified = item.verified

    if monitor is not None:
        metadata["monitor_state"] = monitor.state
        metadata["monitor_source"] = monitor.source
        if monitor.heartbeat_age_seconds is not None:
            metadata["monitor_heartbeat_age_seconds"] = round(monitor.heartbeat_age_seconds, 1)
        if not monitor.running and state == CapabilityState.ACTIVE:
            # Libraries are present, but nothing is watching: on-demand inventory only.
            state = CapabilityState.DEGRADED
            detail = detail.rstrip() + _monitor_hint(monitor)

    if inventory:
        inv_status = str(inventory.get("status") or "").lower()
        metadata["inventory_status"] = inv_status
        metadata["inventory"] = dict(inventory)
        implied = _inventory_state(inv_status)
        if implied is not None:
            state = _worse_state(state, implied)
            verified = False
            errors = inventory.get("errors") or []
            suffix = f" Last USB inventory status: {inv_status}" + (f" ({'; '.join(map(str, errors[:2]))})" if errors else "") + "."
            detail = detail.rstrip() + suffix

    if discovery:
        d_status = str(discovery.get("status") or "").upper()
        metadata["discovery_status"] = d_status
        metadata["discovery"] = {
            k: discovery[k]
            for k in ("status", "detail", "sysfs_available", "mount_table_source", "unreadable_count",
                      "pyudev_available", "input_event_nodes", "input_event_nodes_readable", "evdev_access")
            if k in discovery
        }
        if d_status in {s.value for s in CapabilityState}:
            implied_state = CapabilityState(d_status)
            if implied_state != CapabilityState.ACTIVE:
                state = _worse_state(state, implied_state)
                verified = False
                if discovery.get("detail"):
                    detail = detail.rstrip() + f" Discovery: {discovery['detail']}."

    return item.model_copy(update={"status": state, "detail": detail, "metadata": metadata, "verified": verified})


def _probe_device_monitoring(
    os_platform: str,
    *,
    monitor_running: bool,
    monitor: MonitorLiveness | None = None,
    inventory: dict[str, Any] | None = None,
    discovery: dict[str, Any] | None = None,
) -> CapabilityItem:
    base = _probe_device_monitoring_base(os_platform, monitor_running=monitor_running)
    effective_monitor = monitor
    if effective_monitor is None:
        effective_monitor = MonitorLiveness(
            MONITOR_RUNNING if monitor_running else MONITOR_ABSENT, "override", None, None, ""
        )
    return _refine_device_monitoring(
        base, monitor=effective_monitor, inventory=inventory, discovery=discovery
    )


def _probe_device_monitoring_base(os_platform: str, *, monitor_running: bool) -> CapabilityItem:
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


def _hid_item(
    *,
    mechanism: str,
    backend: str,
    state: CapabilityState,
    detail: str,
    verified: bool,
    per_device: bool,
    metadata: dict[str, Any] | None = None,
) -> HidMonitoringCapability:
    meta: dict[str, Any] = {"backend": backend, "per_device_attribution": per_device}
    meta.update(metadata or {})
    return HidMonitoringCapability(
        name="HID Keystroke Defense",
        status=state,
        mechanism=mechanism,
        detail=detail,
        verified=verified,
        metadata=meta,
        per_device_attribution=per_device,
        backend=backend,
    )


def _hid_from_monitor(
    *,
    mechanism: str,
    backend: str,
    monitor_running: bool,
    monitor: MonitorLiveness | None,
    hb_hid: dict[str, Any] | None,
    degrade_note: str = "",
    extra_meta: dict[str, Any] | None = None,
) -> HidMonitoringCapability:
    """HID state for a prerequisite-complete host, from the monitor's own (heartbeat) report.

    The HID hook lives in the detached monitor process, so the API can only vouch for it through
    the heartbeat. Without a fresh heartbeat report the capability is never ACTIVE/verified and
    per-device attribution is never claimed.
    """
    meta: dict[str, Any] = dict(extra_meta or {})
    meta["monitor_process_running"] = monitor_running
    if monitor is not None:
        meta["monitor_state"] = monitor.state
    hb_status = str(hb_hid.get("status") or "").upper() if hb_hid else ""
    hb_backend = str(hb_hid.get("backend") or backend) if hb_hid else backend
    hb_per_device = bool(hb_hid.get("per_device_attribution", False)) if hb_hid else False

    if hb_hid and hb_status in ("UNAVAILABLE", "ERROR"):
        meta["heartbeat_status"] = hb_status
        meta["heartbeat_hid"] = hb_hid
        if hb_hid.get("last_error"):
            meta["last_error"] = str(hb_hid["last_error"])
        fallback = (
            "Monitor service reported the HID hook unavailable (likely Session-0 service isolation)."
            if backend == "windows_raw_input"
            else "Monitor service reported the HID hook unavailable."
        )
        return _hid_item(
            mechanism=mechanism, backend=hb_backend, state=CapabilityState(hb_status),
            detail=str(hb_hid.get("detail") or fallback), verified=False,
            per_device=hb_per_device, metadata=meta,
        )

    if hb_hid and hb_status in ("ACTIVE", "DEGRADED", "INACTIVE"):
        state = CapabilityState(hb_status)
        detail = str(hb_hid.get("detail") or f"Monitor reports the HID hook {hb_status}.")
        verified = state == CapabilityState.ACTIVE
        if degrade_note and state == CapabilityState.ACTIVE:
            state, verified = CapabilityState.DEGRADED, False
            detail = f"{detail} {degrade_note}".strip()
        meta["heartbeat_status"] = hb_status
        meta["heartbeat_hid"] = hb_hid
        if hb_hid.get("last_error"):
            meta["last_error"] = str(hb_hid["last_error"])
            detail = f"{detail} Last error: {hb_hid['last_error']}".strip()
        return _hid_item(
            mechanism=mechanism, backend=hb_backend, state=state, detail=detail,
            verified=verified, per_device=hb_per_device and state == CapabilityState.ACTIVE, metadata=meta,
        )

    if monitor is not None and monitor.state == MONITOR_STALLED:
        return _hid_item(
            mechanism=mechanism, backend=backend, state=CapabilityState.DEGRADED,
            detail=f"HID hook state is unknown.{_monitor_hint(monitor)}", verified=False,
            per_device=False, metadata=meta,
        )

    if monitor_running:
        return _hid_item(
            mechanism=mechanism, backend=backend, state=CapabilityState.DEGRADED,
            detail=(
                "Monitor process is running, but it has not reported HID hook status "
                "(the hook executes in the monitor process, so the API cannot verify it)."
                + (f" {degrade_note}" if degrade_note else "")
            ),
            verified=False, per_device=False, metadata=meta,
        )

    return _hid_item(
        mechanism=mechanism, backend=backend, state=CapabilityState.INACTIVE,
        detail=(
            "HID timing hook is supported on this host, but no HID listener is active "
            f"(monitor not running; start the monitor service to activate).{_monitor_hint(monitor) if monitor and monitor.state == MONITOR_STOPPED else ''}"
        ),
        verified=False, per_device=False, metadata=meta,
    )


def _probe_hid_monitoring(
    os_platform: str,
    *,
    hid_detector: BadUsbDetector | None,
    monitor_running: bool,
    monitor_heartbeat: dict[str, Any] | None = None,
    monitor: MonitorLiveness | None = None,
    discovery: dict[str, Any] | None = None,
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
        last_error = raw.get("last_error")
        if last_error:
            detail = f"{detail} Last error: {last_error}"
        return HidMonitoringCapability(
            name="HID Keystroke Defense",
            status=state,
            mechanism=f"BadUSB Timing Analysis ({backend})",
            detail=detail,
            verified=(state == CapabilityState.ACTIVE),
            metadata={
                "backend": backend,
                "per_device_attribution": per_dev,
                "monitored_devices": raw.get("monitored_devices", 0),
                "is_monitoring": bool(raw.get("is_monitoring", False)),
                "last_error": str(last_error) if last_error else None,
            },
            per_device_attribution=per_dev,
            backend=backend,
        )

    if monitor is not None:
        hb_fresh = monitor.running and monitor.source == "heartbeat"
    else:
        hb_fresh = _is_heartbeat_fresh(monitor_heartbeat)
    hb_hid = (
        monitor_heartbeat.get("hid")
        if (hb_fresh and isinstance(monitor_heartbeat, dict) and isinstance(monitor_heartbeat.get("hid"), dict))
        else None
    )

    if os_platform == "windows":
        mechanism = "Windows Raw Input (WM_INPUT + GetRawInputDeviceInfoW)"
        has_win_api = (
            getattr(ctypes, "WinDLL", None) is not None
            and getattr(ctypes, "WINFUNCTYPE", None) is not None
        )
        if not has_win_api:
            return _hid_item(
                mechanism=mechanism, backend="windows_raw_input", state=CapabilityState.UNAVAILABLE,
                detail="ctypes WinDLL/WINFUNCTYPE unavailable for Raw Input keyboard hook.",
                verified=False, per_device=False,
            )
        return _hid_from_monitor(
            mechanism=mechanism, backend="windows_raw_input", monitor_running=monitor_running,
            monitor=monitor, hb_hid=hb_hid,
        )

    if os_platform == "linux":
        mechanism = "Linux evdev (/dev/input/event*)"
        if importlib.util.find_spec("evdev") is None:
            return _hid_item(
                mechanism=mechanism, backend="linux_evdev", state=CapabilityState.UNAVAILABLE,
                detail="python-evdev package is not installed; Linux HID timing capture unavailable.",
                verified=False, per_device=False,
            )
        if discovery is not None and "input_event_nodes" in discovery:
            total = int(discovery.get("input_event_nodes", 0))
            readable = int(discovery.get("input_event_nodes_readable", 0))
        else:
            event_nodes = sorted(LINUX_INPUT_DEV_DIR.glob("event*")) if LINUX_INPUT_DEV_DIR.is_dir() else []
            total = len(event_nodes)
            readable = sum(1 for node in event_nodes if os.access(node, os.R_OK))
        counts = {"input_event_nodes": total, "input_event_nodes_readable": readable}
        if total == 0:
            return _hid_item(
                mechanism=mechanism, backend="linux_evdev", state=CapabilityState.UNAVAILABLE,
                detail="No /dev/input/event* input nodes found on this host.", verified=False,
                per_device=False, metadata=counts,
            )
        if readable == 0:
            return _hid_item(
                mechanism=mechanism, backend="linux_evdev", state=CapabilityState.UNAVAILABLE,
                detail=(
                    "Permission denied reading /dev/input/event*; add service user to 'input' group "
                    "or grant CAP_DAC_READ_SEARCH."
                ),
                verified=False, per_device=False, metadata=counts,
            )
        partial = readable < total
        return _hid_from_monitor(
            mechanism=mechanism, backend="linux_evdev", monitor_running=monitor_running,
            monitor=monitor, hb_hid=hb_hid,
            degrade_note=(
                f"Only {readable} of {total} /dev/input/event* nodes are readable; HID timing "
                "coverage is incomplete."
                if partial
                else ""
            ),
            extra_meta=counts,
        )

    return _hid_item(
        mechanism="Unsupported Platform", backend="null", state=CapabilityState.UNSUPPORTED,
        detail=f"No native HID keystroke timing backend available on {os_platform}.",
        verified=False, per_device=False,
    )


def _probe_enforcement(
    os_platform: str,
    *,
    is_admin: bool,
    policy_mode: str,
    dry_run: bool = False,
    monitor: MonitorLiveness | None = None,
    monitor_heartbeat: dict[str, Any] | None = None,
) -> EnforcementCapability:
    """Enforcement capability: prerequisites + dry-run + the monitor's own (heartbeat) report."""
    base = _probe_enforcement_base(os_platform, is_admin=is_admin, policy_mode=policy_mode)
    if os_platform not in ("windows", "linux") or policy_mode == "audit_only":
        return base

    if dry_run:
        return base.model_copy(
            update={
                "status": CapabilityState.INACTIVE,
                "verified": False,
                "can_block_ports": False,
                "detail": (
                    "Enforcement dry-run is enabled: block/unblock decisions are recorded but no device "
                    "is disabled or de-authorized. This host is detection-only; no containment is "
                    "applied and none is verified."
                ),
                "metadata": {
                    **base.metadata,
                    "can_block_ports": False,
                    "enforcement_mode": "dry_run",
                    "enforcement_status": "detection_only",
                    "prerequisites_status": base.status.value,
                },
            }
        )

    hb_fresh = monitor is not None and monitor.running and monitor.source == "heartbeat"
    monitor_admin = (
        monitor_heartbeat.get("is_admin")
        if hb_fresh and isinstance(monitor_heartbeat, dict) and isinstance(monitor_heartbeat.get("is_admin"), bool)
        else None
    )
    monitor_dry = (
        bool(monitor_heartbeat.get("enforcement_dry_run"))
        if hb_fresh and isinstance(monitor_heartbeat, dict)
        else False
    )

    automatic: str
    note = ""
    if monitor is None or not monitor.running:
        automatic = "monitor_not_running"
        note = _monitor_hint(monitor) or " Monitor process is not running."
        note += " Only operator-initiated blocks from this API can be applied."
    elif monitor_dry:
        automatic = "monitor_dry_run"
        note = " The monitor process runs in enforcement dry-run: its automatic decisions are detection-only."
    elif monitor_admin is False and os_platform == "windows":
        automatic = "monitor_not_elevated"
        note = (
            " The monitor process is NOT elevated, so its automatic blocks will fail with "
            "'requires elevation' (operator-initiated blocks via an elevated API still work)."
        )
    else:
        automatic = "monitor_running"

    meta = {**base.metadata, "automatic_enforcement": automatic}
    if monitor_admin is not None:
        meta["monitor_is_admin"] = monitor_admin
    update: dict[str, Any] = {"metadata": meta}
    if base.status == CapabilityState.ACTIVE:
        update["detail"] = base.detail + note
        if automatic in ("monitor_not_elevated", "monitor_dry_run"):
            update["status"] = CapabilityState.DEGRADED
            update["verified"] = False
    elif note:
        update["detail"] = base.detail + note
    return base.model_copy(update=update)


def _probe_enforcement_base(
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
                    "Audit-only policy mode active: USB port blocking is disabled (observe and log only)."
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
                "pnputil.exe is present and this process is elevated, so it can disable a device after "
                "Windows has enumerated it. Containment is post-connection: the device may already be "
                "enumerated and its driver bound before it is disabled, so this is not pre-driver or "
                "kernel-level prevention. This probe checks prerequisites only; whether a given block "
                "succeeded is reported per device by the enforcement result."
            ),
            verified=True,
            metadata={"backend": "pnputil", "can_block_ports": True, "pnputil_path": pnputil_path},
            backend="pnputil",
            can_block_ports=True,
        )

    if os_platform == "linux":
        mechanism = "Linux sysfs USB de-authorization (/sys/bus/usb/devices/*/authorized, post-enumeration)"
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
                    "Linux sysfs USB de-authorization requires root privileges (euid=0) "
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
                "Linux sysfs USB de-authorization is writable via udev group permissions. Blocking is "
                "post-enumeration (authorized=0 unbinds a device the kernel already enumerated and "
                "bound); it is not pre-driver protection unless authorized_default=0 is configured."
                if udev_writable and not is_admin
                else "Linux sysfs USB de-authorization is writable with root privileges. Blocking is "
                "post-enumeration (authorized=0 unbinds a device the kernel already enumerated and "
                "bound); it is not pre-driver protection unless authorized_default=0 is configured."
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
        if qdir.exists():
            if not qdir.is_dir():
                return CapabilityItem(
                    name="Quarantine Vault",
                    status=CapabilityState.ERROR,
                    mechanism=mechanism,
                    detail=f"Quarantine path '{qdir}' exists and is not a directory.",
                    verified=False,
                    metadata={"quarantine_dir": str(qdir), "exists": True},
                )
            writable = os.access(qdir, os.W_OK | os.R_OK)
        else:
            ancestor = next((p for p in qdir.parents if p.exists()), None)
            writable = ancestor is not None and ancestor.is_dir() and os.access(ancestor, os.W_OK | os.R_OK)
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


def _readonly_sqlite_uri(path: Path, *, allow_immutable: bool = False) -> str:
    uri = f"{path.resolve().as_uri()}?mode=ro"
    if allow_immutable:
        wal_path = Path(f"{path}-wal")
        shm_path = Path(f"{path}-shm")
        if not wal_path.exists() and not shm_path.exists():
            try:
                with open(path, "rb") as handle:
                    header = handle.read(20)
                if len(header) >= 20 and (header[18] == 2 or header[19] == 2):
                    uri += "&immutable=1"
            except OSError:
                pass
    return uri


def _read_db_snapshot_readonly(
    db_path: Path,
) -> tuple[dict[str, Any] | None, int, bool, str] | None:
    """Read monitor heartbeat, schema version, and integrity in one read-only connection."""
    if not db_path.is_file():
        return None
    try:
        with closing(sqlite3.connect(_readonly_sqlite_uri(db_path), uri=True, timeout=2.0)) as conn:
            integrity_msg = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            schema_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            heartbeat: dict[str, Any] | None = None
            with suppress(sqlite3.Error, ValueError, TypeError):
                row = conn.execute(
                    "SELECT value FROM policy_settings WHERE key = ?",
                    (HEARTBEAT_KEY,),
                ).fetchone()
                if row is not None and row[0]:
                    parsed = json.loads(str(row[0]))
                    if isinstance(parsed, dict):
                        heartbeat = parsed
        return heartbeat, schema_version, integrity_msg.lower() == "ok", integrity_msg
    except (sqlite3.Error, OSError, ValueError):
        return None


def _probe_database_health(
    settings: Settings,
    event_store: EventStore | None,
    *,
    db_snapshot: tuple[int, bool, str] | None = None,
) -> DatabaseHealthCapability:
    try:
        if db_snapshot is not None:
            schema_version, integrity_ok, integrity_msg = db_snapshot
        elif event_store is not None:
            schema_version = event_store.get_schema_version()
            integrity_ok, integrity_msg = event_store.integrity_check()
        else:
            check = DatabaseBackupManager(settings.database_path).verify_database(read_only=True)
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


def _count_spooled_events_readonly(spool_db: Path) -> int:
    with closing(
        sqlite3.connect(_readonly_sqlite_uri(spool_db, allow_immutable=True), uri=True, timeout=2.0)
    ) as conn:
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='spooled_events'"
        ).fetchone()
        if table is None:
            return 0
        row = conn.execute("SELECT COUNT(*) FROM spooled_events").fetchone()
    return int(row[0]) if row is not None else 0


def _probe_event_queue_health(settings: Settings) -> EventQueueHealthCapability:
    spool_db = settings.spool_dir / "event_spool.db"
    spooled_events = 0
    if spool_db.is_file():
        try:
            spooled_events = _count_spooled_events_readonly(spool_db)
        except (OSError, ValueError, sqlite3.Error) as exc:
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


def _linux_discovery_probe() -> dict[str, Any] | None:
    """Real Linux discovery probe; only meaningful (and only run) on an actual Linux host."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        from usb_analyzer.device_monitor.linux import LinuxSysfsLayout, probe_linux_discovery_capability

        layout = LinuxSysfsLayout(
            dev_root=LINUX_INPUT_DEV_DIR.parent, usb_devices_override=LINUX_USB_SYSFS_ROOT
        )
        return probe_linux_discovery_capability(layout)
    except (OSError, RuntimeError, ValueError, ImportError):
        return None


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
    inventory_status: dict[str, Any] | None = None,
    discovery_status: dict[str, Any] | None = None,
) -> SystemCapabilities:
    """Collect verified OS, privilege, scanner, HID, enforcement, and DB capabilities.

    ``inventory_status`` is the last Windows ``InventoryResult.to_dict()`` (or ``None`` when no
    enumeration has run); ``discovery_status`` is a Linux ``get_discovery_status()`` /
    ``probe_linux_discovery_capability()`` dict. Both only ever downgrade device monitoring.
    The monitor's state comes from the shared ``monitor_heartbeat`` (stale => degraded, never
    "running"); ``monitor_active`` is an explicit override.
    """
    cfg = settings or get_settings()
    os_platform = detect_os_platform()
    is_admin = is_process_admin()
    resolved_mode = (policy_mode or cfg.policy_mode).strip().lower()
    db_snapshot_tuple: tuple[int, bool, str] | None = None
    if event_store is None or (
        type(event_store) is EventStore and Path(event_store.database_path) == Path(cfg.database_path)
    ):
        snap = _read_db_snapshot_readonly(Path(cfg.database_path))
        if snap is not None:
            monitor_hb, schema_ver, integrity_ok, integrity_msg = snap
            db_snapshot_tuple = (schema_ver, integrity_ok, integrity_msg)
        else:
            monitor_hb = _read_monitor_heartbeat(cfg)
    else:
        monitor_hb = _read_monitor_heartbeat(cfg)
    liveness = _assess_monitor_liveness(cfg, heartbeat=monitor_hb, monitor_active=monitor_active)
    monitor_running = liveness.running
    discovery = discovery_status
    if discovery is None and os_platform == "linux":
        discovery = _linux_discovery_probe()

    return SystemCapabilities(
        os_platform=os_platform,
        app_version=cfg.app_version,
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        is_admin=is_admin,
        policy_mode=resolved_mode,
        device_monitoring=_probe_device_monitoring(
            os_platform,
            monitor_running=monitor_running,
            monitor=liveness,
            inventory=inventory_status if os_platform == "windows" else None,
            discovery=discovery if os_platform == "linux" else None,
        ),
        storage_scanner=_probe_storage_scanner(signature_engine),
        hid_monitoring=_probe_hid_monitoring(
            os_platform,
            hid_detector=hid_detector,
            monitor_running=monitor_running,
            monitor_heartbeat=monitor_hb,
            monitor=liveness,
            discovery=discovery if os_platform == "linux" else None,
        ),
        enforcement=_probe_enforcement(
            os_platform,
            is_admin=is_admin,
            policy_mode=resolved_mode,
            dry_run=bool(cfg.enforcement_dry_run),
            monitor=liveness,
            monitor_heartbeat=monitor_hb,
        ),
        quarantine=_probe_quarantine(cfg, policy_mode=resolved_mode),
        antivirus_integration=_probe_antivirus(cfg, av_probe=av_probe),
        database_health=_probe_database_health(cfg, event_store, db_snapshot=db_snapshot_tuple),
        event_queue_health=_probe_event_queue_health(cfg),
        websocket_health=_probe_websocket_health(websocket_client_count),
    )
