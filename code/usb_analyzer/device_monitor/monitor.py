from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from collections import deque
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from threading import Event
from typing import Any, Protocol

import httpx

from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.device_monitor.fingerprint import (
    DeviceFingerprint,
    detect_spoofed_identity,
    extract_fingerprint,
    is_known_attacker_hardware,
)
from usb_analyzer.hid_detector.detector import BadUsbDetector
from usb_analyzer.policy.engine import DeviceIdSet, PolicyEngine, action_taken_for_status
from usb_analyzer.policy.models import PolicyDecision, PolicyMode, is_console_hid_candidate

logger = logging.getLogger(__name__)


def _monitor_is_admin() -> bool:
    """Whether this process can change device state; False if it cannot be determined."""
    try:
        from usb_analyzer.core.capabilities import is_process_admin

        return bool(is_process_admin())
    except (ImportError, OSError, RuntimeError):
        return False

_USB_DEVICE_ID_PREFIXES = ("USB\\", "USBSTOR\\", "USB/", "SCSI\\DISK")


def _resolve_canonical_usb_id(device: UsbDevice | None) -> str | None:
    """Resolve physical root USB instance ID for storage child nodes (USBSTOR / UASP SCSI)."""
    if device is None:
        return None
    canonical = (device.provenance or {}).get("canonical_usb_id")
    if canonical:
        return canonical
    if (
        device.parent_device_id
        and device.device_id.upper().startswith(("USBSTOR\\", "SCSI\\DISK"))
        and device.parent_device_id.upper().startswith(("USB\\", "USB/"))
    ):
        return device.parent_device_id
    return None


def _storage_scan_target_id(device_id: str, device: UsbDevice | None) -> str:
    """Use physical USB parent ID for USBSTOR / UASP SCSI disk scans so scans/blocks/quarantine share one ID."""
    canonical_id = _resolve_canonical_usb_id(device)
    if device_id.upper().startswith(("SCSI\\DISK", "USBSTOR\\")) and canonical_id:
        return canonical_id
    return device_id


@dataclass(frozen=True)
class UsbDevice:
    """Normalized subset of device metadata used by the shared event contract."""

    device_id: str
    name: str | None = None
    manufacturer: str | None = None
    pnp_class: str | None = None
    service: str | None = None
    hardware_ids: tuple[str, ...] = ()
    status: str | None = None
    volume_paths: tuple[str, ...] = ()
    serial_number: str | None = None
    device_type: str | None = None
    parent_device_id: str | None = None
    port_location: str | None = None
    serial_is_synthesized: bool = False
    confidence: float = 1.0
    provenance: dict[str, str] = field(default_factory=dict)


class DeviceProvider(Protocol):
    def list_devices(self) -> Mapping[str, UsbDevice]:
        """Return currently present USB devices, keyed by stable instance ID."""


class EventSink(Protocol):
    def add(self, event: DeviceEvent) -> DeviceEvent:
        """Accept a device event and return the accepted event."""


class StorageScanScheduler(Protocol):
    def schedule(self, device_id: str, volume_path: str) -> None:
        """Schedule a read-only scan without blocking device polling."""


def is_usb_device_id(device_id: str) -> bool:
    return device_id.upper().startswith(_USB_DEVICE_ID_PREFIXES)


def _event_for(device: UsbDevice, connected: bool) -> DeviceEvent:
    fingerprint = extract_fingerprint(
        device_id=device.device_id,
        hardware_ids=device.hardware_ids,
        pnp_class=device.pnp_class,
        service=device.service,
        name=device.name,
        manufacturer=device.manufacturer,
        explicit_serial=device.serial_number,
    )

    serial = device.serial_number if device.serial_number is not None else fingerprint.serial_number
    serial_is_synthesized = device.serial_is_synthesized or fingerprint.serial_is_synthesized
    confidence = device.confidence if device.provenance else fingerprint.confidence
    provenance = dict(fingerprint.provenance)
    if device.provenance:
        provenance.update(device.provenance)

    dev_type = device.device_type or fingerprint.device_type
    dev_name = device.name or fingerprint.friendly_name or "USB Peripheral"

    details: dict[str, Any] = {
        "pnp_device_id": device.device_id,
        "name": dev_name,
        "friendly_name": dev_name,
        "device_type": dev_type,
        "manufacturer": device.manufacturer,
        "pnp_class": device.pnp_class,
        "service": device.service,
        "hardware_ids": list(device.hardware_ids),
        "status": device.status,
        "volume_paths": list(device.volume_paths),
        "serial_number": serial,
        "serial_is_synthesized": serial_is_synthesized,
        "confidence": confidence,
        "provenance": provenance,
        "device_class": fingerprint.device_class,
        "interfaces": list(fingerprint.interfaces),
        "verdict": "SAFE" if connected else "INFO",
        "risk": "None",
        "action_taken": "Connected" if connected else "Disconnected",
        "summary": f"{dev_name} ({dev_type}) {'connected to system' if connected else 'disconnected'}",
    }
    if device.parent_device_id:
        details["parent_device_id"] = device.parent_device_id
    canonical_usb_id = _resolve_canonical_usb_id(device)
    if canonical_usb_id:
        details["canonical_usb_id"] = canonical_usb_id
    if device.port_location:
        details["port_location"] = device.port_location
    if fingerprint.vendor_id:
        details["vendor_id"] = fingerprint.vendor_id
    if fingerprint.product_id:
        details["product_id"] = fingerprint.product_id
    if fingerprint.revision:
        details["revision"] = fingerprint.revision

    return DeviceEvent(
        device_id=device.device_id,
        source="device-monitor",
        event_type="device.connected" if connected else "device.disconnected",
        details=details,
    )


def diff_devices(
    previous: Mapping[str, UsbDevice],
    current: Mapping[str, UsbDevice],
) -> list[DeviceEvent]:
    """Create connection/disconnection events for inventory changes."""
    connected_ids = set(current) - set(previous)
    disconnected_ids = set(previous) - set(current)
    events = [_event_for(current[key], connected=True) for key in sorted(connected_ids)]
    events.extend(
        _event_for(previous[key], connected=False)
        for key in sorted(disconnected_ids)
    )
    return events


class DeviceMonitor:
    """Poll devices and send inventory changes to the configured event sink."""

    def __init__(
        self,
        provider: DeviceProvider,
        event_sink: EventSink,
        interval_seconds: float = 1.0,
        storage_scan_scheduler: StorageScanScheduler | None = None,
        policy_engine: PolicyEngine | None = None,
        hid_detector: BadUsbDetector | None = None,
        *,
        max_backoff_seconds: float = 30.0,
        rescan_check_interval_seconds: float = 2.0,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be greater than zero")
        if max_backoff_seconds <= 0:
            raise ValueError("max_backoff_seconds must be greater than zero")
        if rescan_check_interval_seconds < 0:
            raise ValueError("rescan_check_interval_seconds must be non-negative")
        self.provider = provider
        self.event_sink = event_sink
        self.interval_seconds = interval_seconds
        self.storage_scan_scheduler = storage_scan_scheduler
        self.policy_engine = policy_engine
        self.hid_detector = hid_detector
        self.max_backoff_seconds = max_backoff_seconds
        self.rescan_check_interval_seconds = rescan_check_interval_seconds
        # Only used when no PolicyEngine is attached (nothing can be blocked then).
        self._local_blocked_ids: set[str] = set()
        self._pending_events: deque[DeviceEvent] = deque(maxlen=256)
        self._last_volume_check: dict[tuple[str, str], float] = {}
        self._last_heartbeat_at: float = 0.0
        self._heartbeat_interval_seconds: float = 5.0

    @property
    def blocked_device_ids(self) -> DeviceIdSet:
        """Devices contained at the OS port.

        Authoritative state is persisted by the PolicyEngine in SQLite so the API process
        (manual block/allow, whitelist recovery) and this monitor process agree.
        Membership is case-insensitive.
        """
        if self.policy_engine is not None:
            return self.policy_engine.blocked_device_ids
        return DeviceIdSet(self._local_blocked_ids)

    def _sync_policy_mode_from_store(self) -> None:
        """Keep long-lived monitor PolicyEngine synchronized with SQLite policy_mode changes."""
        if self.policy_engine is None:
            return
        store = self.policy_engine.store
        getter = getattr(type(store), "get_policy_mode", None)
        if not callable(getter):
            return
        with suppress(sqlite3.Error, OSError, ValueError):
            persisted = store.get_policy_mode()
            if persisted is not None and persisted != self.policy_engine.mode:
                self.policy_engine.mode = persisted
                logger.info("Synchronized monitor policy mode from store: %s", persisted.value)

    def _publish_heartbeat(self, *, status: str = "running", force: bool = False) -> None:
        """Persist lightweight monitor liveness and HID hook status into policy_settings."""
        if self.policy_engine is None:
            return
        now = time.monotonic()
        if not force and status == "running" and (now - self._last_heartbeat_at) < self._heartbeat_interval_seconds:
            return
        store = self.policy_engine.store
        setter = getattr(type(store), "set_setting", None)
        if not callable(setter):
            return

        hid_status: dict[str, Any]
        if self.hid_detector is not None:
            hid_status = dict(self.hid_detector.get_capability_status())
        else:
            hid_status = {
                "status": "INACTIVE",
                "backend": "null",
                "per_device_attribution": False,
                "monitored_devices": 0,
            }
        payload = {
            "pid": os.getpid(),
            "status": status,
            "updated_at": datetime.now(UTC).isoformat(),
            "policy_mode": self.policy_engine.mode.value,
            "hid": hid_status,
            # Lets /capabilities report whether this monitor can really block ports, instead of
            # inferring it from the API process (which may have different privileges).
            "is_admin": _monitor_is_admin(),
            "enforcement_dry_run": bool(getattr(getattr(self.policy_engine, "blocker", None), "dry_run", False)),
        }
        with suppress(sqlite3.Error, OSError, ValueError, RuntimeError):
            store.set_setting("monitor_heartbeat", json.dumps(payload, sort_keys=True))
            self._last_heartbeat_at = now

    def _emit_event(self, event: DeviceEvent) -> bool:
        """Emit an event safely, buffering on transient network/API outages."""
        if self._pending_events:
            self._flush_pending_events()
        if self._pending_events:
            if len(self._pending_events) == self._pending_events.maxlen:
                logger.warning(
                    "In-memory pending event buffer full (%d); evicting oldest event",
                    len(self._pending_events),
                )
            self._pending_events.append(event)
            return False
        try:
            self.event_sink.add(event)
            return True
        except (httpx.HTTPError, OSError) as exc:
            logger.warning(
                "Transient failure delivering %s event for %s (%s); buffering for retry",
                event.event_type,
                event.device_id,
                exc,
            )
            self._pending_events.append(event)
            return False

    def _flush_spooled_events(self) -> int:
        """Flush any persistent offline-spooled events if the sink supports spooling."""
        flush_fn = getattr(self.event_sink, "flush_spooled", None)
        if not callable(flush_fn):
            return 0
        try:
            flushed = flush_fn()
        except (httpx.HTTPError, OSError) as exc:
            logger.debug("Spooled event flush deferred (%s)", exc)
            return 0
        if isinstance(flushed, int) and flushed > 0:
            logger.info("Flushed %d spooled event(s) from offline queue", flushed)
            return flushed
        return 0

    def _flush_pending_events(self) -> None:
        while self._pending_events:
            queued = self._pending_events[0]
            try:
                self.event_sink.add(queued)
                self._pending_events.popleft()
            except (httpx.HTTPError, OSError) as exc:
                logger.debug(
                    "Pending event delivery still unavailable (%s); %d buffered",
                    exc,
                    len(self._pending_events),
                )
                break

        if not self._pending_events:
            self._flush_spooled_events()

    def _poll_backoff_delay(self, failure_count: int) -> float:
        cap = max(self.max_backoff_seconds, self.interval_seconds)
        return min(cap, self.interval_seconds * (2 ** max(0, failure_count - 1)))

    def _wait_next_cycle(
        self,
        stop_event: Event,
        wait_seconds: float,
        *,
        use_change_wait: bool = True,
    ) -> bool:
        """Wait for the next poll cycle and return True if stop_event was signaled."""
        if use_change_wait:
            wait_fn = getattr(self.provider, "wait_for_change", None)
            if callable(wait_fn):
                try:
                    wait_fn(wait_seconds, stop_event)
                    return bool(stop_event.wait(0))
                except Exception as exc:  # noqa: BLE001 - WMI/udev event hooks fall back to interval wait
                    logger.debug(
                        "Provider wait_for_change failed (%s); falling back to interval wait",
                        exc,
                    )
        return bool(stop_event.wait(wait_seconds))

    def _schedule_storage_scans(
        self,
        previous: Mapping[str, UsbDevice],
        current: Mapping[str, UsbDevice],
    ) -> None:
        if self.storage_scan_scheduler is None:
            return

        now = time.monotonic()
        active_keys: set[tuple[str, str]] = set()
        # Use type() lookup so unittest.mock.Mock does not synthesize check_and_reschedule_async
        if callable(getattr(type(self.storage_scan_scheduler), "check_and_reschedule_async", None)):
            reschedule_fn = getattr(self.storage_scan_scheduler, "check_and_reschedule_async", None)
        else:
            reschedule_fn = getattr(self.storage_scan_scheduler, "check_and_reschedule", None)

        blocked_ids = self.blocked_device_ids
        for device_id, device in current.items():
            canonical_id = _resolve_canonical_usb_id(device)
            if device_id in blocked_ids or (canonical_id is not None and canonical_id in blocked_ids):
                continue
            scan_device_id = _storage_scan_target_id(device_id, device)
            old_device = previous.get(device_id)
            previous_paths = (
                {path.casefold() for path in old_device.volume_paths}
                if old_device is not None
                else set()
            )
            for volume_path in device.volume_paths:
                vol_cf = volume_path.casefold()
                key = (device_id, vol_cf)
                active_keys.add(key)

                if vol_cf not in previous_paths:
                    self.storage_scan_scheduler.schedule(scan_device_id, volume_path)
                    self._last_volume_check[key] = now
                elif callable(reschedule_fn):
                    last_checked = self._last_volume_check.get(key)
                    if (
                        last_checked is None
                        or (now - last_checked) >= self.rescan_check_interval_seconds
                    ):
                        reschedule_fn(scan_device_id, volume_path)
                        self._last_volume_check[key] = now

        for stale_key in list(self._last_volume_check):
            if stale_key not in active_keys:
                self._last_volume_check.pop(stale_key, None)

    def run(self, stop_event: Event, populate_initial: bool = False) -> None:
        self._flush_pending_events()

        initial: dict[str, UsbDevice] = {}
        initial_failures = 0
        while True:
            try:
                initial = dict(self.provider.list_devices())
                break
            except Exception as exc:  # noqa: BLE001 - WMI/COM/udev errors may inherit Exception directly
                initial_failures += 1
                delay = self._poll_backoff_delay(initial_failures)
                logger.error(
                    "Initial USB inventory enumeration failed (attempt %d): %s; retrying in %.2fs",
                    initial_failures,
                    exc,
                    delay,
                    exc_info=True,
                )
                if self._wait_next_cycle(stop_event, delay, use_change_wait=False):
                    return

        logger.info(
            "Monitoring USB devices; initial inventory contains %d device(s)",
            len(initial),
        )
        self._sync_policy_mode_from_store()
        if self.policy_engine is not None and callable(getattr(type(self.policy_engine), "update_inventory", None)):
            self.policy_engine.update_inventory(initial)
        # Self-lockout guard: enroll the console keyboards/mice present at startup BEFORE
        # any spoofing / attack-hardware / whitelist / injection evaluation can block them.

        previous: dict[str, UsbDevice] = {}
        self._baseline_trusted_list: list[Any] | None = None
        self._enroll_console_baseline(initial)
        if populate_initial and initial:
            initial_events = diff_devices({}, initial)
            for event in initial_events:
                self._process_event(event, initial, is_initial_inventory=True)
            if self.storage_scan_scheduler is not None:
                now = time.monotonic()
                blocked_ids = self.blocked_device_ids
                for device_id, device in initial.items():
                    canonical_id = _resolve_canonical_usb_id(device)
                    if device_id in blocked_ids or (canonical_id is not None and canonical_id in blocked_ids):
                        continue
                    scan_device_id = _storage_scan_target_id(device_id, device)
                    for volume_path in device.volume_paths:
                        self.storage_scan_scheduler.schedule(scan_device_id, volume_path)
                        self._last_volume_check[(device_id, volume_path.casefold())] = now
            self._publish_heartbeat(status="running", force=True)
            previous = initial
        else:
            previous = initial

        consecutive_errors = 0
        wait_seconds = self.interval_seconds
        try:
            while not self._wait_next_cycle(
                stop_event,
                wait_seconds,
                use_change_wait=(consecutive_errors == 0),
            ):
                try:
                    self._sync_policy_mode_from_store()
                    self._flush_pending_events()
                    current = dict(self.provider.list_devices())
                    if self.policy_engine is not None and callable(
                        getattr(type(self.policy_engine), "update_inventory", None)
                    ):
                        self.policy_engine.update_inventory(current)
                    events = diff_devices(previous, current)
                    for event in events:
                        self._process_event(event, current)

                    if self.storage_scan_scheduler is not None:
                        self._schedule_storage_scans(previous, current)

                    self._publish_heartbeat(status="running")
                    previous = current
                    consecutive_errors = 0
                    wait_seconds = self.interval_seconds
                except Exception as exc:  # noqa: BLE001 - WMI/COM/udev errors may inherit Exception directly
                    consecutive_errors += 1
                    wait_seconds = self._poll_backoff_delay(consecutive_errors)
                    logger.error(
                        "USB monitoring poll failed (attempt %d): %s; retrying in %.2fs",
                        consecutive_errors,
                        exc,
                        wait_seconds,
                        exc_info=True,
                    )
        finally:
            self._publish_heartbeat(status="stopped", force=True)

    def _fingerprint_for(self, device_id: str, device: UsbDevice | None) -> DeviceFingerprint:
        fp = extract_fingerprint(
            device_id=device_id,
            hardware_ids=device.hardware_ids if device else (),
            pnp_class=device.pnp_class if device else None,
            service=device.service if device else None,
            name=device.name if device else None,
            manufacturer=device.manufacturer if device else None,
            explicit_serial=device.serial_number if device else None,
        )
        if device and device.serial_is_synthesized and not fp.serial_is_synthesized:
            fp = replace(fp, serial_is_synthesized=True)
        return fp

    def _enroll_console_baseline(self, initial: Mapping[str, UsbDevice]) -> None:
        """Enroll console HID devices present at monitoring start (runs before any evaluation).

        Devices that match an attack-hardware signature or a spoofed whitelist identity are
        still enrolled for this attachment (blocking what may be the operator's only
        keyboard is a lockout), but flagged: a CRITICAL alert is raised during evaluation
        and the enrollment is dropped on disconnect.
        """
        engine = self.policy_engine
        if engine is None or not engine.protect_initial_console_hid or not initial:
            return
        try:
            trusted_list = engine.store.list()
        except Exception as exc:  # noqa: BLE001 - enrollment must proceed even if whitelist read fails
            logger.warning("Whitelist unavailable during console enrollment: %s", exc)
            trusted_list = []
        # Reused while the initial inventory is evaluated (same instant, avoids a re-read).
        self._baseline_trusted_list = list(trusted_list)
        for device_id, device in initial.items():
            fp = self._fingerprint_for(device_id, device)
            dev_type = device.device_type or fp.device_type
            if not is_console_hid_candidate(
                dev_type,
                device_class=fp.device_class,
                pnp_class=device.pnp_class,
                service=device.service,
                hardware_ids=device.hardware_ids,
            ):
                continue
            flagged: str | None = None
            is_attacker, attacker_reason = is_known_attacker_hardware(fp)
            if is_attacker:
                flagged = attacker_reason
            else:
                spoofed, spoof_reason, _ = detect_spoofed_identity(fp, trusted_list)
                if spoofed:
                    flagged = spoof_reason
            canonical = _resolve_canonical_usb_id(device)
            target = canonical or device_id
            raw_children = str((device.provenance or {}).get("child_device_ids") or "")
            child_alts = [c.strip() for c in raw_children.split("|") if c.strip()]
            if target != device_id:
                child_alts.append(device_id)
            engine.enroll_console_hid(
                target,
                vendor_id=fp.vendor_id,
                product_id=fp.product_id,
                serial_number=device.serial_number if device.serial_number is not None else fp.serial_number,
                serial_is_synthesized=device.serial_is_synthesized or fp.serial_is_synthesized,
                port_location=device.port_location or (device.provenance or {}).get("port_location"),
                device_type=dev_type,
                name=device.name or fp.friendly_name,
                flagged_reason=flagged,
                alternate_device_ids=tuple(child_alts),
            )

    def _decision_action_text(self, decision: PolicyDecision) -> str:
        status = decision.enforcement_status or decision.details.get("enforcement_status")
        if not status:
            return "Logged (Detection Only — Port Not Disabled)"
        return action_taken_for_status(
            status,
            mode=self.policy_engine.mode if self.policy_engine is not None else None,
            console_protected=bool(decision.details.get("console_hid_protected")),
        )

    def _process_event(
        self,
        event: DeviceEvent,
        current: Mapping[str, UsbDevice],
        *,
        is_initial_inventory: bool = False,
    ) -> None:
        if event.event_type == "device.disconnected":
            self._emit_event(event)
            logger.info(
                "Sent %s event for %s (%s)",
                event.event_type,
                event.device_id,
                event.details.get("name") or "unnamed device",
            )
            self._local_blocked_ids.discard(event.device_id)
            if self.policy_engine is not None:
                # Physically unplugged: Linux re-authorizes on replug; on reconnect the
                # policy re-evaluates the device, so drop it from the shared blocked set.
                raw_children = str((event.details.get("provenance") or {}).get("child_device_ids") or "")
                child_alts = [c.strip() for c in raw_children.split("|") if c.strip()]
                if child_alts:
                    self.policy_engine.forget_blocked_device(event.device_id, alternate_device_ids=child_alts)
                else:
                    self.policy_engine.forget_blocked_device(event.device_id)
                # Persistent console enrollments survive disconnect (replug/resume stay
                # protected); only enrollments flagged at startup are dropped.
                self.policy_engine.unregister_console_hid(event.device_id)
                if hasattr(self.policy_engine.store, "clear_device_session"):
                    self.policy_engine.store.clear_device_session(event.device_id)
            if self.hid_detector is not None:
                self.hid_detector.unregister_hid_device(event.device_id)
            return

        if event.event_type != "device.connected":
            self._emit_event(event)
            return

        device = current.get(event.device_id)
        fp = self._fingerprint_for(event.device_id, device)
        serial = event.details.get("serial_number") or fp.serial_number
        serial_is_synthesized = bool(event.details.get("serial_is_synthesized")) or fp.serial_is_synthesized
        dev_label = event.details.get("friendly_name") or event.details.get("name") or "USB Device"
        dev_type = str(event.details.get("device_type") or fp.device_type)
        port_location = event.details.get("port_location") or (event.details.get("provenance") or {}).get(
            "port_location"
        )
        canonical_usb_id = _resolve_canonical_usb_id(device)
        policy_target_id = canonical_usb_id or event.device_id
        alternate_ids = (event.device_id,) if policy_target_id != event.device_id else ()
        is_hid = is_console_hid_candidate(
            dev_type,
            device_class=str(event.details.get("device_class") or ""),
            pnp_class=event.details.get("pnp_class"),
            service=event.details.get("service"),
            hardware_ids=tuple(event.details.get("hardware_ids") or ()),
        )

        if self.hid_detector is not None and is_hid:
            self.hid_detector.register_hid_device(
                event.device_id,
                event.details.get("name"),
                vendor_id=event.details.get("vendor_id"),
                product_id=event.details.get("product_id"),
                serial_number=event.details.get("serial_number"),
                hardware_ids=tuple(event.details.get("hardware_ids") or ()),
                is_initial_inventory=is_initial_inventory,
                port_location=port_location,
                policy_device_id=policy_target_id,
            )

        if self.policy_engine is None:
            self._emit_event(event)
            logger.info(
                "Sent %s event for %s (%s)",
                event.event_type,
                event.device_id,
                event.details.get("name") or "unnamed device",
            )
            return

        # Mode was synced at the top of this poll cycle (and by the engine, TTL-cached).
        audit_mode = self.policy_engine.mode == PolicyMode.AUDIT_ONLY

        # 1. Identity spoofing / 2. known attack hardware. Both route through block_threat,
        #    which never blocks an enrolled (protected) console device automatically.
        baseline_list = getattr(self, "_baseline_trusted_list", None)
        if is_initial_inventory and baseline_list is not None:
            trusted_list = baseline_list
        else:
            trusted_list = self.policy_engine.store.list()
        is_spoofed, spoof_reason, spoof_details = detect_spoofed_identity(fp, trusted_list)
        if is_spoofed and self.policy_engine.mode == PolicyMode.BALANCED:
            # In BALANCED mode, an unwhitelisted twin or serial mismatch is logged as an
            # advisory warning and routed through normal balanced policy evaluation rather
            # than triggering an unconditional CRITICAL spoof block.
            self._emit_event(
                DeviceEvent(
                    device_id=event.device_id,
                    source="device-monitor",
                    severity=EventSeverity.WARNING,
                    event_type="policy.violation",
                    details={
                        **event.details,
                        **spoof_details,
                        "violation": "unregistered_serial_for_trusted_vid_pid",
                        "spoof_advisory": True,
                        "reason": spoof_reason,
                        "mode": self.policy_engine.mode.value,
                        "suppress_toast": True,
                        "summary": f"{dev_label} ({dev_type}) — WARNING: {spoof_reason}",
                    },
                )
            )
            is_spoofed = False
        is_attacker, attacker_reason = (False, None) if is_spoofed else is_known_attacker_hardware(fp)
        if is_spoofed or is_attacker:
            if is_spoofed:
                risk = "Identity Spoofing Detected"
                threat_reason = spoof_reason or "Spoofed USB identity detected"
                threat_type = "spoofed_identity"
                alert_type = "device.spoofed_identity"
                headline = f"Identity spoofing detected ({spoof_reason})"
                threat_details: dict[str, Any] = {
                    **spoof_details,
                    "vendor_id": fp.vendor_id,
                    "product_id": fp.product_id,
                    "serial_number": serial,
                }
            else:
                risk = "Malicious Attacker Hardware"
                threat_reason = attacker_reason or "Known attack hardware detected"
                threat_type = "attack_hardware"
                alert_type = "device.attack_hardware"
                headline = str(attacker_reason)
                threat_details = dict(event.details)

            event.details["verdict"] = "DANGER"
            event.details["risk"] = risk
            event.details["action_taken"] = "Logged (Audit Mode)" if audit_mode else "Inspecting Threat"
            event.details["summary"] = f"{dev_label} ({dev_type}) — DANGER: {headline}."
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            alert_details: dict[str, Any] = {
                "reason": threat_reason,
                "verdict": "DANGER",
                "risk": risk,
                "suppress_toast": True,
                "summary": event.details["summary"],
                **(spoof_details if is_spoofed else {}),
                **event.details,
            }
            self._emit_event(
                DeviceEvent(
                    device_id=event.device_id,
                    source="device-monitor",
                    severity=EventSeverity.CRITICAL,
                    event_type=alert_type,
                    details=alert_details,
                )
            )

            block_decision, block_event = self.policy_engine.block_threat(
                device_id=policy_target_id,
                reason=threat_reason,
                threat_type=threat_type,
                details=threat_details,
                alternate_device_ids=alternate_ids,
            )
            block_action = self._decision_action_text(block_decision)
            block_event.details["verdict"] = "DANGER"
            block_event.details["risk"] = risk
            block_event.details["action_taken"] = block_action
            if block_decision.details.get("console_hid_protected"):
                block_event.details["summary"] = (
                    f"{dev_label} ({dev_type}) — DANGER: {headline}. This device is an enrolled console input "
                    "device, so it was NOT blocked automatically (lockout prevention). Review and block manually "
                    "if it is not yours."
                )
            else:
                block_event.details["summary"] = (
                    f"{dev_label} ({dev_type}) — DANGER: {headline}. Action taken: {block_action}."
                )
            self._emit_event(block_event)
            return

        # 3. Policy evaluation (no is_standard_peripheral bypass under ENFORCE!)
        decision, policy_events = self.policy_engine.evaluate_device(
            device_id=policy_target_id,
            serial_number=serial,
            vendor_id=fp.vendor_id,
            product_id=fp.product_id,
            device_type=dev_type,
            details=event.details,
            is_initial_inventory=is_initial_inventory,
            alternate_device_ids=alternate_ids,
            serial_is_synthesized=serial_is_synthesized,
            port_location=port_location,
        )

        if decision.action == "allow_console_baseline":
            event.details["verdict"] = "SAFE"
            event.details["risk"] = "None (Protected Console Input)"
            event.details["action_taken"] = "Safeguarded Console Input (Approve in Whitelist)"
            event.details["console_hid_protected"] = True
            reassociated = " (re-associated after reconnect)" if decision.details.get("console_reassociated") else ""
            event.details["summary"] = (
                f"{dev_label} ({dev_type}) — SAFE: Console input device enrolled at monitoring start"
                f"{reassociated} is protected from automatic blocking."
            )
            self._emit_event(event)
            logger.info("Safeguarded console HID %s (%s)", event.device_id, dev_label)
            for pe in policy_events:
                pe.details.update({
                    "verdict": event.details["verdict"],
                    "risk": event.details["risk"],
                    "action_taken": event.details["action_taken"],
                    "summary": event.details["summary"],
                    "suppress_toast": True,
                })
                self._emit_event(pe)
            return

        if decision.matched_entry is not None or decision.action == "allow_session":
            rule_name = (
                decision.matched_entry.name
                if decision.matched_entry is not None
                else "temporary session authorization"
            )
            event.details["verdict"] = "SAFE"
            event.details["risk"] = "None (Authorized Peripheral)"
            event.details["action_taken"] = "Allowed & Active"
            event.details["summary"] = (
                f"{dev_label} ({dev_type}) — SAFE: Authorized by whitelist rule '{rule_name}'."
            )
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            wl_event = DeviceEvent(
                device_id=event.device_id,
                source="policy-engine",
                severity=EventSeverity.INFO,
                event_type="policy.allowed",
                details={
                    "reason": decision.reason,
                    "action": "allow",
                    "verdict": "SAFE",
                    "risk": "None (Authorized Peripheral)",
                    "action_taken": "Allowed & Active",
                    "summary": event.details["summary"],
                    **event.details,
                },
            )
            for key in ("enforcement_status", "enforcement_message", "reenabled_after_whitelist"):
                if key in decision.details:
                    wl_event.details[key] = decision.details[key]
            self._emit_event(wl_event)
            return

        if decision.allowed and decision.action in ("allow_balanced", "allow_console_model"):
            if decision.action == "allow_balanced":
                risk_txt = "None (Balanced Policy)"
                action_txt = "Allowed & Monitored"
                summary_txt = (
                    f"{dev_label} ({dev_type}) — SAFE: Standard desktop peripheral permitted under balanced policy."
                )
                verdict = "SAFE"
            else:
                risk_txt = "Unapproved Console Input (Anti-Lockout Admission)"
                action_txt = "Allowed Pending Approval (Console Input Safeguard)"
                summary_txt = (
                    f"{dev_label} ({dev_type}) — WARNING: matches an enrolled serial-less console keyboard/mouse "
                    "model on a different port; admitted to prevent lockout. Approve it in the whitelist."
                )
                verdict = "WARNING"
            event.details["verdict"] = verdict
            event.details["risk"] = risk_txt
            event.details["action_taken"] = action_txt
            event.details["summary"] = summary_txt
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            bal_event = DeviceEvent(
                device_id=event.device_id,
                source="policy-engine",
                severity=EventSeverity.INFO if verdict == "SAFE" else EventSeverity.WARNING,
                event_type="policy.allowed",
                details={
                    "reason": decision.reason,
                    "action": decision.action,
                    "balanced_mode": decision.action == "allow_balanced",
                    "verdict": verdict,
                    "risk": risk_txt,
                    "action_taken": action_txt,
                    "summary": summary_txt,
                    **event.details,
                },
            )
            self._emit_event(bal_event)
            return

        # Unauthorized or policy violation
        action_msg = self._decision_action_text(decision)
        status = decision.enforcement_status
        if audit_mode or decision.action == "audit_violation":
            risk_msg = "Unauthorized Hardware (Audit Only)"
            action_msg = "Logged (Audit Mode)"
            summary_msg = f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware logged in audit-only mode."
        elif decision.blocked_successfully:
            risk_msg = "Unauthorized Hardware (Contained)"
            action_msg = "Contained (Blocked until Allowed)"
            summary_msg = (
                f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware held in containment until operator approval."
            )
        elif status == "block_requires_elevation":
            risk_msg = "Unauthorized Hardware (Elevation Required to Block)"
            summary_msg = (
                f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware detected; "
                "Administrator privileges required to disable the USB port."
            )
        else:
            risk_msg = "Unauthorized Hardware (Not Contained)"
            summary_msg = (
                f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware detected; "
                f"containment not confirmed ({action_msg})."
            )

        event.details["verdict"] = "WARNING"
        event.details["risk"] = risk_msg
        event.details["action_taken"] = action_msg
        event.details["summary"] = summary_msg
        event.details["blocked_successfully"] = decision.blocked_successfully
        if status:
            event.details["enforcement_status"] = status
            event.details["enforcement_message"] = decision.enforcement_message
            event.details["blocked"] = decision.blocked_successfully
        self._emit_event(event)
        logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

        for pe in policy_events:
            pe.details["verdict"] = "WARNING"
            pe.details["risk"] = risk_msg
            pe.details["action_taken"] = action_msg
            pe.details["summary"] = summary_msg
            pe.details["blocked_successfully"] = decision.blocked_successfully
            if pe.event_type == "device.blocked":
                pe.details["suppress_toast"] = True
            self._emit_event(pe)


def run_monitor(
    provider: DeviceProvider,
    event_sink: EventSink,
    stop_event: Event,
    interval_seconds: float = 1.0,
    storage_scan_scheduler: StorageScanScheduler | None = None,
    policy_engine: PolicyEngine | None = None,
    hid_detector: BadUsbDetector | None = None,
    populate_initial: bool = False,
    *,
    max_backoff_seconds: float = 30.0,
    rescan_check_interval_seconds: float = 2.0,
) -> None:
    """Run the monitor using an injectable provider for tests and OS backends."""
    DeviceMonitor(
        provider=provider,
        event_sink=event_sink,
        interval_seconds=interval_seconds,
        storage_scan_scheduler=storage_scan_scheduler,
        policy_engine=policy_engine,
        hid_detector=hid_detector,
        max_backoff_seconds=max_backoff_seconds,
        rescan_check_interval_seconds=rescan_check_interval_seconds,
    ).run(stop_event, populate_initial=populate_initial)
