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
    detect_spoofed_identity,
    extract_fingerprint,
    is_known_attacker_hardware,
)
from usb_analyzer.hid_detector.detector import BadUsbDetector
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode

logger = logging.getLogger(__name__)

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
        self.blocked_device_ids: set[str] = set()
        self._pending_events: deque[DeviceEvent] = deque(maxlen=256)
        self._last_volume_check: dict[tuple[str, str], float] = {}
        self._last_heartbeat_at: float = 0.0
        self._heartbeat_interval_seconds: float = 5.0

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

        for device_id, device in current.items():
            canonical_id = _resolve_canonical_usb_id(device)
            if device_id in self.blocked_device_ids or (
                canonical_id is not None and canonical_id in self.blocked_device_ids
            ):
                continue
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
                    self.storage_scan_scheduler.schedule(device_id, volume_path)
                    self._last_volume_check[key] = now
                elif callable(reschedule_fn):
                    last_checked = self._last_volume_check.get(key)
                    if (
                        last_checked is None
                        or (now - last_checked) >= self.rescan_check_interval_seconds
                    ):
                        reschedule_fn(device_id, volume_path)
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

        previous: dict[str, UsbDevice] = {}
        if populate_initial and initial:
            initial_events = diff_devices({}, initial)
            for event in initial_events:
                self._process_event(event, initial, is_initial_inventory=True)
            if self.storage_scan_scheduler is not None:
                now = time.monotonic()
                for device_id, device in initial.items():
                    canonical_id = _resolve_canonical_usb_id(device)
                    if device_id in self.blocked_device_ids or (
                        canonical_id is not None and canonical_id in self.blocked_device_ids
                    ):
                        continue
                    for volume_path in device.volume_paths:
                        self.storage_scan_scheduler.schedule(device_id, volume_path)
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
                    events = diff_devices(previous, current)
                    for event in events:
                        self._process_event(event, current)

                    if (
                        self.policy_engine is not None
                        and self.blocked_device_ids
                        and hasattr(type(self.policy_engine.store), "is_device_allowed_session")
                    ):
                        for blocked_id in list(self.blocked_device_ids):
                            if self.policy_engine.store.is_device_allowed_session(blocked_id):
                                self.blocked_device_ids.discard(blocked_id)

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
            self.blocked_device_ids.discard(event.device_id)
            if self.policy_engine is not None:
                if hasattr(self.policy_engine, "unregister_console_hid"):
                    self.policy_engine.unregister_console_hid(event.device_id)
                if hasattr(self.policy_engine.store, "clear_device_session"):
                    self.policy_engine.store.clear_device_session(event.device_id)
            if self.hid_detector is not None:
                self.hid_detector.unregister_hid_device(event.device_id)
            return

        if event.event_type != "device.connected":
            self._emit_event(event)
            return

        if self.hid_detector is not None:
            dev_class = str(event.details.get("device_class") or "")
            dev_type_hint = str(event.details.get("device_type") or "")
            if any(tok in dev_class or tok in dev_type_hint for tok in ("HID", "Keyboard", "Mouse")):
                self.hid_detector.register_hid_device(
                    event.device_id,
                    event.details.get("name"),
                    vendor_id=event.details.get("vendor_id"),
                    product_id=event.details.get("product_id"),
                    serial_number=event.details.get("serial_number"),
                    hardware_ids=tuple(event.details.get("hardware_ids") or ()),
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

        if hasattr(self.policy_engine.store, "get_policy_mode"):
            persisted_mode = self.policy_engine.store.get_policy_mode()
            if persisted_mode is not None:
                self.policy_engine.mode = persisted_mode

        device = current.get(event.device_id)
        fp = extract_fingerprint(
            device_id=event.device_id,
            hardware_ids=device.hardware_ids if device else (),
            pnp_class=device.pnp_class if device else None,
            service=device.service if device else None,
            name=device.name if device else None,
            manufacturer=device.manufacturer if device else None,
            explicit_serial=device.serial_number if device else None,
        )
        if device and device.serial_is_synthesized and not fp.serial_is_synthesized:
            fp = replace(fp, serial_is_synthesized=True)

        serial = event.details.get("serial_number") or fp.serial_number
        dev_label = event.details.get("friendly_name") or event.details.get("name") or "USB Device"
        dev_type = str(event.details.get("device_type") or fp.device_type)

        canonical_usb_id = _resolve_canonical_usb_id(device)
        policy_target_id = canonical_usb_id or event.device_id

        # 1. Check Identity Spoofing (ignoring port-synthesized instance IDs)
        trusted_list = self.policy_engine.store.list()
        is_spoofed, spoof_reason, spoof_details = detect_spoofed_identity(fp, trusted_list)
        if is_spoofed:
            event.details["verdict"] = "DANGER"
            event.details["risk"] = "Identity Spoofing Detected"
            event.details["action_taken"] = (
                "Logged (Audit Mode)"
                if self.policy_engine.mode == PolicyMode.AUDIT_ONLY
                else "Inspecting & Isolating Threat"
            )
            event.details["summary"] = (
                f"{dev_label} ({dev_type}) — DANGER: Identity spoofing detected ({spoof_reason})."
            )
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            spoof_event = DeviceEvent(
                device_id=event.device_id,
                source="device-monitor",
                severity=EventSeverity.CRITICAL,
                event_type="device.spoofed_identity",
                details={
                    "reason": spoof_reason,
                    "verdict": "DANGER",
                    "risk": "Identity Spoofing Detected",
                    "suppress_toast": True,
                    "summary": event.details["summary"],
                    **spoof_details,
                    **event.details,
                },
            )
            self._emit_event(spoof_event)

            block_decision, block_event = self.policy_engine.block_threat(
                device_id=policy_target_id,
                reason=spoof_reason or "Spoofed USB identity detected",
                threat_type="spoofed_identity",
                details=spoof_details,
            )
            if self.policy_engine.mode == PolicyMode.AUDIT_ONLY or block_decision.action == "audit_violation":
                block_action = "Logged (Audit Mode — Port Not Disabled)"
            elif block_decision.blocked_successfully:
                block_action = "Hardware Blocked (Port Disabled)"
            else:
                block_action = "Block Failed (Administrator Privileges Required)"
            block_event.details["verdict"] = "DANGER"
            block_event.details["risk"] = "Identity Spoofing Detected"
            block_event.details["action_taken"] = block_action
            block_event.details["summary"] = (
                f"{dev_label} ({dev_type}) — DANGER: Identity spoofing detected ({spoof_reason}). "
                f"Action taken: {block_action}."
            )
            self._emit_event(block_event)
            if block_decision.blocked_successfully:
                self.blocked_device_ids.add(event.device_id)
                self.blocked_device_ids.add(policy_target_id)
            return

        # 2. Check Known Attacker Hardware Signatures (Hak5 / MalDuino / BadUSB)
        is_attacker, attacker_reason = is_known_attacker_hardware(fp)
        if is_attacker:
            event.details["verdict"] = "DANGER"
            event.details["risk"] = "Malicious Attacker Hardware"
            event.details["action_taken"] = (
                "Logged (Audit Mode)"
                if self.policy_engine.mode == PolicyMode.AUDIT_ONLY
                else "Inspecting & Isolating Threat"
            )
            event.details["summary"] = f"{dev_label} ({dev_type}) — DANGER: {attacker_reason}."
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            attacker_event = DeviceEvent(
                device_id=event.device_id,
                source="device-monitor",
                severity=EventSeverity.CRITICAL,
                event_type="device.attack_hardware",
                details={
                    "reason": attacker_reason,
                    "verdict": "DANGER",
                    "risk": "Malicious Attacker Hardware",
                    "suppress_toast": True,
                    "summary": event.details["summary"],
                    **event.details,
                },
            )
            self._emit_event(attacker_event)

            block_decision, block_event = self.policy_engine.block_threat(
                device_id=policy_target_id,
                reason=attacker_reason or "Known attack hardware detected",
                threat_type="attack_hardware",
                details=event.details,
            )
            if self.policy_engine.mode == PolicyMode.AUDIT_ONLY or block_decision.action == "audit_violation":
                block_action = "Logged (Audit Mode — Port Not Disabled)"
            elif block_decision.blocked_successfully:
                block_action = "Hardware Blocked (Port Disabled)"
            else:
                block_action = "Block Failed (Administrator Privileges Required)"
            block_event.details["verdict"] = "DANGER"
            block_event.details["risk"] = "Malicious Attacker Hardware"
            block_event.details["action_taken"] = block_action
            block_event.details["summary"] = (
                f"{dev_label} ({dev_type}) — DANGER: {attacker_reason}. Action taken: {block_action}."
            )
            self._emit_event(block_event)
            if block_decision.blocked_successfully:
                self.blocked_device_ids.add(event.device_id)
                self.blocked_device_ids.add(policy_target_id)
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
            alternate_device_ids=(event.device_id,),
        )

        if decision.action == "allow_console_baseline":
            event.details["verdict"] = "SAFE"
            event.details["risk"] = "None (Startup Console HID Safeguard)"
            event.details["action_taken"] = "Safeguarded Console Input (Approve in Whitelist)"
            event.details["summary"] = (
                f"{dev_label} ({dev_type}) — SAFE: Existing console input device safeguarded at startup."
            )
            self._emit_event(event)
            logger.info("Safeguarded baseline console HID %s (%s)", event.device_id, dev_label)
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
            self._emit_event(wl_event)
            return

        if decision.allowed and decision.action == "allow_balanced":
            event.details["verdict"] = "SAFE"
            event.details["risk"] = "None (Balanced Policy)"
            event.details["action_taken"] = "Allowed & Monitored"
            event.details["summary"] = (
                f"{dev_label} ({dev_type}) — SAFE: Standard desktop peripheral permitted under balanced policy."
            )
            self._emit_event(event)
            logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

            bal_event = DeviceEvent(
                device_id=event.device_id,
                source="policy-engine",
                severity=EventSeverity.INFO,
                event_type="policy.allowed",
                details={
                    "reason": decision.reason,
                    "action": "allow_balanced",
                    "balanced_mode": True,
                    "verdict": "SAFE",
                    "risk": "None (Balanced Policy)",
                    "action_taken": "Allowed & Monitored",
                    "summary": event.details["summary"],
                    **event.details,
                },
            )
            self._emit_event(bal_event)
            return

        # Unauthorized or policy violation
        if self.policy_engine.mode == PolicyMode.AUDIT_ONLY:
            risk_msg = "Unauthorized Hardware (Audit Only)"
            action_msg = "Logged (Audit Mode)"
            summary_msg = f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware logged in audit-only mode."
        elif decision.blocked_successfully:
            risk_msg = "Unauthorized Hardware (Contained)"
            action_msg = "Contained (Blocked until Allowed)"
            summary_msg = (
                f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware held in containment until operator approval."
            )
        else:
            risk_msg = "Unauthorized Hardware (Elevation Required to Block)"
            action_msg = "Block Failed (Run as Admin)"
            summary_msg = (
                f"{dev_label} ({dev_type}) — WARNING: Unregistered hardware detected; "
                "Administrator privileges required to disable the USB port."
            )

        event.details["verdict"] = "WARNING"
        event.details["risk"] = risk_msg
        event.details["action_taken"] = action_msg
        event.details["summary"] = summary_msg
        event.details["blocked_successfully"] = decision.blocked_successfully
        self._emit_event(event)
        logger.info("Sent %s event for %s (%s)", event.event_type, event.device_id, dev_label)

        if decision.blocked_successfully:
            self.blocked_device_ids.add(event.device_id)
            self.blocked_device_ids.add(policy_target_id)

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
