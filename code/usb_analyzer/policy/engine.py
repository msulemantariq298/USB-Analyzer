import logging
from collections.abc import Iterable
from typing import Any

from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.policy.enforcement import DeviceBlocker, get_platform_blocker
from usb_analyzer.policy.models import (
    DEFAULT_BALANCED_PERIPHERAL_CATEGORIES,
    PolicyDecision,
    PolicyMode,
)
from usb_analyzer.policy.store import WhitelistStore

logger = logging.getLogger(__name__)


class PolicyEngine:
    """Evaluates USB devices against whitelist policy and triggers containment/blocking."""

    def __init__(
        self,
        store: WhitelistStore,
        blocker: DeviceBlocker | None = None,
        mode: PolicyMode | str = PolicyMode.ENFORCE,
        balanced_categories: Iterable[str] | None = None,
    ) -> None:
        self.store = store
        self.blocker = blocker or get_platform_blocker()
        self.mode = PolicyMode(mode)
        self.balanced_categories: frozenset[str] = (
            frozenset(balanced_categories)
            if balanced_categories is not None
            else DEFAULT_BALANCED_PERIPHERAL_CATEGORIES
        )

    def evaluate_device(
        self,
        device_id: str,
        *,
        serial_number: str | None = None,
        vendor_id: str | None = None,
        product_id: str | None = None,
        device_type: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> tuple[PolicyDecision, list[DeviceEvent]]:
        """Evaluate a device connection against whitelist and active policy mode.

        Returns a tuple of (PolicyDecision, list of generated DeviceEvents).
        """
        details = details or {}
        matched_entry = self.store.find_match(
            serial_number=serial_number,
            vendor_id=vendor_id,
            product_id=product_id,
            device_id=device_id,
        )

        events: list[DeviceEvent] = []

        if matched_entry is not None:
            decision = PolicyDecision(
                allowed=True,
                action="allow",
                reason=f"Device matched whitelist entry: '{matched_entry.name}'",
                device_id=device_id,
                matched_entry=matched_entry,
                blocked_successfully=False,
                details={
                    "whitelist_id": str(matched_entry.id),
                    "whitelist_name": matched_entry.name,
                    **details,
                },
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        "action": "allow",
                        "reason": decision.reason,
                        "whitelist_id": str(matched_entry.id),
                        "whitelist_name": matched_entry.name,
                        **details,
                    },
                )
            )
            return decision, events

        # Balanced mode explicitly allows configured standard desktop peripheral categories
        if (
            self.mode == PolicyMode.BALANCED
            and device_type is not None
            and device_type in self.balanced_categories
        ):
            reason = f"Standard desktop peripheral ({device_type}) permitted under balanced policy"
            decision = PolicyDecision(
                allowed=True,
                action="allow_balanced",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                details={
                    "balanced_mode": True,
                    "device_type": device_type,
                    **details,
                },
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        "action": "allow_balanced",
                        "balanced_mode": True,
                        "device_type": device_type,
                        "reason": reason,
                        "mode": self.mode.value,
                        **details,
                    },
                )
            )
            return decision, events

        # Device is not authorized under current policy mode
        if self.mode in (PolicyMode.ENFORCE, PolicyMode.BALANCED):
            blocked, status_msg = self.blocker.disable_device(device_id)
            reason = (
                "Unauthorized device: not found on the whitelist"
                if self.mode == PolicyMode.ENFORCE
                else f"Unauthorized peripheral ({device_type or 'Unrecognized'}) not permitted under balanced policy"
            )
            decision = PolicyDecision(
                allowed=False,
                action="block",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=blocked,
                details={"enforcement_status": status_msg, "mode": self.mode.value, **details},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.CRITICAL,
                    event_type="device.blocked",
                    details={
                        "action": "block",
                        "reason": decision.reason,
                        "blocked": blocked,
                        "enforcement_message": status_msg,
                        "mode": self.mode.value,
                        **details,
                    },
                )
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.WARNING,
                    event_type="policy.violation",
                    details={
                        "violation": "unauthorized_device_connected",
                        "device_id": device_id,
                        "mode": self.mode.value,
                        "blocked": blocked,
                        "enforcement_message": status_msg,
                        **details,
                    },
                )
            )
            return decision, events

        # Audit-only mode: NEVER invoke hardware blocker
        decision = PolicyDecision(
            allowed=True,
            action="audit_violation",
            reason="Unknown device detected (audit-only policy mode)",
            device_id=device_id,
            matched_entry=None,
            blocked_successfully=False,
            details={"mode": self.mode.value, **details},
        )
        events.append(
            DeviceEvent(
                device_id=device_id,
                source="policy-engine",
                severity=EventSeverity.WARNING,
                event_type="policy.violation",
                details={
                    "action": "audit_violation",
                    "violation": "unauthorized_device_connected",
                    "device_id": device_id,
                    "mode": self.mode.value,
                    "blocked": False,
                    **details,
                },
            )
        )
        return decision, events

    def block_threat(
        self,
        device_id: str,
        reason: str,
        *,
        threat_type: str = "detected_threat",
        details: dict[str, Any] | None = None,
        force: bool = False,
    ) -> tuple[PolicyDecision, DeviceEvent]:
        """Block and disable a device identified as a threat (e.g. BadUSB, malware).

        In AUDIT_ONLY mode (unless force=True), logs a policy.violation without disabling ports.
        """
        details = details or {}
        if self.mode == PolicyMode.AUDIT_ONLY and not force:
            status_msg = "Audit-only mode: threat logged without disabling hardware port"
            decision = PolicyDecision(
                allowed=True,
                action="audit_violation",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                details={
                    "threat_type": threat_type,
                    "mode": self.mode.value,
                    "status": status_msg,
                    **details,
                },
            )
            event = DeviceEvent(
                device_id=device_id,
                source="policy-engine",
                severity=EventSeverity.CRITICAL,
                event_type="policy.violation",
                details={
                    "action": "audit_violation",
                    "violation": threat_type,
                    "reason": reason,
                    "threat_type": threat_type,
                    "mode": self.mode.value,
                    "blocked": False,
                    "enforcement_message": status_msg,
                    **details,
                },
            )
            return decision, event

        blocked, status_msg = self.blocker.disable_device(device_id)
        decision = PolicyDecision(
            allowed=False,
            action="block",
            reason=reason,
            device_id=device_id,
            matched_entry=None,
            blocked_successfully=blocked,
            details={"threat_type": threat_type, "status": status_msg, "mode": self.mode.value, **details},
        )
        event = DeviceEvent(
            device_id=device_id,
            source="policy-engine",
            severity=EventSeverity.CRITICAL,
            event_type="device.blocked",
            details={
                "action": "block",
                "reason": reason,
                "threat_type": threat_type,
                "blocked": blocked,
                "enforcement_message": status_msg,
                "mode": self.mode.value,
                **details,
            },
        )
        return decision, event

    def unblock_device(
        self,
        device_id: str,
        reason: str = "Authorized by operator",
    ) -> tuple[bool, str]:
        """Re-enable a previously contained/blocked hardware device at the OS/hardware port."""
        if hasattr(self.blocker, "enable_device"):
            return self.blocker.enable_device(device_id)
        return True, "No blocker enable routine defined"
