import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class PolicyMode(StrEnum):
    ENFORCE = "enforce"
    BALANCED = "balanced"
    AUDIT_ONLY = "audit_only"


# Device categories that carry operator console input. Used both for the startup
# console-HID enrollment (self-lockout guard) and for balanced-mode admission.
# "Human Interface Device (HID)" is the category produced for generic HID devices:
# USB device class 00 ("defined at interface level") whose interfaces are HID class 03
# is the *normal* descriptor layout for keyboards, mice and wireless receivers, and many
# NKRO / gaming keyboards expose a non-boot (protocol 00) HID interface that the
# classifier cannot name "Keyboard". Excluding that category locked operators out.
CONSOLE_HID_CATEGORIES: frozenset[str] = frozenset({
    "Keyboard",
    "Mouse",
    "Keyboard & Mouse",
    "Human Interface Device (HID)",
})

_HID_CLASS_MARKERS: tuple[str, ...] = (
    "hidclass",
    "human interface device",
    "keyboard",
    "mouse",
)
_HID_SERVICE_MARKERS: tuple[str, ...] = ("hidusb", "kbdhid", "mouhid", "usbhid", "hid-generic")


def is_console_hid_candidate(
    device_type: str | None = None,
    *,
    device_class: str | None = None,
    pnp_class: str | None = None,
    service: str | None = None,
    hardware_ids: tuple[str, ...] | list[str] = (),
) -> bool:
    """Return True if the descriptor data describes a keyboard/mouse-capable HID device.

    Covers named categories plus generic HID devices (device class 00 with HID class
    03 interfaces, Windows ``HIDClass`` / ``HidUsb`` nodes, ``USB\\Class_03`` compatible ids).
    """
    if device_type and device_type in CONSOLE_HID_CATEGORIES:
        return True
    for raw in (device_class, pnp_class):
        text = (raw or "").strip().lower()
        if text and any(marker in text for marker in _HID_CLASS_MARKERS):
            return True
    svc = (service or "").strip().lower()
    if svc and any(marker == svc or svc.startswith(marker) for marker in _HID_SERVICE_MARKERS):
        return True
    return any("class_03" in str(hw_id).lower() for hw_id in hardware_ids)


DEFAULT_BALANCED_PERIPHERAL_CATEGORIES: frozenset[str] = frozenset({
    "Keyboard",
    "Mouse",
    "Keyboard & Mouse",
    "Human Interface Device (HID)",
    "USB Hub",
    "Audio Device",
    "Webcam",
    "USB Storage Drive",
    "Card Reader",
    "Bluetooth Adapter",
    "Security Token",
})


def _normalize_identifier(value: str | None) -> str:
    return value.strip() if value else ""


def _normalize_serial_for_rule_match(value: str | None, *, strip_usbstor_lun: bool = True) -> str:
    if not value:
        return ""
    cleaned = value.strip()
    if strip_usbstor_lun:
        amp_parts = cleaned.split("&")
        if len(amp_parts) == 2 and amp_parts[1].isdigit():
            cleaned = amp_parts[0]
    return re.sub(r"[\s_]+", "_", cleaned).casefold()


class WhitelistEntry(BaseModel):
    """An authorized USB device entry in the whitelist."""

    id: UUID = Field(default_factory=uuid4)
    name: str = Field(..., description="Descriptive name for the device")
    serial_number: str | None = Field(default=None, description="Device serial number")
    vendor_id: str | None = Field(default=None, description="4-digit hex USB Vendor ID")
    product_id: str | None = Field(default=None, description="4-digit hex USB Product ID")
    device_id: str | None = Field(default=None, description="Exact PnP / sysfs device ID")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    notes: str = ""

    def matches(
        self,
        *,
        serial_number: str | None = None,
        vendor_id: str | None = None,
        product_id: str | None = None,
        device_id: str | None = None,
    ) -> bool:
        """Check if a device matches this whitelist entry.

        Every non-empty attribute configured on this entry MUST be present on the
        device and match exactly (case-insensitive). Missing/empty attributes on
        the device fail closed (return False). At least one criterion must match.
        """
        matched_criteria = 0

        rule_serial = _normalize_identifier(self.serial_number)
        if rule_serial:
            strip_lun = not device_id or device_id.strip().upper().startswith("USBSTOR\\")
            norm_rule_serial = _normalize_serial_for_rule_match(rule_serial, strip_usbstor_lun=strip_lun)
            norm_dev_serial = _normalize_serial_for_rule_match(serial_number, strip_usbstor_lun=strip_lun)
            if not norm_dev_serial or norm_rule_serial != norm_dev_serial:
                return False
            matched_criteria += 1

        rule_vid = _normalize_identifier(self.vendor_id)
        if rule_vid:
            dev_vid = _normalize_identifier(vendor_id)
            if not dev_vid or rule_vid.upper() != dev_vid.upper():
                return False
            matched_criteria += 1

        rule_pid = _normalize_identifier(self.product_id)
        if rule_pid:
            dev_pid = _normalize_identifier(product_id)
            if not dev_pid or rule_pid.upper() != dev_pid.upper():
                return False
            matched_criteria += 1

        rule_device_id = _normalize_identifier(self.device_id)
        if rule_device_id:
            dev_id = _normalize_identifier(device_id)
            if not dev_id or rule_device_id.casefold() != dev_id.casefold():
                return False
            matched_criteria += 1

        return matched_criteria > 0


class PolicyDecision(BaseModel):
    """Decision produced by evaluating a device against the policy engine."""

    allowed: bool
    action: str  # "allow", "block", "audit_violation"
    reason: str
    device_id: str
    matched_entry: WhitelistEntry | None = None
    # True ONLY when the OS confirmed the port is disabled (EnforcementStatus.BLOCKED_ACTIVE_PORT).
    blocked_successfully: bool = False
    # core.contracts.EnforcementStatus value; ``None`` when no containment was considered.
    enforcement_status: str | None = None
    enforcement_message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
