from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class PolicyMode(StrEnum):
    ENFORCE = "enforce"
    BALANCED = "balanced"
    AUDIT_ONLY = "audit_only"


DEFAULT_BALANCED_PERIPHERAL_CATEGORIES: frozenset[str] = frozenset({
    "Keyboard",
    "Mouse",
    "Keyboard & Mouse",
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
            dev_serial = _normalize_identifier(serial_number)
            if not dev_serial or rule_serial.casefold() != dev_serial.casefold():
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
    blocked_successfully: bool = False
    details: dict[str, Any] = Field(default_factory=dict)
