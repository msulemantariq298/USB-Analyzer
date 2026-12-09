"""Shared cross-subsystem contracts for USB Analyzer.

Every backend module and the frontend use these exact string values. Do not invent
parallel status names elsewhere; extend this module (and ``frontend/src/types/api.ts``)
instead. Values are lowercase ``snake_case`` strings so they serialize unchanged to
JSON, SQLite and the dashboard.

Runtime capability truth keeps using ``usb_analyzer.core.capabilities.CapabilityState``.

Backward compatibility: legacy values already stored in user databases are mapped by
the ``normalize_*`` helpers rather than rewritten in place.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class EnforcementStatus(StrEnum):
    """Truthful outcome of a device containment (block/unblock) request.

    Stored in event ``details["enforcement_status"]``. The legacy boolean
    ``details["blocked"]`` and free-text ``details["action_taken"]`` keys are still
    written for compatibility, but UIs and reports must prefer this field.
    """

    DETECTION_ONLY = "detection_only"  # policy chose not to enforce (audit_only / informational)
    BLOCK_PENDING = "block_pending"  # requested; OS result not yet known
    BLOCKED_ACTIVE_PORT = "blocked_active_port"  # OS confirmed the device is disabled
    BLOCK_FAILED = "block_failed"  # OS call failed for a reason other than privilege
    BLOCK_REQUIRES_ELEVATION = "block_requires_elevation"  # access denied / not elevated
    BLOCK_REQUIRES_REBOOT = "block_requires_reboot"  # OS accepted but needs a restart
    UNAVAILABLE = "unavailable"  # no enforcement backend / identifier not enforceable
    UNVERIFIED = "unverified"  # command returned success but post-state could not be confirmed
    UNBLOCKED_ACTIVE_PORT = "unblocked_active_port"  # re-enable confirmed
    UNBLOCK_FAILED = "unblock_failed"  # re-enable failed (see enforcement_message)


_SUCCESS_STATES = frozenset({EnforcementStatus.BLOCKED_ACTIVE_PORT, EnforcementStatus.UNBLOCKED_ACTIVE_PORT})
_ELEVATION_MARKERS = ("access is denied", "access denied", "administrator", "elevat", "permission denied", "errno 13")
_REBOOT_MARKERS = ("reboot", "restart required", "3010")


@dataclass(frozen=True)
class EnforcementResult:
    """Structured result returned by device blockers and consumed by the policy engine.

    Blockers expose ``disable_device_result`` / ``enable_device_result`` returning this
    type; the legacy ``disable_device`` / ``enable_device`` ``(bool, str)`` methods remain
    as compatibility wrappers.
    """

    status: EnforcementStatus
    message: str
    device_id: str = ""

    @property
    def succeeded(self) -> bool:
        return self.status in _SUCCESS_STATES

    def as_legacy_tuple(self) -> tuple[bool, str]:
        return self.succeeded, self.message


def enforcement_result_from_legacy(
    ok: bool,
    message: str,
    *,
    device_id: str = "",
    unblock: bool = False,
) -> EnforcementResult:
    """Classify a legacy ``(bool, message)`` blocker result into the contract enum."""
    text = (message or "").lower()
    if ok:
        status = EnforcementStatus.UNBLOCKED_ACTIVE_PORT if unblock else EnforcementStatus.BLOCKED_ACTIVE_PORT
        if "dry-run" in text or "dry run" in text:
            status = EnforcementStatus.UNVERIFIED
        elif any(marker in text for marker in _REBOOT_MARKERS) and not unblock:
            status = EnforcementStatus.BLOCK_REQUIRES_REBOOT
        return EnforcementResult(status=status, message=message, device_id=device_id)
    if any(marker in text for marker in _ELEVATION_MARKERS):
        status = EnforcementStatus.UNBLOCK_FAILED if unblock else EnforcementStatus.BLOCK_REQUIRES_ELEVATION
    elif "invalid" in text or "not enforceable" in text or "unsupported" in text:
        status = EnforcementStatus.UNAVAILABLE
    else:
        status = EnforcementStatus.UNBLOCK_FAILED if unblock else EnforcementStatus.BLOCK_FAILED
    return EnforcementResult(status=status, message=message, device_id=device_id)


class ScanClassification(StrEnum):
    """Per-file and per-scan verdicts.

    ``confirmed_malicious`` is displayed as "Malicious indicator confirmed": a
    high-confidence signature / hash IOC matched, not merely alarming heuristics.
    """

    CLEAN = "clean"  # fully inspected, nothing found
    SUSPICIOUS = "suspicious"  # heuristic / low-confidence indicators only
    CONFIRMED_MALICIOUS = "confirmed_malicious"  # signature / hash IOC / high-confidence rule
    UNTRUSTED = "untrusted"  # e.g. unsigned/invalid-signature executable in a sensitive context
    UNABLE_TO_SCAN = "unable_to_scan"  # content could not be inspected (encrypted, I/O error, unsupported)
    PARTIALLY_SCANNED = "partially_scanned"  # some bytes/members not inspected; never shown as clean
    EXCLUDED = "excluded"  # skipped intentionally by policy (system dir, size cap) and reported
    ERROR = "error"  # internal analyzer failure


_LEGACY_SCAN_CLASSIFICATIONS: dict[str, ScanClassification] = {
    "malicious": ScanClassification.CONFIRMED_MALICIOUS,
    "malicious_indicator_confirmed": ScanClassification.CONFIRMED_MALICIOUS,
    "infected": ScanClassification.CONFIRMED_MALICIOUS,
    "unscannable": ScanClassification.UNABLE_TO_SCAN,
    "partial": ScanClassification.PARTIALLY_SCANNED,
    # Graded suspicion tiers. These are NOT merely historical: ``high_suspicious``
    # is still the live default in ``storage_scanner/quarantine.py`` and
    # ``api/schemas.py``. Without these entries a completed scan that raised a
    # heuristic hit, or raised nothing of note, degrades to ERROR -- a false error
    # state, and the mirror image of the false-clean state we guard against.
    # ``informational`` means the scan completed and found nothing actionable, so
    # CLEAN is correct here; coverage gaps travel as PARTIALLY_SCANNED and
    # UNABLE_TO_SCAN, which outrank CLEAN in SCAN_CLASSIFICATION_PRECEDENCE, so an
    # incomplete scan still cannot roll up as clean.
    "informational": ScanClassification.CLEAN,
    "benign": ScanClassification.CLEAN,
    "low_suspicious": ScanClassification.SUSPICIOUS,
    "medium_suspicious": ScanClassification.SUSPICIOUS,
    "high_suspicious": ScanClassification.SUSPICIOUS,
}

# Ordered from least to most severe for aggregate (per-scan) verdicts. Incomplete
# coverage outranks "clean" so an incomplete scan can never roll up as clean.
SCAN_CLASSIFICATION_PRECEDENCE: tuple[ScanClassification, ...] = (
    ScanClassification.CLEAN,
    ScanClassification.EXCLUDED,
    ScanClassification.PARTIALLY_SCANNED,
    ScanClassification.UNABLE_TO_SCAN,
    ScanClassification.ERROR,
    ScanClassification.UNTRUSTED,
    ScanClassification.SUSPICIOUS,
    ScanClassification.CONFIRMED_MALICIOUS,
)


def normalize_scan_classification(value: object) -> ScanClassification:
    """Map stored/legacy classification strings onto the contract enum.

    Unknown values map to ``ERROR`` (never to ``CLEAN``).
    """
    raw = str(value or "").strip().lower()
    if raw in ScanClassification._value2member_map_:
        return ScanClassification(raw)
    return _LEGACY_SCAN_CLASSIFICATIONS.get(raw, ScanClassification.ERROR)


def worst_scan_classification(values: list[object]) -> ScanClassification:
    """Return the most severe classification by ``SCAN_CLASSIFICATION_PRECEDENCE``."""
    if not values:
        return ScanClassification.CLEAN
    normalized = [normalize_scan_classification(v) for v in values]
    return max(normalized, key=SCAN_CLASSIFICATION_PRECEDENCE.index)


class QuarantineState(StrEnum):
    """Quarantine record lifecycle. Legal transitions only:

    PENDING -> QUARANTINED            (vault copy written + verified + committed)
    PENDING -> FAILED                 (source never touched before verification)
    QUARANTINED -> RESTORING -> RESTORED
    RESTORING -> QUARANTINED          (restore failed; vault copy preserved)
    QUARANTINED -> DELETED            (explicit operator purge only)

    Startup reconciliation resolves PENDING/RESTORING rows left by a crash using the
    filesystem as evidence and never deletes the only verified copy.
    """

    PENDING = "pending"
    QUARANTINED = "quarantined"
    RESTORING = "restoring"
    RESTORED = "restored"
    DELETED = "deleted"
    FAILED = "failed"


class VolumePresence(StrEnum):
    """Relationship between a scanned volume and the live system."""

    MOUNTED = "mounted"  # currently mounted and verified as USB removable storage
    PREVIOUSLY_MOUNTED = "previously_mounted"  # seen in a recorded scan, not mounted now
    DISCONNECTED = "disconnected"  # parent USB device absent
    BLOCKED = "blocked"  # parent USB device disabled by enforcement


__all__ = [
    "SCAN_CLASSIFICATION_PRECEDENCE",
    "EnforcementResult",
    "EnforcementStatus",
    "enforcement_result_from_legacy",
    "QuarantineState",
    "ScanClassification",
    "VolumePresence",
    "normalize_scan_classification",
    "worst_scan_classification",
]
