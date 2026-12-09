"""Policy engine: whitelist evaluation, console-HID self-lockout protection and containment.

Design notes (see also ``productization/comprehensive_remediation`` contracts C1/C7):

* Every block/unblock produces a :class:`~usb_analyzer.core.contracts.EnforcementResult`.
  Events carry ``details.enforcement_status`` / ``details.enforcement_message``;
  ``details.blocked`` is ``True`` only for ``blocked_active_port`` and
  ``details.action_taken`` is derived from the status (never claims isolation that the
  OS did not confirm).
* Console HID enrollment (anti self-lockout): keyboards/mice/generic HID devices that
  are present when monitoring starts are enrolled *before* any automatic blocking is
  evaluated. Enrolled ("protected") console devices are exempt from every automatic
  block (whitelist miss, spoofing / attack-hardware heuristics, keystroke-injection
  verdicts). Only an explicit operator action can block them, and that path warns.
* Enrollment identity (not VID/PID alone):
    - real factory serial  -> ``serial:<vid>:<pid>:<serial>`` (survives port changes)
    - no / synthesized serial -> ``port:<vid>:<pid>@<port location>`` (survives replug
      into the same port and suspend/resume; two identical keyboards on different
      ports stay distinct)
    - neither -> ``instance:<device instance path>``
  Enrollments persist in SQLite, so replug/resume and the API process see them.
  A serial-less enrolled model plugged into a *different* port is recognised only at
  "model" level: it is admitted (no whitelist-miss lockout in ENFORCE) but it is not
  protected, so a high-confidence injection verdict can still contain it.
* Shared state: blocked devices and console enrollments are persisted through
  :class:`WhitelistStore` (``policy_settings`` rows) and refreshed cheaply via a revision
  counter, so the Monitor and API processes agree.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from usb_analyzer.core.contracts import (
    EnforcementResult,
    EnforcementStatus,
    enforcement_result_from_legacy,
)
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.policy.enforcement import (
    DeviceBlocker,
    canonicalize_usb_parent_id,
    get_platform_blocker,
    is_enforceable_usb_device_id,
)
from usb_analyzer.policy.models import (
    CONSOLE_HID_CATEGORIES,
    DEFAULT_BALANCED_PERIPHERAL_CATEGORIES,
    PolicyDecision,
    PolicyMode,
    WhitelistEntry,
    is_console_hid_candidate,
)
from usb_analyzer.policy.store import WhitelistStore

logger = logging.getLogger(__name__)


# Kept for backward compatibility (public name); same set as models.CONSOLE_HID_CATEGORIES.
CONSOLE_HID_SELF_PROTECT_CATEGORIES: frozenset[str] = CONSOLE_HID_CATEGORIES

# Threat types produced by the keystroke-injection detector. Automatic containment for
# these requires a high-confidence verdict (see ``_injection_gate``).
INJECTION_THREAT_TYPES: frozenset[str] = frozenset({"badusb_keystroke_injection"})

# Statuses that mean the device is (or will be after reboot) contained at the OS level.
_BLOCKED_SET_STATUSES = frozenset({
    EnforcementStatus.BLOCKED_ACTIVE_PORT,
    EnforcementStatus.BLOCK_REQUIRES_REBOOT,
})

_VID_RE = re.compile(r"VID_([0-9A-F]{4})", re.IGNORECASE)
_PID_RE = re.compile(r"PID_([0-9A-F]{4})", re.IGNORECASE)


_ACTION_TEXT: dict[EnforcementStatus, str] = {
    EnforcementStatus.DETECTION_ONLY: "Logged (Detection Only — Port Not Disabled)",
    EnforcementStatus.BLOCK_PENDING: "Block Requested (Awaiting OS Confirmation)",
    EnforcementStatus.BLOCKED_ACTIVE_PORT: "Hardware Blocked (Port Disabled)",
    EnforcementStatus.BLOCK_FAILED: "Block Failed (Port Still Active)",
    EnforcementStatus.BLOCK_REQUIRES_ELEVATION: "Block Failed (Administrator Privileges Required)",
    EnforcementStatus.BLOCK_REQUIRES_REBOOT: "Block Accepted (Takes Effect After Reboot)",
    EnforcementStatus.UNAVAILABLE: "Block Unavailable (No Enforcement Backend for Device)",
    EnforcementStatus.UNVERIFIED: "Block Not Confirmed (Port State Unverified)",
    EnforcementStatus.UNBLOCKED_ACTIVE_PORT: "Re-enabled (Port Active)",
    EnforcementStatus.UNBLOCK_FAILED: "Re-enable Failed (Port May Still Be Disabled)",
}


def action_taken_for_status(
    status: EnforcementStatus | str,
    *,
    mode: PolicyMode | str | None = None,
    console_protected: bool = False,
) -> str:
    """Human-readable ``action_taken`` text derived strictly from the enforcement status."""
    resolved = EnforcementStatus(status)
    if resolved == EnforcementStatus.DETECTION_ONLY:
        if console_protected:
            return "Alert Only (Protected Console Input — Port Not Disabled)"
        if mode is not None and PolicyMode(mode) == PolicyMode.AUDIT_ONLY:
            return "Logged (Audit Mode — Port Not Disabled)"
    return _ACTION_TEXT[resolved]


def enforcement_detail_fields(
    result: EnforcementResult,
    *,
    mode: PolicyMode | str | None = None,
    console_protected: bool = False,
) -> dict[str, Any]:
    """Contract C1 detail keys for an event describing ``result``."""
    return {
        "enforcement_status": result.status.value,
        "enforcement_message": result.message,
        "blocked": result.status == EnforcementStatus.BLOCKED_ACTIVE_PORT,
        "action_taken": action_taken_for_status(result.status, mode=mode, console_protected=console_protected),
    }


def _vid_pid_from(
    device_id: str,
    vendor_id: str | None,
    product_id: str | None,
    *,
    alternate_ids: Iterable[str] = (),
) -> tuple[str | None, str | None]:
    vid = (vendor_id or "").strip().upper() or None
    pid = (product_id or "").strip().upper() or None
    for cid in (device_id, *alternate_ids):
        if not cid:
            continue
        if vid is None:
            match = _VID_RE.search(cid)
            vid = match.group(1).upper() if match else None
        if pid is None:
            match = _PID_RE.search(cid)
            pid = match.group(1).upper() if match else None
        if vid is not None and pid is not None:
            break
    return vid, pid


def _dedup_device_ids(ids: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in ids:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if not cleaned:
            continue
        cf = cleaned.casefold()
        if cf in seen:
            continue
        seen.add(cf)
        result.append(cleaned)
    return result


def _is_canonical_usb_id(device_id: str | None) -> bool:
    if not device_id or not is_enforceable_usb_device_id(device_id):
        return False
    upper = device_id.strip().upper()
    return upper.startswith("USB\\") and "&MI_" not in upper


class DeviceIdSet(frozenset[str]):
    """Immutable set of device ids with case-insensitive membership (PnP ids are case-insensitive)."""

    _folded: frozenset[str]

    def __new__(cls, ids: Iterable[str] = ()) -> DeviceIdSet:
        items = [i for i in ids if i]
        obj = super().__new__(cls, items)
        obj._folded = frozenset(i.casefold() for i in items)
        return obj

    def __contains__(self, item: object) -> bool:
        return isinstance(item, str) and item.casefold() in self._folded


class PolicyEngine:
    """Evaluates USB devices against whitelist policy and triggers containment/blocking."""

    def __init__(
        self,
        store: WhitelistStore,
        blocker: DeviceBlocker | None = None,
        mode: PolicyMode | str = PolicyMode.BALANCED,
        balanced_categories: Iterable[str] | None = None,
        protect_initial_console_hid: bool = True,
        *,
        state_refresh_seconds: float = 1.0,
        inventory_provider: Callable[[], Mapping[str, Any]] | None = None,
    ) -> None:
        self.store = store
        self.blocker = blocker or get_platform_blocker()
        self.mode = PolicyMode(mode)
        self.balanced_categories: frozenset[str] = (
            frozenset(balanced_categories)
            if balanced_categories is not None
            else DEFAULT_BALANCED_PERIPHERAL_CATEGORIES
        )
        self.protect_initial_console_hid = protect_initial_console_hid
        self.state_refresh_seconds = max(0.0, float(state_refresh_seconds))
        self._inventory_provider = inventory_provider
        self._cached_inventory: dict[str, Any] = {}
        self._state_lock = threading.RLock()
        self._state_rev: int | None = None
        self._state_checked_at: float = float("-inf")
        self._mode_checked_at: float = float("-inf")
        self._blocked: dict[str, dict[str, Any]] = {}
        self._console_devices: dict[str, str] = {}
        self._console_identities: dict[str, dict[str, Any]] = {}
        # Process-local fallback used only when the store cannot persist state.
        self._local_only = not self._store_has("load_shared_state")
        self.refresh_shared_state(force=True)
        # The persisted mode is authoritative (shared by Monitor and API processes).
        self.sync_mode_from_store(force=True)

    # ------------------------------------------------------------------
    # Shared state
    # ------------------------------------------------------------------

    def _store_has(self, name: str) -> bool:
        return callable(getattr(type(self.store), name, None))

    def refresh_shared_state(self, *, force: bool = False) -> None:
        """Reload blocked/console state from SQLite if another process changed it."""
        if self._local_only:
            return
        now = time.monotonic()
        with self._state_lock:
            if not force and (now - self._state_checked_at) < self.state_refresh_seconds:
                return
            self._state_checked_at = now
            try:
                if not force and self._state_rev is not None and self.store.get_state_revision() == self._state_rev:
                    return
                rev, blocked, identities, device_map = self.store.load_shared_state()
            except Exception as exc:  # noqa: BLE001 - sqlite3/OS errors must not stop policy evaluation
                logger.warning("Could not refresh shared policy state: %s", exc)
                return
            self._state_rev = rev
            self._blocked = blocked
            self._console_identities = identities
            self._console_devices = device_map

    def sync_mode_from_store(self, *, force: bool = False) -> PolicyMode:
        """Adopt the persisted policy mode (authoritative across Monitor/API processes).

        Cached for ``state_refresh_seconds`` so hot paths do not hit SQLite per call.
        """
        now = time.monotonic()
        if not force and (now - self._mode_checked_at) < self.state_refresh_seconds:
            return self.mode
        self._mode_checked_at = now
        if self._store_has("get_policy_mode"):
            try:
                persisted = self.store.get_policy_mode()
            except Exception as exc:  # noqa: BLE001 - sqlite3/OS errors keep the current mode
                logger.debug("Policy mode sync skipped: %s", exc)
                persisted = None
            if persisted is not None and persisted != self.mode:
                self.mode = persisted
        return self.mode

    def _sync(self) -> None:
        self.sync_mode_from_store()
        self.refresh_shared_state()

    @property
    def blocked_device_ids(self) -> DeviceIdSet:
        """Device ids currently contained at the OS port (persisted, shared across processes)."""
        self.refresh_shared_state()
        with self._state_lock:
            return DeviceIdSet(str(rec.get("device_id") or key) for key, rec in self._blocked.items())

    @property
    def protected_console_ids(self) -> DeviceIdSet:
        """Casefolded device ids of enrolled (protected) console HID devices."""
        self.refresh_shared_state()
        with self._state_lock:
            return DeviceIdSet(
                dev
                for dev, key in self._console_devices.items()
                if key in self._console_identities
            )

    def is_device_blocked(self, device_id: str) -> bool:
        return device_id in self.blocked_device_ids

    def blocked_device_records(self) -> dict[str, dict[str, Any]]:
        self.refresh_shared_state()
        with self._state_lock:
            return {key: dict(rec) for key, rec in self._blocked.items()}

    def _persist_blocked(self, device_id: str, record: dict[str, Any]) -> None:
        key = device_id.casefold()
        with self._state_lock:
            self._blocked[key] = {**record, "device_id": device_id}
        if not self._local_only:
            try:
                self.store.record_blocked_device(device_id, record)
            except Exception as exc:  # noqa: BLE001 - persistence failure is logged, state kept locally
                logger.error("Failed to persist blocked device %s: %s", device_id, exc)

    def forget_blocked_device(self, device_id: str, *, alternate_device_ids: Iterable[str] = ()) -> bool:
        """Drop ``device_id`` (and any alternates) from the blocked set (e.g. unplugged or re-enabled)."""
        targets = _dedup_device_ids([device_id, *alternate_device_ids])
        if not targets:
            return False
        present = False
        with self._state_lock:
            for dev in targets:
                if self._blocked.pop(dev.casefold(), None) is not None:
                    present = True
        if not self._local_only:
            try:
                if self._store_has("clear_blocked_devices"):
                    present = self.store.clear_blocked_devices(targets) > 0 or present
                else:
                    for dev in targets:
                        present = self.store.clear_blocked_device(dev) or present
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to clear blocked device(s) %s: %s", targets, exc)
        return present

    def update_inventory(self, inventory: Mapping[str, Any]) -> None:
        """Cache the latest device inventory snapshot for child->parent and serial resolution."""
        with self._state_lock:
            self._cached_inventory = dict(inventory)

    def _inventory_snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            return dict(self._cached_inventory)

    def _resolve_canonical_parent(
        self,
        device_id: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> str | None:
        if details:
            for key in ("canonical_usb_id", "parent_device_id"):
                cand = details.get(key)
                if isinstance(cand, str) and _is_canonical_usb_id(cand):
                    return cand.strip()
        inv = self._inventory_snapshot()
        if inv:
            resolved = canonicalize_usb_parent_id(device_id, inventory=inv)
            if resolved and _is_canonical_usb_id(resolved):
                return resolved
        if self._inventory_provider is not None:
            try:
                live_inv = dict(self._inventory_provider())
            except Exception as exc:  # noqa: BLE001 - live inventory fallback must not break policy calls
                logger.debug("Inventory provider lookup failed for %s: %s", device_id, exc)
                live_inv = {}
            if live_inv:
                self.update_inventory(live_inv)
                resolved = canonicalize_usb_parent_id(device_id, inventory=live_inv)
                if resolved and _is_canonical_usb_id(resolved):
                    return resolved
        resolved = canonicalize_usb_parent_id(device_id)
        return resolved if _is_canonical_usb_id(resolved) else None

    def _inventory_children_for(self, parent_id: str) -> list[str]:
        inv = self._inventory_snapshot()
        if not inv:
            return []
        parent_cf = parent_id.strip().casefold()
        found: list[str] = []
        for key, dev in inv.items():
            prov = dev.get("provenance") if isinstance(dev, dict) else getattr(dev, "provenance", None)
            prov = prov or {}
            dev_id = (dev.get("device_id") if isinstance(dev, dict) else getattr(dev, "device_id", None)) or key
            dev_cf = str(dev_id).strip().casefold()
            if dev_cf == parent_cf:
                raw_children = str(prov.get("child_device_ids") or "")
                for child in raw_children.split("|"):
                    if child.strip():
                        found.append(child.strip())
            else:
                canon = prov.get("canonical_usb_id")
                parent_attr = dev.get("parent_device_id") if isinstance(dev, dict) else getattr(dev, "parent_device_id", None)
                if (
                    (isinstance(canon, str) and canon.strip().casefold() == parent_cf)
                    or (isinstance(parent_attr, str) and parent_attr.strip().casefold() == parent_cf)
                ):
                    found.append(str(dev_id).strip())
        return _dedup_device_ids(found)

    def _resolve_target_and_alternates(
        self,
        device_id: str,
        *,
        details: Mapping[str, Any] | None = None,
        alternate_device_ids: Iterable[str] = (),
    ) -> tuple[str, list[str]]:
        cleaned = str(device_id).strip()
        alts = _dedup_device_ids(alternate_device_ids)
        if not is_enforceable_usb_device_id(cleaned):
            parent = self._resolve_canonical_parent(cleaned, details=details)
            target = parent if (parent and is_enforceable_usb_device_id(parent)) else cleaned
        else:
            target = cleaned

        all_candidates = _dedup_device_ids([cleaned, *alts, *self._inventory_children_for(target)])
        target_cf = target.casefold()
        merged_alts = [cid for cid in all_candidates if cid.casefold() != target_cf]
        return target, merged_alts

    def _resolve_serial_number(
        self,
        candidate_ids: Iterable[str],
        *,
        details: Mapping[str, Any] | None = None,
    ) -> str | None:
        if details:
            explicit = details.get("serial_number")
            if isinstance(explicit, str) and explicit.strip():
                return explicit.strip()

        inv = self._inventory_snapshot()
        candidates = _dedup_device_ids(candidate_ids)
        if inv:
            by_cf = {str(k).casefold(): v for k, v in inv.items()}
            for cid in candidates:
                dev = by_cf.get(cid.casefold())
                if dev is None:
                    continue
                serial = dev.get("serial_number") if isinstance(dev, dict) else getattr(dev, "serial_number", None)
                is_synth = dev.get("serial_is_synthesized") if isinstance(dev, dict) else getattr(dev, "serial_is_synthesized", False)
                if isinstance(serial, str) and serial.strip() and not is_synth:
                    return serial.strip()

        from usb_analyzer.device_monitor.fingerprint import analyze_serial_number

        for cid in candidates:
            serial, is_synth, _ = analyze_serial_number(cid)
            if serial and not is_synth:
                return serial
        return None

    # ------------------------------------------------------------------
    # Console HID enrollment and identity
    # ------------------------------------------------------------------

    @staticmethod
    def console_identity_key(
        device_id: str,
        *,
        vendor_id: str | None = None,
        product_id: str | None = None,
        serial_number: str | None = None,
        serial_is_synthesized: bool = False,
        port_location: str | None = None,
    ) -> str:
        """Stable identity used for enrollment; see module docstring for the rules."""
        vid, pid = _vid_pid_from(device_id, vendor_id, product_id)
        serial = (serial_number or "").strip()
        if vid and pid and serial and not serial_is_synthesized:
            return f"serial:{vid}:{pid}:{serial.casefold()}"
        port = (port_location or "").strip()
        if vid and pid and port:
            return f"port:{vid}:{pid}@{port.casefold()}"
        return f"instance:{device_id.strip().casefold()}"

    def enroll_console_hid(
        self,
        device_id: str,
        *,
        vendor_id: str | None = None,
        product_id: str | None = None,
        serial_number: str | None = None,
        serial_is_synthesized: bool = False,
        port_location: str | None = None,
        device_type: str | None = None,
        name: str | None = None,
        flagged_reason: str | None = None,
        source: str = "startup_baseline",
        alternate_device_ids: Iterable[str] = (),
    ) -> str:
        """Enroll a console HID device as protected from automatic blocking. Returns its identity key.

        ``flagged_reason`` marks devices that matched an attack-hardware / spoofing heuristic
        at enrollment time: they are still protected for this attachment (blocking the only
        keyboard would lock the operator out) but the enrollment is dropped when they
        disconnect, so a replug is evaluated as a new device.
        """
        identity = self.console_identity_key(
            device_id,
            vendor_id=vendor_id,
            product_id=product_id,
            serial_number=serial_number,
            serial_is_synthesized=serial_is_synthesized,
            port_location=port_location,
        )
        vid, pid = _vid_pid_from(device_id, vendor_id, product_id)
        now_iso = datetime.now(UTC).isoformat()
        with self._state_lock:
            existing = dict(self._console_identities.get(identity) or {})
        device_ids = sorted({*existing.get("device_ids", []), device_id, *[a for a in alternate_device_ids if a]})
        record = {
            "device_ids": device_ids,
            "vendor_id": vid,
            "product_id": pid,
            "serial_number": None if serial_is_synthesized else (serial_number or None),
            "has_factory_serial": bool(serial_number) and not serial_is_synthesized,
            "port_location": port_location,
            "device_type": device_type or existing.get("device_type"),
            "name": name or existing.get("name"),
            "enrolled_at": existing.get("enrolled_at") or now_iso,
            "last_seen_at": now_iso,
            "source": existing.get("source") or source,
            "flagged_reason": flagged_reason,
        }
        with self._state_lock:
            self._console_identities[identity] = record
            for dev in device_ids:
                self._console_devices[dev.casefold()] = identity
        if not self._local_only:
            try:
                self.store.save_console_enrollment(identity, record, device_ids)
                self._state_rev = None  # our own write bumped the revision; re-read lazily
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to persist console HID enrollment %s: %s", identity, exc)
        logger.info(
            "Enrolled console HID %s (%s) identity=%s%s",
            device_id,
            device_type or "HID",
            identity,
            f" [flagged: {flagged_reason}]" if flagged_reason else "",
        )
        return identity

    def register_console_hid_baseline(self, device_id: str) -> None:
        """Legacy helper: enroll ``device_id`` using only its instance path / embedded ids."""
        self.enroll_console_hid(device_id, source="legacy_baseline")

    def unregister_console_hid(self, device_id: str) -> None:
        """Handle disconnect of a console HID device.

        Normal enrollments persist (replug / resume must stay protected). Enrollments that
        were flagged by an attack heuristic at enrollment are dropped on disconnect.
        """
        self.refresh_shared_state()
        with self._state_lock:
            identity = self._console_devices.get(device_id.casefold())
            record = self._console_identities.get(identity or "")
        if identity and record and record.get("flagged_reason"):
            self.revoke_console_enrollment(device_id)

    def revoke_console_enrollment(self, device_id: str) -> bool:
        """Remove the console enrollment that ``device_id`` belongs to (operator action)."""
        self.refresh_shared_state(force=True)
        with self._state_lock:
            identity = self._console_devices.get(device_id.casefold())
            if identity is None:
                return False
            self._console_identities.pop(identity, None)
            for dev in [d for d, k in self._console_devices.items() if k == identity]:
                self._console_devices.pop(dev, None)
        if not self._local_only:
            try:
                self.store.remove_console_enrollment(identity)
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to remove console enrollment %s: %s", identity, exc)
        return True

    def match_console_enrollment(
        self,
        device_id: str,
        *,
        vendor_id: str | None = None,
        product_id: str | None = None,
        serial_number: str | None = None,
        serial_is_synthesized: bool = False,
        port_location: str | None = None,
        alternate_device_ids: Iterable[str] = (),
    ) -> tuple[str | None, str | None]:
        """Return ``(level, identity_key)`` with level ``"exact"``, ``"model"`` or ``None``.

        ``exact``: same instance id, or same stable identity (factory serial, or same
        VID/PID on the same port). A new instance id of an exactly matching identity is
        re-associated (persisted) so it stays protected after replug/resume.
        ``model``: a serial-less enrolled VID/PID seen on another port (admitted, not protected).
        """
        if not self.protect_initial_console_hid:
            return None, None
        self.refresh_shared_state()
        candidates = [device_id, *[a for a in alternate_device_ids if a]]
        with self._state_lock:
            for cand in candidates:
                identity = self._console_devices.get(cand.casefold())
                if identity and identity in self._console_identities:
                    return "exact", identity
            identities = dict(self._console_identities)
        key = self.console_identity_key(
            device_id,
            vendor_id=vendor_id,
            product_id=product_id,
            serial_number=serial_number,
            serial_is_synthesized=serial_is_synthesized,
            port_location=port_location,
        )
        record = identities.get(key)
        if record is not None and not record.get("flagged_reason"):
            self.enroll_console_hid(
                device_id,
                vendor_id=vendor_id,
                product_id=product_id,
                serial_number=serial_number,
                serial_is_synthesized=serial_is_synthesized,
                port_location=port_location,
                device_type=record.get("device_type"),
                name=record.get("name"),
                source=str(record.get("source") or "startup_baseline"),
                alternate_device_ids=alternate_device_ids,
            )
            return "exact", key
        vid, pid = _vid_pid_from(device_id, vendor_id, product_id)
        has_real_serial = bool((serial_number or "").strip()) and not serial_is_synthesized
        if vid and pid and not has_real_serial:
            for ident, rec in identities.items():
                if (
                    not rec.get("flagged_reason")
                    and not rec.get("has_factory_serial")
                    and rec.get("vendor_id") == vid
                    and rec.get("product_id") == pid
                ):
                    return "model", ident
        return None, None

    def is_protected_console_hid(
        self,
        device_id: str,
        *,
        alternate_device_ids: Iterable[str] = (),
    ) -> bool:
        """Return True if ``device_id`` (or an alternate/parent ID) belongs to an enrolled console HID device."""
        if not self.protect_initial_console_hid or not device_id:
            return False
        protected = self.protected_console_ids
        candidates = _dedup_device_ids([device_id, *alternate_device_ids])
        for cand in candidates:
            if cand in protected:
                return True
            if not _is_canonical_usb_id(cand):
                parent = self._resolve_canonical_parent(cand)
                if parent and parent in protected:
                    return True
        with self._state_lock:
            enrolled_sets = [rec.get("device_ids") or () for rec in self._console_identities.values()]
        cand_cf = {c.casefold() for c in candidates}
        for id_list in enrolled_sets:
            if any(isinstance(dev, str) and dev.strip().casefold() in cand_cf for dev in id_list):
                return True
        return False

    def console_enrollments(self) -> dict[str, dict[str, Any]]:
        self.refresh_shared_state()
        with self._state_lock:
            return {key: dict(rec) for key, rec in self._console_identities.items()}

    # ------------------------------------------------------------------
    # Blocker calls (contract C7)
    # ------------------------------------------------------------------

    def _call_blocker(self, device_id: str, *, unblock: bool) -> EnforcementResult:
        result_fn = getattr(self.blocker, "enable_device_result" if unblock else "disable_device_result", None)
        if callable(result_fn):
            try:
                result = result_fn(device_id)
            except Exception as exc:  # noqa: BLE001 - blocker failure must become a truthful status
                return self._exception_result(device_id, exc, unblock=unblock)
            if isinstance(result, EnforcementResult):
                return result
        legacy_fn = getattr(self.blocker, "enable_device" if unblock else "disable_device", None)
        if not callable(legacy_fn):
            return EnforcementResult(
                status=EnforcementStatus.UNAVAILABLE,
                message="No enforcement backend routine available for this platform",
                device_id=device_id,
            )
        try:
            ok, message = legacy_fn(device_id)
        except Exception as exc:  # noqa: BLE001
            return self._exception_result(device_id, exc, unblock=unblock)
        return enforcement_result_from_legacy(bool(ok), str(message), device_id=device_id, unblock=unblock)

    @staticmethod
    def _exception_result(device_id: str, exc: Exception, *, unblock: bool) -> EnforcementResult:
        legacy = enforcement_result_from_legacy(False, f"{type(exc).__name__}: {exc}", device_id=device_id, unblock=unblock)
        return legacy

    def _disable(
        self,
        device_id: str,
        *,
        reason: str,
        threat_type: str,
        details: dict[str, Any],
        alternate_device_ids: Iterable[str] = (),
    ) -> EnforcementResult:
        target_id, merged_alts = self._resolve_target_and_alternates(
            device_id,
            details=details,
            alternate_device_ids=alternate_device_ids,
        )
        result = self._call_blocker(target_id, unblock=False)
        if result.status in _BLOCKED_SET_STATUSES:
            all_ids = _dedup_device_ids([target_id, *merged_alts])
            vid, pid = _vid_pid_from(
                target_id,
                details.get("vendor_id"),
                details.get("product_id"),
                alternate_ids=all_ids,
            )
            serial = self._resolve_serial_number(all_ids, details=details)
            base_record = {
                "status": result.status.value,
                "message": result.message,
                "reason": reason,
                "threat_type": threat_type,
                "blocked_at": datetime.now(UTC).isoformat(),
                "vendor_id": vid,
                "product_id": pid,
                "serial_number": serial,
                "canonical_device_id": target_id,
            }
            for dev in all_ids:
                dev_alts = sorted(
                    {other for other in all_ids if other.casefold() != dev.casefold()},
                    key=str.casefold,
                )
                self._persist_blocked(dev, {**base_record, "alternate_device_ids": dev_alts})
        self._audit(
            "device.block",
            target_id,
            status=result.status.value,
            details={"reason": reason, "threat_type": threat_type, "message": result.message, "mode": self.mode.value},
        )
        return result

    def _audit(self, action: str, device_id: str, *, status: str, details: dict[str, Any]) -> None:
        if not self._store_has("record_audit_action"):
            return
        try:
            self.store.record_audit_action(
                actor="policy-engine",
                action=action,
                target_type="device",
                target_id=device_id,
                status=status,
                details=details,
            )
        except Exception as exc:  # noqa: BLE001 - audit failure must not mask the enforcement result
            logger.warning("Failed to record audit action %s for %s: %s", action, device_id, exc)

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------

    def evaluate_device(
        self,
        device_id: str,
        *,
        serial_number: str | None = None,
        vendor_id: str | None = None,
        product_id: str | None = None,
        device_type: str | None = None,
        details: dict[str, Any] | None = None,
        is_initial_inventory: bool = False,
        alternate_device_ids: Iterable[str] = (),
        serial_is_synthesized: bool = False,
        port_location: str | None = None,
    ) -> tuple[PolicyDecision, list[DeviceEvent]]:
        """Evaluate a device connection against whitelist and active policy mode.

        Returns a tuple of (PolicyDecision, list of generated DeviceEvents).
        """
        self._sync()
        details = dict(details or {})
        candidate_ids = [device_id]
        for alt in alternate_device_ids:
            if alt and alt.casefold() not in {c.casefold() for c in candidate_ids}:
                candidate_ids.append(alt)
        is_hid = is_console_hid_candidate(
            device_type,
            device_class=details.get("device_class"),
            pnp_class=details.get("pnp_class"),
            service=details.get("service"),
            hardware_ids=tuple(details.get("hardware_ids") or ()),
        )

        matched_entry = None
        for candidate_id in candidate_ids:
            matched_entry = self.store.find_match(
                serial_number=serial_number,
                vendor_id=vendor_id,
                product_id=product_id,
                device_id=candidate_id,
            )
            if matched_entry is not None:
                break

        events: list[DeviceEvent] = []

        if matched_entry is not None:
            extra: dict[str, Any] = {}
            # Whitelisted device that is still contained from an earlier block: re-enable it.
            if any(self.is_device_blocked(cid) for cid in candidate_ids):
                unblock = self.unblock_device_result(
                    next(cid for cid in candidate_ids if self.is_device_blocked(cid)),
                    reason=f"Whitelist entry '{matched_entry.name}' authorizes device",
                    alternate_device_ids=candidate_ids,
                )
                extra = {
                    "reenabled_after_whitelist": unblock.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT,
                    **enforcement_detail_fields(unblock, mode=self.mode),
                }
            reason = f"Device matched whitelist entry: '{matched_entry.name}'"
            decision = PolicyDecision(
                allowed=True,
                action="allow",
                reason=reason,
                device_id=device_id,
                matched_entry=matched_entry,
                blocked_successfully=False,
                enforcement_status=extra.get("enforcement_status"),
                enforcement_message=str(extra.get("enforcement_message") or ""),
                details={
                    **details,
                    "whitelist_id": str(matched_entry.id),
                    "whitelist_name": matched_entry.name,
                    **extra,
                },
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        **details,
                        "action": "allow",
                        "reason": decision.reason,
                        "whitelist_id": str(matched_entry.id),
                        "whitelist_name": matched_entry.name,
                        **extra,
                    },
                )
            )
            return decision, events

        # Active session allowance ('Let It Run') — honors canonical parent or child ID
        if self._store_has("is_device_allowed_session") and any(
            self.store.is_device_allowed_session(cid) for cid in candidate_ids
        ):
            session_extra: dict[str, Any] = {}
            if any(self.is_device_blocked(cid) for cid in candidate_ids):
                unblock = self.unblock_device_result(
                    next(cid for cid in candidate_ids if self.is_device_blocked(cid)),
                    reason="Session authorization re-enabled device",
                    alternate_device_ids=candidate_ids,
                )
                session_extra = {
                    "reenabled_after_session_allow": unblock.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT,
                    **enforcement_detail_fields(unblock, mode=self.mode),
                }
            reason = "Device temporarily authorized for the active session"
            decision = PolicyDecision(
                allowed=True,
                action="allow_session",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                enforcement_status=session_extra.get("enforcement_status"),
                enforcement_message=str(session_extra.get("enforcement_message") or ""),
                details={**details, "session_allow": True, "mode": self.mode.value, **session_extra},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        **details,
                        "action": "allow_session",
                        "session_allow": True,
                        "reason": reason,
                        "mode": self.mode.value,
                        **session_extra,
                    },
                )
            )
            return decision, events

        # Console HID self-lockout protection: startup enrollment or re-association.
        console_level: str | None = None
        if self.protect_initial_console_hid and is_hid:
            if is_initial_inventory:
                level, _ident = self.match_console_enrollment(
                    device_id,
                    vendor_id=vendor_id,
                    product_id=product_id,
                    serial_number=serial_number,
                    serial_is_synthesized=serial_is_synthesized,
                    port_location=port_location,
                    alternate_device_ids=candidate_ids[1:],
                )
                if level != "exact":
                    self.enroll_console_hid(
                        device_id,
                        vendor_id=vendor_id,
                        product_id=product_id,
                        serial_number=serial_number,
                        serial_is_synthesized=serial_is_synthesized,
                        port_location=port_location,
                        device_type=device_type,
                        name=details.get("name"),
                        alternate_device_ids=candidate_ids[1:],
                    )
                console_level = "exact"
            else:
                console_level, _ident = self.match_console_enrollment(
                    device_id,
                    vendor_id=vendor_id,
                    product_id=product_id,
                    serial_number=serial_number,
                    serial_is_synthesized=serial_is_synthesized,
                    port_location=port_location,
                    alternate_device_ids=candidate_ids[1:],
                )

        if console_level == "exact":
            reason = (
                f"Protected console HID ({device_type or 'HID'}) enrolled at monitoring start; "
                "exempt from automatic blocking to prevent operator lockout — add to whitelist to formalize approval"
            )
            protected_details = {
                "console_hid_protected": True,
                "console_reassociated": not is_initial_inventory,
                "device_type": device_type,
                "mode": self.mode.value,
            }
            decision = PolicyDecision(
                allowed=True,
                action="allow_console_baseline",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                details={**details, **protected_details},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        **details,
                        "action": "allow_console_baseline",
                        "reason": reason,
                        **protected_details,
                    },
                )
            )
            return decision, events

        # Balanced mode explicitly allows configured standard desktop peripheral categories.
        # Generic HID devices (class 00 + HID interfaces) count as HID peripherals.
        balanced_ok = device_type is not None and device_type in self.balanced_categories
        if not balanced_ok and is_hid and "Human Interface Device (HID)" in self.balanced_categories:
            balanced_ok = True
        if self.mode == PolicyMode.BALANCED and balanced_ok:
            reason = f"Standard desktop peripheral ({device_type or 'HID'}) permitted under balanced policy"
            decision = PolicyDecision(
                allowed=True,
                action="allow_balanced",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                details={**details, "balanced_mode": True, "device_type": device_type},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.INFO,
                    event_type="device.allowed",
                    details={
                        **details,
                        "action": "allow_balanced",
                        "balanced_mode": True,
                        "device_type": device_type,
                        "reason": reason,
                        "mode": self.mode.value,
                    },
                )
            )
            return decision, events

        # Serial-less enrolled console model on a different port (ENFORCE): admit without
        # protection so moving the operator's keyboard to another port cannot lock them out.
        if console_level == "model" and self.mode == PolicyMode.ENFORCE:
            reason = (
                f"Console HID model ({device_type or 'HID'}) matches an enrolled serial-less keyboard/mouse "
                "on a different port; admitted to avoid operator lockout (not protected — approve in whitelist)"
            )
            decision = PolicyDecision(
                allowed=True,
                action="allow_console_model",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=False,
                enforcement_status=EnforcementStatus.DETECTION_ONLY.value,
                details={**details, "console_model_match": True, "mode": self.mode.value},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.WARNING,
                    event_type="policy.violation",
                    details={
                        **details,
                        "action": "allow_console_model",
                        "violation": "console_hid_model_on_new_port",
                        "reason": reason,
                        "console_model_match": True,
                        "mode": self.mode.value,
                        "enforcement_status": EnforcementStatus.DETECTION_ONLY.value,
                        "enforcement_message": "Admitted pending operator approval (anti-lockout)",
                        "blocked": False,
                        "action_taken": "Allowed Pending Approval (Console Input Safeguard)",
                    },
                )
            )
            return decision, events

        # Device is not authorized under current policy mode
        if self.mode in (PolicyMode.ENFORCE, PolicyMode.BALANCED):
            reason = (
                "Unauthorized device: not found on the whitelist"
                if self.mode == PolicyMode.ENFORCE
                else f"Unauthorized peripheral ({device_type or 'Unrecognized'}) not permitted under balanced policy"
            )
            result = self._disable(
                device_id,
                reason=reason,
                threat_type="unauthorized_device",
                details={**details, "vendor_id": vendor_id, "product_id": product_id, "serial_number": serial_number},
                alternate_device_ids=candidate_ids[1:],
            )
            enf = enforcement_detail_fields(result, mode=self.mode)
            decision = PolicyDecision(
                allowed=False,
                action="block",
                reason=reason,
                device_id=device_id,
                matched_entry=None,
                blocked_successfully=enf["blocked"],
                enforcement_status=result.status.value,
                enforcement_message=result.message,
                details={**details, "mode": self.mode.value, **enf},
            )
            events.append(
                DeviceEvent(
                    device_id=device_id,
                    source="policy-engine",
                    severity=EventSeverity.CRITICAL,
                    event_type="device.blocked",
                    details={
                        **details,
                        "action": "block",
                        "reason": decision.reason,
                        "mode": self.mode.value,
                        **enf,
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
                        **details,
                        "violation": "unauthorized_device_connected",
                        "device_id": device_id,
                        "mode": self.mode.value,
                        **enf,
                    },
                )
            )
            return decision, events

        # Audit-only mode: NEVER invoke hardware blocker
        detection = EnforcementResult(
            status=EnforcementStatus.DETECTION_ONLY,
            message="Audit-only mode: unknown device logged without disabling hardware port",
            device_id=device_id,
        )
        enf = enforcement_detail_fields(detection, mode=self.mode)
        decision = PolicyDecision(
            allowed=True,
            action="audit_violation",
            reason="Unknown device detected (audit-only policy mode)",
            device_id=device_id,
            matched_entry=None,
            blocked_successfully=False,
            enforcement_status=detection.status.value,
            enforcement_message=detection.message,
            details={**details, "mode": self.mode.value, **enf},
        )
        events.append(
            DeviceEvent(
                device_id=device_id,
                source="policy-engine",
                severity=EventSeverity.WARNING,
                event_type="policy.violation",
                details={
                    **details,
                    "action": "audit_violation",
                    "violation": "unauthorized_device_connected",
                    "device_id": device_id,
                    "mode": self.mode.value,
                    **enf,
                },
            )
        )
        return decision, events

    def _injection_gate(self, threat_type: str, details: dict[str, Any]) -> str | None:
        """Return a reason to withhold automatic containment of an injection verdict, or None.

        Policy semantics for keystroke-injection verdicts (documented thresholds live in
        ``hid_detector.tracker``):
          * low / medium confidence -> alert only, every mode;
          * high confidence + ENFORCE -> contain (unless protected console device);
          * high confidence + BALANCED -> contain only if the device was newly attached
            (enumerated after monitoring started, within the detector's new-device window);
            otherwise alert only, because balanced mode admits standard HID peripherals
            and a long-attached, non-enrolled device typing fast is weaker evidence;
          * AUDIT_ONLY -> detection only (handled by the caller).
        """
        if threat_type not in INJECTION_THREAT_TYPES:
            return None
        level = str(details.get("confidence_level") or "").lower()
        if level and level != "high":
            return f"{level}-confidence injection signal: alert only (automatic containment requires high confidence)"
        if not level:
            try:
                numeric = float(details.get("confidence") or 0.0)
            except (TypeError, ValueError):
                numeric = 0.0
            if numeric < 0.85:
                return "injection signal below high-confidence threshold: alert only"
        if self.mode == PolicyMode.BALANCED and not bool(details.get("newly_attached")):
            return (
                "balanced policy: high-confidence injection from a device that was not newly attached "
                "is alerted, not contained (switch to enforce to contain)"
            )
        return None

    def block_threat(
        self,
        device_id: str,
        reason: str,
        *,
        threat_type: str = "detected_threat",
        details: dict[str, Any] | None = None,
        force: bool = False,
        operator_action: bool = False,
        alternate_device_ids: Iterable[str] = (),
    ) -> tuple[PolicyDecision, DeviceEvent]:
        """Block and disable a device identified as a threat (e.g. BadUSB, malware).

        * AUDIT_ONLY (unless ``force``): logs a ``policy.violation`` with ``detection_only``.
        * Protected console HID devices are never blocked automatically; only an explicit
          ``operator_action`` (or ``force``) blocks them, and the event carries a warning.
        * Keystroke-injection threats require a high-confidence verdict (``_injection_gate``).
        """
        self._sync()
        details = dict(details or {})
        target_id, merged_alts = self._resolve_target_and_alternates(
            device_id,
            details=details,
            alternate_device_ids=alternate_device_ids,
        )
        if target_id.casefold() != str(device_id).strip().casefold():
            details.setdefault("original_device_id", device_id)
        if merged_alts:
            details.setdefault("alternate_device_ids", list(merged_alts))
        protected = self.is_protected_console_hid(target_id, alternate_device_ids=[device_id, *merged_alts])

        def _withheld(action: str, status_msg: str, *, console: bool) -> tuple[PolicyDecision, DeviceEvent]:
            detection = EnforcementResult(EnforcementStatus.DETECTION_ONLY, status_msg, target_id)
            enf = enforcement_detail_fields(detection, mode=self.mode, console_protected=console)
            extra = {"console_hid_protected": True} if console else {}
            decision = PolicyDecision(
                allowed=True,
                action=action,
                reason=reason,
                device_id=target_id,
                matched_entry=None,
                blocked_successfully=False,
                enforcement_status=detection.status.value,
                enforcement_message=status_msg,
                details={
                    **details,
                    "threat_type": threat_type,
                    "mode": self.mode.value,
                    "status": status_msg,
                    **extra,
                    **enf,
                },
            )
            event = DeviceEvent(
                device_id=target_id,
                source="policy-engine",
                severity=EventSeverity.CRITICAL,
                event_type="policy.violation",
                details={
                    **details,
                    "action": action,
                    "violation": threat_type,
                    "reason": reason,
                    "threat_type": threat_type,
                    "mode": self.mode.value,
                    **extra,
                    **enf,
                },
            )
            return decision, event

        if self.mode == PolicyMode.AUDIT_ONLY and not force:
            return _withheld(
                "audit_violation",
                "Audit-only mode: threat logged without disabling hardware port",
                console=False,
            )

        if protected and not (force or operator_action) and self.protect_initial_console_hid:
            return _withheld(
                "console_safeguard",
                "Console HID safety guard: protected console input device is never blocked automatically "
                "(prevents operator lockout); review the alert and block manually if the device is not yours",
                console=True,
            )

        if not (force or operator_action):
            gate_reason = self._injection_gate(threat_type, details)
            if gate_reason is not None:
                return _withheld("alert_only", gate_reason, console=False)

        result = self._disable(
            target_id,
            reason=reason,
            threat_type=threat_type,
            details=details,
            alternate_device_ids=merged_alts,
        )
        enf = enforcement_detail_fields(result, mode=self.mode)
        extra: dict[str, Any] = {}
        if protected:
            extra = {
                "console_hid_protected": True,
                "warning": (
                    "Operator blocked a protected console input device; if input is lost, recover with "
                    "POST /devices/allow (or the dashboard 'Allow' action) from another input method"
                ),
            }
        decision = PolicyDecision(
            allowed=False,
            action="block",
            reason=reason,
            device_id=target_id,
            matched_entry=None,
            blocked_successfully=enf["blocked"],
            enforcement_status=result.status.value,
            enforcement_message=result.message,
            details={
                **details,
                "threat_type": threat_type,
                "status": result.message,
                "mode": self.mode.value,
                **extra,
                **enf,
            },
        )
        event = DeviceEvent(
            device_id=target_id,
            source="policy-engine",
            severity=EventSeverity.CRITICAL,
            event_type="device.blocked",
            details={
                **details,
                "action": "block",
                "reason": reason,
                "threat_type": threat_type,
                "mode": self.mode.value,
                **extra,
                **enf,
            },
        )
        return decision, event

    def _linked_blocked_ids(self, seed_ids: Iterable[str]) -> list[str]:
        seeds_cf = {s.strip().casefold() for s in seed_ids if isinstance(s, str) and s.strip()}
        if not seeds_cf:
            return []
        linked: list[str] = []
        for key, record in self.blocked_device_records().items():
            rec_dev = str(record.get("device_id") or key).strip()
            rec_canon = str(record.get("canonical_device_id") or "").strip()
            rec_alts = [
                str(a).strip() for a in (record.get("alternate_device_ids") or ()) if isinstance(a, str) and a.strip()
            ]
            rec_group = _dedup_device_ids([rec_canon, rec_dev, *rec_alts])
            if any(item.casefold() in seeds_cf for item in rec_group):
                linked.extend(rec_group)
        return _dedup_device_ids(linked)

    def unblock_device_result(
        self,
        device_id: str,
        reason: str = "Authorized by operator",
        *,
        alternate_device_ids: Iterable[str] = (),
    ) -> EnforcementResult:
        """Re-enable a contained device at the OS port and update the shared blocked set."""
        pre_linked = self._linked_blocked_ids([device_id, *alternate_device_ids])
        target_id, merged_alts = self._resolve_target_and_alternates(
            device_id,
            alternate_device_ids=[*alternate_device_ids, *pre_linked],
        )
        if not is_enforceable_usb_device_id(target_id):
            fallback_target = next(
                (cid for cid in pre_linked if is_enforceable_usb_device_id(cid)),
                None,
            )
            if fallback_target:
                merged_alts = _dedup_device_ids(
                    [c for c in [target_id, device_id, *merged_alts, *pre_linked] if c.casefold() != fallback_target.casefold()]
                )
                target_id = fallback_target
        linked = self._linked_blocked_ids([target_id, device_id, *merged_alts])
        result = self._call_blocker(target_id, unblock=True)
        if result.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT:
            self.forget_blocked_device(target_id, alternate_device_ids=[device_id, *merged_alts, *linked])
        self._audit(
            "device.unblock",
            target_id,
            status=result.status.value,
            details={"reason": reason, "message": result.message},
        )
        return result

    def unblock_device(
        self,
        device_id: str,
        reason: str = "Authorized by operator",
    ) -> tuple[bool, str]:
        """Legacy ``(ok, message)`` wrapper around :meth:`unblock_device_result`."""
        return self.unblock_device_result(device_id, reason=reason).as_legacy_tuple()

    def reconcile_whitelist_entry(self, entry: WhitelistEntry) -> list[EnforcementResult]:
        """Re-enable every persisted blocked device that ``entry`` now authorizes."""
        records = self.blocked_device_records()
        results: list[EnforcementResult] = []
        seen_targets: set[str] = set()
        for key, record in records.items():
            dev_id = str(record.get("device_id") or key).strip()
            canonical = record.get("canonical_device_id")
            raw_alts = record.get("alternate_device_ids") or ()
            alt_ids = [str(a).strip() for a in raw_alts if isinstance(a, str) and a.strip()]
            group_ids = _dedup_device_ids([*([str(canonical)] if canonical else []), dev_id, *alt_ids])
            vid, pid = _vid_pid_from(
                dev_id,
                record.get("vendor_id"),
                record.get("product_id"),
                alternate_ids=group_ids,
            )
            serial = record.get("serial_number") or self._resolve_serial_number(group_ids)
            if not any(
                entry.matches(
                    serial_number=serial,
                    vendor_id=vid,
                    product_id=pid,
                    device_id=cid,
                )
                for cid in group_ids
            ):
                continue

            unblock_target = next(
                (cid for cid in group_ids if _is_canonical_usb_id(cid)),
                next(
                    (cid for cid in group_ids if is_enforceable_usb_device_id(cid)),
                    None,
                ),
            )
            if unblock_target is None:
                unblock_target = self._resolve_canonical_parent(dev_id) or dev_id

            target_cf = unblock_target.casefold()
            if target_cf in seen_targets:
                continue
            seen_targets.add(target_cf)
            forget_ids = _dedup_device_ids([*group_ids, *self._linked_blocked_ids(group_ids)])
            results.append(
                self.unblock_device_result(
                    unblock_target,
                    reason=f"Whitelist entry '{entry.name}' authorizes device",
                    alternate_device_ids=forget_ids,
                )
            )
        return results
