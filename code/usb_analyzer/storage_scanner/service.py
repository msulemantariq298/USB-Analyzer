"""Background and synchronous read-only USB storage scanning service.

Scans removable storage volumes using a bounded worker pool, de-duplicates concurrent
requests for the same volume, supports cooperative cancellation, detects incremental
changes, and publishes structured scan telemetry without ever deleting, moving, or
modifying files on disk.
"""

from __future__ import annotations

import inspect
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

import httpx

from usb_analyzer.core.config import get_settings
from usb_analyzer.core.contracts import EnforcementStatus, ScanClassification
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.policy.engine import PolicyEngine, action_taken_for_status
from usb_analyzer.storage_scanner.analyzer import CancelToken
from usb_analyzer.storage_scanner.scanner import (
    IGNORED_SYSTEM_DIRS,
    FileFinding,
    ScanResult,
    _is_removable_volume_mount_point,
    _is_reparse_point,
    is_excluded_dir_name,
    scan_path,
)
from usb_analyzer.storage_scanner.signatures import SignatureEngine

logger = logging.getLogger(__name__)
Scanner = Callable[..., ScanResult]
_TERMINAL_EVENT_ATTEMPTS = 3
_RETRY_BASE_DELAY_SECONDS = 0.25
_SAFE_AGGREGATES = frozenset({ScanClassification.CLEAN.value})

__all__ = [
    "IGNORED_SYSTEM_DIRS",
    "ScanEventSink",
    "StorageScanService",
    "default_storage_scanner",
]


def default_storage_scanner(
    root: str | Path,
    changed_files: dict[str, str] | None = None,
    cancel_token: CancelToken | None = None,
) -> ScanResult:
    return scan_path(root, signature_engine=SignatureEngine(), changed_files=changed_files, cancel_token=cancel_token)


def _needs_containment(finding: FileFinding) -> bool:
    """Containment is recommended for confirmed findings and high-risk heuristic findings."""
    if finding.is_threat:
        return True
    # Legacy findings produced by injected/custom scanners without contract classifications.
    if finding.classification in ("high_suspicious",):
        return True
    legacy_confirmed = ("malware_hash:", "eicar_test_file", "os_detected_malware")
    return any(flag.startswith(legacy_confirmed) for flag in finding.flags)


def _volume_key(volume_path: str) -> str:
    """Normalized identity of a volume root used to de-duplicate scans."""
    try:
        resolved = str(Path(volume_path).resolve())
    except OSError:
        resolved = volume_path
    return resolved.casefold() if os.name == "nt" else resolved


def _snapshot_volume(root: Path) -> dict[str, tuple[int, int]]:
    """Build a recursive {rel_path: (size, mtime_ns)} manifest skipping system/reparse dirs."""
    manifest: dict[str, tuple[int, int]] = {}
    if not root.is_dir() or (_is_reparse_point(root) and not _is_removable_volume_mount_point(root)):
        return manifest

    pending = [root]
    while pending:
        current = pending.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if _is_reparse_point(entry) and not _is_removable_volume_mount_point(entry):
                    continue
                if entry.is_dir():
                    if is_excluded_dir_name(entry.name):
                        continue
                    pending.append(entry)
                elif entry.is_file():
                    st = entry.stat()
                    rel = entry.relative_to(root).as_posix()
                    manifest[rel] = (st.st_size, st.st_mtime_ns)
            except OSError:
                continue
    return manifest


def _diff_manifests(
    previous: dict[str, tuple[int, int]],
    current: dict[str, tuple[int, int]],
) -> dict[str, str]:
    """Identify newly added or modified relative paths between manifests."""
    changes: dict[str, str] = {}
    for path, meta in current.items():
        if path not in previous:
            changes[path] = "new"
        elif previous[path] != meta:
            changes[path] = "modified"
    return changes


class ScanEventSink(Protocol):
    def add(self, event: DeviceEvent) -> DeviceEvent:
        """Send a scan event and return the event accepted by the API."""


# Summary suffix per containment outcome; the elevation hint appears ONLY for
# BLOCK_REQUIRES_ELEVATION (a failed block is not assumed to be a privilege problem).
_BLOCK_SUMMARY_SUFFIX: dict[EnforcementStatus, str] = {
    EnforcementStatus.BLOCKED_ACTIVE_PORT: "Hardware port disabled; suspicious files remain read-only until quarantined.",
    EnforcementStatus.BLOCK_REQUIRES_ELEVATION: "Port still active (run as Administrator to disable hardware port).",
    EnforcementStatus.BLOCK_REQUIRES_REBOOT: "Port block accepted; it takes effect after a reboot.",
    EnforcementStatus.BLOCK_PENDING: "Port block requested; awaiting OS confirmation.",
    EnforcementStatus.BLOCK_FAILED: "Port block failed; the port is still active.",
    EnforcementStatus.UNAVAILABLE: "No enforcement backend is available for this device; the port is still active.",
    EnforcementStatus.UNVERIFIED: "Port state could not be verified; treat the port as active.",
    EnforcementStatus.DETECTION_ONLY: "Detection only; the port was not disabled.",
}


def _block_status(decision: Any, event: DeviceEvent) -> EnforcementStatus:
    """Resolve the real enforcement status of a block_threat call (never guessed from a bool)."""
    raw = getattr(decision, "enforcement_status", None) or event.details.get("enforcement_status")
    try:
        return EnforcementStatus(str(raw))
    except ValueError:
        if getattr(decision, "blocked_successfully", False):
            return EnforcementStatus.BLOCKED_ACTIVE_PORT
        return EnforcementStatus.UNVERIFIED


class StorageScanService:
    """Run strictly read-only volume scans in bounded worker threads and emit structured telemetry."""

    def __init__(
        self,
        event_sink: ScanEventSink,
        scanner: Scanner = default_storage_scanner,
        max_workers: int | None = None,
        policy_engine: PolicyEngine | None = None,
        max_queued: int | None = None,
        scan_store: EventStore | None = None,
    ) -> None:
        settings = get_settings()
        workers = int(max_workers if max_workers is not None else settings.scan_max_workers)
        if workers < 1:
            raise ValueError("max_workers must be at least one")
        self.event_sink = event_sink
        self.scanner = scanner
        self.policy_engine = policy_engine
        self.max_queued = int(max_queued if max_queued is not None else settings.scan_max_queued)
        self.scan_store = scan_store
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="usb-storage-scan")
        self._snapshot_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="usb-storage-snapshot")
        self._reschedule_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._in_flight_reschedules: set[str] = set()
        self._active_scans: dict[str, CancelToken] = {}
        self._closed = False
        self._last_scan_times: dict[str, float] = {}
        self._volume_manifests: dict[str, dict[str, tuple[int, int]]] = {}

    def _record_manifest_locked(
        self,
        norm_path: str,
        manifest: dict[str, tuple[int, int]],
        now: float,
    ) -> None:
        self._volume_manifests[norm_path] = manifest
        self._last_scan_times[norm_path] = now
        while len(self._volume_manifests) > 64:
            oldest_key = min(
                self._volume_manifests,
                key=lambda k: self._last_scan_times.get(k, 0.0),
            )
            if oldest_key == norm_path and len(self._volume_manifests) == 1:
                break
            self._volume_manifests.pop(oldest_key, None)
            self._last_scan_times.pop(oldest_key, None)

    # ------------------------------------------------------------------ scheduling

    def check_and_reschedule_async(self, device_id: str, volume_path: str) -> None:
        """Schedule volume snapshot diffing off the caller's monitor polling thread."""
        if self._closed:
            return
        norm_path = volume_path.casefold()
        with self._reschedule_lock:
            if norm_path in self._in_flight_reschedules:
                return
            self._in_flight_reschedules.add(norm_path)

        def _worker() -> None:
            try:
                self.check_and_reschedule(device_id, volume_path)
            except (OSError, ValueError, RuntimeError) as exc:
                logger.debug("Async volume snapshot diff failed for %s: %s", volume_path, exc)
            finally:
                with self._reschedule_lock:
                    self._in_flight_reschedules.discard(norm_path)

        try:
            self._snapshot_executor.submit(_worker)
        except RuntimeError:
            with self._reschedule_lock:
                self._in_flight_reschedules.discard(norm_path)

    def check_and_reschedule(self, device_id: str, volume_path: str) -> None:
        """Recursively detect newly introduced or modified files on an active volume and rescan."""
        if self._closed:
            return

        norm_path = volume_path.casefold()
        now = time.monotonic()
        root = Path(volume_path)
        if not root.exists() or not root.is_dir():
            return
        if _volume_key(volume_path) in self._active_scans:
            return  # the running scan's manifest will be diffed on the next poll

        cur_manifest = _snapshot_volume(root)
        with self._state_lock:
            prev_manifest = self._volume_manifests.get(norm_path)
            if prev_manifest is None:
                self._record_manifest_locked(norm_path, cur_manifest, now)
                return

            last_time = self._last_scan_times.get(norm_path, 0.0)
            if (now - last_time) < 1.5 or cur_manifest == prev_manifest:
                return
            changes = _diff_manifests(prev_manifest, cur_manifest)
            self._record_manifest_locked(norm_path, cur_manifest, now)

        if changes:
            logger.info(
                "Volume %s changed (%d new/modified file(s)); triggering incremental security rescan",
                volume_path,
                len(changes),
            )
            self.schedule(device_id, volume_path, changed_files=changes)

    def _register(self, volume_path: str) -> CancelToken | None:
        key = _volume_key(volume_path)
        with self._state_lock:
            if key in self._active_scans:
                logger.info("Scan of %s already queued/running; duplicate request skipped", volume_path)
                return None
            if len(self._active_scans) >= self.max_queued:
                logger.warning(
                    "Storage scan queue full (%d); scan of %s deferred to the next change poll",
                    self.max_queued,
                    volume_path,
                )
                return None
            token = CancelToken()
            self._active_scans[key] = token
            return token

    def _unregister(self, volume_path: str, token: CancelToken) -> None:
        key = _volume_key(volume_path)
        with self._state_lock:
            if self._active_scans.get(key) is token:
                self._active_scans.pop(key, None)

    def cancel_scans(self, volume_path: str | None = None, reason: str = "cancelled by operator") -> int:
        """Cooperatively cancel queued/running scans (all, or one volume). Returns how many were signalled."""
        with self._state_lock:
            tokens = (
                list(self._active_scans.values())
                if volume_path is None
                else [t for k, t in self._active_scans.items() if k == _volume_key(volume_path)]
            )
        for token in tokens:
            token.cancel(reason)
        return len(tokens)

    def schedule(
        self,
        device_id: str,
        volume_path: str,
        changed_files: dict[str, str] | None = None,
    ) -> None:
        if self._closed:
            raise RuntimeError("StorageScanService is closed")
        token = self._register(volume_path)
        if token is None:
            return

        scan_id = str(uuid4())
        try:
            self._publish_terminal_event(
                DeviceEvent(
                    device_id=device_id,
                    source="storage-scanner",
                    event_type="scan.started",
                    details={"scan_id": scan_id, "volume_path": volume_path, "incremental": changed_files is not None},
                )
            )
            future = self._executor.submit(self._scan_registered, device_id, volume_path, changed_files, scan_id, token)
        except BaseException:
            self._unregister(volume_path, token)
            raise
        future.add_done_callback(lambda completed: self._log_unhandled_failure(completed, device_id, volume_path))

    def _scan_registered(
        self,
        device_id: str,
        volume_path: str,
        changed_files: dict[str, str] | None,
        scan_id: str,
        token: CancelToken,
    ) -> dict[str, Any] | None:
        try:
            return self._scan(device_id, volume_path, changed_files=changed_files, scan_id=scan_id, cancel_token=token)
        finally:
            self._unregister(volume_path, token)

    def scan_volume_now(self, device_id: str, volume_path: str) -> dict[str, Any]:
        """Synchronously inspect a USB storage volume (read-only) and emit scan events.

        One directory traversal per scan: change status is derived from the scan's own
        manifest instead of separate pre/post snapshots.
        """
        scan_id = str(uuid4())
        self._publish_terminal_event(
            DeviceEvent(
                device_id=device_id,
                source="storage-scanner",
                event_type="scan.started",
                details={
                    "scan_id": scan_id,
                    "volume_path": volume_path,
                    "incremental": volume_path.casefold() in self._volume_manifests,
                },
            )
        )
        token = CancelToken()
        key = _volume_key(volume_path)
        with self._state_lock:
            registered = key not in self._active_scans
            if registered:
                self._active_scans[key] = token
        try:
            return self._scan(device_id, volume_path, changed_files=None, scan_id=scan_id, cancel_token=token, diff_after=True) or {}
        finally:
            if registered:
                self._unregister(volume_path, token)

    # ------------------------------------------------------------------ scan execution

    def _run_scanner(
        self, volume_path: str, changed_files: dict[str, str] | None, cancel_token: CancelToken | None
    ) -> ScanResult:
        if self.scanner is default_storage_scanner:
            return default_storage_scanner(volume_path, changed_files=changed_files, cancel_token=cancel_token)
        try:
            params = inspect.signature(self.scanner).parameters
        except (TypeError, ValueError):
            params = {}  # type: ignore[assignment]
        kwargs: dict[str, Any] = {}
        if "changed_files" in params:
            kwargs["changed_files"] = changed_files
        if "cancel_token" in params:
            kwargs["cancel_token"] = cancel_token
        return self.scanner(volume_path, **kwargs)

    def _scan(
        self,
        device_id: str,
        volume_path: str,
        changed_files: dict[str, str] | None = None,
        scan_id: str | None = None,
        cancel_token: CancelToken | None = None,
        diff_after: bool = False,
    ) -> dict[str, Any] | None:
        effective_scan_id = scan_id or str(uuid4())
        norm_path = volume_path.casefold()
        try:
            result = self._run_scanner(volume_path, changed_files, cancel_token)
        except Exception as error:  # noqa: BLE001 - every failure must produce a terminal scan.failed event
            if not isinstance(error, (OSError, ValueError)):
                logger.exception("Storage scanner crashed on %s", volume_path)
            self._publish_terminal_event(
                DeviceEvent(
                    device_id=device_id,
                    source="storage-scanner",
                    severity=EventSeverity.WARNING,
                    event_type="scan.failed",
                    details={
                        "scan_id": effective_scan_id,
                        "volume_path": volume_path,
                        "error_type": type(error).__name__,
                        "error": str(error),
                        "classification": (
                            ScanClassification.UNABLE_TO_SCAN.value
                            if isinstance(error, (OSError, ValueError))
                            else ScanClassification.ERROR.value
                        ),
                        "scan_complete": False,
                        "cancelled": bool(cancel_token and cancel_token.cancelled),
                    },
                )
            )
            return None

        with self._state_lock:
            prev_manifest = self._volume_manifests.get(norm_path)
        if result.manifest or self.scanner is default_storage_scanner:
            if diff_after and prev_manifest is not None:
                changes = _diff_manifests(prev_manifest, result.manifest)
                result.files = [replace(f, change_status=changes.get(f.path, "existing")) for f in result.files]
            if not result.cancelled:
                with self._state_lock:
                    self._record_manifest_locked(norm_path, dict(result.manifest), time.monotonic())
        elif Path(volume_path).is_dir():
            updated_manifest = _snapshot_volume(Path(volume_path))
            with self._state_lock:
                self._record_manifest_locked(norm_path, updated_manifest, time.monotonic())

        sig_engine = SignatureEngine()
        details = result.to_details()
        details["scan_id"] = effective_scan_id
        details["volume_path"] = volume_path
        details["rules_evaluated"] = len(sig_engine.rules)
        details["rule_set_version"] = sig_engine.rule_set_version

        # Strictly read-only scanning: never unlink, rename, or mutate files on disk.
        containment_recommended = [finding.path for finding in result.files if _needs_containment(finding)]
        details["deleted_threats"] = []
        details["quarantined_threats"] = []
        details["containment_recommended"] = containment_recommended

        max_score = result.max_risk_score
        new_count = int(details.get("new_files_count", 0)) + int(details.get("modified_files_count", 0))
        new_note = f"{new_count} newly introduced file(s)" if new_count > 0 else f"{len(result.files)} file(s) inspected"
        aggregate = str(details.get("classification") or ScanClassification.ERROR.value)
        incomplete = not bool(details.get("scan_complete"))
        has_threats = bool(details.get("has_threats")) or any(_needs_containment(f) for f in result.files)
        details["has_threats"] = has_threats
        confirmed = aggregate == ScanClassification.CONFIRMED_MALICIOUS.value or any(
            f.classification == ScanClassification.CONFIRMED_MALICIOUS.value for f in result.files
        )

        policy_mode_val = (
            self.policy_engine.mode.value
            if self.policy_engine is not None and hasattr(self.policy_engine.mode, "value")
            else str(self.policy_engine.mode).lower()
            if self.policy_engine is not None
            else "enforce"
        )
        can_enforce_port_block = self.policy_engine is not None and policy_mode_val != "audit_only"
        threat_label = "Malicious indicator confirmed" if confirmed else "High-risk indicators detected (heuristic)"

        if has_threats:
            severity = EventSeverity.CRITICAL
            details["verdict"] = "DANGER"
            details["risk"] = f"{threat_label} (Risk {max_score}/100)"
            if policy_mode_val == "audit_only" and self.policy_engine is not None:
                details["action_taken"] = f"Audit Only — Threat Logged (Risk {max_score}/100)"
                details["summary"] = (
                    f"{threat_label} on USB ({volume_path}) — Risk Score {max_score}/100. "
                    f"Audit-only mode active: files left untouched and port left enabled."
                )
            else:
                details["action_taken"] = f"Threat Detected — Quarantine Recommended (Risk {max_score}/100)"
                rec_list = ", ".join(containment_recommended[:20]) if containment_recommended else "flagged artifact(s)"
                details["summary"] = (
                    f"{threat_label} on USB ({volume_path}) — Risk Score {max_score}/100. "
                    f"Files left read-only on drive; containment recommended for {rec_list}."
                )
        elif result.flagged or result.errors or max_score >= 20 or incomplete or aggregate not in _SAFE_AGGREGATES:
            severity = EventSeverity.WARNING
            details["verdict"] = "WARNING"
            if incomplete and not result.flagged and max_score < 20:
                excluded_cnt = int(details.get("excluded_count") or 0)
                if aggregate == ScanClassification.EXCLUDED.value and len(result.files) == 0:
                    details["risk"] = "Scan Incomplete (excluded)"
                    details["action_taken"] = "Scan Incomplete — Not Verified Clean"
                    details["excluded_only_clean"] = True
                    details["suppress_toast"] = True
                    details["summary"] = (
                        f"USB storage ({volume_path}) had 0 inspected files and {excluded_cnt} excluded "
                        "directory/directories; coverage is incomplete and it is NOT reported as clean."
                    )
                else:
                    details["risk"] = f"Scan Incomplete ({aggregate})"
                    details["action_taken"] = "Scan Incomplete — Not Verified Clean"
                    details["summary"] = (
                        f"USB storage ({volume_path}) could not be fully inspected ({aggregate}; "
                        f"{details.get('partially_scanned_count', 0)} partial, {details.get('unable_to_scan_count', 0)} unreadable"
                        f"{', cancelled' if details.get('cancelled') else ''}). It is NOT reported as clean."
                    )
            elif aggregate == ScanClassification.EXCLUDED.value and not result.flagged and not result.errors and max_score < 20:
                excluded_cnt = int(details.get("excluded_count") or 0)
                details["risk"] = f"Partial Coverage ({excluded_cnt} excluded)"
                details["action_taken"] = "Partial Coverage — Excluded Directories Not Inspected"
                details["excluded_only_clean"] = True
                details["suppress_toast"] = True
                details["summary"] = (
                    f"USB storage ({volume_path}) scanned {len(result.files)} file(s) with 0 threats found, "
                    f"but {excluded_cnt} OS metadata folder(s) were excluded by policy; coverage is not complete."
                )
            else:
                details["risk"] = f"Suspicious Files (Risk {max_score}/100)"
                details["action_taken"] = f"Flagged for Inspection (Risk {max_score}/100)"
                details["summary"] = (
                    f"Suspicious file indicators on USB ({volume_path}) — Risk Score {max_score}/100 "
                    f"across {len(result.flagged)} flagged / {new_note}"
                    f"{' (scan incomplete)' if incomplete else ''}."
                )
        else:
            severity = EventSeverity.INFO
            details["verdict"] = "SAFE"
            details["risk"] = f"Low Risk ({max_score}/100)"
            details["action_taken"] = "Verified Clean"
            details["summary"] = (
                f"USB storage ({volume_path}) scanned ({new_note}). "
                f"SAFE: 0 threats detected (Risk Score {max_score}/100)."
            )

        if has_threats and can_enforce_port_block:
            details["suppress_toast"] = True

        completed_event = DeviceEvent(
            device_id=device_id,
            source="storage-scanner",
            severity=severity,
            event_type="scan.completed",
            details=details,
        )
        if self.scan_store is not None:
            try:
                self.scan_store.save_scan_results(
                    scan_id=effective_scan_id,
                    event_id=str(completed_event.id),
                    device_id=device_id,
                    volume_path=volume_path,
                    details=details,
                )
            except sqlite3.Error as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                logger.exception(
                    "Failed to persist scan results for scan %s (%s) to EventStore",
                    effective_scan_id,
                    volume_path,
                )
                details["scan_persistence_error"] = err_msg
                completed_event.details["scan_persistence_error"] = err_msg

        self._publish_terminal_event(completed_event)

        if has_threats and can_enforce_port_block and self.policy_engine is not None:
            reason = (
                f"Storage volume {volume_path} flagged with Risk Score {max_score}/100 "
                f"(containment recommended for {', '.join(containment_recommended[:20]) if containment_recommended else 'detected threats'})"
            )
            block_decision, block_event = self.policy_engine.block_threat(
                device_id=device_id,
                reason=reason,
                threat_type="storage_malware",
                details={
                    "scan_id": effective_scan_id,
                    "rule_set_version": sig_engine.rule_set_version,
                    "volume_path": volume_path,
                    "deleted_threats": [],
                    "quarantined_threats": [],
                    "containment_recommended": containment_recommended,
                    "flagged": details["flagged"],
                    "max_risk_score": max_score,
                    "classification": aggregate,
                    "verdict": "DANGER",
                    "action_taken": details["action_taken"],
                    "summary": details["summary"],
                },
            )
            status = _block_status(block_decision, block_event)
            block_event.details["enforcement_status"] = status.value
            block_event.details["action_taken"] = action_taken_for_status(status, mode=block_event.details.get("mode") or None)
            block_event.details["summary"] = (
                f"{threat_label} on USB ({volume_path}) — Risk Score {max_score}/100. "
                f"{_BLOCK_SUMMARY_SUFFIX.get(status, 'Hardware port state: ' + status.value + '.')}"
            )
            block_event.details["verdict"] = "DANGER"
            self._publish_terminal_event(block_event)

        return details

    def _publish_terminal_event(self, event: DeviceEvent) -> None:
        for attempt in range(_TERMINAL_EVENT_ATTEMPTS):
            try:
                self.event_sink.add(event)
                return
            except httpx.HTTPError:
                if attempt == _TERMINAL_EVENT_ATTEMPTS - 1:
                    raise
                delay = _RETRY_BASE_DELAY_SECONDS * (2**attempt)
                logger.warning(
                    "Retrying %s event %s after API delivery failure in %.2f seconds",
                    event.event_type,
                    event.id,
                    delay,
                    exc_info=True,
                )
                time.sleep(delay)

    @staticmethod
    def _log_unhandled_failure(
        future: Future[Any],
        device_id: str,
        volume_path: str,
    ) -> None:
        if future.cancelled():
            return
        error = future.exception()
        if error is not None:
            logger.error(
                "Storage scan worker failed for device %s at %s",
                device_id,
                volume_path,
                exc_info=(type(error), error, error.__traceback__),
            )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._snapshot_executor.shutdown(wait=True)
            self._executor.shutdown(wait=True)

    def shutdown_now(self, reason: str = "service shutting down") -> None:
        """Cancel queued/running scans cooperatively, then close."""
        self.cancel_scans(reason=reason)
        self.close()

    def __enter__(self) -> StorageScanService:
        if self._closed:
            raise RuntimeError("StorageScanService is closed")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()
