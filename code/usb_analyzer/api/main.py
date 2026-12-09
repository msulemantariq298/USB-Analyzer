"""FastAPI security, telemetry, quarantine, policy, and reporting API for USB Analyzer."""

from __future__ import annotations

import asyncio
import csv
import importlib.util
import inspect
import io
import json
import logging
import os
import sqlite3
import sys
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, cast
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from usb_analyzer.api.schemas import (
    DatabaseBackupItem,
    DatabaseBackupRequest,
    DatabaseBackupResponse,
    DatabaseRestoreRequest,
    DatabaseRestoreResponse,
    DeviceAllowRequest,
    DeviceBlockRequest,
    EventsIntegrityResponse,
    HealthResponse,
    LaunchTicketResponse,
    PolicyModeUpdateRequest,
    QuarantineCreateRequest,
    QuarantineRestoreRequest,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
    SessionBootstrapResponse,
    SessionCreateRequest,
    SessionStatusResponse,
    StorageResultsResponse,
    StorageScanRequest,
    SummaryDeviceItem,
    SummaryResponse,
)
from usb_analyzer.api.security import (
    CSRF_HEADER_NAME,
    DEFAULT_CONTENT_SECURITY_POLICY,
    SESSION_COOKIE_NAME,
    WS_CLOSE_AUTH_FAILED,
    WS_CLOSE_POLICY_VIOLATION,
    HostValidationMiddleware,
    LaunchTicketStore,
    SessionClaims,
    SessionRevocationStore,
    SlidingWindowRateLimiter,
    api_token_fingerprint,
    attach_security_headers,
    authenticate_http_request,
    authenticate_websocket_connection,
    build_content_security_policy,
    close_websocket_at_session_expiry,
    compute_inline_script_hashes,
    decode_session_cookie,
    is_allowed_origin,
    issue_session,
    load_api_token,
    renew_session,
    request_has_valid_api_token,
    set_session_cookie,
    validate_request_origin_and_fetch_metadata,
    validate_websocket_origin,
    verify_session_cookie_and_csrf,
)
from usb_analyzer.core.capabilities import SystemCapabilities, collect_system_capabilities
from usb_analyzer.core.config import Settings, clear_settings_cache, get_settings
from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.logging_config import close_managed_handlers, configure_logging
from usb_analyzer.core.migrations import sqlite_connection
from usb_analyzer.core.process_lifecycle import assess_monitor
from usb_analyzer.core.windows_notifier import (
    clear_notification_handlers,
    register_notification_handler,
    send_desktop_notification,
    unregister_notification_handler,
)
from usb_analyzer.device_monitor.monitor import UsbDevice, _event_for
from usb_analyzer.policy.enforcement import (
    canonicalize_usb_parent_id,
    extract_linux_usb_port,
    get_platform_blocker,
    is_canonical_usb_parent,
    is_enforceable_usb_device_id,
)
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry
from usb_analyzer.policy.store import WhitelistStore
from usb_analyzer.reports.common import (
    build_device_identity_lookup,
    classify_event_verdict,
    csv_safe_cell,
    extract_device_name,
    extract_usb_ids,
    format_scan_file_csv_row,
    summarize_telemetry,
)
from usb_analyzer.reports.incident_pdf import generate_incident_pdf
from usb_analyzer.storage_scanner.quarantine import (
    QuarantineIntegrityError,
    QuarantineVault,
    _has_reparse_point_component,
    _is_disallowed_reparse_point,
    _resolve_mount_safe,
)
from usb_analyzer.storage_scanner.service import StorageScanService
from usb_analyzer.storage_scanner.signatures import DEFAULT_RULES_DIR, SignatureEngine

logger = logging.getLogger(__name__)


class ConnectionManager:
    """Manages active authenticated WebSocket telemetry streaming clients.

    ``broadcast`` sends to all clients concurrently with a per-send timeout, so one slow or
    stalled client can never block delivery to the others; clients that time out or error are
    dropped and closed in the background.
    """

    SEND_TIMEOUT_SECONDS = 2.0
    MAX_CONNECTIONS = 32

    def __init__(self, *, send_timeout_seconds: float | None = None, max_connections: int | None = None) -> None:
        self.active_connections: list[WebSocket] = []
        self._connection_sessions: dict[WebSocket, str] = {}
        self._connection_token_fps: dict[WebSocket, str] = {}
        self.send_timeout_seconds = (
            float(send_timeout_seconds) if send_timeout_seconds is not None else self.SEND_TIMEOUT_SECONDS
        )
        self.max_connections = int(max_connections) if max_connections is not None else self.MAX_CONNECTIONS
        self._background_closers: set[asyncio.Task[None]] = set()

    def register(
        self,
        websocket: WebSocket,
        *,
        session_id: str | None = None,
        token_fingerprint: str | None = None,
    ) -> None:
        if websocket not in self.active_connections:
            self.active_connections.append(websocket)
        if session_id:
            self._connection_sessions[websocket] = session_id
        if token_fingerprint:
            self._connection_token_fps[websocket] = token_fingerprint

    async def connect(
        self,
        websocket: WebSocket,
        *,
        session_id: str | None = None,
        token_fingerprint: str | None = None,
    ) -> None:
        await websocket.accept()
        self.register(websocket, session_id=session_id, token_fingerprint=token_fingerprint)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        self._connection_sessions.pop(websocket, None)
        self._connection_token_fps.pop(websocket, None)

    def clear(self) -> None:
        self.active_connections.clear()
        self._connection_sessions.clear()
        self._connection_token_fps.clear()

    async def close_session(
        self,
        session_id: str,
        *,
        code: int = WS_CLOSE_AUTH_FAILED,
        reason: str = "Session logged out",
    ) -> int:
        """Disconnect and close all active WebSockets bound to ``session_id``."""
        if not session_id:
            return 0
        targets = [ws for ws, sid in self._connection_sessions.items() if sid == session_id]
        for ws in targets:
            self.disconnect(ws)
            with suppress(Exception):
                await asyncio.wait_for(ws.close(code=code, reason=reason), timeout=1.0)
        return len(targets)

    async def close_mismatched_tokens(
        self,
        current_fingerprint: str,
        *,
        code: int = WS_CLOSE_AUTH_FAILED,
        reason: str = "API token rotated",
    ) -> int:
        """Disconnect and close any active WebSocket bound to an older API token."""
        if not current_fingerprint:
            return 0
        targets = [
            ws
            for ws, fp in list(self._connection_token_fps.items())
            if fp and fp != current_fingerprint
        ]
        for ws in targets:
            self.disconnect(ws)
            with suppress(Exception):
                await asyncio.wait_for(ws.close(code=code, reason=reason), timeout=1.0)
        return len(targets)

    async def _send_one(self, connection: WebSocket, message: dict[str, Any]) -> None:
        await asyncio.wait_for(connection.send_json(message), timeout=self.send_timeout_seconds)

    async def _close_dropped(self, connection: WebSocket) -> None:
        with suppress(Exception):
            await asyncio.wait_for(connection.close(code=1011, reason="Client too slow"), timeout=1.0)

    async def broadcast(self, message: dict[str, Any]) -> None:
        targets = list(self.active_connections)
        if not targets:
            return
        results = await asyncio.gather(
            *(self._send_one(connection, message) for connection in targets),
            return_exceptions=True,
        )
        for connection, result in zip(targets, results, strict=True):
            if isinstance(result, BaseException):
                self.disconnect(connection)
                if isinstance(result, TimeoutError):
                    closer = asyncio.ensure_future(self._close_dropped(connection))
                    self._background_closers.add(closer)
                    closer.add_done_callback(self._background_closers.discard)


class _ApiScanEventSink:
    """Persist scan events emitted inside API handlers and retain recent events for WS broadcast."""

    def __init__(self, runtime: ApiRuntime) -> None:
        self._runtime = runtime
        self._lock = threading.Lock()
        self.pending_broadcasts: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        store = _active_event_store(self._runtime)
        added = store.add(event)
        if added.event_type == "scan.completed":
            _persist_scan_if_completed(store, added)
        with self._lock:
            self.pending_broadcasts.append(added)
        return added

    def clear_pending(self) -> None:
        with self._lock:
            self.pending_broadcasts.clear()

    def drain_pending(self) -> list[DeviceEvent]:
        with self._lock:
            drained = list(self.pending_broadcasts)
            self.pending_broadcasts.clear()
            return drained


class ApiRuntime:
    """Encapsulated runtime services bound to a FastAPI app instance."""

    def __init__(self, settings: Settings, *, is_default_runtime: bool = False) -> None:
        self.settings = settings
        self.is_default_runtime = is_default_runtime
        self.event_store = EventStore(settings.database_path)
        self.whitelist_store = WhitelistStore(settings.database_path)
        self.current_policy_mode = self.whitelist_store.get_policy_mode() or PolicyMode(settings.policy_mode)
        self.policy_engine = PolicyEngine(
            store=self.whitelist_store,
            blocker=get_platform_blocker(dry_run=bool(settings.enforcement_dry_run)),
            mode=self.current_policy_mode,
            protect_initial_console_hid=settings.console_hid_self_protect,
        )
        self.quarantine_vault = QuarantineVault(settings.quarantine_dir, settings.database_path)
        self.signature_engine = SignatureEngine()
        self.scan_sink = _ApiScanEventSink(self)
        self.scan_mutex = threading.Lock()
        self.storage_scan_service = StorageScanService(
            event_sink=self.scan_sink,
            policy_engine=self.policy_engine,
            max_workers=2,
        )
        self.ws_manager = ConnectionManager()
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60.0)
        self.event_ingest_rate_limiter = SlidingWindowRateLimiter(max_requests=600, window_seconds=60.0)
        # Separate budget for /auth/* so auth traffic cannot starve (or be starved by) other buckets.
        self.auth_rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60.0)
        self.auth_failure_rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60.0)
        self.launch_tickets = LaunchTicketStore()
        self.session_revocations = SessionRevocationStore(db_path=settings.data_dir / ".session_revocations.db")
        self.inventory_service: Any = None
        # Last failed Windows inventory enumeration (InventoryResult.to_dict()), kept so
        # /capabilities can report it instead of the failure reading as "no devices".
        self.last_inventory_error: dict[str, Any] | None = None
        self.main_event_loop: asyncio.AbstractEventLoop | None = None
        self._av_probe_lock = threading.Lock()
        self._cached_av_probe: tuple[float, dict[str, Any]] | None = None
        if os.name == "nt" and importlib.util.find_spec("wmi") is not None:
            import wmi  # noqa: F401 - bind wmi module-level COM wrappers on creator/main thread
        load_api_token(settings)

    def get_cached_av_probe(self, ttl_seconds: float = 15.0) -> dict[str, Any]:
        from usb_analyzer.storage_scanner.analyzer import probe_antivirus_capabilities

        now = time.monotonic()
        with self._av_probe_lock:
            if self._cached_av_probe is not None and (now - self._cached_av_probe[0]) < ttl_seconds:
                return dict(self._cached_av_probe[1])
        probe = probe_antivirus_capabilities()
        with self._av_probe_lock:
            self._cached_av_probe = (time.monotonic(), dict(probe))
        return probe

    async def broadcast_telemetry(self, msg_type: str = "telemetry_update", payload: Any = None) -> None:
        if self.settings.auth_enabled and self.ws_manager._connection_token_fps:
            current_fp = await asyncio.to_thread(api_token_fingerprint, self.settings)
            await self.ws_manager.close_mismatched_tokens(current_fp)
        await self.ws_manager.broadcast(
            {
                "type": msg_type,
                "payload": payload,
                "timestamp": time.time(),
            }
        )

    def dispatch_in_app_notification(self, payload: dict[str, Any]) -> None:
        """Forward backend notifications to connected dashboard tabs via WebSocket."""
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast_telemetry("notification", payload))
        except RuntimeError:
            if self.main_event_loop is not None and self.main_event_loop.is_running():
                asyncio.run_coroutine_threadsafe(
                    self.broadcast_telemetry("notification", payload),
                    self.main_event_loop,
                )

    def close(self) -> None:
        unregister_notification_handler(self.dispatch_in_app_notification)
        self.storage_scan_service.close()
        if self.inventory_service is not None:
            with suppress(OSError, RuntimeError):
                self.inventory_service.close()
            self.inventory_service = None
        self.ws_manager.clear()


def _persist_scan_if_completed(store: EventStore, event: DeviceEvent) -> None:
    if event.event_type != "scan.completed":
        return
    details = event.details or {}
    scan_id = str(details.get("scan_id") or event.id)
    volume_path = str(details.get("volume_path") or details.get("mount_point") or details.get("root") or "")
    store.save_scan_results(
        scan_id=scan_id,
        event_id=str(event.id),
        device_id=event.device_id,
        volume_path=volume_path,
        details=details,
    )


def _active_event_store(runtime: ApiRuntime) -> EventStore:
    if runtime.is_default_runtime:
        return event_store
    return runtime.event_store


def _active_whitelist_store(runtime: ApiRuntime) -> WhitelistStore:
    if runtime.is_default_runtime:
        return whitelist_store
    return runtime.whitelist_store


def _active_policy_engine(runtime: ApiRuntime) -> PolicyEngine:
    if runtime.is_default_runtime:
        return policy_engine
    return runtime.policy_engine


def _active_quarantine_vault(runtime: ApiRuntime) -> QuarantineVault:
    if runtime.is_default_runtime:
        return quarantine_vault
    return runtime.quarantine_vault


def _active_storage_scan_service(runtime: ApiRuntime) -> StorageScanService:
    if runtime.is_default_runtime:
        return storage_scan_service
    return runtime.storage_scan_service


def _sync_policy_mode(runtime: ApiRuntime) -> PolicyMode:
    global current_policy_mode
    wl_store = _active_whitelist_store(runtime)
    eng = _active_policy_engine(runtime)
    persisted = wl_store.get_policy_mode()
    if persisted is not None:
        runtime.current_policy_mode = persisted
        eng.mode = persisted
        if runtime.is_default_runtime:
            current_policy_mode = persisted
    # Pick up blocked-device / console-enrollment changes written by the monitor process.
    eng.refresh_shared_state()
    return runtime.current_policy_mode


def get_connected_usb_devices(runtime: ApiRuntime | None = None) -> dict[str, UsbDevice]:
    """Return live physically connected USB devices via COM-safe STA (Windows) or udev/sysfs (Linux)."""
    if os.name == "nt":
        try:
            from usb_analyzer.device_monitor.windows import (
                InventoryEnumerationError,
                WindowsDeviceInventoryService,
            )

            try:
                if runtime is not None and runtime.inventory_service is not None:
                    devices = runtime.inventory_service.list_devices()
                else:
                    with WindowsDeviceInventoryService(persistent=False) as svc:
                        devices = svc.list_devices()
            except InventoryEnumerationError as exc:
                # A failed enumeration is not "no devices": keep the status so /capabilities
                # reports it, and return an empty mapping only for this best-effort caller.
                logger.warning("Windows USB inventory enumeration failed: %s", exc)
                if runtime is not None:
                    runtime.last_inventory_error = exc.result.to_dict()
                return {}
            if runtime is not None:
                runtime.last_inventory_error = None
            return devices
        except (OSError, RuntimeError, ValueError, ImportError) as exc:
            logger.warning("Could not list connected Windows USB devices: %s", exc)
            return {}

    if sys.platform.startswith("linux"):
        try:
            from usb_analyzer.device_monitor.linux import LinuxUdevProvider

            return LinuxUdevProvider().list_devices()
        except (OSError, RuntimeError, ValueError, ImportError) as exc:
            logger.warning("Could not list connected Linux USB devices: %s", exc)
            return {}

    return {}


def _is_system_drive_root(path: Path, system_drive: str) -> bool:
    """Return True only for the Windows system drive root (e.g. ``C:\\``), not nested folders."""
    if os.name != "nt" or path.drive.casefold() != system_drive:
        return False
    return len(path.parts) <= 1


def get_mounted_usb_volumes(runtime: ApiRuntime | None = None) -> list[tuple[str, Path]]:
    """Independently discover mounted removable USB storage volume paths from OS hardware inventory."""
    active_rt = runtime if runtime is not None else _built_default_runtime()
    devs = get_connected_usb_devices(active_rt)
    mounted: list[tuple[str, Path]] = []
    seen_paths: set[Path] = set()
    system_drive = os.environ.get("SYSTEMDRIVE", "C:").rstrip("\\/").casefold()

    for dev in devs.values():
        canonical_id = canonicalize_usb_parent_id(dev.device_id, inventory=devs) or dev.device_id
        for raw_vol in dev.volume_paths:
            vol_path = Path(raw_vol)
            if _is_system_drive_root(vol_path, system_drive):
                continue
            try:
                if not vol_path.exists() or _is_disallowed_reparse_point(vol_path, allow_removable_mount_points=True) or not vol_path.is_dir():
                    continue
                resolved = _resolve_mount_safe(vol_path)
            except OSError:
                continue
            if _is_system_drive_root(resolved, system_drive):
                continue
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                mounted.append((canonical_id, resolved))

    return mounted


async def _ensure_enforceable_device_id(
    req: Any,
    rt: ApiRuntime,
    *,
    engine: PolicyEngine | None = None,
) -> bool:
    """Make ``req.device_id`` an enforceable USB identity, canonicalizing child nodes first.

    A UASP storage device surfaces as ``SCSI\\DISK...`` and a composite function, ``USBSTOR\\``,
    or HID node under its own id; the handlers canonicalize child nodes to their physical USB
    parent through the live inventory (or persisted blocked-device records when disconnected),
    falling back to directly enforceable IDs (e.g. standalone ``USBSTOR\\``) when no parent exists.
    """
    raw = str(req.device_id).strip()
    if is_canonical_usb_parent(raw) or extract_linux_usb_port(raw) is not None:
        return True
    inventory = await asyncio.to_thread(get_connected_usb_devices, rt)
    canonical = canonicalize_usb_parent_id(raw, inventory=inventory)
    if canonical and is_enforceable_usb_device_id(canonical):
        logger.info("Canonicalized device id %r to physical USB parent %r", raw, canonical)
        req.device_id = canonical
        return True
    if engine is not None:
        linked = await asyncio.to_thread(engine._linked_blocked_ids, [raw])
        for cand in linked:
            if is_enforceable_usb_device_id(cand):
                logger.info("Resolved disconnected device id %r from blocked records to %r", raw, cand)
                req.device_id = cand
                return True
    return is_enforceable_usb_device_id(raw)


_WINDOWS_RESERVED_BACKUP_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)


def _resolve_mounted_volumes(rt: ApiRuntime) -> list[tuple[str, Path]]:
    """Resolve mounted removable volumes for the active runtime."""
    fn = get_mounted_usb_volumes
    params = inspect.signature(fn).parameters
    if any(
        p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
        for p in params.values()
    ):
        return _normalize_mounted_volumes(fn(rt))
    return _normalize_mounted_volumes(fn())


def _resolve_safe_backup_path(
    backups_dir: Path,
    raw_filename: str | None,
    *,
    require_explicit: bool = False,
) -> Path:
    """Validate and resolve a backup ``.db`` path strictly inside ``backups_dir``."""
    resolved_dir = backups_dir.resolve()
    if raw_filename is not None:
        if (
            not raw_filename
            or raw_filename != raw_filename.strip()
            or raw_filename.endswith((" ", "."))
            or any(ord(ch) < 32 for ch in raw_filename)
        ):
            raise HTTPException(status_code=400, detail="Invalid backup filename")
        candidate_name = raw_filename
        if (
            ":" in candidate_name
            or "/" in candidate_name
            or "\\" in candidate_name
            or ".." in candidate_name
            or candidate_name.startswith(".")
            or Path(candidate_name).name != candidate_name
        ):
            raise HTTPException(status_code=400, detail="Invalid backup filename")
        if not candidate_name.lower().endswith(".db"):
            raise HTTPException(status_code=400, detail="Backup filename must end with .db")
        base_part = candidate_name.split(".", 1)[0].strip().upper()
        if not base_part or base_part in _WINDOWS_RESERVED_BACKUP_NAMES:
            raise HTTPException(status_code=400, detail="Invalid backup filename")
    elif require_explicit:
        raise HTTPException(status_code=400, detail="Backup filename is required")
    else:
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        candidate_name = f"usb_analyzer_backup_{stamp}.db"

    dest = (resolved_dir / candidate_name).resolve()
    if dest.parent != resolved_dir:
        raise HTTPException(status_code=400, detail="Backup destination escapes backups directory")
    return dest


def _normalize_mounted_volumes(raw_items: list[tuple[str, Any]]) -> list[tuple[str, Path]]:
    normalized: list[tuple[str, Path]] = []
    for dev_id, raw_root in raw_items:
        root_path = Path(raw_root)
        try:
            if not root_path.exists() or _is_disallowed_reparse_point(root_path, allow_removable_mount_points=True) or not root_path.is_dir():
                continue
            normalized.append((str(dev_id), _resolve_mount_safe(root_path)))
        except OSError:
            continue
    return normalized


def _emit_post_scan_notifications(
    pending_events: list[DeviceEvent],
    *,
    settings: Settings | None = None,
) -> None:
    for ev in pending_events:
        ev_details = ev.details or {}
        if ev_details.get("suppress_toast"):
            continue
        if ev.event_type == "device.blocked":
            summary = str(ev_details.get("summary") or ev_details.get("reason") or "Malicious USB threat blocked")
            title = (
                "USB Analyzer — Threat Detected (Elevation Required)"
                if ev_details.get("blocked") is False
                else "USB Analyzer — Threat Neutralized"
            )
            send_desktop_notification(title, summary, severity="critical", device_id=ev.device_id, settings=settings)
        elif ev.event_type == "scan.completed":
            if ev.severity == EventSeverity.CRITICAL:
                send_desktop_notification(
                    "USB Analyzer — Malware Detected",
                    str(ev_details.get("summary") or "Malware signature detected on USB storage"),
                    severity="critical",
                    device_id=ev.device_id,
                    settings=settings,
                )
            elif ev.severity == EventSeverity.WARNING:
                is_clean_incomplete = (
                    bool(ev_details.get("excluded_only_clean"))
                    or (int(ev_details.get("flagged_count") or 0) == 0 and int(ev_details.get("max_risk_score") or 0) < 20)
                )
                if is_clean_incomplete:
                    send_desktop_notification(
                        "USB Analyzer — Scan Coverage Incomplete",
                        str(ev_details.get("summary") or "USB storage scan coverage was incomplete."),
                        severity="info",
                        device_id=ev.device_id,
                        settings=settings,
                    )
                else:
                    send_desktop_notification(
                        "USB Analyzer — Suspicious USB Files",
                        str(ev_details.get("summary") or "Suspicious files detected on USB storage"),
                        severity="warning",
                        device_id=ev.device_id,
                        settings=settings,
                    )


def _count_quarantined_records(vault: Any) -> int:
    """Return count of active quarantined records using SQL COUNT(*) when available."""
    count_fn = getattr(vault, "count_records", None)
    if callable(count_fn):
        return int(count_fn(status="quarantined"))
    db_path = getattr(vault, "database_path", None)
    if db_path is not None:
        with sqlite_connection(db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM quarantine_records WHERE status = ?",
                ("quarantined",),
            ).fetchone()
            return int(row[0]) if row is not None else 0
    return len(vault.list_records(status="quarantined", limit=10000))


def _client_key(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "local"


def _get_runtime_from_request(request: Request) -> ApiRuntime:
    return cast(ApiRuntime, request.app.state.runtime)


RuntimeDep = Annotated[ApiRuntime, Depends(_get_runtime_from_request)]


async def _require_auth(request: Request, runtime: RuntimeDep) -> str:
    try:
        actor = await asyncio.to_thread(
            authenticate_http_request,
            request,
            runtime.settings,
            revocation_store=runtime.session_revocations,
        )
    except HTTPException as exc:
        if exc.status_code == 401:
            runtime.auth_failure_rate_limiter.check("auth.failed", _client_key(request))
        raise
    if runtime.settings.auth_enabled and runtime.ws_manager._connection_token_fps:
        current_fp = await asyncio.to_thread(api_token_fingerprint, runtime.settings)
        await runtime.ws_manager.close_mismatched_tokens(current_fp)
    return actor


AuthDep = Annotated[str, Depends(_require_auth)]


async def _require_api_token_auth(request: Request, runtime: RuntimeDep) -> str:
    """Require daemon ``X-API-Token`` / Bearer auth (rejects browser cookie sessions)."""
    if not runtime.settings.auth_enabled:
        return "local-unauthenticated"
    if await asyncio.to_thread(request_has_valid_api_token, request, runtime.settings):
        if runtime.ws_manager._connection_token_fps:
            current_fp = await asyncio.to_thread(api_token_fingerprint, runtime.settings)
            await runtime.ws_manager.close_mismatched_tokens(current_fp)
        return "api-token"
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    csrf_val = request.headers.get(CSRF_HEADER_NAME)
    if await asyncio.to_thread(
        verify_session_cookie_and_csrf,
        cookie_val,
        csrf_val,
        runtime.settings,
        revocation_store=runtime.session_revocations,
    ):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: telemetry event ingestion requires daemon X-API-Token authorization.",
        )
    runtime.auth_failure_rate_limiter.check("auth.failed", _client_key(request))
    raise HTTPException(
        status_code=401,
        detail="Unauthorized: provide X-API-Token or Authorization Bearer token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


ApiTokenAuthDep = Annotated[str, Depends(_require_api_token_auth)]


def _rate_limit(bucket: str, *, api_token_only: bool = False) -> Any:
    if api_token_only:
        def _dep_token(request: Request, runtime: RuntimeDep, actor: ApiTokenAuthDep) -> None:
            runtime.event_ingest_rate_limiter.check(bucket, f"{_client_key(request)}:{actor}")

        return Depends(_dep_token)

    def _dep(request: Request, runtime: RuntimeDep, actor: AuthDep) -> None:
        runtime.rate_limiter.check(bucket, f"{_client_key(request)}:{actor}")

    return Depends(_dep)


_RL_EVENTS_CREATE = _rate_limit("events.create", api_token_only=True)


_RL_EVENTS_CLEAR = _rate_limit("events.clear")
_RL_DEVICES_BLOCK = _rate_limit("devices.block")
_RL_DEVICES_ALLOW = _rate_limit("devices.allow")
_RL_DEVICES_SCAN = _rate_limit("devices.scan")
_RL_STORAGE_SCAN = _rate_limit("storage.scan")
_RL_QUARANTINE_CREATE = _rate_limit("quarantine.create")
_RL_QUARANTINE_RESTORE = _rate_limit("quarantine.restore")
_RL_QUARANTINE_DELETE = _rate_limit("quarantine.delete")
_RL_DATABASE_BACKUP = _rate_limit("database.backup")
_RL_WHITELIST_ADD = _rate_limit("policy.whitelist.add")
_RL_WHITELIST_DELETE = _rate_limit("policy.whitelist.delete")
_RL_POLICY_MODE = _rate_limit("policy.mode")


def create_app(
    custom_settings: Settings | None = None,
    *,
    console_logging: bool = True,
    _is_default_runtime: bool = False,
) -> FastAPI:
    """Create and configure a FastAPI application instance with lifecycle & security controls.

    Usable as an ASGI factory: ``uvicorn --factory usb_analyzer.api.main:create_app``.
    ``console_logging`` controls whether the lifespan also logs to stderr (explicit argument;
    there is no implicit test-environment detection).
    """
    resolved_settings = custom_settings or get_settings()
    runtime = ApiRuntime(resolved_settings, is_default_runtime=_is_default_runtime)
    register_notification_handler(runtime.dispatch_in_app_notification)

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        rt: ApiRuntime = fastapi_app.state.runtime
        configure_logging(
            "usb-analyzer-api",
            log_dir=rt.settings.log_dir,
            level=rt.settings.log_level,
            console=bool(getattr(fastapi_app.state, "console_logging", True)),
        )
        load_api_token(rt.settings)

        if getattr(rt.storage_scan_service, "_closed", False):
            rt.storage_scan_service = StorageScanService(
                event_sink=rt.scan_sink,
                policy_engine=_active_policy_engine(rt),
                max_workers=2,
            )
            if rt.is_default_runtime:
                global storage_scan_service
                storage_scan_service = rt.storage_scan_service

        if os.name == "nt" and rt.inventory_service is None:
            try:
                from usb_analyzer.device_monitor.windows import WindowsDeviceInventoryService

                rt.inventory_service = WindowsDeviceInventoryService(persistent=True)
            except (OSError, RuntimeError, ImportError) as exc:
                logger.warning("Could not initialize persistent Windows WMI STA service: %s", exc)

        if rt.settings.max_event_retention_days > 0:
            try:
                pruned = await asyncio.to_thread(
                    _active_event_store(rt).purge_older_than,
                    rt.settings.max_event_retention_days,
                )
            except ValueError as exc:
                logger.error("Startup retention purge aborted: %s", exc)
            except (OSError, sqlite3.Error) as exc:
                logger.warning("Startup retention purge skipped: %s", exc)
            else:
                if pruned:
                    logger.info(
                        "Startup retention cleanup purged %d event(s) older than %d day(s).",
                        pruned,
                        rt.settings.max_event_retention_days,
                    )

        register_notification_handler(rt.dispatch_in_app_notification)
        try:
            yield
        finally:
            rt.storage_scan_service.close()
            if rt.inventory_service is not None:
                with suppress(OSError, RuntimeError):
                    rt.inventory_service.close()
                rt.inventory_service = None
            rt.ws_manager.clear()
            rt.session_revocations.clear()
            unregister_notification_handler(rt.dispatch_in_app_notification)
            if rt.is_default_runtime:
                clear_notification_handlers()
            close_managed_handlers()

    fastapi_app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        lifespan=lifespan,
    )
    fastapi_app.state.runtime = runtime
    fastapi_app.state.console_logging = console_logging

    dist_directory = Path(__file__).parent / "static" / "dist"
    assets_directory = dist_directory / "assets"
    dist_index_path = dist_directory / "index.html"
    csp_lock = threading.Lock()
    csp_cache: dict[str, Any] = {"key": None, "value": DEFAULT_CONTENT_SECURITY_POLICY}

    def _current_settings() -> Settings:
        # Read through the live runtime so reconfiguration (tests) is honored.
        return cast(ApiRuntime, fastapi_app.state.runtime).settings

    def _content_security_policy() -> str:
        """CSP allowing the built SPA's inline bootstrap script(s) by SHA-256 hash only."""
        try:
            st = dist_index_path.stat()
        except OSError:
            return DEFAULT_CONTENT_SECURITY_POLICY
        key = (st.st_mtime_ns, st.st_size)
        with csp_lock:
            if csp_cache["key"] == key:
                return str(csp_cache["value"])
        try:
            html = dist_index_path.read_text(encoding="utf-8")
        except OSError:
            return DEFAULT_CONTENT_SECURITY_POLICY
        computed = build_content_security_policy(compute_inline_script_hashes(html))
        with csp_lock:
            csp_cache["value"] = computed
            csp_cache["key"] = key
        return computed

    @fastapi_app.middleware("http")
    async def security_headers_and_origin_guard(request: Request, call_next: Any) -> Response:
        csp = await asyncio.to_thread(_content_security_policy)
        origin_error = validate_request_origin_and_fetch_metadata(request, settings=_current_settings())
        if origin_error is not None:
            denied = JSONResponse({"detail": origin_error}, status_code=403)
            return attach_security_headers(denied, content_security_policy=csp)

        response: Response = await call_next(request)
        return attach_security_headers(response, content_security_policy=csp)

    # Added last => outermost: exact Host validation (DNS rebinding) runs before anything else,
    # for HTTP (421) and WebSocket (close 1008) alike.
    fastapi_app.add_middleware(HostValidationMiddleware, settings_provider=_current_settings)

    if assets_directory.is_dir():
        fastapi_app.mount("/assets", StaticFiles(directory=assets_directory), name="assets")

    prefix = resolved_settings.api_prefix.rstrip("/")

    @fastapi_app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        dist_index = dist_directory / "index.html"
        if not dist_index.is_file():
            raise HTTPException(
                status_code=503,
                detail="Dashboard UI bundle not built. Run npm run build inside code/frontend.",
            )
        return FileResponse(dist_index)

    @fastapi_app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            'stroke="#1D422E" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'
        )
        return Response(content=svg, media_type="image/svg+xml")

    @fastapi_app.get(f"{prefix}/health", response_model=HealthResponse)
    def health(rt: RuntimeDep) -> HealthResponse:
        store = _active_event_store(rt)
        schema_version = store.get_schema_version()
        integrity_ok, integrity_msg = store.integrity_check()
        # Monitor liveness comes from the shared heartbeat (works with Scheduled Tasks/systemd,
        # which leave no PID file). "status" stays about the API/database; consumers must read
        # monitor_status before claiming the whole service is running.
        monitor = assess_monitor(rt.settings)
        return HealthResponse(
            status="ok" if integrity_ok else "degraded",
            app_version=rt.settings.app_version,
            schema_version=schema_version,
            database_ok=integrity_ok,
            integrity=integrity_msg,
            monitor_status=monitor.state,
            monitor_heartbeat_age_seconds=(
                round(monitor.heartbeat_age_seconds, 1) if monitor.heartbeat_age_seconds is not None else None
            ),
        )

    def _reject_cross_site(request: Request) -> None:
        if request.headers.get("sec-fetch-site", "").strip().lower() == "cross-site":
            raise HTTPException(status_code=403, detail="Cross-site session requests are forbidden")

    session_required_detail = (
        "Session required: open USB Analyzer from its launcher (or run `usb-analyzer open`)."
    )

    @fastapi_app.post(f"{prefix}/auth/launch-ticket", response_model=LaunchTicketResponse)
    def create_launch_ticket(request: Request, rt: RuntimeDep) -> LaunchTicketResponse:
        """Mint a single-use dashboard launch ticket. Requires the local API token (never a cookie)."""
        _reject_cross_site(request)
        cfg = rt.settings
        if cfg.auth_enabled and not request_has_valid_api_token(request, cfg):
            # Only failed credentials are counted, so a local process spamming bad tokens cannot lock
            # the legitimate token holder out of dashboard bootstrap (A10-05).
            rt.auth_rate_limiter.check("auth.launch_ticket", _client_key(request))
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: launch tickets require X-API-Token or Authorization Bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        ticket, expires_in = rt.launch_tickets.issue(
            ttl_seconds=int(cfg.launch_ticket_ttl_seconds),
            binding=api_token_fingerprint(cfg),
        )
        return LaunchTicketResponse(
            ticket=ticket,
            expires_in=expires_in,
            dashboard_url=f"http://127.0.0.1:{cfg.api_port}/#launch={ticket}",
        )

    @fastapi_app.post(f"{prefix}/auth/session", response_model=SessionBootstrapResponse)
    async def create_auth_session(
        request: Request,
        response: Response,
        rt: RuntimeDep,
        payload: SessionCreateRequest | None = None,
    ) -> SessionBootstrapResponse:
        """Issue (or renew) a browser session per contract C2.

        Accepted proofs, in order: a launch ticket (if one is presented it must be valid — no
        fallback), the API token, or a valid unexpired session cookie with an allowed ``Origin``
        (renewal: new session id, original issue time, bounded by the absolute lifetime).
        """
        _reject_cross_site(request)
        cfg = rt.settings

        issued = None
        old_claims: SessionClaims | None = None
        if not cfg.auth_enabled:
            issued = issue_session(cfg)
        elif payload is not None and payload.launch_ticket is not None:
            if not rt.launch_tickets.consume(payload.launch_ticket, binding=api_token_fingerprint(cfg)):
                rt.auth_rate_limiter.check("auth.session", _client_key(request))
                raise HTTPException(
                    status_code=401,
                    detail="Launch ticket is invalid, expired, or already used. " + session_required_detail,
                )
            issued = issue_session(cfg)
        elif request_has_valid_api_token(request, cfg):
            issued = issue_session(cfg)
        else:
            claims = decode_session_cookie(
                request.cookies.get(SESSION_COOKIE_NAME),
                cfg,
                revocation_store=rt.session_revocations,
            )
            origin = request.headers.get("origin")
            if claims is not None and origin is not None and is_allowed_origin(origin, settings=cfg):
                issued = renew_session(claims, cfg)
                if issued is not None:
                    old_claims = claims

        if issued is None:
            rt.auth_rate_limiter.check("auth.session", _client_key(request))
            raise HTTPException(status_code=401, detail=session_required_detail)

        if old_claims is not None:
            rt.session_revocations.revoke(old_claims.session_id, old_claims.expires_at)
            await rt.ws_manager.close_session(
                old_claims.session_id,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Session rotated",
            )

        set_session_cookie(response, issued)
        return SessionBootstrapResponse(
            csrf_token=issued.csrf_token,
            auth_enabled=cfg.auth_enabled,
            expires_at=issued.expires_at,
            absolute_expires_at=issued.absolute_expires_at,
        )

    @fastapi_app.get(f"{prefix}/auth/session", response_model=SessionStatusResponse)
    def get_auth_session_status(request: Request, rt: RuntimeDep) -> SessionStatusResponse:
        """Read-only session probe. Never mints or returns credentials (fix for NEW-01)."""
        _reject_cross_site(request)
        cfg = rt.settings
        if not cfg.auth_enabled:
            return SessionStatusResponse(authenticated=True, auth_enabled=False)
        claims = decode_session_cookie(
            request.cookies.get(SESSION_COOKIE_NAME),
            cfg,
            revocation_store=rt.session_revocations,
        )
        if claims is None:
            return SessionStatusResponse(authenticated=False, auth_enabled=True)
        return SessionStatusResponse(
            authenticated=True,
            auth_enabled=True,
            expires_at=claims.expires_at,
            absolute_expires_at=claims.absolute_expires_at,
        )

    @fastapi_app.post(f"{prefix}/auth/logout")
    async def logout_auth_session(
        request: Request,
        response: Response,
        _actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, str]:
        """Revoke the current cookie session (if present), clear cookie, and close its WebSockets."""
        _reject_cross_site(request)
        cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
        claims = (
            await asyncio.to_thread(
                decode_session_cookie,
                cookie_val,
                rt.settings,
                revocation_store=rt.session_revocations,
            )
            if cookie_val
            else None
        )
        if claims is not None:
            rt.session_revocations.revoke(claims.session_id, claims.expires_at)
            await rt.ws_manager.close_session(
                claims.session_id,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Session logged out",
            )
        response.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, samesite="strict")
        return {"status": "logged_out"}

    @fastapi_app.get(f"{prefix}/capabilities", response_model=SystemCapabilities)
    async def get_capabilities(_actor: AuthDep, rt: RuntimeDep) -> SystemCapabilities:
        def _collect() -> SystemCapabilities:
            mode = _sync_policy_mode(rt)
            store = _active_event_store(rt)
            inventory_status: dict[str, Any] | None = None
            inventory_service = rt.inventory_service
            last_result = getattr(inventory_service, "last_enumeration_result", None)
            if last_result is not None and hasattr(last_result, "to_dict"):
                inventory_status = last_result.to_dict()
            if rt.last_inventory_error is not None:
                inventory_status = rt.last_inventory_error
            return collect_system_capabilities(
                settings=rt.settings,
                event_store=store,
                policy_mode=mode.value,
                signature_engine=rt.signature_engine,
                websocket_client_count=len(rt.ws_manager.active_connections),
                av_probe=rt.get_cached_av_probe(),
                inventory_status=inventory_status,
            )

        return await asyncio.to_thread(_collect)

    @fastapi_app.get(f"{prefix}/summary", response_model=SummaryResponse)
    async def get_summary(_actor: AuthDep, rt: RuntimeDep) -> SummaryResponse:
        def _build_summary() -> SummaryResponse:
            store = _active_event_store(rt)
            vault = _active_quarantine_vault(rt)
            mode = _sync_policy_mode(rt)

            counts = store.get_summary_counts()
            total_count = int(counts["total_events"])
            svc = _active_storage_scan_service(rt)
            with svc._state_lock:
                active_scans = len(svc._active_scans)
            if total_count <= 10000:
                events = store.list(limit=10000)
                summary = summarize_telemetry(events)
                recent_truncated = False
                flagged_files = summary.flagged_files
                activity_labels = summary.activity_labels
                activity_counts = summary.activity_counts
                window_events = summary.window_events
                window_alerts = summary.window_alerts
            else:
                events = store.list_device_summary_events()
                summary = summarize_telemetry(events)
                recent_truncated = True
                flagged_files = int(counts.get("flagged_files", summary.flagged_files))
                window_start = datetime.now(UTC) - timedelta(hours=1)
                win_events = store.list_since(since=window_start, limit=10000)
                win_summary = summarize_telemetry(win_events)
                activity_labels = win_summary.activity_labels
                activity_counts = win_summary.activity_counts
                window_events = win_summary.window_events
                window_alerts = win_summary.window_alerts

            quarantined_count = _count_quarantined_records(vault)
            enforcement_status_by_device: dict[str, str] = {}
            for ev in events:
                if ev.device_id in enforcement_status_by_device:
                    continue
                enf_val = (ev.details or {}).get("enforcement_status")
                if isinstance(enf_val, str) and enf_val.strip():
                    enforcement_status_by_device[ev.device_id] = enf_val.strip()
            by_sev = counts["by_severity"]
            by_type = counts["by_event_type"]
            finished_scans = int(by_type.get("scan.completed", 0)) + int(by_type.get("scan.failed", 0))
            critical_alerts = int(by_sev.get("critical", 0))
            warning_alerts = int(by_sev.get("warning", 0))

            return SummaryResponse(
                total_events=total_count,
                connected_devices=summary.connected_devices,
                critical_alerts=critical_alerts,
                warning_alerts=warning_alerts,
                blocked_devices=summary.blocked_devices,
                warning_devices=summary.warning_devices,
                safe_devices=summary.safe_devices,
                storage_scans=finished_scans,
                active_scans=active_scans,
                flagged_files=flagged_files,
                quarantined_count=quarantined_count,
                health_score_pct=summary.health_score_pct,
                policy_mode=mode.value,
                devices=[
                    SummaryDeviceItem(
                        device_id=d.device_id,
                        name=d.name,
                        device_type=d.device_type,
                        vendor_id=d.vendor_id,
                        product_id=d.product_id,
                        serial_number=d.serial_number,
                        verdict=d.verdict,
                        severity=d.severity,
                        reason=d.reason,
                        action=d.action,
                        is_disconnected=d.is_disconnected,
                        latest_time=d.latest_time,
                        enforcement_status=(
                            getattr(d, "enforcement_status", None)
                            or enforcement_status_by_device.get(d.device_id)
                        ),
                    )
                    for d in summary.devices
                ],
                recent_events_truncated=recent_truncated,
                activity_labels=activity_labels,
                activity_counts=activity_counts,
                window_events=window_events,
                window_alerts=window_alerts,
            )

        return await asyncio.to_thread(_build_summary)

    @fastapi_app.websocket(f"{prefix}/ws/telemetry")
    async def websocket_telemetry_endpoint(websocket: WebSocket) -> None:
        rt: ApiRuntime = websocket.app.state.runtime
        # Host + Origin + Fetch Metadata policy failure => 1008 (contract C2), before accept().
        if not validate_websocket_origin(websocket, settings=rt.settings):
            await websocket.close(code=WS_CLOSE_POLICY_VIOLATION, reason="Origin or Host rejected")
            return
        if len(rt.ws_manager.active_connections) >= rt.ws_manager.max_connections:
            await websocket.close(code=1013, reason="Too many active WebSocket connections")
            return

        ws_client_key = websocket.client.host if websocket.client and websocket.client.host else "local"
        try:
            # Peek without charging unless auth fails, or reject if already rate-limited.
            with rt.auth_rate_limiter._lock:
                entries = rt.auth_rate_limiter._buckets.get(("auth.ws", ws_client_key))
                if entries and len(entries) >= rt.auth_rate_limiter.max_requests:
                    cutoff = time.monotonic() - rt.auth_rate_limiter.window_seconds
                    while entries and entries[0] <= cutoff:
                        entries.popleft()
                    if len(entries) >= rt.auth_rate_limiter.max_requests:
                        await websocket.close(code=4408, reason="Too many failed WebSocket auth attempts")
                        return
        except Exception:
            pass

        await websocket.accept()
        # Authentication failure => 4401 (closed inside authenticate_websocket_connection).
        principal = await authenticate_websocket_connection(
            websocket,
            rt.settings,
            revocation_store=rt.session_revocations,
        )
        if principal is None:
            with suppress(HTTPException):
                rt.auth_rate_limiter.check("auth.ws", ws_client_key)
            return

        expiry_watchdog: asyncio.Task[None] | None = None
        if principal.expires_at is not None:
            # Cookie sessions must not outlive their expiry on a long-lived socket.
            expiry_watchdog = asyncio.create_task(
                close_websocket_at_session_expiry(websocket, principal.expires_at)
            )

        token_fp = (
            await asyncio.to_thread(api_token_fingerprint, rt.settings)
            if rt.settings.auth_enabled
            else None
        )
        rt.main_event_loop = asyncio.get_running_loop()
        rt.ws_manager.register(
            websocket,
            session_id=principal.session_id,
            token_fingerprint=token_fp,
        )
        if principal.session_id and rt.session_revocations.is_revoked(principal.session_id):
            rt.ws_manager.disconnect(websocket)
            with suppress(Exception):
                await websocket.close(code=WS_CLOSE_AUTH_FAILED, reason="Session revoked")
            if expiry_watchdog is not None:
                expiry_watchdog.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await expiry_watchdog
            return
        try:
            await websocket.send_json(
                {
                    "type": "connected",
                    "message": "USB Analyzer Real-Time Telemetry Stream Connected",
                    "timestamp": time.time(),
                }
            )
            while True:
                data = await websocket.receive_text()
                if rt.settings.auth_enabled and token_fp is not None:
                    current_fp = await asyncio.to_thread(api_token_fingerprint, rt.settings)
                    if current_fp != token_fp:
                        with suppress(Exception):
                            await websocket.close(code=WS_CLOSE_AUTH_FAILED, reason="API token rotated")
                        break
                if data == "ping":
                    await websocket.send_text("pong")
        except (WebSocketDisconnect, RuntimeError, OSError, KeyError):
            pass
        finally:
            rt.ws_manager.disconnect(websocket)
            if expiry_watchdog is not None:
                expiry_watchdog.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await expiry_watchdog

    @fastapi_app.get(f"{prefix}/events", response_model=list[DeviceEvent])
    async def list_events(
        response: Response,
        _actor: AuthDep,
        rt: RuntimeDep,
        limit: Annotated[int, Query(ge=1, le=2000)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
        severity: Annotated[EventSeverity | None, Query()] = None,
        search: Annotated[str | None, Query()] = None,
        event_type: Annotated[str | None, Query()] = None,
    ) -> list[DeviceEvent]:
        def _query() -> tuple[int, list[DeviceEvent]]:
            store = _active_event_store(rt)
            total = store.count(severity=severity, search=search, event_type=event_type)
            rows = store.list_paginated(
                limit=limit,
                offset=offset,
                severity=severity,
                search=search,
                event_type=event_type,
            )
            return total, rows

        total, rows = await asyncio.to_thread(_query)
        response.headers["X-Total-Count"] = str(total)
        return rows

    @fastapi_app.get(f"{prefix}/events/integrity", response_model=EventsIntegrityResponse)
    async def verify_events_integrity(_actor: AuthDep, rt: RuntimeDep) -> EventsIntegrityResponse:
        store = _active_event_store(rt)
        chain = await asyncio.to_thread(store.verify_chain)
        return EventsIntegrityResponse(**chain)

    @fastapi_app.post(
        f"{prefix}/events",
        response_model=DeviceEvent,
        status_code=201,
        dependencies=[_RL_EVENTS_CREATE],
    )
    async def create_event(
        event: DeviceEvent,
        _actor: ApiTokenAuthDep,
        rt: RuntimeDep,
    ) -> DeviceEvent:
        def _persist() -> DeviceEvent:
            store = _active_event_store(rt)
            # Scan result rows (file_scans / file_analyses) are persisted only by the internal scan sink.
            # An API caller's scan.completed body is stored as an ordinary event but must never become
            # the recorded scan that authorises quarantine of a path (A10-02).
            return store.add(event)

        added = await asyncio.to_thread(_persist)
        await rt.broadcast_telemetry("event_added", added.model_dump(mode="json"))

        details = event.details or {}
        if details.get("suppress_toast"):
            return added

        if (
            event.event_type == "device.blocked"
            and details.get("reason") == "Unauthorized device: not found on the whitelist"
        ):
            return added

        if event.severity == EventSeverity.CRITICAL:
            summary = details.get("summary") or details.get("reason") or "Critical hardware threat intercepted"
            if event.event_type == "device.blocked" and details.get("blocked") is False:
                msg_body = (
                    summary
                    if "administrator" in str(summary).lower()
                    else f"Could not disable port automatically (run as Administrator). {summary}"
                )
                send_desktop_notification(
                    "USB Analyzer — Threat Detected (Elevation Required)",
                    str(msg_body),
                    severity="critical",
                    device_id=event.device_id,
                    settings=rt.settings,
                )
            else:
                send_desktop_notification(
                    "USB Analyzer — Threat Neutralized",
                    f"Action taken: Port disabled. {summary}",
                    severity="critical",
                    device_id=event.device_id,
                    settings=rt.settings,
                )
        elif event.severity == EventSeverity.WARNING:
            summary = details.get("summary") or details.get("reason") or "Unregistered device connected"
            send_desktop_notification(
                "USB Analyzer — Suspicious Device Alert",
                f"Problem: {summary}",
                severity="warning",
                device_id=event.device_id,
                settings=rt.settings,
            )
        return added

    @fastapi_app.delete(f"{prefix}/events", status_code=200, dependencies=[_RL_EVENTS_CLEAR])
    async def clear_all_events(
        actor: AuthDep,
        rt: RuntimeDep,
        confirm: Annotated[bool, Query()] = False,
    ) -> dict[str, int]:
        if not confirm:
            raise HTTPException(
                status_code=400,
                detail="Explicit confirmation required: pass ?confirm=true to clear event history.",
            )

        def _clear_sync() -> int:
            store = _active_event_store(rt)
            deleted_count = store.clear()
            store.log_audit_action(
                actor=actor,
                action="events.clear",
                target_type="events",
                status="ok",
                details={"deleted": deleted_count},
            )
            return deleted_count

        count = await asyncio.to_thread(_clear_sync)
        await rt.broadcast_telemetry("events_cleared", {"deleted": count})
        return {"deleted": count}

    @fastapi_app.post(f"{prefix}/devices/block", dependencies=[_RL_DEVICES_BLOCK])
    async def block_device_manually(
        req: DeviceBlockRequest,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, Any]:
        store = _active_event_store(rt)
        eng = _active_policy_engine(rt)
        original_device_id = req.device_id
        if not await _ensure_enforceable_device_id(req, rt, engine=eng):
            await asyncio.to_thread(
                store.log_audit_action,
                actor=actor,
                action="device.block",
                target_type="device",
                target_id=req.device_id,
                status="rejected",
                details={"reason": "Invalid or non-USB device_id"},
            )
            raise HTTPException(
                status_code=400,
                detail=f"Refused: invalid or non-USB device_id '{req.device_id}'",
            )

        def _block_sync() -> tuple[PolicyMode, Any]:
            synced_mode = _sync_policy_mode(rt)
            extra_alts = (
                [original_device_id]
                if original_device_id.strip().casefold() != req.device_id.strip().casefold()
                else []
            )
            target_id, alternates = eng._resolve_target_and_alternates(
                req.device_id,
                alternate_device_ids=extra_alts,
            )
            if (
                eng.is_protected_console_hid(target_id, alternate_device_ids=[original_device_id, *alternates])
                and not req.confirm_console_hid
            ):
                raise HTTPException(
                    status_code=409,
                    detail={
                        "error_code": "console_hid_confirmation_required",
                        "message": "Device is an enrolled console input device; pass confirm_console_hid=true to confirm blocking.",
                        "console_hid_protected": True,
                        "device_id": target_id,
                    },
                )
            # Explicit operator action: may block a protected console HID device once confirmed
            # (with a warning in the event), while audit-only mode still records detection only.
            blk_decision, block_event = eng.block_threat(
                device_id=req.device_id,
                reason=req.reason,
                threat_type="user_containment_action",
                details={"action": "blocked_by_user"},
                operator_action=True,
                alternate_device_ids=extra_alts,
            )
            # action_taken / blocked / enforcement_status come from the engine's
            # EnforcementResult (contract C1): never claims isolation the OS did not confirm.
            store.add(block_event)
            store.log_audit_action(
                actor=actor,
                action="device.block",
                target_type="device",
                target_id=req.device_id,
                status=str(blk_decision.enforcement_status or "detection_only"),
                details={
                    "reason": req.reason,
                    "blocked": blk_decision.blocked_successfully,
                    "enforcement_status": blk_decision.enforcement_status,
                    "enforcement_message": blk_decision.enforcement_message,
                    "mode": synced_mode.value,
                },
            )
            return synced_mode, blk_decision

        mode, decision = await asyncio.to_thread(_block_sync)
        enf_status = str(decision.enforcement_status or "detection_only")
        await rt.broadcast_telemetry(
            "device_blocked",
            {
                "device_id": req.device_id,
                "reason": req.reason,
                "blocked": decision.blocked_successfully,
                "enforcement_status": enf_status,
            },
        )

        console_warning = decision.details.get("warning") if decision.details.get("console_hid_protected") else None
        if enf_status == "detection_only":
            summary = f"Audit-only mode active: recorded containment decision for {req.device_id} without disabling port."
        elif enf_status == "blocked_active_port":
            send_desktop_notification(
                "USB Analyzer — Device Blocked",
                f"Action taken: Port disabled for {req.device_id}.",
                severity="critical",
                device_id=req.device_id,
                settings=rt.settings,
            )
            summary = f"Device {req.device_id} has been disabled and isolated at the hardware port."
        elif enf_status == "block_requires_elevation":
            send_desktop_notification(
                "USB Analyzer — Block Failed (Admin Required)",
                f"Could not disable {req.device_id}: Administrator privileges required.",
                severity="warning",
                device_id=req.device_id,
                settings=rt.settings,
            )
            summary = f"Device {req.device_id} could not be isolated at the port: Administrator privileges required."
        elif enf_status == "block_requires_reboot":
            summary = f"Block accepted for {req.device_id}; it takes effect after a restart (port not yet disabled)."
        elif enf_status == "unverified":
            summary = (
                f"Block requested for {req.device_id}, but the port state could not be confirmed "
                "(dry-run or unverifiable); the device may still be active."
            )
        elif enf_status == "unavailable":
            summary = f"No enforcement backend can disable {req.device_id} on this system; the device remains active."
        else:
            send_desktop_notification(
                "USB Analyzer — Block Failed",
                f"Could not disable {req.device_id}: {decision.enforcement_message}",
                severity="warning",
                device_id=req.device_id,
                settings=rt.settings,
            )
            summary = f"Device {req.device_id} could not be isolated at the port: {decision.enforcement_message}"
        if console_warning:
            summary += f" WARNING: this is a protected console input device. {console_warning}"

        result_payload: dict[str, Any] = {
            "status": "audit_only" if mode == PolicyMode.AUDIT_ONLY else "blocked",
            "device_id": req.device_id,
            "blocked": decision.blocked_successfully,
            "enforcement_status": enf_status,
            "enforcement_message": decision.enforcement_message,
            "console_hid_protected": bool(decision.details.get("console_hid_protected")),
            "summary": summary,
        }
        if console_warning:
            result_payload["warning"] = console_warning
        return result_payload

    @fastapi_app.post(f"{prefix}/devices/allow", dependencies=[_RL_DEVICES_ALLOW])
    async def allow_device_manually(
        req: DeviceAllowRequest,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, Any]:
        store = _active_event_store(rt)
        wl_store = _active_whitelist_store(rt)
        eng = _active_policy_engine(rt)
        if not await _ensure_enforceable_device_id(req, rt, engine=eng):
            await asyncio.to_thread(
                store.log_audit_action,
                actor=actor,
                action="device.allow",
                target_type="device",
                target_id=req.device_id,
                status="rejected",
                details={"reason": "Invalid or non-USB device_id"},
            )
            raise HTTPException(
                status_code=400,
                detail=f"Refused: invalid or non-USB device_id '{req.device_id}'",
            )

        def _allow_sync() -> Any:
            was_blocked = eng.is_device_blocked(req.device_id)
            wl_store.allow_device_session(req.device_id)
            # Recovery path: always attempt OS re-enable (works for previously blocked and
            # protected console devices) and record the truthful EnforcementStatus.
            result = eng.unblock_device_result(req.device_id, reason=req.reason)
            if (
                not was_blocked
                and result.status == EnforcementStatus.UNBLOCK_FAILED
                and ("disconnected" in result.message.lower() or "missing" in result.message.lower())
            ):
                result = EnforcementResult(
                    status=EnforcementStatus.DETECTION_ONLY,
                    message=(
                        f"Device {req.device_id} is currently disconnected and had no active block in USB Analyzer."
                    ),
                    device_id=req.device_id,
                )
            enabled = result.status.value == "unblocked_active_port"
            policy_allowed = enabled or result.status == EnforcementStatus.DETECTION_ONLY
            allow_event = DeviceEvent(
                device_id=req.device_id,
                source="user-decision",
                severity=EventSeverity.INFO if policy_allowed else EventSeverity.WARNING,
                event_type="device.allowed",
                details={
                    "action": "allowed_by_user",
                    "decision": "let_run",
                    "reason": req.reason,
                    "verdict": "SAFE",
                    "risk": "None (Authorized by User)",
                    "action_taken": (
                        "Allowed & Active"
                        if enabled
                        else (
                            "Allowed in Policy"
                            if result.status == EnforcementStatus.DETECTION_ONLY
                            else "Allowed in Policy (Port Re-enable Not Confirmed)"
                        )
                    ),
                    "port_enabled": enabled,
                    "blocked": False if policy_allowed else eng.is_device_blocked(req.device_id),
                    "enforcement_status": result.status.value,
                    "enforcement_message": result.message,
                    "console_hid_protected": eng.is_protected_console_hid(req.device_id),
                    "summary": f"Device {req.device_id} was permitted to run by user.",
                },
            )
            store.add(allow_event)
            store.log_audit_action(
                actor=actor,
                action="device.allow",
                target_type="device",
                target_id=req.device_id,
                status=result.status.value,
                details={"reason": req.reason, "port_enabled": enabled, "enforcement_message": result.message},
            )
            return result

        result = await asyncio.to_thread(_allow_sync)
        port_enabled = result.status.value == "unblocked_active_port"
        await rt.broadcast_telemetry(
            "device_allowed",
            {"device_id": req.device_id, "reason": req.reason, "enforcement_status": result.status.value},
        )
        summary = f"Device {req.device_id} was permitted to run by user."
        if not port_enabled:
            if result.status == EnforcementStatus.DETECTION_ONLY:
                summary += f" {result.message}"
            else:
                summary += f" Port re-enable not confirmed ({result.status.value}): {result.message}"
        return {
            "status": "allowed",
            "device_id": req.device_id,
            "port_enabled": port_enabled,
            "enforcement_status": result.status.value,
            "enforcement_message": result.message,
            "summary": summary,
        }

    @fastapi_app.get(f"{prefix}/devices/connected")
    async def list_connected_devices(_actor: AuthDep, rt: RuntimeDep) -> list[dict[str, Any]]:
        """Return live inventory of physically connected USB devices."""
        devs = await asyncio.to_thread(get_connected_usb_devices, rt)
        return [_event_for(d, connected=True).model_dump(mode="json") for d in devs.values()]

    @fastapi_app.post(f"{prefix}/devices/scan", dependencies=[_RL_DEVICES_SCAN])
    async def scan_and_sync_connected_devices(
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, Any]:
        """Scan and synchronize currently connected physical USB devices into event history."""
        if os.name != "nt" and not sys.platform.startswith("linux"):
            return {"status": "unsupported", "detail": "Hardware device scan only supported on Windows and Linux hosts"}

        def _sync_inventory() -> tuple[dict[str, UsbDevice], int]:
            store = _active_event_store(rt)
            devs = get_connected_usb_devices(rt)
            existing_events = store.list(limit=500)
            existing_ids = {e.device_id for e in existing_events if e.event_type == "device.connected"}
            added = 0
            for d in devs.values():
                if d.device_id not in existing_ids:
                    ev = _event_for(d, connected=True)
                    store.add(ev)
                    added += 1

            store.log_audit_action(
                actor=actor,
                action="devices.scan",
                target_type="device_inventory",
                status="ok",
                details={"connected_count": len(devs), "added_count": added},
            )
            return devs, added

        devs, added = await asyncio.to_thread(_sync_inventory)
        return {
            "status": "ok",
            "connected_count": len(devs),
            "added_count": added,
            "devices": [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "device_type": d.device_type,
                    "serial_number": d.serial_number,
                    "volume_paths": list(d.volume_paths),
                }
                for d in devs.values()
            ],
        }

    @fastapi_app.get(f"{prefix}/scanner/rules")
    def list_scanner_rules(_actor: AuthDep, rt: RuntimeDep) -> dict[str, Any]:
        """Return active YARA-X rules (C4 metadata), hash IOC count and the effective scan limits."""
        from usb_analyzer.storage_scanner.analyzer import ScanLimits

        engine = rt.signature_engine
        rules = engine.get_rule_inventory()
        return {
            "engine_mode": "yara-x + heuristics" if engine.yara_x_active else "heuristics",
            "yara_x_active": engine.yara_x_active,
            "rule_set_version": engine.rule_set_version,
            "rules_dir": str(DEFAULT_RULES_DIR),
            "hash_ioc_count": len(engine.known_hashes),
            "rule_count": len(rules),
            "namespaces": sorted({str(r.get("namespace") or "builtin") for r in rules}),
            "rules": rules,
            "limits": ScanLimits.from_settings(rt.settings).to_public_dict(),
        }

    @fastapi_app.post(f"{prefix}/storage/scan", dependencies=[_RL_STORAGE_SCAN])
    async def scan_usb_storage_volumes(
        actor: AuthDep,
        rt: RuntimeDep,
        req: StorageScanRequest | None = None,
    ) -> dict[str, Any]:
        """Scan verified mounted removable USB storage volumes with YARA-X, entropy & hashing."""
        store = _active_event_store(rt)
        svc = _active_storage_scan_service(rt)
        def _resolve_and_scan() -> tuple[list[dict[str, Any]], list[DeviceEvent], str | None]:
            resolved_mounted = _resolve_mounted_volumes(rt)
            inventory_cache: dict[str, Any] | None = None

            def _canon(raw_id: str) -> str:
                nonlocal inventory_cache
                if is_canonical_usb_parent(raw_id) or extract_linux_usb_port(raw_id) is not None:
                    return raw_id.strip()
                if inventory_cache is None:
                    inventory_cache = get_connected_usb_devices(rt)
                return canonicalize_usb_parent_id(raw_id, inventory=inventory_cache) or raw_id.strip()

            targets: list[tuple[str, str]] = []
            if req and req.volume_path:
                raw_req_path = Path(req.volume_path)
                if ".." in raw_req_path.parts:
                    raise HTTPException(status_code=400, detail="Path traversal sequence '..' is forbidden")
                if not raw_req_path.exists() or not raw_req_path.is_dir():
                    raise HTTPException(status_code=400, detail=f"Storage volume path not accessible: {req.volume_path}")
                if _is_disallowed_reparse_point(raw_req_path, allow_removable_mount_points=True) or _has_reparse_point_component(
                    raw_req_path, allow_removable_mount_points=True
                ):
                    raise HTTPException(status_code=403, detail="Symlink or reparse point scan target refused")

                resolved_target = _resolve_mount_safe(raw_req_path)
                matching = [
                    (dev_id, root_path)
                    for dev_id, root_path in resolved_mounted
                    if resolved_target == root_path or resolved_target.is_relative_to(root_path)
                ]
                if not matching:
                    store.log_audit_action(
                        actor=actor,
                        action="storage.scan",
                        target_type="volume",
                        target_id=str(resolved_target),
                        status="forbidden",
                        details={"reason": "Requested path is not inside a mounted removable USB volume"},
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=f"Forbidden: '{req.volume_path}' is not inside a verified mounted removable USB volume.",
                    )
                best_depth = max(len(item[1].parts) for item in matching)
                deepest_matches = [(_canon(d), r) for d, r in matching if len(r.parts) == best_depth]
                if req.device_id:
                    req_canon = _canon(req.device_id)
                    matched_owner = next(
                        (d for d, _ in deepest_matches if d.casefold() == req_canon.casefold()),
                        None,
                    )
                    if matched_owner is None:
                        store.log_audit_action(
                            actor=actor,
                            action="storage.scan",
                            target_type="volume",
                            target_id=str(resolved_target),
                            status="forbidden",
                            details={
                                "reason": "Requested device_id does not match the mounted volume owner",
                                "requested_device_id": req.device_id,
                                "volume_owner_device_id": deepest_matches[0][0],
                            },
                        )
                        raise HTTPException(
                            status_code=403,
                            detail=(
                                f"Forbidden: device_id '{req.device_id}' does not match mounted volume owner "
                                f"'{deepest_matches[0][0]}'."
                            ),
                        )
                    dev_id = matched_owner
                else:
                    dev_id = deepest_matches[0][0]
                targets.append((dev_id, str(resolved_target)))
            else:
                req_canon = _canon(req.device_id) if (req and req.device_id) else None
                for dev_id, vol_root in resolved_mounted:
                    canon_dev_id = _canon(dev_id)
                    if (
                        req
                        and req.device_id
                        and dev_id.casefold() != req.device_id.casefold()
                        and (req_canon is None or canon_dev_id.casefold() != req_canon.casefold())
                    ):
                        continue
                    targets.append((canon_dev_id, str(vol_root)))

            # One traversal per physical volume even if several device IDs map to the same root.
            seen_roots: set[str] = set()
            deduped: list[tuple[str, str]] = []
            for dev_id, vol_path in targets:
                key = os.path.normcase(vol_path)
                if key in seen_roots:
                    continue
                seen_roots.add(key)
                deduped.append((dev_id, vol_path))
            targets = deduped

            scanned: list[dict[str, Any]] = []
            if not rt.scan_mutex.acquire(blocking=False):
                raise HTTPException(
                    status_code=409,
                    detail="A storage scan is already in progress; retry once the active scan completes.",
                )
            try:
                rt.scan_sink.clear_pending()
                for dev_id, vol_path in targets:
                    details = svc.scan_volume_now(dev_id, vol_path)
                    if details:
                        scanned.append({"device_id": dev_id, "volume_path": vol_path, **details})
                drained = rt.scan_sink.drain_pending()
            finally:
                rt.scan_mutex.release()

            target_audit = targets[0][1] if targets else None
            store.log_audit_action(
                actor=actor,
                action="storage.scan",
                target_type="volume",
                target_id=target_audit,
                status="ok",
                details={"volumes_scanned": len(scanned)},
            )
            return scanned, drained, target_audit

        results, pending_events, _ = await asyncio.to_thread(_resolve_and_scan)

        for ev in pending_events:
            await rt.broadcast_telemetry("event_added", ev.model_dump(mode="json"))
        _emit_post_scan_notifications(pending_events, settings=rt.settings)

        from usb_analyzer.core.contracts import worst_scan_classification

        # Aggregate verdict: never "clean" when nothing was scanned or any volume was incomplete.
        aggregate = (
            worst_scan_classification([r.get("classification") or "error" for r in results]).value if results else None
        )
        return {
            "status": "ok",
            "volumes_scanned": len(results),
            "classification": aggregate,
            "scan_complete": bool(results) and all(bool(r.get("scan_complete", False)) for r in results),
            "cancelled": any(bool(r.get("cancelled")) for r in results),
            "partially_scanned_count": sum(int(r.get("partially_scanned_count", 0)) for r in results),
            "unable_to_scan_count": sum(int(r.get("unable_to_scan_count", 0)) for r in results),
            "error_count": sum(int(r.get("error_count", 0)) for r in results),
            "excluded_count": sum(int(r.get("excluded_count", 0)) for r in results),
            "files_scanned": sum(int(r.get("files_scanned", 0)) for r in results),
            "new_files_count": sum(int(r.get("new_files_count", 0)) + int(r.get("modified_files_count", 0)) for r in results),
            "flagged_count": sum(int(r.get("flagged_count", 0)) for r in results),
            "max_risk_score": max((int(r.get("max_risk_score", 0)) for r in results), default=0),
            "results": results,
        }

    @fastapi_app.get(f"{prefix}/storage/results", response_model=StorageResultsResponse)
    async def get_storage_results(
        _actor: AuthDep,
        rt: RuntimeDep,
        scan_id: Annotated[str | None, Query()] = None,
        device_id: Annotated[str | None, Query()] = None,
        min_risk_score: Annotated[int | None, Query(ge=0, le=100)] = None,
        scans_limit: Annotated[int, Query(ge=1, le=500)] = 50,
        files_limit: Annotated[int, Query(ge=1, le=2000)] = 200,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> StorageResultsResponse:
        from usb_analyzer.storage_scanner.scanner import normalize_file_classification

        def _normalize(item: dict[str, Any]) -> dict[str, Any]:
            # Legacy rows carry the old vocabulary (informational/high_suspicious/...); map them onto C1.
            # coverage/scan_notes/absolute_path are persisted inside metadata_json; lift them (C4).
            raw_meta = item.get("metadata")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            out = dict(item)
            out["classification"] = normalize_file_classification(item.get("classification"))
            out.setdefault("coverage", meta.get("coverage"))
            out.setdefault("scan_notes", list(meta.get("scan_notes") or []))
            out.setdefault("absolute_path", meta.get("absolute_path"))
            return out

        def _query() -> StorageResultsResponse:
            store = _active_event_store(rt)
            return StorageResultsResponse(
                scans=store.list_file_scans(device_id=device_id, limit=scans_limit, offset=offset),
                file_analyses=[
                    _normalize(row)
                    for row in store.list_file_analyses(
                        scan_id=scan_id,
                        device_id=device_id,
                        min_risk_score=min_risk_score,
                        limit=files_limit,
                        offset=offset,
                    )
                ],
            )

        return await asyncio.to_thread(_query)

    @fastapi_app.get(f"{prefix}/quarantine")
    async def list_quarantine_records(
        _actor: AuthDep,
        rt: RuntimeDep,
        status: Annotated[str | None, Query()] = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    ) -> list[dict[str, Any]]:
        vault = _active_quarantine_vault(rt)
        records = await asyncio.to_thread(vault.list_records, status=status, limit=limit)
        return [rec.model_dump(mode="json") for rec in records]

    @fastapi_app.post(f"{prefix}/quarantine", status_code=201, dependencies=[_RL_QUARANTINE_CREATE])
    async def isolate_file_to_quarantine(
        req: QuarantineCreateRequest,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, Any]:
        mode = await asyncio.to_thread(_sync_policy_mode, rt)
        if mode == PolicyMode.AUDIT_ONLY:
            raise HTTPException(status_code=403, detail="Quarantine operations are prohibited in audit_only policy mode")
        if not await _ensure_enforceable_device_id(req, rt):
            raise HTTPException(status_code=400, detail=f"Invalid or non-USB device_id: '{req.device_id}'")

        from usb_analyzer.storage_scanner.quarantine import QuarantineSourceChangedError, classify_quarantine_error

        # Contract C5: a mounted, verified USB volume belonging to THIS device OR a recorded
        # scan row (SHA-256 re-verified by the vault) authorizes the source, so quarantine still
        # works after the port was blocked without letting one device isolate another's files.
        mounted = await asyncio.to_thread(_resolve_mounted_volumes, rt)
        canon_req_id = req.device_id.casefold()
        inv_cache: dict[str, Any] | None = None
        allowed_roots: list[Path] = []
        for mounted_dev_id, root in mounted:
            if mounted_dev_id.casefold() == canon_req_id:
                allowed_roots.append(root)
                continue
            if not is_canonical_usb_parent(mounted_dev_id) and extract_linux_usb_port(mounted_dev_id) is None:
                if inv_cache is None:
                    inv_cache = await asyncio.to_thread(get_connected_usb_devices, rt)
                canon_mounted = canonicalize_usb_parent_id(mounted_dev_id, inventory=inv_cache)
                if canon_mounted and canon_mounted.casefold() == canon_req_id:
                    allowed_roots.append(root)

        vault = _active_quarantine_vault(rt)
        store = _active_event_store(rt)
        try:
            record = await asyncio.to_thread(
                vault.quarantine_file,
                source_path=req.source_path,
                allowed_roots=allowed_roots,
                device_id=req.device_id,
                reason=req.reason,
                classification=req.classification,
                confidence=req.confidence,
                evidence=req.evidence,
                policy_mode=mode,
                actor=actor,
                scan_id=req.scan_id,
                file_analysis_id=req.file_analysis_id,
                protected_dirs=[rt.settings.data_dir],
            )
        except Exception as exc:
            status_code, detail = classify_quarantine_error(exc)
            if isinstance(exc, QuarantineIntegrityError) and not isinstance(exc, QuarantineSourceChangedError):
                status_code = 500  # vault copy failed verification (pre-existing contract)
            if status_code >= 500 and not isinstance(exc, QuarantineIntegrityError):
                logger.exception("Quarantine of %s failed", req.source_path)
            raise HTTPException(status_code=status_code, detail=detail) from exc

        ev = DeviceEvent(
            device_id=record.device_id,
            source="quarantine-vault",
            severity=EventSeverity.WARNING,
            event_type="quarantine.isolated",
            details={
                "record_id": record.id,
                "original_path": record.original_path,
                "sha256": record.sha256,
                "reason": record.reason,
                "authorization": record.authorization,
                "source_removed": record.source_removed,
                "summary": f"Operator isolated '{record.original_filename}' to quarantine vault.",
                "suppress_toast": True,
            },
        )
        await asyncio.to_thread(store.add, ev)
        payload = record.model_dump(mode="json")
        if record.source_removed is False:
            payload["warning"] = (
                "A verified copy is in the quarantine vault, but the original file was not removed: "
                f"{record.last_error or 'unknown reason'}"
            )
        await rt.broadcast_telemetry("quarantine_updated", payload)
        return payload

    @fastapi_app.post(f"{prefix}/quarantine/{{record_id}}/restore", dependencies=[_RL_QUARANTINE_RESTORE])
    async def restore_quarantined_file(
        record_id: str,
        actor: AuthDep,
        rt: RuntimeDep,
        req: QuarantineRestoreRequest | None = None,
    ) -> dict[str, Any]:
        from usb_analyzer.storage_scanner.quarantine import classify_quarantine_error

        # Contract C5: the original path is used only when its volume is mounted and verified;
        # otherwise an operator-selected target_dir (validated by the vault) is required. No
        # mounted volume is not an error by itself when a valid target_dir is supplied.
        mounted = await asyncio.to_thread(_resolve_mounted_volumes, rt)
        allowed_roots = [root for _, root in mounted]

        vault = _active_quarantine_vault(rt)
        store = _active_event_store(rt)
        target_dir = req.target_dir if (req is not None and req.target_dir is not None) else None
        try:
            record = await asyncio.to_thread(
                vault.restore_file,
                record_id,
                allowed_roots=allowed_roots,
                target_dir=target_dir,
                actor=actor,
                protected_dirs=[rt.settings.data_dir],
            )
        except Exception as exc:
            status_code, detail = classify_quarantine_error(exc)
            if status_code >= 500:
                logger.exception("Restore of quarantine record %s failed", record_id)
            raise HTTPException(status_code=status_code, detail=detail) from exc

        ev = DeviceEvent(
            device_id=record.device_id,
            source="quarantine-vault",
            severity=EventSeverity.INFO,
            event_type="quarantine.restored",
            details={
                "record_id": record.id,
                "original_path": record.original_path,
                "sha256": record.sha256,
                "restore_target": record.restore_target,
                "summary": f"Operator restored '{record.original_filename}' after SHA-256 verification.",
                "suppress_toast": True,
            },
        )
        await asyncio.to_thread(store.add, ev)
        await rt.broadcast_telemetry("quarantine_updated", record.model_dump(mode="json"))
        return record.model_dump(mode="json")

    @fastapi_app.delete(f"{prefix}/quarantine/{{record_id}}", dependencies=[_RL_QUARANTINE_DELETE])
    async def delete_quarantined_file(
        record_id: str,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, Any]:
        vault = _active_quarantine_vault(rt)
        store = _active_event_store(rt)
        try:
            record = await asyncio.to_thread(vault.delete_record, record_id, actor=actor)
        except Exception as exc:
            from usb_analyzer.storage_scanner.quarantine import classify_quarantine_error

            status_code, detail = classify_quarantine_error(exc)
            if status_code >= 500:
                logger.exception("Delete of quarantine record %s failed", record_id)
            raise HTTPException(status_code=status_code, detail=detail) from exc

        ev = DeviceEvent(
            device_id=record.device_id,
            source="quarantine-vault",
            severity=EventSeverity.INFO,
            event_type="quarantine.deleted",
            details={
                "record_id": record.id,
                "original_path": record.original_path,
                "sha256": record.sha256,
                "summary": f"Operator permanently deleted '{record.original_filename}' from quarantine vault.",
                "suppress_toast": True,
            },
        )
        await asyncio.to_thread(store.add, ev)
        await rt.broadcast_telemetry("quarantine_updated", record.model_dump(mode="json"))
        return record.model_dump(mode="json")

    @fastapi_app.get(f"{prefix}/audit")
    async def list_audit_records(
        _actor: AuthDep,
        rt: RuntimeDep,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[dict[str, Any]]:
        store = _active_event_store(rt)
        return await asyncio.to_thread(store.list_audit_log, limit=limit, offset=offset)

    @fastapi_app.get(f"{prefix}/database/backups", response_model=list[DatabaseBackupItem])
    async def list_database_backups(_actor: AuthDep, rt: RuntimeDep) -> list[DatabaseBackupItem]:
        def _collect() -> list[DatabaseBackupItem]:
            backups_dir = (rt.settings.data_dir / "backups").resolve()
            if not backups_dir.is_dir():
                return []
            store = _active_event_store(rt)
            mgr = DatabaseBackupManager(store.database_path)
            return [
                DatabaseBackupItem(
                    filename=str(item["filename"]),
                    path=str(item["path"]),
                    size_bytes=int(item["size_bytes"]),
                    modified_at=item["modified_at"],
                    schema_version=int(item["schema_version"]),
                    integrity=str(item["integrity"]),
                )
                for item in mgr.list_backups(backups_dir, verify=True)
            ]

        return await asyncio.to_thread(_collect)

    @fastapi_app.post(
        f"{prefix}/database/backup",
        response_model=DatabaseBackupResponse,
        dependencies=[_RL_DATABASE_BACKUP],
    )
    async def create_database_backup(
        actor: AuthDep,
        rt: RuntimeDep,
        req: DatabaseBackupRequest | None = None,
    ) -> DatabaseBackupResponse:
        store = _active_event_store(rt)
        backups_dir = (rt.settings.data_dir / "backups").resolve()
        dest = _resolve_safe_backup_path(backups_dir, req.filename if req else None)

        def _backup() -> tuple[Path, dict[str, Any], int]:
            backups_dir.mkdir(parents=True, exist_ok=True)
            mgr = DatabaseBackupManager(store.database_path)
            backup_path = mgr.create_backup(dest)
            verify = mgr.verify_database(backup_path, read_only=True)
            size_bytes = int(backup_path.stat().st_size)
            return backup_path, verify, size_bytes

        import sqlite3

        try:
            backup_path, verify, size_bytes = await asyncio.to_thread(_backup)
        except (OSError, sqlite3.Error, ValueError) as exc:
            from usb_analyzer.core.database import _is_disk_full

            logger.exception("Database backup failed")
            with suppress(OSError, sqlite3.Error):
                await asyncio.to_thread(
                    store.log_audit_action,
                    actor=actor,
                    action="database.backup",
                    target_type="database",
                    target_id=dest.name,
                    status="failed",
                    details={"error": type(exc).__name__},
                )
            if _is_disk_full(exc):
                raise HTTPException(status_code=507, detail="Not enough disk space to create the backup") from exc
            raise HTTPException(status_code=500, detail="Backup failed; no backup file was created") from exc
        await asyncio.to_thread(
            store.log_audit_action,
            actor=actor,
            action="database.backup",
            target_type="database",
            target_id=backup_path.name,
            status="ok",
            details=verify,
        )
        return DatabaseBackupResponse(
            status="ok",
            backup_file=backup_path.name,
            backup_path=str(backup_path),
            schema_version=int(verify["schema_version"]),
            integrity=str(verify["integrity"]),
            size_bytes=size_bytes,
        )

    @fastapi_app.post(
        f"{prefix}/database/restore",
        response_model=DatabaseRestoreResponse,
        dependencies=[_RL_DATABASE_BACKUP],
    )
    async def restore_database_backup(
        req: DatabaseRestoreRequest,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> DatabaseRestoreResponse:
        store = _active_event_store(rt)
        backups_dir = (rt.settings.data_dir / "backups").resolve()
        source_path = _resolve_safe_backup_path(backups_dir, req.filename, require_explicit=True)

        import sqlite3

        from usb_analyzer.core.database import DatabaseRestoreError, RestoreReport

        def _restore() -> tuple[RestoreReport, dict[str, Any] | None]:
            if not source_path.is_file():
                raise HTTPException(status_code=404, detail=f"Backup file not found: {source_path.name}")
            # Contract C6: validate read-only, stage + migrate a copy, safety backup, atomic replace.
            mgr = DatabaseBackupManager(store.database_path)
            with store.write_lock():
                report = mgr.restore_backup_detailed(
                    source_path,
                    safety_backup_dir=backups_dir,
                    allow_broken_chain=bool(req.allow_broken_chain),
                )
            _sync_policy_mode(rt)
            reconciliation: dict[str, Any] | None = None
            try:
                reconciliation = _active_quarantine_vault(rt).reconcile(actor=actor)
            except (OSError, sqlite3.Error, ValueError) as rec_exc:
                logger.error("Quarantine reconciliation after database restore failed: %s", rec_exc)
            store.log_audit_action(
                actor=actor,
                action="database.restore",
                target_type="database",
                target_id=source_path.name,
                status="ok",
                details={
                    "schema_version": report.schema_version,
                    "source_schema_version": report.source_schema_version,
                    "migrated": report.migrated,
                    "integrity": report.integrity,
                    "chain_valid": report.chain_valid,
                    "broken_event_ids": report.broken_event_ids,
                    "anchored_gaps": report.anchored_gaps,
                    "safety_backup": report.safety_backup.name if report.safety_backup else None,
                    "quarantine_reconciliation": reconciliation,
                },
            )
            return report, reconciliation

        try:
            report, reconciliation = await asyncio.to_thread(_restore)
        except HTTPException:
            raise
        except DatabaseRestoreError as exc:
            logger.warning("Database restore from %s refused/failed: %s", source_path.name, exc.code, exc_info=True)
            with suppress(OSError, sqlite3.Error):
                await asyncio.to_thread(
                    store.log_audit_action,
                    actor=actor,
                    action="database.restore",
                    target_type="database",
                    target_id=source_path.name,
                    status="failed",
                    details={"code": exc.code},
                )
            raise HTTPException(status_code=exc.http_status, detail=exc.public_message) from exc
        except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
            logger.exception("Unexpected database restore failure")
            raise HTTPException(status_code=500, detail="Database restore failed") from exc

        await rt.broadcast_telemetry("telemetry_update", {"restored_from": source_path.name})
        return DatabaseRestoreResponse(
            status="ok",
            restored_from=source_path.name,
            schema_version=report.schema_version,
            integrity=report.integrity,
            event_count=report.event_count,
            source_schema_version=report.source_schema_version,
            migrated=report.migrated,
            safety_backup=report.safety_backup.name if report.safety_backup else None,
            quarantine_reconciliation=reconciliation,
            chain_valid=report.chain_valid,
            broken_event_ids=report.broken_event_ids,
            anchored_gaps=report.anchored_gaps,
        )

    @fastapi_app.post(
        f"{prefix}/system/retention/purge",
        response_model=RetentionPurgeResponse,
        dependencies=[_RL_EVENTS_CLEAR],
    )
    async def purge_events_by_retention(
        req: RetentionPurgeRequest,
        actor: AuthDep,
        rt: RuntimeDep,
    ) -> RetentionPurgeResponse:
        store = _active_event_store(rt)

        def _purge_sync() -> int:
            deleted_rows = store.purge_older_than(req.days)
            store.log_audit_action(
                actor=actor,
                action="events.retention_purge",
                target_type="events",
                status="ok",
                details={"deleted": deleted_rows, "retention_days": req.days},
            )
            return deleted_rows

        try:
            deleted = await asyncio.to_thread(_purge_sync)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "event_chain_invalid", "message": str(exc)},
            ) from exc
        await rt.broadcast_telemetry("telemetry_update", {"retention_purged": deleted, "days": req.days})
        return RetentionPurgeResponse(status="ok", deleted_events=deleted, retention_days=req.days)

    @fastapi_app.get(
        f"{prefix}/policy/whitelist",
        response_model=list[WhitelistEntry],
    )
    async def list_whitelist(_actor: AuthDep, rt: RuntimeDep) -> list[WhitelistEntry]:
        return await asyncio.to_thread(_active_whitelist_store(rt).list)

    @fastapi_app.post(
        f"{prefix}/policy/whitelist",
        response_model=WhitelistEntry,
        status_code=201,
        dependencies=[_RL_WHITELIST_ADD],
    )
    async def add_whitelist_entry(
        entry: WhitelistEntry,
        _actor: AuthDep,
        rt: RuntimeDep,
    ) -> WhitelistEntry:
        eng = _active_policy_engine(rt)
        event_store = _active_event_store(rt)

        def _add_and_reconcile() -> tuple[WhitelistEntry, list[dict[str, Any]]]:
            stored = _active_whitelist_store(rt).add(entry)
            # Whitelisting changes effective enforcement: re-enable devices this entry
            # now authorizes that are still contained from an earlier block.
            reenabled: list[dict[str, Any]] = []
            for result in eng.reconcile_whitelist_entry(stored):
                ok = result.status.value == "unblocked_active_port"
                event_store.add(
                    DeviceEvent(
                        device_id=result.device_id,
                        source="policy-engine",
                        severity=EventSeverity.INFO if ok else EventSeverity.WARNING,
                        event_type="device.allowed",
                        details={
                            "action": "whitelist_reenable",
                            "whitelist_id": str(stored.id),
                            "whitelist_name": stored.name,
                            "port_enabled": ok,
                            "blocked": not ok,
                            "enforcement_status": result.status.value,
                            "enforcement_message": result.message,
                            "action_taken": "Re-enabled (Port Active)" if ok else "Re-enable Failed (Port May Still Be Disabled)",
                            "verdict": "SAFE",
                            "summary": f"Device {result.device_id} authorized by whitelist entry '{stored.name}'.",
                        },
                    )
                )
                reenabled.append({"device_id": result.device_id, "enforcement_status": result.status.value})
            return stored, reenabled

        added, reenabled = await asyncio.to_thread(_add_and_reconcile)
        await rt.broadcast_telemetry("whitelist_updated", {"reenabled": reenabled} if reenabled else None)
        return added

    @fastapi_app.delete(
        f"{prefix}/policy/whitelist/{{entry_id}}",
        status_code=204,
        dependencies=[_RL_WHITELIST_DELETE],
    )
    async def delete_whitelist_entry(
        entry_id: UUID,
        _actor: AuthDep,
        rt: RuntimeDep,
    ) -> None:
        removed = await asyncio.to_thread(_active_whitelist_store(rt).remove, entry_id)
        if not removed:
            raise HTTPException(status_code=404, detail="Whitelist entry not found")
        await rt.broadcast_telemetry("whitelist_updated")

    @fastapi_app.get(f"{prefix}/policy/status")
    async def get_policy_status(_actor: AuthDep, rt: RuntimeDep) -> dict[str, object]:
        def _status() -> dict[str, object]:
            mode = _sync_policy_mode(rt)
            entries = _active_whitelist_store(rt).list()
            eng = _active_policy_engine(rt)
            return {
                "mode": mode.value,
                "whitelist_count": len(entries),
                # Shared (SQLite-persisted) state, identical in Monitor and API processes.
                "blocked_devices": sorted(eng.blocked_device_ids),
                "protected_console_devices": len(eng.console_enrollments()),
                "console_hid_self_protect": eng.protect_initial_console_hid,
            }

        return await asyncio.to_thread(_status)

    @fastapi_app.post(f"{prefix}/policy/mode", dependencies=[_RL_POLICY_MODE])
    async def update_policy_mode(
        req: PolicyModeUpdateRequest,
        _actor: AuthDep,
        rt: RuntimeDep,
    ) -> dict[str, str]:
        global current_policy_mode
        wl_store = _active_whitelist_store(rt)
        eng = _active_policy_engine(rt)
        updated_mode = await asyncio.to_thread(wl_store.set_policy_mode, req.mode)
        rt.current_policy_mode = updated_mode
        eng.mode = updated_mode
        if rt.is_default_runtime:
            current_policy_mode = updated_mode
        await rt.broadcast_telemetry("policy_updated", {"mode": updated_mode.value})
        return {"mode": updated_mode.value}

    @fastapi_app.get(f"{prefix}/reports/incident/pdf")
    async def export_incident_report_pdf(_actor: AuthDep, rt: RuntimeDep) -> Response:
        def _render_pdf() -> bytes:
            store = _active_event_store(rt)
            wl_store = _active_whitelist_store(rt)
            live_mode = _sync_policy_mode(rt)
            total_events = store.count()
            events = store.list(limit=500)
            whitelist = wl_store.list()
            return generate_incident_pdf(
                events=events,
                whitelist=whitelist,
                policy_mode=live_mode.value,
                total_event_count=total_events,
            )

        pdf_bytes = await asyncio.to_thread(_render_pdf)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="usb_analyzer_incident_report.pdf"'},
        )

    @fastapi_app.get(f"{prefix}/reports/events.csv")
    async def export_events_csv(_actor: AuthDep, rt: RuntimeDep) -> Response:
        def _render_csv() -> str:
            store = _active_event_store(rt)
            events = store.list(limit=2000)
            output = io.StringIO()
            output.write("\ufeff")
            writer = csv.writer(output)
            writer.writerow([
                "Event ID",
                "Record Type",
                "Timestamp (UTC)",
                "Severity",
                "Verdict",
                "Event Type",
                "Subsystem Source",
                "Device Name",
                "Device ID",
                "Vendor ID",
                "Product ID",
                "Serial Number",
                "Volume / File Path",
                "File Type",
                "Entropy (b/B)",
                "Risk Score",
                "SHA-256",
                "MD5",
                "Indicators / YARA Rules",
                "Reason / Risk",
                "Action Taken",
                "Details JSON",
            ])
            identity_lookup = build_device_identity_lookup(events)
            for ev in events:
                details = ev.details or {}
                verdict, reason, action = classify_event_verdict(ev)
                vid, pid, serial = extract_usb_ids(ev.device_id, details)
                dev_name = extract_device_name(ev.device_id, details)
                if vid == "N/A" or pid == "N/A":
                    base_sn = serial.split("&")[0].lower() if serial != "N/A" else ""
                    fallback = identity_lookup.get(ev.device_id.lower()) or (
                        identity_lookup.get(f"sn:{base_sn}") if base_sn else None
                    )
                    if fallback:
                        fb_name, fb_vid, fb_pid, fb_serial = fallback
                        if dev_name in ("USB Mass Storage Drive", "USB Peripheral", "USB HID Peripheral"):
                            dev_name = fb_name
                        if vid == "N/A":
                            vid = fb_vid
                        if pid == "N/A":
                            pid = fb_pid
                        if fb_serial != "N/A" and "&" in serial:
                            serial = fb_serial
                vol_or_path = str(details.get("volume_path") or details.get("mount_point") or details.get("path") or "")

                ev_file_type = str(details.get("file_type") or "")
                ev_entropy = f"{float(details['entropy']):.2f}" if "entropy" in details else ""
                ev_risk = ""
                if "risk_score" in details:
                    ev_risk = f"{int(details['risk_score'])}/100"
                elif ev.event_type == "scan.completed" and "max_risk_score" in details:
                    ev_risk = f"{int(details['max_risk_score'])}/100"

                ev_sha256 = str(details.get("sha256") or "")
                ev_md5 = str(details.get("md5") or "")
                if ev.event_type == "scan.completed":
                    ev_indicators = (
                        f"Scanned {int(details.get('files_scanned', 0))}, "
                        f"Flagged {int(details.get('flagged_count', 0))}"
                    )
                elif isinstance(details.get("flags"), list):
                    ev_indicators = ", ".join(str(x) for x in details["flags"])
                elif isinstance(details.get("flagged_files"), list):
                    ev_indicators = "; ".join(str(x) for x in details["flagged_files"])
                else:
                    ev_indicators = ""

                writer.writerow([
                    csv_safe_cell(ev.id),
                    "EVENT",
                    csv_safe_cell(ev.time.isoformat()),
                    csv_safe_cell(ev.severity.value.upper()),
                    csv_safe_cell(verdict),
                    csv_safe_cell(ev.event_type),
                    csv_safe_cell(ev.source),
                    csv_safe_cell(dev_name),
                    csv_safe_cell(ev.device_id),
                    csv_safe_cell(vid),
                    csv_safe_cell(pid),
                    csv_safe_cell(serial),
                    csv_safe_cell(vol_or_path),
                    csv_safe_cell(ev_file_type),
                    csv_safe_cell(ev_entropy),
                    csv_safe_cell(ev_risk),
                    csv_safe_cell(ev_sha256),
                    csv_safe_cell(ev_md5),
                    csv_safe_cell(ev_indicators),
                    csv_safe_cell(reason),
                    csv_safe_cell(action),
                    csv_safe_cell(json.dumps(details, sort_keys=True)),
                ])

                if ev.event_type == "scan.completed":
                    analyses = details.get("file_analyses") or details.get("flagged") or []
                    if isinstance(analyses, list):
                        sorted_files = sorted(
                            (f for f in analyses if isinstance(f, dict)),
                            key=lambda item: (-int(item.get("risk_score", 0)), str(item.get("path", ""))),
                        )
                        for item in sorted_files:
                            writer.writerow(
                                format_scan_file_csv_row(
                                    event_id=ev.id,
                                    timestamp_iso=ev.time.isoformat(),
                                    dev_name=dev_name,
                                    device_id=ev.device_id,
                                    vid=vid,
                                    pid=pid,
                                    serial=serial,
                                    vol_or_path=vol_or_path,
                                    item=item,
                                )
                            )
            return output.getvalue()

        csv_text = await asyncio.to_thread(_render_csv)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="usb_forensic_audit_events.csv"'},
        )

    @fastapi_app.get(f"{prefix}/reports/events.json")
    async def export_events_json(_actor: AuthDep, rt: RuntimeDep) -> Response:
        def _dump() -> str:
            events = _active_event_store(rt).list(limit=2000)
            data = [ev.model_dump(mode="json") for ev in events]
            return json.dumps(data, indent=2)

        json_text = await asyncio.to_thread(_dump)
        return Response(
            content=json_text,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="usb_forensic_audit_events.json"'},
        )

    @fastapi_app.get(f"{prefix}/analytics/activity")
    async def get_activity_analytics(
        _actor: AuthDep,
        rt: RuntimeDep,
        time_range: Annotated[str, Query(alias="range", pattern="^(1h|24h|7d|30d)$")] = "1h",
    ) -> dict[str, Any]:
        def _compute() -> dict[str, Any]:
            events = _active_event_store(rt).list(limit=1000)
            now = datetime.now(UTC)

            if time_range == "1h":
                bucket_count = 6
                step = timedelta(minutes=10)
                window_start = now - timedelta(hours=1)
                labels = [(window_start + step * (i + 1)).astimezone().strftime("%H:%M") for i in range(bucket_count)]
            elif time_range == "24h":
                bucket_count = 8
                step = timedelta(hours=3)
                window_start = now - timedelta(hours=24)
                labels = [(window_start + step * (i + 1)).astimezone().strftime("%H:%M") for i in range(bucket_count)]
            elif time_range == "7d":
                bucket_count = 7
                step = timedelta(days=1)
                window_start = now - timedelta(days=7)
                labels = [(window_start + step * (i + 1)).astimezone().strftime("%a") for i in range(bucket_count)]
            else:
                bucket_count = 4
                step = timedelta(days=7.5)
                window_start = now - timedelta(days=30)
                labels = [f"Week {i + 1}" for i in range(bucket_count)]

            buckets = [0] * bucket_count
            total_events = 0
            suspicious_events = 0
            step_seconds = step.total_seconds()

            for ev in events:
                ev_time = ev.time if ev.time.tzinfo else ev.time.replace(tzinfo=UTC)
                if ev_time < window_start:
                    continue
                total_events += 1
                if ev.severity in (EventSeverity.WARNING, EventSeverity.CRITICAL):
                    suspicious_events += 1
                elapsed = max(0.0, (ev_time - window_start).total_seconds())
                idx = min(bucket_count - 1, int(elapsed // step_seconds))
                buckets[idx] += 1

            return {
                "range": time_range,
                "labels": labels,
                "data": buckets,
                "total_events": total_events,
                "suspicious_events": suspicious_events,
            }

        return await asyncio.to_thread(_compute)

    return fastapi_app


# ---------------------------------------------------------------------------
# Default application (lazy)
# ---------------------------------------------------------------------------
# Importing this module has no side effects: the default app/runtime (database handles, token
# bootstrap) is built on first access of ``app`` (or any of the module-level runtime aliases
# below) via PEP 562 ``__getattr__``. Supported entry points:
#   uvicorn usb_analyzer.api.main:app                       (default app, built on first access)
#   uvicorn --factory usb_analyzer.api.main:create_app      (fresh, independent app per call)
# The module-level aliases (``settings``, ``event_store``, ...) are kept for tests and for the
# ``_active_*`` helpers so monkeypatching them keeps working; ``reconfigure_for_tests`` rebinds
# them to isolated per-test paths.
app: FastAPI
_default_runtime: ApiRuntime
settings: Settings
event_store: EventStore
whitelist_store: WhitelistStore
current_policy_mode: PolicyMode
policy_engine: PolicyEngine
quarantine_vault: QuarantineVault
storage_scan_service: StorageScanService
ws_manager: ConnectionManager

_LAZY_DEFAULT_EXPORTS = frozenset(
    {
        "app",
        "_default_runtime",
        "settings",
        "event_store",
        "whitelist_store",
        "current_policy_mode",
        "policy_engine",
        "quarantine_vault",
        "storage_scan_service",
        "ws_manager",
    }
)
_default_app_lock = threading.RLock()


def _bind_default_runtime(runtime: ApiRuntime) -> None:
    global _default_runtime, settings, event_store, whitelist_store, current_policy_mode
    global policy_engine, quarantine_vault, storage_scan_service, ws_manager
    _default_runtime = runtime
    settings = runtime.settings
    event_store = runtime.event_store
    whitelist_store = runtime.whitelist_store
    current_policy_mode = runtime.current_policy_mode
    policy_engine = runtime.policy_engine
    quarantine_vault = runtime.quarantine_vault
    storage_scan_service = runtime.storage_scan_service
    ws_manager = runtime.ws_manager


def _built_default_runtime() -> ApiRuntime | None:
    """Return the default runtime if the default app has been built, without building it."""
    return cast("ApiRuntime | None", globals().get("_default_runtime"))


def get_default_app() -> FastAPI:
    """Return the process-wide default app, building it (once, thread-safely) on first use."""
    module_globals = globals()
    existing = module_globals.get("app")
    if existing is not None:
        return cast(FastAPI, existing)
    with _default_app_lock:
        existing = module_globals.get("app")
        if existing is None:
            existing = create_app(_is_default_runtime=True)
            _bind_default_runtime(existing.state.runtime)
            module_globals["app"] = existing
    return cast(FastAPI, existing)


def __getattr__(name: str) -> Any:
    if name in _LAZY_DEFAULT_EXPORTS:
        get_default_app()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def reconfigure_for_tests(
    data_dir: Path | str,
    db_path: Path | str,
    token_path: Path | str,
) -> None:
    """Re-bind the module-level FastAPI app and stores cleanly to isolated per-test paths."""
    clear_settings_cache()
    resolved_data_dir = Path(data_dir)
    resolved_db_path = Path(db_path)
    resolved_token_path = Path(token_path)

    new_settings = Settings(
        data_dir=resolved_data_dir,
        database_path=resolved_db_path,
        quarantine_dir=resolved_data_dir / "quarantine",
        log_dir=resolved_data_dir / "logs",
        spool_dir=resolved_data_dir / "spool",
        auth_token_path=resolved_token_path,
    )

    with _default_app_lock:
        module_globals = globals()
        previous = _built_default_runtime()
        if previous is not None:
            previous.close()
        clear_notification_handlers()

        if module_globals.get("app") is None:
            built = create_app(new_settings, _is_default_runtime=True)
            module_globals["app"] = built
            _bind_default_runtime(built.state.runtime)
            return

        new_runtime = ApiRuntime(new_settings, is_default_runtime=True)
        module_globals["app"].state.runtime = new_runtime
        _bind_default_runtime(new_runtime)
        register_notification_handler(new_runtime.dispatch_in_app_notification)
