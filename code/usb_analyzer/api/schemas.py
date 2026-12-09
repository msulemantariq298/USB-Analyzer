"""Pydantic v2 request and response schemas for the USB Analyzer HTTP API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from usb_analyzer.policy.models import PolicyMode


class SessionBootstrapResponse(BaseModel):
    """Returned by ``POST /auth/session`` when a session cookie is issued or renewed."""

    csrf_token: str
    auth_enabled: bool
    expires_at: int | None = None
    absolute_expires_at: int | None = None


class SessionCreateRequest(BaseModel):
    """Body of ``POST /auth/session``; ``launch_ticket`` comes from the ``#launch=`` fragment."""

    launch_ticket: str | None = Field(default=None, max_length=512)


class SessionStatusResponse(BaseModel):
    """Read-only ``GET /auth/session`` probe. Never carries credentials."""

    authenticated: bool
    auth_enabled: bool
    expires_at: int | None = None
    absolute_expires_at: int | None = None


class LaunchTicketResponse(BaseModel):
    """Single-use dashboard launch ticket minted with the local API token."""

    ticket: str
    expires_in: int
    dashboard_url: str


class HealthResponse(BaseModel):
    status: str
    app_version: str
    schema_version: int
    database_ok: bool
    integrity: str
    # Additive (process-lifecycle truth): "running" | "stalled" | "stopped" | "absent" per the
    # shared monitor heartbeat. ``status`` above describes the API/database only.
    monitor_status: str | None = None
    monitor_heartbeat_age_seconds: float | None = None


class PolicyModeUpdateRequest(BaseModel):
    mode: PolicyMode


class DeviceBlockRequest(BaseModel):
    device_id: str
    reason: str = "Blocked by user decision following suspicious hardware alert"
    confirm_console_hid: bool = False


class DeviceAllowRequest(BaseModel):
    device_id: str
    reason: str = "User chose to let device run following suspicious hardware alert"


class StorageScanRequest(BaseModel):
    volume_path: str | None = None
    device_id: str | None = None


class QuarantineCreateRequest(BaseModel):
    source_path: str
    device_id: str
    reason: str = "Operator isolated suspicious artifact"
    classification: str = "high_suspicious"
    confidence: str = "high"
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    # Contract C5: optional recorded-scan reference authorizing a source whose USB volume is
    # no longer mounted (for example after the port was blocked). The SHA-256 is re-verified.
    scan_id: str | None = None
    file_analysis_id: str | None = None


class SummaryDeviceItem(BaseModel):
    device_id: str
    name: str
    device_type: str
    vendor_id: str
    product_id: str
    serial_number: str
    verdict: str
    severity: str
    reason: str
    action: str
    is_disconnected: bool
    latest_time: datetime
    enforcement_status: str | None = None


class SummaryResponse(BaseModel):
    total_events: int
    connected_devices: int
    critical_alerts: int
    warning_alerts: int
    blocked_devices: int
    warning_devices: int
    safe_devices: int
    storage_scans: int
    active_scans: int
    flagged_files: int
    quarantined_count: int
    health_score_pct: int
    policy_mode: str
    devices: list[SummaryDeviceItem]
    recent_events_truncated: bool
    activity_labels: list[str]
    activity_counts: list[int]
    window_events: int
    window_alerts: int


class EventsIntegrityResponse(BaseModel):
    valid: bool
    checked_count: int
    broken_ids: list[str]
    head_hash: str
    anchored_gaps: int = 0
    errors: list[dict[str, Any]] = Field(default_factory=list)
    first_broken_id: str | None = None


class StorageResultsResponse(BaseModel):
    scans: list[dict[str, Any]]
    file_analyses: list[dict[str, Any]]


class QuarantineRestoreRequest(BaseModel):
    # Required when the original location is not on a currently mounted, verified USB volume.
    # Must be an existing absolute directory outside the vault, app data and system directories.
    target_dir: str | None = None


class RetentionPurgeRequest(BaseModel):
    days: int = Field(ge=1, le=3650)


class RetentionPurgeResponse(BaseModel):
    status: str
    deleted_events: int
    retention_days: int


class DatabaseBackupRequest(BaseModel):
    filename: str | None = None


class DatabaseBackupResponse(BaseModel):
    status: str
    backup_file: str
    backup_path: str
    schema_version: int
    integrity: str
    size_bytes: int


class DatabaseBackupItem(BaseModel):
    filename: str
    path: str
    size_bytes: int
    modified_at: datetime
    schema_version: int
    integrity: str


class DatabaseRestoreRequest(BaseModel):
    filename: str
    allow_broken_chain: bool = False


class DatabaseRestoreResponse(BaseModel):
    status: str
    restored_from: str
    schema_version: int
    integrity: str
    event_count: int
    source_schema_version: int | None = None
    migrated: bool | None = None
    safety_backup: str | None = None  # filename of the pre-restore safety backup in backups/
    quarantine_reconciliation: dict[str, Any] | None = None
    chain_valid: bool = True
    broken_event_ids: list[str] = Field(default_factory=list)
    anchored_gaps: int = 0
