"""Shared application services and contracts."""

from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.config import (
    APP_VERSION,
    Settings,
    clear_settings_cache,
    get_default_data_dir,
    get_repo_root,
    get_settings,
)
from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.logging_config import (
    DEFAULT_LOG_BACKUP_COUNT,
    DEFAULT_LOG_MAX_BYTES,
    configure_logging,
    rotate_log_if_needed,
)
from usb_analyzer.core.migrations import SCHEMA_VERSION, migrate_database
from usb_analyzer.core.spool import OfflineEventSpool

__all__ = [
    "APP_VERSION",
    "ApiEventClient",
    "DEFAULT_LOG_BACKUP_COUNT",
    "DEFAULT_LOG_MAX_BYTES",
    "DatabaseBackupManager",
    "DeviceEvent",
    "EventSeverity",
    "EventStore",
    "OfflineEventSpool",
    "ResilientEventSink",
    "SCHEMA_VERSION",
    "Settings",
    "clear_settings_cache",
    "configure_logging",
    "get_default_data_dir",
    "get_repo_root",
    "get_settings",
    "migrate_database",
    "rotate_log_if_needed",
]
