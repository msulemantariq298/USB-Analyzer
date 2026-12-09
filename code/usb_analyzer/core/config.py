"""Deterministic configuration management for USB Analyzer."""

from __future__ import annotations

import os
import sys
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

APP_VERSION = "0.2.0"
VALID_POLICY_MODES = frozenset({"enforce", "balanced", "audit_only"})


# Files written at the root of an installed application directory (``{app}`` / a Linux release).
INSTALL_MARKER_FILES = ("usb_analyzer_layout.cmd", ".usb_analyzer_installed")
# Present in a development checkout but never staged into an installed bundle.
_SOURCE_CHECKOUT_MARKERS = (
    Path(".git"),
    Path("code") / "tests",
    Path("code") / "frontend" / "package.json",
)


def get_app_root() -> Path | None:
    """Locate the directory containing ``code/pyproject.toml`` (source checkout OR install)."""
    resolved = Path(__file__).resolve()
    for parent in resolved.parents:
        if (parent / "code" / "pyproject.toml").is_file():
            return parent
    return None


def is_installed_layout(root: Path) -> bool:
    """True when ``root`` is an installed application directory rather than a source checkout.

    An installed ``{app}`` also contains ``code/pyproject.toml``, so that file alone cannot tell the
    two apart. An explicit install marker wins; otherwise a tree with none of the
    development-only markers (``.git``, ``code/tests``, ``code/frontend/package.json``) is treated as
    installed. Source checkouts keep their documented ``<repo>/data`` defaults.
    """
    if any((root / marker).exists() for marker in INSTALL_MARKER_FILES):
        return True
    return not any((root / marker).exists() for marker in _SOURCE_CHECKOUT_MARKERS)


def get_repo_root() -> Path | None:
    """Locate the source checkout root, or ``None`` for an installed layout.

    Defaults must never point into an installed (possibly read-only, ``Program Files``) tree;
    installed layouts fall back to the per-user application data directory instead.
    """
    root = get_app_root()
    if root is None or is_installed_layout(root):
        return None
    return root


def _get_os_app_data_dir() -> Path:
    """Return platform-standard per-user application data directory."""
    if os.name == "nt" or sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app_data).expanduser() if local_app_data else (Path.home() / "AppData" / "Local")
        return base / "USBAnalyzer"

    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home).expanduser() if xdg_data_home else (Path.home() / ".local" / "share")
    return base / "usb-analyzer"


def get_default_data_dir() -> Path:
    """Resolve deterministic application data directory independent of CWD."""
    env_data_dir = os.environ.get("USB_ANALYZER_DATA_DIR", "").strip()
    if env_data_dir:
        return Path(env_data_dir).expanduser().resolve()

    repo_root = get_repo_root()
    if repo_root is not None:
        return (repo_root / "data").resolve()

    return _get_os_app_data_dir().resolve()


def _resolve_env_files() -> tuple[str, ...]:
    """Return ordered .env candidate paths independent of process working directory."""
    candidates: list[Path] = []
    repo_root = get_repo_root()
    if repo_root is not None:
        candidates.append((repo_root / ".env").resolve())
        candidates.append((repo_root / "code" / ".env").resolve())
    candidates.append((_get_os_app_data_dir() / ".env").resolve())
    if os.environ.get("USB_ANALYZER_LOAD_CWD_ENV", "").strip() == "1":
        cwd_env = Path(".env").resolve()
        if cwd_env not in candidates:
            candidates.append(cwd_env)
    return tuple(str(path) for path in candidates)


class Settings(BaseSettings):
    """Application settings loaded from ``USB_ANALYZER_*`` environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="USB_ANALYZER_",
        env_file=_resolve_env_files(),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "USB Analyzer"
    app_version: str = APP_VERSION
    data_dir: Path = Field(default_factory=get_default_data_dir)
    database_path: Path = Field(default_factory=lambda: get_default_data_dir() / "usb_analyzer.db")
    quarantine_dir: Path = Field(default_factory=lambda: get_default_data_dir() / "quarantine")
    log_dir: Path = Field(default_factory=lambda: get_default_data_dir() / "logs")
    spool_dir: Path = Field(default_factory=lambda: get_default_data_dir() / "spool")
    auth_token_path: Path = Field(default_factory=lambda: get_default_data_dir() / ".api_token")
    api_prefix: str = "/api/v1"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_base_url: str = "http://127.0.0.1:8000"
    api_timeout_seconds: float = 5.0
    policy_mode: str = "balanced"
    auth_enabled: bool = True
    allow_testserver_origin: bool = False
    # Explicitly allow the Vite dev-server origins (5173/4173). Never on by default.
    allow_dev_origins: bool = False
    session_token_ttl_seconds: int = 3600
    # Hard ceiling on how long a renewed browser session may live from first issue.
    session_absolute_ttl_seconds: int = 43200
    # Lifetime of a one-time browser launch ticket minted by the CLI/launcher.
    launch_ticket_ttl_seconds: int = 120
    # Explicit test/dev switch: record enforcement decisions without touching the OS.
    # Replaces the former implicit PYTEST_CURRENT_TEST detection.
    enforcement_dry_run: bool = False
    # --- remediation: storage scanner limits (owned by scanner workstream) ---
    # Content is streamed in windows of scan_window_bytes; consecutive windows overlap by
    # scan_window_overlap_bytes (>= the longest signature literal) so boundary-straddling
    # patterns are still matched. Files <= scan_full_buffer_bytes are scanned as one buffer.
    scan_window_bytes: int = 1024 * 1024
    scan_window_overlap_bytes: int = 64 * 1024
    scan_full_buffer_bytes: int = 16 * 1024 * 1024
    # Per-file content+hash cap and wall-clock budget. Hitting either yields
    # classification "partially_scanned" with an explicit coverage gap (never "clean").
    scan_max_file_bytes: int = 1024 * 1024 * 1024
    scan_file_time_budget_seconds: float = 300.0
    yara_scan_timeout_seconds: int = 30
    # Per-scan file cap (traversal stops; scan reported incomplete) and how many per-file
    # analyses are embedded in the scan event (was a silent hard-coded 100).
    scan_max_files: int = 100_000
    scan_max_dir_depth: int = 64
    scan_analysis_limit: int = 1000
    # Archive inspection budgets (applied before decompression where headers allow).
    archive_max_members: int = 512
    archive_max_total_bytes: int = 128 * 1024 * 1024
    archive_max_member_bytes: int = 32 * 1024 * 1024
    archive_max_ratio: float = 100.0
    archive_max_depth: int = 3
    archive_max_central_directory_entries: int = 65_535
    # Office macro (vbaProject.bin / OLE) parsing budget.
    office_max_container_bytes: int = 64 * 1024 * 1024
    # NTFS alternate data streams scanned per file (Windows only).
    scan_ads_max_streams: int = 16
    # Offline Authenticode (WinVerifyTrust, no network revocation) for PE files on Windows.
    scan_authenticode_check: bool = True
    # Concurrency / queueing for background volume scans.
    scan_max_workers: int = 2
    scan_max_queued: int = 16
    host_av_timeout_seconds: float = 60.0

    @field_validator(
        "scan_window_bytes",
        "scan_window_overlap_bytes",
        "scan_full_buffer_bytes",
        "scan_max_file_bytes",
        "yara_scan_timeout_seconds",
        "scan_max_files",
        "scan_max_dir_depth",
        "scan_analysis_limit",
        "archive_max_members",
        "archive_max_total_bytes",
        "archive_max_member_bytes",
        "archive_max_depth",
        "archive_max_central_directory_entries",
        "office_max_container_bytes",
        "scan_max_workers",
        "scan_max_queued",
    )
    @classmethod
    def _validate_positive_scan_int(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("storage scanner limits must be greater than zero")
        return value

    @field_validator("scan_file_time_budget_seconds", "archive_max_ratio", "host_av_timeout_seconds")
    @classmethod
    def _validate_positive_scan_float(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("storage scanner limits must be greater than zero")
        return value

    @field_validator("scan_ads_max_streams")
    @classmethod
    def _validate_ads_streams(cls, value: int) -> int:
        if value < 0:
            raise ValueError("scan_ads_max_streams must be zero or positive")
        return value

    @model_validator(mode="after")
    def _validate_scan_windows(self) -> Settings:
        if self.scan_window_bytes < 64 * 1024:
            raise ValueError("scan_window_bytes must be at least 65536")
        if not (4096 <= self.scan_window_overlap_bytes < self.scan_window_bytes):
            raise ValueError("scan_window_overlap_bytes must be >= 4096 and smaller than scan_window_bytes")
        return self
    # --- end storage scanner limits ---
    # --- remediation: process lifecycle / monitor heartbeat (owned by ops workstream) ---
    # The monitor process writes ``monitor_heartbeat`` into policy_settings roughly every 5 s.
    # A heartbeat older than this many seconds is "stale": capabilities degrade honestly and the
    # service layer will not treat the monitor as running on the strength of that row alone.
    monitor_heartbeat_max_age_seconds: float = 20.0
    # How long ``start``/``open`` wait for the cross-process service lock (double-start guard).
    service_lock_timeout_seconds: float = 20.0
    # True when Scheduled Tasks / systemd units own the API and monitor processes: ``open`` then
    # never spawns processes itself (same as ``usb-analyzer open --no-start``).
    service_managed: bool = False
    # Suppress in-app/desktop notification dispatch (formerly a raw os.environ read).
    disable_notifications: bool = False

    @field_validator("monitor_heartbeat_max_age_seconds", "service_lock_timeout_seconds")
    @classmethod
    def _validate_positive_lifecycle_float(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("process lifecycle timeouts must be greater than zero")
        return value
    # --- end process lifecycle ---
    max_event_retention_days: int = 90
    console_hid_self_protect: bool = True
    host_av_scan_enabled: bool = False
    log_level: str = "INFO"

    @field_validator("policy_mode")
    @classmethod
    def _validate_policy_mode(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in VALID_POLICY_MODES:
            valid = ", ".join(sorted(VALID_POLICY_MODES))
            raise ValueError(f"Unsupported policy_mode '{value}'; expected one of: {valid}")
        return normalized

    @field_validator("api_port")
    @classmethod
    def _validate_api_port(cls, value: int) -> int:
        if not (1 <= value <= 65535):
            raise ValueError("api_port must be between 1 and 65535")
        return value

    @field_validator("api_timeout_seconds")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("api_timeout_seconds must be greater than zero")
        return value

    @field_validator("max_event_retention_days")
    @classmethod
    def _validate_retention(cls, value: int) -> int:
        if value < 0:
            raise ValueError("max_event_retention_days must be zero or positive")
        return value

    @model_validator(mode="after")
    def _resolve_deterministic_paths(self) -> Settings:
        repo_root = get_repo_root()
        if not self.data_dir.is_absolute():
            anchor = repo_root if repo_root is not None else _get_os_app_data_dir().parent
            self.data_dir = (anchor / self.data_dir).resolve()
        else:
            self.data_dir = self.data_dir.expanduser().resolve()

        if "database_path" not in self.model_fields_set:
            self.database_path = (self.data_dir / "usb_analyzer.db").resolve()
        elif not self.database_path.is_absolute():
            db_anchor = repo_root if repo_root is not None else self.data_dir
            self.database_path = (db_anchor / self.database_path).resolve()
        else:
            self.database_path = self.database_path.expanduser().resolve()

        subpaths = (
            ("quarantine_dir", "quarantine"),
            ("log_dir", "logs"),
            ("spool_dir", "spool"),
            ("auth_token_path", ".api_token"),
        )
        for field_name, default_leaf in subpaths:
            current: Path = getattr(self, field_name)
            if field_name not in self.model_fields_set:
                resolved = (self.data_dir / default_leaf).resolve()
            elif not current.is_absolute():
                resolved = (self.data_dir / current).resolve()
            else:
                resolved = current.expanduser().resolve()
            setattr(self, field_name, resolved)

        if "api_base_url" not in self.model_fields_set and (
            "api_host" in self.model_fields_set or "api_port" in self.model_fields_set
        ):
            host = f"[{self.api_host}]" if ":" in self.api_host and not self.api_host.startswith("[") else self.api_host
            self.api_base_url = f"http://{host}:{self.api_port}"

        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear cached Settings instance so updated environment variables take effect."""
    get_settings.cache_clear()


def restrict_path_permissions(path: Path, *, is_dir: bool = False) -> None:
    """Restrict file/directory DACLs to SYSTEM, Administrators, and current owner SID.

    Locale-independent via well-known SIDs (S-1-5-18, S-1-5-32-544) on Windows via
    in-process ``win32security`` (with ``icacls`` fallback) and 0700/0600 on POSIX.
    """
    if os.name != "nt":
        os.chmod(path, 0o700 if is_dir else 0o600)
        return

    try:
        import ntsecuritycon
        import win32api
        import win32security

        dacl = win32security.ACL()
        inherit_flags = (
            (ntsecuritycon.OBJECT_INHERIT_ACE | ntsecuritycon.CONTAINER_INHERIT_ACE)
            if is_dir
            else 0
        )
        access_mask = (
            ntsecuritycon.FILE_ALL_ACCESS
            if is_dir
            else (
                ntsecuritycon.FILE_GENERIC_READ
                | ntsecuritycon.FILE_GENERIC_WRITE
                | ntsecuritycon.DELETE
            )
        )
        system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
        admins_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
        token_handle = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            ntsecuritycon.TOKEN_QUERY,
        )
        try:
            user_sid = win32security.GetTokenInformation(token_handle, win32security.TokenUser)[0]
        finally:
            win32api.CloseHandle(token_handle)

        seen_sids: set[str] = set()
        for sid in (system_sid, admins_sid, user_sid):
            sid_str = win32security.ConvertSidToStringSid(sid)
            if sid_str not in seen_sids:
                seen_sids.add(sid_str)
                dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit_flags, access_mask, sid)

        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        return
    except ImportError:
        pass

    import subprocess

    from usb_analyzer.core.win32_ctypes import resolve_system32_executable

    icacls_exe = resolve_system32_executable("icacls") or str(
        Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "icacls.exe"
    )
    if not Path(icacls_exe).is_file():
        raise PermissionError(
            f"Failed applying restrictive DACLs to {path}: neither win32security nor icacls.exe is available."
        )
    suffix = "(OI)(CI)(F)" if is_dir else "(R,W,D)"
    cmd = [
        icacls_exe,
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"*S-1-5-18:{suffix}",
        "/grant:r",
        f"*S-1-5-32-544:{suffix}",
    ]
    user = os.environ.get("USERNAME", "").strip()
    if user and user.upper() not in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
        cmd.extend(["/grant:r", f"{user}:{suffix}"])
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False)  # noqa: S603
    if res.returncode != 0:
        raise PermissionError(
            f"Failed applying restrictive DACLs to {path}: {res.stderr.strip() or res.stdout.strip()}"
        )
