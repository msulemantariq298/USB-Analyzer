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


def get_repo_root() -> Path | None:
    """Locate repository root checkout containing ``code/pyproject.toml``."""
    resolved = Path(__file__).resolve()
    for parent in resolved.parents:
        if (parent / "code" / "pyproject.toml").is_file():
            return parent
    return None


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


class Settings(BaseSettings):
    """Application settings loaded from ``USB_ANALYZER_*`` environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="USB_ANALYZER_",
        env_file=".env",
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
    policy_mode: str = "enforce"
    auth_enabled: bool = True
    max_event_retention_days: int = 90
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
            self.api_base_url = f"http://{self.api_host}:{self.api_port}"

        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear cached Settings instance so updated environment variables take effect."""
    get_settings.cache_clear()
