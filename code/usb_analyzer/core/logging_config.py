"""Structured logging with size-bounded rotation for USB Analyzer services."""

from __future__ import annotations

import json
import logging
import os
import sys
from contextlib import suppress
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from usb_analyzer.core.config import get_settings

DEFAULT_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_LOG_BACKUP_COUNT = 5
_MANAGED_HANDLER_ATTR = "_usb_analyzer_managed"


class JsonLogFormatter(logging.Formatter):
    """Format log records as single-line structured JSON objects."""

    def __init__(self, service_name: str = "usb-analyzer") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "service": self.service_name,
            "logger": record.name,
            "pid": record.process,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack"] = self.formatStack(record.stack_info)
        return json.dumps(payload, ensure_ascii=False)


class ConsoleLogFormatter(logging.Formatter):
    """Readable structured console formatter."""

    def __init__(self, service_name: str = "usb-analyzer") -> None:
        super().__init__(
            fmt=f"%(asctime)s [%(levelname)s] [{service_name}] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )


def close_managed_handlers(target_logger: logging.Logger | None = None) -> None:
    """Close and detach any handlers previously installed by ``configure_logging``."""
    logger = target_logger or logging.getLogger()
    for handler in list(logger.handlers):
        if getattr(handler, _MANAGED_HANDLER_ATTR, False):
            logger.removeHandler(handler)
            with suppress(OSError, ValueError):
                handler.close()


def rotate_log_if_needed(
    log_path: Path | str,
    *,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
) -> None:
    """Rotate a log file manually when its size reaches ``max_bytes``.

    Used before redirecting detached subprocess stdout/stderr so ``api.log`` and
    ``monitor.log`` stay bounded even for third-party output like uvicorn stdout.
    """
    path = Path(log_path)
    if max_bytes <= 0 or not path.exists():
        return
    try:
        if path.stat().st_size < max_bytes:
            return
    except OSError:
        return

    if backup_count <= 0:
        with suppress(OSError):
            path.write_text("", encoding="utf-8")
        return

    for idx in range(backup_count - 1, 0, -1):
        src = Path(f"{path}.{idx}")
        dst = Path(f"{path}.{idx + 1}")
        if src.exists():
            with suppress(OSError):
                os.replace(src, dst)

    first_backup = Path(f"{path}.1")
    with suppress(OSError):
        os.replace(path, first_backup)


def configure_logging(
    service_name: str = "usb-analyzer",
    *,
    log_dir: Path | str | None = None,
    level: str | int | None = None,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
    json_file: bool = True,
    console: bool = True,
    target_logger: logging.Logger | None = None,
) -> logging.Logger:
    """Configure rotating file + console logging and return the configured logger."""
    settings = get_settings()
    resolved_dir = Path(log_dir) if log_dir is not None else settings.log_dir
    resolved_dir.mkdir(parents=True, exist_ok=True)

    resolved_level: str | int = level if level is not None else settings.log_level
    if isinstance(resolved_level, str):
        resolved_level = getattr(logging, resolved_level.strip().upper(), logging.INFO)

    logger = target_logger or logging.getLogger()
    close_managed_handlers(logger)
    logger.setLevel(resolved_level)

    log_file = resolved_dir / f"{service_name}.log"
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(resolved_level)
    file_handler.setFormatter(
        JsonLogFormatter(service_name) if json_file else ConsoleLogFormatter(service_name)
    )
    setattr(file_handler, _MANAGED_HANDLER_ATTR, True)
    logger.addHandler(file_handler)

    if console:
        console_handler = logging.StreamHandler(stream=sys.stderr)
        console_handler.setLevel(resolved_level)
        console_handler.setFormatter(ConsoleLogFormatter(service_name))
        setattr(console_handler, _MANAGED_HANDLER_ATTR, True)
        logger.addHandler(console_handler)

    return logger
