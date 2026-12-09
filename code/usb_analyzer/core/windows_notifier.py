"""In-process desktop/UI notification pub/sub dispatcher for USB Analyzer."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from usb_analyzer.core.config import get_settings

logger = logging.getLogger(__name__)

DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8000/"
NotificationHandler = Callable[[dict[str, Any]], None]

_handlers_lock = threading.Lock()
_notification_handlers: list[NotificationHandler] = []


def register_notification_handler(handler: NotificationHandler) -> None:
    """Register an in-app callback to receive notification payloads."""
    with _handlers_lock:
        if handler not in _notification_handlers:
            _notification_handlers.append(handler)


def unregister_notification_handler(handler: NotificationHandler) -> None:
    """Unregister a previously registered in-app notification callback."""
    with _handlers_lock:
        if handler in _notification_handlers:
            _notification_handlers.remove(handler)


def clear_notification_handlers() -> None:
    """Remove all registered in-app notification callbacks (used on shutdown)."""
    with _handlers_lock:
        _notification_handlers.clear()


def send_desktop_notification(
    title: str,
    message: str,
    severity: str = "info",
    device_id: str | None = None,
    interactive: bool | None = None,
    dashboard_url: str = DEFAULT_DASHBOARD_URL,
) -> None:
    """Dispatch an in-app notification payload to registered handlers."""
    del dashboard_url
    if get_settings().disable_notifications:
        return

    payload: dict[str, Any] = {
        "title": title,
        "message": message,
        "severity": (severity or "info").lower(),
        "device_id": device_id,
        "interactive": interactive,
    }
    with _handlers_lock:
        handlers = list(_notification_handlers)

    for handler in handlers:
        try:
            handler(payload)
        except (RuntimeError, ValueError, TypeError, OSError, LookupError, ArithmeticError, AttributeError):
            logger.exception("In-app notification handler %r failed", handler)
