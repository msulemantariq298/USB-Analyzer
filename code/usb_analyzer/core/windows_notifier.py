"""In-process desktop/UI notification pub/sub dispatcher for USB Analyzer."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from usb_analyzer.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8000/"
NotificationHandler = Callable[[dict[str, Any]], None]


class NotificationDispatcher:
    """Thread-safe in-process notification pub/sub dispatcher."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handlers: list[NotificationHandler] = []

    def register(self, handler: NotificationHandler) -> None:
        """Register an in-app callback to receive notification payloads."""
        with self._lock:
            if handler not in self._handlers:
                self._handlers.append(handler)

    def unregister(self, handler: NotificationHandler) -> None:
        """Unregister a previously registered in-app notification callback."""
        with self._lock:
            if handler in self._handlers:
                self._handlers.remove(handler)

    def clear(self) -> None:
        """Remove all registered in-app notification callbacks."""
        with self._lock:
            self._handlers.clear()

    def dispatch(
        self,
        title: str,
        message: str,
        severity: str = "info",
        device_id: str | None = None,
        interactive: bool | None = None,
        *,
        disabled: bool = False,
    ) -> None:
        """Dispatch an in-app notification payload to registered handlers."""
        if disabled:
            return
        payload: dict[str, Any] = {
            "title": title,
            "message": message,
            "severity": (severity or "info").lower(),
            "device_id": device_id,
            "interactive": interactive,
        }
        with self._lock:
            handlers = list(self._handlers)

        for handler in handlers:
            try:
                handler(payload)
            except (RuntimeError, ValueError, TypeError, OSError, LookupError, ArithmeticError, AttributeError):
                logger.exception("In-app notification handler %r failed", handler)


_default_dispatcher = NotificationDispatcher()


def register_notification_handler(handler: NotificationHandler) -> None:
    """Register an in-app callback to receive notification payloads."""
    _default_dispatcher.register(handler)


def unregister_notification_handler(handler: NotificationHandler) -> None:
    """Unregister a previously registered in-app notification callback."""
    _default_dispatcher.unregister(handler)


def clear_notification_handlers() -> None:
    """Remove all registered in-app notification callbacks (used on shutdown)."""
    _default_dispatcher.clear()


def send_desktop_notification(
    title: str,
    message: str,
    severity: str = "info",
    device_id: str | None = None,
    interactive: bool | None = None,
    dashboard_url: str = DEFAULT_DASHBOARD_URL,
    *,
    settings: Settings | None = None,
) -> None:
    """Dispatch an in-app notification payload to registered handlers."""
    del dashboard_url
    cfg = settings if settings is not None else get_settings()
    _default_dispatcher.dispatch(
        title,
        message,
        severity=severity,
        device_id=device_id,
        interactive=interactive,
        disabled=bool(cfg.disable_notifications),
    )
