"""Native Windows Desktop Notifications for USB Analyzer.

Delivers clickable Windows 10/11 Toast notifications via WinRT
ToastNotificationManager:
- Clicking any notification opens the dashboard directly to the device details.
- Warning notifications include native "Block Device" and "Let It Run" buttons
  so the user can act immediately from the Windows notification banner.
"""

from __future__ import annotations

import html
import logging
import os
import urllib.parse
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_DASHBOARD_URL = "http://127.0.0.1:8000/"


def build_notification_urls(
    device_id: str | None = None,
    severity: str = "info",
    dashboard_url: str = DEFAULT_DASHBOARD_URL,
) -> dict[str, str]:
    """Construct deep-link dashboard URLs for toast click and action buttons.
    
    Routes through /open so if a dashboard tab is already open in the browser,
    it directs focus and executes actions in that existing tab without opening
    duplicate tabs. If no tab is open, /open redirects to open the dashboard tab.
    """
    base = dashboard_url.rstrip("/") + "/"
    open_base = f"{base}open"
    if not device_id:
        return {
            "inspect": open_base,
            "block": open_base,
            "allow": open_base,
        }

    encoded_id = urllib.parse.quote(device_id, safe="")
    is_warning = severity.lower() == "warning"
    inspect_url = f"{open_base}?inspect_device={encoded_id}"
    if is_warning:
        inspect_url += "&triage=1"

    return {
        "inspect": inspect_url,
        "block": f"{open_base}?toast_action=block&device_id={encoded_id}",
        "allow": f"{open_base}?toast_action=allow&device_id={encoded_id}",
    }


def build_toast_xml(
    title: str,
    message: str,
    severity: str = "info",
    device_id: str | None = None,
    interactive: bool | None = None,
    dashboard_url: str = DEFAULT_DASHBOARD_URL,
) -> str:
    """Build Windows ToastNotification XML with click-to-open and warning action buttons."""
    sev = severity.lower()
    is_warning = sev == "warning"
    is_critical = sev == "critical"
    show_warning_actions = (
        interactive if interactive is not None else (is_warning and bool(device_id))
    )

    urls = build_notification_urls(
        device_id=device_id,
        severity=sev,
        dashboard_url=dashboard_url,
    )

    esc_title = html.escape(title, quote=True)
    esc_message = html.escape(message, quote=True)
    esc_inspect = html.escape(urls["inspect"], quote=True)

    toast_attrs = f'launch="{esc_inspect}" activationType="protocol"'
    if show_warning_actions:
        toast_attrs += ' scenario="reminder"'
    elif is_critical:
        toast_attrs += ' duration="long"'

    if show_warning_actions and device_id:
        esc_block = html.escape(urls["block"], quote=True)
        esc_allow = html.escape(urls["allow"], quote=True)
        actions_xml = (
            "  <actions>\n"
            f'    <action content="Block Device" arguments="{esc_block}" activationType="protocol" />\n'
            f'    <action content="Let It Run" arguments="{esc_allow}" activationType="protocol" />\n'
            "  </actions>\n"
        )
    elif is_critical:
        actions_xml = (
            "  <actions>\n"
            f'    <action content="View Details" arguments="{esc_inspect}" activationType="protocol" />\n'
            "  </actions>\n"
        )
    else:
        btn_label = "View Details" if device_id else "Open Dashboard"
        actions_xml = (
            "  <actions>\n"
            f'    <action content="{btn_label}" arguments="{esc_inspect}" activationType="protocol" />\n'
            "  </actions>\n"
        )

    return (
        f"<toast {toast_attrs}>\n"
        "  <visual>\n"
        '    <binding template="ToastGeneric">\n'
        f"      <text>{esc_title}</text>\n"
        f"      <text>{esc_message}</text>\n"
        "    </binding>\n"
        "  </visual>\n"
        f"{actions_xml}"
        "</toast>"
    )


_notification_handlers: list[Any] = []


def register_notification_handler(handler: Any) -> None:
    """Register an in-app callback to receive notification payloads."""
    if handler not in _notification_handlers:
        _notification_handlers.append(handler)


def send_desktop_notification(
    title: str,
    message: str,
    severity: str = "info",
    device_id: str | None = None,
    interactive: bool | None = None,
    dashboard_url: str = DEFAULT_DASHBOARD_URL,
) -> None:
    """Dispatch an in-app styled notification without spawning Windows PowerShell toasts."""
    if os.environ.get("USB_ANALYZER_DISABLE_NOTIFICATIONS") == "1":
        return

    payload = {
        "title": title,
        "message": message,
        "severity": (severity or "info").lower(),
        "device_id": device_id,
        "interactive": interactive,
    }
    for handler in list(_notification_handlers):
        try:
            handler(payload)
        except Exception as exc:
            logger.debug("In-app notification handler failed: %s", exc)
