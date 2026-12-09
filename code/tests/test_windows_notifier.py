from typing import Any

import pytest

from usb_analyzer.core import windows_notifier
from usb_analyzer.core.config import clear_settings_cache


def test_legacy_powershell_toast_xml_builders_removed() -> None:
    assert not hasattr(windows_notifier, "build_toast_xml")
    assert not hasattr(windows_notifier, "build_notification_urls")


def test_notification_pub_sub_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", raising=False)
    clear_settings_cache()  # disable_notifications is a cached Settings field
    windows_notifier.clear_notification_handlers()

    received: list[dict[str, Any]] = []

    def handler_a(payload: dict[str, Any]) -> None:
        received.append(payload)

    windows_notifier.register_notification_handler(handler_a)
    windows_notifier.register_notification_handler(handler_a)  # idempotent

    windows_notifier.send_desktop_notification(
        "Threat Detected",
        "BadUSB keystroke injection blocked",
        severity="CRITICAL",
        device_id=r"USB\VID_16C0&PID_05DF\001",
        interactive=False,
    )

    assert len(received) == 1
    assert received[0] == {
        "title": "Threat Detected",
        "message": "BadUSB keystroke injection blocked",
        "severity": "critical",
        "device_id": r"USB\VID_16C0&PID_05DF\001",
        "interactive": False,
    }

    windows_notifier.unregister_notification_handler(handler_a)
    windows_notifier.send_desktop_notification("Ignored", "After unregister")
    assert len(received) == 1


def test_notification_handler_failure_isolated_and_disable_flag_respected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    windows_notifier.clear_notification_handlers()
    delivered: list[str] = []

    def broken_handler(_payload: dict[str, Any]) -> None:
        raise RuntimeError("transient handler failure")

    def healthy_handler(payload: dict[str, Any]) -> None:
        delivered.append(str(payload["title"]))

    windows_notifier.register_notification_handler(broken_handler)
    windows_notifier.register_notification_handler(healthy_handler)

    # Disabled via env flag (default in pytest)
    monkeypatch.setenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", "1")
    clear_settings_cache()  # disable_notifications is a cached Settings field
    windows_notifier.send_desktop_notification("Suppressed", "Should not dispatch")
    assert delivered == []

    # Enabled -> broken handler does not prevent healthy handler from receiving
    monkeypatch.setenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", "0")
    clear_settings_cache()  # disable_notifications is a cached Settings field
    windows_notifier.send_desktop_notification("Delivered", "Should reach healthy handler")
    assert delivered == ["Delivered"]

    windows_notifier.clear_notification_handlers()
    windows_notifier.send_desktop_notification("After Clear", "No handlers left")
    assert delivered == ["Delivered"]
