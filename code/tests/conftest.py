"""Global pytest fixtures ensuring isolated databases, temp auth tokens, and clean teardown."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_runtime_environment(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Path]:
    """Isolate every test run from repository SQLite databases, quarantine, logs, and notifications."""
    data_dir = tmp_path_factory.mktemp("usb_analyzer_test_data")
    db_path = data_dir / "usb_analyzer.db"
    quarantine_dir = data_dir / "quarantine"
    log_dir = data_dir / "logs"
    spool_dir = data_dir / "spool"
    token_path = data_dir / ".api_token"

    monkeypatch.setenv("USB_ANALYZER_DATA_DIR", str(data_dir))
    monkeypatch.setenv("USB_ANALYZER_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("USB_ANALYZER_QUARANTINE_DIR", str(quarantine_dir))
    monkeypatch.setenv("USB_ANALYZER_LOG_DIR", str(log_dir))
    monkeypatch.setenv("USB_ANALYZER_SPOOL_DIR", str(spool_dir))
    monkeypatch.setenv("USB_ANALYZER_AUTH_TOKEN_PATH", str(token_path))
    monkeypatch.setenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", "1")
    # Explicit test-only switches (no implicit PYTEST_CURRENT_TEST detection in product code).
    monkeypatch.setenv("USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN", "1")
    monkeypatch.setenv("USB_ANALYZER_ENFORCEMENT_DRY_RUN", "1")

    from usb_analyzer.core import config as config_mod
    from usb_analyzer.core.logging_config import close_managed_handlers
    from usb_analyzer.core.windows_notifier import clear_notification_handlers

    config_mod.clear_settings_cache()

    api_main = sys.modules.get("usb_analyzer.api.main")
    if api_main is not None and hasattr(api_main, "reconfigure_for_tests"):
        api_main.reconfigure_for_tests(data_dir=data_dir, db_path=db_path, token_path=token_path)

    yield data_dir

    api_main = sys.modules.get("usb_analyzer.api.main")
    if api_main is not None and hasattr(api_main, "_default_runtime"):
        api_main._default_runtime.close()
    clear_notification_handlers()
    close_managed_handlers()
    config_mod.clear_settings_cache()


def pytest_configure(config: pytest.Config) -> None:
    """Set isolated temp paths before test collection imports any backend module."""
    del config
    session_dir = Path(tempfile.mkdtemp(prefix="usb_analyzer_pytest_session_"))
    os.environ["USB_ANALYZER_DATA_DIR"] = str(session_dir)
    os.environ["USB_ANALYZER_DATABASE_PATH"] = str(session_dir / "session_init.db")
    os.environ["USB_ANALYZER_QUARANTINE_DIR"] = str(session_dir / "quarantine")
    os.environ["USB_ANALYZER_LOG_DIR"] = str(session_dir / "logs")
    os.environ["USB_ANALYZER_SPOOL_DIR"] = str(session_dir / "spool")
    os.environ["USB_ANALYZER_AUTH_TOKEN_PATH"] = str(session_dir / ".api_token")
    os.environ["USB_ANALYZER_DISABLE_NOTIFICATIONS"] = "1"
    os.environ["USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN"] = "1"
    os.environ["USB_ANALYZER_ENFORCEMENT_DRY_RUN"] = "1"
