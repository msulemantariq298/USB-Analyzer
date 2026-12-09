from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import psutil
import pytest

from usb_analyzer import service
from usb_analyzer.core.config import clear_settings_cache, get_settings


def test_ensure_api_token_bootstraps_and_reuses_token(tmp_path: Path) -> None:
    token_path = tmp_path / "nested" / ".api_token"
    first = service.ensure_api_token(token_path)
    assert len(first) >= 16
    assert token_path.read_text(encoding="utf-8").strip() == first

    second = service.ensure_api_token(token_path)
    assert second == first


def test_get_monitor_module_selects_platform() -> None:
    assert service.get_monitor_module("win32") == "usb_analyzer.device_monitor.windows"
    assert service.get_monitor_module("windows") == "usb_analyzer.device_monitor.windows"
    assert service.get_monitor_module("linux") == "usb_analyzer.device_monitor.linux"
    with pytest.raises(RuntimeError, match="Unsupported platform"):
        service.get_monitor_module("darwin")


def test_tasklist_csv_exact_pid_match_prevents_substring_false_positives() -> None:
    csv_out = '"python.exe","12345","Console","1","24,123 K"\n'
    assert service._parse_tasklist_csv_has_pid(csv_out, 12345) is True
    assert service._parse_tasklist_csv_has_pid(csv_out, 123) is False
    assert service._parse_tasklist_csv_has_pid("INFO: No tasks are running.", 123) is False


def test_is_pid_running_for_current_and_invalid_pids() -> None:
    assert service.is_pid_running(os.getpid()) is True
    assert service.is_pid_running(0) is False
    assert service.is_pid_running(-10) is False
    assert service.is_pid_running(999_999_999) is False


def test_start_service_bootstraps_token_closes_handles_and_tracks_pids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("USB_ANALYZER_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("USB_ANALYZER_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("USB_ANALYZER_AUTH_TOKEN_PATH", str(tmp_path / ".api_token"))
    clear_settings_cache()
    cfg = get_settings()

    spawned_cmds: list[list[str]] = []
    fake_pids = iter([40101, 40202])

    class FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid

    def fake_popen(cmd: list[str], **kwargs: object) -> FakeProc:
        spawned_cmds.append(cmd)
        # Ensure parent log handle passed to Popen is open during Popen only
        stdout_obj = kwargs.get("stdout")
        assert stdout_obj is not None and not getattr(stdout_obj, "closed", True)
        return FakeProc(next(fake_pids))

    health_checks = iter([False, True])
    monkeypatch.setattr(service, "_restrict_file_permissions", lambda _path: None)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(service, "is_api_running", lambda _cfg=None: next(health_checks, True))
    monkeypatch.setattr(service.time, "sleep", lambda _s: None)

    pids = service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert pids == {"api_pid": 40101, "monitor_pid": 40202}
    assert cfg.auth_token_path.is_file()
    assert len(cfg.auth_token_path.read_text(encoding="utf-8").strip()) >= 16
    assert any("uvicorn" in cmd for cmd in spawned_cmds)
    assert any("usb_analyzer.device_monitor.linux" in cmd for cmd in spawned_cmds)

    pid_file = service.get_pid_file(cfg)
    assert json.loads(pid_file.read_text(encoding="utf-8")) == pids


def test_stop_service_and_status_cli_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("USB_ANALYZER_DATA_DIR", str(tmp_path))
    clear_settings_cache()
    cfg = get_settings()

    pid_file = service.get_pid_file(cfg)
    pid_file.write_text(json.dumps({"api_pid": 55501, "monitor_pid": 55502}), encoding="utf-8")

    terminated: list[int] = []
    monkeypatch.setattr(service, "is_pid_running", lambda pid: pid in (55501, 55502))
    monkeypatch.setattr(
        service,
        "_is_verified_usb_analyzer_pid",
        lambda pid, _ct=None: pid in (55501, 55502),
    )
    monkeypatch.setattr(
        service,
        "_terminate_pid_tree",
        lambda pid, timeout_seconds=3.0: terminated.append(pid) or True,
    )
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [])

    killed = service.stop_service(settings=cfg)
    assert killed == 2
    assert terminated == [55501, 55502]
    assert not pid_file.exists()

    # Clear stop_service banner output before testing status --json output
    capsys.readouterr()

    monkeypatch.setattr(service, "fetch_api_health", lambda _cfg=None: {"status": "ok", "schema_version": 2})
    service.main(["status", "--json"])
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["api_active"] is True
    assert parsed["api_health"]["schema_version"] == 2


def test_config_ipv6_api_base_url_formatting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AUD-DEPLOY-001: IPv6 hosts are bracketed cleanly in computed api_base_url."""
    from usb_analyzer.core.config import Settings

    monkeypatch.delenv("USB_ANALYZER_API_BASE_URL", raising=False)
    monkeypatch.delenv("USB_ANALYZER_API_HOST", raising=False)
    monkeypatch.delenv("USB_ANALYZER_API_PORT", raising=False)

    cfg_bare = Settings(_env_file=None, data_dir=tmp_path / "d1", api_host="::1", api_port=8443)
    assert cfg_bare.api_base_url == "http://[::1]:8443"

    cfg_bracketed = Settings(_env_file=None, data_dir=tmp_path / "d2", api_host="[::1]", api_port=9001)
    assert cfg_bracketed.api_base_url == "http://[::1]:9001"

    cfg_explicit = Settings(
        _env_file=None,
        data_dir=tmp_path / "d3",
        api_host="::1",
        api_port=8443,
        api_base_url="http://localhost:8443",
    )
    assert cfg_explicit.api_base_url == "http://localhost:8443"


def test_loopback_guards_launch_ticket_and_corrupt_token_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from usb_analyzer.core.config import Settings

    # Corrupt/short token is atomically replaced with a valid token
    token_path = tmp_path / ".api_token"
    token_path.write_text("short", encoding="utf-8")
    repaired = service.ensure_api_token(token_path)
    assert len(repaired) >= 16
    assert token_path.read_text(encoding="utf-8").strip() == repaired

    # Non-loopback URL is rejected before any network call
    assert service._is_loopback_http_url("http://[::1]:8000/api/v1/health") is True
    assert service._is_loopback_http_url("http://127.0.0.1:8000/api/v1/health") is True
    assert service._is_loopback_http_url("https://localhost:8443/") is True
    assert service._is_loopback_http_url("ftp://127.0.0.1/file") is False
    assert service._is_loopback_http_url("http://evil.example:8000/") is False

    monkeypatch.delenv("USB_ANALYZER_API_BASE_URL", raising=False)
    monkeypatch.delenv("USB_ANALYZER_API_HOST", raising=False)
    monkeypatch.delenv("USB_ANALYZER_API_PORT", raising=False)

    remote_cfg = Settings(
        _env_file=None,
        data_dir=tmp_path / "remote",
        auth_token_path=token_path,
        api_base_url="http://evil.example:8000",
    )
    assert service.fetch_api_health(remote_cfg) is None
    assert service.request_launch_ticket(remote_cfg) is None

    local_cfg = Settings(
        _env_file=None,
        data_dir=tmp_path / "local",
        auth_token_path=token_path,
        api_host="::1",
        api_port=8443,
    )
    # Rejects malformed ticket characters or non-200 responses
    monkeypatch.setattr(
        service.httpx,
        "post",
        lambda *_a, **_k: SimpleNamespace(status_code=200, json=lambda: {"ticket": "bad#ticket"}),
    )
    assert service.request_launch_ticket(local_cfg) is None
    assert service.get_launch_url(local_cfg) == "http://[::1]:8443/"

    # Valid ticket is placed only in URL fragment
    monkeypatch.setattr(
        service.httpx,
        "post",
        lambda *_a, **_k: SimpleNamespace(status_code=200, json=lambda: {"ticket": "valid_ticket_123"}),
    )
    opened: list[str] = []
    monkeypatch.setattr(service.webbrowser, "open", lambda url: opened.append(url) or True)
    plain = service.open_dashboard_in_browser(local_cfg)
    assert plain == "http://[::1]:8443/"
    assert opened == ["http://[::1]:8443/#launch=valid_ticket_123"]
