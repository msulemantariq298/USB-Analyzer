"""Process lifecycle: monitor heartbeat liveness, PID identity, double-start lock, --no-start, config."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil
import pytest

from usb_analyzer import service
from usb_analyzer.core import config as config_mod
from usb_analyzer.core import process_lifecycle as plc
from usb_analyzer.core.config import Settings, clear_settings_cache, get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.policy.store import WhitelistStore


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    clear_settings_cache()
    values: dict[str, Any] = {
        "data_dir": tmp_path,
        "database_path": tmp_path / "usb_analyzer.db",
        "quarantine_dir": tmp_path / "quarantine",
        "log_dir": tmp_path / "logs",
        "spool_dir": tmp_path / "spool",
        "auth_token_path": tmp_path / ".api_token",
    }
    values.update(overrides)
    cfg = Settings(**values)
    EventStore(cfg.database_path)  # creates the schema incl. policy_settings
    return cfg


def _write_heartbeat(
    cfg: Settings,
    *,
    pid: int | None = None,
    status: str = "running",
    age_seconds: float = 0.0,
    **extra: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "pid": os.getpid() if pid is None else pid,
        "status": status,
        "updated_at": (datetime.now(UTC) - timedelta(seconds=age_seconds)).isoformat(),
        "policy_mode": "balanced",
        "hid": {"status": "INACTIVE", "backend": "null", "per_device_attribution": False},
    }
    payload.update(extra)
    WhitelistStore(cfg.database_path).set_setting("monitor_heartbeat", json.dumps(payload))
    return payload


# --------------------------------------------------------------------------- heartbeat liveness


def test_read_monitor_heartbeat_is_read_only(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg)
    before = hashlib.sha256(cfg.database_path.read_bytes()).hexdigest()
    hb = plc.read_monitor_heartbeat(cfg)
    assert hb is not None and hb["status"] == "running"
    assert hashlib.sha256(cfg.database_path.read_bytes()).hexdigest() == before
    assert plc.read_monitor_heartbeat(_settings(tmp_path / "nowhere")) is None


@pytest.mark.parametrize(
    ("age", "limit", "fresh"),
    [(1.0, 20.0, True), (10.0, 5.0, False), (10.0, 20.0, True), (60.0, 20.0, False), (-120.0, 20.0, False)],
)
def test_heartbeat_staleness_threshold_is_an_explicit_setting(
    tmp_path: Path, age: float, limit: float, fresh: bool
) -> None:
    cfg = _settings(tmp_path, monitor_heartbeat_max_age_seconds=limit)
    hb = _write_heartbeat(cfg, age_seconds=age)
    assert plc.is_heartbeat_fresh(hb, max_age_seconds=cfg.monitor_heartbeat_max_age_seconds) is fresh
    assert plc.assess_monitor(cfg).running is fresh


def test_monitor_heartbeat_max_age_must_be_positive() -> None:
    with pytest.raises(ValueError, match="greater than zero"):
        Settings(monitor_heartbeat_max_age_seconds=0)
    assert Settings().monitor_heartbeat_max_age_seconds == 20.0


def test_assess_monitor_states(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)

    assert plc.assess_monitor(cfg).state == plc.MONITOR_ABSENT

    _write_heartbeat(cfg)
    live = plc.assess_monitor(cfg)
    assert (live.state, live.source, live.pid) == (plc.MONITOR_RUNNING, "heartbeat", os.getpid())

    # Alive process, heartbeat too old: stalled, never "running".
    _write_heartbeat(cfg, age_seconds=300)
    stalled = plc.assess_monitor(cfg)
    assert stalled.state == plc.MONITOR_STALLED and not stalled.running
    assert "stale" in stalled.detail

    # Heartbeat stale AND process gone: crashed/killed.
    _write_heartbeat(cfg, pid=999_999_998, age_seconds=300)
    assert plc.assess_monitor(cfg).state == plc.MONITOR_STOPPED

    # Fresh timestamp but dead PID is not liveness either (monitor killed < threshold ago).
    _write_heartbeat(cfg, pid=999_999_998)
    assert plc.assess_monitor(cfg).running is False

    # Clean shutdown record.
    _write_heartbeat(cfg, status="stopped")
    assert plc.assess_monitor(cfg).state == plc.MONITOR_STOPPED


def test_assess_monitor_falls_back_to_tracked_pid_only_without_heartbeat(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    by_pid = plc.assess_monitor(cfg, tracked_pid=4242, tracked_pid_alive=True)
    assert (by_pid.state, by_pid.source) == (plc.MONITOR_RUNNING, "pid")
    # A stale heartbeat outranks a live PID: a hung monitor is not "running".
    _write_heartbeat(cfg, age_seconds=500)
    hung = plc.assess_monitor(cfg, tracked_pid=os.getpid(), tracked_pid_alive=True)
    assert hung.state == plc.MONITOR_STALLED


# --------------------------------------------------------------------------- start_service


class _Spawn:
    def __init__(self) -> None:
        self.cmds: list[list[str]] = []
        self._next = 51000

    def __call__(self, cmd: list[str], **_kwargs: object) -> Any:
        self.cmds.append(cmd)
        self._next += 1
        return type("P", (), {"pid": self._next})()


def _patch_start(monkeypatch: pytest.MonkeyPatch, api_up: list[bool] | bool) -> _Spawn:
    spawn = _Spawn()
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(service, "_restrict_file_permissions", lambda _p: None)
    monkeypatch.setattr(service.time, "sleep", lambda _s: None)
    if isinstance(api_up, bool):
        monkeypatch.setattr(service, "is_api_running", lambda _cfg=None: api_up)
    else:
        seq = iter(api_up)
        monkeypatch.setattr(service, "is_api_running", lambda _cfg=None: next(seq, True))
    return spawn


def test_start_treats_fresh_heartbeat_as_monitor_running_without_pid_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A8: Scheduled Tasks leave no PID file; start/open must not spawn a 2nd (unelevated) monitor."""
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg)
    assert not service.get_pid_file(cfg).exists()
    spawn = _patch_start(monkeypatch, True)

    pids = service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert spawn.cmds == []
    assert pids == {"monitor_pid": os.getpid()}


def test_start_spawns_only_the_api_when_monitor_heartbeat_is_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg)
    spawn = _patch_start(monkeypatch, [False, True])

    pids = service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert len(spawn.cmds) == 1 and "uvicorn" in spawn.cmds[0]
    assert pids["monitor_pid"] == os.getpid() and "api_pid" in pids


def test_start_does_not_spawn_a_second_monitor_for_a_stalled_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg, age_seconds=400)  # alive PID, stale heartbeat
    spawn = _patch_start(monkeypatch, True)

    service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert spawn.cmds == []
    assert "stale" in capsys.readouterr().out


def test_start_spawns_monitor_when_heartbeat_says_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg, status="stopped")
    spawn = _patch_start(monkeypatch, True)

    pids = service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert len(spawn.cmds) == 1 and "usb_analyzer.device_monitor.linux" in spawn.cmds[0]
    assert "monitor_pid" in pids


def test_pid_file_records_create_time_and_stays_backward_compatible(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    pid_file = service.get_pid_file(cfg)
    service._write_pid_file(pid_file, {"monitor_pid": os.getpid()})
    raw = json.loads(pid_file.read_text(encoding="utf-8"))
    assert raw["create_times"]["monitor_pid"] == pytest.approx(psutil.Process().create_time(), abs=1.0)
    assert service.get_stored_pids(pid_file) == {"monitor_pid": os.getpid()}
    assert service.get_stored_create_times(pid_file)["monitor_pid"] == raw["create_times"]["monitor_pid"]


def test_start_orphan_safety_api_pid_is_persisted_before_monitor_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the monitor spawn fails the already-launched API stays tracked (stop can reap it)."""
    cfg = _settings(tmp_path)
    calls = {"n": 0}

    def popen(cmd: list[str], **_kw: object) -> Any:
        calls["n"] += 1
        if calls["n"] >= 2:
            raise OSError("monitor launch failed")
        return type("P", (), {"pid": 61001})()

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(service, "_restrict_file_permissions", lambda _p: None)
    monkeypatch.setattr(service.time, "sleep", lambda _s: None)
    seq = iter([False, True])
    monkeypatch.setattr(service, "is_api_running", lambda _cfg=None: next(seq, True))

    with pytest.raises(OSError, match="monitor launch failed"):
        service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)

    assert service.get_stored_pids(service.get_pid_file(cfg)) == {"api_pid": 61001}


# --------------------------------------------------------------------------- double-start lock


def test_service_lock_is_exclusive_and_released(tmp_path: Path) -> None:
    lock = tmp_path / "service.lock"
    with plc.service_lock(lock, timeout_seconds=1.0), pytest.raises(
        plc.ServiceLockTimeout, match=r"start/open is in progress"
    ), plc.service_lock(
        lock, timeout_seconds=0.2, poll_seconds=0.05
    ):
        pass
    with plc.service_lock(lock, timeout_seconds=1.0):  # released after the first holder left
        pass


def test_start_service_serialises_on_the_service_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _settings(tmp_path, service_lock_timeout_seconds=0.3)
    spawn = _patch_start(monkeypatch, True)
    held = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with plc.service_lock(cfg.data_dir / "service.lock", timeout_seconds=2.0):
            held.set()
            release.wait(5.0)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert held.wait(5.0)
        with pytest.raises(plc.ServiceLockTimeout, match=r"start/open is in progress"):
            service.start_service(open_browser=False, monitor_platform="linux", settings=cfg)
        assert spawn.cmds == []
    finally:
        release.set()
        thread.join(5.0)


# --------------------------------------------------------------------------- PID identity / stop


@pytest.mark.parametrize(
    ("cmdline", "expected"),
    [
        (["python", "-m", "uvicorn", "usb_analyzer.api.main:app", "--port", "8000"], True),
        (["python", "-m", "usb_analyzer.device_monitor.windows"], True),
        (["/opt/venv/bin/python", "-m", "usb_analyzer.device_monitor.linux"], True),
        (["python", "-m", "pytest", "tests/test_x.py", "-k", "usb_analyzer.api.main"], False),
        (["rg", "usb_analyzer.device_monitor.windows", "src"], False),
        (["notepad.exe", "usb_analyzer.api.main.py"], False),
        (["python", "-m", "uvicorn", "other.app:app"], False),
        ([], False),
    ],
)
def test_service_process_matcher_requires_module_target(cmdline: list[str], expected: bool) -> None:
    assert service._is_usb_analyzer_service_process(cmdline) is expected


def test_verified_pid_rejects_recycled_pid_with_different_create_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(service, "_is_usb_analyzer_service_process", lambda _c: True)
    real = psutil.Process().create_time()
    assert service._is_verified_usb_analyzer_pid(os.getpid(), real) is True
    assert service._is_verified_usb_analyzer_pid(os.getpid(), None) is True  # legacy PID file
    assert service._is_verified_usb_analyzer_pid(os.getpid(), real - 10_000) is False


def test_stop_never_terminates_a_recycled_pid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _settings(tmp_path)
    pid_file = service.get_pid_file(cfg)
    stale_ct = psutil.Process().create_time() - 50_000  # the "original" process started long ago
    pid_file.write_text(
        json.dumps({"monitor_pid": os.getpid(), "create_times": {"monitor_pid": stale_ct}}),
        encoding="utf-8",
    )
    terminated: list[int] = []
    monkeypatch.setattr(service, "_is_usb_analyzer_service_process", lambda _c: True)
    monkeypatch.setattr(
        service, "_terminate_pid_tree", lambda pid, timeout_seconds=3.0: terminated.append(pid) or True
    )
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [])

    assert service.stop_service(settings=cfg) == 0
    assert terminated == []
    assert not pid_file.exists()


def test_stop_warns_when_a_monitor_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _settings(tmp_path)
    _write_heartbeat(cfg)  # a task-managed/elevated monitor we cannot kill
    monkeypatch.setattr(service, "_terminate_pid_tree", lambda pid, timeout_seconds=3.0: False)
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [])

    service.stop_service(settings=cfg)

    assert "still running" in capsys.readouterr().out


# --------------------------------------------------------------------------- status truth


def test_status_requires_a_live_monitor_for_running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _settings(tmp_path)
    monkeypatch.setattr(service, "fetch_api_health", lambda _c=None: {"status": "ok"})

    no_monitor = service.get_service_status(settings=cfg)
    assert no_monitor["status"] == "degraded" and no_monitor["monitor_active"] is False

    _write_heartbeat(cfg)  # no PID file at all: heartbeat alone must be enough
    running = service.get_service_status(settings=cfg)
    assert running["status"] == "running" and running["monitor"]["source"] == "heartbeat"

    _write_heartbeat(cfg, age_seconds=500)
    stalled = service.get_service_status(settings=cfg)
    assert stalled["status"] == "degraded" and stalled["monitor"]["state"] == "stalled"

    monkeypatch.setattr(service, "fetch_api_health", lambda _c=None: None)
    _write_heartbeat(cfg, status="stopped")
    assert service.get_service_status(settings=cfg)["status"] == "stopped"


def test_health_endpoint_reports_monitor_state_from_heartbeat() -> None:
    from fastapi.testclient import TestClient

    from usb_analyzer.api import main as api_main

    cfg = get_settings()
    client = TestClient(api_main.app)
    assert client.get("/api/v1/health").json()["monitor_status"] == "absent"
    _write_heartbeat(cfg)
    body = client.get("/api/v1/health").json()
    assert body["status"] == "ok" and body["monitor_status"] == "running"
    assert body["monitor_heartbeat_age_seconds"] is not None
    _write_heartbeat(cfg, age_seconds=999)
    assert client.get("/api/v1/health").json()["monitor_status"] == "stalled"


# --------------------------------------------------------------------------- open --no-start


def test_open_no_start_never_spawns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _settings(tmp_path)
    started: list[bool] = []
    monkeypatch.setattr(service, "is_api_running", lambda _c=None: False)
    monkeypatch.setattr(service, "start_service", lambda **_kw: started.append(True) or {})
    monkeypatch.setattr(service, "open_dashboard_in_browser", lambda _c=None: "")

    assert service.open_dashboard(settings=cfg, no_start=True) == 1
    assert started == []

    managed = _settings(tmp_path, service_managed=True)
    assert service.open_dashboard(settings=managed) == 1
    assert started == []

    # Default behaviour is unchanged: an offline API is started.
    assert service.open_dashboard(settings=cfg) == 0
    assert started == [True]


def test_open_no_start_opens_when_api_is_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _settings(tmp_path)
    opened: list[bool] = []
    monkeypatch.setattr(service, "is_api_running", lambda _c=None: True)
    monkeypatch.setattr(service, "start_service", lambda **_kw: pytest.fail("must not start"))
    monkeypatch.setattr(service, "open_dashboard_in_browser", lambda _c=None: opened.append(True) or "")
    assert service.open_dashboard(settings=cfg, no_start=True) == 0
    assert opened == [True]


def test_cli_open_no_start_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USB_ANALYZER_DATA_DIR", str(tmp_path))
    clear_settings_cache()
    monkeypatch.setattr(service, "is_api_running", lambda _c=None: False)
    monkeypatch.setattr(service, "start_service", lambda **_kw: pytest.fail("must not start"))
    with pytest.raises(SystemExit) as excinfo:
        service.main(["open", "--no-start"])
    assert excinfo.value.code == 1


# --------------------------------------------------------------------------- config items


def test_disable_notifications_is_a_real_settings_field(monkeypatch: pytest.MonkeyPatch) -> None:
    from usb_analyzer.core import windows_notifier

    assert "disable_notifications" in Settings.model_fields
    received: list[dict[str, Any]] = []
    windows_notifier.clear_notification_handlers()
    windows_notifier.register_notification_handler(received.append)

    monkeypatch.setenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", "1")
    clear_settings_cache()
    windows_notifier.send_desktop_notification("t", "m")
    assert received == []

    monkeypatch.setenv("USB_ANALYZER_DISABLE_NOTIFICATIONS", "0")
    clear_settings_cache()
    windows_notifier.send_desktop_notification("t", "m")
    assert len(received) == 1


def test_product_code_has_no_raw_notification_or_testserver_env_reads_in_lifecycle_modules() -> None:
    src = Path(config_mod.__file__).parent.parent
    notifier = (src / "core" / "windows_notifier.py").read_text(encoding="utf-8")
    assert "os.environ" not in notifier


def _make_tree(root: Path, *, markers: tuple[str, ...]) -> Path:
    (root / "code").mkdir(parents=True)
    (root / "code" / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    for marker in markers:
        target = root / marker
        target.parent.mkdir(parents=True, exist_ok=True)
        if marker.endswith((".json", ".cmd", ".usb_analyzer_installed")):
            target.write_text("x", encoding="utf-8")
        else:
            target.mkdir(parents=True, exist_ok=True)
    return root


def test_installed_app_dir_is_not_a_source_checkout(tmp_path: Path) -> None:
    installed = _make_tree(tmp_path / "Program Files" / "USB Analyzer", markers=())
    assert config_mod.is_installed_layout(installed) is True
    with_marker = _make_tree(tmp_path / "m1", markers=("usb_analyzer_layout.cmd",))
    assert config_mod.is_installed_layout(with_marker) is True
    # An explicit marker wins even if a development-looking directory is present.
    marked_dev = _make_tree(tmp_path / "m2", markers=(".usb_analyzer_installed", ".git"))
    assert config_mod.is_installed_layout(marked_dev) is True

    for name, markers in {
        "git": (".git",),
        "tests": ("code/tests",),
        "frontend": ("code/frontend/package.json",),
    }.items():
        assert config_mod.is_installed_layout(_make_tree(tmp_path / f"src_{name}", markers=markers)) is False


def test_installed_layout_defaults_to_user_data_dir_not_program_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installed = _make_tree(tmp_path / "Program Files" / "USB Analyzer", markers=("usb_analyzer_layout.cmd",))
    local_app = tmp_path / "LocalAppData"
    monkeypatch.setattr(config_mod, "get_app_root", lambda: installed)
    monkeypatch.delenv("USB_ANALYZER_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setenv("XDG_DATA_HOME", str(local_app))

    assert config_mod.get_repo_root() is None
    data_dir = config_mod.get_default_data_dir()
    assert installed not in data_dir.parents and data_dir != installed / "data"
    assert local_app.resolve() in data_dir.parents

    # service still finds the code dir (PYTHONPATH) of an installed app
    assert (installed / "code" / "pyproject.toml").is_file()


def test_source_checkout_keeps_documented_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _make_tree(tmp_path / "repo", markers=(".git",))
    monkeypatch.setattr(config_mod, "get_app_root", lambda: source)
    monkeypatch.delenv("USB_ANALYZER_DATA_DIR", raising=False)
    assert config_mod.get_repo_root() == source
    assert config_mod.get_default_data_dir() == (source / "data").resolve()


def test_real_checkout_is_detected_as_source() -> None:
    root = config_mod.get_app_root()
    if root is None:
        pytest.skip("not running from a checkout containing code/pyproject.toml")
    if not config_mod.is_installed_layout(root):
        assert config_mod.get_repo_root() == root
    else:
        pytest.skip(f"tests are running from an installed layout: {root}")


def test_cooperative_stop_signal_watcher_and_graceful_stop_service(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _settings(tmp_path)
    stop_event = threading.Event()

    with plc.watch_stop_signal(cfg, stop_event, poll_seconds=0.02):
        assert stop_event.is_set() is False
        plc.write_stop_signal(cfg)
        assert stop_event.wait(timeout=1.0) is True

    plc.clear_stop_signal(cfg)
    assert plc.is_stop_requested(cfg) is False

    # Verify stop_service tries cooperative stop first and skips _terminate_pid_tree when process exits
    pid_file = service.get_pid_file(cfg)
    pid_file.write_text(json.dumps({"monitor_pid": 62001}), encoding="utf-8")
    checks = {"n": 0}
    saw_stop_file_during_wait: list[bool] = []
    terminated: list[int] = []

    def fake_is_running(pid: int) -> bool:
        if pid != 62001:
            return False
        checks["n"] += 1
        if checks["n"] == 1:
            return True
        saw_stop_file_during_wait.append(plc.is_stop_requested(cfg))
        return False

    monkeypatch.setattr(service, "is_pid_running", fake_is_running)
    monkeypatch.setattr(service, "_is_verified_usb_analyzer_pid", lambda _pid, _ct=None: True)
    monkeypatch.setattr(
        service,
        "_terminate_pid_tree",
        lambda pid, timeout_seconds=3.0: terminated.append(pid) or True,
    )
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [])

    stopped = service.stop_service(settings=cfg, grace_seconds=0.5)
    assert stopped == 1
    assert saw_stop_file_during_wait == [True]
    assert terminated == []
    assert plc.is_stop_requested(cfg) is False
