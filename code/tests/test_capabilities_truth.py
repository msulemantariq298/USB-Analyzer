"""Capability truth: no overclaims, dry-run is detection-only, heartbeat/inventory/discovery degrade honestly.

Everything here runs against fakes (patched platform/ctypes/pnputil/sysfs); nothing verifies real
Windows enforcement or real Linux sysfs writes.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from usb_analyzer.core import capabilities as cap
from usb_analyzer.core.capabilities import CapabilityState as S
from usb_analyzer.core.config import Settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.policy.store import WhitelistStore
from usb_analyzer.storage_scanner.signatures import SignatureEngine

PNPUTIL = r"C:\Windows\System32\pnputil.exe"


def _cfg(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "data_dir": tmp_path,
        "database_path": tmp_path / "usb_analyzer.db",
        "quarantine_dir": tmp_path / "quarantine",
        "log_dir": tmp_path / "logs",
        "spool_dir": tmp_path / "spool",
        "auth_token_path": tmp_path / ".api_token",
        "enforcement_dry_run": False,
    }
    values.update(overrides)
    cfg = Settings(**values)
    EventStore(cfg.database_path)
    return cfg


def _heartbeat(cfg: Settings, *, age: float = 0.0, status: str = "running", pid: int | None = None, **extra: Any) -> None:
    payload: dict[str, Any] = {
        "pid": os.getpid() if pid is None else pid,
        "status": status,
        "updated_at": (datetime.now(UTC) - timedelta(seconds=age)).isoformat(),
        "hid": {"status": "ACTIVE", "backend": "windows_raw_input", "per_device_attribution": True,
                "detail": "Raw Input pump running", "last_error": None},
    }
    payload.update(extra)
    WhitelistStore(cfg.database_path).set_setting("monitor_heartbeat", json.dumps(payload))


@pytest.fixture
def windows_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cap, "detect_os_platform", lambda: "windows")
    monkeypatch.setattr(cap, "_find_pnputil_path", lambda: PNPUTIL)
    monkeypatch.setattr(cap, "ctypes", SimpleNamespace(WinDLL=object(), WINFUNCTYPE=object(), Structure=object()))
    real = cap.importlib.util.find_spec
    monkeypatch.setattr(
        cap.importlib.util, "find_spec",
        lambda name: object() if name in {"wmi", "pythoncom", "win32com"} else real(name),
    )
    monkeypatch.setattr(cap, "is_process_admin", lambda: True)
    monkeypatch.setattr(
        cap, "probe_antivirus_capabilities",
        lambda: {"status": "UNAVAILABLE", "engine": "none", "detail": "none"},
    )


@pytest.fixture
def linux_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    sysfs = tmp_path / "sys_usb"
    sysfs.mkdir()
    inp = tmp_path / "dev_input"
    inp.mkdir()
    monkeypatch.setattr(cap, "detect_os_platform", lambda: "linux")
    monkeypatch.setattr(cap, "LINUX_USB_SYSFS_ROOT", sysfs)
    monkeypatch.setattr(cap, "LINUX_INPUT_DEV_DIR", inp)
    monkeypatch.setattr(cap, "is_process_admin", lambda: True)
    monkeypatch.setattr(cap.importlib.util, "find_spec", lambda name: object() if name in {"pyudev", "evdev"} else None)
    monkeypatch.setattr(
        cap, "probe_antivirus_capabilities",
        lambda: {"status": "UNAVAILABLE", "engine": "none", "detail": "none"},
    )
    return {"sysfs": sysfs, "input": inp}


def _collect(cfg: Settings, **kw: Any) -> cap.SystemCapabilities:
    return cap.collect_system_capabilities(
        settings=cfg, event_store=EventStore(cfg.database_path), policy_mode=kw.pop("policy_mode", "enforce"),
        signature_engine=SignatureEngine(), **kw,
    )


# --------------------------------------------------------------------------- wording / overclaims


def test_linux_enforcement_is_described_as_post_enumeration_not_pre_driver(
    tmp_path: Path, linux_host: dict[str, Path]
) -> None:
    caps = _collect(_cfg(tmp_path), monitor_active=True)
    enf = caps.enforcement
    assert enf.status == S.ACTIVE
    assert "pre-driver" not in enf.mechanism.lower()
    assert "post-enumeration" in enf.mechanism
    assert "not pre-driver" in enf.detail and "authorized_default=0" in enf.detail


def test_no_capability_text_advertises_kernel_level_or_pre_driver_protection(
    tmp_path: Path, windows_host: None
) -> None:
    caps = _collect(_cfg(tmp_path), monitor_active=True)
    for item in (caps.enforcement, caps.hid_monitoring, caps.device_monitoring, caps.quarantine):
        text = f"{item.mechanism} {item.detail}".lower()
        assert "kernel-level" not in text.replace("not pre-driver or kernel-level", "")
        for phrase in ("pre-driver", "kernel"):
            for hit in [i for i in range(len(text)) if text.startswith(phrase, i)]:
                assert "not" in text[max(0, hit - 20):hit], f"{phrase!r} claimed in: {text}"
    assert "post-connection" in caps.enforcement.detail


def test_audit_only_text_has_no_pre_driver_claim(tmp_path: Path, windows_host: None) -> None:
    caps = _collect(_cfg(tmp_path), policy_mode="audit_only", monitor_active=True)
    assert caps.enforcement.status == S.INACTIVE
    assert "pre-driver" not in caps.enforcement.detail.lower()


# --------------------------------------------------------------------------- dry-run


@pytest.mark.parametrize("host", ["windows_host", "linux_host"])
def test_dry_run_is_detection_only_never_active_enforcement(
    tmp_path: Path, request: pytest.FixtureRequest, host: str
) -> None:
    request.getfixturevalue(host)
    caps = _collect(_cfg(tmp_path, enforcement_dry_run=True), monitor_active=True)
    enf = caps.enforcement
    assert enf.status == S.INACTIVE
    assert enf.can_block_ports is False and enf.verified is False
    assert enf.metadata["enforcement_mode"] == "dry_run"
    assert enf.metadata["enforcement_status"] == "detection_only"
    assert "detection-only" in enf.detail
    assert enf.metadata["prerequisites_status"] == "ACTIVE"  # the prerequisites exist, but nothing is applied


def test_dry_run_off_with_prerequisites_is_active(tmp_path: Path, windows_host: None) -> None:
    caps = _collect(_cfg(tmp_path), monitor_active=True)
    assert caps.enforcement.status == S.ACTIVE and caps.enforcement.can_block_ports is True


# --------------------------------------------------------------------------- heartbeat truth


def test_monitor_heartbeat_drives_windows_hid_and_enforcement(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, is_admin=True)
    caps = _collect(cfg)
    assert caps.device_monitoring.status == S.ACTIVE
    assert caps.device_monitoring.metadata["monitor_state"] == "running"
    assert caps.hid_monitoring.status == S.ACTIVE and caps.hid_monitoring.verified is True
    assert caps.hid_monitoring.per_device_attribution is True
    assert caps.enforcement.status == S.ACTIVE
    assert caps.enforcement.metadata["automatic_enforcement"] == "monitor_running"
    assert caps.enforcement.metadata["monitor_is_admin"] is True


def test_unelevated_monitor_degrades_automatic_enforcement(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, is_admin=False)
    enf = _collect(cfg).enforcement
    assert enf.status == S.DEGRADED and enf.verified is False
    assert enf.metadata["automatic_enforcement"] == "monitor_not_elevated"
    assert "NOT elevated" in enf.detail


def test_monitor_dry_run_degrades_enforcement(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, is_admin=True, enforcement_dry_run=True)
    enf = _collect(cfg).enforcement
    assert enf.status == S.DEGRADED and enf.metadata["automatic_enforcement"] == "monitor_dry_run"


def test_stale_heartbeat_degrades_everything_that_depends_on_the_monitor(
    tmp_path: Path, windows_host: None
) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, age=300, is_admin=True)  # process alive (this test), heartbeat long stale
    caps = _collect(cfg)
    assert caps.device_monitoring.status == S.DEGRADED
    assert caps.device_monitoring.metadata["monitor_state"] == "stalled"
    assert "NOT confirmed running" in caps.device_monitoring.detail
    assert caps.hid_monitoring.status == S.DEGRADED and caps.hid_monitoring.verified is False
    assert caps.hid_monitoring.per_device_attribution is False
    assert caps.enforcement.metadata["automatic_enforcement"] == "monitor_not_running"


def test_crashed_or_stopped_monitor_is_inactive(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, status="stopped")
    caps = _collect(cfg)
    assert caps.hid_monitoring.status == S.INACTIVE
    assert caps.device_monitoring.status == S.DEGRADED
    _heartbeat(cfg, pid=999_999_998, age=300)  # crashed
    assert _collect(cfg).hid_monitoring.status == S.INACTIVE


def test_heartbeat_threshold_comes_from_settings(tmp_path: Path, windows_host: None) -> None:
    short = _cfg(tmp_path, monitor_heartbeat_max_age_seconds=2.0)
    _heartbeat(short, age=10)
    assert _collect(short).device_monitoring.metadata["monitor_state"] == "stalled"
    long = _cfg(tmp_path / "b", monitor_heartbeat_max_age_seconds=60.0)
    _heartbeat(long, age=10)
    assert _collect(long).device_monitoring.metadata["monitor_state"] == "running"


def test_hid_heartbeat_error_state_is_surfaced(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, hid={"status": "ERROR", "backend": "windows_raw_input", "detail": "hook thread died",
                         "last_error": "RegisterRawInputDevices failed", "per_device_attribution": False})
    hid = _collect(cfg).hid_monitoring
    assert hid.status == S.ERROR and hid.verified is False
    assert hid.metadata["last_error"] == "RegisterRawInputDevices failed"
    assert "hook thread died" in hid.detail


def test_hid_degraded_heartbeat_is_not_upgraded(tmp_path: Path, windows_host: None) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, hid={"status": "DEGRADED", "backend": "windows_raw_input", "detail": "attribution lost",
                         "per_device_attribution": True})
    hid = _collect(cfg).hid_monitoring
    assert hid.status == S.DEGRADED and hid.verified is False


def test_in_process_detector_last_error_is_reported(tmp_path: Path, windows_host: None) -> None:
    class _Detector:
        def get_capability_status(self) -> dict[str, Any]:
            return {"status": "DEGRADED", "backend": "windows_raw_input", "detail": "partial",
                    "is_monitoring": True, "last_error": "pump stalled", "per_device_attribution": False}

    hid = _collect(_cfg(tmp_path), hid_detector=_Detector(), monitor_active=True).hid_monitoring  # type: ignore[arg-type]
    assert hid.status == S.DEGRADED and "pump stalled" in hid.detail
    assert hid.metadata["is_monitoring"] is True and hid.metadata["last_error"] == "pump stalled"


def test_running_monitor_without_hid_report_is_never_active_or_attributed(
    tmp_path: Path, windows_host: None
) -> None:
    hid = _collect(_cfg(tmp_path), monitor_active=True).hid_monitoring
    assert hid.status == S.DEGRADED and hid.verified is False and hid.per_device_attribution is False


# --------------------------------------------------------------------------- Windows inventory status


def _inv(status: str, *, errors: tuple[str, ...] = ()) -> dict[str, Any]:
    from usb_analyzer.device_monitor.windows import InventoryResult, InventoryStatus

    return InventoryResult(devices={}, status=InventoryStatus(status), source="setupapi", errors=errors).to_dict()


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("complete", S.ACTIVE),
        ("no_devices", S.ACTIVE),
        ("fallback_used", S.DEGRADED),
        ("partial", S.DEGRADED),
        ("api_unavailable", S.UNAVAILABLE),
        ("access_denied", S.ERROR),
        ("device_query_failed", S.ERROR),
        ("failed", S.ERROR),
    ],
)
def test_windows_inventory_status_is_surfaced_not_hidden(
    tmp_path: Path, windows_host: None, status: str, expected: S
) -> None:
    item = _collect(_cfg(tmp_path), monitor_active=True, inventory_status=_inv(status, errors=("boom",))).device_monitoring
    assert item.status == expected
    assert item.metadata["inventory_status"] == status
    if expected not in (S.ACTIVE,):
        assert item.verified is False and status in item.detail


def test_no_inventory_result_yet_does_not_invent_a_failure(tmp_path: Path, windows_host: None) -> None:
    item = _collect(_cfg(tmp_path), monitor_active=True, inventory_status=None).device_monitoring
    assert item.status == S.ACTIVE and "inventory_status" not in item.metadata


def test_capabilities_endpoint_passes_the_last_inventory_result(
    tmp_path: Path, windows_host: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from usb_analyzer.api import main as api_main
    from usb_analyzer.core.config import get_settings

    class _Svc:
        last_enumeration_result = SimpleNamespace(to_dict=lambda: _inv("access_denied", errors=("denied",)))

        def close(self) -> None:
            return None

    rt = api_main.app.state.runtime
    monkeypatch.setattr(rt, "inventory_service", _Svc())
    monkeypatch.setattr(cap, "_probe_storage_scanner", lambda _e: cap.StorageScannerCapability(
        name="Storage Scanner", status=S.ACTIVE, mechanism="x", detail="x", verified=True))
    headers = {"X-API-Token": get_settings().auth_token_path.read_text(encoding="utf-8").strip()} \
        if get_settings().auth_token_path.is_file() else {}
    if not headers:
        from usb_analyzer.service import ensure_api_token

        headers = {"X-API-Token": ensure_api_token(get_settings().auth_token_path)}
    body = TestClient(api_main.app).get("/api/v1/capabilities", headers=headers).json()
    assert body["device_monitoring"]["status"] == "ERROR"
    assert body["device_monitoring"]["metadata"]["inventory_status"] == "access_denied"


# --------------------------------------------------------------------------- Linux discovery / evdev


def test_linux_discovery_degraded_and_unavailable_are_surfaced(
    tmp_path: Path, linux_host: dict[str, Path]
) -> None:
    cfg = _cfg(tmp_path)
    degraded = _collect(cfg, monitor_active=True, discovery_status={
        "status": "DEGRADED", "detail": "mount table unreadable", "mount_table_source": "unavailable"})
    assert degraded.device_monitoring.status == S.DEGRADED
    assert "mount table unreadable" in degraded.device_monitoring.detail
    assert degraded.device_monitoring.metadata["discovery_status"] == "DEGRADED"

    unavailable = _collect(cfg, monitor_active=True, discovery_status={"status": "UNAVAILABLE", "detail": "no sysfs"})
    assert unavailable.device_monitoring.status == S.UNAVAILABLE


def test_real_linux_probe_output_feeds_capabilities(tmp_path: Path, linux_host: dict[str, Path]) -> None:
    from usb_analyzer.device_monitor.linux import LinuxSysfsLayout, probe_linux_discovery_capability

    root = tmp_path / "fixture_root"
    (root / "sys" / "bus" / "usb" / "devices").mkdir(parents=True)
    (root / "dev" / "input").mkdir(parents=True)  # no event nodes, no /proc mount table
    probe = probe_linux_discovery_capability(LinuxSysfsLayout.under(root))
    assert probe["status"] in {"DEGRADED", "UNAVAILABLE"}  # mount table unreadable in the fixture
    item = _collect(_cfg(tmp_path), monitor_active=True, discovery_status=probe).device_monitoring
    assert item.status.value == probe["status"]
    assert item.metadata["discovery"]["status"] == probe["status"]


def test_linux_evdev_uses_readable_node_counts(tmp_path: Path, linux_host: dict[str, Path]) -> None:
    cfg = _cfg(tmp_path)
    _heartbeat(cfg, hid={"status": "ACTIVE", "backend": "linux_evdev", "per_device_attribution": True,
                         "detail": "evdev ok"})
    # Counts reported by the discovery probe: 1 of 3 nodes readable => cannot be ACTIVE.
    partial = _collect(cfg, discovery_status={"status": "DEGRADED", "input_event_nodes": 3,
                                              "input_event_nodes_readable": 1, "detail": "2 unreadable"})
    assert partial.hid_monitoring.status == S.DEGRADED and partial.hid_monitoring.verified is False
    assert partial.hid_monitoring.metadata["input_event_nodes_readable"] == 1
    assert "1 of 3" in partial.hid_monitoring.detail

    none_readable = _collect(cfg, discovery_status={"status": "DEGRADED", "input_event_nodes": 3,
                                                    "input_event_nodes_readable": 0})
    assert none_readable.hid_monitoring.status == S.UNAVAILABLE

    full = _collect(cfg, discovery_status={"status": "ACTIVE", "input_event_nodes": 3,
                                           "input_event_nodes_readable": 3})
    assert full.hid_monitoring.status == S.ACTIVE and full.hid_monitoring.verified is True


def test_linux_evdev_counts_fall_back_to_the_filesystem(
    tmp_path: Path, linux_host: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("event0", "event1"):
        (linux_host["input"] / name).write_text("", encoding="utf-8")
    real_access = os.access
    monkeypatch.setattr(
        cap.os, "access",
        lambda p, m: False if Path(p).name == "event1" else real_access(p, m),
    )
    hid = _collect(_cfg(tmp_path), monitor_active=True).hid_monitoring
    assert hid.metadata["input_event_nodes"] == 2 and hid.metadata["input_event_nodes_readable"] == 1
    assert hid.status == S.DEGRADED and hid.per_device_attribution is False


def test_capabilities_probe_is_strictly_read_only(tmp_path: Path, windows_host: None) -> None:
    root = tmp_path / "ro_probe"
    root.mkdir()
    cfg = Settings(
        data_dir=root,
        database_path=root / "usb_analyzer.db",
        quarantine_dir=root / "quarantine",
        log_dir=root / "logs",
        spool_dir=root / "spool",
        auth_token_path=root / ".api_token",
        enforcement_dry_run=False,
    )

    caps = cap.collect_system_capabilities(settings=cfg, policy_mode="enforce", monitor_active=False)
    assert not cfg.quarantine_dir.exists()
    assert not cfg.spool_dir.exists()
    assert not cfg.database_path.exists()
    assert caps.quarantine.status == S.ACTIVE
    assert caps.event_queue_health.spooled_events == 0

    from usb_analyzer.core.events import DeviceEvent
    from usb_analyzer.core.spool import OfflineEventSpool

    spool = OfflineEventSpool(cfg.spool_dir)
    spool.enqueue(DeviceEvent(device_id=r"USB\VID_1234&PID_5678\SP1", source="monitor", event_type="device.connected"))
    before_files = sorted(p.name for p in cfg.spool_dir.iterdir())
    caps2 = cap.collect_system_capabilities(settings=cfg, policy_mode="enforce", monitor_active=False)
    after_files = sorted(p.name for p in cfg.spool_dir.iterdir())
    assert caps2.event_queue_health.spooled_events == 1
    assert caps2.event_queue_health.status == S.DEGRADED
    assert after_files == before_files
