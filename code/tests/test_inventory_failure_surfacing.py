"""A failed inventory enumeration must be surfaced, and the monitor heartbeat must say whether it can block.

Covers two integration gaps left between workstreams:
* ``get_connected_usb_devices`` swallowed ``InventoryEnumerationError`` and returned ``{}``, so a
  failed Windows enumeration was indistinguishable from "no USB devices attached".
* The monitor heartbeat carried no privilege or dry-run information, so ``/capabilities`` had to
  infer enforcement ability from the API process, which can differ from the monitor's.
"""

import json
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import Any

import pytest

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows inventory path only exists on Windows")


class _FakeRuntime:
    def __init__(self, service: Any) -> None:
        self.inventory_service = service
        self.last_inventory_error: dict[str, Any] | None = None


def _failed_result() -> Any:
    from usb_analyzer.device_monitor.windows import InventoryResult, InventoryStatus

    return InventoryResult(devices={}, status=InventoryStatus.ACCESS_DENIED, source="setupapi", errors=("denied",))


@windows_only
def test_failed_enumeration_is_recorded_not_reported_as_no_devices() -> None:
    from usb_analyzer.api.main import get_connected_usb_devices
    from usb_analyzer.device_monitor.windows import InventoryEnumerationError

    class _Failing:
        def list_devices(self) -> dict[str, Any]:
            raise InventoryEnumerationError(_failed_result())

    rt = _FakeRuntime(_Failing())
    assert get_connected_usb_devices(rt) == {}  # type: ignore[arg-type]
    assert rt.last_inventory_error is not None
    assert rt.last_inventory_error["status"] == "access_denied"
    assert rt.last_inventory_error["errors"] == ["denied"]


@windows_only
def test_successful_enumeration_clears_a_previous_failure() -> None:
    from usb_analyzer.api.main import get_connected_usb_devices

    class _Ok:
        def list_devices(self) -> dict[str, Any]:
            return {}

    rt = _FakeRuntime(_Ok())
    rt.last_inventory_error = {"status": "access_denied", "errors": ["stale"]}
    get_connected_usb_devices(rt)  # type: ignore[arg-type]
    assert rt.last_inventory_error is None


@windows_only
def test_unrelated_runtime_error_is_not_recorded_as_inventory_failure() -> None:
    """Only a real InventoryEnumerationError carries an inventory status."""
    from usb_analyzer.api.main import get_connected_usb_devices

    class _Boom:
        def list_devices(self) -> dict[str, Any]:
            raise RuntimeError("unrelated")

    rt = _FakeRuntime(_Boom())
    assert get_connected_usb_devices(rt) == {}  # type: ignore[arg-type]
    assert rt.last_inventory_error is None


def _run_one_heartbeat(tmp_path: Path, *, dry_run: bool) -> dict[str, Any]:
    from usb_analyzer.device_monitor.monitor import DeviceMonitor
    from usb_analyzer.policy.enforcement import MockDeviceBlocker
    from usb_analyzer.policy.engine import PolicyEngine
    from usb_analyzer.policy.models import PolicyMode
    from usb_analyzer.policy.store import WhitelistStore

    store = WhitelistStore(tmp_path / "hb.db")
    blocker = MockDeviceBlocker()
    blocker.dry_run = dry_run  # type: ignore[attr-defined]
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.BALANCED)

    stop = Event()
    calls = {"n": 0}

    class _Provider:
        def list_devices(self) -> dict[str, Any]:
            calls["n"] += 1
            if calls["n"] >= 2:
                stop.set()
            return {}

    monitor = DeviceMonitor(
        provider=_Provider(),
        event_sink=SimpleNamespace(add=lambda ev: ev),
        interval_seconds=0.01,
        policy_engine=engine,
    )
    monitor.run(stop, populate_initial=False)
    return json.loads(store.get_setting("monitor_heartbeat") or "{}")


def test_heartbeat_reports_privilege_and_dry_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import usb_analyzer.core.capabilities as cap

    monkeypatch.setattr(cap, "is_process_admin", lambda: True)
    hb = _run_one_heartbeat(tmp_path / "a", dry_run=True)
    assert hb["is_admin"] is True
    assert hb["enforcement_dry_run"] is True


def test_heartbeat_marks_a_non_elevated_live_enforcer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import usb_analyzer.core.capabilities as cap

    monkeypatch.setattr(cap, "is_process_admin", lambda: False)
    hb = _run_one_heartbeat(tmp_path / "b", dry_run=False)
    assert hb["is_admin"] is False
    assert hb["enforcement_dry_run"] is False


def test_heartbeat_privilege_probe_failure_is_not_assumed_admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If privilege cannot be determined it must read as not-admin, never as elevated."""
    import usb_analyzer.core.capabilities as cap

    def _raise() -> bool:
        raise OSError("cannot determine")

    monkeypatch.setattr(cap, "is_process_admin", _raise)
    hb = _run_one_heartbeat(tmp_path / "c", dry_run=False)
    assert hb["is_admin"] is False
