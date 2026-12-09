"""Windows blocker result classification, ID validation and canonicalization (fake pnputil + probe)."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus
from usb_analyzer.policy import enforcement as enf
from usb_analyzer.policy.enforcement import (
    MockDeviceBlocker,
    WindowsPnpUtilBlocker,
    canonicalize_usb_parent_id,
    disable_device_with_result,
    enable_device_with_result,
    get_platform_blocker,
    is_enforceable_usb_device_id,
    is_valid_windows_usb_device_id,
)

DEV = r"USB\VID_0BDA&PID_0129\20100201396000000"


class FakeRun:
    """Fake subprocess.run recording argv; responds per pnputil verb."""

    def __init__(self, action: tuple[int, str] = (0, "Device disabled successfully."), enum: str = "") -> None:
        self.action = action
        self.enum = enum
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append((cmd, kwargs))
        if "/enum-devices" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=self.enum, stderr="")
        code, out = self.action
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr="")


def _install(monkeypatch: pytest.MonkeyPatch, run: FakeRun, probe_values: list[str | None]) -> list[str]:
    probes: list[str] = []
    values = list(probe_values)

    def fake_probe(device_id: str) -> str | None:
        probes.append(device_id)
        return values.pop(0) if len(values) > 1 else (values[0] if values else None)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(enf, "_probe_cfgmgr32_status", fake_probe)
    return probes


# ---------------------------------------------------------------------------------------
# Blocker result classification
# ---------------------------------------------------------------------------------------


def test_verified_disable_is_blocked_active_port_with_list_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeRun()
    _install(monkeypatch, run, ["disabled"])
    result = WindowsPnpUtilBlocker().disable_device_result(DEV)
    assert result.status == EnforcementStatus.BLOCKED_ACTIVE_PORT
    assert result.device_id == DEV
    assert "Verified Status: Disabled" in result.message
    cmd, kwargs = run.calls[0]
    assert isinstance(cmd, list) and cmd[1:] == ["/disable-device", DEV]
    assert "shell" not in kwargs
    assert WindowsPnpUtilBlocker().disable_device(DEV)[0] is True


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ((5, "Failed to disable device. Access is denied."), EnforcementStatus.BLOCK_REQUIRES_ELEVATION),
        ((0, "Failed to disable device:  X\nAccess is denied.\n"), EnforcementStatus.BLOCK_REQUIRES_ELEVATION),
        ((0, "Zugriff verweigert"), EnforcementStatus.BLOCK_REQUIRES_ELEVATION),
        ((3010, "Device disabled. System reboot is needed."), EnforcementStatus.BLOCK_REQUIRES_REBOOT),
        ((3010, ""), EnforcementStatus.BLOCK_REQUIRES_REBOOT),
        ((259, "No matching devices found."), EnforcementStatus.BLOCK_FAILED),
        ((1, "Failed to disable device."), EnforcementStatus.BLOCK_FAILED),
    ],
)
def test_disable_failure_classification(
    monkeypatch: pytest.MonkeyPatch, action: tuple[int, str], expected: EnforcementStatus
) -> None:
    run = FakeRun(action=action)
    _install(monkeypatch, run, ["disabled"])  # a later probe must not upgrade a failed command
    result = WindowsPnpUtilBlocker().disable_device_result(DEV)
    assert result.status == expected
    assert result.as_legacy_tuple()[0] is False
    assert len(run.calls) == 1  # no post-state probe via pnputil on failure


def test_success_without_verifiable_state_is_unverified(monkeypatch: pytest.MonkeyPatch) -> None:
    # cfgmgr32 unavailable and localized pnputil output without an English "Status:" line
    run = FakeRun(enum="ID d'instance : X\nÉtat : Désactivé\n")
    _install(monkeypatch, run, [None])
    result = WindowsPnpUtilBlocker().disable_device_result(DEV)
    assert result.status == EnforcementStatus.UNVERIFIED
    assert WindowsPnpUtilBlocker().disable_device(DEV)[0] is False

    # device vanished after the command: cannot claim it is blocked
    _install(monkeypatch, FakeRun(), ["missing"])
    assert WindowsPnpUtilBlocker().disable_device_result(DEV).status == EnforcementStatus.UNVERIFIED


def test_post_state_contradiction_is_unverified_like_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, FakeRun(), ["started"])
    result = WindowsPnpUtilBlocker().disable_device_result(DEV)
    assert result.status == EnforcementStatus.UNVERIFIED
    assert result.as_legacy_tuple()[0] is False
    assert "still reports status" in result.message.lower()

    run = FakeRun(enum="Instance ID: X\nStatus: Started\n")
    _install(monkeypatch, run, [None])
    assert WindowsPnpUtilBlocker().disable_device_result(DEV).status == EnforcementStatus.UNVERIFIED
    assert [c[0][1] for c in run.calls] == ["/disable-device", "/enum-devices"]


def test_dry_run_is_unverified_and_never_spawns(monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeRun()
    probes = _install(monkeypatch, run, ["started"])
    blocker = WindowsPnpUtilBlocker(dry_run=True)
    for result in (blocker.disable_device_result(DEV), blocker.enable_device_result(DEV)):
        assert result.status == EnforcementStatus.UNVERIFIED
        assert "dry-run" in result.message
    assert run.calls == [] and probes == []
    # Legacy tuple keeps reporting True for dry-run, matching LinuxSysfsBlocker (backward compatibility).
    assert blocker.disable_device(DEV)[0] is True
    assert blocker.disable_device_result(DEV).as_legacy_tuple()[0] is False


def test_invalid_id_is_unavailable_without_spawning(monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeRun()
    _install(monkeypatch, run, ["disabled"])
    for bad in (r"SCSI\DISK&VEN_NVME\4&1&0", r"C:\Windows", r"USB\VID_0BDA&PID_0129\X&&calc", ""):
        result = WindowsPnpUtilBlocker().disable_device_result(bad)
        assert result.status == EnforcementStatus.UNAVAILABLE
        assert "refused" in result.message.lower()
    assert run.calls == []


def test_spawn_errors_are_classified(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*_a: object, **_k: object) -> None:
        raise FileNotFoundError("pnputil")

    def denied(*_a: object, **_k: object) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(enf, "_probe_cfgmgr32_status", lambda _d: None)
    monkeypatch.setattr(subprocess, "run", missing)
    assert WindowsPnpUtilBlocker().disable_device_result(DEV).status == EnforcementStatus.UNAVAILABLE
    monkeypatch.setattr(subprocess, "run", denied)
    assert WindowsPnpUtilBlocker().disable_device_result(DEV).status == EnforcementStatus.BLOCK_REQUIRES_ELEVATION


def test_enable_result_classification(monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeRun(action=(0, "Device enabled successfully."))
    _install(monkeypatch, run, ["disabled", "started"])
    result = WindowsPnpUtilBlocker().enable_device_result(DEV)
    assert result.status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT
    assert run.calls[0][0][1:] == ["/enable-device", DEV]

    _install(monkeypatch, FakeRun(action=(5, "Access is denied.")), ["disabled"])
    assert WindowsPnpUtilBlocker().enable_device_result(DEV).status == EnforcementStatus.UNBLOCK_FAILED

    _install(monkeypatch, FakeRun(action=(0, "ok")), ["disabled", "disabled"])
    assert WindowsPnpUtilBlocker().enable_device_result(DEV).status == EnforcementStatus.UNVERIFIED

    _install(monkeypatch, FakeRun(), ["disconnected"])
    assert WindowsPnpUtilBlocker().enable_device_result(DEV).status == EnforcementStatus.UNBLOCK_FAILED

    _install(monkeypatch, FakeRun(action=(3010, "reboot required")), ["disabled"])
    assert WindowsPnpUtilBlocker().enable_device_result(DEV).status == EnforcementStatus.UNVERIFIED


def test_result_helpers_cover_legacy_only_and_contract_blockers() -> None:
    """Explicit fakes (no unittest.Mock auto-attributes) for both blocker shapes."""
    mock = MockDeviceBlocker()
    assert disable_device_with_result(mock, DEV).status == EnforcementStatus.BLOCKED_ACTIVE_PORT
    assert DEV in mock.blocked_devices
    assert enable_device_with_result(mock, DEV).status == EnforcementStatus.UNBLOCKED_ACTIVE_PORT

    legacy_only = SimpleNamespace(disable_device=lambda _d: (False, "Access is denied"), enable_device=lambda _d: (True, "ok"))
    assert disable_device_with_result(legacy_only, DEV).status == EnforcementStatus.BLOCK_REQUIRES_ELEVATION
    assert isinstance(enable_device_with_result(legacy_only, DEV), EnforcementResult)
    assert isinstance(get_platform_blocker(dry_run=True).disable_device_result(DEV), EnforcementResult)


# ---------------------------------------------------------------------------------------
# Identifier validation
# ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "good",
    [
        r"USB\VID_0951&PID_1666\SN_DRIVE_A",
        r"USB\VID_046D&PID_C31C\6&1111111&0&1",
        r"USB\VID_046D&PID_C31C&MI_00\7&AAAA&0&0000",
        r"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\4C530001231122115091&0",
        "  USB\\VID_0951&PID_1666\\SN1  ",
        "USB/1-1.2/VID_0951&PID_1666/SN1",
        "1-3",
    ],
)
def test_enforceable_accepts_canonical_ids(good: str) -> None:
    assert is_enforceable_usb_device_id(good) is True


@pytest.mark.parametrize(
    "bad",
    [
        "C:\\",
        r"C:\Windows\System32",
        r"USB\VID_1234\..\EVIL",
        r"USB\VID_0951&PID_1666\SN&&calc",
        r'USB\VID_0951&PID_1666\SN"quoted',
        r"USB\VID_0951&PID_1666\SN'q",
        r"USB\VID_0951&PID_1666\SN;del",
        r"USB\VID_0951&PID_1666\SN|calc",
        r"USB\VID_0951&PID_1666\SN %COMSPEC%",
        r"USB\VID_0951&PID_1666\SN`x",
        r"USB\VID_0951&PID_1666\SN\EXTRA",
        "USB\\VID_0951&PID_1666\\SN\x00",
        "USB\\VID_0951&PID_1666\\SNé",
        "USB\\VID_0951&PID_1666\\" + "A" * 200,
        "USB/1-1/" + "A" * 600,
        r"USB\ROOT_HUB30\4&24F1D31E&6&0",
        r"USB\NOT_A_VIDPID\1",
        r"SCSI\DISK&VEN_SAMSUNG&PROD_T7\7&1&0&000000",
        r"PCI\VEN_10DE&DEV_2684\4&12345&0&0008",
        "",
    ],
)
def test_enforceable_rejects_malformed_and_injection_ids(bad: str) -> None:
    assert is_enforceable_usb_device_id(bad) is False
    assert is_valid_windows_usb_device_id(bad) is False


# ---------------------------------------------------------------------------------------
# canonicalize_usb_parent_id
# ---------------------------------------------------------------------------------------


PARENT = r"USB\VID_04E8&PID_61F5\S6XNNS0T12345"
UASP = r"SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\7&2A12B34&0&000000"
STOR = r"USBSTOR\DISK&VEN_K&PROD_DT\SN1&0"
MI = r"USB\VID_04E8&PID_61F5&MI_00\7&1&0&0000"
HID = r"HID\VID_04E8&PID_61F5&MI_00\8&1&0&0000"


def _inventory() -> dict[str, object]:
    return {
        PARENT: SimpleNamespace(device_id=PARENT, parent_device_id=None, provenance={"child_device_ids": f"{MI}|{HID}"}),
        UASP: SimpleNamespace(device_id=UASP, parent_device_id=PARENT, provenance={"canonical_usb_id": PARENT}),
        STOR: {"device_id": STOR, "parent_device_id": MI, "provenance": {"canonical_usb_id": PARENT}},
    }


@pytest.fixture
def no_live_lookup(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    monkeypatch.setattr(enf, "_live_usb_parent_lookup", lambda dev: calls.append(dev))
    return calls


def test_canonicalize_children_via_inventory(no_live_lookup: list[str]) -> None:
    inv = _inventory()
    assert canonicalize_usb_parent_id(PARENT) == PARENT
    for child in (UASP, STOR, MI, HID, UASP.lower()):
        assert canonicalize_usb_parent_id(child, inventory=inv) == PARENT
    assert no_live_lookup == []


def test_canonicalize_unknown_child_returns_none_or_live_parent(
    monkeypatch: pytest.MonkeyPatch, no_live_lookup: list[str]
) -> None:
    assert canonicalize_usb_parent_id(UASP) is None
    assert no_live_lookup == [UASP]

    monkeypatch.setattr(enf, "_live_usb_parent_lookup", lambda _d: MI)  # live walk must not return an interface
    assert canonicalize_usb_parent_id(UASP) is None
    monkeypatch.setattr(enf, "_live_usb_parent_lookup", lambda _d: PARENT)
    assert canonicalize_usb_parent_id(UASP) == PARENT


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "",
        "C:\\",
        r"SCSI\DISK&VEN_X\1&&calc",
        r'HID\VID_1&"x\1',
        r"PCI\VEN_10DE&DEV_2684\4&1&0",
        r"USB\ROOT_HUB30\4&1&0",
        r"SCSI\..\X\Y",
        "SCSI\\DISK\\" + "A" * 300,
    ],
)
def test_canonicalize_rejects_bad_input_without_lookup(bad: object, no_live_lookup: list[str]) -> None:
    assert canonicalize_usb_parent_id(bad, inventory=_inventory()) is None  # type: ignore[arg-type]
    assert no_live_lookup == []


def test_canonicalize_linux_ids_pass_through(no_live_lookup: list[str]) -> None:
    assert canonicalize_usb_parent_id(" USB/1-1.2/VID_0951&PID_1666/SN ") == "USB/1-1.2/VID_0951&PID_1666/SN"
    assert canonicalize_usb_parent_id("2-4") == "2-4"


def test_windows_blocker_explicit_status_probe_and_no_subprocess_module_magic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit status_probe injects post-state verification without __module__ inspection."""
    seen: list[str] = []
    run = FakeRun()
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(
        enf,
        "_probe_cfgmgr32_status",
        lambda _d: (_ for _ in ()).throw(AssertionError("default probe should not be called")),
    )

    blocker = WindowsPnpUtilBlocker(status_probe=lambda d: (seen.append(d) or "disabled"))
    result = blocker.disable_device_result(DEV)
    assert result.status == EnforcementStatus.BLOCKED_ACTIVE_PORT
    assert seen == [DEV]

    # Verify _probe_cfgmgr32_status itself no longer inspects subprocess.run.__module__
    monkeypatch.undo()
    monkeypatch.setattr(subprocess, "run", FakeRun())
    monkeypatch.setattr(enf.os, "name", "nt")

    class _FakeCfgMgr32:
        def CM_Locate_DevNodeW(self, devinst_ref: object, _dev_id: str, _flags: int) -> int:
            devinst_ref._obj.value = 42  # type: ignore[attr-defined]
            return 0

        def CM_Get_DevNode_Status(self, status_ref: object, problem_ref: object, _devinst: int, _flags: int) -> int:
            status_ref._obj.value = enf._DN_HAS_PROBLEM  # type: ignore[attr-defined]
            problem_ref._obj.value = enf._CM_PROB_DISABLED  # type: ignore[attr-defined]
            return 0

    monkeypatch.setattr(enf, "_get_cfgmgr32", lambda: _FakeCfgMgr32())
    assert enf._probe_cfgmgr32_status(DEV) == "disabled"
