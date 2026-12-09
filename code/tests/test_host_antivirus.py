"""Host antivirus CLI discovery, PATH-hijack defense, and scan coverage tests (AUD-SCAN-003)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from usb_analyzer.storage_scanner import analyzer as analyzer_mod
from usb_analyzer.storage_scanner import scanner as scanner_mod
from usb_analyzer.storage_scanner.analyzer import (
    ScanLimits,
    _find_windows_defender_cli,
    run_host_antivirus_scan,
)
from usb_analyzer.storage_scanner.scanner import scan_path
from usb_analyzer.storage_scanner.signatures import SignatureEngine


def test_find_windows_defender_cli_ignores_path_hijack_and_uses_numeric_semver(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hijack_dir = tmp_path / "attacker_path"
    hijack_dir.mkdir()
    fake_mp = hijack_dir / "MpCmdRun.exe"
    fake_mp.write_bytes(b"evil")

    prog_data = tmp_path / "ProgramData"
    prog_files = tmp_path / "ProgramFiles"
    platform_dir = prog_data / "Microsoft" / "Windows Defender" / "Platform"
    old_ver = platform_dir / "4.9.10586.0-0"
    new_ver = platform_dir / "4.18.24090.11-0"
    bogus_ver = platform_dir / "not-a-version"
    pf_def = prog_files / "Windows Defender"
    for d in (old_ver, new_ver, bogus_ver, pf_def):
        d.mkdir(parents=True)
        (d / "MpCmdRun.exe").write_bytes(b"mz")

    monkeypatch.setenv("PATH", f"{hijack_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("PROGRAMDATA", str(prog_data))
    monkeypatch.setenv("PROGRAMFILES", str(prog_files))
    monkeypatch.delenv("PROGRAMW6432", raising=False)

    # Even with fake MpCmdRun.exe first on PATH, only trusted Platform semver is chosen.
    found = _find_windows_defender_cli()
    assert found == new_ver / "MpCmdRun.exe"

    # Removing Platform falls back to ProgramFiles\Windows Defender\MpCmdRun.exe (still not PATH).
    for d in (old_ver, new_ver):
        (d / "MpCmdRun.exe").unlink()
    assert _find_windows_defender_cli() == pf_def / "MpCmdRun.exe"

    # Removing ProgramFiles binary yields None (attacker PATH binary is never returned).
    (pf_def / "MpCmdRun.exe").unlink()
    assert _find_windows_defender_cli() is None


def test_find_windows_defender_cli_rejects_reparse_points(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prog_data = tmp_path / "ProgramData"
    prog_files = tmp_path / "ProgramFiles"
    ver_dir = prog_data / "Microsoft" / "Windows Defender" / "Platform" / "4.18.24090.11-0"
    ver_dir.mkdir(parents=True)
    exe = ver_dir / "MpCmdRun.exe"
    exe.write_bytes(b"mz")

    monkeypatch.setenv("PROGRAMDATA", str(prog_data))
    monkeypatch.setenv("PROGRAMFILES", str(prog_files))
    monkeypatch.delenv("PROGRAMW6432", raising=False)

    real_lstat = Path.lstat

    def fake_lstat(self: Path) -> object:
        if self == exe:
            return SimpleNamespace(st_mode=0o100755, st_file_attributes=0x400)
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    assert _find_windows_defender_cli() is None


@pytest.mark.parametrize(
    ("returncode", "stdout", "exc", "expected_status", "expected_malicious"),
    [
        (0, "No threats found", None, "clean", False),
        (2, "Threat detected: Trojan:Win32/Test", None, "malicious", True),
        (1, "Engine failure", None, "error", False),
        (0, "", subprocess.TimeoutExpired(cmd="MpCmdRun.exe", timeout=5.0), "timeout", False),
        (0, "", OSError(5, "Access denied"), "error", False),
    ],
)
def test_run_host_antivirus_scan_windows_defender_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    returncode: int,
    stdout: str,
    exc: Exception | None,
    expected_status: str,
    expected_malicious: bool,
) -> None:
    target = tmp_path / "sample.exe"
    target.write_bytes(b"MZ" + b"\x00" * 64)
    fake_cli = tmp_path / "MpCmdRun.exe"
    fake_cli.write_bytes(b"cli")

    monkeypatch.setattr(analyzer_mod, "_is_windows_host", lambda: True)
    monkeypatch.setattr(analyzer_mod, "_find_windows_defender_cli", lambda: fake_cli)

    def fake_run(*_args: object, **_kwargs: object) -> SimpleNamespace:
        if exc is not None:
            raise exc
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(analyzer_mod.subprocess, "run", fake_run)

    res = run_host_antivirus_scan(target, timeout_seconds=5.0)
    assert res["engine"] == "windows_defender"
    assert res["status"] == expected_status
    assert res["malicious"] is expected_malicious


def test_run_host_antivirus_scan_unavailable_and_missing_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "does_not_exist.exe"
    assert run_host_antivirus_scan(missing)["status"] == "error"

    target = tmp_path / "sample.exe"
    target.write_bytes(b"data")

    monkeypatch.setattr(analyzer_mod, "_is_windows_host", lambda: True)
    monkeypatch.setattr(analyzer_mod, "_find_windows_defender_cli", lambda: None)
    win_unavail = run_host_antivirus_scan(target)
    assert win_unavail == {
        "engine": "windows_defender",
        "status": "unavailable",
        "malicious": False,
        "detail": "MpCmdRun.exe not found",
    }


@pytest.mark.parametrize(
    ("clam_bin", "returncode", "stdout", "exc", "expected_status", "expected_malicious"),
    [
        (None, 0, "", None, "unavailable", False),
        ("/usr/bin/clamscan", 0, "", None, "clean", False),
        ("/usr/bin/clamscan", 1, "sample.exe: Win.Test.EICAR_HDB-1 FOUND", None, "malicious", True),
        ("/usr/bin/clamscan", 2, "LibClamAV Error", None, "error", False),
        ("/usr/bin/clamscan", 0, "", subprocess.TimeoutExpired(cmd="clamscan", timeout=5.0), "timeout", False),
        ("/usr/bin/clamscan", 0, "", OSError(2, "exec failed"), "error", False),
    ],
)
def test_run_host_antivirus_scan_clamav_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    clam_bin: str | None,
    returncode: int,
    stdout: str,
    exc: Exception | None,
    expected_status: str,
    expected_malicious: bool,
) -> None:
    target = tmp_path / "sample.exe"
    target.write_bytes(b"data")

    monkeypatch.setattr(analyzer_mod, "_is_windows_host", lambda: False)
    monkeypatch.setattr(
        analyzer_mod.shutil,
        "which",
        lambda name: clam_bin if name == "clamscan" else None,
    )

    def fake_run(*_args: object, **_kwargs: object) -> SimpleNamespace:
        if exc is not None:
            raise exc
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(analyzer_mod.subprocess, "run", fake_run)

    res = run_host_antivirus_scan(target, timeout_seconds=5.0)
    assert res["engine"] == "clamav"
    assert res["status"] == expected_status
    assert res["malicious"] is expected_malicious


@pytest.mark.parametrize("status", ["error", "timeout", "unavailable"])
def test_scanner_records_coverage_gap_when_host_av_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: str
) -> None:
    (tmp_path / "script.ps1").write_text("Write-Output 'hello'", encoding="utf-8")
    monkeypatch.setattr(
        scanner_mod,
        "run_host_antivirus_scan",
        lambda _path, **_kw: {
            "engine": "windows_defender",
            "status": status,
            "malicious": False,
            "detail": f"simulated {status}",
        },
    )

    limits = ScanLimits(authenticode_check=False, host_av_enabled=True, host_av_timeout_seconds=1.0)
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=limits)
    finding = res.files[0]

    assert finding.coverage["complete"] is False
    assert any(status in gap for gap in finding.coverage["gaps"])
    assert finding.classification != "clean"
    assert res.scan_complete is False


def test_scanner_promotes_host_av_malicious_detection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "dropper.ps1").write_text("Write-Output 'hello'", encoding="utf-8")
    monkeypatch.setattr(
        scanner_mod,
        "run_host_antivirus_scan",
        lambda _path, **_kw: {
            "engine": "windows_defender",
            "status": "malicious",
            "malicious": True,
            "returncode": 2,
            "detail": "Trojan:PowerShell/FakeTest",
        },
    )

    limits = ScanLimits(authenticode_check=False, host_av_enabled=True)
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=limits)
    finding = res.files[0]

    assert "os_detected_malware" in finding.flags
    assert finding.classification == "confirmed_malicious"
    assert finding.risk_score >= 90
    assert any(m["source"] == "host-av" for m in finding.matches)
