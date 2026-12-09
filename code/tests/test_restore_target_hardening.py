r"""Restore destinations must not be able to name a protected directory in another spelling (A10-01).

A10 showed that extended-length (``\\?\``) and admin-share (``\\localhost\C$\``) spellings passed the
protected-directory check, because paths were compared by string prefix, and that the admin-share form
really wrote a file into a protected local directory. Restore destinations are now plain local drive paths,
and the namespace prefixes are normalised so one directory has one spelling in every comparison.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from usb_analyzer.core.database import EventStore
from usb_analyzer.storage_scanner import quarantine as q
from usb_analyzer.storage_scanner.quarantine import QuarantineVault, RestoreTargetError

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows path spellings (UNC, extended-length) only exist on Windows")

BS = chr(92)  # backslash, built explicitly so no escape sequence is ever interpreted
EXT = BS * 2 + "?" + BS  # the extended-length prefix
DEV = BS * 2 + "." + BS  # the device-namespace prefix
UNC = BS * 2

DEVICE = "USBSTOR" + BS + "DISK&VEN_TEST" + BS + "HARDEN_01"


def _vault(tmp_path: Path) -> QuarantineVault:
    db = tmp_path / "vault.db"
    EventStore(db)
    return QuarantineVault(tmp_path / "vault", db)


# ------------------------------------------------------------------ prefix normalisation


@windows_only
@pytest.mark.parametrize(
    ("spelling", "plain"),
    [
        (EXT + "C:" + BS + "Windows", "C:" + BS + "Windows"),
        (DEV + "C:" + BS + "Windows", "C:" + BS + "Windows"),
        (EXT + "UNC" + BS + "server" + BS + "share" + BS + "x", UNC + "server" + BS + "share" + BS + "x"),
        ("//?/C:/Windows", "C:" + BS + "Windows"),
        ("//./C:/Windows", "C:" + BS + "Windows"),
        ("/??/C:/Windows", "C:" + BS + "Windows"),
        (BS + "??" + BS + "C:" + BS + "Windows", "C:" + BS + "Windows"),
        ("//?/UNC/server/share/x", UNC + "server" + BS + "share" + BS + "x"),
        ("C:" + BS + "Windows", "C:" + BS + "Windows"),
    ],
)
def test_namespace_prefixes_normalise_to_one_spelling(spelling: str, plain: str) -> None:
    assert q._normcase(spelling) == q._normcase(plain)


@windows_only
def test_protected_check_sees_through_the_extended_length_prefix(tmp_path: Path) -> None:
    protected = tmp_path / "protected"
    protected.mkdir()
    vault = _vault(tmp_path)
    assert vault._is_protected(protected, [protected]) is True
    assert vault._is_protected(Path(EXT + str(protected)), [protected]) is True
    assert vault._is_protected(Path(EXT + str(protected / "child")), [protected]) is True


def test_unrelated_directory_is_not_protected(tmp_path: Path) -> None:
    protected = tmp_path / "protected"
    other = tmp_path / "other"
    protected.mkdir()
    other.mkdir()
    assert _vault(tmp_path)._is_protected(other, [protected]) is False


# ------------------------------------------------------------------ destination validation


def _share_spelling(directory: Path, host: str) -> str:
    drive = directory.drive.rstrip(":")
    rest = str(directory)[len(directory.drive) :].lstrip(BS)
    return UNC + host + BS + drive + "$" + BS + rest


@windows_only
def test_non_local_destination_spellings_are_refused(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    spellings = [
        EXT + str(dest),
        DEV + str(dest),
        _share_spelling(dest, "localhost"),
        _share_spelling(dest, "127.0.0.1"),
        EXT + "UNC" + BS + "localhost" + BS + dest.drive.rstrip(":") + "$" + BS + str(dest)[len(dest.drive) :].lstrip(BS),
        "//localhost/" + dest.drive.rstrip(":") + "$/" + str(dest)[len(dest.drive) :].lstrip(BS).replace(BS, "/"),
        "//?/" + str(dest).replace(BS, "/"),
        "//./" + str(dest).replace(BS, "/"),
        "/??/" + str(dest).replace(BS, "/"),
        "//?/UNC/localhost/" + dest.drive.rstrip(":") + "$/" + str(dest)[len(dest.drive) :].lstrip(BS).replace(BS, "/"),
        BS + "/localhost/" + dest.drive.rstrip(":") + "$/" + str(dest)[len(dest.drive) :].lstrip(BS).replace(BS, "/"),
        EXT + str(dest).replace(BS, "/"),
    ]
    vault = _vault(tmp_path)
    for target in spellings:
        with pytest.raises(RestoreTargetError, match="local drive path") as exc:
            vault._validate_restore_dir(target, [])
        assert exc.value.code == "target_dir_not_local", target


@windows_only
def test_drive_relative_and_mixed_slash_restore_targets_are_refused(tmp_path: Path) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    drive = dest.drive or "C:"
    vault = _vault(tmp_path)

    with pytest.raises(RestoreTargetError) as exc_rel:
        vault._validate_restore_dir(f"{drive}relative_sub", [])
    assert exc_rel.value.code == "target_dir_not_absolute"

    mixed = str(dest) + "/child"
    with pytest.raises(RestoreTargetError) as exc_mix:
        vault._validate_restore_dir(mixed, [])
    assert exc_mix.value.code == "invalid_target_dir"


@windows_only
def test_parent_directory_junction_is_rejected_for_restore_dir(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    child = outside / "nested_child"
    child.mkdir(parents=True)
    junction = tmp_path / "parent_junc"
    cmd_exe = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "cmd.exe"
    res = subprocess.run(  # noqa: S603
        [str(cmd_exe), "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        pytest.skip("NTFS directory junctions unavailable in this environment")
    try:
        vault = _vault(tmp_path)
        with pytest.raises(ValueError, match="reparse point"):
            vault._validate_restore_dir(str(junction / "nested_child"), [])
    finally:
        junction.rmdir()


def test_raw_protected_check_rejects_even_nonexistent_child_inside_protected_dir(tmp_path: Path) -> None:
    protected = tmp_path / "protected_dir"
    protected.mkdir()
    vault = _vault(tmp_path)
    with pytest.raises(ValueError, match="Unsafe alternate restore directory"):
        vault._validate_restore_dir(str(protected / "does_not_exist"), [protected])


@windows_only
def test_plain_local_destination_is_still_accepted(tmp_path: Path) -> None:
    dest = tmp_path / "analyst_folder"
    dest.mkdir()
    assert _vault(tmp_path)._validate_restore_dir(str(dest), []) == dest.resolve()


def test_protected_plain_destination_is_still_refused(tmp_path: Path) -> None:
    protected = tmp_path / "protected"
    protected.mkdir()
    with pytest.raises(ValueError, match="Unsafe alternate restore directory"):
        _vault(tmp_path)._validate_restore_dir(str(protected), [protected])


@windows_only
def test_startup_folders_are_protected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Restoring into a Startup folder would turn 'restore' into a logon persistence mechanism."""
    roaming = tmp_path / "AppData" / "Roaming"
    monkeypatch.setenv("APPDATA", str(roaming))
    startup = roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    startup.mkdir(parents=True)
    assert any(q._is_within(startup, d) for d in q._system_protected_dirs())
    with pytest.raises(ValueError, match="Unsafe alternate restore directory"):
        _vault(tmp_path)._validate_restore_dir(str(startup), [])


# ------------------------------------------------------------------ end to end


@windows_only
def test_end_to_end_restore_cannot_reach_a_protected_dir_through_an_alternate_spelling(tmp_path: Path) -> None:
    """The original exploit shape: restoring into a protected directory via an admin share must write nothing."""
    protected = tmp_path / "pretend_system"
    protected.mkdir()
    usb = tmp_path / "usb"
    usb.mkdir()
    payload = b"harmless stand-in payload"
    src = usb / "dropper.ps1"
    src.write_bytes(payload)

    vault = _vault(tmp_path)
    rec = vault.quarantine_file(source_path=src, allowed_roots=[usb], device_id=DEVICE, reason="hardening test")
    assert hashlib.sha256(payload).hexdigest() == rec.sha256

    for spelling in (_share_spelling(protected, "localhost"), EXT + str(protected)):
        with pytest.raises(RestoreTargetError, match="local drive path") as info:
            vault.restore_file(rec.id, allowed_roots=[], target_dir=spelling, protected_dirs=[protected])
        assert info.value.code == "target_dir_not_local"
        assert not (protected / "dropper.ps1").exists(), f"file written via {spelling!r}"

    # The vault copy is intact and the record is still restorable to a legitimate place.
    rec_after = vault.get_record(rec.id)
    assert rec_after is not None and rec_after.status == "quarantined"
    safe = tmp_path / "safe"
    safe.mkdir()
    done = vault.restore_file(rec.id, allowed_roots=[], target_dir=str(safe), protected_dirs=[protected])
    assert done.status == "restored"
    assert (safe / "dropper.ps1").read_bytes() == payload


@windows_only
@pytest.mark.parametrize("bad_segment", ["trailing_space ", "trailing_dot."])
def test_validate_restore_dir_rejects_trailing_space_or_dot_segment(tmp_path: Path, bad_segment: str) -> None:
    vault = _vault(tmp_path)
    bad_path = f"{tmp_path}\\{bad_segment}"
    with pytest.raises(RestoreTargetError, match="trailing space or dot") as info:
        vault._validate_restore_dir(bad_path, [])
    assert info.value.code == "invalid_target_dir"
