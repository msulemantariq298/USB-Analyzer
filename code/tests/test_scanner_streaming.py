"""Sliding-window scanning, coverage honesty, calibration and failure classification (NEW-12)."""

from __future__ import annotations

import gzip
import io
import os
import struct
import tarfile
import time
from pathlib import Path

import pytest

from usb_analyzer.storage_scanner import scanner as scanner_module
from usb_analyzer.storage_scanner.analyzer import ScanLimits
from usb_analyzer.storage_scanner.scanner import scan_path
from usb_analyzer.storage_scanner.signatures import SignatureEngine

# Assembled at runtime so this source file itself is not an AV-detectable EICAR file.
EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
MIB = 1024 * 1024


def _pseudo_random(size: int, seed: int = 7) -> bytes:
    # Deterministic, fast, non-repeating-enough filler without EICAR/keyword content.
    block = bytes((seed * 2654435761 + i * 40503) & 0xFF for i in range(65536))
    reps = size // len(block) + 1
    return (block * reps)[:size]


def _limits(**overrides: object) -> ScanLimits:
    base = {"authenticode_check": False, "host_av_enabled": False}
    base.update(overrides)
    return ScanLimits(**base)  # type: ignore[arg-type]


def test_eicar_in_middle_of_20mib_file_is_confirmed_with_complete_coverage(tmp_path: Path) -> None:
    data = bytearray(_pseudo_random(20 * MIB))
    mid = 10 * MIB + 123
    data[mid : mid + len(EICAR)] = EICAR
    target = tmp_path / "big.bin"
    target.write_bytes(bytes(data))

    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    finding = res.files[0]
    if finding.classification == "unable_to_scan":
        if any(
            marker in note
            for note in finding.scan_notes
            for marker in ("PermissionError", "WinError 5", "WinError 225", "Access is denied")
        ):
            pytest.skip("host antivirus blocked reading the synthetic test file (PermissionError)")
        pytest.fail(f"Unexpected unable_to_scan without host AV PermissionError: {finding.scan_notes!r}")
    assert finding.classification == "confirmed_malicious"
    assert finding.coverage["method"] == "sliding_window"
    assert finding.coverage["complete"] is True
    assert finding.coverage["bytes_scanned"] == 20 * MIB
    eicar = next(m for m in finding.yara_matches if m["rule"] == "EICAR_Test_File")
    assert eicar["matched_patterns"][0]["offset"] == mid  # absolute offset, not window-relative
    assert res.classification == "confirmed_malicious"
    assert res.scan_complete is True


@pytest.mark.parametrize("shift", [-20, -1, 0, 1, 30])
def test_pattern_straddling_window_boundary_is_detected(shift: int) -> None:
    window = 64 * 1024
    limits = _limits(window_bytes=window, overlap_bytes=4096, full_buffer_bytes=window)
    data = bytearray(_pseudo_random(5 * window))
    pos = 2 * window + shift - len(EICAR) // 2
    data[pos : pos + len(EICAR)] = EICAR
    outcome = SignatureEngine().scan_stream(io.BytesIO(bytes(data)), filename="x.bin", size_hint=len(data), limits=limits)
    assert outcome.complete is True
    assert outcome.method == "sliding_window"
    hits = [m for m in outcome.matches if m["rule"] == "EICAR_Test_File"]
    assert len(hits) == 1  # de-duplicated across the overlap
    assert hits[0]["matched_patterns"][0]["offset"] == pos


def test_file_over_cap_is_partially_scanned_not_clean(tmp_path: Path) -> None:
    (tmp_path / "huge.log").write_bytes(b"plain log line\n" * (300 * 1024))  # ~4.4 MiB
    limits = _limits(window_bytes=256 * 1024, overlap_bytes=4096, full_buffer_bytes=256 * 1024, max_file_bytes=MIB)
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=limits)
    finding = res.files[0]
    assert finding.classification == "partially_scanned"
    assert finding.coverage["complete"] is False
    assert finding.coverage["bytes_scanned"] <= MIB + 256 * 1024
    assert finding.sha256 == ""  # no hash of bytes that were never read
    assert any("cap" in note for note in finding.scan_notes)
    assert res.scan_complete is False
    assert res.classification == "partially_scanned"
    assert res.to_details()["partially_scanned_count"] == 1


def test_eicar_beyond_cap_is_not_reported_clean(tmp_path: Path) -> None:
    # Low-entropy filler so the only signal is the coverage gap.
    data = bytearray((b"plain log line\n" * (3 * MIB // 15 + 1))[: 3 * MIB])
    data[2 * MIB : 2 * MIB + len(EICAR)] = EICAR
    (tmp_path / "tail.log").write_bytes(bytes(data))
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits(max_file_bytes=MIB))
    finding = res.files[0]
    assert finding.classification == "partially_scanned"
    assert finding.coverage["complete"] is False
    assert res.classification != "clean"


def _minimal_pe(extra: bytes) -> bytes:
    dos = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    dos = dos.ljust(0x80, b"\x00")
    pe = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    return bytes(dos) + pe + b"\x00" * 0xE0 + extra


def test_benign_pe_with_common_imports_is_not_confirmed_malicious(tmp_path: Path) -> None:
    imports = b"\x00".join(
        [b"kernel32.dll", b"user32.dll", b"GetForegroundWindow", b"SetWindowsHookExW", b"OpenClipboard",
         b"GetClipboardData", b"CreateFileW", b"VirtualAlloc", b"LoadLibraryW", b"GetProcAddress"]
    )
    (tmp_path / "tool.exe").write_bytes(_minimal_pe(imports * 20))
    finding = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits()).files[0]
    if finding.classification == "unable_to_scan":
        if any(
            marker in note
            for note in finding.scan_notes
            for marker in ("PermissionError", "WinError 5", "WinError 225", "Access is denied")
        ):
            pytest.skip("host antivirus blocked reading the synthetic PE (PermissionError)")
        pytest.fail(f"Unexpected unable_to_scan without host AV PermissionError: {finding.scan_notes!r}")
    assert finding.classification != "confirmed_malicious"
    assert finding.risk_score < 80
    assert finding.classification in ("untrusted", "suspicious")


def test_in_memory_eicar_is_confirmed_by_engine() -> None:
    matches = SignatureEngine().scan_content_detailed(b"prefix " + EICAR + b" suffix", filename="t.txt")
    eicar = [m for m in matches if m["rule"] == "EICAR_Test_File"]
    assert eicar and eicar[0]["confidence"] == "high" and eicar[0]["severity"] == "critical"


def test_os_error_during_read_is_unable_to_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "locked.bin").write_bytes(b"data")

    def boom(*_a: object, **_k: object) -> object:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(scanner_module, "_analyze_content", boom)
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    finding = res.files[0]
    assert finding.classification == "unable_to_scan"
    assert res.classification == "unable_to_scan"
    assert res.scan_complete is False
    assert res.to_details()["unable_to_scan_count"] == 1


def test_analyzer_exception_is_error_not_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "weird.bin").write_bytes(b"data")

    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("parser bug")

    monkeypatch.setattr(scanner_module, "_analyze_content", boom)
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    assert res.files[0].classification == "error"
    assert res.classification == "error"
    assert res.to_details()["error_count"] == 1


def test_read_error_mid_stream_is_unable_to_scan() -> None:
    class FailingReader(io.RawIOBase):
        def __init__(self) -> None:
            self.calls = 0

        def readable(self) -> bool:
            return True

        def read(self, n: int = -1) -> bytes:
            self.calls += 1
            if self.calls > 2:
                raise OSError(5, "I/O error")
            return b"A" * min(n if n > 0 else 65536, 65536)

    limits = _limits(window_bytes=65536, overlap_bytes=4096, full_buffer_bytes=65536)
    outcome = SignatureEngine().scan_stream(FailingReader(), filename="x", size_hint=10 * MIB, limits=limits)
    assert outcome.complete is False
    assert outcome.stop_reason == "read_error"
    assert outcome.sha256 == ""


def test_window_settings_validation() -> None:
    from pydantic import ValidationError

    from usb_analyzer.core.config import Settings

    with pytest.raises(ValidationError, match="scan_window_bytes must be at least 65536"):
        Settings(scan_window_bytes=1024)
    with pytest.raises(ValidationError, match="scan_window_overlap_bytes must be >= 4096 and smaller than scan_window_bytes"):
        Settings(scan_window_bytes=MIB, scan_window_overlap_bytes=MIB)
    ok = Settings()
    assert ok.scan_window_overlap_bytes < ok.scan_window_bytes
    assert os.environ.get("USB_ANALYZER_SCAN_WINDOW_BYTES") is None or ok.scan_window_bytes >= 65536


def _tar_header(name: str, size: int, *, typeflag: bytes = b"0") -> bytes:
    """Build a valid 512-byte ustar TAR header."""
    buf = bytearray(512)
    name_b = name.encode("utf-8")[:100]
    buf[0 : len(name_b)] = name_b
    buf[100:108] = b"0000644\x00"
    buf[108:116] = b"0000000\x00"
    buf[116:124] = b"0000000\x00"
    buf[124:136] = f"{size:011o}\x00".encode("ascii")
    buf[136:148] = b"00000000000\x00"
    buf[148:156] = b"        "
    buf[156:157] = typeflag
    buf[257:263] = b"ustar\x00"
    buf[263:265] = b"00"
    chksum = sum(buf)
    buf[148:156] = f"{chksum:06o}\x00 ".encode("ascii")
    return bytes(buf)


def test_64mib_tar_gz_with_tight_deadline_aborts_within_budget(tmp_path: Path) -> None:
    buf = io.BytesIO()
    payload = b"\x00" * (64 * MIB)
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("zeros.bin")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    (tmp_path / "big.tar.gz").write_bytes(buf.getvalue())

    # Allow size/ratio limits so the 0.05s deadline itself triggers via _BoundedStreamReader.
    limits = _limits(
        file_time_budget_seconds=0.05,
        archive_max_member_bytes=128 * MIB,
        archive_max_total_bytes=128 * MIB,
        archive_max_ratio=10_000.0,
    )
    t0 = time.perf_counter()
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=limits)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5, f"64 MiB .tar.gz took {elapsed:.3f}s (expected < 0.5s)"
    finding = res.files[0]
    assert finding.classification == "partially_scanned"
    assert "archive_limit_exceeded" in finding.flags
    assert finding.coverage["complete"] is False
    assert res.scan_complete is False


def test_1tib_declared_tar_member_aborts_immediately(tmp_path: Path) -> None:
    one_tib = 1024 * 1024 * 1024 * 1024
    raw_tar = _tar_header("sparse_bomb.bin", one_tib) + b"\x00" * 1024
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(raw_tar)
    (tmp_path / "tib.tar.gz").write_bytes(gz_buf.getvalue())

    t0 = time.perf_counter()
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits(file_time_budget_seconds=0.05))
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    finding = res.files[0]
    assert "archive_limit_exceeded" in finding.flags
    assert "zip_bomb_blocked" in finding.flags
    assert finding.coverage["complete"] is False
    assert finding.classification != "clean"


def test_oversized_pax_metadata_header_is_bounded(tmp_path: Path) -> None:
    pax_hdr = _tar_header("PaxHeader/x", 50 * MIB, typeflag=b"x")
    (tmp_path / "pax_dos.tar").write_bytes(pax_hdr + b"\x00" * 1024)

    t0 = time.perf_counter()
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    finding = res.files[0]
    assert "archive_limit_exceeded" in finding.flags
    assert finding.coverage["complete"] is False
    assert finding.classification != "clean"


def test_trailing_corrupt_tar_header_after_valid_entry_is_never_clean(tmp_path: Path) -> None:
    # Build a valid TAR member followed by a corrupt 512-byte TAR header (non-zero, bad checksum).
    valid_hdr = _tar_header("readme.txt", 5)
    valid_data = b"hello".ljust(512, b"\x00")
    corrupt_hdr = b"corrupt-tar-header-invalid-checksum".ljust(512, b"\xaa")
    raw_tar = valid_hdr + valid_data + corrupt_hdr + b"\x00" * 1024

    (tmp_path / "probe3.tar").write_bytes(raw_tar)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(raw_tar)
    (tmp_path / "probe3.tar.gz").write_bytes(gz_buf.getvalue())

    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    by_path = {f.path: f for f in res.files}

    for name in ("probe3.tar", "probe3.tar.gz"):
        finding = by_path[name]
        assert "corrupt_container_unscannable" in finding.flags
        assert finding.classification == "unable_to_scan"
        assert finding.coverage["complete"] is False
        assert finding.classification != "clean"


def test_corrupt_gzip_trailer_after_valid_tar_entry_is_flagged(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("ok.txt")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"hello"))
    corrupted = bytearray(buf.getvalue())
    # Corrupt CRC32/ISIZE trailer in the last 8 bytes of the gzip stream.
    corrupted[-4] ^= 0xFF
    (tmp_path / "bad_trailer.tar.gz").write_bytes(bytes(corrupted))

    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=_limits())
    finding = res.files[0]
    assert "corrupt_container_unscannable" in finding.flags
    assert finding.classification == "unable_to_scan"
    assert finding.coverage["complete"] is False


def test_single_gzip_stream_respects_deadline_within_budget(tmp_path: Path) -> None:
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(b"\x00" * (64 * MIB))
    (tmp_path / "huge.log.gz").write_bytes(gz_buf.getvalue())

    limits = _limits(
        file_time_budget_seconds=0.05,
        archive_max_member_bytes=128 * MIB,
        archive_max_total_bytes=128 * MIB,
        archive_max_ratio=10_000.0,
    )
    t0 = time.perf_counter()
    res = scan_path(tmp_path, signature_engine=SignatureEngine(), limits=limits)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    finding = res.files[0]
    assert finding.classification == "partially_scanned"
    assert "archive_limit_exceeded" in finding.flags
    assert finding.coverage["complete"] is False
