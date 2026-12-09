"""Deep static & behavioral file analysis for removable USB media.

Computes hashes, sampled Shannon entropy, magic-byte file type verification (plus COFF/PE
header metadata), OS file attributes/timestamps, evidence-based threat classification
(``core.contracts.ScanClassification``) and an explainable 0-100 risk score.

Evidence tiers (see ``score_file_risk`` / ``classify_file_finding``):

* **confirmed** - hash IOC, EICAR, YARA rules with ``confidence = "high"``, OS/host antivirus
  detections. Only this tier can produce ``confirmed_malicious`` or a score >= 80.
* **heuristic** - behavioural / structural indicators (medium/low-confidence YARA rules,
  masquerading, entropy, macros, archive abuse). Alone they classify at most ``suspicious`` and
  their score is capped at ``HEURISTIC_SCORE_CAP`` (79).
* **weak** - active-content file types (executables, scripts, autorun.inf) with nothing else
  found: ``untrusted``.
* **coverage** - content that could not be fully inspected: ``unable_to_scan`` /
  ``partially_scanned``; never ``clean``.

Also contains a bounded, read-only OLE Compound File (MS-CFB) reader and the MS-OVBA
decompressor used to inspect VBA macro source inside ``vbaProject.bin`` and legacy Office files.
"""

from __future__ import annotations

import codecs
import hashlib
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from usb_analyzer.core.contracts import ScanClassification, worst_scan_classification

FLAG_EXTENSION_MISMATCH = "extension_signature_mismatch"
FLAG_HIGH_ENTROPY = "high_entropy_packed"
FLAG_OBFUSCATED_SCRIPT_ENTROPY = "obfuscated_script_entropy"
FLAG_HIDDEN_SYSTEM = "hidden_system_attribute"
FLAG_KEYWORD_INDICATOR = "suspicious_keyword_indicator"
FLAG_ZIP_BOMB = "zip_bomb_blocked"
FLAG_ARCHIVE_LIMIT = "archive_limit_exceeded"
FLAG_ZIP_SLIP = "zip_slip_path_traversal"
FLAG_ENCRYPTED_ARCHIVE = "encrypted_archive_unscannable"
FLAG_UNSUPPORTED_ARCHIVE = "unsupported_archive_unscannable"
FLAG_UNREADABLE_FILE = "unreadable_file_unscannable"
FLAG_CORRUPT_CONTAINER = "corrupt_container_unscannable"
FLAG_CONTENT_PARTIAL = "content_partially_scanned"
FLAG_DISK_IMAGE = "disk_image_not_enumerated"
FLAG_MACRO_PRESENT = "office_macro_present"
FLAG_MACRO_AUTOEXEC = "office_macro_autoexec"
FLAG_MACRO_AUTOEXEC_SUSPICIOUS = "office_macro_autoexec_suspicious_call"
FLAG_MACRO_UNPARSED = "office_macro_container_unparsed"
FLAG_ADS = "ntfs_alternate_data_stream"
FLAG_PE_INJECTION_COMBO = "pe_injection_api_combination"
FLAG_ANALYZER_ERROR = "analyzer_error"
FLAG_OS_DETECTED = "os_detected_malware"
FLAG_EICAR = "eicar_test_file"
FLAG_AUTORUN = "autorun_inf"
FLAG_RISKY_EXTENSION = "risky_extension"
FLAG_DOUBLE_EXTENSION = "double_extension_masquerade"
FLAG_RTLO_SPOOF = "rtlo_filename_spoof"

# Heuristic-only evidence never scores above this (risk_level "high", never "critical").
# Threshold change (documented): previously heuristics could sum to 100/"critical".
HEURISTIC_SCORE_CAP = 79

_HEADER_SAMPLE_BYTES = 40 * 1024  # covers ISO-9660 descriptors at 0x8001 / 0x8801 / 0x9001
_EXACT_ENTROPY_LIMIT_BYTES = 1024 * 1024
_WINDOW_SAMPLE_BYTES = 32768
_FILE_ATTRIBUTE_READONLY = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)
_FILE_ATTRIBUTE_HIDDEN = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
_FILE_ATTRIBUTE_SYSTEM = getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)

_NATURALLY_COMPRESSED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".tar", ".tgz", ".cab",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".avif",
        ".mp3", ".aac", ".ogg", ".flac", ".m4a", ".mp4", ".mkv", ".avi", ".mov", ".webm",
        ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".pdf",
        ".jar", ".apk", ".whl", ".iso", ".img",
    }
)

_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".py"}
)

_BENIGN_DOCUMENT_OR_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt", ".csv", ".log", ".md", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
        ".ppt", ".pptx", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp",
        ".mp3", ".wav", ".mp4", ".avi", ".mov",
    }
)

_OFFICE_OPENXML_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
        ".ppsm", ".xlam", ".ppam", ".odt", ".ods", ".odp",
    }
)
_PE_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".dll", ".sys", ".scr", ".com", ".efi", ".drv", ".ocx", ".cpl", ".mui", ".bin", ".elf", ".so"}
)

_MAGIC_SIGNATURES: tuple[tuple[bytes, int, str, str, bool], ...] = (
    (b"MZ", 0, "PE Executable (MZ/PE)", "application/x-dosexec", False),
    (b"\x7fELF", 0, "ELF Executable", "application/x-elf", False),
    (b"\xfe\xed\xfa\xce", 0, "Mach-O Binary", "application/x-mach-binary", False),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O Binary", "application/x-mach-binary", False),
    (b"\xfe\xed\xfa\xcf", 0, "Mach-O 64-bit Binary", "application/x-mach-binary", False),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit Binary", "application/x-mach-binary", False),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "Windows Shortcut (LNK)", "application/x-ms-shortcut", False),
    (b"%PDF-", 0, "PDF Document", "application/pdf", True),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Legacy Office / MSI (OLE2)", "application/x-ole-storage", False),
    (b"Rar!\x1a\x07", 0, "RAR Archive", "application/vnd.rar", True),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip Archive", "application/x-7z-compressed", True),
    (b"MSCF\x00\x00\x00\x00", 0, "Cabinet Archive", "application/vnd.ms-cab-compressed", True),
    (b"\x1f\x8b\x08", 0, "GZIP Archive", "application/gzip", True),
    (b"BZh", 0, "BZIP2 Archive", "application/x-bzip2", True),
    (b"\xfd7zXZ\x00", 0, "XZ Archive", "application/x-xz", True),
    (b"vhdxfile", 0, "VHDX Disk Image", "application/x-vhdx", False),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", "image/png", True),
    (b"\xff\xd8\xff", 0, "JPEG Image", "image/jpeg", True),
    (b"GIF87a", 0, "GIF Image", "image/gif", True),
    (b"GIF89a", 0, "GIF Image", "image/gif", True),
    (b"BM", 0, "BMP Image", "image/bmp", False),
    (b"SQLite format 3\x00", 0, "SQLite Database", "application/vnd.sqlite3", False),
    (b"RIFF", 0, "RIFF Media", "application/octet-stream", True),
)

_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0xAA64: "ARM64",
    0x01C4: "ARMv7",
}

DISK_IMAGE_TYPES: frozenset[str] = frozenset({"ISO Disk Image", "UDF Disk Image", "VHDX Disk Image"})


# --------------------------------------------------------------------------------------
# Limits & cancellation
# --------------------------------------------------------------------------------------


class ScanCancelledError(Exception):
    """Raised internally when a cooperative cancel token fires."""


class CancelToken:
    """Cooperative cancellation flag checked per file and per content chunk."""

    __slots__ = ("_event", "reason")

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""

    def cancel(self, reason: str = "cancelled by operator") -> None:
        self.reason = reason
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


@dataclass(frozen=True)
class ScanLimits:
    """Bounded-resource configuration for one scan (built from ``Settings``)."""

    window_bytes: int = 1024 * 1024
    overlap_bytes: int = 64 * 1024
    full_buffer_bytes: int = 16 * 1024 * 1024
    max_file_bytes: int = 1024 * 1024 * 1024
    file_time_budget_seconds: float = 300.0
    yara_timeout_seconds: int = 30
    max_files: int = 100_000
    max_dir_depth: int = 64
    analysis_limit: int = 1000
    archive_max_members: int = 512
    archive_max_total_bytes: int = 128 * 1024 * 1024
    archive_max_member_bytes: int = 32 * 1024 * 1024
    archive_max_ratio: float = 100.0
    archive_max_depth: int = 3
    archive_max_central_directory_entries: int = 65_535
    office_max_container_bytes: int = 64 * 1024 * 1024
    ads_max_streams: int = 16
    authenticode_check: bool = True
    host_av_enabled: bool = False
    host_av_timeout_seconds: float = 60.0
    skip_system_dirs: bool = True

    @classmethod
    def from_settings(cls, settings: Any) -> ScanLimits:
        def _get(name: str, default: Any) -> Any:
            return getattr(settings, name, default)

        base = cls()
        return cls(
            window_bytes=int(_get("scan_window_bytes", base.window_bytes)),
            overlap_bytes=int(_get("scan_window_overlap_bytes", base.overlap_bytes)),
            full_buffer_bytes=int(_get("scan_full_buffer_bytes", base.full_buffer_bytes)),
            max_file_bytes=int(_get("scan_max_file_bytes", base.max_file_bytes)),
            file_time_budget_seconds=float(_get("scan_file_time_budget_seconds", base.file_time_budget_seconds)),
            yara_timeout_seconds=int(_get("yara_scan_timeout_seconds", base.yara_timeout_seconds)),
            max_files=int(_get("scan_max_files", base.max_files)),
            max_dir_depth=max(1, int(_get("scan_max_dir_depth", base.max_dir_depth))),
            analysis_limit=int(_get("scan_analysis_limit", base.analysis_limit)),
            archive_max_members=int(_get("archive_max_members", base.archive_max_members)),
            archive_max_total_bytes=int(_get("archive_max_total_bytes", base.archive_max_total_bytes)),
            archive_max_member_bytes=int(_get("archive_max_member_bytes", base.archive_max_member_bytes)),
            archive_max_ratio=float(_get("archive_max_ratio", base.archive_max_ratio)),
            archive_max_depth=int(_get("archive_max_depth", base.archive_max_depth)),
            archive_max_central_directory_entries=int(
                _get("archive_max_central_directory_entries", base.archive_max_central_directory_entries)
            ),
            office_max_container_bytes=int(_get("office_max_container_bytes", base.office_max_container_bytes)),
            ads_max_streams=int(_get("scan_ads_max_streams", base.ads_max_streams)),
            authenticode_check=bool(_get("scan_authenticode_check", base.authenticode_check)),
            host_av_enabled=bool(_get("host_av_scan_enabled", base.host_av_enabled)),
            host_av_timeout_seconds=float(_get("host_av_timeout_seconds", base.host_av_timeout_seconds)),
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "window_bytes": self.window_bytes,
            "overlap_bytes": self.overlap_bytes,
            "full_buffer_bytes": self.full_buffer_bytes,
            "max_file_bytes": self.max_file_bytes,
            "file_time_budget_seconds": self.file_time_budget_seconds,
            "max_files": self.max_files,
            "max_dir_depth": self.max_dir_depth,
            "analysis_limit": self.analysis_limit,
            "archive_max_members": self.archive_max_members,
            "archive_max_total_bytes": self.archive_max_total_bytes,
            "archive_max_member_bytes": self.archive_max_member_bytes,
            "archive_max_ratio": self.archive_max_ratio,
            "archive_max_depth": self.archive_max_depth,
        }


@dataclass
class Coverage:
    """C4 coverage record for one file."""

    bytes_total: int = 0
    bytes_scanned: int = 0
    complete: bool = True
    method: str = "full"  # full | sliding_window | sampled
    gaps: list[str] = field(default_factory=list)

    def add_gap(self, gap: str) -> None:
        self.complete = False
        if gap not in self.gaps and len(self.gaps) < 32:
            self.gaps.append(gap)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bytes_total": int(self.bytes_total),
            "bytes_scanned": int(self.bytes_scanned),
            "complete": bool(self.complete),
            "method": self.method,
            "gaps": list(self.gaps),
        }


# --------------------------------------------------------------------------------------
# Entropy, magic, metadata
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FileTypeInfo:
    magic_type: str
    mime_hint: str
    expected_compressed: bool
    extension_mismatch: bool
    mismatch_detail: str | None = None
    pe_info: dict[str, Any] | None = None


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.00 - 8.00)."""
    if not data:
        return 0.0
    counts = Counter(data)
    return _entropy_from_counts(counts.values(), len(data))


def _entropy_from_counts(counts: Iterable[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(min(8.0, max(0.0, entropy)), 2)


class EntropyAccumulator:
    """Exact histogram over the first MiB, then a 32 KiB sample from every later chunk.

    Entropy is an informational heuristic; it never affects signature coverage.
    """

    __slots__ = ("_counts", "_total", "_exact_left")

    def __init__(self) -> None:
        self._counts: Counter[int] = Counter()
        self._total = 0
        self._exact_left = _EXACT_ENTROPY_LIMIT_BYTES

    def update(self, chunk: bytes | memoryview) -> None:
        if not chunk:
            return
        if self._exact_left > 0:
            take = bytes(chunk[: self._exact_left])
            self._counts.update(take)
            self._total += len(take)
            self._exact_left -= len(take)
            return
        sample = bytes(chunk[:_WINDOW_SAMPLE_BYTES])
        self._counts.update(sample)
        self._total += len(sample)

    @property
    def value(self) -> float:
        return _entropy_from_counts(self._counts.values(), self._total)


def analyze_file_stream(path: Path, chunk_size: int = 1024 * 1024) -> tuple[str, str, float, int, bytes]:
    """Read a file in chunks once, returning (sha256, md5, entropy, size_bytes, header_sample)."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5(usedforsecurity=False)
    entropy = EntropyAccumulator()
    total_bytes = 0
    header = bytearray()

    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            sha256_h.update(chunk)
            md5_h.update(chunk)
            entropy.update(chunk)
            total_bytes += len(chunk)
            if len(header) < _HEADER_SAMPLE_BYTES:
                header += chunk[: _HEADER_SAMPLE_BYTES - len(header)]
    return sha256_h.hexdigest(), md5_h.hexdigest(), entropy.value, total_bytes, bytes(header)


def extract_pe_metadata(header: bytes) -> dict[str, Any] | None:
    """Parse minimal DOS + COFF header metadata from a Windows PE binary without modifying it."""
    if len(header) < 64 or not header.startswith(b"MZ"):
        return None
    try:
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    except struct.error:
        return None
    if pe_offset + 24 > len(header) or header[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return None
    try:
        machine, num_sections, time_stamp, _, _, _, characteristics = struct.unpack_from(
            "<HHIIIHH", header, pe_offset + 4
        )
    except struct.error:
        return None

    compiled_at = None
    if time_stamp > 0:
        try:
            compiled_at = datetime.fromtimestamp(time_stamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OSError, OverflowError, ValueError):
            compiled_at = None

    return {
        "architecture": _MACHINE_NAMES.get(machine, f"0x{machine:04X}"),
        "sections": int(num_sections),
        "is_dll": bool(characteristics & 0x2000),
        "compiled_at": compiled_at,
    }


def header_is_pe(header: bytes) -> bool:
    return extract_pe_metadata(header) is not None


def _looks_like_text(sample: bytes) -> bool:
    if not sample or b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(sample)) >= 0.85


def _looks_like_script_or_markup(sample: bytes) -> bool:
    lowered = sample[:512].lstrip().lower()
    script_markers = (
        b"#!",
        b"@echo",
        b"powershell",
        b"invoke-expression",
        b"<script",
        b"<hta:application",
        b"createobject(",
        b"wscript.",
    )
    return any(marker in lowered for marker in script_markers)


def _disk_image_type(header: bytes) -> str | None:
    for offset in (0x8001, 0x8801, 0x9001):
        if len(header) >= offset + 5 and header[offset : offset + 5] == b"CD001":
            return "ISO Disk Image"
    for offset in (0x8001, 0x8801, 0x9001):
        if len(header) >= offset + 5 and header[offset : offset + 5] in (b"BEA01", b"NSR02", b"NSR03"):
            return "UDF Disk Image"
    return None


def detect_magic_file_type(header: bytes, extension: str = "") -> FileTypeInfo:
    """Identify true file format from magic bytes and check for extension spoofing."""
    ext = extension.lower()
    if not header:
        return FileTypeInfo("Empty File", "inode/x-empty", False, False)

    pe_info = extract_pe_metadata(header)

    if header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06"):
        if ext in _OFFICE_OPENXML_EXTENSIONS:
            return FileTypeInfo("OOXML Document", "application/vnd.openxmlformats-officedocument", True, False)
        if ext == ".jar":
            return FileTypeInfo("Java Archive (JAR)", "application/java-archive", True, False)
        if ext in _NATURALLY_COMPRESSED_EXTENSIONS:
            return FileTypeInfo("ZIP Archive", "application/zip", True, False)
        mismatch = ext in _BENIGN_DOCUMENT_OR_MEDIA_EXTENSIONS
        return FileTypeInfo(
            "ZIP Archive",
            "application/zip",
            True,
            mismatch,
            f"Archive signature (PK) disguised with '{ext}' extension" if mismatch else None,
        )

    image_type = _disk_image_type(header)
    if image_type is not None:
        return FileTypeInfo(image_type, "application/x-iso9660-image", True, False)

    for sig, offset, label, mime, compressed in _MAGIC_SIGNATURES:
        if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
            if sig == b"MZ" and pe_info is None and (len(header) < 64 or _looks_like_text(header[:256])):
                continue
            if sig == b"BM" and _looks_like_text(header[:256]):
                continue
            if sig == b"BZh" and not (len(header) > 3 and header[3:4].isdigit()):
                continue
            mismatch = False
            detail = None
            if label in ("PE Executable (MZ/PE)", "ELF Executable", "Mach-O Binary", "Mach-O 64-bit Binary"):
                if ext and ext not in _PE_EXTENSIONS:
                    mismatch = True
                    detail = f"{label} binary signature disguised as '{ext}'"
            elif label == "Windows Shortcut (LNK)" and ext and ext != ".lnk":
                mismatch = True
                detail = f"Windows LNK shortcut binary disguised as '{ext}'"
            elif label == "PDF Document" and ext and ext not in {".pdf"} and ext in _BENIGN_DOCUMENT_OR_MEDIA_EXTENSIONS:
                mismatch = True
                detail = f"PDF document signature does not match extension '{ext}'"
            elif label in ("PNG Image", "JPEG Image", "GIF Image") and ext in _SCRIPT_EXTENSIONS | {".exe", ".dll", ".scr"}:
                mismatch = True
                detail = f"{label} signature inside executable/script extension '{ext}'"

            return FileTypeInfo(label, mime, compressed, mismatch, detail, pe_info=pe_info)

    if _looks_like_text(header[:1024]):
        is_script = _looks_like_script_or_markup(header)
        if is_script and ext in {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".mp3", ".mp4"}:
            return FileTypeInfo(
                "Embedded Script Payload",
                "text/x-script",
                False,
                True,
                f"Active script syntax hidden inside '{ext}' media/document file",
            )
        if ext in _SCRIPT_EXTENSIONS or is_script:
            return FileTypeInfo("Text / Script", "text/plain", False, False)
        if ext in {".inf", ".ini", ".cfg", ".conf", ".json", ".xml", ".yaml", ".yml"}:
            return FileTypeInfo("Text / Configuration", "text/plain", False, False)
        return FileTypeInfo("Text / Document", "text/plain", False, False)

    return FileTypeInfo(
        "Binary Data",
        "application/octet-stream",
        ext in _NATURALLY_COMPRESSED_EXTENSIONS,
        False,
    )


def extract_file_metadata(
    path: Path,
    type_info: FileTypeInfo,
    stat_result: os.stat_result | None = None,
) -> dict[str, Any]:
    """Collect normalized file metadata including timestamps and OS attributes."""
    st = stat_result if stat_result is not None else path.stat()
    ext = path.suffix.lower() or "(none)"

    file_attrs = getattr(st, "st_file_attributes", 0)
    is_hidden = path.name.startswith(".") or bool(file_attrs & _FILE_ATTRIBUTE_HIDDEN)
    is_system = bool(file_attrs & _FILE_ATTRIBUTE_SYSTEM)
    is_readonly = bool(file_attrs & _FILE_ATTRIBUTE_READONLY) or not bool(st.st_mode & 0o200)

    created_ts = getattr(st, "st_birthtime", None)
    if created_ts is None:
        created_ts = st.st_ctime

    meta: dict[str, Any] = {
        "extension": ext,
        "magic_type": type_info.magic_type,
        "mime_hint": type_info.mime_hint,
        "expected_compressed": type_info.expected_compressed,
        "extension_mismatch": type_info.extension_mismatch,
        "created_at": datetime.fromtimestamp(created_ts, tz=UTC).isoformat().replace("+00:00", "Z"),
        "modified_at": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat().replace("+00:00", "Z"),
        "hidden": is_hidden,
        "system": is_system,
        "readonly": is_readonly,
    }
    if type_info.mismatch_detail:
        meta["mismatch_detail"] = type_info.mismatch_detail
    if type_info.pe_info:
        meta["pe_info"] = type_info.pe_info
    return meta


def classify_entropy_band(entropy: float, expected_compressed: bool = False) -> str:
    if expected_compressed and entropy >= 6.8:
        return "compressed"
    if entropy >= 7.2:
        return "high_packed"
    if entropy >= 6.8:
        return "elevated"
    if entropy < 3.5:
        return "low"
    return "normal"


# --------------------------------------------------------------------------------------
# Evidence tiers, scoring and classification
# --------------------------------------------------------------------------------------

_TIER_CONFIRMED = "confirmed"
_TIER_HEURISTIC = "heuristic"
_TIER_WEAK = "weak"
_TIER_UNABLE = "unable"
_TIER_PARTIAL = "partial"
_TIER_ERROR = "error"

# flag -> (category, points, tier, explanation)
_FLAG_SPECS: dict[str, tuple[str, int, str, str]] = {
    FLAG_EICAR: ("hash", 100, _TIER_CONFIRMED, "EICAR antivirus test signature matched"),
    FLAG_OS_DETECTED: ("signature", 90, _TIER_CONFIRMED, "Blocked/flagged by the OS or host antivirus engine"),
    FLAG_EXTENSION_MISMATCH: ("file_type", 55, _TIER_HEURISTIC, ""),
    FLAG_DOUBLE_EXTENSION: ("file_type", 50, _TIER_HEURISTIC, "Filename uses double extension to mask executable type"),
    FLAG_RTLO_SPOOF: ("file_type", 55, _TIER_HEURISTIC, "Unicode Right-to-Left Override (U+202E) character spoofing in filename"),
    # Threshold change (documented): 75 -> 50 / 65 -> 50 so archive abuse alone stays below "critical".
    FLAG_ZIP_BOMB: ("archive", 50, _TIER_HEURISTIC, "Decompression bomb characteristics (expansion ratio / declared size) - member not expanded"),
    FLAG_ZIP_SLIP: ("archive", 50, _TIER_HEURISTIC, "Archive member path escapes the extraction root (path traversal)"),
    FLAG_ARCHIVE_LIMIT: ("archive", 25, _TIER_PARTIAL, "Archive inspection depth, member count, or byte budget exceeded (partially scanned)"),
    FLAG_ENCRYPTED_ARCHIVE: ("archive", 30, _TIER_UNABLE, "Encrypted archive member could not be inspected"),
    FLAG_UNSUPPORTED_ARCHIVE: ("archive", 20, _TIER_UNABLE, "Unsupported container/compression format could not be unpacked"),
    FLAG_CORRUPT_CONTAINER: ("archive", 20, _TIER_UNABLE, "Corrupt or truncated container could not be parsed"),
    FLAG_UNREADABLE_FILE: ("access", 20, _TIER_UNABLE, "File could not be read (I/O or permission error) - contents not inspected"),
    FLAG_CONTENT_PARTIAL: ("coverage", 15, _TIER_PARTIAL, "Only part of the file content was inspected (size/time cap or cancellation)"),
    FLAG_DISK_IMAGE: ("coverage", 20, _TIER_PARTIAL, "Disk image scanned as raw bytes; its file system was not enumerated"),
    FLAG_MACRO_UNPARSED: ("coverage", 20, _TIER_PARTIAL, "Office macro container could not be parsed; VBA source not inspected"),
    FLAG_ADS: ("metadata", 40, _TIER_HEURISTIC, "Hidden NTFS Alternate Data Stream attached to removable file"),
    FLAG_AUTORUN: ("behavioral", 20, _TIER_WEAK, "USB autorun.inf configuration present"),
    FLAG_HIGH_ENTROPY: ("entropy", 25, _TIER_HEURISTIC, ""),
    FLAG_OBFUSCATED_SCRIPT_ENTROPY: ("entropy", 20, _TIER_HEURISTIC, ""),
    FLAG_HIDDEN_SYSTEM: ("metadata", 20, _TIER_HEURISTIC, "Suspicious hidden/system file attribute on removable USB file"),
    FLAG_KEYWORD_INDICATOR: ("behavioral", 25, _TIER_HEURISTIC, "Filename or contents reference malware terminology"),
    FLAG_RISKY_EXTENSION: ("behavioral", 20, _TIER_WEAK, ""),
    FLAG_MACRO_PRESENT: ("macro", 10, _TIER_WEAK, "Document contains VBA macro code"),
    FLAG_MACRO_AUTOEXEC: ("macro", 25, _TIER_HEURISTIC, "VBA macro has an automatic execution entry point"),
    FLAG_MACRO_AUTOEXEC_SUSPICIOUS: (
        "macro",
        50,
        _TIER_HEURISTIC,
        "Auto-executing VBA macro calls process/download/file-drop primitives",
    ),
    FLAG_PE_INJECTION_COMBO: ("signature", 30, _TIER_HEURISTIC, "PE references the cross-process injection API triad"),
    FLAG_ANALYZER_ERROR: ("coverage", 0, _TIER_ERROR, "Internal analyzer failure while inspecting this file"),
}

# Heuristic flags strong enough to recommend containment (and trigger the policy engine's
# port block in enforce mode), matching the former "high_suspicious" semantics.
HIGH_RISK_HEURISTIC_FLAGS: frozenset[str] = frozenset(
    {
        FLAG_EXTENSION_MISMATCH,
        FLAG_DOUBLE_EXTENSION,
        FLAG_RTLO_SPOOF,
        FLAG_ZIP_BOMB,
        FLAG_ZIP_SLIP,
        FLAG_MACRO_AUTOEXEC_SUSPICIOUS,
    }
)

_SEVERITY_ALIASES = {"warning": "medium", "info": "low", "informational": "low", "moderate": "medium"}
_VALID_SEVERITIES = ("critical", "high", "medium", "low")
_VALID_CONFIDENCE = ("high", "medium", "low")

# YARA points by (confidence, severity). Confirmed signatures (confidence high) use 85.
_YARA_POINTS: dict[str, dict[str, int]] = {
    "medium": {"critical": 60, "high": 50, "medium": 35, "low": 20},
    "low": {"critical": 35, "high": 35, "medium": 25, "low": 15},
}


def normalize_severity(value: object, default: str = "high") -> str:
    text = str(value or "").strip().lower()
    text = _SEVERITY_ALIASES.get(text, text)
    return text if text in _VALID_SEVERITIES else default


def normalize_confidence(value: object, default: str = "medium") -> str:
    text = str(value or "").strip().lower()
    return text if text in _VALID_CONFIDENCE else default


def _match_index(matches: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Strongest match per rule name (confidence first, then severity)."""
    order_conf = {"high": 3, "medium": 2, "low": 1}
    order_sev = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    index: dict[str, dict[str, Any]] = {}
    for m in matches:
        name = str(m.get("rule") or "")
        if not name:
            continue
        current = index.get(name)
        cand_key = (
            order_conf.get(normalize_confidence(m.get("confidence")), 0),
            order_sev.get(normalize_severity(m.get("severity")), 0),
        )
        if current is None:
            index[name] = m
            continue
        cur_key = (
            order_conf.get(normalize_confidence(current.get("confidence")), 0),
            order_sev.get(normalize_severity(current.get("severity")), 0),
        )
        if cand_key > cur_key:
            index[name] = m
    return index


def _flag_tier(flag: str, match_index: dict[str, dict[str, Any]]) -> str:
    if flag.startswith("malware_hash:"):
        return _TIER_CONFIRMED
    if flag.startswith("yara:"):
        match = match_index.get(flag.split(":", 1)[1])
        conf = normalize_confidence(match.get("confidence") if match else None)
        return _TIER_CONFIRMED if conf == "high" else _TIER_HEURISTIC
    spec = _FLAG_SPECS.get(flag)
    if spec is None:
        return _TIER_HEURISTIC
    return spec[2]


def score_file_risk(
    *,
    flags: tuple[str, ...] | list[str],
    entropy: float,
    file_type: FileTypeInfo,
    metadata: dict[str, Any],
    size_bytes: int,
    yara_matches: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
) -> tuple[int, str, tuple[dict[str, Any], ...]]:
    """Calculate explainable 0-100 risk score, severity tier, and contributing factors.

    Each factor carries ``tier`` (confirmed / heuristic / weak / partial / unable / error).
    Without confirmed evidence the total is capped at ``HEURISTIC_SCORE_CAP``.
    """
    factors: list[dict[str, Any]] = []
    seen: set[str] = set()
    match_index = _match_index(yara_matches)
    has_confirmed = False

    def _add(indicator: str, category: str, points: int, detail: str, tier: str) -> None:
        nonlocal has_confirmed
        if indicator in seen:
            return
        seen.add(indicator)
        if tier == _TIER_CONFIRMED:
            has_confirmed = True
        factors.append({"indicator": indicator, "category": category, "points": points, "detail": detail, "tier": tier})

    for flag in flags:
        if flag.startswith("malware_hash:"):
            _add(
                "known_malware_hash",
                "hash",
                100,
                f"Matched known malware digest/test signature ({flag.split(':', 1)[1]})",
                _TIER_CONFIRMED,
            )
            continue
        if flag.startswith("yara:"):
            rule_name = flag.split(":", 1)[1]
            match = match_index.get(rule_name, {})
            conf = normalize_confidence(match.get("confidence"))
            sev = normalize_severity(match.get("severity"))
            if conf == "high":
                _add(flag, "signature", 85, f"High-confidence signature matched ({rule_name}, {sev})", _TIER_CONFIRMED)
            else:
                points = _YARA_POINTS[conf][sev]
                desc = str(match.get("description") or rule_name)
                _add(flag, "signature", points, f"Heuristic rule {rule_name} ({sev}, {conf} confidence): {desc}", _TIER_HEURISTIC)
            continue
        spec = _FLAG_SPECS.get(flag)
        if spec is None:
            continue
        category, points, tier, detail = spec
        if flag == FLAG_EXTENSION_MISMATCH:
            detail = file_type.mismatch_detail or f"File signature '{file_type.magic_type}' conflicts with declared extension"
        elif flag == FLAG_HIGH_ENTROPY:
            detail = f"High Shannon entropy ({entropy:.2f} bits/byte) suggests packing or encryption"
        elif flag == FLAG_OBFUSCATED_SCRIPT_ENTROPY:
            detail = f"Elevated script entropy ({entropy:.2f} bits/byte) suggests obfuscated payload"
        elif flag == FLAG_RISKY_EXTENSION:
            detail = f"Executable or active script file type ({metadata.get('extension') or ''}) present on USB"
        indicator = "known_malware_hash" if flag == FLAG_EICAR else flag
        _add(indicator, category, points, detail, tier)

    total = sum(f["points"] for f in factors)
    cap = 100 if has_confirmed else HEURISTIC_SCORE_CAP
    total = max(0, min(cap, total))
    # Unchanged level thresholds; "critical" is now only reachable with confirmed evidence.
    if total >= 80:
        level = "critical"
    elif total >= 50:
        level = "high"
    elif total >= 20:
        level = "suspicious"
    else:
        level = "clean"

    _ = size_bytes
    return total, level, tuple(factors)


def classify_file_finding(
    *,
    flags: tuple[str, ...] | list[str],
    risk_score: int,
    yara_matches: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    coverage: Coverage | dict[str, Any] | None = None,
    analyzer_error: bool = False,
) -> tuple[str, str]:
    """Map evidence to an honest ``(ScanClassification value, confidence)`` pair.

    * confirmed tier                      -> ``confirmed_malicious`` / high
    * heuristic tier                      -> ``suspicious`` (never confirmed)
    * weak tier only (active content)     -> ``untrusted``
    * unreadable / encrypted / corrupt    -> ``unable_to_scan``
    * incomplete coverage                 -> ``partially_scanned``
    * analyzer exception                  -> ``error``
    * otherwise                           -> ``clean`` (complete coverage only)

    Mixed cases resolve with ``worst_scan_classification``.
    """
    match_index = _match_index(yara_matches)
    tiers = [_flag_tier(f, match_index) for f in flags]
    if _TIER_CONFIRMED in tiers:
        return ScanClassification.CONFIRMED_MALICIOUS.value, "high"

    candidates: list[ScanClassification] = [ScanClassification.CLEAN]
    if analyzer_error or _TIER_ERROR in tiers:
        candidates.append(ScanClassification.ERROR)
    if _TIER_UNABLE in tiers:
        candidates.append(ScanClassification.UNABLE_TO_SCAN)
    coverage_complete = True
    if isinstance(coverage, Coverage):
        coverage_complete = coverage.complete
    elif isinstance(coverage, dict):
        coverage_complete = bool(coverage.get("complete", True))
    if _TIER_PARTIAL in tiers or not coverage_complete:
        candidates.append(ScanClassification.PARTIALLY_SCANNED)
    if _TIER_WEAK in tiers:
        candidates.append(ScanClassification.UNTRUSTED)
    heuristic_flags = [f for f, t in zip(flags, tiers, strict=True) if t == _TIER_HEURISTIC]
    if heuristic_flags:
        candidates.append(ScanClassification.SUSPICIOUS)

    result = worst_scan_classification(list(candidates))
    if result == ScanClassification.SUSPICIOUS:
        strong = any(f in HIGH_RISK_HEURISTIC_FLAGS for f in heuristic_flags) or any(
            normalize_confidence(match_index.get(f.split(":", 1)[1], {}).get("confidence")) == "medium"
            for f in heuristic_flags
            if f.startswith("yara:")
        )
        if risk_score >= 70 and len(heuristic_flags) >= 2:
            confidence = "high"
        elif strong or len(heuristic_flags) >= 2:
            confidence = "medium"
        else:
            confidence = "low"
        return result.value, confidence
    if result == ScanClassification.CLEAN:
        # Static inspection cannot prove absence of malice; full coverage gives medium confidence.
        return result.value, "medium"
    return result.value, "low"


def is_high_risk_finding(
    classification: str,
    flags: Sequence[str],
    yara_matches: Sequence[dict[str, Any]],
    risk_score: int,
) -> bool:
    """Whether a finding should recommend containment (drives ``has_threats``).

    True for confirmed malicious findings and for ``suspicious`` findings backed by a
    high-risk heuristic (masquerading, archive abuse, auto-exec macro with suspicious calls,
    a critical/high-severity medium-confidence rule) or a heuristic score >= 70.
    """
    if classification == ScanClassification.CONFIRMED_MALICIOUS.value:
        return True
    if classification != ScanClassification.SUSPICIOUS.value:
        return False
    if any(f in HIGH_RISK_HEURISTIC_FLAGS for f in flags):
        return True
    if risk_score >= 70:
        return True
    index = _match_index(yara_matches)
    for flag in flags:
        if not flag.startswith("yara:"):
            continue
        match = index.get(flag.split(":", 1)[1], {})
        if normalize_severity(match.get("severity")) in ("critical", "high") and normalize_confidence(
            match.get("confidence")
        ) in ("high", "medium"):
            return True
    return False


# --------------------------------------------------------------------------------------
# Host antivirus (opt-in) and Authenticode
# --------------------------------------------------------------------------------------


def run_host_antivirus_scan(file_path: Path, *, timeout_seconds: float = 60.0) -> dict[str, Any]:
    """Opt-in host antivirus CLI triage of one file (read-only; remediation disabled).

    Always returns a dict with ``status`` in ``malicious | clean | error | timeout |
    unavailable`` and ``malicious`` (bool). Failures are reported, never swallowed, and a
    failure is never treated as a clean verdict by the caller.
    """
    if not file_path.is_file():
        return {"engine": "none", "status": "error", "malicious": False, "detail": "file not found"}
    if _is_windows_host():
        cli = _find_windows_defender_cli()
        if cli is None:
            return {"engine": "windows_defender", "status": "unavailable", "malicious": False, "detail": "MpCmdRun.exe not found"}
        # Arguments passed as a list (no shell); -DisableRemediation keeps the scan read-only.
        argv = [str(cli), "-Scan", "-ScanType", "3", "-File", str(file_path), "-DisableRemediation"]
        engine = "windows_defender"
        malicious_codes = {2}
    else:
        clamscan = shutil.which("clamscan")
        if not clamscan:
            return {"engine": "clamav", "status": "unavailable", "malicious": False, "detail": "clamscan not found on PATH"}
        argv = [clamscan, "--no-summary", "--infected", "--", str(file_path)]
        engine = "clamav"
        malicious_codes = {1}
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv list, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"engine": engine, "status": "timeout", "malicious": False, "detail": f"timed out after {timeout_seconds:.0f}s"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"engine": engine, "status": "error", "malicious": False, "detail": f"{type(exc).__name__}: {exc}"}
    output = (proc.stdout or proc.stderr or "").strip()[:2000]
    if proc.returncode in malicious_codes:
        return {"engine": engine, "status": "malicious", "malicious": True, "returncode": proc.returncode, "detail": output or "Threat detected"}
    if proc.returncode == 0:
        return {"engine": engine, "status": "clean", "malicious": False, "returncode": 0, "detail": f"{engine} reported no threat"}
    return {
        "engine": engine,
        "status": "error",
        "malicious": False,
        "returncode": proc.returncode,
        "detail": output or f"{engine} exited with code {proc.returncode}",
    }


_DEFENDER_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:-(\d+))?$")
_REPARSE_ATTR_MASK = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _parse_defender_version(name: str) -> tuple[int, ...] | None:
    """Parse Defender platform directory name (e.g. '4.18.24090.11-0') into numeric tuple."""
    match = _DEFENDER_VERSION_RE.fullmatch(name.strip())
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    if match.group(2) is not None:
        parts.append(int(match.group(2)))
    return tuple(parts)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR_MASK)


def _is_trusted_defender_exe(exe: Path, trusted_dir: Path) -> bool:
    """Verify candidate is a regular non-reparse executable directly inside trusted_dir."""
    if _is_reparse_or_symlink(trusted_dir) or _is_reparse_or_symlink(exe):
        return False
    try:
        st = exe.lstat()
        if not stat.S_ISREG(st.st_mode):
            return False
        resolved_exe = exe.resolve()
        resolved_dir = trusted_dir.resolve()
        return resolved_exe.parent == resolved_dir and resolved_exe.is_file()
    except OSError:
        return False


def _find_windows_defender_cli() -> Path | None:
    """Locate MpCmdRun.exe from trusted OS directories only (never arbitrary PATH)."""
    program_data = Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData")
    platform_root = program_data / "Microsoft" / "Windows Defender" / "Platform"
    if platform_root.is_dir() and not _is_reparse_or_symlink(platform_root):
        try:
            versioned_dirs: list[tuple[tuple[int, ...], Path]] = []
            for entry in platform_root.iterdir():
                if not entry.is_dir() or _is_reparse_or_symlink(entry):
                    continue
                ver = _parse_defender_version(entry.name)
                if ver is not None:
                    versioned_dirs.append((ver, entry))
            versioned_dirs.sort(key=lambda item: item[0], reverse=True)
            for _, sub in versioned_dirs:
                candidate = sub / "MpCmdRun.exe"
                if _is_trusted_defender_exe(candidate, sub):
                    return candidate
        except OSError:
            pass

    pf_candidates: list[Path] = []
    for env_key, default_dir in (("PROGRAMFILES", r"C:\Program Files"), ("PROGRAMW6432", "")):
        raw = os.environ.get(env_key) or default_dir
        if raw:
            base = Path(raw)
            if base not in pf_candidates:
                pf_candidates.append(base)

    for base in pf_candidates:
        defender_dir = base / "Windows Defender"
        if defender_dir.is_dir() and not _is_reparse_or_symlink(defender_dir):
            candidate = defender_dir / "MpCmdRun.exe"
            if _is_trusted_defender_exe(candidate, defender_dir):
                return candidate
    return None


def _is_windows_host() -> bool:
    """Return True when running on Windows."""
    return os.name == "nt"


_TRUST_RESULTS = {
    0: ("valid", "Embedded Authenticode signature verified (offline, revocation not checked)"),
    0x800B0100: ("unsigned", "No embedded Authenticode signature"),
    0x800B0003: ("unsigned", "File format not covered by Authenticode"),
    0x800B0001: ("unavailable", "Authenticode provider unavailable"),
    0x80096010: ("invalid", "Signature digest mismatch (file modified after signing)"),
    0x800B0109: ("invalid", "Signature chains to an untrusted root"),
    0x800B0111: ("invalid", "Signer explicitly distrusted"),
    0x800B0101: ("invalid", "Signing certificate expired"),
    0x80092026: ("unavailable", "Signature check blocked by local security settings"),
}
_AUTHENTICODE_LOCK = threading.Lock()


def verify_authenticode(path: Path) -> dict[str, str]:
    """Offline WinVerifyTrust check of an embedded Authenticode signature (Windows only).

    Uses ``WTD_REVOKE_NONE`` + ``WTD_CACHE_ONLY_URL_RETRIEVAL`` so no network access occurs.
    The result is evidence only: an unsigned/invalid/unavailable result is never treated as
    proof of malice.
    """
    if os.name != "nt":
        return {"status": "unavailable", "detail": "Authenticode verification is only available on Windows"}
    try:
        import ctypes
        from ctypes import wintypes

        from usb_analyzer.core.win32_ctypes import load_windll

        wintrust = load_windll("wintrust")
    except (OSError, ImportError) as exc:
        return {"status": "unavailable", "detail": f"wintrust unavailable: {exc}"}

    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.c_void_p),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    action = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    file_info = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), str(path), None, None)
    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = 2  # WTD_UI_NONE
    data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
    data.dwUnionChoice = 1  # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x1000 | 0x10  # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
    win_verify = wintrust.WinVerifyTrust
    win_verify.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    win_verify.restype = ctypes.c_long
    with _AUTHENTICODE_LOCK:
        try:
            raw = win_verify(None, ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF
        finally:
            data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
            win_verify(None, ctypes.byref(action), ctypes.byref(data))
    status, detail = _TRUST_RESULTS.get(raw, ("invalid", f"WinVerifyTrust returned 0x{raw:08X}"))
    return {"status": status, "detail": detail}


def probe_antivirus_capabilities() -> dict[str, Any]:
    """Honestly probe host antivirus CLI/daemon availability without running slow full scans."""
    if _is_windows_host():
        cli_path = _find_windows_defender_cli()
        if cli_path is None:
            return {
                "status": "UNAVAILABLE",
                "engine": "windows_defender",
                "binary_path": None,
                "integrated_in_scan_pipeline": False,
                "os_realtime_block_detection": True,
                "detail": "Windows Defender CLI (MpCmdRun.exe) was not found on this host.",
            }

        service_running: bool | None = None
        sc_exe = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "sc.exe"
        sc_cmd = str(sc_exe) if sc_exe.is_file() else (shutil.which("sc") or "sc")
        try:
            proc = subprocess.run(  # noqa: S603
                [sc_cmd, "query", "WinDefend"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                upper_out = proc.stdout.upper()
                if "RUNNING" in upper_out:
                    service_running = True
                elif "STOPPED" in upper_out or "PAUSED" in upper_out:
                    service_running = False
        except (OSError, subprocess.SubprocessError):
            service_running = None

        if service_running is False:
            return {
                "status": "INACTIVE",
                "engine": "windows_defender",
                "binary_path": str(cli_path),
                "integrated_in_scan_pipeline": False,
                "os_realtime_block_detection": True,
                "detail": "Windows Defender CLI is present, but the WinDefend service is stopped or paused.",
            }

        return {
            "status": "AVAILABLE",
            "engine": "windows_defender",
            "binary_path": str(cli_path),
            "integrated_in_scan_pipeline": False,
            "os_realtime_block_detection": True,
            "detail": (
                "Windows Defender CLI (MpCmdRun.exe) detected on host; scanner inspects OS real-time blocks "
                "(WinError 225) and invokes the CLI per flagged file only when host_av_scan_enabled is set."
            ),
        }

    clamscan_path = shutil.which("clamscan")
    clamdscan_path = shutil.which("clamdscan")
    if clamscan_path:
        return {
            "status": "AVAILABLE",
            "engine": "clamav",
            "binary_path": clamscan_path,
            "integrated_in_scan_pipeline": False,
            "os_realtime_block_detection": False,
            "detail": "ClamAV CLI (clamscan) is available on PATH (invoked per flagged file only when host_av_scan_enabled is set).",
        }
    if clamdscan_path:
        return {
            "status": "INACTIVE",
            "engine": "clamav",
            "binary_path": clamdscan_path,
            "integrated_in_scan_pipeline": False,
            "os_realtime_block_detection": False,
            "detail": "clamdscan client is present, but standalone clamscan binary is absent and daemon status is unverified.",
        }
    return {
        "status": "UNAVAILABLE",
        "engine": "none",
        "binary_path": None,
        "integrated_in_scan_pipeline": False,
        "os_realtime_block_detection": False,
        "detail": "No supported antivirus CLI (clamscan / MpCmdRun.exe) found on this host.",
    }


# --------------------------------------------------------------------------------------
# OLE Compound File (MS-CFB) reader and MS-OVBA decompression
# --------------------------------------------------------------------------------------

CFB_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MAXREGSECT = 0xFFFFFFFA
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_NOSTREAM = 0xFFFFFFFF


class CfbError(ValueError):
    """Malformed or out-of-bounds compound file structure."""


class OvbaError(ValueError):
    """Malformed MS-OVBA compressed container."""


@dataclass
class CfbEntry:
    index: int
    name: str
    entry_type: int  # 1 storage, 2 stream, 5 root
    left: int
    right: int
    child: int
    start: int
    size: int


class CompoundFile:
    """Minimal, bounded, read-only MS-CFB parser (v3 512-byte and v4 4096-byte sectors).

    Every chain walk is loop-checked and bounded by the container size, so malformed or
    hostile files raise ``CfbError`` instead of looping or allocating without bound.
    """

    def __init__(self, data: bytes, *, max_entries: int = 8192) -> None:
        if len(data) < 512 or data[:8] != CFB_SIGNATURE:
            raise CfbError("not an OLE compound file")
        self._data = data
        self.major_version = struct.unpack_from("<H", data, 0x1A)[0]
        sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise CfbError("unsupported sector size")
        self.sector_size = 1 << sector_shift
        self.mini_sector_size = 1 << mini_shift
        num_fat = struct.unpack_from("<I", data, 0x2C)[0]
        first_dir = struct.unpack_from("<I", data, 0x30)[0]
        self.mini_cutoff = struct.unpack_from("<I", data, 0x38)[0] or 4096
        first_minifat = struct.unpack_from("<I", data, 0x3C)[0]
        num_difat = struct.unpack_from("<I", data, 0x48)[0]
        first_difat = struct.unpack_from("<I", data, 0x44)[0]
        self._max_sectors = max(1, (len(data) + self.sector_size - 1) // self.sector_size)
        if num_fat > self._max_sectors:
            raise CfbError("FAT sector count exceeds container size")

        difat = list(struct.unpack_from("<109I", data, 0x4C))
        sid = first_difat
        seen: set[int] = set()
        while sid <= _MAXREGSECT and len(seen) < num_difat:
            if sid in seen:
                raise CfbError("DIFAT loop")
            seen.add(sid)
            sector = self._sector(sid)
            count = self.sector_size // 4 - 1
            difat.extend(struct.unpack_from(f"<{count}I", sector, 0))
            sid = struct.unpack_from("<I", sector, self.sector_size - 4)[0]
        fat_sids = [s for s in difat if s <= _MAXREGSECT][:num_fat]
        fat_bytes = b"".join(self._sector(s) for s in fat_sids)
        self._fat = struct.unpack(f"<{len(fat_bytes) // 4}I", fat_bytes)

        dir_bytes = self._read_chain(first_dir, self._fat, self.sector_size, self._sector)
        self.entries: list[CfbEntry] = []
        for i in range(min(len(dir_bytes) // 128, max_entries)):
            raw = dir_bytes[i * 128 : (i + 1) * 128]
            name_len = struct.unpack_from("<H", raw, 64)[0]
            name = raw[: max(0, min(name_len, 64) - 2)].decode("utf-16-le", errors="replace")
            entry_type = raw[66]
            left, right, child = struct.unpack_from("<III", raw, 68)
            start = struct.unpack_from("<I", raw, 116)[0]
            size = struct.unpack_from("<Q", raw, 120)[0]
            if self.major_version == 3:
                size &= 0xFFFFFFFF
            self.entries.append(CfbEntry(i, name, entry_type, left, right, child, start, size))
        if not self.entries or self.entries[0].entry_type != 5:
            raise CfbError("missing root directory entry")

        root = self.entries[0]
        self._mini_stream = b""
        self._minifat: tuple[int, ...] = ()
        if root.start <= _MAXREGSECT and root.size:
            self._mini_stream = self._read_chain(root.start, self._fat, self.sector_size, self._sector)[: root.size]
            minifat_bytes = self._read_chain(first_minifat, self._fat, self.sector_size, self._sector)
            self._minifat = struct.unpack(f"<{len(minifat_bytes) // 4}I", minifat_bytes)

    def _sector(self, sid: int) -> bytes:
        offset = (sid + 1) * self.sector_size
        if sid > _MAXREGSECT or offset >= len(self._data):
            raise CfbError(f"sector {sid} out of range")
        chunk = self._data[offset : offset + self.sector_size]
        if len(chunk) < self.sector_size:
            chunk = chunk + b"\x00" * (self.sector_size - len(chunk))
        return chunk

    def _mini_sector(self, sid: int) -> bytes:
        offset = sid * self.mini_sector_size
        if offset >= len(self._mini_stream):
            raise CfbError(f"mini sector {sid} out of range")
        return self._mini_stream[offset : offset + self.mini_sector_size]

    def _read_chain(self, start: int, table: Sequence[int], unit: int, reader: Any, size: int | None = None) -> bytes:
        if start in (_ENDOFCHAIN, _FREESECT):
            return b""
        parts: list[bytes] = []
        seen: set[int] = set()
        sid = start
        limit = len(table)
        while sid not in (_ENDOFCHAIN, _FREESECT):
            if sid > _MAXREGSECT or sid >= limit:
                raise CfbError("invalid sector id in chain")
            if sid in seen:
                raise CfbError("sector chain loop")
            seen.add(sid)
            parts.append(reader(sid))
            if size is not None and len(seen) * unit >= size:
                break
            sid = table[sid]
        data = b"".join(parts)
        return data if size is None else data[:size]

    def children(self, entry: CfbEntry) -> list[CfbEntry]:
        result: list[CfbEntry] = []
        if entry.child == _NOSTREAM:
            return result
        stack = [entry.child]
        seen: set[int] = set()
        while stack:
            idx = stack.pop()
            if idx == _NOSTREAM or idx >= len(self.entries) or idx in seen:
                continue
            seen.add(idx)
            node = self.entries[idx]
            result.append(node)
            stack.append(node.left)
            stack.append(node.right)
        return result

    def read_stream(self, entry: CfbEntry, max_bytes: int | None = None) -> bytes:
        if entry.entry_type != 2:
            raise CfbError("not a stream")
        size = entry.size if max_bytes is None else min(entry.size, max_bytes)
        if entry.size < self.mini_cutoff:
            if size > len(self._mini_stream):
                raise CfbError("mini stream entry exceeds mini stream")
            return self._read_chain(entry.start, self._minifat, self.mini_sector_size, self._mini_sector, size)
        if size > len(self._data):
            raise CfbError("stream size exceeds container")
        return self._read_chain(entry.start, self._fat, self.sector_size, self._sector, size)

    def walk(self) -> list[tuple[tuple[str, ...], CfbEntry]]:
        """All entries with their storage path (bounded by the entry table)."""
        out: list[tuple[tuple[str, ...], CfbEntry]] = []
        stack: list[tuple[tuple[str, ...], CfbEntry]] = [((), self.entries[0])]
        visited: set[int] = set()
        while stack:
            path, node = stack.pop()
            if node.index in visited:
                continue
            visited.add(node.index)
            for child in self.children(node):
                child_path = (*path, child.name)
                out.append((child_path, child))
                if child.entry_type in (1, 5):
                    stack.append((child_path, child))
        return out


def decompress_ovba(data: bytes, max_output: int = 8 * 1024 * 1024) -> bytes:
    """MS-OVBA 2.4.1 CompressedContainer decompression (bounded output)."""
    if not data or data[0] != 0x01:
        raise OvbaError("missing CompressedContainer signature byte")
    out = bytearray()
    pos = 1
    n = len(data)
    while pos < n:
        if pos + 2 > n:
            break
        header = struct.unpack_from("<H", data, pos)[0]
        if header == 0 and not any(data[pos : pos + 16]):
            break  # zero padding after the last chunk
        chunk_size = (header & 0x0FFF) + 3
        if (header >> 12) & 0x7 != 0b011:
            raise OvbaError(f"invalid chunk signature at offset {pos}")
        compressed = bool(header & 0x8000)
        chunk_end = min(pos + chunk_size, n)
        pos += 2
        chunk_start = len(out)
        if not compressed:
            out += data[pos : pos + 4096]
            pos = chunk_end if chunk_end > pos else pos + 4096
        else:
            while pos < chunk_end:
                flag_byte = data[pos]
                pos += 1
                for bit in range(8):
                    if pos >= chunk_end:
                        break
                    if not (flag_byte >> bit) & 1:
                        out.append(data[pos])
                        pos += 1
                        continue
                    if pos + 2 > chunk_end:
                        raise OvbaError("truncated copy token")
                    token = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    difference = len(out) - chunk_start
                    bit_count = max((difference - 1).bit_length(), 4)
                    length_mask = 0xFFFF >> bit_count
                    offset = (token >> (16 - bit_count)) + 1
                    length = (token & length_mask) + 3
                    if offset > difference:
                        raise OvbaError("copy token references data before chunk start")
                    src = len(out) - offset
                    if offset >= length:
                        out += out[src : src + length]
                    else:
                        for i in range(length):
                            out.append(out[src + i])
        if len(out) > max_output:
            raise OvbaError("decompressed output exceeds limit")
    return bytes(out)


def _decode_codepage(raw: bytes, codepage: int) -> str:
    try:
        codecs.lookup(f"cp{codepage}")
        return raw.decode(f"cp{codepage}", errors="replace")
    except LookupError:
        return raw.decode("latin-1", errors="replace")


def parse_vba_dir_stream(dir_data: bytes) -> tuple[int, list[dict[str, Any]]]:
    """Parse the decompressed VBA ``dir`` stream: (codepage, [{name, stream, offset}])."""
    pos = 0
    codepage = 1252
    modules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    n = len(dir_data)
    while pos + 6 <= n:
        rec_id, size = struct.unpack_from("<HI", dir_data, pos)
        pos += 6
        if rec_id == 0x0009:  # PROJECTVERSION: size field is 4 but 6 bytes follow
            size = 6
        if size > n - pos:
            raise OvbaError("dir record exceeds stream")
        rec = dir_data[pos : pos + size]
        pos += size
        if rec_id == 0x0003 and size >= 2:
            codepage = struct.unpack_from("<H", rec, 0)[0]
        elif rec_id == 0x0019:
            current = {"name": _decode_codepage(rec, codepage), "stream": None, "offset": 0}
            modules.append(current)
        elif rec_id == 0x001A and current is not None:
            current["stream"] = _decode_codepage(rec, codepage)
        elif rec_id == 0x0032 and current is not None and rec:
            current["stream"] = rec.decode("utf-16-le", errors="replace") or current.get("stream")
        elif rec_id == 0x0031 and current is not None and size >= 4:
            current["offset"] = struct.unpack_from("<I", rec, 0)[0]
        elif rec_id == 0x0010:
            break
    return codepage, [m for m in modules if m.get("stream")]


_VBA_AUTOEXEC_RE = re.compile(
    r"^[ \t]*(?:Private[ \t]+|Public[ \t]+)?Sub[ \t]+(AutoOpen|Auto_Open|AutoExec|AutoClose|Auto_Close|AutoNew|"
    r"Document_Open|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Presentation_Open)\b",
    re.IGNORECASE | re.MULTILINE,
)
_VBA_SUSPICIOUS_RE = re.compile(
    r"(\bShell\b|WScript\.Shell|ShellExecute|URLDownloadToFile|powershell|cmd(?:\.exe)?\s*/c|MSXML2\.XMLHTTP|"
    r"XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream|SaveToFile|CallByName|\.Run\b|\.Exec\b|"
    r"Scripting\.FileSystemObject|CreateObject\b|GetObject\b|Environ\b|Lib\s+\"kernel32)",
    re.IGNORECASE,
)


def inspect_vba_source(source: str) -> dict[str, Any]:
    """Heuristic inspection of decompressed VBA source (evidence lines are truncated)."""
    auto_exec = sorted({m.group(1) for m in _VBA_AUTOEXEC_RE.finditer(source)}, key=str.lower)
    suspicious: list[str] = []
    evidence: list[str] = []
    for line in source.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("'") or stripped.lower().startswith("attribute "):
            continue
        hits = {m.group(1) for m in _VBA_SUSPICIOUS_RE.finditer(stripped)}
        if hits or _VBA_AUTOEXEC_RE.search(stripped):
            for hit in hits:
                if hit not in suspicious:
                    suspicious.append(hit)
            if len(evidence) < 12:
                evidence.append(stripped[:200])
    # "CreateObject"/"Environ" alone are weak; require a process/download/drop primitive.
    strong = [s for s in suspicious if s.lower() not in ("createobject", "getobject", "environ")]
    return {"auto_exec": auto_exec, "suspicious_calls": suspicious, "strong_calls": strong, "evidence": evidence}


def extract_vba_modules(cfb_data: bytes, *, max_source_bytes: int = 4 * 1024 * 1024) -> dict[str, Any]:
    """Extract and decompress VBA module source from an OLE container (vbaProject.bin / .doc / .xls).

    Returns ``{"vba_present": bool, "modules": [{"name", "stream", "source"}], "errors": [...]}``.
    Raises ``CfbError`` / ``OvbaError`` when the container itself cannot be parsed.
    """
    cfb = CompoundFile(cfb_data)
    result: dict[str, Any] = {"vba_present": False, "modules": [], "errors": []}
    total = 0
    for path, entry in cfb.walk():
        if entry.entry_type != 1 or entry.name.lower() != "vba":
            continue
        children = {c.name.lower(): c for c in cfb.children(entry)}
        dir_entry = children.get("dir")
        if dir_entry is None or dir_entry.entry_type != 2:
            continue
        result["vba_present"] = True
        dir_data = decompress_ovba(cfb.read_stream(dir_entry, max_bytes=max_source_bytes), max_output=max_source_bytes)
        codepage, modules = parse_vba_dir_stream(dir_data)
        if not modules:
            result["errors"].append(f"{'/'.join(path)}: dir stream lists no modules")
        for module in modules:
            stream_entry = children.get(str(module["stream"]).lower())
            if stream_entry is None or stream_entry.entry_type != 2:
                result["errors"].append(f"module stream '{module['stream']}' missing")
                continue
            try:
                raw = cfb.read_stream(stream_entry, max_bytes=max_source_bytes * 2)
                offset = int(module.get("offset") or 0)
                if offset >= len(raw):
                    raise OvbaError("module text offset beyond stream")
                source_bytes = decompress_ovba(raw[offset:], max_output=max_source_bytes)
            except (CfbError, OvbaError) as exc:
                result["errors"].append(f"module '{module['name']}': {exc}")
                continue
            total += len(source_bytes)
            if total > max_source_bytes * 4:
                result["errors"].append("VBA source budget exceeded; remaining modules not inspected")
                break
            result["modules"].append(
                {"name": module["name"], "stream": module["stream"], "source": _decode_codepage(source_bytes, codepage)}
            )
    return result


# --------------------------------------------------------------------------------------
# Miscellaneous helpers
# --------------------------------------------------------------------------------------


class Deadline:
    """Monotonic per-file time budget."""

    __slots__ = ("_end",)

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + max(0.0, seconds)

    @property
    def expired(self) -> bool:
        return time.monotonic() >= self._end
