"""Deep static & behavioral file analysis for removable USB media.

Computes single-pass SHA-256 and MD5 hashes, Shannon entropy, magic-byte file
type verification (plus COFF/PE header metadata), OS file attributes/timestamps,
evidence-based threat classification, and an explainable 0-100 risk score with
per-indicator weight breakdowns.
"""

from __future__ import annotations

import hashlib
import math
import os
import shutil
import stat
import struct
import subprocess
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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

_HEADER_SAMPLE_BYTES = 36864  # Exceeds 0x8006 (ISO-9660 'CD001' PVD offset)
_EXACT_ENTROPY_LIMIT_BYTES = 1024 * 1024
_WINDOW_SAMPLE_BYTES = 32768
_FILE_ATTRIBUTE_READONLY = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)
_FILE_ATTRIBUTE_HIDDEN = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
_FILE_ATTRIBUTE_SYSTEM = getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)

_WARNING_YARA_RULES: frozenset[str] = frozenset({
    "Macro_AutoExec",
    "UPX_Packed_PE_Binary",
    "Suspicious_PE_Injection_APIs",
    "Suspicious_PE_Keylogger_APIs",
})
_MASQUERADE_YARA_RULES: frozenset[str] = frozenset(
    {"Disguised_PE_Executable", "Double_Extension_Masquerade", "RTLO_Character_Spoof"}
)

_NATURALLY_COMPRESSED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".tar", ".tgz", ".cab",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".avif",
        ".mp3", ".aac", ".ogg", ".flac", ".m4a", ".mp4", ".mkv", ".avi", ".mov", ".webm",
        ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf",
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

_OFFICE_OPENXML_EXTENSIONS: frozenset[str] = frozenset({".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"})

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
    (b"\x1f\x8b\x08", 0, "GZIP Archive", "application/gzip", True),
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


def analyze_file_stream(path: Path, chunk_size: int = 1024 * 1024) -> tuple[str, str, float, int, bytes]:
    """Read a file in chunks once, returning (sha256, md5, entropy, size_bytes, header_sample)."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5(usedforsecurity=False)
    byte_counts: Counter[int] = Counter()
    total_bytes = 0
    entropy_sample_bytes = 0
    header_parts: list[bytes] = []
    header_collected = 0

    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            sha256_h.update(chunk)
            md5_h.update(chunk)
            chunk_len = len(chunk)
            prev_total = total_bytes
            total_bytes += chunk_len
            if header_collected < _HEADER_SAMPLE_BYTES:
                take = min(chunk_len, _HEADER_SAMPLE_BYTES - header_collected)
                header_parts.append(chunk[:take])
                header_collected += take

            if prev_total < _EXACT_ENTROPY_LIMIT_BYTES:
                byte_counts.update(chunk)
                entropy_sample_bytes += chunk_len
            elif chunk_len >= _WINDOW_SAMPLE_BYTES * 4:
                step = chunk_len // 4
                for i in range(4):
                    start = i * step
                    window = chunk[start : start + _WINDOW_SAMPLE_BYTES]
                    byte_counts.update(window)
                    entropy_sample_bytes += len(window)
            else:
                sample_len = max(1, chunk_len // 8)
                window = chunk[:sample_len]
                byte_counts.update(window)
                entropy_sample_bytes += len(window)

    entropy = _entropy_from_counts(byte_counts.values(), entropy_sample_bytes)
    return sha256_h.hexdigest(), md5_h.hexdigest(), entropy, total_bytes, b"".join(header_parts)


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

    for sig, offset, label, mime, compressed in _MAGIC_SIGNATURES:
        if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
            if sig == b"MZ" and pe_info is None and (len(header) < 64 or _looks_like_text(header[:256])):
                continue
            mismatch = False
            detail = None
            if label in ("PE Executable (MZ/PE)", "ELF Executable", "Mach-O Binary", "Mach-O 64-bit Binary"):
                if ext and ext not in {".exe", ".dll", ".sys", ".scr", ".com", ".efi", ".drv", ".ocx", ".bin", ".elf", ".so"}:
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

    if len(header) >= 0x8006 and header[0x8001:0x8006] == b"CD001":
        return FileTypeInfo("ISO Disk Image", "application/x-iso9660-image", True, False)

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


def score_file_risk(
    *,
    flags: tuple[str, ...] | list[str],
    entropy: float,
    file_type: FileTypeInfo,
    metadata: dict[str, Any],
    size_bytes: int,
    yara_matches: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
) -> tuple[int, str, tuple[dict[str, Any], ...]]:
    """Calculate explainable 0-100 risk score, severity tier, and contributing factors."""
    factors: list[dict[str, Any]] = []
    seen_indicators: set[str] = set()
    yara_severity_by_rule = {
        str(m.get("rule", "")): str(m.get("severity", "")).lower()
        for m in yara_matches
        if m.get("rule")
    }

    def _add(indicator: str, category: str, points: int, detail: str) -> None:
        if indicator in seen_indicators:
            return
        seen_indicators.add(indicator)
        factors.append({
            "indicator": indicator,
            "category": category,
            "points": points,
            "detail": detail,
        })

    for flag in flags:
        if flag == "eicar_test_file" or flag.startswith("malware_hash:"):
            _add("known_malware_hash", "hash", 100, f"Matched known malware digest/test signature ({flag})")
        elif flag.startswith("yara:"):
            rule_name = flag.split(":", 1)[1]
            rule_sev = yara_severity_by_rule.get(rule_name, "")
            if rule_name in _WARNING_YARA_RULES or rule_sev == "warning":
                points = 40 if rule_name == "Macro_AutoExec" else 35
                _add(flag, "signature", points, f"YARA heuristic warning rule matched ({rule_name})")
            elif rule_name in _MASQUERADE_YARA_RULES:
                _add(flag, "file_type", 50, f"YARA spoofing/masquerade rule matched ({rule_name})")
            else:
                _add(flag, "signature", 75, f"YARA signature rule matched ({rule_name})")
        elif flag == "os_detected_malware":
            _add(flag, "signature", 90, "Blocked/quarantined by OS security engine")
        elif flag == FLAG_EXTENSION_MISMATCH:
            _add(
                flag,
                "file_type",
                55,
                file_type.mismatch_detail or f"File signature '{file_type.magic_type}' conflicts with declared extension",
            )
        elif flag == "double_extension_masquerade":
            _add(flag, "file_type", 50, "Filename uses double extension to mask executable type")
        elif flag == "rtlo_filename_spoof":
            _add(flag, "file_type", 55, "Unicode Right-to-Left Override (U+202E) character spoofing in filename")
        elif flag == FLAG_ZIP_BOMB:
            _add(flag, "archive", 75, "ZIP decompression bomb heuristic triggered during bounded archive scan")
        elif flag == FLAG_ZIP_SLIP:
            _add(flag, "archive", 65, "ZIP archive member contains unsafe path traversal sequence")
        elif flag == FLAG_ARCHIVE_LIMIT:
            _add(flag, "archive", 25, "Archive inspection depth, member count, or byte budget exceeded (partially scanned)")
        elif flag == FLAG_ENCRYPTED_ARCHIVE:
            _add(flag, "archive", 30, "Password-protected/encrypted archive contents could not be scanned")
        elif flag == FLAG_UNSUPPORTED_ARCHIVE:
            _add(flag, "archive", 20, "Unsupported container archive format (.rar/.7z/.iso) could not be unpacked")
        elif flag == FLAG_UNREADABLE_FILE:
            _add(flag, "access", 20, "File could not be read due to OS/permission lock (unable to scan)")
        elif flag == "ntfs_alternate_data_stream":
            _add(flag, "metadata", 40, "Hidden NTFS Alternate Data Stream attached to removable file")
        elif flag == "autorun_inf":
            _add(flag, "behavioral", 35, "USB autorun.inf auto-execution configuration present")
        elif flag == FLAG_HIGH_ENTROPY:
            _add(flag, "entropy", 25, f"High Shannon entropy ({entropy:.2f} bits/byte) suggests packing or encryption")
        elif flag == FLAG_OBFUSCATED_SCRIPT_ENTROPY:
            _add(flag, "entropy", 20, f"Elevated script entropy ({entropy:.2f} bits/byte) suggests obfuscated payload")
        elif flag == FLAG_HIDDEN_SYSTEM:
            _add(flag, "metadata", 20, "Suspicious hidden/system file attribute on removable USB file")
        elif flag == FLAG_KEYWORD_INDICATOR:
            _add(flag, "behavioral", 25, "Filename or contents reference suspicious malware indicators")
        elif flag == "risky_extension":
            ext = metadata.get("extension") or ""
            _add(flag, "behavioral", 20, f"Executable or active script file type ({ext}) present on USB")

    total = min(100, sum(f["points"] for f in factors))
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
) -> tuple[str, str]:
    """Map evidence signals to an honest (classification, confidence) pair.

    Avoids false-positive ``confirmed_malicious`` labels on lone macros,
    high entropy, or risky extensions without corroborating malware evidence.
    """
    if not flags and risk_score < 20:
        return "informational", "low"

    flag_set = set(flags)
    yara_severity_by_rule = {
        str(m.get("rule", "")): str(m.get("severity", "")).lower()
        for m in yara_matches
        if m.get("rule")
    }

    has_hash_ioc = "eicar_test_file" in flag_set or any(f.startswith("malware_hash:") for f in flag_set)
    has_os_av = "os_detected_malware" in flag_set

    yara_rules = [f.split(":", 1)[1] for f in flag_set if f.startswith("yara:")]
    has_critical_payload_yara = any(
        rule_name not in _WARNING_YARA_RULES
        and rule_name not in _MASQUERADE_YARA_RULES
        and yara_severity_by_rule.get(rule_name, "critical") != "warning"
        for rule_name in yara_rules
    )
    has_warning_yara = any(
        rule_name in _WARNING_YARA_RULES or yara_severity_by_rule.get(rule_name) == "warning"
        for rule_name in yara_rules
    )

    if has_hash_ioc or has_os_av or has_critical_payload_yara:
        return "confirmed_malicious", "high"

    high_suspicious_flags = {
        FLAG_EXTENSION_MISMATCH,
        "double_extension_masquerade",
        "rtlo_filename_spoof",
        FLAG_ZIP_BOMB,
        FLAG_ZIP_SLIP,
        "yara:Disguised_PE_Executable",
        "yara:Double_Extension_Masquerade",
        "yara:RTLO_Character_Spoof",
    }
    if bool(flag_set & high_suspicious_flags) or risk_score >= 70:
        confidence = "high" if (risk_score >= 75 or len(flag_set) >= 2) else "medium"
        return "high_suspicious", confidence

    unscannable_flags = {
        FLAG_ENCRYPTED_ARCHIVE,
        FLAG_UNSUPPORTED_ARCHIVE,
        FLAG_UNREADABLE_FILE,
    }
    has_unscannable = bool(flag_set & unscannable_flags)
    if (
        has_warning_yara
        or "autorun_inf" in flag_set
        or (not has_unscannable and (risk_score >= 35 or len(flag_set) >= 2))
        or (has_unscannable and risk_score >= 50)
    ):
        return "medium_suspicious", "medium"

    if has_unscannable:
        return "unable_to_scan", "low"

    if FLAG_ARCHIVE_LIMIT in flag_set:
        return "partially_scanned", "low"

    if flag_set or risk_score >= 20:
        return "low_suspicious", "low"

    return "informational", "low"


def run_host_antivirus_scan(file_path: Path, *, timeout_seconds: float = 10.0) -> dict[str, Any] | None:
    """Opt-in host antivirus CLI triage on an already-flagged suspicious file.

    Returns structured verdict when Windows Defender CLI (MpCmdRun.exe) or ClamAV
    (clamscan) actively identifies malware or completes cleanly; returns None when
    unavailable or skipped.
    """
    if not file_path.is_file():
        return None
    if os.name == "nt":
        cli = _find_windows_defender_cli()
        if cli is None:
            return None
        try:
            proc = subprocess.run(  # noqa: S603
                [str(cli), "-Scan", "-ScanType", "3", "-File", str(file_path), "-DisableRemediation"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            if proc.returncode == 2:
                return {"engine": "windows_defender", "malicious": True, "detail": proc.stdout.strip() or proc.stderr.strip()}
            if proc.returncode == 0:
                return {"engine": "windows_defender", "malicious": False, "detail": "Defender clean"}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"engine": "windows_defender", "malicious": False, "error": str(exc)}
        return None

    clamscan = shutil.which("clamscan")
    if not clamscan:
        return None
    try:
        proc = subprocess.run(  # noqa: S603
            [clamscan, "--no-summary", "--infected", str(file_path)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 1:
            return {"engine": "clamav", "malicious": True, "detail": proc.stdout.strip() or "Infected"}
        if proc.returncode == 0:
            return {"engine": "clamav", "malicious": False, "detail": "ClamAV clean"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"engine": "clamav", "malicious": False, "error": str(exc)}
    return None


def _find_windows_defender_cli() -> Path | None:
    which_hit = shutil.which("MpCmdRun.exe")
    candidates: list[Path] = []
    if which_hit:
        candidates.append(Path(which_hit))
    program_files = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
    candidates.append(program_files / "Windows Defender" / "MpCmdRun.exe")

    platform_root = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"
    if platform_root.is_dir():
        try:
            subdirs = sorted((d for d in platform_root.iterdir() if d.is_dir()), reverse=True)
            for sub in subdirs:
                candidates.append(sub / "MpCmdRun.exe")
        except OSError:
            pass

    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _is_windows_host() -> bool:
    """Return True when running on Windows."""
    return os.name == "nt"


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
                "(WinError 225) without spawning slow per-file CLI subprocesses."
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
            "detail": "ClamAV CLI (clamscan) is available on PATH (not automatically invoked per file).",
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
