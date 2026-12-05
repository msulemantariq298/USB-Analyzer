"""Read-only storage scanner: SHA-256/MD5 hashing, magic file types, entropy, metadata, YARA-X, and risk scoring.

The scanner never mounts drives or modifies/deletes files during inspection. It
walks a target directory safely (skipping symlinks/reparse points and OS metadata
folders) and computes comprehensive static and behavioral characteristics.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from usb_analyzer.core.config import get_settings
from usb_analyzer.storage_scanner.analyzer import (
    FLAG_EXTENSION_MISMATCH,
    FLAG_HIDDEN_SYSTEM,
    FLAG_HIGH_ENTROPY,
    FLAG_OBFUSCATED_SCRIPT_ENTROPY,
    FLAG_UNREADABLE_FILE,
    FLAG_ZIP_BOMB,
    FLAG_ZIP_SLIP,
    analyze_file_stream,
    classify_file_finding,
    detect_magic_file_type,
    extract_file_metadata,
    run_host_antivirus_scan,
    score_file_risk,
)
from usb_analyzer.storage_scanner.signatures import SignatureEngine

CHUNK_SIZE = 1024 * 1024

# Extensions flagged as risky per project specification
RISKY_EXTENSIONS: frozenset[str] = frozenset(
    {
        # Executables / installers
        ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".cpl",
        ".jar", ".appx", ".msix", ".application",
        # Scripts
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta",
        # Shortcuts / system
        ".lnk", ".scf", ".url", ".reg", ".msc", ".chm",
        # Macro-enabled Office
        ".docm", ".xlsm", ".pptm", ".dotm",
        # Disk images
        ".iso", ".img", ".vhd", ".vhdx",
    }
)

_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta"}
)

IGNORED_SYSTEM_DIRS: frozenset[str] = frozenset(
    {
        "system volume information",
        "$recycle.bin",
        ".trashes",
        ".spotlight-v100",
        ".fseventsd",
        ".temporaryitems",
    }
)

AUTORUN_FILENAME = "autorun.inf"

FLAG_AUTORUN = "autorun_inf"
FLAG_RISKY_EXTENSION = "risky_extension"
FLAG_DOUBLE_EXTENSION = "double_extension_masquerade"
FLAG_RTLO_SPOOF = "rtlo_filename_spoof"
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_NON_THREAT_YARA_WARNINGS: frozenset[str] = frozenset(
    {
        "yara:Macro_AutoExec",
        "yara:UPX_Packed_PE_Binary",
        "yara:Suspicious_PE_Injection_APIs",
        "yara:Suspicious_PE_Keylogger_APIs",
    }
)


@dataclass(frozen=True)
class FileFinding:
    path: str  # relative to the scan root, POSIX-style
    size: int
    sha256: str
    flags: tuple[str, ...] = ()
    md5: str = ""
    file_type: str = "Unknown"
    entropy: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)
    risk_score: int = 0
    risk_level: str = "clean"
    risk_factors: tuple[dict[str, Any], ...] = ()
    change_status: str = "initial"  # "new" | "modified" | "existing" | "initial"
    classification: str = "informational"
    confidence: str = "low"
    yara_matches: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "md5": self.md5,
            "file_type": self.file_type,
            "entropy": self.entropy,
            "metadata": self.metadata,
            "flags": list(self.flags),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "classification": self.classification,
            "confidence": self.confidence,
            "yara_matches": list(self.yara_matches),
            "risk_factors": list(self.risk_factors),
            "change_status": self.change_status,
        }


@dataclass
class ScanResult:
    root: str
    files: list[FileFinding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    @property
    def flagged(self) -> list[FileFinding]:
        return [f for f in self.files if f.flags or f.risk_score >= 20]

    @property
    def max_risk_score(self) -> int:
        return max((f.risk_score for f in self.files), default=0)

    @property
    def volume_risk_level(self) -> str:
        score = self.max_risk_score
        if score >= 80 or self.has_threats:
            return "critical"
        if score >= 50:
            return "high"
        if score >= 20 or self.flagged or self.errors:
            return "suspicious"
        return "clean"

    @property
    def has_threats(self) -> bool:
        """Return True if any high-severity malware, masquerade, or critical signature match was detected."""
        threat_prefixes = (
            "malware_hash:",
            "eicar_test_file",
            "os_detected_malware",
            "double_extension_masquerade",
            "rtlo_filename_spoof",
            FLAG_EXTENSION_MISMATCH,
            FLAG_ZIP_BOMB,
            FLAG_ZIP_SLIP,
        )
        for finding in self.files:
            if finding.classification in ("high_suspicious", "confirmed_malicious"):
                return True
            if finding.risk_score >= 70:
                return True
            for flag in finding.flags:
                if flag.startswith("yara:") and flag not in _NON_THREAT_YARA_WARNINGS:
                    return True
                if any(flag == p or flag.startswith(p) for p in threat_prefixes):
                    return True
        return any(err.get("threat") for err in self.errors)

    def to_details(self) -> dict[str, Any]:
        """JSON-serialisable dict suitable for ``DeviceEvent.details``."""
        ranked_files = sorted(self.files, key=lambda f: (-f.risk_score, f.path))
        new_files = [f.path for f in self.files if f.change_status == "new"]
        modified_files = [f.path for f in self.files if f.change_status == "modified"]
        return {
            "root": self.root,
            "files_scanned": len(self.files),
            "flagged_count": len(self.flagged),
            "has_threats": self.has_threats,
            "max_risk_score": self.max_risk_score,
            "volume_risk_level": self.volume_risk_level,
            "new_files_count": len(new_files),
            "modified_files_count": len(modified_files),
            "new_files": new_files,
            "modified_files": modified_files,
            "flagged": [f.to_dict() for f in self.flagged],
            "file_analyses": [f.to_dict() for f in ranked_files[:100]],
            "errors": self.errors,
        }


def sha256_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Hash a file using chunked reads so large files are not loaded into memory."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def flag_file(name: str, risky_extensions: frozenset[str] = RISKY_EXTENSIONS) -> tuple[str, ...]:
    lowered = name.lower()
    normalized = {ext.lower() for ext in risky_extensions}
    flags: list[str] = []
    if lowered == AUTORUN_FILENAME:
        flags.append(FLAG_AUTORUN)
    if Path(lowered).suffix in normalized:
        flags.append(FLAG_RISKY_EXTENSION)
    if "\u202e" in name:
        flags.append(FLAG_RTLO_SPOOF)
    parts = lowered.split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in normalized:
        trusted_exts = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "mp4"}
        if parts[-2] in trusted_exts:
            flags.append(FLAG_DOUBLE_EXTENSION)
    return tuple(flags)


def _enumerate_ntfs_alternate_streams(path: Path) -> list[str]:
    """Enumerate non-default NTFS Alternate Data Streams (excluding default ::$DATA and :Zone.Identifier)."""
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes

    from usb_analyzer.core.win32_ctypes import load_windll

    kernel32 = load_windll("kernel32")

    class _WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [
            ("StreamSize", ctypes.c_longlong),
            ("cStreamName", wintypes.WCHAR * 296),
        ]

    kernel32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.FindFirstStreamW.restype = wintypes.HANDLE
    kernel32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.FindNextStreamW.restype = wintypes.BOOL
    kernel32.FindClose.argtypes = [wintypes.HANDLE]
    kernel32.FindClose.restype = wintypes.BOOL

    data = _WIN32_FIND_STREAM_DATA()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel32.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    if handle in (None, 0, -1, invalid_handle):
        return []

    suspicious_streams: list[str] = []
    try:
        while True:
            sname = str(data.cStreamName or "")
            if sname and sname.upper() not in ("::$DATA", ":ZONE.IDENTIFIER:$DATA"):
                suspicious_streams.append(sname)
            if not kernel32.FindNextStreamW(handle, ctypes.byref(data)):
                break
    finally:
        kernel32.FindClose(handle)
    return suspicious_streams


def scan_path(
    root: str | Path,
    risky_extensions: frozenset[str] = RISKY_EXTENSIONS,
    chunk_size: int = CHUNK_SIZE,
    signature_engine: SignatureEngine | None = None,
    skip_system_dirs: bool = True,
    changed_files: dict[str, str] | None = None,
) -> ScanResult:
    """Read-only scan of a folder/volume root without following symlinks or reparse points."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    root_path = Path(root)
    if _is_reparse_point(root_path):
        raise ValueError("Scan root must not be a symlink or reparse point")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_path}")

    normalized_risky = {ext.lower() for ext in risky_extensions}
    result = ScanResult(root=str(root_path))
    pending = [root_path]

    while pending:
        current = pending.pop()
        try:
            entries = sorted(current.iterdir())
        except OSError as exc:
            err_dict = {"path": _rel(root_path, current), "error": type(exc).__name__}
            if getattr(exc, "winerror", None) == 225:
                err_dict["threat"] = "antivirus_quarantined_by_os"
            result.errors.append(err_dict)
            continue

        for entry in entries:
            try:
                if _is_reparse_point(entry):
                    continue
                if entry.is_dir():
                    if skip_system_dirs and entry.name.lower() in IGNORED_SYSTEM_DIRS:
                        continue
                    pending.append(entry)
                elif entry.is_file():
                    rel_path = _rel(root_path, entry)
                    st = entry.stat()
                    sha256, md5, entropy, total_size, header = analyze_file_stream(entry, chunk_size)
                    type_info = detect_magic_file_type(header, entry.suffix)
                    metadata = extract_file_metadata(entry, type_info, stat_result=st)

                    flags = list(flag_file(entry.name, risky_extensions))

                    if type_info.extension_mismatch and FLAG_EXTENSION_MISMATCH not in flags:
                        flags.append(FLAG_EXTENSION_MISMATCH)

                    ext_lower = entry.suffix.lower()
                    if ext_lower in _SCRIPT_EXTENSIONS and entropy >= 6.2:
                        flags.append(FLAG_OBFUSCATED_SCRIPT_ENTROPY)
                    elif not metadata["expected_compressed"] and entropy >= 7.2:
                        flags.append(FLAG_HIGH_ENTROPY)

                    is_os_hidden_non_dot = metadata["hidden"] and not entry.name.startswith(".")
                    if (is_os_hidden_non_dot or metadata["system"]) and (
                        entry.name.lower() == AUTORUN_FILENAME
                        or ext_lower in normalized_risky
                        or type_info.extension_mismatch
                        or metadata["system"]
                    ):
                        flags.append(FLAG_HIDDEN_SYSTEM)

                    yara_matches: list[dict[str, Any]] = []
                    if signature_engine is not None:
                        if hasattr(signature_engine, "scan_file_detailed"):
                            sig_flags, yara_matches = signature_engine.scan_file_detailed(entry, sha256, md5=md5)
                        else:
                            sig_flags = signature_engine.scan_file(entry, sha256, md5=md5)
                        for sf in sig_flags:
                            if sf not in flags:
                                flags.append(sf)

                    hidden_ads = _enumerate_ntfs_alternate_streams(entry)
                    if hidden_ads:
                        metadata["alternate_data_streams"] = hidden_ads
                        if "ntfs_alternate_data_stream" not in flags:
                            flags.append("ntfs_alternate_data_stream")
                        if signature_engine is not None and hasattr(signature_engine, "scan_content_detailed"):
                            for stream_name in hidden_ads[:8]:
                                clean_stream = stream_name[:-6] if stream_name.upper().endswith(":$DATA") else stream_name
                                try:
                                    with open(f"{entry}{clean_stream}", "rb") as ads_fp:
                                        ads_bytes = ads_fp.read(1024 * 1024)
                                    for match_info in signature_engine.scan_content_detailed(
                                        ads_bytes,
                                        filename=clean_stream.lstrip(":"),
                                    ):
                                        rname = str(match_info["rule"])
                                        yflag = f"yara:{rname}"
                                        if yflag not in flags:
                                            flags.append(yflag)
                                        enriched = dict(match_info)
                                        enriched["alternate_data_stream"] = clean_stream
                                        yara_matches.append(enriched)
                                except OSError:
                                    continue

                    risk_score, risk_level, risk_factors = score_file_risk(
                        flags=flags,
                        entropy=entropy,
                        file_type=type_info,
                        metadata=metadata,
                        size_bytes=total_size,
                        yara_matches=yara_matches,
                    )
                    classification, confidence = classify_file_finding(
                        flags=flags,
                        risk_score=risk_score,
                        yara_matches=yara_matches,
                    )

                    # Optional operator-enabled Host AV CLI corroboration for suspicious/executable artifacts
                    if (
                        (flags or risk_score >= 25 or ext_lower in {".exe", ".dll", ".scr", ".docm", ".xlsm", ".ps1"})
                        and classification != "confirmed_malicious"
                        and get_settings().host_av_scan_enabled
                    ):
                        av_res = run_host_antivirus_scan(entry)
                        if av_res is not None:
                            metadata["host_av_scan"] = av_res
                            if av_res.get("malicious"):
                                if "os_detected_malware" not in flags:
                                    flags.append("os_detected_malware")
                                risk_score, risk_level, risk_factors = score_file_risk(
                                    flags=flags,
                                    entropy=entropy,
                                    file_type=type_info,
                                    metadata=metadata,
                                    size_bytes=total_size,
                                    yara_matches=yara_matches,
                                )
                                classification, confidence = classify_file_finding(
                                    flags=flags,
                                    risk_score=risk_score,
                                    yara_matches=yara_matches,
                                )

                    change_status = changed_files.get(rel_path, "existing") if changed_files is not None else "initial"

                    result.files.append(
                        FileFinding(
                            path=rel_path,
                            size=total_size,
                            sha256=sha256,
                            flags=tuple(flags),
                            md5=md5,
                            file_type=type_info.magic_type,
                            entropy=entropy,
                            metadata=metadata,
                            risk_score=risk_score,
                            risk_level=risk_level,
                            risk_factors=risk_factors,
                            change_status=change_status,
                            classification=classification,
                            confidence=confidence,
                            yara_matches=tuple(yara_matches),
                        )
                    )
            except OSError as exc:
                rel_err_path = _rel(root_path, entry)
                err_dict = {"path": rel_err_path, "error": type(exc).__name__, "detail": str(exc)}
                win_err = getattr(exc, "winerror", None)
                if win_err in (225, 226):
                    err_dict["threat"] = "antivirus_quarantined_by_os"
                    try:
                        l_st = entry.lstat()
                        l_size = int(l_st.st_size)
                    except OSError:
                        l_size = 0
                    change_status = changed_files.get(rel_err_path, "existing") if changed_files is not None else "initial"
                    result.files.append(
                        FileFinding(
                            path=rel_err_path,
                            size=l_size,
                            sha256="(locked by OS Antivirus)",
                            md5="(locked by OS Antivirus)",
                            flags=("os_detected_malware",),
                            file_type="OS Quarantined Virus Payload",
                            entropy=0.0,
                            metadata={
                                "extension": entry.suffix.lower() or "(none)",
                                "magic_type": "OS Quarantined Virus Payload",
                                "hidden": entry.name.startswith("."),
                                "system": False,
                                "readonly": False,
                            },
                            risk_score=100,
                            risk_level="critical",
                            risk_factors=(
                                {
                                    "indicator": "os_detected_malware",
                                    "category": "signature",
                                    "points": 100,
                                    "detail": f"OS kernel/Defender blocked file read (WinError {win_err}): virus or unwanted software detected",
                                },
                            ),
                            change_status=change_status,
                            classification="confirmed_malicious",
                            confidence="high",
                            yara_matches=(),
                        )
                    )
                elif not root_path.exists():
                    # Volume unplugged mid-scan — record cleanly as aborted scan context without accusing files
                    err_dict["volume_disconnected"] = "true"
                elif isinstance(exc, PermissionError) or getattr(exc, "errno", None) in (13, 32):
                    # Locked/in-use/unreadable file must never silently vanish as CLEAN
                    try:
                        l_st = entry.lstat()
                        l_size = int(l_st.st_size)
                    except OSError:
                        l_size = 0
                    change_status = changed_files.get(rel_err_path, "existing") if changed_files is not None else "initial"
                    result.files.append(
                        FileFinding(
                            path=rel_err_path,
                            size=l_size,
                            sha256="(unreadable)",
                            md5="(unreadable)",
                            flags=(FLAG_UNREADABLE_FILE,),
                            file_type="Locked / Unreadable File",
                            entropy=0.0,
                            metadata={
                                "extension": entry.suffix.lower() or "(none)",
                                "magic_type": "Locked / Unreadable File",
                                "hidden": entry.name.startswith("."),
                                "system": False,
                                "readonly": False,
                            },
                            risk_score=20,
                            risk_level="suspicious",
                            risk_factors=(
                                {
                                    "indicator": FLAG_UNREADABLE_FILE,
                                    "category": "access",
                                    "points": 20,
                                    "detail": f"File read blocked ({type(exc).__name__}): unable to inspect contents",
                                },
                            ),
                            change_status=change_status,
                            classification="unable_to_scan",
                            confidence="low",
                            yara_matches=(),
                        )
                    )
                result.errors.append(err_dict)

    result.files.sort(key=lambda f: f.path)
    return result


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix() if path != root else "."


def _is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
    )
