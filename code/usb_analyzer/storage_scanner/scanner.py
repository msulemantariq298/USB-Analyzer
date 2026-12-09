"""Read-only storage scanner: streaming hashes, magic file types, entropy, YARA-X, containers and risk scoring.

The scanner never mounts, modifies, moves or deletes files. It walks a target directory
safely (skipping symlinks/reparse points; excluding OS metadata folders at any depth and
reporting them), streams every file once in bounded overlapping windows, and reports honest
per-file ``coverage`` and ``ScanClassification`` values (contract C1/C4).
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from usb_analyzer.core.config import get_settings
from usb_analyzer.core.contracts import (
    SCAN_CLASSIFICATION_PRECEDENCE,
    ScanClassification,
    normalize_scan_classification,
    worst_scan_classification,
)
from usb_analyzer.storage_scanner.analyzer import (
    FLAG_ADS,
    FLAG_ANALYZER_ERROR,
    FLAG_AUTORUN,
    FLAG_CONTENT_PARTIAL,
    FLAG_DOUBLE_EXTENSION,
    FLAG_EXTENSION_MISMATCH,
    FLAG_HIDDEN_SYSTEM,
    FLAG_HIGH_ENTROPY,
    FLAG_OBFUSCATED_SCRIPT_ENTROPY,
    FLAG_OS_DETECTED,
    FLAG_RISKY_EXTENSION,
    FLAG_RTLO_SPOOF,
    FLAG_UNREADABLE_FILE,
    FLAG_ZIP_BOMB,
    FLAG_ZIP_SLIP,
    CancelToken,
    Coverage,
    Deadline,
    EntropyAccumulator,
    ScanLimits,
    classify_file_finding,
    detect_magic_file_type,
    extract_file_metadata,
    header_is_pe,
    is_high_risk_finding,
    run_host_antivirus_scan,
    score_file_risk,
    verify_authenticode,
)
from usb_analyzer.storage_scanner.signatures import ContentAnalysis, SignatureEngine

logger = logging.getLogger(__name__)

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
_PE_EXTENSIONS: frozenset[str] = frozenset({".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".msi"})

# OS metadata directories excluded by policy (reported via excluded_count/excluded_paths).
# Matched on every path component relative to the volume root, at any depth.
CANONICAL_SYSTEM_DIRS: tuple[str, ...] = (
    "System Volume Information",
    "$RECYCLE.BIN",
    ".Trashes",
    ".Spotlight-V100",
    ".fseventsd",
    ".TemporaryItems",
)
IGNORED_SYSTEM_DIRS: frozenset[str] = frozenset(name.casefold() for name in CANONICAL_SYSTEM_DIRS)
_CANONICAL_SET = frozenset(CANONICAL_SYSTEM_DIRS)

AUTORUN_FILENAME = "autorun.inf"

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Legacy constant kept for importers: YARA rules that are heuristic warnings by design.
_NON_THREAT_YARA_WARNINGS: frozenset[str] = frozenset(
    {
        "yara:Macro_AutoExec",
        "yara:UPX_Packed_PE_Binary",
        "yara:Suspicious_PE_Injection_APIs",
        "yara:Suspicious_PE_Keylogger_APIs",
    }
)

# Pre-contract per-file values still present in stored scans.
_LEGACY_FILE_CLASSIFICATIONS: dict[str, str] = {
    "informational": ScanClassification.CLEAN.value,
    "low_suspicious": ScanClassification.SUSPICIOUS.value,
    "medium_suspicious": ScanClassification.SUSPICIOUS.value,
    "high_suspicious": ScanClassification.SUSPICIOUS.value,
}


def normalize_file_classification(value: object) -> str:
    """Map stored per-file classifications (incl. pre-contract values) onto the C1 enum."""
    raw = str(value or "").strip().lower()
    if raw in _LEGACY_FILE_CLASSIFICATIONS:
        return _LEGACY_FILE_CLASSIFICATIONS[raw]
    return normalize_scan_classification(raw).value


def is_excluded_dir_name(name: str) -> bool:
    """OS metadata folder name? Case-insensitive on Windows, exact canonical case elsewhere."""
    if os.name == "nt":
        return name.casefold() in IGNORED_SYSTEM_DIRS
    return name in _CANONICAL_SET


def path_has_excluded_component(path: Path) -> bool:
    """True when any component of ``path`` (relative to its anchor) is an excluded system dir."""
    anchor = path.anchor
    parts = path.parts[1:] if anchor and path.parts and path.parts[0] == anchor else path.parts
    return any(is_excluded_dir_name(part) for part in parts)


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
    classification: str = ScanClassification.CLEAN.value
    confidence: str = "medium"
    yara_matches: tuple[dict[str, Any], ...] = ()
    coverage: dict[str, Any] = field(default_factory=dict)
    scan_notes: tuple[str, ...] = ()
    matches: tuple[dict[str, Any], ...] = ()

    @property
    def is_threat(self) -> bool:
        return is_high_risk_finding(self.classification, self.flags, self.yara_matches, self.risk_score)

    def to_dict(self) -> dict[str, Any]:
        coverage = dict(self.coverage) if self.coverage else {
            "bytes_total": self.size,
            "bytes_scanned": self.size,
            "complete": True,
            "method": "full",
            "gaps": [],
        }
        metadata = dict(self.metadata)
        # Mirrored into metadata so they persist through file_analyses.metadata_json.
        metadata.setdefault("coverage", coverage)
        metadata.setdefault("scan_notes", list(self.scan_notes))
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "md5": self.md5,
            "file_type": self.file_type,
            "entropy": self.entropy,
            "metadata": metadata,
            "flags": list(self.flags),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "classification": self.classification,
            "confidence": self.confidence,
            "yara_matches": list(self.yara_matches),
            "matches": list(self.matches) if self.matches else list(self.yara_matches),
            "risk_factors": list(self.risk_factors),
            "change_status": self.change_status,
            "coverage": coverage,
            "scan_notes": list(self.scan_notes),
            "containment_recommended": self.is_threat,
        }


def _rank_key(finding: FileFinding) -> tuple[int, int, str]:
    cls = normalize_file_classification(finding.classification)
    return (-SCAN_CLASSIFICATION_PRECEDENCE.index(ScanClassification(cls)), -finding.risk_score, finding.path)


@dataclass
class ScanResult:
    root: str
    files: list[FileFinding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    files_total_seen: int | None = None
    excluded_count: int = 0
    excluded_paths: list[str] = field(default_factory=list)
    cancelled: bool = False
    cancel_reason: str = ""
    truncated_by_max_files: bool = False
    truncated_by_max_depth: bool = False
    analysis_limit: int = 1000
    scan_notes: list[str] = field(default_factory=list)
    manifest: dict[str, tuple[int, int]] = field(default_factory=dict)

    @property
    def flagged(self) -> list[FileFinding]:
        return [f for f in self.files if f.flags or f.risk_score >= 20]

    @property
    def max_risk_score(self) -> int:
        return max((f.risk_score for f in self.files), default=0)

    @property
    def has_threats(self) -> bool:
        """Confirmed malicious findings, or suspicious findings strong enough to recommend containment."""
        if any(f.is_threat for f in self.files):
            return True
        return any(err.get("threat") for err in self.errors)

    @property
    def directory_errors(self) -> list[dict[str, str]]:
        return [e for e in self.errors if e.get("kind") == "directory"]

    def _count(self, value: ScanClassification) -> int:
        return sum(1 for f in self.files if normalize_file_classification(f.classification) == value.value)

    @property
    def scan_complete(self) -> bool:
        if (
            self.cancelled
            or self.truncated_by_max_files
            or self.truncated_by_max_depth
            or self.errors
            or (self.excluded_count and not self.files)
        ):
            return False
        for f in self.files:
            if normalize_file_classification(f.classification) in (
                ScanClassification.PARTIALLY_SCANNED.value,
                ScanClassification.UNABLE_TO_SCAN.value,
                ScanClassification.ERROR.value,
            ):
                return False
            if f.coverage and not f.coverage.get("complete", True):
                return False
        return True

    @property
    def classification(self) -> str:
        values: list[object] = [f.classification for f in self.files]
        values = [normalize_file_classification(v) for v in values]
        if self.excluded_count:
            values.append(ScanClassification.EXCLUDED)
        if self.cancelled or self.truncated_by_max_files or self.truncated_by_max_depth:
            values.append(ScanClassification.PARTIALLY_SCANNED)
        if self.directory_errors or any(e.get("kind") in ("stat", "scandir", "entry") for e in self.errors):
            values.append(ScanClassification.UNABLE_TO_SCAN)
        if any(e.get("threat") for e in self.errors):
            values.append(ScanClassification.CONFIRMED_MALICIOUS)
        return worst_scan_classification(values).value

    @property
    def volume_risk_level(self) -> str:
        score = self.max_risk_score
        if score >= 80 or self.has_threats:
            return "critical"
        if score >= 50:
            return "high"
        if score >= 20 or self.flagged or self.errors or not self.scan_complete:
            return "suspicious"
        return "clean"

    def _with_absolute(self, finding: FileFinding) -> dict[str, Any]:
        item = finding.to_dict()
        # Stable absolute location (root + relative path) for quarantine authorization (C5).
        absolute = str(Path(self.root) / Path(finding.path)) if finding.path != "." else self.root
        item["absolute_path"] = absolute
        item["metadata"].setdefault("absolute_path", absolute)
        return item

    def to_details(self) -> dict[str, Any]:
        """JSON-serialisable dict suitable for ``DeviceEvent.details`` (C4 scan summary)."""
        ranked_files = sorted(self.files, key=_rank_key)
        flagged_ranked = [f for f in ranked_files if f.flags or f.risk_score >= 20]
        new_files = [f.path for f in self.files if f.change_status == "new"]
        modified_files = [f.path for f in self.files if f.change_status == "modified"]
        limit = max(1, int(self.analysis_limit))
        counts: dict[str, int] = {}
        for f in self.files:
            key = normalize_file_classification(f.classification)
            counts[key] = counts.get(key, 0) + 1
        notes = list(self.scan_notes)
        if self.cancelled:
            notes.append(f"Scan cancelled ({self.cancel_reason or 'cancelled'}); results are incomplete")
        if self.truncated_by_max_files:
            notes.append("Per-scan file cap (scan_max_files) reached; remaining files were not inspected")
        if self.truncated_by_max_depth:
            notes.append("Maximum directory traversal depth reached; deeper subdirectories were not inspected")
        if self.excluded_count:
            notes.append(f"{self.excluded_count} OS metadata folder(s) excluded by policy: {', '.join(self.excluded_paths[:10])}")
        if len(self.files) > limit:
            notes.append(
                f"file_analyses truncated: lists the {limit} highest-priority of {len(self.files)} inspected files (scan_analysis_limit)"
            )
        return {
            "root": self.root,
            "files_scanned": len(self.files),
            "files_total_seen": self.files_total_seen if self.files_total_seen is not None else len(self.files),
            "files_analysis_truncated": len(self.files) > limit,
            "analysis_limit": limit,
            "flagged_count": len(self.flagged),
            "flagged_truncated": len(flagged_ranked) > limit,
            "has_threats": self.has_threats,
            "max_risk_score": self.max_risk_score,
            "volume_risk_level": self.volume_risk_level,
            "classification": self.classification,
            "classification_counts": counts,
            "scan_complete": self.scan_complete,
            "cancelled": self.cancelled,
            "partially_scanned_count": self._count(ScanClassification.PARTIALLY_SCANNED),
            "unable_to_scan_count": self._count(ScanClassification.UNABLE_TO_SCAN),
            "error_count": self._count(ScanClassification.ERROR),
            "excluded_count": self.excluded_count,
            "excluded_paths": list(self.excluded_paths[:50]),
            "scan_notes": notes,
            "new_files_count": len(new_files),
            "modified_files_count": len(modified_files),
            "new_files": new_files,
            "modified_files": modified_files,
            "flagged": [self._with_absolute(f) for f in flagged_ranked[:limit]],
            "file_analyses": [self._with_absolute(f) for f in ranked_files[:limit]],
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
    if "\N{RIGHT-TO-LEFT OVERRIDE}" in name:  # RLO spoof check; a named escape keeps bidi controls out of the source
        flags.append(FLAG_RTLO_SPOOF)
    parts = lowered.split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in normalized:
        trusted_exts = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "mp4"}
        if parts[-2] in trusted_exts:
            flags.append(FLAG_DOUBLE_EXTENSION)
    return tuple(flags)


# ----------------------------------------------------------------------------- NTFS ADS & volume mounts

_ADS_API: Any = None
_VOLUME_API: Any = None
_DRIVE_REMOVABLE = 2
_NON_ADS_FILESYSTEMS = frozenset({"FAT", "FAT32", "EXFAT", "CDFS", "UDF"})


def _volume_mount_api() -> Any:
    global _VOLUME_API
    if _VOLUME_API is None:
        import ctypes
        from ctypes import wintypes

        from usb_analyzer.core.win32_ctypes import load_windll

        kernel32 = load_windll("kernel32")
        kernel32.GetVolumeNameForVolumeMountPointW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        kernel32.GetVolumeNameForVolumeMountPointW.restype = wintypes.BOOL
        kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetDriveTypeW.restype = wintypes.UINT
        kernel32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        _VOLUME_API = (ctypes, kernel32)
    return _VOLUME_API


def _is_removable_volume_mount_point(path: Path) -> bool:
    """Return True on Windows only when ``path`` is a folder mount for a DRIVE_REMOVABLE volume."""
    if os.name != "nt":
        return False
    try:
        metadata = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(metadata.st_mode):
        return False
    if not (getattr(metadata, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT):
        return False
    try:
        ctypes, kernel32 = _volume_mount_api()
    except (OSError, AttributeError):
        return False
    mount_str = str(path)
    if not mount_str.endswith("\\"):
        mount_str += "\\"
    vol_buf = ctypes.create_unicode_buffer(128)
    if not kernel32.GetVolumeNameForVolumeMountPointW(mount_str, vol_buf, len(vol_buf)):
        return False
    vol_name = vol_buf.value
    if not vol_name:
        return False
    return int(kernel32.GetDriveTypeW(vol_name)) == _DRIVE_REMOVABLE


def _is_ntfs_volume(path: Path) -> bool | None:
    """Return True for NTFS/ReFS, False for FAT/exFAT/non-Windows, or None if undetermined."""
    if os.name != "nt":
        return False
    try:
        ctypes, kernel32 = _volume_mount_api()
    except (OSError, AttributeError):
        return None
    try:
        resolved = str(path.resolve())
    except OSError:
        resolved = str(path)
    anchor = Path(resolved).anchor or resolved
    if anchor and not anchor.endswith("\\"):
        anchor += "\\"
    fs_buf = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeInformationW(anchor, None, 0, None, None, None, fs_buf, len(fs_buf)):
        return None
    fs_name = (fs_buf.value or "").strip().upper()
    if not fs_name:
        return None
    return fs_name not in _NON_ADS_FILESYSTEMS


def _ads_api() -> Any:
    global _ADS_API
    if _ADS_API is None:
        import ctypes
        from ctypes import wintypes

        from usb_analyzer.core.win32_ctypes import load_windll

        kernel32 = load_windll("kernel32")

        class _WIN32_FIND_STREAM_DATA(ctypes.Structure):
            _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", wintypes.WCHAR * 296)]

        kernel32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel32.FindFirstStreamW.restype = wintypes.HANDLE
        kernel32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        kernel32.FindNextStreamW.restype = wintypes.BOOL
        kernel32.FindClose.argtypes = [wintypes.HANDLE]
        kernel32.FindClose.restype = wintypes.BOOL
        _ADS_API = (ctypes, kernel32, _WIN32_FIND_STREAM_DATA)
    return _ADS_API


def _enumerate_ntfs_alternate_streams(path: Path) -> list[str] | None:
    """Non-default NTFS alternate data streams (``:name:$DATA``), excluding ``Zone.Identifier``.

    Returns ``None`` when enumeration is unsupported (non-Windows host, or a file system without
    stream support such as FAT/exFAT); ``[]`` when supported and no extra streams exist.
    Raises ``OSError`` when an ADS-capable filesystem fails enumeration unexpectedly.
    """
    if os.name != "nt":
        return None
    try:
        ctypes, kernel32, data_cls = _ads_api()
    except (OSError, AttributeError):
        return None
    from usb_analyzer.core.win32_ctypes import get_last_win32_error

    data = data_cls()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel32.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    if handle in (None, 0, -1, invalid_handle):
        err_code = get_last_win32_error()
        if err_code == 38:  # ERROR_HANDLE_EOF: no streams
            return []
        if err_code in (1, 50, 87, 120):  # unsupported on non-NTFS filesystems
            return None
        if err_code:
            raise OSError(0, f"FindFirstStreamW failed (WinError {err_code})")
        return None
    streams: list[str] = []
    try:
        while True:
            sname = str(data.cStreamName or "")
            if sname and sname.upper() not in ("::$DATA", ":ZONE.IDENTIFIER:$DATA"):
                streams.append(sname)
            if not kernel32.FindNextStreamW(handle, ctypes.byref(data)):
                err_code = get_last_win32_error()
                if err_code not in (0, 38):  # ERROR_HANDLE_EOF
                    raise OSError(0, f"FindNextStreamW failed (WinError {err_code})")
                break
    finally:
        kernel32.FindClose(handle)
    return streams


# ----------------------------------------------------------------------------- content


def _analyze_content(
    engine: SignatureEngine | None,
    target: Path | str,
    *,
    display_name: str,
    size_hint: int,
    limits: ScanLimits,
    cancel: CancelToken | None,
    deadline: Deadline,
) -> ContentAnalysis:
    """Read/scan one file or stream. Patched in tests to simulate OS read failures."""
    if engine is not None:
        return engine.analyze_file(
            target, display_name=display_name, size_hint=size_hint, limits=limits, cancel=cancel, deadline=deadline
        )
    # No signature engine: hashing/entropy/type only (reported in scan notes).
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    entropy = EntropyAccumulator()
    header = bytearray()
    coverage = Coverage(bytes_total=size_hint, method="full")
    read = 0
    stopped: str | None = None
    with open(target, "rb") as handle:
        while True:
            if cancel is not None and cancel.cancelled:
                stopped = "scan cancelled"
                break
            if read >= limits.max_file_bytes:
                stopped = "size cap reached"
                break
            if deadline.expired:
                stopped = "time budget exhausted"
                break
            chunk = handle.read(min(limits.window_bytes, limits.max_file_bytes - read))
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            entropy.update(chunk)
            if len(header) < 40 * 1024:
                header += chunk[: 40 * 1024 - len(header)]
            read += len(chunk)
    coverage.bytes_scanned = read
    flags: list[str] = []
    if stopped and read < size_hint:
        coverage.add_gap(f"{stopped} after {read} bytes")
        flags.append(FLAG_CONTENT_PARTIAL)
    complete = coverage.complete
    return ContentAnalysis(
        sha256=sha.hexdigest() if complete else "",
        md5=md5.hexdigest() if complete else "",
        entropy=entropy.value,
        size=max(size_hint, read),
        header=bytes(header),
        coverage=coverage,
        flags=flags,
        yara_matches=[],
        ioc_matches=[],
        notes=["Signature engine not supplied: hashes/file type only, no YARA or archive inspection"],
        extra_metadata={},
        cancelled=bool(cancel and cancel.cancelled),
        read_error=None,
    )


def _heuristic_matches(factors: tuple[dict[str, Any], ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for factor in factors:
        tier = factor.get("tier")
        indicator = str(factor.get("indicator") or "")
        if tier not in ("heuristic", "weak") or indicator.startswith("yara:"):
            continue
        points = int(factor.get("points") or 0)
        out.append(
            {
                "rule": indicator,
                "namespace": "heuristic",
                "tags": [str(factor.get("category") or "")],
                "tactic": str(factor.get("category") or ""),
                "severity": "high" if points >= 50 else "medium" if points >= 25 else "low",
                "description": str(factor.get("detail") or indicator),
                "source": "heuristic",
                "matched_patterns": [],
                "confidence": "medium" if points >= 50 else "low",
            }
        )
    return out


class _Scanner:
    def __init__(
        self,
        root: Path,
        *,
        risky_extensions: frozenset[str],
        engine: SignatureEngine | None,
        skip_system_dirs: bool,
        changed_files: dict[str, str] | None,
        cancel: CancelToken | None,
        limits: ScanLimits,
    ) -> None:
        self.root = root
        self.risky = {ext.lower() for ext in risky_extensions}
        self.risky_frozen = risky_extensions
        self.engine = engine
        self.skip_system_dirs = skip_system_dirs
        self.changed_files = changed_files
        self.cancel = cancel
        self.limits = limits
        self.result = ScanResult(root=str(root), analysis_limit=limits.analysis_limit)
        self.seen = 0
        self.ads_unavailable = 0
        self._ntfs_volume: bool | None = _is_ntfs_volume(root)

    def _change_status(self, rel: str) -> str:
        return self.changed_files.get(rel, "existing") if self.changed_files is not None else "initial"

    def _cancelled(self) -> bool:
        if self.cancel is not None and self.cancel.cancelled:
            self.result.cancelled = True
            self.result.cancel_reason = self.cancel.reason or "cancelled"
            return True
        return False

    def run(self) -> ScanResult:
        root = self.root
        if self.skip_system_dirs and path_has_excluded_component(root.resolve()):
            self.result.excluded_count = 1
            self.result.excluded_paths.append(".")
            self.result.scan_notes.append("Scan root lies inside an excluded OS metadata folder; nothing was inspected")
            self.result.files_total_seen = 0
            return self.result
        pending: list[tuple[Path, int]] = [(root, 0)]
        visited_dirs: set[tuple[int, int]] = set()
        try:
            root_st = root.stat()
            if root_st.st_dev and root_st.st_ino:
                visited_dirs.add((int(root_st.st_dev), int(root_st.st_ino)))
        except OSError:
            pass
        stop = False
        while pending and not stop:
            if self._cancelled():
                break
            current, depth = pending.pop()
            try:
                with os.scandir(current) as scandir_it:
                    raw_entries = sorted(scandir_it, key=lambda e: e.name)
            except OSError as exc:
                err = {"path": _rel(root, current), "error": type(exc).__name__, "detail": str(exc), "kind": "directory"}
                if getattr(exc, "winerror", None) == 225:
                    err["threat"] = "antivirus_quarantined_by_os"
                if not root.exists():
                    err["volume_disconnected"] = "true"
                    self.result.cancelled = True
                    self.result.cancel_reason = "volume disconnected during scan"
                    stop = True
                self.result.errors.append(err)
                continue
            dirs: list[tuple[Path, int]] = []
            for dir_entry in raw_entries:
                if self._cancelled():
                    stop = True
                    break
                entry = Path(dir_entry.path)
                try:
                    lstat_res = dir_entry.stat(follow_symlinks=False)
                    is_reparse = stat.S_ISLNK(lstat_res.st_mode) or bool(
                        getattr(lstat_res, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
                    )
                    if is_reparse and not _is_removable_volume_mount_point(entry):
                        continue
                    if dir_entry.is_dir(follow_symlinks=is_reparse):
                        if self.skip_system_dirs and is_excluded_dir_name(entry.name):
                            self.result.excluded_count += 1
                            self.result.excluded_paths.append(_rel(root, entry))
                            continue
                        if depth >= self.limits.max_dir_depth:
                            self.result.truncated_by_max_depth = True
                            self.result.errors.append(
                                {
                                    "path": _rel(root, entry),
                                    "error": "MaxDirectoryDepthExceeded",
                                    "detail": (
                                        f"directory depth {depth + 1} exceeds max_dir_depth "
                                        f"({self.limits.max_dir_depth}); subtree skipped"
                                    ),
                                    "kind": "depth_limit",
                                }
                            )
                            continue
                        dir_st = entry.stat()
                        dir_key = (int(dir_st.st_dev), int(dir_st.st_ino))
                        if dir_key[0] and dir_key[1]:
                            if dir_key in visited_dirs:
                                continue
                            visited_dirs.add(dir_key)
                        dirs.append((entry, depth + 1))
                        continue
                    if not dir_entry.is_file(follow_symlinks=False):
                        continue
                except OSError as exc:
                    self.result.errors.append(
                        {"path": _rel(root, entry), "error": type(exc).__name__, "detail": str(exc), "kind": "stat"}
                    )
                    continue
                self.seen += 1
                if len(self.result.files) >= self.limits.max_files:
                    self.result.truncated_by_max_files = True
                    stop = True
                    break
                self._scan_file(entry)
                if not root.exists():
                    self.result.cancelled = True
                    self.result.cancel_reason = "volume disconnected during scan"
                    stop = True
                    break
            pending.extend(reversed(dirs))
        self.result.files_total_seen = self.seen
        if self.ads_unavailable:
            self.result.scan_notes.append(
                f"NTFS alternate data streams could not be enumerated for {self.ads_unavailable} file(s) "
                "(non-Windows host or non-NTFS volume): hidden streams are not covered"
            )
        self.result.files.sort(key=lambda f: f.path)
        return self.result

    # ------------------------------------------------------------------ per file

    def _scan_file(self, entry: Path) -> None:
        rel = _rel(self.root, entry)
        try:
            self._analyze(entry, rel)
        except OSError as exc:
            self._record_os_error(entry, rel, exc)
        except Exception as exc:  # noqa: BLE001 - an analyzer bug must surface as "error", never as clean
            logger.exception("Analyzer failure on %s", entry)
            self.result.errors.append({"path": rel, "error": type(exc).__name__, "detail": str(exc)})
            self._append_stub(
                entry,
                rel,
                flags=(FLAG_ANALYZER_ERROR,),
                file_type="Analysis Error",
                classification=ScanClassification.ERROR.value,
                note=f"Internal analyzer error ({type(exc).__name__}: {exc}); file not classified",
                risk=0,
                indicator=FLAG_ANALYZER_ERROR,
                category="coverage",
            )

    def _append_stub(
        self,
        entry: Path,
        rel: str,
        *,
        flags: tuple[str, ...],
        file_type: str,
        classification: str,
        note: str,
        risk: int,
        indicator: str,
        category: str,
        confidence: str = "low",
        sha: str = "",
    ) -> None:
        try:
            size = int(entry.lstat().st_size)
        except OSError:
            size = 0
        level = "critical" if risk >= 80 else "suspicious" if risk >= 20 else "clean"
        self.result.files.append(
            FileFinding(
                path=rel,
                size=size,
                sha256=sha,
                md5=sha,
                flags=flags,
                file_type=file_type,
                entropy=0.0,
                metadata={
                    "extension": entry.suffix.lower() or "(none)",
                    "magic_type": file_type,
                    "hidden": entry.name.startswith("."),
                    "system": False,
                    "readonly": False,
                },
                risk_score=risk,
                risk_level=level,
                risk_factors=({"indicator": indicator, "category": category, "points": risk, "detail": note},),
                change_status=self._change_status(rel),
                classification=classification,
                confidence=confidence,
                coverage={"bytes_total": size, "bytes_scanned": 0, "complete": False, "method": "full", "gaps": [note]},
                scan_notes=(note,),
            )
        )

    def _record_os_error(self, entry: Path, rel: str, exc: OSError) -> None:
        err = {"path": rel, "error": type(exc).__name__, "detail": str(exc)}
        win_err = getattr(exc, "winerror", None)
        if win_err in (225, 226):
            err["threat"] = "antivirus_quarantined_by_os"
            self.result.errors.append(err)
            self._append_stub(
                entry,
                rel,
                flags=(FLAG_OS_DETECTED,),
                file_type="OS Quarantined Virus Payload",
                classification=ScanClassification.CONFIRMED_MALICIOUS.value,
                note=f"OS kernel/Defender blocked file read (WinError {win_err}): virus or unwanted software detected",
                risk=100,
                indicator=FLAG_OS_DETECTED,
                category="signature",
                confidence="high",
                sha="(locked by OS Antivirus)",
            )
            return
        if not self.root.exists():
            err["volume_disconnected"] = "true"
            self.result.errors.append(err)
            return
        self.result.errors.append(err)
        # Any other OSError: unreadable -> unable_to_scan with an explicit reason (never clean, never dropped).
        self._append_stub(
            entry,
            rel,
            flags=(FLAG_UNREADABLE_FILE,),
            file_type="Locked / Unreadable File",
            classification=ScanClassification.UNABLE_TO_SCAN.value,
            note=f"File could not be read ({type(exc).__name__}: {exc}); contents not inspected",
            risk=20,
            indicator=FLAG_UNREADABLE_FILE,
            category="access",
            sha="(unreadable)",
        )

    def _analyze(self, entry: Path, rel: str) -> None:
        limits = self.limits
        st = entry.stat()
        deadline = Deadline(limits.file_time_budget_seconds)
        analysis = _analyze_content(
            self.engine,
            entry,
            display_name=entry.name,
            size_hint=int(st.st_size),
            limits=limits,
            cancel=self.cancel,
            deadline=deadline,
        )
        coverage = analysis.coverage
        type_info = detect_magic_file_type(analysis.header, entry.suffix)
        metadata = extract_file_metadata(entry, type_info, stat_result=st)
        notes: list[str] = list(analysis.notes)
        flags = list(flag_file(entry.name, self.risky_frozen))
        if type_info.extension_mismatch and FLAG_EXTENSION_MISMATCH not in flags:
            flags.append(FLAG_EXTENSION_MISMATCH)
        ext_lower = entry.suffix.lower()
        entropy = analysis.entropy
        if ext_lower in _SCRIPT_EXTENSIONS and entropy >= 6.2:
            flags.append(FLAG_OBFUSCATED_SCRIPT_ENTROPY)
        elif not metadata["expected_compressed"] and entropy >= 7.2:
            flags.append(FLAG_HIGH_ENTROPY)
        is_os_hidden_non_dot = metadata["hidden"] and not entry.name.startswith(".")
        if (is_os_hidden_non_dot or metadata["system"]) and (
            entry.name.lower() == AUTORUN_FILENAME
            or ext_lower in self.risky
            or type_info.extension_mismatch
            or metadata["system"]
        ):
            flags.append(FLAG_HIDDEN_SYSTEM)
        for f in analysis.flags:
            if f not in flags:
                flags.append(f)
        metadata.update(analysis.extra_metadata)
        yara_matches = list(analysis.yara_matches)
        ioc_matches = list(analysis.ioc_matches)

        # NTFS alternate data streams: enumerated and content-scanned (bounded) on Windows.
        try:
            streams = _enumerate_ntfs_alternate_streams(entry) if not analysis.cancelled else []
        except OSError as exc:
            streams = []
            coverage.add_gap(f"NTFS alternate data stream enumeration failed ({type(exc).__name__}: {exc})")
        if streams is None:
            self.ads_unavailable += 1
            if os.name == "nt" and self._ntfs_volume is not False:
                coverage.add_gap("NTFS alternate data stream enumeration unavailable")
            else:
                notes.append("NTFS alternate data streams unavailable on this host/filesystem; hidden streams not checked")
        elif streams:
            metadata["alternate_data_streams"] = streams
            if FLAG_ADS not in flags:
                flags.append(FLAG_ADS)
            if len(streams) > limits.ads_max_streams:
                coverage.add_gap(f"{len(streams) - limits.ads_max_streams} alternate data stream(s) not scanned (scan_ads_max_streams)")
            for stream_name in streams[: limits.ads_max_streams]:
                clean = stream_name[:-6] if stream_name.upper().endswith(":$DATA") else stream_name
                try:
                    ads = _analyze_content(
                        self.engine,
                        f"{entry}{clean}",
                        display_name=clean.lstrip(":"),
                        size_hint=0,
                        limits=limits,
                        cancel=self.cancel,
                        deadline=deadline,
                    )
                except OSError as exc:
                    coverage.add_gap(f"alternate data stream {clean} unreadable ({type(exc).__name__})")
                    continue
                for gap in ads.coverage.gaps:
                    coverage.add_gap(f"ADS {clean}: {gap}")
                if ads.read_error is not None and ads.coverage.complete:
                    coverage.add_gap(f"ADS {clean}: read failed ({type(ads.read_error).__name__})")
                if ads.cancelled and ads.coverage.complete:
                    coverage.add_gap(f"ADS {clean}: cancelled before stream inspection finished")
                for f in ads.flags:
                    if f not in flags:
                        flags.append(f)
                for match in [*ads.yara_matches, *ads.ioc_matches]:
                    enriched = dict(match)
                    enriched["alternate_data_stream"] = clean
                    (ioc_matches if match.get("source") == "hash-ioc" else yara_matches).append(enriched)

        if analysis.cancelled and coverage.complete:
            coverage.add_gap("scan cancelled before container/stream inspection finished")
        if not coverage.complete and FLAG_CONTENT_PARTIAL not in flags and not any(
            f in flags for f in ("archive_limit_exceeded", "encrypted_archive_unscannable", "unsupported_archive_unscannable",
                                 "corrupt_container_unscannable", FLAG_UNREADABLE_FILE, "disk_image_not_enumerated",
                                 "office_macro_container_unparsed")
        ):
            flags.append(FLAG_CONTENT_PARTIAL)

        # Authenticode: evidence only - never proof of malice.
        if (
            limits.authenticode_check
            and os.name == "nt"
            and type_info.pe_info is not None
            and ext_lower in _PE_EXTENSIONS
            and coverage.complete
            and self.engine is not None
        ):
            metadata["authenticode"] = verify_authenticode(entry)

        risk_score, risk_level, risk_factors = score_file_risk(
            flags=flags, entropy=entropy, file_type=type_info, metadata=metadata, size_bytes=analysis.size, yara_matches=yara_matches
        )
        classification, confidence = classify_file_finding(
            flags=flags, risk_score=risk_score, yara_matches=yara_matches, coverage=coverage
        )

        host_matches: list[dict[str, Any]] = []
        if (
            limits.host_av_enabled
            and (flags or risk_score >= 25 or ext_lower in {".exe", ".dll", ".scr", ".docm", ".xlsm", ".ps1"})
            and classification != ScanClassification.CONFIRMED_MALICIOUS.value
        ):
            av_res = run_host_antivirus_scan(entry, timeout_seconds=limits.host_av_timeout_seconds)
            metadata["host_av_scan"] = av_res
            if av_res.get("malicious"):
                if FLAG_OS_DETECTED not in flags:
                    flags.append(FLAG_OS_DETECTED)
                host_matches.append(
                    {
                        "rule": f"host_av:{av_res.get('engine')}",
                        "namespace": "host-av",
                        "tags": [],
                        "tactic": "Host antivirus detection",
                        "severity": "critical",
                        "description": str(av_res.get("detail") or "Host antivirus reported a threat"),
                        "source": "host-av",
                        "matched_patterns": [],
                        "confidence": "high",
                    }
                )
                risk_score, risk_level, risk_factors = score_file_risk(
                    flags=flags, entropy=entropy, file_type=type_info, metadata=metadata, size_bytes=analysis.size,
                    yara_matches=yara_matches,
                )
                classification, confidence = classify_file_finding(
                    flags=flags, risk_score=risk_score, yara_matches=yara_matches, coverage=coverage
                )
            elif av_res.get("status") not in ("clean",):
                gap_msg = f"Host antivirus check {av_res.get('status')}: {av_res.get('detail')} (not treated as clean)"
                notes.append(gap_msg)
                coverage.add_gap(gap_msg)
                if FLAG_CONTENT_PARTIAL not in flags and not any(
                    f in flags
                    for f in (
                        "archive_limit_exceeded",
                        "encrypted_archive_unscannable",
                        "unsupported_archive_unscannable",
                        "corrupt_container_unscannable",
                        FLAG_UNREADABLE_FILE,
                        "disk_image_not_enumerated",
                        "office_macro_container_unparsed",
                    )
                ):
                    flags.append(FLAG_CONTENT_PARTIAL)
                risk_score, risk_level, risk_factors = score_file_risk(
                    flags=flags,
                    entropy=entropy,
                    file_type=type_info,
                    metadata=metadata,
                    size_bytes=analysis.size,
                    yara_matches=yara_matches,
                )
                classification, confidence = classify_file_finding(
                    flags=flags, risk_score=risk_score, yara_matches=yara_matches, coverage=coverage
                )

        for gap in coverage.gaps:
            if gap not in notes:
                notes.append(gap)
        self.result.manifest[rel] = (int(st.st_size), int(st.st_mtime_ns))
        self.result.files.append(
            FileFinding(
                path=rel,
                size=analysis.size,
                sha256=analysis.sha256,
                flags=tuple(flags),
                md5=analysis.md5,
                file_type=type_info.magic_type,
                entropy=entropy,
                metadata=metadata,
                risk_score=risk_score,
                risk_level=risk_level,
                risk_factors=risk_factors,
                change_status=self._change_status(rel),
                classification=classification,
                confidence=confidence,
                yara_matches=tuple(yara_matches),
                coverage=coverage.to_dict(),
                scan_notes=tuple(notes),
                matches=tuple([*yara_matches, *ioc_matches, *host_matches, *_heuristic_matches(risk_factors)]),
            )
        )


def scan_path(
    root: str | Path,
    risky_extensions: frozenset[str] = RISKY_EXTENSIONS,
    chunk_size: int = CHUNK_SIZE,
    signature_engine: SignatureEngine | None = None,
    skip_system_dirs: bool = True,
    changed_files: dict[str, str] | None = None,
    cancel_token: CancelToken | None = None,
    limits: ScanLimits | None = None,
) -> ScanResult:
    """Read-only scan of a folder/volume root without following symlinks or reparse points.

    ``limits`` defaults to ``ScanLimits.from_settings(get_settings())``. ``cancel_token`` is
    checked per directory, per file and per content chunk; a cancelled scan is reported with
    ``cancelled=True`` and is never classified clean.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    root_path = Path(root)
    if _is_reparse_point(root_path) and not _is_removable_volume_mount_point(root_path):
        raise ValueError("Scan root must not be a symlink or reparse point")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_path}")
    effective = limits or ScanLimits.from_settings(get_settings())
    return _Scanner(
        root_path,
        risky_extensions=risky_extensions,
        engine=signature_engine,
        skip_system_dirs=skip_system_dirs,
        changed_files=changed_files,
        cancel=cancel_token,
        limits=effective,
    ).run()


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix() if path != root else "."


def _is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
    )


__all__ = [
    "CANONICAL_SYSTEM_DIRS",
    "FLAG_ZIP_BOMB",
    "FLAG_ZIP_SLIP",
    "IGNORED_SYSTEM_DIRS",
    "CancelToken",
    "FileFinding",
    "ScanLimits",
    "ScanResult",
    "flag_file",
    "header_is_pe",
    "is_excluded_dir_name",
    "normalize_file_classification",
    "scan_path",
    "sha256_file",
]
