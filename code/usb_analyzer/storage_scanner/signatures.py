"""Malware signatures, YARA-X compilation/scanning, hash IOCs and bounded container inspection.

* Compiles the bundled ``rules/*.yar`` plus built-in filename/masquerade rules with VirtualTotal
  ``yara_x`` (no ``eval``) and caches compiled bundles in a bounded LRU.
* ``SignatureEngine.scan_stream`` streams any readable object once: hashes, sampled entropy and
  YARA-X in overlapping sliding windows (bounded memory, cancellation and time budget aware).
  Files up to ``full_buffer_bytes`` are scanned as one buffer so whole-file rule semantics apply.
* Containers (ZIP/OOXML, TAR, GZIP/BZIP2/XZ, OLE/vbaProject.bin) are inspected lazily with
  member-count, byte-budget, per-member, expansion-ratio and nesting-depth limits applied before
  or during decompression. Encrypted / corrupt / unsupported content is reported as such, never
  as clean. Nested archives and macro containers are spooled to ``SpooledTemporaryFile`` objects
  that are always closed (and therefore deleted).

Globals contract shared with ``rules/usb_malware.yar``: ``filename``, ``scan_window_offset``
(absolute offset of the scanned window) and ``file_is_pe`` (file-level PE header fact; a mid-file
window must pass it explicitly because the header is not in the window).
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import re
import struct
import tarfile
import tempfile
import threading
import zipfile
import zlib
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import IO, Any

import yara_x

from usb_analyzer.storage_scanner.analyzer import (
    CFB_SIGNATURE,
    FLAG_ARCHIVE_LIMIT,
    FLAG_CONTENT_PARTIAL,
    FLAG_CORRUPT_CONTAINER,
    FLAG_DISK_IMAGE,
    FLAG_EICAR,
    FLAG_ENCRYPTED_ARCHIVE,
    FLAG_KEYWORD_INDICATOR,
    FLAG_MACRO_AUTOEXEC,
    FLAG_MACRO_AUTOEXEC_SUSPICIOUS,
    FLAG_MACRO_PRESENT,
    FLAG_MACRO_UNPARSED,
    FLAG_PE_INJECTION_COMBO,
    FLAG_UNREADABLE_FILE,
    FLAG_UNSUPPORTED_ARCHIVE,
    FLAG_ZIP_BOMB,
    FLAG_ZIP_SLIP,
    CancelToken,
    CfbError,
    Coverage,
    Deadline,
    EntropyAccumulator,
    OvbaError,
    ScanLimits,
    _disk_image_type,
    extract_vba_modules,
    header_is_pe,
    inspect_vba_source,
    normalize_confidence,
    normalize_severity,
)

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_STRING = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Known malicious file hashes (SHA-256 and MD5 -> threat description)
KNOWN_MALWARE_HASHES: dict[str, str] = {
    EICAR_SHA256: "EICAR Standard Anti-Virus Test File (EICAR.org)",
    EICAR_MD5: "EICAR Standard Anti-Virus Test File (MD5)",
}

DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "rules"
INDICATOR_NAMESPACE = "usb_indicators"
_HEADER_BYTES = 40 * 1024
_MIN_BOMB_BYTES = 1024 * 1024
_MAX_PATTERNS_PER_MATCH = 32
_SPOOL_MEMORY_BYTES = 8 * 1024 * 1024
_BUNDLE_CACHE_MAX = 8
_MACRO_EXTENSIONS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppsm", ".ppam"})
_LEGACY_OFFICE_EXTENSIONS = frozenset({".doc", ".dot", ".xls", ".xlt", ".ppt", ".pot", ".pps"})
_TAR_SUFFIXES = (".tar", ".tgz", ".tbz2", ".tbz", ".txz", ".tar.gz", ".tar.bz2", ".tar.xz")
_UNSUPPORTED_ARCHIVE_EXTENSIONS = frozenset({".rar", ".7z", ".cab", ".arj", ".ace", ".lzh", ".zpaq", ".dmg"})
_DISK_IMAGE_EXTENSIONS = frozenset({".iso", ".img", ".vhd", ".vhdx", ".udf"})
_NESTED_HINT_EXTENSIONS = frozenset({".zip", ".jar", ".apk", ".tar", ".tgz", ".gz", ".bz2", ".xz", *_MACRO_EXTENSIONS, ".docx", ".xlsx", ".pptx"})
_KEYWORD_HINT_RE = re.compile(rb"(?i)\b(trojan|ransomware|eicar|keylogger|backdoor|dropper)\b")
_ZIP_SUPPORTED_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA})
_READ_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    EOFError,
    zlib.error,
    zipfile.BadZipFile,
    RuntimeError,
    NotImplementedError,
    lzma.LZMAError,
    tarfile.TarError,
    ValueError,
)

_BUILTIN_YARA_SOURCE = r"""
rule Double_Extension_Masquerade
{
    meta:
        description = "File using double extension trick to disguise executable payload"
        severity = "high"
        confidence = "medium"
        tactic = "T1036.007 - Double File Extension"
    condition:
        filename matches /\.(pdf|docx?|xlsx?|pptx?|txt|jpg|png)\.(exe|scr|bat|cmd|vbs|ps1|hta|pif)$/i
}

rule RTLO_Character_Spoof
{
    meta:
        description = "Right-to-Left Override (U+202E) unicode spoofing detected in filename"
        severity = "high"
        confidence = "medium"
        tactic = "T1036.002 - Right-to-Left Override"
    condition:
        filename matches /\x{202e}/
}

rule Disguised_PE_Executable
{
    meta:
        description = "Windows PE (MZ) executable disguised under a non-executable extension"
        severity = "high"
        confidence = "medium"
        tactic = "T1036.008 - Masquerading (Masquerade File Type)"
    condition:
        scan_window_offset == 0 and
        filesize >= 64 and
        uint16(0) == 0x5A4D and
        (uint16(2) == 0 or uint32(0x3C) < filesize - 4 and uint32(uint32(0x3C)) == 0x00004550) and
        filename matches /\.[A-Za-z0-9]+$/ and
        not (filename matches /\.(exe|dll|sys|scr|com|efi|drv|ocx|cpl|mui)$/i)
}
"""

# Not reported as matches: per-window token extraction feeding whole-file heuristics so that
# indicators spread across sliding windows are still combined.
_INDICATOR_YARA_SOURCE = r"""
rule USB_Indicator_Tokens
{
    strings:
        $kw_trojan = "trojan" fullword nocase ascii wide
        $kw_ransomware = "ransomware" fullword nocase ascii wide
        $kw_keylogger = "keylogger" fullword nocase ascii wide
        $kw_backdoor = "backdoor" fullword nocase ascii wide
        $kw_dropper = "dropper" fullword nocase ascii wide
        $api_valloc_ex = "VirtualAllocEx" ascii wide
        $api_wpm = "WriteProcessMemory" ascii wide
        $api_crt = "CreateRemoteThread" ascii wide
        $api_ntunmap = "NtUnmapViewOfSection" ascii wide
        $api_qapc = "QueueUserAPC" ascii wide
        $api_setctx = "SetThreadContext" ascii wide
    condition:
        any of them
}
"""


@dataclass
class YaraRule:
    """Programmatic (non-YARA) custom signature rule; operator-supplied signatures default to high confidence."""

    name: str
    description: str
    severity: str = "critical"
    tactic: str = "USB Malware Detection"
    source: str = "custom"
    patterns: list[bytes] = field(default_factory=list)
    regexes: list[re.Pattern[bytes]] = field(default_factory=list)
    condition: str = "any"  # "any" or "all"
    confidence: str = "high"

    def match(self, content: bytes, filename: str = "") -> bool:
        """Evaluate custom programmatic patterns/regexes without dynamic eval()."""
        total_checks = len(self.patterns) + len(self.regexes)
        if total_checks == 0:
            return False

        matched = 0
        fn_bytes = filename.encode("utf-8", errors="ignore") if filename else b""

        for pattern in self.patterns:
            if pattern in content or (fn_bytes and pattern in fn_bytes):
                matched += 1
                if self.condition == "any":
                    return True

        for regex in self.regexes:
            if regex.search(content) or (fn_bytes and regex.search(fn_bytes)):
                matched += 1
                if self.condition == "any":
                    return True

        return matched == total_checks if self.condition == "all" else False


@dataclass(frozen=True)
class _CompiledRuleBundle:
    compiled_rules: yara_x.Rules
    rule_set_version: str
    base_rules: tuple[dict[str, Any], ...]
    base_hashes: dict[str, str]


_BUNDLE_CACHE_LOCK = threading.Lock()
# Bounded LRU (was an unbounded dict that grew with every rules-dir fingerprint change).
_BUNDLE_CACHE: OrderedDict[tuple[str, tuple[tuple[str, int, int], ...]], _CompiledRuleBundle] = OrderedDict()


def load_hash_iocs_from_file(path: Path) -> dict[str, str]:
    """Load SHA-256 / MD5 malware hash IOCs (`<hex_hash> # <description>`) from a text file."""
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            digest_part, label_part = line.split("#", 1)
            label = label_part.strip() or "Known Malware Hash IOC"
        else:
            digest_part = line
            label = "Known Malware Hash IOC"
        digest = digest_part.strip().lower()
        if len(digest) in (32, 64) and all(c in "0123456789abcdef" for c in digest):
            loaded[digest] = label
    return loaded


def _fingerprint_rules_dir(target_dir: Path) -> tuple[tuple[str, int, int], ...]:
    if not target_dir.is_dir():
        return ()
    entries: list[tuple[str, int, int]] = []
    for pattern in ("*.yar", "*hashes*.txt"):
        for file_path in sorted(target_dir.glob(pattern)):
            try:
                st = file_path.stat()
                entries.append((file_path.name, st.st_mtime_ns, st.st_size))
            except OSError:
                continue
    return tuple(entries)


def _compile_rule_bundle(target_dir: Path) -> _CompiledRuleBundle:
    resolved_dir = str(target_dir.resolve()) if target_dir.exists() else str(target_dir)
    fingerprint = _fingerprint_rules_dir(target_dir)
    cache_key = (resolved_dir, fingerprint)

    with _BUNDLE_CACHE_LOCK:
        cached = _BUNDLE_CACHE.get(cache_key)
        if cached is not None:
            _BUNDLE_CACHE.move_to_end(cache_key)
            return cached

    known_hashes = {k.lower(): v for k, v in KNOWN_MALWARE_HASHES.items()}
    version_hasher = hashlib.sha256()

    compiler = yara_x.Compiler()
    compiler.define_global("filename", "")
    # Absolute file offset of the window being scanned (0 == start of file). Rules that
    # anchor on file-header structures (uint32(0) etc.) must guard on
    # ``scan_window_offset == 0`` so they do not fire on a mid-file sliding window.
    compiler.define_global("scan_window_offset", 0)
    # True when the *file* being scanned starts with a valid MZ/PE header. PE rules use this
    # file-level fact instead of matching "MZ" anywhere in the buffer.
    compiler.define_global("file_is_pe", False)

    if target_dir.is_dir():
        for hash_file in sorted(target_dir.glob("*hashes*.txt")):
            known_hashes.update(load_hash_iocs_from_file(hash_file))

        for yar_file in sorted(target_dir.glob("*.yar")):
            if not yar_file.is_file():
                continue
            raw_bytes = yar_file.read_bytes()
            version_hasher.update(yar_file.name.encode("utf-8"))
            version_hasher.update(b"\x00")
            version_hasher.update(raw_bytes)
            version_hasher.update(b"\x00")
            compiler.new_namespace(yar_file.name)
            compiler.add_source(raw_bytes.decode("utf-8"))

    version_hasher.update(b"builtin\x00")
    version_hasher.update(_BUILTIN_YARA_SOURCE.encode("utf-8"))
    compiler.new_namespace("builtin")
    compiler.add_source(_BUILTIN_YARA_SOURCE)
    version_hasher.update(b"indicators\x00")
    version_hasher.update(_INDICATOR_YARA_SOURCE.encode("utf-8"))
    compiler.new_namespace(INDICATOR_NAMESPACE)
    compiler.add_source(_INDICATOR_YARA_SOURCE)

    compiled_rules = compiler.build()
    base_rules: list[dict[str, Any]] = []
    for compiled_rule in compiled_rules:
        if compiled_rule.namespace == INDICATOR_NAMESPACE:
            continue
        meta = dict(compiled_rule.metadata)
        base_rules.append(
            {
                "name": compiled_rule.identifier,
                "namespace": compiled_rule.namespace or "builtin",
                "tags": list(compiled_rule.tags),
                "description": str(meta.get("description", compiled_rule.identifier.replace("_", " "))),
                "severity": normalize_severity(meta.get("severity")),
                "confidence": normalize_confidence(meta.get("confidence")),
                "tactic": str(meta.get("tactic", "USB Malware Detection")),
                "source": "yara-x",
                "file": compiled_rule.namespace or "builtin",
            }
        )

    bundle = _CompiledRuleBundle(
        compiled_rules=compiled_rules,
        rule_set_version=version_hasher.hexdigest(),
        base_rules=tuple(base_rules),
        base_hashes=known_hashes,
    )

    with _BUNDLE_CACHE_LOCK:
        _BUNDLE_CACHE[cache_key] = bundle
        _BUNDLE_CACHE.move_to_end(cache_key)
        while len(_BUNDLE_CACHE) > _BUNDLE_CACHE_MAX:
            _BUNDLE_CACHE.popitem(last=False)
    return bundle


def _drop_parsed_tar_members(tf: tarfile.TarFile) -> None:
    """Forget already-yielded TarInfo objects during a streaming (``r|*``) walk.

    ``TarFile.next()`` appends every parsed header to the internal ``members`` list, so
    a 100k-entry tar would otherwise accumulate 100k TarInfo objects while we enumerate
    it incrementally. ``members`` is an implementation attribute (not public API), so it
    is looked up defensively; if a future CPython drops it, memory stays bounded by
    ``archive_max_members`` anyway because enumeration stops at that limit.
    """
    parsed = getattr(tf, "members", None)
    if isinstance(parsed, list):
        parsed.clear()


def _append_unique(target: list[str], value: str) -> None:
    if value not in target:
        target.append(value)


def _is_unsafe_zip_member_path(member_name: str) -> bool:
    if not member_name or "\x00" in member_name:
        return True
    if member_name.startswith(("/", "\\")):
        return True
    if PureWindowsPath(member_name).drive:
        return True
    normalized = member_name.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    return ".." in parts


# --------------------------------------------------------------------------------------
# Streaming scan primitives
# --------------------------------------------------------------------------------------


@dataclass
class _MatchState:
    matches: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    seen_patterns: set[tuple[str, str, str, int]] = field(default_factory=set)
    indicators: set[str] = field(default_factory=set)
    gaps: list[str] = field(default_factory=list)


@dataclass
class StreamOutcome:
    """Result of ``SignatureEngine.scan_stream``."""

    bytes_read: int
    complete: bool
    method: str
    sha256: str
    md5: str
    entropy: float
    header: bytes
    matches: list[dict[str, Any]]
    indicators: set[str]
    gaps: list[str]
    stop_reason: str | None  # None | "cap" | "time" | "cancelled" | "read_error"
    read_error: BaseException | None
    file_is_pe: bool


@dataclass
class ContentAnalysis:
    """Everything the signature engine learned about one file."""

    sha256: str
    md5: str
    entropy: float
    size: int
    header: bytes
    coverage: Coverage
    flags: list[str]
    yara_matches: list[dict[str, Any]]
    ioc_matches: list[dict[str, Any]]
    notes: list[str]
    extra_metadata: dict[str, Any]
    cancelled: bool
    read_error: BaseException | None


class _GuardedReader:
    """Wraps a decompressing reader and stops once the expansion ratio exceeds the limit."""

    def __init__(self, raw: IO[bytes] | io.BufferedIOBase, compressed_size: int, max_ratio: float) -> None:
        self._raw = raw
        self._allowed = max(_MIN_BOMB_BYTES, int(max(1, compressed_size) * max_ratio))
        self.total = 0
        self.bomb = False

    def read(self, n: int = -1) -> bytes:
        if self.bomb:
            return b""
        data = self._raw.read(n)
        self.total += len(data)
        if self.total > self._allowed:
            self.bomb = True
        return data


@dataclass
class _ArchiveContext:
    limits: ScanLimits
    cancel: CancelToken | None
    deadline: Deadline | None
    flags: list[str]
    matches: list[dict[str, Any]]
    ioc_matches: list[dict[str, Any]]
    gaps: list[str]
    notes: list[str]
    budget: int
    macros: list[dict[str, Any]] = field(default_factory=list)
    members_scanned: int = 0
    members_skipped: int = 0

    def gap(self, text: str) -> None:
        if text not in self.gaps and len(self.gaps) < 64:
            self.gaps.append(text)

    def stopped(self) -> bool:
        return bool((self.cancel and self.cancel.cancelled) or (self.deadline and self.deadline.expired))


def _container_kind(header: bytes, name: str) -> str | None:
    lower = name.lower()
    ext = PurePosixPath(lower).suffix
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if header.startswith(CFB_SIGNATURE):
        return "ole"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return "tar"
    is_tar_name = lower.endswith(_TAR_SUFFIXES)
    if header.startswith(b"\x1f\x8b"):
        return "tar" if is_tar_name else "gzip"
    if header.startswith(b"BZh"):
        return "tar" if is_tar_name else "bzip2"
    if header.startswith(b"\xfd7zXZ\x00"):
        return "tar" if is_tar_name else "xz"
    if header.startswith((b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"MSCF\x00\x00\x00\x00")):
        return "unsupported"
    if _disk_image_type(header) is not None or header.startswith(b"vhdxfile"):
        return "disk_image"
    if ext in _UNSUPPORTED_ARCHIVE_EXTENSIONS:
        return "unsupported"
    if ext in _DISK_IMAGE_EXTENSIONS:
        return "disk_image"
    if ext == ".zip" or ext in _MACRO_EXTENSIONS:
        return "zip"  # declared container that will fail to parse -> corrupt
    if is_tar_name:
        return "tar"
    return None


class SignatureEngine:
    """Matches content against known malware SHA-256/MD5 digests and YARA-X signature rules."""

    def __init__(
        self,
        known_hashes: dict[str, str] | None = None,
        custom_rules: list[YaraRule] | None = None,
        rules_dir: Path | None = None,
    ) -> None:
        target_dir = rules_dir if rules_dir is not None else DEFAULT_RULES_DIR
        bundle = _compile_rule_bundle(target_dir)

        self.known_hashes: dict[str, str] = dict(bundle.base_hashes)
        if known_hashes:
            self.known_hashes.update({k.lower(): v for k, v in known_hashes.items()})

        self._compiled_rules: yara_x.Rules = bundle.compiled_rules
        self._custom_rules: list[YaraRule] = list(custom_rules) if custom_rules else []
        self._base_rule_inventory = bundle.base_rules
        self.rules: list[dict[str, Any] | YaraRule] = [*bundle.base_rules, *self._custom_rules]
        self.yara_x_active: bool = True
        self.rule_set_version: str = bundle.rule_set_version

    @property
    def _has_native_yara(self) -> bool:
        """Backwards-compatible alias indicating VirusTotal YARA-X engine is active."""
        return self.yara_x_active

    def check_hash(self, sha256: str, md5: str = "") -> str | None:
        """Return threat name if SHA-256 or MD5 matches the known malware IOC list."""
        if sha256:
            found = self.known_hashes.get(sha256.lower())
            if found:
                return found
        if md5:
            return self.known_hashes.get(md5.lower())
        return None

    def get_rule_inventory(self) -> list[dict[str, Any]]:
        """Structured metadata for every loaded rule (indicator token rules excluded)."""
        inventory = [dict(rule) for rule in self._base_rule_inventory]
        for custom in self._custom_rules:
            inventory.append(
                {
                    "name": custom.name,
                    "namespace": "custom",
                    "tags": [],
                    "description": custom.description,
                    "severity": normalize_severity(custom.severity),
                    "confidence": normalize_confidence(custom.confidence, "high"),
                    "tactic": custom.tactic,
                    "source": "custom",
                    "file": "custom",
                }
            )
        return inventory

    def detect_keyword_indicator(self, content: bytes, filename: str = "") -> bool:
        """Return True if filename or text carries suspicious malware terminology (non-destructive)."""
        if _KEYWORD_HINT_RE.search(content[:65536]):
            return True
        return bool(filename and _KEYWORD_HINT_RE.search(filename.encode("utf-8", errors="ignore")))

    # ---------------------------------------------------------------- YARA primitives

    def _new_scanner(self, timeout_seconds: int = 30) -> yara_x.Scanner:
        scanner = yara_x.Scanner(self._compiled_rules)
        scanner.set_timeout(max(1, int(timeout_seconds)))
        scanner.max_matches_per_pattern(256)
        return scanner

    def _scan_window(
        self,
        scanner: yara_x.Scanner,
        data: bytes,
        *,
        filename: str,
        window_offset: int,
        file_is_pe: bool,
        state: _MatchState,
    ) -> None:
        scanner.set_global("filename", filename)
        scanner.set_global("scan_window_offset", int(window_offset))
        scanner.set_global("file_is_pe", bool(file_is_pe))
        try:
            results = scanner.scan(data)
        except yara_x.TimeoutError:
            state.gaps.append(f"YARA-X timed out on window at offset {window_offset} ({len(data)} bytes)")
            return
        except yara_x.ScanError as exc:
            state.gaps.append(f"YARA-X scan error on window at offset {window_offset}: {exc}")
            return
        for rule in results.matching_rules:
            if rule.namespace == INDICATOR_NAMESPACE:
                for pattern in rule.patterns:
                    if pattern.matches:
                        state.indicators.add(pattern.identifier)
                continue
            key = (rule.namespace or "builtin", rule.identifier)
            record = state.matches.get(key)
            if record is None:
                meta = dict(rule.metadata)
                record = {
                    "rule": rule.identifier,
                    "namespace": rule.namespace or "builtin",
                    "tags": list(rule.tags),
                    "tactic": str(meta.get("tactic", "USB Malware Detection")),
                    "severity": normalize_severity(meta.get("severity")),
                    "description": str(meta.get("description", rule.identifier.replace("_", " "))),
                    "source": "yara-x",
                    "matched_patterns": [],
                    "confidence": normalize_confidence(meta.get("confidence")),
                }
                state.matches[key] = record
            for pattern in rule.patterns:
                for m in list(pattern.matches)[:10]:
                    absolute = int(window_offset) + int(m.offset)
                    seen_key = (key[0], key[1], pattern.identifier, absolute)
                    if seen_key in state.seen_patterns:
                        continue
                    state.seen_patterns.add(seen_key)
                    if len(record["matched_patterns"]) < _MAX_PATTERNS_PER_MATCH:
                        record["matched_patterns"].append(
                            {"identifier": pattern.identifier, "offset": absolute, "length": int(m.length)}
                        )
        for custom in self._custom_rules:
            key = ("custom", custom.name)
            if key in state.matches or not custom.match(data, filename):
                continue
            state.matches[key] = {
                "rule": custom.name,
                "namespace": "custom",
                "tags": [],
                "tactic": custom.tactic,
                "severity": normalize_severity(custom.severity),
                "description": custom.description,
                "source": "custom",
                "matched_patterns": [],
                "confidence": normalize_confidence(custom.confidence, "high"),
            }

    def scan_content_detailed(
        self,
        content: bytes,
        filename: str = "",
        window_offset: int = 0,
        file_is_pe: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Scan one buffer with YARA-X and custom rules, returning C4 match dicts.

        ``window_offset`` is the absolute file offset of ``content``; ``file_is_pe`` is the
        file-level PE fact (derived from ``content`` only when the buffer starts the file).
        """
        if file_is_pe is None:
            file_is_pe = header_is_pe(content[:4096]) if window_offset == 0 else False
        state = _MatchState()
        self._scan_window(
            self._new_scanner(),
            bytes(content),
            filename=filename,
            window_offset=window_offset,
            file_is_pe=file_is_pe,
            state=state,
        )
        return list(state.matches.values())

    def scan_content(
        self,
        content: bytes,
        filename: str = "",
        window_offset: int = 0,
        file_is_pe: bool | None = None,
    ) -> list[tuple[str, str, str]]:
        """Scan file bytes against loaded YARA rules, returning (rule_name, severity, description)."""
        return [
            (str(m["rule"]), str(m["severity"]), str(m["description"]))
            for m in self.scan_content_detailed(content, filename=filename, window_offset=window_offset, file_is_pe=file_is_pe)
        ]

    def scan_stream(
        self,
        reader: Any,
        *,
        filename: str,
        size_hint: int | None,
        limits: ScanLimits,
        cancel: CancelToken | None = None,
        deadline: Deadline | None = None,
        max_bytes: int | None = None,
        on_chunk: Callable[[bytes], None] | None = None,
    ) -> StreamOutcome:
        """Stream ``reader`` once: hashes, entropy sample and YARA-X over overlapping windows.

        Memory is bounded by ``max(full_buffer_bytes, window_bytes + overlap_bytes)``. Consecutive
        windows overlap by ``overlap_bytes`` so a pattern no longer than the overlap that straddles
        a chunk boundary is matched; duplicate hits inside the overlap are de-duplicated by absolute
        offset. Stops (and reports why) on the byte cap, the time budget, cancellation or a read error.
        """
        cap = limits.max_file_bytes if max_bytes is None else min(limits.max_file_bytes, max_bytes)
        window = limits.window_bytes
        overlap = limits.overlap_bytes
        full_mode = size_hint is not None and size_hint <= limits.full_buffer_bytes
        sha = hashlib.sha256()
        md5 = hashlib.md5(usedforsecurity=False)
        entropy = EntropyAccumulator()
        header = bytearray()
        state = _MatchState()
        scanner = self._new_scanner(limits.yara_timeout_seconds)
        pending = bytearray()
        pending_start = 0
        tail = b""
        read_total = 0
        windows = 0
        file_is_pe: bool | None = None
        stop_reason: str | None = None
        read_error: BaseException | None = None

        def _flush() -> None:
            nonlocal tail, pending_start, windows
            data = tail + bytes(pending)
            start = pending_start - len(tail)
            self._scan_window(
                scanner, data, filename=filename, window_offset=start, file_is_pe=bool(file_is_pe), state=state
            )
            tail = data[-overlap:] if len(data) > overlap else data
            pending_start += len(pending)
            pending.clear()
            windows += 1

        while True:
            if cancel is not None and cancel.cancelled:
                stop_reason = "cancelled"
                break
            if deadline is not None and deadline.expired:
                stop_reason = "time"
                break
            if read_total >= cap:
                try:
                    more = reader.read(1)
                except _READ_ERRORS:
                    more = b""
                if more:
                    stop_reason = "cap"
                break
            try:
                chunk = reader.read(min(window, cap - read_total))
            except _READ_ERRORS as exc:
                stop_reason = "read_error"
                read_error = exc
                break
            if not chunk:
                break
            if file_is_pe is None:
                file_is_pe = header_is_pe(chunk[:4096])
            sha.update(chunk)
            md5.update(chunk)
            entropy.update(chunk)
            if len(header) < _HEADER_BYTES:
                header += chunk[: _HEADER_BYTES - len(header)]
            read_total += len(chunk)
            if on_chunk is not None:
                on_chunk(chunk)
            pending += chunk
            if (not full_mode and len(pending) >= window) or (full_mode and len(pending) > limits.full_buffer_bytes):
                _flush()

        if pending or windows == 0:
            _flush()

        complete = stop_reason is None and not state.gaps
        method = "full" if windows == 1 and stop_reason is None else "sliding_window"
        gaps = list(state.gaps)
        if stop_reason == "cap":
            gaps.append(f"content beyond {read_total} bytes not inspected (size cap)")
        elif stop_reason == "time":
            gaps.append(f"time budget exhausted after {read_total} bytes; remainder not inspected")
        elif stop_reason == "cancelled":
            gaps.append(f"scan cancelled after {read_total} bytes; remainder not inspected")
        elif stop_reason == "read_error":
            gaps.append(f"read failed after {read_total} bytes ({type(read_error).__name__}: {read_error})")
        whole = stop_reason is None
        return StreamOutcome(
            bytes_read=read_total,
            complete=complete,
            method=method,
            sha256=sha.hexdigest() if whole else "",
            md5=md5.hexdigest() if whole else "",
            entropy=entropy.value,
            header=bytes(header),
            matches=list(state.matches.values()),
            indicators=set(state.indicators),
            gaps=gaps,
            stop_reason=stop_reason,
            read_error=read_error,
            file_is_pe=bool(file_is_pe),
        )

    # ---------------------------------------------------------------- whole-file analysis

    def _hash_ioc(self, sha256: str, md5: str) -> tuple[list[str], list[dict[str, Any]]]:
        threat = self.check_hash(sha256, md5)
        if not threat:
            return [], []
        flags = [f"malware_hash:{threat}"]
        if "eicar" in threat.lower():
            flags.append(FLAG_EICAR)
        match = {
            "rule": f"hash_ioc:{threat}",
            "namespace": "hash-ioc",
            "tags": [],
            "tactic": "Known malicious file",
            "severity": "critical",
            "description": f"File digest matches known IOC ({threat})",
            "source": "hash-ioc",
            "matched_patterns": [],
            "confidence": "high",
        }
        return flags, [match]

    def analyze_file(
        self,
        path: Path | str,
        *,
        display_name: str | None = None,
        size_hint: int | None = None,
        limits: ScanLimits | None = None,
        cancel: CancelToken | None = None,
        deadline: Deadline | None = None,
        inspect_containers: bool = True,
    ) -> ContentAnalysis:
        """Single streaming pass + bounded container inspection of one file (read-only).

        ``OSError`` from ``open`` propagates (caller reports ``unable_to_scan``); read errors
        mid-stream are recorded as coverage gaps with ``FLAG_UNREADABLE_FILE``.
        """
        limits = limits or ScanLimits()
        name = display_name or Path(str(path)).name
        coverage = Coverage(bytes_total=int(size_hint or 0))
        flags: list[str] = []
        notes: list[str] = []
        extra: dict[str, Any] = {}
        with open(path, "rb") as handle:
            outcome = self.scan_stream(
                handle, filename=name, size_hint=size_hint, limits=limits, cancel=cancel, deadline=deadline
            )
        coverage.bytes_scanned = outcome.bytes_read
        coverage.method = outcome.method
        if size_hint is None or outcome.stop_reason is None:
            coverage.bytes_total = max(coverage.bytes_total, outcome.bytes_read)
        for gap in outcome.gaps:
            coverage.add_gap(gap)
        if outcome.stop_reason == "read_error":
            _append_unique(flags, FLAG_UNREADABLE_FILE)
        elif outcome.stop_reason in ("cap", "time", "cancelled") or (outcome.gaps and outcome.stop_reason is None):
            _append_unique(flags, FLAG_CONTENT_PARTIAL)
        if not outcome.sha256:
            notes.append("SHA-256/MD5 not computed: file content was not fully read; hash IOC check skipped")

        ioc_flags, ioc_matches = self._hash_ioc(outcome.sha256, outcome.md5)
        for f in ioc_flags:
            _append_unique(flags, f)

        yara_matches = list(outcome.matches)
        for match in yara_matches:
            _append_unique(flags, f"yara:{match['rule']}")
            if match["rule"] == "EICAR_Test_File":
                _append_unique(flags, FLAG_EICAR)

        self._apply_indicator_heuristics(outcome, name, flags, yara_matches)

        if inspect_containers and outcome.stop_reason not in ("cancelled", "read_error"):
            kind = _container_kind(outcome.header, name)
            ext = PurePosixPath(name.lower()).suffix
            if kind is not None or ext in _LEGACY_OFFICE_EXTENSIONS:
                ctx = _ArchiveContext(
                    limits=limits,
                    cancel=cancel,
                    deadline=deadline,
                    flags=flags,
                    matches=yara_matches,
                    ioc_matches=ioc_matches,
                    gaps=[],
                    notes=notes,
                    budget=limits.archive_max_total_bytes,
                )
                try:
                    with open(path, "rb") as handle:
                        self._inspect_container(handle, kind, name, depth=0, ctx=ctx, compressed_size=coverage.bytes_total)
                except OSError as exc:
                    _append_unique(flags, FLAG_UNREADABLE_FILE)
                    ctx.gap(f"container re-read failed: {type(exc).__name__}")
                if ext in _MACRO_EXTENSIONS and not ctx.macros and any(
                    f in flags for f in (FLAG_CORRUPT_CONTAINER, FLAG_UNREADABLE_FILE, FLAG_ENCRYPTED_ARCHIVE)
                ):
                    _append_unique(flags, FLAG_MACRO_UNPARSED)
                    ctx.gap(f"{name}: macro-enabled document could not be opened; VBA macros not inspected")
                for gap in ctx.gaps:
                    coverage.add_gap(gap)
                if ctx.macros:
                    extra["office_macros"] = ctx.macros
                if kind in ("zip", "tar", "gzip", "bzip2", "xz"):
                    extra["archive"] = {
                        "kind": kind,
                        "members_scanned": ctx.members_scanned,
                        "members_skipped": ctx.members_skipped,
                    }
            elif ext in _MACRO_EXTENSIONS:
                _append_unique(flags, FLAG_MACRO_UNPARSED)
                coverage.add_gap("declared macro-enabled document is not a ZIP/OLE container; macros not inspected")

        return ContentAnalysis(
            sha256=outcome.sha256,
            md5=outcome.md5,
            entropy=outcome.entropy,
            size=coverage.bytes_total,
            header=outcome.header,
            coverage=coverage,
            flags=flags,
            yara_matches=yara_matches,
            ioc_matches=ioc_matches,
            notes=notes,
            extra_metadata=extra,
            cancelled=outcome.stop_reason == "cancelled" or bool(cancel and cancel.cancelled),
            read_error=outcome.read_error,
        )

    def _apply_indicator_heuristics(
        self, outcome: StreamOutcome, name: str, flags: list[str], yara_matches: list[dict[str, Any]]
    ) -> None:
        tokens = outcome.indicators
        has_signal = any(f.startswith(("yara:", "malware_hash:")) or f == FLAG_EICAR for f in flags)
        keyword_hit = any(t.startswith("$kw_") for t in tokens) or bool(
            _KEYWORD_HINT_RE.search(name.encode("utf-8", errors="ignore"))
        )
        if keyword_hit and not has_signal:
            _append_unique(flags, FLAG_KEYWORD_INDICATOR)
        rule_names = {m["rule"] for m in yara_matches}
        if (
            outcome.file_is_pe
            and {"$api_valloc_ex", "$api_wpm"} <= tokens
            and tokens & {"$api_crt", "$api_ntunmap", "$api_qapc", "$api_setctx"}
            and not rule_names & {"Suspicious_PE_Injection_APIs", "Suspicious_PE_Injection_Dropper"}
        ):
            # Same triad as the YARA rule but spread across sliding windows of a large PE.
            _append_unique(flags, FLAG_PE_INJECTION_COMBO)

    # ---------------------------------------------------------------- containers

    def _inspect_container(
        self,
        handle: IO[bytes],
        kind: str | None,
        name: str,
        *,
        depth: int,
        ctx: _ArchiveContext,
        compressed_size: int,
    ) -> None:
        if kind == "zip":
            self._inspect_zip(handle, name, depth=depth, ctx=ctx)
        elif kind == "tar":
            self._inspect_tar(handle, name, depth=depth, ctx=ctx, compressed_size=compressed_size)
        elif kind in ("gzip", "bzip2", "xz"):
            self._inspect_single_stream(handle, kind, name, depth=depth, ctx=ctx, compressed_size=compressed_size)
        elif kind == "ole":
            data = handle.read(ctx.limits.office_max_container_bytes + 1)
            if len(data) > ctx.limits.office_max_container_bytes:
                _append_unique(ctx.flags, FLAG_MACRO_UNPARSED)
                ctx.gap(f"{name}: OLE container exceeds office_max_container_bytes; macros not inspected")
                return
            self._inspect_vba_container(data, name, ctx=ctx, required=False)
        elif kind == "unsupported":
            _append_unique(ctx.flags, FLAG_UNSUPPORTED_ARCHIVE)
            ctx.gap(f"{name}: unsupported archive format (RAR/7z/CAB...); contents not unpacked")
        elif kind == "disk_image":
            _append_unique(ctx.flags, FLAG_DISK_IMAGE)
            ctx.gap(f"{name}: disk image scanned as raw bytes; file system not enumerated (member names/hashes not checked)")

    def _scan_member(
        self,
        reader: IO[bytes] | io.BufferedIOBase,
        member_name: str,
        display_path: str,
        *,
        compressed_size: int | None,
        declared_size: int | None,
        depth: int,
        ctx: _ArchiveContext,
    ) -> None:
        limits = ctx.limits
        allowed = max(0, min(limits.archive_max_member_bytes, ctx.budget))
        guard = _GuardedReader(reader, compressed_size, limits.archive_max_ratio) if compressed_size is not None else None
        lower = member_name.lower()
        want_spool = lower.endswith("vbaproject.bin") or PurePosixPath(lower).suffix in _NESTED_HINT_EXTENSIONS
        spool: Any = None

        def _tee(chunk: bytes) -> None:
            nonlocal spool, want_spool
            if spool is None and not want_spool:
                want_spool = _container_kind(chunk[:_HEADER_BYTES], member_name) in ("zip", "tar", "gzip", "bzip2", "xz", "ole")
            if want_spool:
                if spool is None:
                    spool = tempfile.SpooledTemporaryFile(max_size=_SPOOL_MEMORY_BYTES)  # noqa: SIM115 - closed below
                spool.write(chunk)

        base = Path(member_name.replace("\\", "/")).name
        try:
            outcome = self.scan_stream(
                guard if guard is not None else reader,
                filename=base,
                size_hint=declared_size if declared_size is not None and declared_size <= limits.full_buffer_bytes else None,
                limits=limits,
                cancel=ctx.cancel,
                deadline=ctx.deadline,
                max_bytes=max(1, allowed),
                on_chunk=_tee,
            )
            ctx.budget -= outcome.bytes_read
            ctx.members_scanned += 1
            for match in outcome.matches:
                enriched = dict(match)
                enriched["archive_member"] = display_path  # pattern offsets are member-relative
                ctx.matches.append(enriched)
                _append_unique(ctx.flags, f"yara:{match['rule']}")
                if match["rule"] == "EICAR_Test_File":
                    _append_unique(ctx.flags, FLAG_EICAR)
            ioc_flags, ioc_matches = self._hash_ioc(outcome.sha256, outcome.md5)
            for f in ioc_flags:
                _append_unique(ctx.flags, f)
            for m in ioc_matches:
                m["archive_member"] = display_path
                ctx.ioc_matches.append(m)
            if guard is not None and guard.bomb:
                _append_unique(ctx.flags, FLAG_ZIP_BOMB)
                _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                ctx.gap(f"{display_path}: decompression bomb characteristics (expanded beyond {limits.archive_max_ratio:.0f}x); member truncated")
                return
            if outcome.stop_reason == "read_error":
                err = outcome.read_error
                text = str(err).lower()
                if "encrypt" in text or "password" in text:
                    _append_unique(ctx.flags, FLAG_ENCRYPTED_ARCHIVE)
                    ctx.gap(f"{display_path}: encrypted archive member")
                elif isinstance(err, NotImplementedError):
                    _append_unique(ctx.flags, FLAG_UNSUPPORTED_ARCHIVE)
                    ctx.gap(f"{display_path}: unsupported compression ({err})")
                else:
                    _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
                    ctx.gap(f"{display_path}: corrupt member ({type(err).__name__}: {err})")
                return
            if outcome.stop_reason is not None or outcome.gaps:
                _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                for gap in outcome.gaps:
                    ctx.gap(f"{display_path}: {gap}")
                return
            if spool is None:
                return
            spool.seek(0)
            if lower.endswith("vbaproject.bin"):
                self._inspect_vba_container(spool.read(), display_path, ctx=ctx, required=True)
                return
            kind = _container_kind(outcome.header, member_name)
            if kind not in ("zip", "tar", "gzip", "bzip2", "xz", "ole"):
                return
            if kind != "ole" and depth + 1 >= limits.archive_max_depth:
                _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                ctx.gap(f"{display_path}: nested archive depth limit ({limits.archive_max_depth}) reached; not expanded")
                return
            self._inspect_container(
                spool, kind, display_path, depth=depth + 1, ctx=ctx, compressed_size=outcome.bytes_read
            )
        finally:
            if spool is not None:
                spool.close()

    def _zip_preflight(self, handle: IO[bytes], name: str, ctx: _ArchiveContext) -> bool:
        """Check the end-of-central-directory entry count / size before ``ZipFile`` parses it."""
        try:
            handle.seek(0, io.SEEK_END)
            size = handle.tell()
            tail_len = min(size, 65536 + 22)
            handle.seek(size - tail_len)
            tail = handle.read(tail_len)
            handle.seek(0)
        except OSError as exc:
            _append_unique(ctx.flags, FLAG_UNREADABLE_FILE)
            ctx.gap(f"{name}: could not read archive directory ({exc})")
            return False
        pos = tail.rfind(b"PK\x05\x06")
        if pos < 0 or pos + 22 > len(tail):
            _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
            ctx.gap(f"{name}: corrupt ZIP (end of central directory not found)")
            return False
        entries, cd_size = struct.unpack_from("<HI", tail, pos + 10)
        if entries == 0xFFFF:
            loc = tail.rfind(b"PK\x06\x07", 0, pos)
            if loc >= 0:
                zip64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
                try:
                    handle.seek(zip64_off)
                    rec = handle.read(56)
                    handle.seek(0)
                    if rec[:4] == b"PK\x06\x06":
                        entries = struct.unpack_from("<Q", rec, 32)[0]
                        cd_size = struct.unpack_from("<Q", rec, 40)[0]
                except OSError:
                    pass
        if entries > ctx.limits.archive_max_central_directory_entries or cd_size > 64 * 1024 * 1024:
            _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
            ctx.gap(
                f"{name}: central directory declares {entries} entries ({cd_size} bytes) beyond the "
                f"enumeration limit ({ctx.limits.archive_max_central_directory_entries}); archive not enumerated"
            )
            return False
        return True

    def _inspect_zip(self, handle: IO[bytes], name: str, *, depth: int, ctx: _ArchiveContext) -> None:
        if not self._zip_preflight(handle, name, ctx):
            return
        limits = ctx.limits
        try:
            zf = zipfile.ZipFile(handle, "r")
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, NotImplementedError) as exc:
            _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
            ctx.gap(f"{name}: corrupt ZIP ({type(exc).__name__}: {exc})")
            return
        with zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            for info in zf.infolist():
                if _is_unsafe_zip_member_path(info.filename):
                    _append_unique(ctx.flags, FLAG_ZIP_SLIP)
            if len(infos) > limits.archive_max_members:
                _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                ctx.members_skipped += len(infos) - limits.archive_max_members
                ctx.gap(f"{name}: {len(infos)} members exceed archive_max_members ({limits.archive_max_members}); remainder not scanned")
            declared_total = sum(int(i.file_size) for i in infos)
            declared_bombs = [
                i for i in infos if i.file_size > _MIN_BOMB_BYTES and i.file_size / max(1, i.compress_size) > limits.archive_max_ratio
            ]
            if declared_bombs or (
                declared_total > limits.archive_max_total_bytes * 8
                and declared_total / max(1, sum(int(i.compress_size) for i in infos)) > limits.archive_max_ratio
            ):
                _append_unique(ctx.flags, FLAG_ZIP_BOMB)
                ctx.gap(f"{name}: declared sizes indicate decompression bomb ({declared_total} bytes uncompressed)")
            for index, info in enumerate(infos):
                if index >= limits.archive_max_members:
                    break
                if ctx.stopped():
                    ctx.members_skipped += len(infos) - index
                    ctx.gap(f"{name}: archive inspection stopped (cancelled / time budget)")
                    break
                display = f"{name}/{info.filename}"
                inner = Path(info.filename.replace("\\", "/")).name
                if info.flag_bits & 0x1:
                    _append_unique(ctx.flags, FLAG_ENCRYPTED_ARCHIVE)
                    ctx.gap(f"{display}: encrypted archive member")
                    ctx.members_skipped += 1
                    for match in self.scan_content_detailed(b"", filename=inner):
                        enriched = dict(match)
                        enriched["archive_member"] = display
                        ctx.matches.append(enriched)
                        _append_unique(ctx.flags, f"yara:{match['rule']}")
                    continue
                if info.compress_type not in _ZIP_SUPPORTED_METHODS:
                    _append_unique(ctx.flags, FLAG_UNSUPPORTED_ARCHIVE)
                    ctx.gap(f"{display}: unsupported compression method {info.compress_type}")
                    ctx.members_skipped += 1
                    continue
                if ctx.budget <= 0:
                    _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                    ctx.members_skipped += len(infos) - index
                    ctx.gap(f"{name}: archive byte budget exhausted; {len(infos) - index} member(s) not scanned")
                    break
                try:
                    member_fp = zf.open(info, "r")
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error, OSError, EOFError) as exc:
                    text = str(exc).lower()
                    if "encrypt" in text or "password" in text:
                        _append_unique(ctx.flags, FLAG_ENCRYPTED_ARCHIVE)
                        ctx.gap(f"{display}: encrypted archive member")
                    elif isinstance(exc, NotImplementedError):
                        _append_unique(ctx.flags, FLAG_UNSUPPORTED_ARCHIVE)
                        ctx.gap(f"{display}: unsupported compression ({exc})")
                    else:
                        _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
                        ctx.gap(f"{display}: corrupt member ({type(exc).__name__})")
                    ctx.members_skipped += 1
                    continue
                with member_fp:
                    self._scan_member(
                        member_fp,
                        info.filename,
                        display,
                        compressed_size=int(info.compress_size),
                        declared_size=int(info.file_size),
                        depth=depth,
                        ctx=ctx,
                    )

    def _inspect_tar(self, handle: IO[bytes], name: str, *, depth: int, ctx: _ArchiveContext, compressed_size: int) -> None:
        """Lazy streaming TAR walk: headers are read one at a time and never accumulated."""
        limits = ctx.limits
        headers = 0
        expanded = 0
        try:
            tf = tarfile.open(fileobj=handle, mode="r|*")  # noqa: SIM115 - closed in finally
        except tarfile.CompressionError as exc:
            _append_unique(ctx.flags, FLAG_UNSUPPORTED_ARCHIVE)
            ctx.gap(f"{name}: unsupported tar compression ({exc})")
            return
        except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
            _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
            ctx.gap(f"{name}: corrupt TAR ({type(exc).__name__}: {exc})")
            return
        try:
            while True:
                if ctx.stopped():
                    ctx.gap(f"{name}: archive inspection stopped (cancelled / time budget)")
                    break
                if headers >= limits.archive_max_members:
                    try:
                        extra = tf.next()
                    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError):
                        extra = None
                    if extra is not None:
                        _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                        ctx.members_skipped += 1
                        ctx.gap(f"{name}: more than archive_max_members ({limits.archive_max_members}) entries; remainder not enumerated")
                    break
                try:
                    member = tf.next()
                except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
                    _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
                    ctx.gap(f"{name}: corrupt TAR after {headers} entries ({type(exc).__name__})")
                    break
                _drop_parsed_tar_members(tf)  # keep the incremental walk O(1) in memory
                if member is None:
                    break
                headers += 1
                if _is_unsafe_zip_member_path(member.name) or (
                    (member.issym() or member.islnk()) and _is_unsafe_zip_member_path(member.linkname or "x")
                ):
                    _append_unique(ctx.flags, FLAG_ZIP_SLIP)
                if not member.isfile():
                    continue
                if ctx.budget <= 0:
                    _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                    ctx.members_skipped += 1
                    ctx.gap(f"{name}: archive byte budget exhausted")
                    break
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                before = ctx.budget
                with extracted:
                    self._scan_member(
                        extracted,
                        member.name,
                        f"{name}/{member.name}",
                        compressed_size=None,
                        declared_size=int(member.size),
                        depth=depth,
                        ctx=ctx,
                    )
                expanded += before - ctx.budget
                if expanded > _MIN_BOMB_BYTES and expanded > max(1, compressed_size) * limits.archive_max_ratio:
                    _append_unique(ctx.flags, FLAG_ZIP_BOMB)
                    _append_unique(ctx.flags, FLAG_ARCHIVE_LIMIT)
                    ctx.gap(f"{name}: decompression bomb characteristics (expanded > {limits.archive_max_ratio:.0f}x)")
                    break
        finally:
            tf.close()

    def _inspect_single_stream(
        self, handle: IO[bytes], kind: str, name: str, *, depth: int, ctx: _ArchiveContext, compressed_size: int
    ) -> None:
        # GzipFile / BZ2File / LZMAFile are all io.BufferedIOBase subclasses.
        opener: Callable[[IO[bytes]], io.BufferedIOBase]
        if kind == "gzip":
            opener = lambda fh: gzip.GzipFile(fileobj=fh, mode="rb")  # noqa: E731
        elif kind == "bzip2":
            opener = lambda fh: bz2.BZ2File(fh, mode="rb")  # noqa: E731
        else:
            opener = lambda fh: lzma.LZMAFile(fh, mode="rb")  # noqa: E731, SIM115
        inner = PurePosixPath(name.replace("\\", "/")).stem
        try:
            stream = opener(handle)
        except (OSError, EOFError, lzma.LZMAError) as exc:
            _append_unique(ctx.flags, FLAG_CORRUPT_CONTAINER)
            ctx.gap(f"{name}: corrupt {kind} stream ({exc})")
            return
        with stream:
            self._scan_member(
                stream,
                inner,
                f"{name}/{inner}",
                compressed_size=compressed_size,
                declared_size=None,
                depth=depth,
                ctx=ctx,
            )

    def _inspect_vba_container(self, data: bytes, display: str, *, ctx: _ArchiveContext, required: bool) -> None:
        try:
            project = extract_vba_modules(data)
        except (CfbError, OvbaError, struct.error, IndexError) as exc:
            if required or data.startswith(CFB_SIGNATURE):
                _append_unique(ctx.flags, FLAG_MACRO_UNPARSED)
                ctx.gap(f"{display}: VBA project could not be parsed ({type(exc).__name__}: {exc}); macros not inspected")
            return
        if not project["vba_present"]:
            if required:
                _append_unique(ctx.flags, FLAG_MACRO_UNPARSED)
                ctx.gap(f"{display}: vbaProject.bin contains no VBA storage")
            return
        for err in project["errors"]:
            _append_unique(ctx.flags, FLAG_MACRO_UNPARSED)
            ctx.gap(f"{display}: {err}")
        _append_unique(ctx.flags, FLAG_MACRO_PRESENT)
        for module in project["modules"]:
            source: str = module["source"]
            report = inspect_vba_source(source)
            ctx.macros.append(
                {
                    "container": display,
                    "module": module["name"],
                    "source_bytes": len(source),
                    "auto_exec": report["auto_exec"],
                    "suspicious_calls": report["suspicious_calls"],
                    "evidence": report["evidence"],
                }
            )
            if report["auto_exec"] and report["strong_calls"]:
                _append_unique(ctx.flags, FLAG_MACRO_AUTOEXEC_SUSPICIOUS)
            elif report["auto_exec"]:
                _append_unique(ctx.flags, FLAG_MACRO_AUTOEXEC)
            for match in self.scan_content_detailed(source.encode("utf-8", errors="replace"), filename=str(module["name"])):
                enriched = dict(match)
                enriched["archive_member"] = display
                enriched["vba_module"] = module["name"]
                ctx.matches.append(enriched)
                _append_unique(ctx.flags, f"yara:{match['rule']}")

    # ---------------------------------------------------------------- compatibility API

    def scan_file_detailed(
        self,
        file_path: Path,
        sha256: str = "",
        max_bytes: int | None = None,
        md5: str = "",
        limits: ScanLimits | None = None,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Inspect a whole file (streamed; no head/tail sampling) and return (flags, matches).

        Kept for API compatibility. ``max_bytes`` overrides the per-file content cap.
        """
        limits = limits or ScanLimits()
        if max_bytes is not None:
            limits = replace(limits, max_file_bytes=max_bytes)
        try:
            size = file_path.stat().st_size
            analysis = self.analyze_file(file_path, size_hint=size, limits=limits)
        except OSError:
            return [FLAG_UNREADABLE_FILE], []
        flags = list(analysis.flags)
        if sha256 or md5:
            for f in self._hash_ioc(sha256, md5)[0]:
                _append_unique(flags, f)
        return flags, analysis.yara_matches

    def scan_file(
        self,
        file_path: Path,
        sha256: str = "",
        max_bytes: int | None = None,
        md5: str = "",
    ) -> list[str]:
        """Inspect a file by hash, YARA-X signatures and bounded container scans; return flags."""
        flags, _ = self.scan_file_detailed(file_path, sha256, max_bytes=max_bytes, md5=md5)
        return flags

    def _scan_zip_members(
        self,
        file_path: Path,
        max_members: int = 64,
        max_total_bytes: int = 8 * 1024 * 1024,
        max_ratio: float = 100.0,
        max_depth: int = 2,
        yara_matches_out: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """Bounded ZIP inspection with explicit limits (compatibility helper used by tests)."""
        limits = replace(
            ScanLimits(),
            archive_max_members=max_members,
            archive_max_total_bytes=max_total_bytes,
            archive_max_member_bytes=max_total_bytes,
            archive_max_ratio=max_ratio,
            archive_max_depth=max_depth,
        )
        flags: list[str] = []
        matches: list[dict[str, Any]] = []
        ctx = _ArchiveContext(
            limits=limits, cancel=None, deadline=None, flags=flags, matches=matches, ioc_matches=[], gaps=[], notes=[],
            budget=max_total_bytes,
        )
        try:
            with open(file_path, "rb") as handle:
                self._inspect_zip(handle, file_path.name, depth=0, ctx=ctx)
        except OSError:
            _append_unique(flags, FLAG_UNREADABLE_FILE)
        if yara_matches_out is not None:
            yara_matches_out.extend(matches)
        return flags
