"""Malware signatures, VirusTotal YARA-X compilation/scanning, and known hash matching.

Compiles real ``.yar`` YARA signature files bundled in ``rules/`` alongside
built-in filename masquerading rules using VirusTotal ``yara_x`` (zero
``eval()``), caches compiled rule sets across scans, and provides bounded
ZIP archive inspection resistant to ZIP bombs and ZipSlip traversal.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import re
import tarfile
import threading
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import IO, Any

import yara_x

from usb_analyzer.storage_scanner.analyzer import (
    FLAG_ARCHIVE_LIMIT,
    FLAG_ENCRYPTED_ARCHIVE,
    FLAG_KEYWORD_INDICATOR,
    FLAG_UNSUPPORTED_ARCHIVE,
    FLAG_ZIP_BOMB,
    FLAG_ZIP_SLIP,
    header_is_pe,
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
_OOXML_MACRO_EXTENSIONS = frozenset({".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp", ".jar", ".apk"})
_TAR_EXTENSIONS = frozenset({".tar", ".tgz", ".tbz2", ".txz"})
_UNSUPPORTED_ARCHIVE_EXTENSIONS = frozenset({".rar", ".7z", ".iso", ".img", ".cab"})
_KEYWORD_HINT_RE = re.compile(rb"(?i)\b(trojan|ransomware|eicar|keylogger|backdoor|dropper)\b", re.IGNORECASE)

_BUILTIN_YARA_SOURCE = r"""
rule Double_Extension_Masquerade
{
    meta:
        description = "File using double extension trick to disguise executable payload"
        severity = "critical"
        tactic = "T1036.007 - Double File Extension"
    condition:
        filename matches /\.(pdf|docx?|xlsx?|pptx?|txt|jpg|png)\.(exe|scr|bat|cmd|vbs|ps1|hta|pif)$/i
}

rule RTLO_Character_Spoof
{
    meta:
        description = "Right-to-Left Override (U+202E) unicode spoofing detected in filename"
        severity = "critical"
        tactic = "T1036.002 - Right-to-Left Override"
    condition:
        filename matches /\x{202e}/
}

rule Disguised_PE_Executable
{
    meta:
        description = "Windows PE (MZ) executable disguised under a non-executable extension"
        severity = "critical"
        tactic = "T1036.008 - Masquerading (Masquerade File Type)"
    condition:
        filesize >= 64 and
        uint16(0) == 0x5A4D and
        (uint16(2) == 0 or uint32(0x3C) < filesize - 4 and uint32(uint32(0x3C)) == 0x00004550) and
        filename matches /\.[A-Za-z0-9]+$/ and
        not (filename matches /\.(exe|dll|sys|scr|com|efi|drv|ocx)$/i)
}
"""


@dataclass
class YaraRule:
    """YARA-compatible signature rule definition and metadata descriptor."""

    name: str
    description: str
    severity: str = "critical"
    tactic: str = "USB Malware Detection"
    source: str = "builtin"
    patterns: list[bytes] = field(default_factory=list)
    regexes: list[re.Pattern[bytes]] = field(default_factory=list)
    condition: str = "any"  # "any" or "all"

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
    base_rules: tuple[YaraRule, ...]
    base_hashes: dict[str, str]


_BUNDLE_CACHE_LOCK = threading.Lock()
_BUNDLE_CACHE: dict[tuple[str, tuple[tuple[str, int, int], ...]], _CompiledRuleBundle] = {}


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
    # file-level fact instead of matching "MZ" anywhere in the buffer, which would otherwise
    # fire on any embedded or quoted MZ string.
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

    compiled_rules = compiler.build()
    base_rules: list[YaraRule] = []
    for compiled_rule in compiled_rules:
        meta = dict(compiled_rule.metadata)
        base_rules.append(
            YaraRule(
                name=compiled_rule.identifier,
                description=str(meta.get("description", compiled_rule.identifier.replace("_", " "))),
                severity=str(meta.get("severity", "critical")),
                tactic=str(meta.get("tactic", "USB Malware Detection")),
                source=compiled_rule.namespace or "builtin",
            )
        )

    bundle = _CompiledRuleBundle(
        compiled_rules=compiled_rules,
        rule_set_version=version_hasher.hexdigest(),
        base_rules=tuple(base_rules),
        base_hashes=known_hashes,
    )

    with _BUNDLE_CACHE_LOCK:
        _BUNDLE_CACHE[cache_key] = bundle
    return bundle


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


class SignatureEngine:
    """Matches files against known malware SHA-256/MD5 digests and YARA-X signature rules."""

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
        self.rules: list[YaraRule] = [*bundle.base_rules, *self._custom_rules]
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

    def get_rule_inventory(self) -> list[dict[str, str]]:
        """Return structured metadata for every loaded YARA signature rule."""
        return [
            {
                "name": rule.name,
                "description": rule.description,
                "severity": rule.severity,
                "tactic": rule.tactic,
                "source": rule.source,
            }
            for rule in self.rules
        ]

    def detect_keyword_indicator(self, content: bytes, filename: str = "") -> bool:
        """Return True if filename or text carries suspicious malware terminology (non-destructive)."""
        target = content[:65536]
        if _KEYWORD_HINT_RE.search(target):
            return True
        return bool(filename and _KEYWORD_HINT_RE.search(filename.encode("utf-8", errors="ignore")))

    def scan_content_detailed(
        self,
        content: bytes,
        filename: str = "",
        window_offset: int = 0,
        file_is_pe: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Scan bytes with YARA-X and custom rules, returning rich match evidence dicts.

        ``window_offset`` is the absolute file offset of ``content`` when the caller is
        streaming a large file in sliding windows; it is exposed to rules as the
        ``scan_window_offset`` global so header-anchored rules only fire on the first
        window. Callers scanning a whole buffer leave it at 0.

        ``file_is_pe`` states whether the *file* starts with a valid MZ/PE header. A
        sliding-window caller must pass the file-level value, because a mid-file window
        does not contain the header. When ``None`` it is derived from ``content``, which
        is correct for callers that pass a whole buffer starting at offset 0.
        """
        matches: list[dict[str, Any]] = []
        seen_rules: set[str] = set()

        if file_is_pe is None:
            file_is_pe = header_is_pe(content[:4096]) if window_offset == 0 else False

        scanner = yara_x.Scanner(self._compiled_rules)
        scanner.set_global("filename", filename)
        scanner.set_global("scan_window_offset", int(window_offset))
        scanner.set_global("file_is_pe", bool(file_is_pe))
        scan_results = scanner.scan(content)

        for rule in scan_results.matching_rules:
            meta = dict(rule.metadata)
            matched_patterns = [
                {
                    "identifier": pattern.identifier,
                    "count": len(pattern.matches),
                    "offsets": [m.offset for m in list(pattern.matches)[:10]],
                    "lengths": [m.length for m in list(pattern.matches)[:10]],
                }
                for pattern in rule.patterns
                if pattern.matches
            ]
            seen_rules.add(rule.identifier)
            matches.append(
                {
                    "rule": rule.identifier,
                    "tactic": str(meta.get("tactic", "USB Malware Detection")),
                    "severity": str(meta.get("severity", "critical")),
                    "description": str(meta.get("description", rule.identifier.replace("_", " "))),
                    "source": rule.namespace or "builtin",
                    "matched_patterns": matched_patterns,
                }
            )

        for custom in self._custom_rules:
            if custom.name in seen_rules:
                continue
            if custom.match(content, filename):
                seen_rules.add(custom.name)
                matches.append(
                    {
                        "rule": custom.name,
                        "tactic": custom.tactic,
                        "severity": custom.severity,
                        "description": custom.description,
                        "source": custom.source,
                        "matched_patterns": [],
                    }
                )

        return matches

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
            for m in self.scan_content_detailed(
                content,
                filename=filename,
                window_offset=window_offset,
                file_is_pe=file_is_pe,
            )
        ]

    def _scan_zip_stream(
        self,
        source: Path | IO[bytes],
        *,
        max_members: int,
        max_total_bytes: int,
        max_ratio: float,
        max_depth: int,
        depth: int,
        budget: list[int],
        flags: list[str],
        yara_matches_out: list[dict[str, Any]] | None,
    ) -> None:
        try:
            with zipfile.ZipFile(source, "r") as zf:
                infolist = zf.infolist()
                if len(infolist) > max_members:
                    _append_unique(flags, FLAG_ARCHIVE_LIMIT)

                for info in infolist[:max_members]:
                    if info.is_dir():
                        continue
                    if _is_unsafe_zip_member_path(info.filename):
                        _append_unique(flags, FLAG_ZIP_SLIP)
                    if info.flag_bits & 0x1:
                        _append_unique(flags, FLAG_ENCRYPTED_ARCHIVE)
                        inner_name = Path(info.filename.replace("\\", "/")).name
                        for match_info in self.scan_content_detailed(b"", filename=inner_name):
                            rule_name = str(match_info["rule"])
                            _append_unique(flags, f"yara:{rule_name}")
                            if yara_matches_out is not None:
                                enriched = dict(match_info)
                                enriched["archive_member"] = info.filename
                                yara_matches_out.append(enriched)
                        continue

                    member_buf = bytearray()
                    member_read = 0
                    compress_size = max(int(info.compress_size), 1)
                    try:
                        with zf.open(info, "r") as member_fp:
                            while True:
                                to_read = min(65536, max(budget[0], 0) + 1)
                                chunk = member_fp.read(to_read)
                                if not chunk:
                                    break
                                member_read += len(chunk)
                                budget[0] -= len(chunk)

                                if member_read >= 65536 and (member_read / compress_size) > max_ratio:
                                    _append_unique(flags, FLAG_ZIP_BOMB)
                                    _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                                    return

                                if (
                                    (info.file_size > 0 and member_read > max(info.file_size * 2, 65536))
                                    or (info.file_size == 0 and member_read > 65536)
                                ):
                                    _append_unique(flags, FLAG_ZIP_BOMB)
                                    return

                                if budget[0] < 0 or member_read > max_total_bytes:
                                    _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                                    if member_read >= 65536 and (member_read / compress_size) > 10.0:
                                        _append_unique(flags, FLAG_ZIP_BOMB)
                                    return

                                member_buf.extend(chunk)
                    except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, OSError) as exc:
                        msg = str(exc).lower()
                        if "encrypted" in msg or "password" in msg:
                            _append_unique(flags, FLAG_ENCRYPTED_ARCHIVE)
                        else:
                            _append_unique(flags, FLAG_UNSUPPORTED_ARCHIVE)
                        continue

                    member_bytes = bytes(member_buf)
                    member_sha = hashlib.sha256(member_bytes).hexdigest()
                    member_md5 = hashlib.md5(member_bytes, usedforsecurity=False).hexdigest()
                    threat = self.check_hash(member_sha, member_md5)
                    if threat:
                        _append_unique(flags, f"malware_hash:{threat}")
                        if "eicar" in threat.lower():
                            _append_unique(flags, "eicar_test_file")

                    inner_name = Path(info.filename.replace("\\", "/")).name
                    for match_info in self.scan_content_detailed(member_bytes, filename=inner_name):
                        rule_name = str(match_info["rule"])
                        _append_unique(flags, f"yara:{rule_name}")
                        if rule_name == "EICAR_Test_File":
                            _append_unique(flags, "eicar_test_file")
                        if yara_matches_out is not None:
                            enriched = dict(match_info)
                            enriched["archive_member"] = info.filename
                            yara_matches_out.append(enriched)

                    if member_bytes.startswith(b"PK\x03\x04") or inner_name.lower().endswith(".zip"):
                        if depth + 1 >= max_depth:
                            _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                        else:
                            self._scan_zip_stream(
                                io.BytesIO(member_bytes),
                                max_members=max_members,
                                max_total_bytes=max_total_bytes,
                                max_ratio=max_ratio,
                                max_depth=max_depth,
                                depth=depth + 1,
                                budget=budget,
                                flags=flags,
                                yara_matches_out=yara_matches_out,
                            )
        except (zipfile.BadZipFile, zlib.error, OSError, EOFError):
            _append_unique(flags, FLAG_UNSUPPORTED_ARCHIVE)

    def _scan_zip_members(
        self,
        file_path: Path,
        max_members: int = 64,
        max_total_bytes: int = 8 * 1024 * 1024,
        max_ratio: float = 100.0,
        max_depth: int = 2,
        yara_matches_out: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """Safely inspect ZIP entries using streaming bounded reads and bomb/traversal defenses."""
        flags: list[str] = []
        self._scan_zip_stream(
            file_path,
            max_members=max_members,
            max_total_bytes=max_total_bytes,
            max_ratio=max_ratio,
            max_depth=max_depth,
            depth=0,
            budget=[max_total_bytes],
            flags=flags,
            yara_matches_out=yara_matches_out,
        )
        return flags

    def _scan_tar_stream(
        self,
        file_path: Path,
        *,
        max_members: int = 64,
        max_total_bytes: int = 8 * 1024 * 1024,
        flags: list[str],
        yara_matches_out: list[dict[str, Any]] | None,
    ) -> None:
        """Safely inspect bounded .tar / .tgz / .tar.gz / .tbz2 / .txz members."""
        try:
            with tarfile.open(file_path, "r:*") as tf:
                members = tf.getmembers()
                if len(members) > max_members:
                    _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                remaining = max_total_bytes
                for member in members[:max_members]:
                    if _is_unsafe_zip_member_path(member.name):
                        _append_unique(flags, FLAG_ZIP_SLIP)
                    if not member.isfile():
                        continue
                    inner_name = Path(member.name.replace("\\", "/")).name
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    with extracted:
                        data = extracted.read(min(remaining + 1, 2 * 1024 * 1024))
                    if len(data) > remaining:
                        _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                        data = data[:remaining]
                    remaining -= len(data)
                    m_sha = hashlib.sha256(data).hexdigest()
                    m_md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()
                    threat = self.check_hash(m_sha, m_md5)
                    if threat:
                        _append_unique(flags, f"malware_hash:{threat}")
                        if "eicar" in threat.lower():
                            _append_unique(flags, "eicar_test_file")
                    for match_info in self.scan_content_detailed(data, filename=inner_name):
                        rule_name = str(match_info["rule"])
                        _append_unique(flags, f"yara:{rule_name}")
                        if rule_name == "EICAR_Test_File":
                            _append_unique(flags, "eicar_test_file")
                        if yara_matches_out is not None:
                            enriched = dict(match_info)
                            enriched["archive_member"] = member.name
                            yara_matches_out.append(enriched)
                    if remaining <= 0:
                        _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                        break
        except (tarfile.TarError, OSError, EOFError, zlib.error):
            _append_unique(flags, FLAG_UNSUPPORTED_ARCHIVE)

    def _scan_gzip_member(
        self,
        file_path: Path,
        *,
        max_bytes: int = 4 * 1024 * 1024,
        flags: list[str],
        yara_matches_out: list[dict[str, Any]] | None,
    ) -> None:
        """Bounded gunzip inspection for standalone .gz payloads (with ratio bomb check)."""
        try:
            comp_size = max(file_path.stat().st_size, 1)
            with gzip.open(file_path, "rb") as gz:
                data = gz.read(max_bytes + 1)
            if len(data) > max_bytes or (len(data) >= 65536 and len(data) / comp_size > 100.0):
                _append_unique(flags, FLAG_ARCHIVE_LIMIT)
                if len(data) / comp_size > 100.0:
                    _append_unique(flags, FLAG_ZIP_BOMB)
                data = data[:max_bytes]
            inner_name = file_path.stem
            for match_info in self.scan_content_detailed(data, filename=inner_name):
                rule_name = str(match_info["rule"])
                _append_unique(flags, f"yara:{rule_name}")
                if rule_name == "EICAR_Test_File":
                    _append_unique(flags, "eicar_test_file")
                if yara_matches_out is not None:
                    enriched = dict(match_info)
                    enriched["archive_member"] = inner_name
                    yara_matches_out.append(enriched)
        except (OSError, EOFError, zlib.error):
            _append_unique(flags, FLAG_UNSUPPORTED_ARCHIVE)

    def scan_file_detailed(
        self,
        file_path: Path,
        sha256: str,
        max_bytes: int = 5 * 1024 * 1024,
        md5: str = "",
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Inspect a file by hash (SHA-256/MD5), YARA-X signatures, and bounded container scans."""
        flags: list[str] = []
        yara_matches: list[dict[str, Any]] = []

        threat_name = self.check_hash(sha256, md5=md5)
        if threat_name:
            _append_unique(flags, f"malware_hash:{threat_name}")
            if "eicar" in threat_name.lower():
                _append_unique(flags, "eicar_test_file")

        try:
            file_size = file_path.stat().st_size
            with open(file_path, "rb") as f:
                content = f.read(max_bytes)
                tail_content = b""
                if file_size > max_bytes:
                    # Also scan trailing 1 MiB window so payloads appended past 5 MiB cannot evade YARA
                    tail_offset = max(max_bytes, file_size - 1024 * 1024)
                    f.seek(tail_offset)
                    tail_content = f.read(1024 * 1024)

            for chunk_idx, sample in enumerate((content, tail_content)):
                if chunk_idx == 1 and not sample:
                    continue
                detailed_matches = self.scan_content_detailed(sample, filename=file_path.name)
                for match_info in detailed_matches:
                    rule_name = str(match_info["rule"])
                    _append_unique(flags, f"yara:{rule_name}")
                    if rule_name == "EICAR_Test_File":
                        _append_unique(flags, "eicar_test_file")
                    yara_matches.append(match_info)

            ext_lower = file_path.suffix.lower()
            name_lower = file_path.name.lower()
            if (ext_lower == ".zip" or ext_lower in _OOXML_MACRO_EXTENSIONS) and content.startswith(b"PK\x03\x04"):
                for zf_flag in self._scan_zip_members(file_path, yara_matches_out=yara_matches):
                    _append_unique(flags, zf_flag)
            elif name_lower.endswith(".tar.gz") or ext_lower in _TAR_EXTENSIONS:
                self._scan_tar_stream(file_path, flags=flags, yara_matches_out=yara_matches)
            elif ext_lower == ".gz":
                self._scan_gzip_member(file_path, flags=flags, yara_matches_out=yara_matches)
            elif ext_lower in _UNSUPPORTED_ARCHIVE_EXTENSIONS or content.startswith((b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c")):
                _append_unique(flags, FLAG_UNSUPPORTED_ARCHIVE)

            if not any(
                fl.startswith(("yara:", "malware_hash:")) or fl == "eicar_test_file"
                for fl in flags
            ) and self.detect_keyword_indicator(content, filename=file_path.name):
                _append_unique(flags, FLAG_KEYWORD_INDICATOR)
        except OSError:
            pass

        return flags, yara_matches

    def scan_file(
        self,
        file_path: Path,
        sha256: str,
        max_bytes: int = 5 * 1024 * 1024,
        md5: str = "",
    ) -> list[str]:
        """Inspect a file by hash (SHA-256/MD5), YARA-X signatures, and safe ZIP member scan."""
        flags, _ = self.scan_file_detailed(file_path, sha256, max_bytes=max_bytes, md5=md5)
        return flags
