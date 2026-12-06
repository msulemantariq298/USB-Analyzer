"""Reversible, integrity-checked, crash-safe Quarantine Vault for operator-approved containment.

Files are never deleted automatically during scanning. Quarantine is an explicit
operator action under a non-audit policy mode. Every record follows the
:class:`~usb_analyzer.core.contracts.QuarantineState` state machine and every state
change is committed (with an ``audit_log`` row) *before* the next irreversible
filesystem step:

Quarantine (``quarantine_file``)
    1. Validate the source: inside a currently mounted, verified USB volume **or**
       matching a recorded ``file_analyses`` row (same device/scan, same path) whose
       SHA-256 is re-verified at copy time (contract C5). Symlinks, reparse points,
       traversal, the vault, application data and system directories are refused.
    2. Commit a ``pending`` row.
    3. Copy to ``<id>.quar.partial`` (``O_EXCL`` + fsync), verify SHA-256 and size,
       atomically rename to ``<id>.quar``, re-verify.
    4. Commit ``quarantined``.
    5. Only then remove the original (after re-checking it is unchanged). A removal
       failure keeps the verified vault copy and is reported as ``source_removed=False``.
    Any failure before step 4 marks the row ``failed``, removes the partial vault copy
    and never touches the source.

Restore (``restore_file``)
    1. Verify the vault copy SHA-256. Resolve the target: the original path only if it
       lies inside a currently mounted verified volume, otherwise an operator-supplied
       ``target_dir`` validated per C5. An existing target is never overwritten.
    2. Commit ``restoring`` (with ``restore_target``).
    3. Write ``.<name>.<id>.qrestore`` in the destination directory, fsync, verify,
       then link/rename it to the final name without clobbering.
    4. Commit ``restored`` (retrying on SQLite busy/locked).
    5. Only then remove the vault copy (design choice: the vault copy is deleted once a
       verified restored copy is committed; a cleanup failure is reported, never fatal).
    Any failure in 3-4 removes the temp/final output, transitions back to
    ``quarantined`` and keeps the vault copy.

``reconcile()`` runs at vault construction (application startup) and after a database
restore. It resolves ``pending``/``restoring`` rows using filesystem evidence, never
deletes the only verified copy, and reports orphan vault files without deleting them.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, TypeVar
from uuid import uuid4

from pydantic import BaseModel, Field

from usb_analyzer.core.config import restrict_path_permissions
from usb_analyzer.core.contracts import QuarantineState
from usb_analyzer.core.migrations import migrate_database, sqlite_connection
from usb_analyzer.policy.models import PolicyMode
from usb_analyzer.storage_scanner.scanner import _is_reparse_point, sha256_file

logger = logging.getLogger(__name__)
_COPY_CHUNK_SIZE = 1024 * 1024
_PARTIAL_SUFFIX = ".partial"
_RESTORE_TEMP_SUFFIX = ".qrestore"
_T = TypeVar("_T")

AUTH_MOUNTED_VOLUME = "mounted_volume"
AUTH_RECORDED_SCAN = "recorded_scan"


class QuarantineIntegrityError(ValueError):
    """Raised when a quarantined artifact fails SHA-256 integrity verification."""


class QuarantineSourceChangedError(QuarantineIntegrityError):
    """The source no longer matches the recorded scan (or changed during quarantine)."""


class QuarantineStateConflictError(ValueError):
    """The record is not in a state that allows the requested transition."""


class RestoreDestinationRequiredError(ValueError):
    """The original location is not on a currently mounted, verified USB volume."""


class RestoreTargetError(ValueError):
    """An operator-supplied restore directory failed validation."""

    def __init__(self, message: str, *, code: str = "invalid_target_dir", http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class QuarantineOperationError(RuntimeError):
    """A filesystem/database failure after which the vault was returned to a safe state."""

    def __init__(self, message: str, *, code: str = "io_error", http_status: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _is_db_busy(exc: BaseException) -> bool:
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def _os_error_to_operation_error(exc: OSError, what: str) -> QuarantineOperationError:
    if exc.errno == errno.ENOSPC:
        return QuarantineOperationError(f"{what}: not enough disk space", code="disk_full", http_status=507)
    if isinstance(exc, PermissionError) or exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
        return QuarantineOperationError(f"{what}: permission denied", code="permission_denied", http_status=403)
    if isinstance(exc, FileNotFoundError):
        return QuarantineOperationError(f"{what}: path no longer exists", code="path_missing", http_status=404)
    return QuarantineOperationError(f"{what}: I/O error ({type(exc).__name__})", code="io_error", http_status=500)


_WIN_EXTENDED_PREFIX = "\\\\?\\"
_WIN_DEVICE_PREFIX = "\\\\.\\"
_WIN_EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"


def _strip_win_namespace_prefix(text: str) -> str:
    """Drop the ``\\\\?\\`` / ``\\\\.\\`` namespace prefix so one directory has one spelling.

    ``\\\\?\\C:\\Windows`` and ``C:\\Windows`` name the same directory, but a plain prefix
    comparison treats them as different, which let a restore target slip past the
    protected-directory check.
    """
    if text[:8].upper() == _WIN_EXTENDED_UNC_PREFIX:
        return "\\\\" + text[8:]
    if text.startswith((_WIN_EXTENDED_PREFIX, _WIN_DEVICE_PREFIX)):
        return text[4:]
    return text


def _is_non_local_windows_path(text: str) -> bool:
    """True for UNC (network/admin-share), extended-length and device paths on Windows."""
    return os.name == "nt" and text.startswith("\\\\")


def _normcase(path: Path | str) -> str:
    return os.path.normcase(os.path.normpath(_strip_win_namespace_prefix(str(path))))


def _is_within(path: Path, parent: Path) -> bool:
    p, q = _normcase(path), _normcase(parent)
    if p == q:
        return True
    return p.startswith(q.rstrip("\\/") + os.sep)


def _system_protected_dirs() -> list[Path]:
    dirs: list[Path] = []
    if os.name == "nt":
        for var in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
            value = os.environ.get(var)
            if value:
                dirs.append(Path(value))
        dirs.append(Path(r"C:\Windows"))
        dirs.append(Path(r"C:\Program Files"))
        dirs.append(Path(r"C:\Program Files (x86)"))
        # Startup folders run whatever is placed in them at logon: restoring a quarantined file
        # there would turn "restore" into a persistence mechanism.
        startup = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
        for var in ("APPDATA", "ProgramData"):
            value = os.environ.get(var)
            if value:
                dirs.append(Path(value) / startup)
    else:
        dirs.extend(
            Path(p)
            for p in (
                "/etc",
                "/usr",
                "/bin",
                "/sbin",
                "/lib",
                "/lib32",
                "/lib64",
                "/boot",
                "/proc",
                "/sys",
                "/dev",
                "/var/lib",
                "/var/log",
            )
        )
    return dirs


def _system_roots() -> list[Path]:
    if os.name == "nt":
        drive = os.environ.get("SYSTEMDRIVE", "C:").rstrip("\\/")
        return [Path(f"{drive}\\")]
    return [Path("/")]


class QuarantineRecord(BaseModel):
    """Metadata and chain-of-custody record for a quarantined artifact."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    original_path: str
    original_filename: str
    volume_path: str
    device_id: str
    quarantine_path: str
    sha256: str
    size_bytes: int
    quarantined_at: str = Field(default_factory=_utc_now_iso)
    threat_classification: str = "high_suspicious"
    confidence: str = "high"
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    reason: str = ""
    # QuarantineState value: pending | quarantined | restoring | restored | deleted | failed
    status: str = QuarantineState.QUARANTINED.value
    restored_at: str | None = None
    deleted_at: str | None = None
    state_changed_at: str | None = None
    source_removed: bool | None = None  # None for records created before schema v4
    restore_target: str | None = None
    last_error: str | None = None
    scan_id: str | None = None
    file_analysis_id: str | None = None
    authorization: str | None = None  # "mounted_volume" | "recorded_scan"


class QuarantineVault:
    """SQLite-backed reversible quarantine vault with strict path, hash and crash-safety guarantees."""

    def __init__(
        self,
        quarantine_dir: Path | str,
        database_path: Path | str,
        *,
        reconcile_on_start: bool = True,
        protected_dirs: Iterable[Path | str] = (),
    ) -> None:
        self.quarantine_dir = Path(quarantine_dir)
        self.database_path = Path(database_path)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.protected_dirs = [Path(p) for p in protected_dirs]
        self.db_retry_attempts = 4
        self.db_retry_delay = 0.05
        self._restrict_directory_permissions(self.quarantine_dir)
        self._initialize()
        self.last_reconcile_report: dict[str, Any] | None = None
        if reconcile_on_start:
            try:
                self.last_reconcile_report = self.reconcile(actor="system")
            except (OSError, sqlite3.Error, ValueError) as exc:
                logger.error("Quarantine reconciliation at startup failed: %s", exc)

    # ------------------------------------------------------------------ infrastructure
    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection via unified migrations/WAL context manager."""
        with sqlite_connection(self.database_path) as conn:
            yield conn

    def _initialize(self) -> None:
        with sqlite_connection(self.database_path) as conn:
            migrate_database(conn)

    def _with_db_retry(self, operation: Callable[[], _T]) -> _T:
        """Run a DB operation, retrying with exponential backoff on SQLite busy/locked."""
        attempts = max(1, self.db_retry_attempts)
        for attempt in range(attempts):
            try:
                return operation()
            except sqlite3.OperationalError as exc:
                if not _is_db_busy(exc) or attempt == attempts - 1:
                    raise
                time.sleep(self.db_retry_delay * (2**attempt))
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _normalize_policy_mode(policy_mode: PolicyMode | str) -> str:
        if isinstance(policy_mode, PolicyMode):
            return policy_mode.value
        mode = str(policy_mode).strip().lower()
        if mode not in {"enforce", "balanced", "audit_only"}:
            raise ValueError(f"Unsupported policy mode: {policy_mode!r}")
        return mode

    @staticmethod
    def _resolve_allowed_roots(allowed_roots: Iterable[Path | str]) -> list[Path]:
        """Resolve existing, non-reparse directory roots (may legitimately be empty)."""
        resolved: list[Path] = []
        for raw in allowed_roots:
            root = Path(raw)
            if not root.exists():
                continue
            if _is_reparse_point(root):
                raise ValueError(f"Allowed root must not be a symlink or reparse point: {root}")
            if not root.is_dir():
                continue
            resolved.append(root.resolve(strict=True))
        return resolved

    @staticmethod
    def _assert_no_intermediate_reparse(path: Path, stop_root: Path) -> None:
        cur = path
        while True:
            if (cur.exists() or cur.is_symlink()) and _is_reparse_point(cur):
                raise ValueError(f"Refusing path containing symlink or reparse point: {cur}")
            if cur.exists() and cur.resolve(strict=True) == stop_root:
                break
            parent = cur.parent
            if parent == cur:
                break
            cur = parent

    def _protected_locations(self, extra: Iterable[Path | str] = ()) -> list[Path]:
        locations = [self.quarantine_dir, self.database_path, *self.protected_dirs, *(Path(p) for p in extra)]
        resolved: list[Path] = []
        for loc in [*locations, *_system_protected_dirs()]:
            try:
                resolved.append(loc.resolve(strict=False))
            except OSError:
                resolved.append(loc)
        return resolved

    def _is_protected(self, path: Path, extra: Iterable[Path | str] = ()) -> bool:
        if any(_normcase(path) == _normcase(root) for root in _system_roots()):
            return True
        return any(_is_within(path, loc) for loc in self._protected_locations(extra))

    @staticmethod
    def _apply_acls(path: Path, *, is_dir: bool) -> None:
        restrict_path_permissions(path, is_dir=is_dir)

    @classmethod
    def _restrict_directory_permissions(cls, path: Path) -> None:
        try:
            cls._apply_acls(path, is_dir=True)
        except (OSError, PermissionError) as exc:
            logger.warning("Could not harden quarantine directory ACLs on %s: %s", path, exc)

    @classmethod
    def _restrict_permissions(cls, path: Path) -> None:
        cls._apply_acls(path, is_dir=False)

    @staticmethod
    def _copy_exclusive_and_hash(src: Path, dest: Path) -> tuple[str, int]:
        """Copy ``src`` to a brand-new ``dest`` using O_EXCL + fsync, returning (sha256, size_bytes)."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(dest, flags, 0o600)
        digest = hashlib.sha256()
        total = 0
        try:
            with open(src, "rb") as reader:
                while chunk := reader.read(_COPY_CHUNK_SIZE):
                    digest.update(chunk)
                    total += len(chunk)
                    view = memoryview(chunk)
                    written = 0
                    while written < len(view):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise OSError("Short write while writing quarantine file")
                        written += n
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            dest.unlink(missing_ok=True)
            raise
        else:
            os.close(fd)
        return digest.hexdigest(), total

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        if os.name == "nt":
            return
        with suppress(OSError):
            fd = os.open(path, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    @staticmethod
    def _unlink_file(path: Path) -> None:
        try:
            path.unlink()
        except PermissionError:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            path.unlink()

    @staticmethod
    def _link_no_clobber(tmp: Path, target: Path) -> None:
        """Atomically give ``tmp`` the name ``target`` without ever overwriting an existing file."""
        if os.name == "nt":
            os.rename(tmp, target)  # MoveFileEx without REPLACE_EXISTING: FileExistsError if present
            return
        try:
            os.link(tmp, target)
        except FileExistsError:
            raise
        except OSError:
            # Filesystems without hard links (FAT/exFAT USB media): check-then-rename.
            if target.exists() or target.is_symlink():
                raise FileExistsError(errno.EEXIST, "Refusing to overwrite existing target file", str(target)) from None
            os.rename(tmp, target)
            return
        tmp.unlink(missing_ok=True)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> QuarantineRecord:
        keys = set(row.keys())

        def opt(name: str) -> Any:
            return row[name] if name in keys else None

        source_removed = opt("source_removed")
        return QuarantineRecord(
            id=row["id"],
            original_path=row["original_path"],
            original_filename=row["original_filename"],
            volume_path=row["volume_path"] or "",
            device_id=row["device_id"],
            quarantine_path=row["quarantine_path"],
            sha256=row["sha256"],
            size_bytes=int(row["size_bytes"]),
            quarantined_at=row["quarantined_at"],
            threat_classification=row["threat_classification"] or "",
            confidence=row["confidence"] or "",
            evidence=json.loads(row["evidence_json"] or "[]"),
            reason=row["reason"] or "",
            status=row["status"],
            restored_at=row["restored_at"],
            deleted_at=row["deleted_at"],
            state_changed_at=opt("state_changed_at"),
            source_removed=None if source_removed is None else bool(source_removed),
            restore_target=opt("restore_target"),
            last_error=opt("last_error"),
            scan_id=opt("scan_id"),
            file_analysis_id=opt("file_analysis_id"),
            authorization=opt("authorization"),
        )

    @staticmethod
    def _insert_audit_log(
        conn: sqlite3.Connection,
        *,
        actor: str,
        action: str,
        target_id: str,
        status: str,
        details: dict[str, Any],
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_log (id, time, actor, action, target_type, target_id, status, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid4()),
                _utc_now_iso(),
                actor,
                action,
                "quarantine_record",
                target_id,
                status,
                json.dumps(details, sort_keys=True, default=str),
            ),
        )

    _UPDATABLE_FIELDS = frozenset(
        {
            "status",
            "state_changed_at",
            "restored_at",
            "deleted_at",
            "source_removed",
            "restore_target",
            "last_error",
        }
    )

    def _transition(
        self,
        record_id: str,
        *,
        from_states: Iterable[QuarantineState | str],
        to_state: QuarantineState | str | None,
        actor: str,
        action: str,
        audit_status: str = "success",
        details: dict[str, Any] | None = None,
        fields: dict[str, Any] | None = None,
    ) -> None:
        """Atomically apply a guarded state change (or field update) plus its audit row."""
        updates = dict(fields or {})
        if to_state is not None:
            updates["status"] = str(to_state)
            updates["state_changed_at"] = _utc_now_iso()
        unknown = set(updates) - self._UPDATABLE_FIELDS
        if unknown:
            raise ValueError(f"Unsupported quarantine record fields: {sorted(unknown)}")
        allowed = [str(s) for s in from_states]
        assignments = ", ".join(f"{name} = ?" for name in updates)
        placeholders = ", ".join("?" for _ in allowed)
        audit_details = {"to": str(to_state) if to_state is not None else None, "from": allowed, **(details or {})}

        def _op() -> None:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    # Column names were validated against _UPDATABLE_FIELDS above (unknown names raise);
                    # the status list is a run of "?" placeholders; every value is bound, never interpolated.
                    f"UPDATE quarantine_records SET {assignments} WHERE id = ? AND status IN ({placeholders})",  # noqa: S608  # nosec B608
                    (*updates.values(), record_id, *allowed),
                )
                if cursor.rowcount != 1:
                    raise QuarantineStateConflictError(
                        f"Quarantine record {record_id} is not in an expected state ({', '.join(allowed)})"
                    )
                self._insert_audit_log(
                    conn,
                    actor=actor,
                    action=action,
                    target_id=record_id,
                    status=audit_status,
                    details=audit_details,
                )

        self._with_db_retry(_op)

    def _insert_pending(self, record: QuarantineRecord, *, actor: str) -> None:
        def _op() -> None:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO quarantine_records (
                        id, original_path, original_filename, volume_path, device_id,
                        quarantine_path, sha256, size_bytes, quarantined_at,
                        threat_classification, confidence, evidence_json, reason,
                        status, restored_at, deleted_at, state_changed_at, source_removed,
                        restore_target, last_error, scan_id, file_analysis_id, authorization
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.original_path,
                        record.original_filename,
                        record.volume_path,
                        record.device_id,
                        record.quarantine_path,
                        record.sha256,
                        record.size_bytes,
                        record.quarantined_at,
                        record.threat_classification,
                        record.confidence,
                        json.dumps(record.evidence),
                        record.reason,
                        QuarantineState.PENDING.value,
                        None,
                        None,
                        record.quarantined_at,
                        0,
                        None,
                        None,
                        record.scan_id,
                        record.file_analysis_id,
                        record.authorization,
                    ),
                )
                self._insert_audit_log(
                    conn,
                    actor=actor,
                    action="quarantine.pending",
                    target_id=record.id,
                    status="success",
                    details={
                        "original_path": record.original_path,
                        "device_id": record.device_id,
                        "sha256": record.sha256,
                        "authorization": record.authorization,
                        "scan_id": record.scan_id,
                    },
                )

        self._with_db_retry(_op)

    # ------------------------------------------------------------------ source authorization
    def _find_recorded_analysis(
        self,
        resolved_src: Path,
        device_id: str,
        *,
        scan_id: str | None,
        file_analysis_id: str | None,
    ) -> dict[str, Any] | None:
        """Return the recorded scan row that authorizes ``resolved_src`` for ``device_id`` (C5)."""
        parts = resolved_src.parts
        suffixes = {"/".join(parts[i:]).lower() for i in range(1, len(parts))}
        suffixes.add(str(resolved_src).replace("\\", "/").lower())  # absolute paths stored verbatim
        if not suffixes:
            return None
        suffix_params = sorted(suffixes)
        in_clause = ", ".join("?" for _ in suffix_params)
        # Only a run of "?" placeholders is interpolated into this statement; every value is bound.
        query = f"""
            SELECT fa.id AS analysis_id, fa.scan_id AS scan_id, fa.path AS path, fa.sha256 AS sha256,
                   fs.volume_path AS volume_path
            FROM file_analyses AS fa
            JOIN file_scans AS fs ON fs.scan_id = fa.scan_id
            WHERE (LOWER(fs.device_id) = LOWER(?) OR LOWER(fa.device_id) = LOWER(?))
              AND fa.sha256 IS NOT NULL AND fa.sha256 != ''
              AND (? IS NULL OR fa.scan_id = ?)
              AND (? IS NULL OR fa.id = ?)
              AND LOWER(REPLACE(fa.path, '\\', '/')) IN ({in_clause})
            ORDER BY fa.scanned_at DESC, fa.rowid DESC
        """  # noqa: S608  # nosec B608
        with self._connect() as conn:
            rows = conn.execute(
                query,
                (device_id, device_id, scan_id, scan_id, file_analysis_id, file_analysis_id, *suffix_params),
            ).fetchall()

        for row in rows:
            raw_rel = str(row["path"]).replace("\\", "/")
            rel = PurePosixPath(raw_rel)
            if ".." in rel.parts:
                continue
            volume_raw = str(row["volume_path"] or "")
            if not volume_raw:
                continue
            volume = Path(volume_raw)
            candidate = Path(raw_rel) if Path(raw_rel).is_absolute() else volume.joinpath(*rel.parts)
            try:
                if not volume.exists() or _is_reparse_point(volume) or not volume.is_dir():
                    continue
                resolved_volume = volume.resolve(strict=True)
                resolved_candidate = candidate.resolve(strict=False)
            except OSError:
                continue
            if _normcase(resolved_candidate) != _normcase(resolved_src):
                continue
            if not _is_within(resolved_src, resolved_volume) or _normcase(resolved_src) == _normcase(resolved_volume):
                continue
            return {
                "file_analysis_id": str(row["analysis_id"]),
                "scan_id": str(row["scan_id"]),
                "sha256": str(row["sha256"]).lower(),
                "volume_root": resolved_volume,
            }
        return None

    # ------------------------------------------------------------------ quarantine
    def quarantine_file(
        self,
        source_path: Path | str,
        allowed_roots: Iterable[Path | str],
        device_id: str,
        reason: str,
        classification: str = "high_suspicious",
        confidence: str = "high",
        evidence: Sequence[dict[str, Any]] | None = None,
        policy_mode: PolicyMode | str = PolicyMode.ENFORCE,
        actor: str = "operator",
        *,
        scan_id: str | None = None,
        file_analysis_id: str | None = None,
        protected_dirs: Iterable[Path | str] = (),
        remove_source: bool = True,
    ) -> QuarantineRecord:
        """Safely isolate a suspicious USB file into the quarantine vault (see module docstring)."""
        mode = self._normalize_policy_mode(policy_mode)
        if mode == "audit_only":
            raise PermissionError("Quarantine operations are prohibited in audit_only policy mode")

        protected_extra = list(protected_dirs)
        resolved_roots = self._resolve_allowed_roots(allowed_roots)
        raw_input = Path(source_path)
        if ".." in raw_input.parts:
            raise ValueError(f"Path traversal sequence '..' rejected: {source_path}")
        raw_src = Path(os.path.abspath(raw_input))

        src_lstat = raw_src.lstat()  # raises FileNotFoundError if absent
        if _is_reparse_point(raw_src):
            raise ValueError(f"Symlinks and reparse points cannot be quarantined: {raw_src}")
        if not stat.S_ISREG(src_lstat.st_mode):
            raise ValueError(f"Only regular files can be quarantined: {raw_src}")

        resolved_src = raw_src.resolve(strict=True)
        resolved_vault = self.quarantine_dir.resolve(strict=True)
        if resolved_src.is_relative_to(resolved_vault):
            raise ValueError("Refusing to quarantine a file already inside the quarantine directory")
        if self._is_protected(resolved_src, protected_extra):
            raise ValueError(f"Refusing to quarantine a file in a protected location (outside allowed roots): {resolved_src}")

        matching_roots = [r for r in resolved_roots if resolved_src != r and resolved_src.is_relative_to(r)]
        expected_sha: str | None = None
        recorded: dict[str, Any] | None = None
        if matching_roots:
            matched_root = max(matching_roots, key=lambda p: len(p.parts))
            authorization = AUTH_MOUNTED_VOLUME
        else:
            recorded = self._find_recorded_analysis(
                resolved_src, device_id, scan_id=scan_id, file_analysis_id=file_analysis_id
            )
            if recorded is None:
                raise ValueError(
                    f"Source path {resolved_src} is outside allowed removable roots and does not match "
                    "a recorded scan of this device"
                )
            matched_root = recorded["volume_root"]
            expected_sha = recorded["sha256"]
            authorization = AUTH_RECORDED_SCAN

        self._assert_no_intermediate_reparse(raw_src.parent, matched_root)

        pre_sha256 = sha256_file(resolved_src)
        pre_size = int(resolved_src.stat().st_size)
        if expected_sha is not None and pre_sha256 != expected_sha:
            raise QuarantineSourceChangedError(
                "Source file no longer matches the recorded scan (SHA-256 mismatch); rescan the device first"
            )

        record_id = str(uuid4())
        dest_path = self.quarantine_dir / f"{record_id}.quar"
        partial_path = self.quarantine_dir / f"{record_id}.quar{_PARTIAL_SUFFIX}"
        record = QuarantineRecord(
            id=record_id,
            original_path=str(resolved_src),
            original_filename=resolved_src.name,
            volume_path=str(matched_root),
            device_id=device_id,
            quarantine_path=str(dest_path),
            sha256=pre_sha256,
            size_bytes=pre_size,
            threat_classification=classification,
            confidence=confidence,
            evidence=list(evidence) if evidence else [],
            reason=reason,
            status=QuarantineState.PENDING.value,
            source_removed=False,
            scan_id=recorded["scan_id"] if recorded else scan_id,
            file_analysis_id=recorded["file_analysis_id"] if recorded else file_analysis_id,
            authorization=authorization,
        )

        # Step 2: PENDING row committed before any vault write.
        self._insert_pending(record, actor=actor)

        # Step 3: vault write + verification.
        try:
            copied_sha256, copied_size = self._copy_exclusive_and_hash(resolved_src, partial_path)
            if copied_sha256 != pre_sha256 or copied_size != pre_size:
                raise QuarantineSourceChangedError("Source file changed while it was being copied to the vault")
            os.replace(partial_path, dest_path)
            self._fsync_dir(self.quarantine_dir)
            self._restrict_permissions(dest_path)
            if sha256_file(dest_path) != pre_sha256:
                raise QuarantineIntegrityError("Quarantine copy SHA-256 verification failed")
        except BaseException as exc:
            for leftover in (partial_path, dest_path):
                with suppress(OSError):
                    leftover.unlink(missing_ok=True)
            self._mark_failed(record_id, actor=actor, error=exc)
            if isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError):
                raise _os_error_to_operation_error(exc, "Could not write the quarantine vault copy") from exc
            raise

        # Step 4: commit QUARANTINED (vault copy is verified on disk).
        try:
            self._transition(
                record_id,
                from_states=[QuarantineState.PENDING],
                to_state=QuarantineState.QUARANTINED,
                actor=actor,
                action="quarantine.isolate",
                details={
                    "original_path": record.original_path,
                    "device_id": record.device_id,
                    "sha256": record.sha256,
                    "reason": record.reason,
                    "authorization": authorization,
                },
            )
        except BaseException as exc:
            # Source is untouched, so the unverifiable vault copy can be discarded safely.
            with suppress(OSError):
                dest_path.unlink(missing_ok=True)
            self._mark_failed(record_id, actor=actor, error=exc)
            if isinstance(exc, sqlite3.Error):
                raise QuarantineOperationError(
                    "Quarantine metadata could not be committed; the original file was left untouched",
                    code="database_unavailable",
                    http_status=503,
                ) from exc
            raise

        # Step 5: only now neutralize the original.
        if remove_source:
            self._remove_source_after_commit(record, actor=actor)
        refreshed = self.get_record(record_id)
        return refreshed if refreshed is not None else record

    def _mark_failed(self, record_id: str, *, actor: str, error: BaseException) -> None:
        try:
            self._transition(
                record_id,
                from_states=[QuarantineState.PENDING],
                to_state=QuarantineState.FAILED,
                actor=actor,
                action="quarantine.failed",
                audit_status="failed",
                details={"error": type(error).__name__},
                fields={"last_error": f"Quarantine failed: {type(error).__name__}"},
            )
        except (sqlite3.Error, QuarantineStateConflictError) as exc:
            logger.error("Could not mark quarantine record %s as failed (reconcile will resolve it): %s", record_id, exc)

    def _remove_source_after_commit(self, record: QuarantineRecord, *, actor: str) -> None:
        source = Path(record.original_path)
        error: str | None = None
        try:
            if _is_reparse_point(source):
                error = "original became a symlink/reparse point; not removed"
            elif sha256_file(source) != record.sha256:
                error = "original changed after it was copied to the vault; not removed"
            else:
                self._unlink_file(source)
        except FileNotFoundError:
            error = "original no longer exists"
        except OSError as exc:
            error = f"original could not be removed ({type(exc).__name__})"

        try:
            if error is None:
                self._transition(
                    record.id,
                    from_states=[QuarantineState.QUARANTINED],
                    to_state=None,
                    actor=actor,
                    action="quarantine.source_removed",
                    details={"original_path": record.original_path},
                    fields={"source_removed": 1},
                )
            else:
                logger.warning("Quarantine %s: %s", record.id, error)
                self._transition(
                    record.id,
                    from_states=[QuarantineState.QUARANTINED],
                    to_state=None,
                    actor=actor,
                    action="quarantine.source_remove_failed",
                    audit_status="failed",
                    details={"original_path": record.original_path, "error": error},
                    fields={"source_removed": 0, "last_error": error},
                )
        except (sqlite3.Error, QuarantineStateConflictError) as exc:
            logger.error("Could not record source removal outcome for %s: %s", record.id, exc)

    # ------------------------------------------------------------------ restore
    def _validate_restore_dir(self, target_dir: Path | str, protected_dirs: Iterable[Path | str]) -> Path:
        if _is_non_local_windows_path(str(target_dir)):
            # UNC, admin-share (\\localhost\C$), extended-length (\\?\) and device (\\.\) spellings can
            # name a protected local directory in a form the prefix comparison does not recognise, and a
            # network share is not a place a restored threat should be written. Require a local drive path.
            raise RestoreTargetError(
                "Restore directory must be a local drive path; UNC, network, extended-length and device "
                "paths are not allowed",
                code="target_dir_not_local",
            )
        raw = Path(target_dir)
        if ".." in raw.parts:
            raise ValueError(f"Unsafe alternate restore directory: {target_dir}")
        if not raw.is_absolute():
            raise RestoreTargetError("Restore directory must be an absolute path", code="target_dir_not_absolute")
        if not raw.exists() and not raw.is_symlink():
            raise RestoreTargetError("Restore directory does not exist", code="target_dir_missing", http_status=404)
        if _is_reparse_point(raw) or raw.is_symlink():
            raise ValueError(f"Alternate restore directory must not be a symlink or reparse point: {target_dir}")
        if not raw.is_dir():
            raise RestoreTargetError("Restore destination is not a directory", code="target_dir_not_directory")
        resolved = raw.resolve(strict=True)
        if self._is_protected(resolved, protected_dirs):
            raise ValueError(
                "Unsafe alternate restore directory: inside the quarantine vault, application data, "
                "or a system directory"
            )
        return resolved

    @staticmethod
    def _make_parent_dirs(parent: Path, stop_root: Path) -> list[Path]:
        """Create missing directories between ``stop_root`` and ``parent``; return those created."""
        missing: list[Path] = []
        cur = parent
        while not cur.exists():
            missing.append(cur)
            if cur.parent == cur or _normcase(cur) == _normcase(stop_root):
                break
            cur = cur.parent
        created: list[Path] = []
        for directory in reversed(missing):
            directory.mkdir()
            created.append(directory)
            if _is_reparse_point(directory):
                raise ValueError(f"Refusing path containing symlink or reparse point: {directory}")
        return created

    @staticmethod
    def _remove_created_dirs(created: list[Path]) -> None:
        for directory in reversed(created):
            with suppress(OSError):
                directory.rmdir()

    @staticmethod
    def restore_temp_path(target: Path, record_id: str) -> Path:
        return target.parent / f".{target.name}.{record_id}{_RESTORE_TEMP_SUFFIX}"

    def restore_file(
        self,
        record_id: str,
        allowed_roots: Iterable[Path | str],
        *,
        target_dir: Path | str | None = None,
        actor: str = "operator",
        protected_dirs: Iterable[Path | str] = (),
    ) -> QuarantineRecord:
        """Verify and restore a quarantined artifact without ever overwriting or losing a copy."""
        record = self.get_record(record_id)
        if record is None:
            raise ValueError(f"Quarantine record not found: {record_id}")
        if record.status != QuarantineState.QUARANTINED.value:
            raise QuarantineStateConflictError(f"Record {record_id} cannot be restored (status={record.status})")

        quar_path = Path(record.quarantine_path)
        if not quar_path.exists():
            raise FileNotFoundError(f"Quarantined artifact missing on disk: {quar_path.name}")
        if _is_reparse_point(quar_path):
            raise ValueError(f"Refusing reparse point inside quarantine vault: {quar_path}")

        resolved_quar = quar_path.resolve(strict=True)
        resolved_vault = self.quarantine_dir.resolve(strict=True)
        if not resolved_quar.is_relative_to(resolved_vault):
            raise ValueError("Quarantine record points outside the configured quarantine directory")

        actual_sha256 = sha256_file(resolved_quar)
        if actual_sha256 != record.sha256:
            raise QuarantineIntegrityError(
                f"SHA-256 mismatch on quarantined artifact {record_id}: expected {record.sha256}, got {actual_sha256}"
            )

        protected_extra = list(protected_dirs)
        resolved_roots = self._resolve_allowed_roots(allowed_roots)
        if target_dir is not None:
            stop_root = self._validate_restore_dir(target_dir, protected_extra)
            try:
                rel_sub = Path(record.original_path).relative_to(Path(record.volume_path))
            except ValueError:
                rel_sub = Path(Path(record.original_filename).name)
            if rel_sub.is_absolute() or ".." in rel_sub.parts or not rel_sub.parts:
                rel_sub = Path(Path(record.original_filename).name)
            target = stop_root / rel_sub
        else:
            target = Path(record.original_path)
            if ".." in target.parts:
                raise ValueError(f"Unsafe restore target path: {target}")
            resolved_target = target.resolve(strict=False)
            matching_roots = [r for r in resolved_roots if resolved_target != r and resolved_target.is_relative_to(r)]
            if not matching_roots:
                raise RestoreDestinationRequiredError(
                    f"Restore target {resolved_target} is outside allowed removable roots (its volume is not "
                    "currently mounted); select a restore destination directory (target_dir)"
                )
            stop_root = max(matching_roots, key=lambda p: len(p.parts))

        if ".." in target.parts:
            raise ValueError(f"Unsafe restore target path: {target}")
        if target.exists() or target.is_symlink():
            raise FileExistsError(f"Refusing to overwrite existing target file: {target}")
        if self._is_protected(target.resolve(strict=False), protected_extra):
            raise ValueError("Unsafe restore target path: inside a protected location")
        self._assert_no_intermediate_reparse(target.parent, stop_root)

        # Step 2: RESTORING committed before writing anything at the destination.
        self._transition(
            record_id,
            from_states=[QuarantineState.QUARANTINED],
            to_state=QuarantineState.RESTORING,
            actor=actor,
            action="quarantine.restoring",
            details={"restore_target": str(target)},
            fields={"restore_target": str(target), "last_error": None},
        )

        created_dirs: list[Path] = []
        tmp_path = self.restore_temp_path(target, record_id)
        final_created = False
        try:
            created_dirs = self._make_parent_dirs(target.parent, stop_root)
            self._assert_no_intermediate_reparse(target.parent, stop_root)
            restored_sha256, restored_size = self._copy_exclusive_and_hash(resolved_quar, tmp_path)
            if restored_sha256 != record.sha256 or restored_size != record.size_bytes:
                raise QuarantineIntegrityError("Restored file failed post-copy SHA-256 integrity verification")
            self._link_no_clobber(tmp_path, target)
            final_created = True
            self._fsync_dir(target.parent)
            if sha256_file(target) != record.sha256:
                raise QuarantineIntegrityError("Restored file failed final SHA-256 integrity verification")
        except BaseException as exc:
            with suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            if final_created:
                with suppress(OSError):
                    target.unlink(missing_ok=True)
            self._remove_created_dirs(created_dirs)
            self._revert_to_quarantined(record_id, actor=actor, error=exc)
            if isinstance(exc, FileExistsError):
                raise FileExistsError(f"Refusing to overwrite existing target file: {target}") from exc
            if isinstance(exc, OSError):
                raise _os_error_to_operation_error(exc, "Could not write the restored file") from exc
            raise

        # Step 4: commit RESTORED.
        restored_at = _utc_now_iso()
        try:
            self._transition(
                record_id,
                from_states=[QuarantineState.RESTORING],
                to_state=QuarantineState.RESTORED,
                actor=actor,
                action="quarantine.restore",
                details={"restored_path": str(target), "sha256": record.sha256},
                fields={"restored_at": restored_at},
            )
        except BaseException as exc:
            with suppress(OSError):
                target.unlink(missing_ok=True)
            self._remove_created_dirs(created_dirs)
            self._revert_to_quarantined(record_id, actor=actor, error=exc)
            if isinstance(exc, sqlite3.Error):
                raise QuarantineOperationError(
                    "Restore could not be committed; the restored copy was removed and the vault copy kept",
                    code="database_unavailable",
                    http_status=503,
                ) from exc
            raise

        # Step 5: the verified restored copy is committed; now drop the vault copy.
        try:
            self._unlink_file(resolved_quar)
            self._fsync_dir(resolved_vault)
        except OSError as exc:
            message = f"vault copy could not be removed after restore ({type(exc).__name__})"
            logger.warning("Quarantine %s: %s", record_id, message)
            with suppress(sqlite3.Error, QuarantineStateConflictError):
                self._transition(
                    record_id,
                    from_states=[QuarantineState.RESTORED],
                    to_state=None,
                    actor=actor,
                    action="quarantine.vault_cleanup_failed",
                    audit_status="failed",
                    details={"error": message},
                    fields={"last_error": message},
                )

        refreshed = self.get_record(record_id)
        if refreshed is not None:
            return refreshed
        return record.model_copy(
            update={"status": QuarantineState.RESTORED.value, "restored_at": restored_at, "restore_target": str(target)}
        )

    def _revert_to_quarantined(self, record_id: str, *, actor: str, error: BaseException) -> None:
        message = f"Restore failed: {type(error).__name__}"
        try:
            self._transition(
                record_id,
                from_states=[QuarantineState.RESTORING],
                to_state=QuarantineState.QUARANTINED,
                actor=actor,
                action="quarantine.restore_failed",
                audit_status="failed",
                details={"error": type(error).__name__},
                fields={"last_error": message},
            )
        except (sqlite3.Error, QuarantineStateConflictError) as exc:
            logger.error(
                "Could not return quarantine record %s to 'quarantined' (startup reconcile will resolve it): %s",
                record_id,
                exc,
            )

    # ------------------------------------------------------------------ delete
    def delete_record(self, record_id: str, *, actor: str = "operator") -> QuarantineRecord:
        """Explicitly purge a quarantined ``.quar`` artifact from the vault (never touches original paths)."""
        record = self.get_record(record_id)
        if record is None:
            raise ValueError(f"Quarantine record not found: {record_id}")
        if record.status == QuarantineState.RESTORED.value:
            raise ValueError(f"Cannot delete restored quarantine record {record_id}")
        if record.status == QuarantineState.DELETED.value:
            return record
        if record.status in {QuarantineState.PENDING.value, QuarantineState.RESTORING.value}:
            raise QuarantineStateConflictError(
                f"Cannot delete quarantine record {record_id} while it is {record.status}"
            )

        quar_path = Path(record.quarantine_path)
        if quar_path.exists() or quar_path.is_symlink():
            if _is_reparse_point(quar_path):
                raise ValueError(f"Refusing to delete symlink/reparse point: {quar_path}")
            resolved_quar = quar_path.resolve(strict=True)
            resolved_vault = self.quarantine_dir.resolve(strict=True)
            if not resolved_quar.is_relative_to(resolved_vault):
                raise ValueError("Refusing to delete file outside quarantine directory")
            self._unlink_file(resolved_quar)

        deleted_at = _utc_now_iso()
        try:
            self._transition(
                record_id,
                from_states=[QuarantineState.QUARANTINED, QuarantineState.FAILED],
                to_state=QuarantineState.DELETED,
                actor=actor,
                action="quarantine.delete",
                details={"quarantine_path": record.quarantine_path, "sha256": record.sha256},
                fields={"deleted_at": deleted_at},
            )
        except sqlite3.Error as exc:
            raise QuarantineOperationError(
                "Vault file was purged but the record could not be updated; it will be reported by reconciliation",
                code="database_unavailable",
                http_status=503,
            ) from exc

        refreshed = self.get_record(record_id)
        if refreshed is not None:
            return refreshed
        return record.model_copy(update={"status": QuarantineState.DELETED.value, "deleted_at": deleted_at})

    def delete_quarantined(self, record_id: str, *, actor: str = "operator") -> QuarantineRecord:
        """Alias for ``delete_record`` matching shared API/service contract naming."""
        return self.delete_record(record_id, actor=actor)

    # ------------------------------------------------------------------ reconciliation
    @staticmethod
    def _file_matches(path: Path, sha256: str, size_bytes: int | None = None) -> bool:
        try:
            if not path.exists() or path.is_symlink() or _is_reparse_point(path) or not path.is_file():
                return False
            if size_bytes is not None and path.stat().st_size != size_bytes:
                return False
            return sha256_file(path) == sha256
        except OSError:
            return False

    def reconcile(self, *, actor: str = "system") -> dict[str, Any]:
        """Resolve interrupted operations using filesystem evidence; report inconsistencies.

        * ``pending``: vault copy present and verified -> ``quarantined`` (original kept,
          ``source_removed=0``); otherwise -> ``failed`` (partial temp copy removed).
        * ``restoring``: restored target verified -> ``restored`` (vault copy then removed);
          otherwise -> ``quarantined`` (vault copy kept, restore temp removed).
        * ``quarantined`` with a missing vault file and ``restored``/``deleted`` rows that
          still have a vault file are reported only.
        * Vault files without a record are reported as orphans, never deleted.
        """
        report: dict[str, Any] = {
            "checked": 0,
            "resolved": [],
            "missing_artifacts": [],
            "stale_vault_copies": [],
            "orphan_vault_files": [],
            "errors": [],
        }
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM quarantine_records").fetchall()
        records = [self._row_to_record(row) for row in rows]
        report["checked"] = len(records)
        known_files = {_normcase(Path(r.quarantine_path).name) for r in records}

        for rec in records:
            try:
                if rec.status == QuarantineState.PENDING.value:
                    self._reconcile_pending(rec, actor=actor, report=report)
                elif rec.status == QuarantineState.RESTORING.value:
                    self._reconcile_restoring(rec, actor=actor, report=report)
                elif rec.status == QuarantineState.QUARANTINED.value:
                    if not Path(rec.quarantine_path).exists():
                        report["missing_artifacts"].append(rec.id)
                elif (
                    rec.status in {QuarantineState.RESTORED.value, QuarantineState.DELETED.value}
                    and Path(rec.quarantine_path).exists()
                ):
                    report["stale_vault_copies"].append(rec.id)
            except (OSError, sqlite3.Error, ValueError) as exc:
                report["errors"].append({"id": rec.id, "error": type(exc).__name__})
                logger.error("Reconciliation of quarantine record %s failed: %s", rec.id, exc)

        try:
            for entry in sorted(self.quarantine_dir.iterdir()):
                name = entry.name
                base = name[: -len(_PARTIAL_SUFFIX)] if name.endswith(_PARTIAL_SUFFIX) else name
                if not base.endswith(".quar"):
                    continue
                if _normcase(base) not in known_files:
                    report["orphan_vault_files"].append(name)
        except OSError as exc:
            report["errors"].append({"id": None, "error": type(exc).__name__})

        if report["resolved"] or report["missing_artifacts"] or report["orphan_vault_files"] or report["errors"]:
            logger.warning("Quarantine reconciliation report: %s", report)
        return report

    def _reconcile_pending(self, rec: QuarantineRecord, *, actor: str, report: dict[str, Any]) -> None:
        vault_file = Path(rec.quarantine_path)
        partial = vault_file.with_name(vault_file.name + _PARTIAL_SUFFIX)
        if self._file_matches(vault_file, rec.sha256, rec.size_bytes):
            with suppress(OSError):
                partial.unlink(missing_ok=True)
            reason = "verified vault copy found; original was not removed"
            self._transition(
                rec.id,
                from_states=[QuarantineState.PENDING],
                to_state=QuarantineState.QUARANTINED,
                actor=actor,
                action="quarantine.reconcile",
                details={"reason": reason},
                fields={"source_removed": 0, "last_error": f"Recovered after interruption: {reason}"},
            )
            report["resolved"].append({"id": rec.id, "from": "pending", "to": "quarantined", "reason": reason})
            return

        # Source is never touched before QUARANTINED is committed, so no verified copy is lost here.
        with suppress(OSError):
            partial.unlink(missing_ok=True)
        if vault_file.exists():
            report["orphan_vault_files"].append(vault_file.name)
        reason = "no verified vault copy; original left untouched"
        self._transition(
            rec.id,
            from_states=[QuarantineState.PENDING],
            to_state=QuarantineState.FAILED,
            actor=actor,
            action="quarantine.reconcile",
            audit_status="failed",
            details={"reason": reason},
            fields={"last_error": f"Interrupted quarantine: {reason}"},
        )
        report["resolved"].append({"id": rec.id, "from": "pending", "to": "failed", "reason": reason})

    def _reconcile_restoring(self, rec: QuarantineRecord, *, actor: str, report: dict[str, Any]) -> None:
        vault_file = Path(rec.quarantine_path)
        target = Path(rec.restore_target or rec.original_path)
        with suppress(OSError):
            self.restore_temp_path(target, rec.id).unlink(missing_ok=True)
        vault_ok = self._file_matches(vault_file, rec.sha256, rec.size_bytes)
        target_ok = self._file_matches(target, rec.sha256, rec.size_bytes)

        if target_ok:
            reason = "verified restored file found at the restore target"
            self._transition(
                rec.id,
                from_states=[QuarantineState.RESTORING],
                to_state=QuarantineState.RESTORED,
                actor=actor,
                action="quarantine.reconcile",
                details={"reason": reason, "restore_target": str(target)},
                fields={"restored_at": _utc_now_iso(), "last_error": None},
            )
            if vault_ok:
                # Two verified copies exist; finish the interrupted restore by dropping the vault copy.
                with suppress(OSError):
                    self._unlink_file(vault_file)
            elif vault_file.exists():
                report["stale_vault_copies"].append(rec.id)
            report["resolved"].append({"id": rec.id, "from": "restoring", "to": "restored", "reason": reason})
            return

        reason = (
            "restore interrupted; verified vault copy preserved"
            if vault_ok
            else "restore interrupted and no verified copy was found"
        )
        if not vault_ok:
            report["missing_artifacts"].append(rec.id)
        self._transition(
            rec.id,
            from_states=[QuarantineState.RESTORING],
            to_state=QuarantineState.QUARANTINED,
            actor=actor,
            action="quarantine.reconcile",
            audit_status="success" if vault_ok else "failed",
            details={"reason": reason},
            fields={"last_error": reason},
        )
        report["resolved"].append({"id": rec.id, "from": "restoring", "to": "quarantined", "reason": reason})

    # ------------------------------------------------------------------ queries
    def get_record(self, record_id: str) -> QuarantineRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM quarantine_records WHERE id = ?",
                (record_id,),
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_records(self, status: str | None = None, limit: int = 200) -> list[QuarantineRecord]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM quarantine_records WHERE status = ? ORDER BY quarantined_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM quarantine_records ORDER BY quarantined_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_record(row) for row in rows]


def classify_quarantine_error(exc: BaseException) -> tuple[int, str]:
    """Map a vault exception to ``(http_status, client_message)`` for the API layer."""
    message = str(exc) or type(exc).__name__
    if isinstance(exc, (QuarantineOperationError, RestoreTargetError)):
        return exc.http_status, message
    if isinstance(exc, (RestoreDestinationRequiredError, QuarantineStateConflictError, FileExistsError)):
        return 409, message
    if isinstance(exc, QuarantineSourceChangedError):
        return 409, message
    if isinstance(exc, QuarantineIntegrityError):
        return 422, message
    if isinstance(exc, FileNotFoundError):
        return 404, message
    if isinstance(exc, PermissionError):
        return 403, message
    if isinstance(exc, ValueError):
        low = message.lower()
        if "not found" in low:
            return 404, message
        if "cannot be restored" in low or "cannot delete" in low:
            return 409, message
        if any(
            marker in low
            for marker in ("outside allowed", "outside the configured", "reparse", "symlink", "unsafe", "protected")
        ):
            return 403, message
        return 400, message
    if isinstance(exc, sqlite3.Error):
        return 503, "Quarantine database is busy; retry the operation"
    if isinstance(exc, OSError):
        mapped = _os_error_to_operation_error(exc, "Quarantine operation failed")
        return mapped.http_status, str(mapped)
    return 500, "Quarantine operation failed"
