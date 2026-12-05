"""Reversible, integrity-checked Quarantine Vault for operator-approved containment.

Files are never deleted automatically during scanning. When explicitly moved to
quarantine under a non-audit policy mode, source and target paths are strictly
validated against independently discovered removable USB roots (blocking symlinks,
reparse points, and path traversal), copied non-destructively with ``O_EXCL``,
verified via SHA-256 before removing the original, and persisted in SQLite.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import stat
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from usb_analyzer.core.config import restrict_path_permissions
from usb_analyzer.core.migrations import migrate_database, sqlite_connection
from usb_analyzer.policy.models import PolicyMode
from usb_analyzer.storage_scanner.scanner import _is_reparse_point, sha256_file

logger = logging.getLogger(__name__)
_COPY_CHUNK_SIZE = 1024 * 1024


class QuarantineIntegrityError(ValueError):
    """Raised when a quarantined artifact fails SHA-256 integrity verification."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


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
    status: str = "quarantined"  # "quarantined" | "restored" | "deleted"
    restored_at: str | None = None
    deleted_at: str | None = None


class QuarantineVault:
    """SQLite-backed reversible quarantine vault with strict path and hash guarantees."""

    def __init__(self, quarantine_dir: Path | str, database_path: Path | str) -> None:
        self.quarantine_dir = Path(quarantine_dir)
        self.database_path = Path(database_path)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._restrict_directory_permissions(self.quarantine_dir)
        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection via unified migrations/WAL context manager."""
        with sqlite_connection(self.database_path) as conn:
            yield conn

    def _initialize(self) -> None:
        with sqlite_connection(self.database_path) as conn:
            migrate_database(conn)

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
        if not resolved:
            raise ValueError("allowed_roots must contain at least one valid, non-reparse directory")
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
        except (OSError, ValueError):
            os.close(fd)
            dest.unlink(missing_ok=True)
            raise
        else:
            os.close(fd)
        return digest.hexdigest(), total

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> QuarantineRecord:
        return QuarantineRecord(
            id=row["id"],
            original_path=row["original_path"],
            original_filename=row["original_filename"],
            volume_path=row["volume_path"],
            device_id=row["device_id"],
            quarantine_path=row["quarantine_path"],
            sha256=row["sha256"],
            size_bytes=int(row["size_bytes"]),
            quarantined_at=row["quarantined_at"],
            threat_classification=row["threat_classification"],
            confidence=row["confidence"],
            evidence=json.loads(row["evidence_json"]),
            reason=row["reason"],
            status=row["status"],
            restored_at=row["restored_at"],
            deleted_at=row["deleted_at"],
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
                json.dumps(details),
            ),
        )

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
    ) -> QuarantineRecord:
        """Safely isolate a suspicious USB file into the quarantine vault."""
        mode = self._normalize_policy_mode(policy_mode)
        if mode == "audit_only":
            raise PermissionError("Quarantine operations are prohibited in audit_only policy mode")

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

        matching_roots = [r for r in resolved_roots if resolved_src != r and resolved_src.is_relative_to(r)]
        if not matching_roots:
            raise ValueError(f"Source path {resolved_src} is outside allowed removable roots")
        matched_root = max(matching_roots, key=lambda p: len(p.parts))

        self._assert_no_intermediate_reparse(raw_src.parent, matched_root)

        pre_sha256 = sha256_file(resolved_src)
        pre_size = int(resolved_src.stat().st_size)

        record_id = str(uuid4())
        dest_path = self.quarantine_dir / f"{record_id}.quar"
        if dest_path.exists():
            raise FileExistsError(f"Quarantine destination already exists: {dest_path}")

        copied_sha256, copied_size = self._copy_exclusive_and_hash(resolved_src, dest_path)
        self._restrict_permissions(dest_path)

        try:
            persisted_sha256 = sha256_file(dest_path)
            if (
                copied_sha256 != pre_sha256
                or persisted_sha256 != pre_sha256
                or copied_size != pre_size
            ):
                raise QuarantineIntegrityError("Quarantine copy SHA-256 verification failed")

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
                status="quarantined",
            )

            # Unlink removable source BEFORE committing DB record so crash/error cannot leave phantom DB entries
            try:
                resolved_src.unlink()
            except PermissionError:
                os.chmod(resolved_src, stat.S_IWRITE | stat.S_IREAD)
                resolved_src.unlink()

            try:
                with self._connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO quarantine_records (
                            id, original_path, original_filename, volume_path, device_id,
                            quarantine_path, sha256, size_bytes, quarantined_at,
                            threat_classification, confidence, evidence_json, reason,
                            status, restored_at, deleted_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                            record.status,
                            record.restored_at,
                            record.deleted_at,
                        ),
                    )
                    self._insert_audit_log(
                        conn,
                        actor=actor,
                        action="quarantine.isolate",
                        target_id=record.id,
                        status="success",
                        details={
                            "original_path": record.original_path,
                            "device_id": record.device_id,
                            "sha256": record.sha256,
                            "reason": record.reason,
                        },
                    )
            except sqlite3.Error:
                # Source is already unlinked while dest_path holds triple-verified payload: try compensating restore first
                try:
                    self._copy_exclusive_and_hash(dest_path, resolved_src)
                    dest_path.unlink(missing_ok=True)
                except OSError:
                    logger.error(
                        "DB insert failed after source unlink; preserved verified quarantine artifact at %s",
                        dest_path,
                    )
                raise
        except (OSError, ValueError, QuarantineIntegrityError):
            dest_path.unlink(missing_ok=True)
            raise

        return record

    def restore_file(
        self,
        record_id: str,
        allowed_roots: Iterable[Path | str],
        *,
        target_dir: Path | str | None = None,
        actor: str = "operator",
    ) -> QuarantineRecord:
        """Verify SHA-256 integrity of a quarantined artifact and restore it safely."""
        record = self.get_record(record_id)
        if record is None:
            raise ValueError(f"Quarantine record not found: {record_id}")
        if record.status != "quarantined":
            raise ValueError(f"Record {record_id} cannot be restored (status={record.status})")

        quar_path = Path(record.quarantine_path)
        if not quar_path.exists():
            raise FileNotFoundError(f"Quarantined artifact missing on disk: {quar_path}")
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

        resolved_roots = self._resolve_allowed_roots(allowed_roots)
        if target_dir is not None:
            raw_dest_dir = Path(target_dir)
            if ".." in raw_dest_dir.parts:
                raise ValueError(f"Unsafe alternate restore directory: {target_dir}")
            if _is_reparse_point(raw_dest_dir) or raw_dest_dir.is_symlink():
                raise ValueError(f"Alternate restore directory must not be a symlink or reparse point: {target_dir}")
            resolved_dest_dir = raw_dest_dir.resolve(strict=False)
            matching_dir_roots = [
                r for r in resolved_roots if resolved_dest_dir == r or resolved_dest_dir.is_relative_to(r)
            ]
            if not matching_dir_roots:
                raise ValueError(f"Alternate restore directory {resolved_dest_dir} is outside allowed removable roots")
            matched_dir_root = max(matching_dir_roots, key=lambda p: len(p.parts))
            self._assert_no_intermediate_reparse(raw_dest_dir, matched_dir_root)
            try:
                rel_sub = Path(record.original_path).relative_to(Path(record.volume_path))
                target = resolved_dest_dir / rel_sub
            except ValueError:
                target = resolved_dest_dir / Path(record.original_filename).name
        else:
            target = Path(record.original_path)

        if ".." in target.parts:
            raise ValueError(f"Unsafe restore target path: {target}")
        if target.exists() or target.is_symlink():
            raise FileExistsError(f"Refusing to overwrite existing target file: {target}")

        resolved_target = target.resolve(strict=False)
        matching_roots = [r for r in resolved_roots if resolved_target != r and resolved_target.is_relative_to(r)]
        if not matching_roots:
            raise ValueError(f"Restore target {resolved_target} is outside allowed removable roots")
        matched_root = max(matching_roots, key=lambda p: len(p.parts))

        self._assert_no_intermediate_reparse(target.parent, matched_root)
        target.parent.mkdir(parents=True, exist_ok=True)
        self._assert_no_intermediate_reparse(target.parent, matched_root)

        restored_sha256, restored_size = self._copy_exclusive_and_hash(resolved_quar, target)
        if restored_sha256 != record.sha256 or restored_size != record.size_bytes:
            target.unlink(missing_ok=True)
            raise QuarantineIntegrityError("Restored file failed post-copy SHA-256 integrity verification")

        restored_at = _utc_now_iso()
        # Keep DB transaction open until .quar unlink succeeds so failures roll back atomically
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE quarantine_records SET status = ?, restored_at = ? WHERE id = ?",
                    ("restored", restored_at, record_id),
                )
                self._insert_audit_log(
                    conn,
                    actor=actor,
                    action="quarantine.restore",
                    target_id=record_id,
                    status="success",
                    details={"restored_path": str(target), "sha256": restored_sha256},
                )
                try:
                    resolved_quar.unlink()
                except PermissionError:
                    os.chmod(resolved_quar, stat.S_IWRITE | stat.S_IREAD)
                    resolved_quar.unlink()
        except (OSError, sqlite3.Error):
            with sqlite_connection(self.database_path) as _:
                pass
            target.unlink(missing_ok=True)
            raise

        return record.model_copy(update={"status": "restored", "restored_at": restored_at})

    def delete_record(self, record_id: str, *, actor: str = "operator") -> QuarantineRecord:
        """Explicitly purge a quarantined ``.quar`` artifact from the vault (never touches original paths)."""
        record = self.get_record(record_id)
        if record is None:
            raise ValueError(f"Quarantine record not found: {record_id}")
        if record.status == "restored":
            raise ValueError(f"Cannot delete restored quarantine record {record_id}")
        if record.status == "deleted":
            return record

        quar_path = Path(record.quarantine_path)
        if quar_path.exists() or quar_path.is_symlink():
            if _is_reparse_point(quar_path):
                raise ValueError(f"Refusing to delete symlink/reparse point: {quar_path}")
            resolved_quar = quar_path.resolve(strict=True)
            resolved_vault = self.quarantine_dir.resolve(strict=True)
            if not resolved_quar.is_relative_to(resolved_vault):
                raise ValueError("Refusing to delete file outside quarantine directory")
            try:
                resolved_quar.unlink()
            except PermissionError:
                os.chmod(resolved_quar, stat.S_IWRITE | stat.S_IREAD)
                resolved_quar.unlink()

        deleted_at = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                "UPDATE quarantine_records SET status = ?, deleted_at = ? WHERE id = ?",
                ("deleted", deleted_at, record_id),
            )
            self._insert_audit_log(
                conn,
                actor=actor,
                action="quarantine.delete",
                target_id=record_id,
                status="success",
                details={"quarantine_path": record.quarantine_path, "sha256": record.sha256},
            )

        return record.model_copy(update={"status": "deleted", "deleted_at": deleted_at})

    def delete_quarantined(self, record_id: str, *, actor: str = "operator") -> QuarantineRecord:
        """Alias for ``delete_record`` matching shared API/service contract naming."""
        return self.delete_record(record_id, actor=actor)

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
