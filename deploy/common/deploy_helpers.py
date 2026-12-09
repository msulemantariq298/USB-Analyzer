"""Stdlib-only deployment helpers shared by the Windows and Linux installers.

This file is intentionally independent of the ``usb_analyzer`` package so it can run
with *any* Python >= 3.11 interpreter (the base interpreter during preflight, the old
virtualenv before an upgrade, or the new virtualenv afterwards).  It never imports
application code and never deletes user data.

Sub-commands (all print one JSON object on stdout):

  preflight        Verify interpreter version (>= 3.11) and optionally x64 architecture.
  backup-db        Consistent SQLite backup (WAL checkpoint + backup API + integrity check).
  restore-db       Roll a database back to a verified backup (the replaced file is kept aside).
  schema-version   Print PRAGMA user_version of a database (or null if it does not exist).
  check-health     Poll the loopback API health endpoint and, optionally, the monitor heartbeat.
  verify-manifest  Verify "<sha256>  <relative path>" manifest lines (MANIFEST.sha256 / SHA256SUMS).

Exit codes: 0 success, 2 usage error, 3 interpreter too old, 4 wrong architecture,
5 database/backup failure, 6 manifest mismatch, 10 API unhealthy, 11 monitor heartbeat missing.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import sys
import sysconfig
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

MIN_PYTHON = (3, 11)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, sort_keys=True))


# --------------------------------------------------------------------------- preflight
def cmd_preflight(args: argparse.Namespace) -> int:
    version = sys.version_info
    bits = struct.calcsize("P") * 8
    platform_tag = sysconfig.get_platform()
    payload: dict[str, object] = {
        "executable": sys.executable,
        "version": f"{version.major}.{version.minor}.{version.micro}",
        "bits": bits,
        "platform": platform_tag,
        "ok": True,
    }
    if (version.major, version.minor) < MIN_PYTHON:
        payload.update(ok=False, error=f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required")
        _emit(payload)
        return 3
    if args.require_x64 and (bits != 64 or platform_tag not in ("win-amd64", "linux-x86_64")):
        payload.update(ok=False, error=f"64-bit x64 Python is required (found {platform_tag}, {bits}-bit)")
        _emit(payload)
        return 4
    if args.require_minor:
        wanted = args.require_minor.strip()
        found = f"{version.major}.{version.minor}"
        if wanted and wanted != found:
            payload.update(ok=False, error=f"Offline wheelhouse was built for Python {wanted}; found {found}")
            _emit(payload)
            return 3
    _emit(payload)
    return 0


# --------------------------------------------------------------------------- sqlite helpers
def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    return conn


def _inspect(path: Path) -> dict[str, object]:
    conn = _connect(path)
    try:
        integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()
    return {"integrity": integrity, "user_version": user_version, "ok": integrity.lower() == "ok"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cmd_backup_db(args: argparse.Namespace) -> int:
    db_path = Path(args.db).expanduser().resolve()
    dest = Path(args.dest).expanduser().resolve()
    if not db_path.is_file():
        _emit({"db": str(db_path), "skipped": True, "reason": "database does not exist"})
        return 0 if args.allow_missing else 5
    if dest.exists():
        _emit({"db": str(db_path), "dest": str(dest), "ok": False, "error": "backup destination already exists"})
        return 5

    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".partial")
    partial.unlink(missing_ok=True)
    src = _connect(db_path)
    try:
        # Writers are expected to be stopped; fold the WAL into the main file first so the
        # backup is self-contained.  The backup API itself also reads committed WAL frames.
        with contextlib.suppress(sqlite3.DatabaseError):
            src.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        source_check = str(src.execute("PRAGMA integrity_check").fetchone()[0])
        if source_check.lower() != "ok":
            _emit({"db": str(db_path), "ok": False, "error": f"source integrity_check failed: {source_check}"})
            return 5
        dst = sqlite3.connect(str(partial))
        try:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE").fetchone()
        finally:
            dst.close()
    finally:
        src.close()

    check = _inspect(partial)
    if not check["ok"]:
        partial.unlink(missing_ok=True)
        _emit({"db": str(db_path), "ok": False, "error": f"backup integrity_check failed: {check['integrity']}"})
        return 5
    os.replace(partial, dest)
    _emit(
        {
            "db": str(db_path),
            "dest": str(dest),
            "ok": True,
            "user_version": check["user_version"],
            "size_bytes": dest.stat().st_size,
            "sha256": _sha256(dest),
        }
    )
    return 0


def cmd_restore_db(args: argparse.Namespace) -> int:
    backup = Path(args.backup).expanduser().resolve()
    db_path = Path(args.db).expanduser().resolve()
    if not backup.is_file():
        _emit({"backup": str(backup), "ok": False, "error": "backup file does not exist"})
        return 5
    check = _inspect(backup)
    if not check["ok"]:
        _emit({"backup": str(backup), "ok": False, "error": f"backup integrity_check failed: {check['integrity']}"})
        return 5

    stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    kept: list[str] = []
    for suffix in ("", "-wal", "-shm"):
        current = Path(str(db_path) + suffix)
        if current.exists():
            aside = Path(f"{db_path}.failed-upgrade-{stamp}{suffix}")
            os.replace(current, aside)
            kept.append(str(aside))

    db_path.parent.mkdir(parents=True, exist_ok=True)
    partial = db_path.with_name(db_path.name + ".restore.partial")
    partial.unlink(missing_ok=True)
    shutil.copy2(backup, partial)
    os.replace(partial, db_path)
    after = _inspect(db_path)
    _emit(
        {
            "db": str(db_path),
            "restored_from": str(backup),
            "kept_aside": kept,
            "ok": bool(after["ok"]),
            "user_version": after["user_version"],
        }
    )
    return 0 if after["ok"] else 5


def cmd_schema_version(args: argparse.Namespace) -> int:
    db_path = Path(args.db).expanduser().resolve()
    if not db_path.is_file():
        _emit({"db": str(db_path), "user_version": None})
        return 0
    conn = _connect(db_path)
    try:
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()
    _emit({"db": str(db_path), "user_version": version})
    return 0


# --------------------------------------------------------------------------- health
def _fetch_health(url: str, timeout: float) -> dict[str, object] | None:
    try:
        # Loopback-only URL, validated by callers.
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            parsed = json.loads(resp.read().decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _read_heartbeat(db_path: Path) -> dict[str, object] | None:
    if not db_path.is_file():
        return None
    uri = db_path.as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute("SELECT value FROM policy_settings WHERE key = 'monitor_heartbeat'").fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if not row or not row[0]:
        return None
    try:
        parsed = json.loads(str(row[0]))
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_pid_alive(pid: int) -> bool:
    """Return True when ``pid`` appears to be a running non-zombie process (stdlib-only)."""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            # Elevated/SYSTEM monitor processes return ERROR_ACCESS_DENIED to unelevated callers.
            return ctypes.get_last_error() == ERROR_ACCESS_DENIED
        try:
            exit_code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    with contextlib.suppress(OSError):
        stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
        rparen = stat_text.rfind(")")
        if rparen != -1 and len(stat_text) > rparen + 2 and stat_text[rparen + 2] == "Z":
            return False
    return True


def heartbeat_is_fresh(
    heartbeat: dict[str, object] | None,
    *,
    since_epoch: float,
    max_age: float,
    pid_alive: Callable[[int], bool] | None = None,
) -> bool:
    """Return True when the heartbeat reports ``running``, is newer than ``since_epoch``, and its PID is alive."""
    if not heartbeat or str(heartbeat.get("status") or "").lower() != "running":
        return False
    raw = heartbeat.get("updated_at")
    if not isinstance(raw, str) or not raw.strip():
        return False
    try:
        updated = datetime.fromisoformat(raw.strip())
    except ValueError:
        return False
    if updated.tzinfo is None:
        updated = updated.replace(tzinfo=UTC)
    updated_epoch = updated.timestamp()
    now = time.time()
    # Small clock-skew allowance: the heartbeat must come from the freshly started monitor.
    if updated_epoch < since_epoch - 2.0 or (now - updated_epoch) > max_age:
        return False
    raw_pid = heartbeat.get("pid")
    if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
        return (pid_alive or _is_pid_alive)(raw_pid)
    return True


def cmd_check_health(args: argparse.Namespace) -> int:
    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
        _emit({"url": args.url, "ok": False, "error": "refusing non-loopback health URL"})
        return 2

    deadline = time.monotonic() + args.timeout
    health: dict[str, object] | None = None
    while time.monotonic() < deadline:
        health = _fetch_health(args.url, timeout=2.0)
        if health is not None and health.get("database_ok") is True:
            break
        time.sleep(0.5)
    else:
        _emit({"url": args.url, "api_ok": False, "health": health, "ok": False})
        return 10

    result: dict[str, object] = {"url": args.url, "api_ok": True, "health": health}
    if args.db:
        since = float(args.since) if args.since else 0.0
        hb_deadline = time.monotonic() + args.heartbeat_timeout
        heartbeat: dict[str, object] | None = None
        fresh = False
        while time.monotonic() < hb_deadline:
            heartbeat = _read_heartbeat(Path(args.db))
            if heartbeat_is_fresh(heartbeat, since_epoch=since, max_age=args.max_age):
                fresh = True
                break
            time.sleep(1.0)
        result.update(monitor_ok=fresh, heartbeat=heartbeat)
        if not fresh:
            result["ok"] = False
            _emit(result)
            return 11
    result["ok"] = True
    _emit(result)
    return 0


# --------------------------------------------------------------------------- manifest
def parse_manifest(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw_line in text.lstrip("﻿").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        digest, sep, rel = line.partition("  ")
        if not sep:
            digest, sep, rel = line.partition(" *")
        rel = rel.strip().lstrip("*")
        if not sep or len(digest) != 64 or not rel:
            raise ValueError(f"Malformed manifest line: {raw_line!r}")
        entries.append((digest.lower(), rel))
    return entries


def verify_manifest(root: Path, manifest: Path) -> dict[str, object]:
    root = root.resolve()
    entries = parse_manifest(manifest.read_text(encoding="utf-8-sig"))
    missing: list[str] = []
    mismatched: list[str] = []
    unsafe: list[str] = []
    for digest, rel in entries:
        rel_norm = rel.replace("\\", "/").removeprefix("./")
        candidate = (root / rel_norm).resolve()
        if rel_norm.startswith("/") or ".." in Path(rel_norm).parts or not candidate.is_relative_to(root):
            unsafe.append(rel)
            continue
        if not candidate.is_file():
            missing.append(rel)
            continue
        if _sha256(candidate) != digest:
            mismatched.append(rel)
    return {
        "root": str(root),
        "manifest": str(manifest),
        "checked": len(entries),
        "missing": missing,
        "mismatched": mismatched,
        "unsafe": unsafe,
        "ok": bool(entries) and not (missing or mismatched or unsafe),
    }


def cmd_verify_manifest(args: argparse.Namespace) -> int:
    manifest = Path(args.manifest)
    if not manifest.is_file():
        _emit({"manifest": str(manifest), "ok": False, "error": "manifest file not found"})
        return 6
    try:
        result = verify_manifest(Path(args.root), manifest)
    except ValueError as exc:
        _emit({"manifest": str(manifest), "ok": False, "error": str(exc)})
        return 6
    _emit(result)
    return 0 if result["ok"] else 6


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="deploy_helpers", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("preflight")
    pre.add_argument("--require-x64", action="store_true")
    pre.add_argument("--require-minor", default="", help="exact MAJOR.MINOR required (offline wheelhouse ABI)")
    pre.set_defaults(func=cmd_preflight)

    bak = sub.add_parser("backup-db")
    bak.add_argument("--db", required=True)
    bak.add_argument("--dest", required=True)
    bak.add_argument("--allow-missing", action="store_true")
    bak.set_defaults(func=cmd_backup_db)

    res = sub.add_parser("restore-db")
    res.add_argument("--db", required=True)
    res.add_argument("--backup", required=True)
    res.set_defaults(func=cmd_restore_db)

    ver = sub.add_parser("schema-version")
    ver.add_argument("--db", required=True)
    ver.set_defaults(func=cmd_schema_version)

    hc = sub.add_parser("check-health")
    hc.add_argument("--url", required=True)
    hc.add_argument("--timeout", type=float, default=30.0)
    hc.add_argument("--db", default="", help="database path; enables the monitor heartbeat check")
    hc.add_argument("--since", default="", help="epoch seconds; heartbeat must be newer than this")
    hc.add_argument("--heartbeat-timeout", type=float, default=45.0)
    hc.add_argument("--max-age", type=float, default=30.0)
    hc.set_defaults(func=cmd_check_health)

    man = sub.add_parser("verify-manifest")
    man.add_argument("--root", required=True)
    man.add_argument("--manifest", required=True)
    man.set_defaults(func=cmd_verify_manifest)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
