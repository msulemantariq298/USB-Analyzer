"""Process-lifecycle primitives shared by the service CLI, the API and the capability probes.

* Monitor liveness is derived from the ``monitor_heartbeat`` row the monitor process writes into
  ``policy_settings`` (read-only here) combined with PID liveness. With Scheduled Tasks / systemd
  units there is no PID file, so the heartbeat is the only cross-process truth.
* Process identity is ``(pid, create_time)``: a recycled PID is never mistaken for the process
  that was started.
* ``service_lock`` is an OS-level advisory lock (released automatically if the holder dies) that
  serialises ``start``/``open`` so two launchers cannot both decide "nothing is running".
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from usb_analyzer.core.config import Settings

HEARTBEAT_KEY = "monitor_heartbeat"
# Tolerance (seconds) when comparing a recorded process create_time with the live one.
CREATE_TIME_TOLERANCE_SECONDS = 2.0
# A heartbeat timestamped further than this into the future is a clock fault, not liveness.
_MAX_FUTURE_SKEW_SECONDS = 5.0

MONITOR_RUNNING = "running"
MONITOR_STALLED = "stalled"
MONITOR_STOPPED = "stopped"
MONITOR_ABSENT = "absent"


def read_monitor_heartbeat(settings: Settings) -> dict[str, Any] | None:
    """Read the monitor heartbeat from SQLite without ever writing (read-only URI)."""
    db_path = Path(settings.database_path)
    if not db_path.is_file():
        return None
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    with suppress(sqlite3.Error, OSError, ValueError, TypeError):
        connection = sqlite3.connect(uri, uri=True, timeout=2.0)
        try:
            row = connection.execute(
                "SELECT value FROM policy_settings WHERE key = ?", (HEARTBEAT_KEY,)
            ).fetchone()
        finally:
            connection.close()
        if row is not None and row[0]:
            parsed = json.loads(str(row[0]))
            if isinstance(parsed, dict):
                return parsed
    return None


def heartbeat_age_seconds(heartbeat: dict[str, Any] | None, *, now: datetime | None = None) -> float | None:
    """Seconds since the heartbeat's ``updated_at`` (``None`` when absent or unparseable)."""
    if not heartbeat:
        return None
    raw = heartbeat.get("updated_at")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        stamp = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return ((now or datetime.now(UTC)) - stamp).total_seconds()


def _default_pid_alive(pid: int) -> bool:
    from usb_analyzer.service import is_pid_running

    return is_pid_running(pid)


def is_heartbeat_fresh(
    heartbeat: dict[str, Any] | None,
    *,
    max_age_seconds: float,
    pid_alive: Callable[[int], bool] | None = None,
) -> bool:
    """True when the heartbeat says ``running``, is recent, and its PID is still alive."""
    if not heartbeat or str(heartbeat.get("status") or "").lower() != "running":
        return False
    age = heartbeat_age_seconds(heartbeat)
    if age is None or age > max_age_seconds or age < -_MAX_FUTURE_SKEW_SECONDS:
        return False
    raw_pid = heartbeat.get("pid")
    if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
        return (pid_alive or _default_pid_alive)(raw_pid)
    return True


@dataclass(frozen=True)
class MonitorLiveness:
    """Where the monitor stands, and how we know."""

    state: str  # running | stalled | stopped | absent
    source: str | None  # "heartbeat" | "pid" | None
    pid: int | None = None
    heartbeat_age_seconds: float | None = None
    detail: str = ""
    heartbeat: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def running(self) -> bool:
        return self.state == MONITOR_RUNNING

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "source": self.source,
            "pid": self.pid,
            "heartbeat_age_seconds": (
                round(self.heartbeat_age_seconds, 1) if self.heartbeat_age_seconds is not None else None
            ),
            "detail": self.detail,
        }


def assess_monitor(
    settings: Settings,
    *,
    heartbeat: dict[str, Any] | None = None,
    tracked_pid_alive: bool | None = None,
    tracked_pid: int | None = None,
    pid_alive: Callable[[int], bool] | None = None,
    read_heartbeat: bool = True,
) -> MonitorLiveness:
    """Decide whether the monitor process is running.

    * Fresh heartbeat (recent, ``running``, PID alive): ``running`` via the heartbeat. This is the
      only signal available when Scheduled Tasks/systemd own the process (no PID file).
    * Heartbeat present but stale while its (or the tracked) PID is alive: ``stalled`` - the
      process exists but is not making progress/writing; it is never reported as running.
    * Heartbeat says ``stopped`` / PID dead: ``stopped``.
    * No heartbeat at all: fall back to the tracked PID (``running`` via ``pid``) or ``absent``.
    """
    hb = heartbeat if heartbeat is not None else (read_monitor_heartbeat(settings) if read_heartbeat else None)
    alive_fn = pid_alive or _default_pid_alive
    max_age = float(settings.monitor_heartbeat_max_age_seconds)
    age = heartbeat_age_seconds(hb)
    hb_pid = hb.get("pid") if hb else None
    hb_pid = hb_pid if isinstance(hb_pid, int) and not isinstance(hb_pid, bool) and hb_pid > 0 else None

    if hb and is_heartbeat_fresh(hb, max_age_seconds=max_age, pid_alive=alive_fn):
        return MonitorLiveness(
            MONITOR_RUNNING, "heartbeat", hb_pid, age, "Monitor heartbeat is fresh.", hb
        )

    candidate = hb_pid or tracked_pid
    if hb:
        status = str(hb.get("status") or "").lower()
        if status == "stopped":
            return MonitorLiveness(
                MONITOR_STOPPED, "heartbeat", hb_pid, age, "Monitor reported a clean shutdown.", hb
            )
        alive = alive_fn(candidate) if candidate else False
        if alive:
            return MonitorLiveness(
                MONITOR_STALLED,
                "heartbeat",
                candidate,
                age,
                f"Monitor process {candidate} is alive but its heartbeat is stale "
                f"(older than {max_age:g}s); it is not reported as running.",
                hb,
            )
        return MonitorLiveness(
            MONITOR_STOPPED,
            "heartbeat",
            hb_pid,
            age,
            "Last monitor heartbeat is stale and its process is gone (crashed or killed).",
            hb,
        )

    # No heartbeat row: only the tracked PID can vouch for the monitor.
    alive_tracked = tracked_pid_alive if tracked_pid_alive is not None else bool(
        tracked_pid and alive_fn(tracked_pid)
    )
    if alive_tracked:
        return MonitorLiveness(
            MONITOR_RUNNING, "pid", tracked_pid, None,
            "Tracked monitor process is alive; no heartbeat has been recorded yet.",
        )
    return MonitorLiveness(MONITOR_ABSENT, None, None, None, "No monitor heartbeat or tracked process.")


# --------------------------------------------------------------------------- process identity


def process_create_time(pid: int) -> float | None:
    """Create time (epoch seconds) of ``pid``, or ``None`` when it cannot be read."""
    try:
        return float(psutil.Process(pid).create_time())
    except (psutil.Error, OSError, ValueError):
        return None


def create_time_matches(pid: int, expected: float | None) -> bool:
    """True when ``expected`` is unknown (legacy PID file) or equals the live create_time."""
    if expected is None:
        return True
    live = process_create_time(pid)
    if live is None:
        return False
    return abs(live - float(expected)) <= CREATE_TIME_TOLERANCE_SECONDS


# --------------------------------------------------------------------------- service lock


class ServiceLockTimeout(RuntimeError):
    """Another ``usb-analyzer start/open`` held the service lock for too long."""


def _try_lock(handle: Any) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined,unused-ignore]
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined,unused-ignore]


def _unlock(handle: Any) -> None:
    with suppress(OSError, ValueError):
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined,unused-ignore]
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined,unused-ignore]


@contextmanager
def service_lock(
    lock_path: Path,
    *,
    timeout_seconds: float = 20.0,
    poll_seconds: float = 0.1,
) -> Iterator[None]:
    """Hold an exclusive cross-process lock on ``lock_path`` (auto-released if the holder dies)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")  # noqa: SIM115 - lifetime managed below
    try:
        if handle.seek(0, os.SEEK_END) == 0:
            handle.write(b"\0")
            handle.flush()
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                _try_lock(handle)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise ServiceLockTimeout(
                        f"Another USB Analyzer start/open is in progress (lock {lock_path})."
                    ) from exc
                time.sleep(poll_seconds)
        try:
            yield
        finally:
            _unlock(handle)
    finally:
        handle.close()


# --------------------------------------------------------------------------- cooperative stop


STOP_SIGNAL_FILENAME = "service.stop"


def stop_signal_path(settings: Settings) -> Path:
    """Return the path to the cooperative shutdown signal file."""
    return Path(settings.data_dir) / STOP_SIGNAL_FILENAME


def write_stop_signal(settings: Settings) -> Path:
    """Create the cooperative shutdown signal file for running USB Analyzer processes."""
    path = stop_signal_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(datetime.now(UTC).isoformat(), encoding="utf-8")
    os.replace(tmp, path)
    return path


def clear_stop_signal(settings: Settings) -> None:
    """Remove any cooperative shutdown signal file if present."""
    with suppress(OSError):
        stop_signal_path(settings).unlink(missing_ok=True)


def is_stop_requested(settings: Settings) -> bool:
    """Return True if a cooperative stop signal file is present."""
    with suppress(OSError):
        return stop_signal_path(settings).is_file()
    return False


@contextmanager
def watch_stop_signal(
    settings: Settings,
    stop_event: threading.Event,
    *,
    poll_seconds: float = 0.1,
) -> Iterator[None]:
    """Watch ``service.stop`` and set ``stop_event`` when cooperative shutdown is requested."""
    done = threading.Event()
    interval = max(0.02, float(poll_seconds))

    def _poll() -> None:
        while not done.is_set() and not stop_event.is_set():
            if is_stop_requested(settings):
                stop_event.set()
                return
            done.wait(interval)

    thread = threading.Thread(target=_poll, name="usb-stop-signal-watcher", daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join(timeout=1.0)
