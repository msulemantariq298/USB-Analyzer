"""Cross-platform background service lifecycle manager for USB Analyzer.

Provides commands to start, stop, inspect health status, and open the dashboard
for the detached API server and hardware device monitor processes.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import webbrowser
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import psutil

from usb_analyzer.core.config import Settings, get_app_root, get_settings, restrict_path_permissions
from usb_analyzer.core.logging_config import rotate_log_if_needed
from usb_analyzer.core.process_lifecycle import (
    MonitorLiveness,
    assess_monitor,
    clear_stop_signal,
    create_time_matches,
    process_create_time,
    service_lock,
    write_stop_signal,
)

PYTHON_EXE = sys.executable


def get_pid_file(settings: Settings | None = None) -> Path:
    """Return path to the runtime PID tracking file."""
    cfg = settings or get_settings()
    return cfg.data_dir / "service_pids.json"


def get_health_url(settings: Settings | None = None) -> str:
    """Return full API health endpoint URL."""
    cfg = settings or get_settings()
    return f"{cfg.api_base_url.rstrip('/')}{cfg.api_prefix.rstrip('/')}/health"


def get_dashboard_url(settings: Settings | None = None) -> str:
    """Return root web dashboard URL."""
    cfg = settings or get_settings()
    return f"{cfg.api_base_url.rstrip('/')}/"


def get_monitor_module(platform_name: str | None = None) -> str:
    """Select the OS-appropriate hardware device monitor module."""
    plat = (platform_name or sys.platform).strip().lower()
    if plat.startswith("win") or plat == "nt":
        return "usb_analyzer.device_monitor.windows"
    if plat.startswith("linux"):
        return "usb_analyzer.device_monitor.linux"
    raise RuntimeError(f"Unsupported platform for USB device monitor: {plat}")


def _restrict_path_permissions(path: Path, *, is_dir: bool = False) -> None:
    """Restrict sensitive USB Analyzer files/directories via shared kernel SID DACL helper."""
    restrict_path_permissions(path, is_dir=is_dir)


def ensure_private_data_dir(data_dir: Path) -> Path:
    """Ensure ``data_dir`` exists and has strict non-shared permissions."""
    data_dir.mkdir(parents=True, exist_ok=True)
    with suppress(PermissionError, OSError):
        _restrict_path_permissions(data_dir, is_dir=True)
    return data_dir


_MIN_API_TOKEN_LENGTH = 16


def _read_existing_api_token(target: Path) -> str | None:
    """Return the persisted token if ``target`` holds a usable one, else ``None``."""
    try:
        existing = target.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return existing if len(existing) >= _MIN_API_TOKEN_LENGTH else None


def _fsync_directory(directory: Path) -> None:
    """Best-effort directory fsync so a rename/link survives power loss (POSIX only)."""
    if os.name == "nt":
        return
    with suppress(OSError):
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def ensure_api_token(token_path: Path | None = None) -> str:
    """Bootstrap (or return) the local API token, safely under concurrency.

    * Existing valid token: returned (ACLs re-tightened; callers on hot paths cache the result,
      see ``usb_analyzer.api.security.load_api_token``).
    * Otherwise a new token is written through the exclusive ``O_EXCL`` descriptor of a private
      temp file (no close-then-reopen), flushed and fsynced, the temp file's ACLs are
      restricted, and only then is it published. A missing target is published with an atomic
      ``os.link`` (fails if another process won the race, in which case the winner's token is
      returned); a corrupt/empty target is atomically replaced with ``os.replace``. A partially
      written or empty token file is therefore never visible at ``target``.
    """
    target = Path(token_path) if token_path is not None else get_settings().auth_token_path
    ensure_private_data_dir(target.parent)

    existing = _read_existing_api_token(target)
    if existing is not None:
        _restrict_file_permissions(target)
        return existing

    token = secrets.token_urlsafe(32)
    tmp_path = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        try:
            _restrict_file_permissions(tmp_path)
            data = token.encode("utf-8")
            written = 0
            while written < len(data):
                written += os.write(fd, data[written:])
            os.fsync(fd)
        finally:
            os.close(fd)

        published = False
        if not target.exists():
            try:
                os.link(tmp_path, target)
                published = True
            except FileExistsError:
                winner = _read_existing_api_token(target)
                if winner is not None:
                    return winner
            except (OSError, NotImplementedError):
                published = False  # filesystem without hard links: fall back to replace below
        if not published:
            winner = _read_existing_api_token(target)
            if winner is not None:
                return winner
            os.replace(tmp_path, target)
        _fsync_directory(target.parent)
    finally:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
    return token


def _restrict_file_permissions(path: Path) -> None:
    """Restrict sensitive token file permissions to owner, Administrators, and SYSTEM."""
    _restrict_path_permissions(path, is_dir=False)


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_loopback_http_url(url: str) -> bool:
    """Return True only when ``url`` targets a loopback HTTP/HTTPS endpoint."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOOPBACK_HOSTS


def fetch_api_health(settings: Settings | None = None) -> dict[str, Any] | None:
    """Fetch JSON health payload from the API server, or ``None`` if unreachable."""
    health_url = get_health_url(settings)
    if not _is_loopback_http_url(health_url):
        return None
    try:
        resp = httpx.get(health_url, timeout=1.5)
        if resp.status_code != 200:
            return None
        parsed = resp.json()
        return parsed if isinstance(parsed, dict) else {"status": "ok"}
    except (httpx.HTTPError, ValueError, OSError):
        return None


def is_api_running(settings: Settings | None = None) -> bool:
    """Return True if the API health endpoint responds with HTTP 200."""
    return fetch_api_health(settings) is not None


def request_launch_ticket(settings: Settings | None = None) -> str | None:
    """Mint a single-use dashboard launch ticket from the running API using the local token.

    Returns the ticket, or ``None`` if the API is unreachable/refuses. The API token is sent
    only to a loopback ``api_base_url`` and never placed in a URL.
    """
    cfg = settings or get_settings()
    url = f"{cfg.api_base_url.rstrip('/')}{cfg.api_prefix.rstrip('/')}/auth/launch-ticket"
    if not _is_loopback_http_url(url):
        return None
    ticket: Any = None
    for attempt in range(3):
        try:
            token = ensure_api_token(cfg.auth_token_path)
            resp = httpx.post(url, headers={"X-API-Token": token}, timeout=3.0)
            if resp.status_code != 200:
                return None
            ticket = resp.json().get("ticket")
            break
        except (httpx.ConnectError, httpx.TimeoutException):
            if attempt == 2:
                return None
            time.sleep(0.25)
        except (httpx.HTTPError, ValueError, OSError, AttributeError):
            return None
    if not isinstance(ticket, str) or not ticket or any(ch in ticket for ch in "#&?/ \r\n"):
        return None
    return ticket


def get_launch_url(settings: Settings | None = None) -> str:
    """Return a one-time ``<dashboard>/#launch=<ticket>`` URL, or the plain dashboard URL.

    The ticket travels in the URL fragment, which browsers never send to servers or in
    ``Referer``; the dashboard exchanges it via ``POST /auth/session`` and strips it.
    """
    cfg = settings or get_settings()
    dashboard_url = get_dashboard_url(cfg)
    ticket = request_launch_ticket(cfg)
    if ticket is None:
        return dashboard_url
    return f"{dashboard_url}#launch={ticket}"


def open_dashboard_in_browser(settings: Settings | None = None) -> str:
    """Open the dashboard with a fresh launch ticket; returns the plain dashboard URL."""
    cfg = settings or get_settings()
    launch_url = get_launch_url(cfg)
    opened = webbrowser.open(launch_url)
    if not opened:
        print(
            "[!] Could not launch the default web browser automatically. "
            "Run `usb-analyzer launch-url` for a one-time sign-in URL.",
            file=sys.stderr,
        )
    return get_dashboard_url(cfg)


def get_stored_pids(pid_file: Path | None = None) -> dict[str, int]:
    """Load tracked background PIDs from ``service_pids.json``."""
    target = pid_file or get_pid_file()
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            parsed: dict[str, int] = {}
            for key, val in data.items():
                if isinstance(val, bool):
                    continue
                if isinstance(val, int) and val > 0:
                    parsed[str(key)] = val
                elif isinstance(val, str) and val.strip().isdigit():
                    num = int(val.strip())
                    if num > 0:
                        parsed[str(key)] = num
            return parsed
    except (OSError, ValueError, TypeError):
        pass
    return {}


def get_stored_create_times(pid_file: Path | None = None) -> dict[str, float]:
    """Load the process create-times recorded next to the PIDs (identity guard against PID reuse)."""
    target = pid_file or get_pid_file()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    raw = data.get("create_times") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        return {}
    parsed: dict[str, float] = {}
    for key, val in raw.items():
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
            parsed[str(key)] = float(val)
    return parsed


def _write_pid_file(pid_file: Path, pids: dict[str, int]) -> None:
    """Atomically persist PIDs plus their create-times (PID-reuse identity)."""
    payload: dict[str, Any] = dict(pids)
    create_times = {
        name: ct for name, pid in pids.items() if (ct := process_create_time(pid)) is not None
    }
    if create_times:
        payload["create_times"] = create_times
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = pid_file.with_name(f".{pid_file.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, pid_file)


def _parse_tasklist_csv_has_pid(stdout: str, pid: int) -> bool:
    """Parse ``tasklist /FO CSV /NH`` output for an exact PID column match."""
    target = str(pid)
    return any(len(row) >= 2 and row[1].strip() == target for row in csv.reader(io.StringIO(stdout)))


def is_pid_running(pid: int) -> bool:
    """Return True if ``pid`` refers to an active non-zombie OS process."""
    if pid <= 0:
        return False
    try:
        proc = psutil.Process(pid)
        if not proc.is_running():
            return False
        try:
            return proc.status() != psutil.STATUS_ZOMBIE
        except psutil.AccessDenied:
            return True
    except psutil.NoSuchProcess:
        return False
    except psutil.AccessDenied:
        return True
    except psutil.Error:
        from usb_analyzer.core.win32_ctypes import resolve_system32_executable

        tasklist_exe = resolve_system32_executable("tasklist") if os.name == "nt" else None
        if tasklist_exe:
            try:
                res = subprocess.run(  # noqa: S603
                    [tasklist_exe, "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                return _parse_tasklist_csv_has_pid(res.stdout, pid)
            except OSError:
                return False
        return False


def _build_child_env(settings: Settings) -> dict[str, str]:
    env = os.environ.copy()
    repo_root = get_app_root()
    if repo_root is not None:
        code_dir = str((repo_root / "code").resolve())
        existing_pp = env.get("PYTHONPATH", "").strip()
        if not existing_pp:
            env["PYTHONPATH"] = code_dir
        elif code_dir not in existing_pp.split(os.pathsep):
            env["PYTHONPATH"] = f"{code_dir}{os.pathsep}{existing_pp}"

    env["USB_ANALYZER_DATA_DIR"] = str(settings.data_dir)
    env["USB_ANALYZER_DATABASE_PATH"] = str(settings.database_path)
    env["USB_ANALYZER_QUARANTINE_DIR"] = str(settings.quarantine_dir)
    env["USB_ANALYZER_LOG_DIR"] = str(settings.log_dir)
    env["USB_ANALYZER_SPOOL_DIR"] = str(settings.spool_dir)
    env["USB_ANALYZER_AUTH_TOKEN_PATH"] = str(settings.auth_token_path)
    return env


def _spawn_detached(cmd: list[str], log_path: Path, cwd: Path, env: dict[str, str]) -> subprocess.Popen[bytes]:
    """Spawn a detached background process and close parent log handle immediately."""
    rotate_log_if_needed(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log_file:
        if os.name == "nt":
            flags = (
                getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            )
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            try:
                return subprocess.Popen(  # noqa: S603
                    cmd,
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    creationflags=flags | create_no_window,
                    close_fds=False,
                )
            except OSError:
                return subprocess.Popen(  # noqa: S603
                    cmd,
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    creationflags=flags,
                    close_fds=False,
                )

        return subprocess.Popen(  # noqa: S603
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )


def _is_verified_usb_analyzer_pid(pid: int, expected_create_time: float | None = None) -> bool:
    """Confirm PID is the USB Analyzer process we started (never a recycled, unrelated PID).

    Fails closed on AccessDenied. When ``expected_create_time`` (recorded at spawn) is known it
    must also match, so a PID reused by an unrelated python/uvicorn process is rejected.
    """
    try:
        proc = psutil.Process(pid)
        cmdline = proc.cmdline()
    except psutil.NoSuchProcess:
        return False
    except (psutil.AccessDenied, psutil.Error):
        return False
    if not cmdline:
        return False
    if not _is_usb_analyzer_service_process(cmdline):
        return False
    return create_time_matches(pid, expected_create_time)


def _tracked_pid_alive(pid: int | None, create_time: float | None) -> bool:
    """True when ``pid`` is alive AND is verifiably the tracked USB Analyzer process."""
    return bool(pid and is_pid_running(pid) and _is_verified_usb_analyzer_pid(pid, create_time))


def _assess_monitor(cfg: Settings, stored: dict[str, int], times: dict[str, float]) -> MonitorLiveness:
    mon_pid = stored.get("monitor_pid")
    return assess_monitor(
        cfg,
        tracked_pid=mon_pid,
        tracked_pid_alive=_tracked_pid_alive(mon_pid, times.get("monitor_pid")),
        pid_alive=is_pid_running,
    )


def start_service(
    *,
    open_browser: bool = True,
    monitor_platform: str | None = None,
    settings: Settings | None = None,
) -> dict[str, int]:
    """Start detached API and hardware monitor processes with bootstrapped auth token.

    Serialised by a cross-process lock so two launchers cannot both decide nothing is running.
    The monitor counts as running when a verified tracked PID is alive OR a fresh
    ``monitor_heartbeat`` exists - the latter is the only signal when Scheduled Tasks/systemd own
    the process (no PID file), and prevents spawning a second, unelevated monitor.
    """
    cfg = settings or get_settings()
    with service_lock(
        cfg.data_dir / "service.lock", timeout_seconds=float(cfg.service_lock_timeout_seconds)
    ):
        return _start_service_locked(
            cfg, open_browser=open_browser, monitor_platform=monitor_platform
        )


def _start_service_locked(
    cfg: Settings, *, open_browser: bool, monitor_platform: str | None
) -> dict[str, int]:
    pid_file = get_pid_file(cfg)
    dashboard_url = get_dashboard_url(cfg)

    print("=" * 72)
    print("  USB ANALYZER - STARTING BACKGROUND DEFENSE SERVICE")
    print("=" * 72)

    api_active = is_api_running(cfg)
    stored = get_stored_pids(pid_file)
    times = get_stored_create_times(pid_file)
    api_pid_stored = stored.get("api_pid")
    liveness = _assess_monitor(cfg, stored, times)
    monitor_present = liveness.state in ("running", "stalled")

    if liveness.state == "stalled":
        print(f"[!] {liveness.detail}")
        print("    Not starting a second monitor; run `usb-analyzer stop` to clear it first.")

    pids: dict[str, int] = dict(stored)
    if liveness.pid is not None and monitor_present:
        pids["monitor_pid"] = liveness.pid

    if api_active and monitor_present:
        print("[!] USB Analyzer is ALREADY active and running in the background.")
        print(f"    - Web Dashboard: {dashboard_url}")
        print(f"    - Monitor:       {liveness.state} (via {liveness.source}, PID {liveness.pid})")
        if open_browser:
            open_dashboard_in_browser(cfg)
        return pids

    ensure_api_token(cfg.auth_token_path)
    clear_stop_signal(cfg)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    env = _build_child_env(cfg)
    work_dir = get_app_root() or cfg.data_dir

    new_pids: dict[str, int] = {}
    if api_active:
        if api_pid_stored and _tracked_pid_alive(api_pid_stored, times.get("api_pid")):
            new_pids["api_pid"] = api_pid_stored
        print("[*] Reusing active API server instance; repairing missing hardware device monitor...")
    else:
        api_cmd = [
            PYTHON_EXE,
            "-m",
            "uvicorn",
            "usb_analyzer.api.main:app",
            "--host",
            cfg.api_host,
            "--port",
            str(cfg.api_port),
        ]
        print(f"[*] Launching API Server on {cfg.api_base_url} (detached)...")
        # Route stdout/stderr to boot log so configure_logging exclusively owns usb-analyzer-api.log
        api_proc = _spawn_detached(api_cmd, cfg.log_dir / "api.boot.log", work_dir, env)
        new_pids["api_pid"] = api_proc.pid
        # Persist immediately so a later failure can never orphan an untracked API process.
        _write_pid_file(pid_file, dict(new_pids))

        ready = False
        for _ in range(15):
            time.sleep(0.5)
            if is_api_running(cfg):
                ready = True
                break

        if not ready:
            print("[X] Warning: API server took longer than expected to report healthy.")
        else:
            print("    [+] API Server is online and healthy.")

    if monitor_present:
        # A (possibly stalled) monitor already exists, e.g. managed by a Scheduled Task/systemd.
        print(f"[*] Hardware Device Monitor already {liveness.state}; not spawning another.")
    else:
        monitor_module = get_monitor_module(monitor_platform)
        print(f"[*] Launching Hardware Device Monitor ({monitor_module}, detached)...")
        # Route detached child boot stdout/stderr to monitor.boot.log to prevent WinError 32 contention on monitor.log
        monitor_proc = _spawn_detached(
            [PYTHON_EXE, "-m", monitor_module], cfg.log_dir / "monitor.boot.log", work_dir, env
        )
        print(f"    [+] Device Monitor started (PID: {monitor_proc.pid}).")
        new_pids["monitor_pid"] = monitor_proc.pid

    result: dict[str, int] = {}
    if "api_pid" in new_pids:
        result["api_pid"] = new_pids["api_pid"]
    monitor_pid = new_pids.get("monitor_pid", pids.get("monitor_pid") if monitor_present else None)
    if monitor_pid is not None:
        result["monitor_pid"] = monitor_pid
    _write_pid_file(pid_file, result)

    if open_browser:
        open_dashboard_in_browser(cfg)

    print("\n" + "=" * 72)
    print("  [SUCCESS] USB Analyzer is running in the background.")
    print(f"  - Dashboard URL:     {dashboard_url}  (open via start_usb_analyzer.bat or `usb-analyzer open`)")
    print("  - To stop service:   Run `stop_usb_analyzer.bat` or `usb-analyzer stop`")
    print("=" * 72)
    return result


def _terminate_pid_tree(target_pid: int, timeout_seconds: float = 3.0) -> bool:
    """Terminate a process and its descendants cleanly via ``psutil``."""
    if target_pid <= 0 or target_pid == os.getpid():
        return False
    try:
        proc = psutil.Process(target_pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False

    targets: list[psutil.Process] = []
    with suppress(psutil.NoSuchProcess, psutil.AccessDenied):
        targets.extend(proc.children(recursive=True))
    targets.append(proc)

    terminated = False
    for item in targets:
        try:
            item.terminate()
            terminated = True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    _, alive = psutil.wait_procs(targets, timeout=timeout_seconds)
    for item in alive:
        try:
            item.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return terminated


_MONITOR_MODULES = frozenset({"usb_analyzer.device_monitor.windows", "usb_analyzer.device_monitor.linux"})
_API_TARGET_PREFIX = "usb_analyzer.api.main"


def _is_usb_analyzer_service_process(cmdline: list[str] | None) -> bool:
    """True only for ``python -m <monitor module>`` / ``python -m uvicorn usb_analyzer.api.main:app``.

    A bare substring match would also hit an editor, ``grep`` or a pytest run that merely
    mentions the module name; require the module as an actual ``-m`` target / uvicorn app arg.
    """
    if not cmdline:
        return False
    args = [str(a) for a in cmdline]
    lowered = [a.lower() for a in args]
    for idx, arg in enumerate(lowered[:-1]):
        if arg != "-m":
            continue
        target = lowered[idx + 1]
        if target in _MONITOR_MODULES:
            return True
        if target == "uvicorn" and any(
            a == _API_TARGET_PREFIX or a.startswith(_API_TARGET_PREFIX + ":") for a in lowered[idx + 2 :]
        ):
            return True
    return False


def _send_cooperative_sigterm(target_pid: int) -> None:
    """On POSIX, send SIGTERM (without SIGKILL) as part of cooperative shutdown."""
    if os.name == "nt" or target_pid <= 0 or target_pid == os.getpid():
        return
    try:
        proc = psutil.Process(target_pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return
    targets: list[psutil.Process] = []
    with suppress(psutil.NoSuchProcess, psutil.AccessDenied):
        targets.extend(proc.children(recursive=True))
    targets.append(proc)
    for item in targets:
        with suppress(psutil.NoSuchProcess, psutil.AccessDenied):
            item.terminate()


def _wait_for_cooperative_exit(
    target_pids: list[int],
    *,
    timeout_seconds: float = 1.5,
    poll_seconds: float = 0.05,
) -> set[int]:
    """Wait up to ``timeout_seconds`` for cooperatively signaled processes to exit."""
    watched = [pid for pid in dict.fromkeys(target_pids) if pid > 0 and pid != os.getpid()]
    if not watched:
        return set()
    exited: set[int] = set()
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    while True:
        for pid in watched:
            if pid not in exited and not is_pid_running(pid):
                exited.add(pid)
        if len(exited) == len(watched) or time.monotonic() >= deadline:
            break
        time.sleep(min(poll_seconds, max(0.0, deadline - time.monotonic())))
    return exited


def stop_service(*, settings: Settings | None = None, grace_seconds: float = 1.5) -> int:
    """Stop all tracked and lingering USB Analyzer API/monitor processes cleanly.

    Signals cooperative shutdown first (``service.stop`` + bounded wait, plus SIGTERM on
    POSIX) before falling back to ``_terminate_pid_tree`` (``TerminateProcess`` / ``kill``)
    only for verified processes that did not exit cleanly.
    """
    cfg = settings or get_settings()
    with service_lock(
        cfg.data_dir / "service.lock", timeout_seconds=float(cfg.service_lock_timeout_seconds)
    ):
        return _stop_service_locked(cfg, grace_seconds=grace_seconds)


def _stop_service_locked(cfg: Settings, *, grace_seconds: float = 1.5) -> int:
    pid_file = get_pid_file(cfg)

    print("=" * 72)
    print("  USB ANALYZER - STOPPING BACKGROUND DEFENSE SERVICE")
    print("=" * 72)

    stored = get_stored_pids(pid_file)
    times = get_stored_create_times(pid_file)
    killed = 0
    seen_pids: set[int] = set()
    rejected_pids: set[int] = set()
    targets: list[tuple[str, int]] = []

    # 1. Collect verified stored PIDs (never kill recycled PIDs belonging to unrelated apps:
    #    command line AND the create-time recorded at spawn must match)
    for proc_name, proc_pid in stored.items():
        if is_pid_running(proc_pid):
            if _is_verified_usb_analyzer_pid(proc_pid, times.get(proc_name)):
                targets.append((proc_name, proc_pid))
                seen_pids.add(proc_pid)
            else:
                rejected_pids.add(proc_pid)

    # 2. Collect verified USB Analyzer listeners on configured API port
    try:
        for conn in psutil.net_connections(kind="inet"):
            if (
                conn.status == psutil.CONN_LISTEN
                and conn.laddr
                and conn.laddr.port == cfg.api_port
                and conn.pid
                and conn.pid not in seen_pids
                and conn.pid not in rejected_pids
                and conn.pid != os.getpid()
                and _is_verified_usb_analyzer_pid(conn.pid)
            ):
                targets.append((f"lingering USB Analyzer listener on port {cfg.api_port}", conn.pid))
                seen_pids.add(conn.pid)
    except (psutil.AccessDenied, psutil.Error):
        pass

    # 3. Collect lingering usb_analyzer service processes via psutil (no deprecated wmic)
    current_pid = os.getpid()
    try:
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            proc_pid_val = proc.info.get("pid")
            if (
                not isinstance(proc_pid_val, int)
                or proc_pid_val in seen_pids
                or proc_pid_val in rejected_pids
                or proc_pid_val == current_pid
            ):
                continue
            cmdline = proc.info.get("cmdline")
            if _is_usb_analyzer_service_process(cmdline):
                targets.append(("lingering USB Analyzer process", proc_pid_val))
                seen_pids.add(proc_pid_val)
    except psutil.Error:
        pass

    pre_monitor = assess_monitor(cfg, pid_alive=is_pid_running)
    if targets or pre_monitor.running:
        try:
            write_stop_signal(cfg)
            for _, proc_pid in targets:
                _send_cooperative_sigterm(proc_pid)
            exited = _wait_for_cooperative_exit(
                [proc_pid for _, proc_pid in targets],
                timeout_seconds=grace_seconds,
            )
            killed += len(exited)
            for label, proc_pid in targets:
                if proc_pid in exited:
                    print(f"[*] {label} (PID {proc_pid}) stopped gracefully.")
                    continue
                print(f"[*] Terminating {label} (PID {proc_pid})...")
                if _terminate_pid_tree(proc_pid):
                    killed += 1
        finally:
            clear_stop_signal(cfg)

    if pid_file.exists():
        with suppress(OSError):
            pid_file.unlink()

    survivor = assess_monitor(cfg, pid_alive=is_pid_running)
    api_still_up = is_api_running(cfg)
    if survivor.running or api_still_up:
        if survivor.running:
            print(
                f"[!] A monitor (PID {survivor.pid}) is still running and could not be stopped from this "
                "session (elevated, or managed by a Scheduled Task/systemd unit). Stop it with that "
                "manager or from an elevated shell."
            )
        if api_still_up:
            print("[!] The USB Analyzer API is still responding and could not be stopped from this session.")
        print("\n" + "=" * 72)
        print("  [INCOMPLETE] USB Analyzer could not be fully stopped from this session.")
        print("=" * 72)
    else:
        print("\n" + "=" * 72)
        print("  [STOPPED] USB Analyzer background service has been shut down.")
        print("=" * 72)
    return killed


def get_service_status(*, settings: Settings | None = None) -> dict[str, Any]:
    """Collect real service health, active PID state, and configuration paths.

    ``running`` requires the API to answer AND the monitor to be alive per a verified PID or a
    fresh ``monitor_heartbeat`` (the only signal under Scheduled Tasks/systemd). A stale
    heartbeat or a dead monitor makes the overall state ``degraded``, never ``running``.
    """
    cfg = settings or get_settings()
    pid_file = get_pid_file(cfg)
    stored = get_stored_pids(pid_file)
    times = get_stored_create_times(pid_file)
    running_pids = {name: is_pid_running(pid) for name, pid in stored.items()}
    api_health = fetch_api_health(cfg)
    api_active = api_health is not None
    liveness = _assess_monitor(cfg, stored, times)
    monitor_active = liveness.running

    if api_active and monitor_active:
        overall_status = "running"
    elif api_active or monitor_active or any(running_pids.values()):
        overall_status = "degraded"
    else:
        overall_status = "stopped"

    return {
        "status": overall_status,
        "api_active": api_active,
        "monitor_active": monitor_active,
        "monitor": liveness.to_dict(),
        "api_health": api_health,
        "health_url": get_health_url(cfg),
        "dashboard_url": get_dashboard_url(cfg),
        "tracked_pids": stored,
        "running_pids": running_pids,
        "data_dir": str(cfg.data_dir),
        "database_path": str(cfg.database_path),
    }


def open_dashboard(*, settings: Settings | None = None, no_start: bool = False) -> int:
    """Open the web dashboard; start the background service only if it is offline.

    With ``no_start`` (or ``service_managed``) this never spawns a process: when Scheduled Tasks
    or systemd units own the API/monitor, a second unelevated copy must not be launched. Returns
    a process exit code (0 on success).
    """
    cfg = settings or get_settings()
    managed = no_start or bool(cfg.service_managed)
    if not is_api_running(cfg):
        if managed:
            print(
                "[X] The USB Analyzer API is not running and service start is disabled "
                "(--no-start / service_managed). Start the Scheduled Task or systemd unit that "
                "manages it, then retry.",
                file=sys.stderr,
            )
            return 1
        print("[*] USB Analyzer is not currently running. Starting it now...")
        start_service(open_browser=False, settings=cfg)

    liveness = _assess_monitor(cfg, get_stored_pids(get_pid_file(cfg)), get_stored_create_times(get_pid_file(cfg)))
    if not liveness.running:
        print(f"[!] Hardware device monitor is not confirmed running ({liveness.state}): {liveness.detail}")

    dashboard_url = get_dashboard_url(cfg)
    print(f"[*] Opening USB Analyzer Dashboard at {dashboard_url} ...")
    open_dashboard_in_browser(cfg)
    return 0


def print_launch_url(*, settings: Settings | None = None) -> int:
    """Print a fresh one-time dashboard launch URL (for shortcuts/scripts). Returns exit code."""
    cfg = settings or get_settings()
    ticket = request_launch_ticket(cfg)
    if ticket is None:
        print("[X] Could not obtain a launch ticket: is the USB Analyzer API running?", file=sys.stderr)
        return 1
    print(f"{get_dashboard_url(cfg)}#launch={ticket}")
    return 0


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for managing the USB Analyzer background service."""
    parser = argparse.ArgumentParser(
        prog="usb-analyzer",
        description="Manage USB Analyzer background API and device monitor services.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="status",
        choices=["start", "stop", "open", "open_dashboard", "dashboard", "status", "launch-url"],
        help=(
            "Lifecycle command to execute (default: status). "
            "'launch-url' prints a single-use dashboard sign-in URL."
        ),
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the web dashboard on start",
    )
    parser.add_argument(
        "--no-start",
        action="store_true",
        help=(
            "For 'open': never start the API/monitor (use when Scheduled Tasks or systemd units "
            "manage them); fail if the API is not already running"
        ),
    )
    parser.add_argument(
        "--monitor",
        choices=["windows", "linux"],
        default=None,
        help="Override device monitor backend selection",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON output for status",
    )

    args = parser.parse_args(argv)
    cmd = args.command.lower()

    if cmd == "start":
        start_service(open_browser=not args.no_browser, monitor_platform=args.monitor)
    elif cmd == "stop":
        stop_service()
        cfg = get_settings()
        if is_api_running(cfg) or assess_monitor(cfg, pid_alive=is_pid_running).running:
            raise SystemExit(1)
    elif cmd in ("open", "open_dashboard", "dashboard"):
        exit_code = open_dashboard(no_start=args.no_start)
        if exit_code:
            raise SystemExit(exit_code)
    elif cmd == "launch-url":
        exit_code = print_launch_url()
        if exit_code:
            raise SystemExit(exit_code)
    elif cmd == "status":
        status_info = get_service_status()
        if args.json:
            print(json.dumps(status_info, indent=2))
        else:
            print(f"USB Analyzer Status:     {status_info['status'].upper()}")
            print(f"API Active:              {status_info['api_active']}")
            print(f"Monitor Active:          {status_info['monitor_active']} ({status_info['monitor']['state']})")
            print(f"Tracked PIDs:            {status_info['tracked_pids']}")
            print(f"Running PIDs:            {status_info['running_pids']}")
            print(f"API Health:              {status_info['api_health']}")
            print(f"Dashboard URL:           {status_info['dashboard_url']}")
            print(f"Database Path:           {status_info['database_path']}")


if __name__ == "__main__":
    main()
