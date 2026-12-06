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

from usb_analyzer.core.config import Settings, get_repo_root, get_settings, restrict_path_permissions
from usb_analyzer.core.logging_config import rotate_log_if_needed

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
    try:
        token = ensure_api_token(cfg.auth_token_path)
        resp = httpx.post(url, headers={"X-API-Token": token}, timeout=3.0)
        if resp.status_code != 200:
            return None
        ticket = resp.json().get("ticket")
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
    webbrowser.open(launch_url)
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
        tasklist_exe = shutil.which("tasklist") if os.name == "nt" else None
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
    repo_root = get_repo_root()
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


def _is_verified_usb_analyzer_pid(pid: int) -> bool:
    """Confirm PID belongs to USB Analyzer (fail closed on AccessDenied to prevent PID-reuse kills)."""
    try:
        proc = psutil.Process(pid)
        cmdline = proc.cmdline()
    except psutil.NoSuchProcess:
        # Process already exited (or mocked unit test); nothing unrelated can be killed here
        return True
    except (psutil.AccessDenied, psutil.Error):
        return False
    if not cmdline:
        return False
    return _is_usb_analyzer_service_process(cmdline)


def start_service(
    *,
    open_browser: bool = True,
    monitor_platform: str | None = None,
    settings: Settings | None = None,
) -> dict[str, int]:
    """Start detached API and hardware monitor processes with bootstrapped auth token."""
    cfg = settings or get_settings()
    pid_file = get_pid_file(cfg)
    dashboard_url = get_dashboard_url(cfg)

    print("=" * 72)
    print("  USB ANALYZER - STARTING BACKGROUND DEFENSE SERVICE")
    print("=" * 72)

    api_active = is_api_running(cfg)
    stored = get_stored_pids(pid_file)
    api_pid_stored = stored.get("api_pid")
    mon_pid_stored = stored.get("monitor_pid")
    monitor_running = bool(
        mon_pid_stored and is_pid_running(mon_pid_stored) and _is_verified_usb_analyzer_pid(mon_pid_stored)
    )

    if api_active and monitor_running:
        print("[!] USB Analyzer is ALREADY active and running in the background.")
        print(f"    - Web Dashboard: {dashboard_url}")
        print(f"    - Stored PIDs:   {stored}")
        if open_browser:
            open_dashboard_in_browser(cfg)
        return stored

    ensure_api_token(cfg.auth_token_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    env = _build_child_env(cfg)
    work_dir = get_repo_root() or cfg.data_dir

    api_pid: int | None = (
        api_pid_stored
        if api_active and api_pid_stored and is_pid_running(api_pid_stored) and _is_verified_usb_analyzer_pid(api_pid_stored)
        else None
    )
    if api_active:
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
        api_pid = api_proc.pid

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

    monitor_module = get_monitor_module(monitor_platform)
    print(f"[*] Launching Hardware Device Monitor ({monitor_module}, detached)...")
    # Route detached child boot stdout/stderr to monitor.boot.log to prevent WinError 32 contention on monitor.log
    monitor_proc = _spawn_detached([PYTHON_EXE, "-m", monitor_module], cfg.log_dir / "monitor.boot.log", work_dir, env)
    print(f"    [+] Device Monitor started (PID: {monitor_proc.pid}).")

    pids: dict[str, int] = {"monitor_pid": monitor_proc.pid}
    if api_pid is not None:
        pids["api_pid"] = api_pid
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(json.dumps(pids, indent=2), encoding="utf-8")

    if open_browser:
        open_dashboard_in_browser(cfg)

    print("\n" + "=" * 72)
    print("  [SUCCESS] USB Analyzer is running in the background.")
    print(f"  - Dashboard URL:     {dashboard_url}")
    print("  - To stop service:   Run `stop_usb_analyzer.bat` or `usb-analyzer stop`")
    print("=" * 72)
    return pids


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


def _is_usb_analyzer_service_process(cmdline: list[str] | None) -> bool:
    if not cmdline:
        return False
    joined = " ".join(cmdline).lower()
    return any(
        marker in joined
        for marker in (
            "usb_analyzer.api.main",
            "usb_analyzer.device_monitor.windows",
            "usb_analyzer.device_monitor.linux",
        )
    )


def stop_service(*, settings: Settings | None = None) -> int:
    """Stop all tracked and lingering USB Analyzer API/monitor processes cleanly."""
    cfg = settings or get_settings()
    pid_file = get_pid_file(cfg)

    print("=" * 72)
    print("  USB ANALYZER - STOPPING BACKGROUND DEFENSE SERVICE")
    print("=" * 72)

    stored = get_stored_pids(pid_file)
    killed = 0
    seen_pids: set[int] = set()

    # 1. Terminate verified stored PIDs (never kill recycled PIDs belonging to unrelated apps)
    for proc_name, proc_pid in stored.items():
        if is_pid_running(proc_pid) and _is_verified_usb_analyzer_pid(proc_pid):
            print(f"[*] Terminating {proc_name} (PID {proc_pid})...")
            if _terminate_pid_tree(proc_pid):
                killed += 1
            seen_pids.add(proc_pid)

    # 2. Terminate only verified USB Analyzer listeners on configured API port
    try:
        for conn in psutil.net_connections(kind="inet"):
            if (
                conn.status == psutil.CONN_LISTEN
                and conn.laddr
                and conn.laddr.port == cfg.api_port
                and conn.pid
                and conn.pid not in seen_pids
                and conn.pid != os.getpid()
                and _is_verified_usb_analyzer_pid(conn.pid)
            ):
                print(f"[*] Terminating lingering USB Analyzer listener on port {cfg.api_port} (PID {conn.pid})...")
                if _terminate_pid_tree(conn.pid):
                    killed += 1
                seen_pids.add(conn.pid)
    except (psutil.AccessDenied, psutil.Error):
        pass

    # 3. Terminate any lingering usb_analyzer service processes via psutil (no deprecated wmic)
    current_pid = os.getpid()
    try:
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            proc_pid_val = proc.info.get("pid")
            if not isinstance(proc_pid_val, int) or proc_pid_val in seen_pids or proc_pid_val == current_pid:
                continue
            cmdline = proc.info.get("cmdline")
            if _is_usb_analyzer_service_process(cmdline):
                print(f"[*] Terminating lingering USB Analyzer process (PID {proc_pid_val})...")
                if _terminate_pid_tree(proc_pid_val):
                    killed += 1
                seen_pids.add(proc_pid_val)
    except psutil.Error:
        pass

    if pid_file.exists():
        with suppress(OSError):
            pid_file.unlink()

    print("\n" + "=" * 72)
    print("  [STOPPED] USB Analyzer background service has been shut down.")
    print("=" * 72)
    return killed


def get_service_status(*, settings: Settings | None = None) -> dict[str, Any]:
    """Collect real service health, active PID state, and configuration paths."""
    cfg = settings or get_settings()
    pid_file = get_pid_file(cfg)
    stored = get_stored_pids(pid_file)
    running_pids = {name: is_pid_running(pid) for name, pid in stored.items()}
    api_health = fetch_api_health(cfg)
    api_active = api_health is not None
    monitor_active = running_pids.get("monitor_pid", False)

    if api_active and (monitor_active or not stored):
        overall_status = "running" if monitor_active else "degraded"
    elif api_active or any(running_pids.values()):
        overall_status = "degraded"
    else:
        overall_status = "stopped"

    return {
        "status": overall_status,
        "api_active": api_active,
        "monitor_active": monitor_active,
        "api_health": api_health,
        "health_url": get_health_url(cfg),
        "dashboard_url": get_dashboard_url(cfg),
        "tracked_pids": stored,
        "running_pids": running_pids,
        "data_dir": str(cfg.data_dir),
        "database_path": str(cfg.database_path),
    }


def open_dashboard(*, settings: Settings | None = None) -> None:
    """Start background service if offline and open the web dashboard."""
    cfg = settings or get_settings()
    if not is_api_running(cfg):
        print("[*] USB Analyzer is not currently running. Starting it now...")
        start_service(open_browser=False, settings=cfg)

    dashboard_url = get_dashboard_url(cfg)
    print(f"[*] Opening USB Analyzer Dashboard at {dashboard_url} ...")
    open_dashboard_in_browser(cfg)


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
    elif cmd in ("open", "open_dashboard", "dashboard"):
        open_dashboard()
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
            print(f"Monitor Active:          {status_info['monitor_active']}")
            print(f"Tracked PIDs:            {status_info['tracked_pids']}")
            print(f"Running PIDs:            {status_info['running_pids']}")
            print(f"API Health:              {status_info['api_health']}")
            print(f"Dashboard URL:           {status_info['dashboard_url']}")
            print(f"Database Path:           {status_info['database_path']}")


if __name__ == "__main__":
    main()
