"""Launcher health/status helper for start_usb_analyzer.bat and stop_usb_analyzer.bat.

Run with the application's virtualenv interpreter and ``PYTHONPATH=<root>\\code`` so the same
``Settings`` resolution as the API/monitor is used (USB_ANALYZER_DATA_DIR from the launcher
layout, .env files, defaults).  Never opens a browser and never mints credentials.

Modes:
  --quick            exit 0 if the API health endpoint answers within ~2 s, else 1
  --expect-running   wait for API health (database_ok) and a fresh monitor heartbeat
  --expect-stopped   exit 1 if the API still answers or tracked processes are alive
  --print-log-dir    print the resolved log directory
  --print-epoch      print current UTC Unix epoch seconds (for --since)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deploy_helpers
from usb_analyzer.core.config import get_settings


def _log_files(log_dir: Path) -> list[str]:
    names = (
        "usb-analyzer-api.log",
        "api.boot.log",
        "api.task.log",
        "monitor.log",
        "monitor.boot.log",
        "monitor.task.log",
    )
    return [str(log_dir / name) for name in names]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="launcher_check")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--quick", action="store_true")
    mode.add_argument("--expect-running", action="store_true")
    mode.add_argument("--expect-stopped", action="store_true")
    mode.add_argument("--print-log-dir", action="store_true")
    mode.add_argument("--print-epoch", action="store_true")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--since", type=float, default=0.0)
    args = parser.parse_args(argv)

    if args.print_epoch:
        print(int(time.time()))
        return 0

    cfg = get_settings()
    health_url = f"{cfg.api_base_url.rstrip('/')}{cfg.api_prefix.rstrip('/')}/health"

    if args.print_log_dir:
        print(cfg.log_dir)
        return 0

    if args.quick:
        if deploy_helpers._fetch_health(health_url, timeout=2.0) is None:
            return 1
        heartbeat = deploy_helpers._read_heartbeat(cfg.database_path)
        if deploy_helpers.heartbeat_is_fresh(heartbeat, max_age=30.0):
            return 0
        from usb_analyzer.service import get_service_status

        return 0 if get_service_status(settings=cfg).get("monitor_active") else 1

    if args.expect_stopped:
        from usb_analyzer.service import get_service_status

        st = get_service_status(settings=cfg)
        still_up = bool(st["api_active"] or any(st["running_pids"].values()))
        print("[CHECK] Post-stop status:", json.dumps({k: st[k] for k in ("status", "api_active", "running_pids")}))
        if still_up:
            print(
                "[ERROR] USB Analyzer processes remain active. Processes started by the elevated Scheduled Tasks "
                "can only be stopped from an Administrator prompt (or deploy\\windows\\uninstall_service.ps1)."
            )
            return 1
        print("[OK] USB Analyzer background processes are stopped.")
        return 0

    # --expect-running
    deadline = time.monotonic() + args.timeout
    health = None
    while time.monotonic() < deadline:
        health = deploy_helpers._fetch_health(health_url, timeout=2.0)
        if health is not None and health.get("database_ok") is True:
            break
        time.sleep(0.5)
    else:
        print(f"[ERROR] API health endpoint {health_url} did not report a healthy database.")
        print("        Logs:", ", ".join(_log_files(cfg.log_dir)))
        return 1

    monitor_ok = False
    heartbeat = None
    while time.monotonic() < deadline + 15.0:
        heartbeat = deploy_helpers._read_heartbeat(cfg.database_path)
        if deploy_helpers.heartbeat_is_fresh(heartbeat, since_epoch=args.since, max_age=30.0):
            monitor_ok = True
            break
        time.sleep(1.0)
    print("[CHECK]", json.dumps({"health_url": health_url, "api_health": health, "monitor_heartbeat": heartbeat}))
    if not monitor_ok:
        print("[ERROR] The device monitor has not published a fresh heartbeat.")
        print("        Logs:", ", ".join(_log_files(cfg.log_dir)))
        return 1

    from usb_analyzer.core.capabilities import is_process_admin

    if not is_process_admin() and cfg.policy_mode != "audit_only":
        print("[NOTE] This launcher is not elevated: pnputil port blocking requires the elevated Scheduled Tasks or an Administrator prompt.")
    print(f"[OK] USB Analyzer is online (data: {cfg.data_dir}, logs: {cfg.log_dir}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
