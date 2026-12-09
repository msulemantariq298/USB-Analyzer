# USB Analyzer Clean VM Acceptance Procedures

Run these procedures only inside disposable Windows / Linux test VMs (never against a developer workstation or production host).

---

## 1. Windows Clean VM Acceptance (Windows 10/11 x64)

### Prerequisites
- Clean Windows 10/11 x64 VM with 64-bit Python 3.11+ installed for all users under `C:\Program Files\Python3xx\`.
- Staged bundle (`dist\usb-analyzer-win64\`) or compiled Inno Setup installer (`dist\usb-analyzer-setup-*.exe`).

### A. Fresh Install & Launcher Verification
1. Run `usb-analyzer-setup-<version>.exe` as Administrator and keep the **Run USB Analyzer automatically at logon** task selected.
2. Verify installation artifacts:
   - `%ProgramFiles%\USB Analyzer\usb_analyzer_layout.cmd` exists and contains:
     - `USB_ANALYZER_LAYOUT_MODE=scheduled-tasks`
     - `USB_ANALYZER_LAYOUT_DATA=localappdata`
     - `USB_ANALYZER_SERVICE_MANAGED=true`
   - `%LOCALAPPDATA%\USBAnalyzer\` (of the interactive desktop user, even under UAC over-the-shoulder elevation) contains `usb_analyzer.db`, `.api_token`, `logs\`, `backups\`, `quarantine\`, `spool\`.
   - `schtasks /Query /TN USBAnalyzerAPI` and `schtasks /Query /TN USBAnalyzerMonitor` exist and are Running.
3. Verify SQLite schema version is `4`:
   - `"%ProgramFiles%\USB Analyzer\code\.venv\Scripts\python.exe" "%ProgramFiles%\USB Analyzer\deploy\common\deploy_helpers.py" schema-version --db "%LOCALAPPDATA%\USBAnalyzer\usb_analyzer.db"` -> `"user_version": 4`.
4. Verify `start_usb_analyzer.bat --open` and `stop_usb_analyzer.bat`:
   - Confirm `start_usb_analyzer.bat --open` passes `--since <epoch>` to `launcher_check.py --expect-running`, waits for a fresh monitor heartbeat, and opens the dashboard using a one-time `#launch=` ticket.
   - Run `stop_usb_analyzer.bat` from an elevated prompt and verify both tasks and processes stop (`--expect-stopped` exits `0`).

### B. IPv6 Loopback & Session-0 Capability Checks
1. Re-run `install_service.ps1 -RepoRoot "%ProgramFiles%\USB Analyzer" -UseLocalAppData -ApiHost ::1 -ApiPort 8000` (once `core/config.py` IPv6 bracketing is present):
   - Confirm the health URL built by `install_service.ps1` is `http://[::1]:8000/api/v1/health`.
2. Re-run `install_service.ps1 -RepoRoot "%ProgramFiles%\USB Analyzer" -UseLocalAppData -RunAsSystem`:
   - Confirm the warning explicitly states `DEGRADED` (not `UNAVAILABLE`) for Session-0 Raw Input HID timing capture.

### C. Upgrade & Forced Atomic Rollback Verification
1. Record baseline state before upgrade:
   - `schtasks /Query /TN USBAnalyzerAPI /XML ONE > C:\Temp\api_before.xml`
   - Copy `%ProgramFiles%\USB Analyzer\usb_analyzer_layout.cmd` to `C:\Temp\layout_before.cmd`.
   - Record `DisplayVersion` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8C9129E6-6C21-4E53-9B3C-6E299E13A420}_is1`.
2. Simulate a post-install failure during upgrade (e.g., pass a broken manifest or force `post_install.ps1` failure after `install_service.ps1` mutates tasks/layout):
   - Verify `post_install.ps1` restores `code\usb_analyzer`, `code\.venv`, `usb_analyzer_layout.cmd` (byte-for-byte equal to `C:\Temp\layout_before.cmd`), Scheduled Task XMLs (matching `C:\Temp\api_before.xml`), and the pre-upgrade SQLite backup if `user_version` changed.
   - Verify Inno Setup (`usb_analyzer.iss`) restores the previous `DisplayName` / `DisplayVersion` in Uninstall metadata and skips `[Run]` launch.

### D. Uninstall Verification
1. Uninstall without choosing data purge -> confirm Scheduled Tasks and `%ProgramFiles%\USB Analyzer` are removed while `%LOCALAPPDATA%\USBAnalyzer` (DB, backups, quarantine, logs) is preserved.
2. Reinstall and uninstall choosing **Yes** to purge -> confirm `%LOCALAPPDATA%\USBAnalyzer` is deleted cleanly.

---

## 2. Linux Clean VM Acceptance (Ubuntu 24.04 / Debian 12 / Fedora 40)

### Prerequisites
- Clean Linux VM (`systemd` + `udev` + Python 3.11+ + `python3-venv`).
- Optional offline wheelhouse built on matching distro/arch via `./deploy/linux/build_wheelhouse.sh`.

### A. Fresh Install & Hardening Verification
1. Run `sudo ./deploy/linux/install.sh` (or with `--wheelhouse <dir>`).
2. Verify installation artifacts:
   - `/etc/usb-analyzer/usb-analyzer.env` contains `USB_ANALYZER_SERVICE_MANAGED=true` and `0640` permissions (`root:usb-analyzer`).
   - `/etc/usb-analyzer/install.conf` lists the active `INSTALL_DIR`, `DATA_DIR`, `LOG_DIR`, `CONFIG_DIR`, `SYSTEMD_DIR`, `UDEV_RULES_PATH`.
   - `/opt/usb-analyzer/current` points to the active release under `/opt/usb-analyzer/releases/`.
   - `systemctl is-active usb-analyzer-api usb-analyzer-monitor` reports `active` for both.
   - `/api/v1/health` returns `database_ok: true` and SQLite `PRAGMA user_version` equals `4`.
3. Verify the printed `launch-url` command safely parses `/etc/usb-analyzer/usb-analyzer.env` (even if values contain spaces, quotes, or `*` characters) without `xargs` or shell expansion.

### B. Atomic Staging & Forced Rollback Verification
1. Customize `/etc/usb-analyzer/usb-analyzer.env` (e.g. a comment or non-default value) and snapshot checksums of:
   - `/etc/usb-analyzer/usb-analyzer.env`
   - `/etc/usb-analyzer/install.conf`
   - `/etc/systemd/system/usb-analyzer-api.service`
   - `/etc/systemd/system/usb-analyzer-monitor.service`
   - `/etc/udev/rules.d/99-usb-analyzer.rules`
   - `readlink -f /opt/usb-analyzer/current`
2. Trigger a failed upgrade (e.g., inject a failure during migration or health check with `--api-port 8099`):
   - Confirm `install.sh` exits non-zero.
   - Confirm `usb-analyzer.env`, `install.conf`, both systemd unit files, udev rules, `current` symlink, and SQLite DB are all restored to their pre-upgrade checksums/targets, and the previous services are running again.

### C. Uninstall Verification
1. Run `sudo ./deploy/linux/uninstall.sh` -> confirm units, udev rules, and `/opt/usb-analyzer` are removed while `/var/lib/usb-analyzer`, `/var/log/usb-analyzer`, and `/etc/usb-analyzer` are preserved.
2. Run `sudo ./deploy/linux/uninstall.sh --purge-data --yes` -> confirm data, logs, config, and the `usb-analyzer` service account are removed.
