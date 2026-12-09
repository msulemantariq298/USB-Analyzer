# 11 — Phase K Windows & Linux Deployment Remediation Report

## Issues Addressed (`deploy-packaging-engineer` + `config.py:306` fix)
- **Windows Packaging & Scripts (`deploy/windows/*`, `start_usb_analyzer.bat`, `core/config.py:306`):**
  - Updated schema guard from `< 3` to `< 4` in `UsbAnalyzerDeploy.psm1`.
  - Fixed IPv6 loopback URL bracketing (`[::1]`) in BOTH `deploy/windows/install_service.ps1` (`http://[${urlHost}]:${ApiPort}`) AND `code/usb_analyzer/core/config.py:306`.
  - Updated Session-0 HID wording in `install_service.ps1` (`DEGRADED`).
  - Implemented `Save-UATaskXmlSnapshots`, `Restore-UATaskXmlSnapshots`, `usb_analyzer_layout.cmd` backup/restore in `preinstall.ps1`/`post_install.ps1`, and Uninstall registry snapshotting + `[Run]` `PostInstallSucceeded` gating in `usb_analyzer.iss`.
  - Added `--print-epoch` / `--since` freshness + PID liveness checks (`deploy_helpers.py`, `launcher_check.py`, `start_usb_analyzer.bat`), exported `USB_ANALYZER_SERVICE_MANAGED=true` in layout generation, and added `usb_analyzer` import smoke checks in `bootstrap_venv.ps1`.
- **Linux Deployment (`deploy/linux/*`):**
  - Updated schema guard from `< 3` to `< 4` in `deploy/linux/install.sh` and extended smoke imports to include `usb_analyzer`.
  - Reordered `install.sh` to snapshot and validate `ENV_FILE`, `INSTALL_CONF`, systemd units, and udev rules before stopping services or overwriting live config; updated `rollback()` to restore all snapshotted files and reload systemd/udev cleanly.
  - Exported `USB_ANALYZER_SERVICE_MANAGED=true` in `deploy/linux/usb-analyzer.env.in` and replaced `grep | xargs` env parsing with Python key/value loading (`LF` line endings enforced).
- **Clean VM Acceptance Procedures:** Documented executable Windows & Linux VM verification checklists in [`deploy/ACCEPTANCE.md`](../../deploy/ACCEPTANCE.md).

## Verification & Honest Environment Status
- **Verified Static & Isolated Packaging:** `41 passed in 27.75s` (`test_deploy_static.py`, `test_deploy_packaging.py`), `bash -n` Exit `0`, zero CRLF in `deploy/linux/*`, PowerShell AST `9` files `0` errors, `ruff` Exit `0`.
- **Remaining Environment-Blocked:** Actual Inno Setup (`ISCC.exe`) compile/install/rollback and real Linux `systemd`/`udev`/`udisks2 0700` VM runs remain `NOT_TESTED_ENVIRONMENT`.
