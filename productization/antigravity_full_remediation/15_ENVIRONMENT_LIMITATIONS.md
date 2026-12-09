# Environment & Hardware Limitations (`NOT_TESTED_ENVIRONMENT` / `ACCEPTED_LIMITATION`)

This document records every operational domain that **cannot be verified solely inside automated Windows 11 CI/development runs**, matching the conservative status classification in [04_MASTER_ISSUE_LEDGER.json](file:///d:/NUST/Third%20Semester/Information%20Security/Project/USB-Analyzer/productization/antigravity_full_remediation/04_MASTER_ISSUE_LEDGER.json).

---

## 1. Domains Marked `NOT_TESTED_ENVIRONMENT` (12 Ledger Rows)

1. **Linux Kernel, `udev`, `pyudev`, `sysfs`, `udisks2`, & `evdev` Runtime (`AUD-LINUX-001`, `ISS-CRIT-04`, `ISS-XPLAT-01`, `ISS-XPLAT-02`, `ISS-XPLAT-03`, `ISS-XPLAT-04`, `NEW-04`, `NEW-08c`)**
   - **Verified on Windows host:** `mypy --platform linux usb_analyzer` (`41 source files`, `EXIT=0`), Git Bash syntax checks (`build_wheelhouse.sh`, `install.sh`, `uninstall.sh` — `EXIT=0`), `0` CRLF bytes in `deploy/linux/`, and mocked unit suites (`test_hid_detector.py`, `test_linux_sysfs_tree.py`, `test_cross_platform_capabilities.py`, `test_deploy_packaging.py`).
   - **Not tested:** Live Linux kernel device attachment via `pyudev`, `systemd` unit startup (`ProtectSystem=strict`, `ReadWritePaths`, `SupplementaryGroups=input`, `RestrictAddressFamilies=AF_NETLINK`), udisks2 `/run/media/<user>` ACL visibility across mount namespaces, `dm-10` / LUKS block mapping, and live `/dev/input/event*` hardware capture.
   - **Impact on verdict:** Blocks Linux production sign-off until executed on a real Linux host (`deploy/ACCEPTANCE.md`).

2. **Installers, Upgrade Rollback & Scheduled Service Lifecycle (`AUD-DEPLOY-001`, `ISS-DEP-01`, `NEW-08`, `NEW-08a`)**
   - **Verified on Windows host:** PowerShell AST parsing (`9` files, `0` errors), wheel build/clean-venv install/import (`usb-analyzer 0.2.0`), schema `v4` guard updates in `UsbAnalyzerDeploy.psm1` and `install.sh`, and unit tests in `test_deploy_packaging.py` / `test_launcher_check.py`.
   - **Not tested:** Live Inno Setup compilation (`ISCC.exe` not installed on build host), interactive elevated Windows installer/upgrade/uninstall execution on a clean VM, and `install.sh` / `uninstall.sh --purge-data` execution on a Linux VM.
   - **Impact on verdict:** Blocks installer/deployment package sign-off until validated on clean target Windows and Linux VMs.

---

## 2. Domains Marked `PARTIAL` Due to Physical Hardware / Benchmark Boundaries (21 Ledger Rows)

1. **Physical USB / UASP Hardware & Live Multi-Locale Windows PnP Enforcement (`AUD-WIN-001`, `ISS-FUNC-02`)**
   - Code fixes for UASP `SCSI\DISK` canonicalization, `/storage/scan` -> `/quarantine` identity preservation, whitelist unblocking, cooperative shutdown, and multi-locale `pnputil`/`cfgmgr32` error parsing passed all mocked/API tests in `797 passed`.
   - Physical UASP enclosure hot-plug and live localized `pnputil.exe` / `CM_Disable_DevNode` execution require physical hardware and non-English Windows OS UI packs.

2. **Physical BadUSB Hardware & Live Desktop Keyboard Hooks (`AUD-HID-001`, `ISS-CRIT-03`)**
   - `tests/test_hid_detector.py:393` (`USB_ANALYZER_LIVE_HID_TESTS=1`) is explicitly opt-in so tests never hook the operator's real desktop keyboard; simulated BadUSB injection payloads and `WindowsRawInputBackend` ctypes signatures/parsers passed unit tests.
   - Real hardware keystroke injection dongles remain unattached and untested.

3. **Performance / Scalability Benchmarking (`AUD-PERF-001`, `ISS-PERF-02`, `ISS-PERF-03`, `ISS-ARCH-02`, `A11-02`)**
   - Critical async event-loop blockers (SQLite scan, CSP hashing/caching, startup `purge_older_than` -> `asyncio.to_thread`, `/summary` quarantine SQL `COUNT(*)`) are resolved and verified.
   - `GET /api/v1/summary` still scans up to `store.list(limit=10000)` in Python for alert summaries, and no fresh `hyperfine`/load benchmark against the pre-remediation baseline was run.

4. **Windows Unprivileged Symlink Creation (`test_storage_scanner.py` `[2]`, `test_linux_sysfs_tree.py` `[4]`)**
   - Standard non-admin Windows shells lack `SeCreateSymbolicLinkPrivilege` (`[WinError 1314]`), causing `6` symlink tests to skip (`2` in storage scanner where junction tests also run; `4` in `test_linux_sysfs_tree.py`). Running tests from an elevated or Developer-Mode shell enables these checks.

---

## 3. Accepted Architectural Limitations (`ACCEPTED_LIMITATION`, 3 Ledger Rows)

- **`ISS-FUT-02` (Session-0 HID Inspection):** When `USBAnalyzerMonitor` runs under Windows Session 0 (`-RunAsSystem`), Win32 `WM_INPUT` cannot observe desktop keystroke timing; capabilities and docs now accurately report `DEGRADED` and recommend the interactive logon task.
- **`ISS-FUT-03` (Linux Pre-Driver Blocking):** `99-usb-analyzer.rules` performs post-enumeration `/sys/bus/usb/devices/<port>/authorized=0` unbinding rather than setting root-hub `authorized_default=0` to avoid locking out keyboards/mice on default installs; docs now disclose this honestly (`docs/CAPABILITY_MATRIX.md`).
- **`ISS-SEC-01` (Post-Enumeration Race Window):** User-mode USB enforcement (`CM_Disable_DevNode` / `authorized=0`) occurs after OS PnP enumeration rather than via an in-kernel WDM/USBGuard pre-enumeration filter driver, explicitly documented as a scope boundary in `docs/SECURITY_THREAT_MODEL.md`.
