# 09 — Phase E Windows/Linux Platform, HID & Policy Lifecycle Report

## Issues Addressed (`platform-hid-engineer`)
- **`AUD-WIN-001` (UASP Identity, Whitelist Reconcile, Cooperative Shutdown, Localized `pnputil`):**
  - Updated `code/usb_analyzer/policy/engine.py`, `policy/store.py`, `device_monitor/monitor.py`, and `device_monitor/windows.py`:
    - `StorageScanService` schedules UASP `SCSI\DISK` storage scans under resolved canonical `USB\VID_...` parent ID (`_storage_scan_target_id`).
    - `PolicyEngine.block_threat()` / `_disable()` canonicalize child IDs to physical `USB\VID_...` parent, store `canonical_device_id`, `alternate_device_ids`, and `serial_number` across all linked IDs, and enforce on the physical parent.
    - `PolicyEngine.reconcile_whitelist_entry()` evaluates primary `device_id`, `alternate_device_ids`, `serial_number`, and `(vendor_id, product_id)`, deduplicates by canonical unblock target, and passes `alternate_device_ids` to `unblock_device_result()` / `forget_blocked_device()` so zero orphaned `SCSI\DISK` entries remain.
  - Added cooperative shutdown signaling (`stop_signal_path`, `write_stop_signal`, `clear_stop_signal`, `watch_stop_signal`) in `core/process_lifecycle.py` & `usb_analyzer/service.py` with bounded `1.5s` grace wait before falling back to `_terminate_pid_tree()` (`TerminateProcess`).
  - Updated `policy/enforcement.py` to prioritize `cfgmgr32` status bitmasks and locale-neutral `pnputil` Win32 exit codes (`5`, `3010`, `1641`, `259`, `1168`, `2`) over English regexes.
- **`AUD-LINUX-001` (`ISS-CRIT-04` / `ISS-XPLAT-01/04` — Code Fixed, Runtime `NOT_TESTED_ENVIRONMENT`):**
  - Updated `LinuxEvdevBackend._read_loop()` (`hid_detector/detector.py`) to prune only dead FDs on `select()` `(OSError, ValueError)` (ignoring `EINTR`), integrate `os.pipe()` wake FD + optional `pyudev.Monitor` FD in `select()`, and report `permission_denied` counts accurately in `DEGRADED` status.
  - Fixed `LinuxUdevProvider.wait_for_change()` (`device_monitor/linux.py`) to block cleanly on `stop_event.wait(timeout)` whenever `monitor is None`.
- **`AUD-HID-001` (`fingerprint.py`, `hid_detector/detector.py`) & `PolicyEngine.is_protected_console_hid`:**
  - Hardened `detect_spoofed_identity()` (`_WIN_SYNTH_INSTANCE_RE`) so reserved prefixes (`port:`, `bus:`, `synthesized:`) and arbitrary `&` strings cannot bypass serial-bound `(VID, PID)` checks while preserving twin-unit support (`ISS-CRIT-02`).
  - Fixed Session-0 copy (removing nonexistent `"interactive desktop HID helper"`) and added bounded TTL + LRU eviction and disconnect cleanup on `WindowsRawInputBackend._device_cache` & `BadUsbDetector._trackers_by_device`.
  - Updated `PolicyEngine.is_protected_console_hid()` to resolve alternate and child device IDs consistently.

## Verification Scope & Honest Environment Boundary
- **Mocked / Automated Verification:** `152 passed, 1 skipped in 28.35s` (10-file suite) and `247 passed, 1 skipped in 42.40s` (14-file suite) + `30` capability tests + `10` cross-platform tests + `8` volume mapping tests; `ruff` clean; Windows `mypy` clean; Linux `mypy` clean in all 12 owned files.
- **Unverified Environments (`NOT_TESTED_ENVIRONMENT`):** Real Linux kernel (`evdev`/`pyudev`/`sysfs`/`systemd`), live desktop `WM_INPUT` (`USB_ANALYZER_LIVE_HID_TESTS=1` skipped intentionally), and physical UASP/pnputil hardware disabling (`DryRun`/mocked).
