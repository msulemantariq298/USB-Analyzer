# USB Analyzer v0.2.0 — Hardware & Platform Validation Report

**Test Environment:** Windows 11 Home (x64, Python `3.14.7`, non-elevated standard user context unless noted).

---

## 1. Live Windows USB Enumeration Verification

Executed `_collect_devices_setupapi()` (primary Win32 SetupAPI + `cfgmgr32` path) and `WindowsDeviceInventoryService(use_setupapi=False)` (WMI COM STA fallback) on this physical machine:

- **Live Discovered Physical USB Devices (`3` identical across SetupAPI & WMI):**
  1. `USB\VID_1BCF&PID_2CED\01.00.00` — `Hy-UXGA(5)-Camera` (`Webcam`, `USB`, `serial_is_synthesized: false`)
  2. `USB\VID_8087&PID_0AAA\5&E5AA38C&0&10` — `Intel(R) Wireless Bluetooth(R)` (`Bluetooth Adapter`, `Bluetooth`, `serial_is_synthesized: true`)
  3. `USB\VID_0BDA&PID_0129\20100201396000000` — `Realtek USB 2.0 Card Reader` (`Card Reader`, `USB`, `serial_is_synthesized: false`)
- **Latency Comparison:** SetupAPI completed in **`30.86 ms`** vs **`4391.0 ms`** for WMI COM STA (**`142.3x` faster**).

---

## 2. Live `cfgmgr32` Enforcement Probe & OS Capabilities

- Verified `cfgmgr32` `CM_Locate_DevNodeW` / `CM_Get_DevNode_Status` status probing directly on connected camera instance `USB\VID_1BCF&PID_2CED\01.00.00`, returning `started` cleanly without requiring `pnputil.exe` elevation for read inspection.
- Verified `collect_system_capabilities()` on live host:
  - `os_platform`: `"windows"`, `is_admin`: `false`, `policy_mode`: `"balanced"`
  - `device_monitoring`: `ACTIVE` (`windows_setupapi`, `wmi_available: true`)
  - `storage_scanner`: `ACTIVE` (`yara-x` v1.25.0, **`21`** rules = `18` `.yar` + `3` built-in, **`7`** IOC hashes)
  - `hid_monitoring`: `INACTIVE` in standalone API process, transitioning dynamically via `monitor_heartbeat` (or `UNAVAILABLE` if monitor executes in Windows Session 0 under `SYSTEM`)
  - `enforcement`: `DEGRADED` (`pnputil.exe` detected at `C:\WINDOWS\system32\pnputil.EXE`; `can_block_ports: false` when unprivileged)
  - `antivirus_integration`: `DEGRADED` (`MpCmdRun.exe` detected at `C:\Program Files\Windows Defender\MpCmdRun.exe`, `integrated_in_scan_pipeline: false` when `USB_ANALYZER_HOST_AV_SCAN_ENABLED=false`)

---

## 3. Storage & HID Execution Coverage

- **`test_hid_detector.py` (11 tests passed):** Verified x64 ctypes `WindowsRawInputBackend` message-pump start/stop on live Windows Python `3.14.7`, `hDevice == 0` -> `"SOFTWARE\\UNATTRIBUTED_INPUT"` isolation, short `8`-key robotic burst detection, and Linux `evdev` hot-plug discovery mock.
- **`test_windows_volume_mapping.py` (8 tests passed):** Verified `USBSTOR`, UASP `SCSI\DISK` ancestor linking, and NTFS folder mount-point resolution.
- **Unprivileged Windows Symlink Skips (`2` skipped in `test_storage_scanner.py`):** Lines `106` & `150` skipped due to `[WinError 1314] A required privilege is not held by the client` (requires Windows Developer Mode or `SeCreateSymbolicLinkPrivilege`).

---

## 4. Linux Kernel Validation Status (Honest Constraint)

- Physical Linux kernel validation (`udev` netlink socket, `/sys/bus/usb/devices/*/authorized` sysfs kernel writes, `/dev/input/event*` hardware `evdev`, LUKS `/dev/mapper`, `systemctl`) could **not** run on this host because WSL (`HCS_E_SERVICE_NOT_AVAILABLE`) and Linux hardware are absent on this Windows 11 Home development machine.
- All Linux modules were exercised via isolated temporary sysfs/dm directory fixtures (`test_linux_monitor.py`, `test_cross_platform_capabilities.py`) and Git Bash `bash -n` syntax validation (`deploy/linux/*.sh`).
