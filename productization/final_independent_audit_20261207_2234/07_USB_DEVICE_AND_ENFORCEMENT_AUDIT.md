# 07 — USB Device Discovery, UASP Identity, HID/BadUSB, and Policy Enforcement Audit

## 1. Windows Device Discovery, SetupAPI, UASP & Volume Mapping

### Verified Improvements (`ISS-PERF-01`, `ISS-FUNC-03`)
- `_NativeSetupApiBackend` (`windows.py:257-783`) enumerates `("USB", "USBSTOR", "SCSI", "HID")` using SetupAPI + `CM_Get_Parent` (`_MAX_ANCESTOR_HOPS = 8`), falling back explicitly to `_collect_wmi_inventory()` when `InventoryStatus` is `API_UNAVAILABLE`, `ACCESS_DENIED`, `DEVICE_QUERY_FAILED`, or `PARTIAL` (`windows.py:1369-1410`), and raising `InventoryEnumerationError` (`1429-1434`) to prevent false unplug floods in `monitor.py`.
- `api/main.py:352-358` stores `runtime.last_inventory_error` for `/capabilities`.
- `_probe_cfgmgr32_status` (`policy/enforcement.py:27-106`) prevents spurious `Code 50` errors by detecting `"started"` before calling `pnputil /enable-device`.

### Remaining Windows & UASP Defects (`AUD-WIN-001`)
1. **Uncanonicalized Auto-Block on UASP Drives (`storage_scanner/service.py:531-532`):** `DeviceMonitor._schedule_storage_scans` schedules `StorageScanService` using child volume ID (`SCSI\DISK...` for UASP, `USBSTOR\...` for Mass Storage). `StorageScanService._scan` invokes `policy_engine.block_threat(device_id=device_id, ...)` **without canonicalizing `SCSI\DISK...`**, causing `WindowsPnpUtilBlocker` (`enforcement.py:333-336`) to fail with `EnforcementStatus.UNAVAILABLE`.
2. **Quarantine C5 UASP ID Mismatch (`api/main.py:399, 415, 1361, 1492` vs `quarantine.py:625`):** `POST /storage/scan` persists `file_scans.device_id` as `SCSI\DISK...`, whereas `POST /quarantine` runs `_ensure_enforceable_device_id()`, overwriting `req.device_id` to parent `USB\VID_...` when live (`_find_recorded_analysis` fails matching `SCSI\DISK...`), or returning HTTP `400` once blocked because the child devnode vanished and `windows.py:982-1003` (`child_device_ids`) omits `SCSI\DISK` and `USBSTOR\` IDs on the parent!
3. **Narrow Short-Circuit Canonicalization:** `api/main.py:415` returns early whenever `is_enforceable_usb_device_id(raw)` is True, skipping canonicalization for `USBSTOR\...` and `USB\...&MI_xx`; `POST /policy/whitelist` (`1858-1898`) never canonicalizes `entry.device_id`.
4. **Whitelist Reconciliation Failures (`policy/engine.py:533-536, 1124-1139`, verified in `probe_final`):**
   - Callers of `block_threat` omit `serial_number` in `details`, storing `"serial_number": None` in `_blocked`; adding a serial-bound whitelist rule yields `reconcile_results=[]` (fails to unblock).
   - `_disable()` persists both canonical parent and `alternate_device_ids` (`SCSI\DISK...`) into `_blocked`; adding a `device_id` whitelist rule unblocks `USB\...` while leaving `SCSI\DISK...` orphaned in `_blocked` (or generating false warnings).
5. **NTFS Folder Mount Points Broken (`windows.py:678-688`, `api/main.py:384-392`, `scanner.py:922, 942-946`, `quarantine.py:308`):** `GetVolumePathNamesForVolumeNameW` returns NTFS folder mount paths (e.g. `C:\mnt\usb\`), which are dropped by `vol_path.drive.casefold() == system_drive` (`"c:"`) and rejected everywhere by `_is_reparse_point()` checking `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`) without inspecting `IO_REPARSE_TAG_MOUNT_POINT`.
6. **Edge Enumeration / Fallback Gaps:** `windows.py:501-508` treats `GetLastError() == 0` loop termination without `ERROR_NO_MORE_ITEMS` as clean `NO_DEVICES` without WMI fallback; WMI fallback (`1167-1172`) drops `SCSI\DISK` nodes if `GetDeviceProperties` fails; `service.py:585` (`_terminate_pid_tree`) uses Win32 `TerminateProcess`, bypassing `monitor.py` `finally:` heartbeat `"stopped"` & spool flush; `enforcement.py:298-328` `_verify_device_state` fallback parses English-only `pnputil /enum-devices` text, and `enforcement.py:83` inspects `subprocess.run.__module__`.

---

## 2. Linux Device Discovery & Enforcement (`NEW-04`, `NEW-11`, `AUD-LINUX-001`)

### Source Fixes Verified (`NEW-04`, `NEW-11`)
- **`_list_devices_pyudev()` (`linux.py:1266-1301`):** Fixed — passes `sys_path` (`dev.sys_path`) directly and `_collect_sysfs_interfaces` (`368-415`) checks direct child interfaces before falling back to `root.parent` for flat test fixtures (`_interface_dirs` uses `_LINUX_INTERFACE_RE` preventing `1-1` / `1-10` collision).
- **`_block_matches_device` & DM/LUKS Stack (`linux.py:596-743`):** Fixed — `_block_matches_device` compares exact stripped names (`dm-10 != dm-1`, though `_block_matches_device` is dead in production); `resolve_usb_block_stack` attributes encrypted/LVM/md holders using exact `major:minor` and requires **all** slaves to belong to the USB subtree (`mixed_block_holders` separated).
- **Sysfs `authorized` Honesty (`linux.py:833-838`):** Unreadable `authorized` now reports `"Unknown"` rather than `"Authorized"`, and `LinuxSysfsBlocker` (`enforcement.py:446-544`) cleanly maps `PermissionError -> BLOCK_REQUIRES_ELEVATION` / readback -> `BLOCKED_ACTIVE_PORT` / `UNVERIFIED`.
- **Capability Truth (`linux.py:1091-1131`):** `probe_linux_discovery_capability` downgrades to `DEGRADED` when mountinfo, sysfs, `pyudev`, or `/dev/input/event*` nodes are unreadable (`detail` minor quirk: statically says `interval polling` even when `pyudev` is present because `stats.netlink_events` starts `False`). Note `wait_for_change` (`1216-1229`) returns `False` immediately without sleeping if `monitor is None` and `stop_event is None`.

### Critical Linux Verification Blockers (`ISS-XPLAT-01`, `AUD-LINUX-001`)
1. **Zero Real Kernel Execution (`NOT_TESTED_ENVIRONMENT`):** Linux `sysfs`, `pyudev` netlink, `evdev`, `udisks2`, and `LinuxSysfsBlocker` have NEVER executed on a Linux kernel (CI ubuntu-latest omits `--extra linux`).
2. **`LinuxEvdevBackend` Defects (`hid_detector/detector.py:576-846`, `ISS-CRIT-04`):** Uses `0.5s` polling instead of `pyudev`/wake pipe; line `757` discards hotplug `permission_denied`; lines `782-795` set `_status="ERROR"` and permanently exit `_read_loop` (`break`) when `select()` raises `(OSError, ValueError)` with `dead_fds == []` (e.g. unplugged device before `fd < 0` or `EINTR`); `dead_fds` cleanup omits `_devices`/`_device_id_cache`; `get_status()` (`839-846`) omits `self._thread.is_alive()`.

---

## 3. HID / BadUSB & Self-Lockout Safety (`AUD-SEC-003`, `AUD-HID-001`)

- **Confirmed Safe Improvements:** Startup `_enroll_console_baseline` (`monitor.py:441, 511-561`) runs before device evaluation (`DEFAULT_BALANCED_PERIPHERAL_CATEGORIES` includes `"Human Interface Device (HID)"`); `KeystrokeDynamicsTracker` (`tracker.py:162-238`) ignores auto-repeat, gates speed-only events below alert, requires `is_robotic` (`std_dev <= 8ms` / `cv <= 0.20`) or sustained extreme bursts with distinct-key diversity, and restricts `BALANCED` auto-block to `newly_attached` devices within 120s (`engine.py:953-957`); `hDevice == 0` stays isolated to `"SOFTWARE\\UNATTRIBUTED_INPUT"`; **zero plaintext keylogging** exists anywhere.
- **Unresolved Vulnerabilities:**
  1. **`A10-04` (`AUD-SEC-003`):** `POST /devices/block` (`api/main.py:1082`) sets `operator_action=True`, bypassing `protect_initial_console_hid` without requiring `confirm_console_hid=True` (`probe_final`: `HTTP 200`, calls blocker on enrolled keyboard).
  2. **`detect_spoofed_identity()` Prefix Bypass (`fingerprint.py:68-78, 417-420`, `AUD-HID-001`):** Checking `is_synthesized_serial(fingerprint.serial_number)` allows an attacker hardware descriptor presenting `"port:1"`, `"bus:0"`, `"synthesized:x"`, or `"a&b&c"` to skip spoof comparison against serial-bound whitelist entries (and causes Windows vs Linux asymmetry for unserialized clones).
  3. **Windows HID Tracker Leak & Session-0 Text (`detector.py:465, 540, 985-991, 1144-1148`):** Windows `RawInputBackend` keys `_trackers_by_device` by `"HID\\..."` `device_path`, while `unregister_hid_device` pops `"USB\\..."` `device_id`, leaking per-device Windows trackers until 256-entry `.clear()`. `detector.py:540` still instructs admins to launch nonexistent `"interactive desktop HID helper"`. `WindowsRawInputBackend` `wndproc` (`262-573`) has **0%** runtime execution in default CI tests.
