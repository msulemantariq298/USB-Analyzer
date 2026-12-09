# USB Analyzer v0.2.0 — Historical Remediation Traceability Matrix (Superseded)

> [!WARNING]
> **Historical Snapshot — Superseded by `04_MASTER_ISSUE_LEDGER.json`.**
> This matrix was authored against an earlier remediation pass (`08_REMAINING_ISSUES_AND_TECHNICAL_DEBT.md`, 49 `ISS-*` IDs) and is **superseded** by [`productization/antigravity_full_remediation/04_MASTER_ISSUE_LEDGER.json`](antigravity_full_remediation/04_MASTER_ISSUE_LEDGER.json) (116 tracked ledger rows across `ISS-*`, `NEW-*`, `A10-*`, `A11-*`, and `AUD-*`).
>
> The original summary claim below (`40 / 49 Fixed & Verified`) was **inaccurate**: subsequent line-by-line code and runtime auditing recorded in `04_MASTER_ISSUE_LEDGER.json` found that only `18` of `116` baseline ledger rows passed outright at audit time (`50 PARTIAL`, `39 VERIFIED_FAIL`, `7 NOT_TESTED_ENVIRONMENT`, `2 ACCEPTED_LIMITATION`), and several implementation notes in this historical table are now obsolete (e.g., schema progressed from `v3` to `v4` with `9` tables; `QuarantineVault` commits `QUARANTINED`/`RESTORED` before unlinking; WebSocket auth uses `4401` rather than `1008` for session renewal; `deploy/linux/*.service.in` templates do not grant `ReadWritePaths=/sys`; and `report` / `documentation` drift was remediated separately).

| Legend | Meaning |
| :--- | :--- |
| **Fixed & Verified** | Historical status claimed in the prior pass (see `04_MASTER_ISSUE_LEDGER.json` for authoritative per-issue status). |
| **Implemented / Statically Verified (Host Limitation)** | Implemented in code/scripts and verified under mocked tests, PowerShell AST, or `bash -n`, with live Linux kernel / Inno Setup execution blocked by host environment. |
| **Delivered + Documented Scope Boundary** | Software/opt-in mitigation delivered where user-space permits; hardware/kernel/licensing requirement (`WDK`/`EV Cert`/Linux physical host) explicitly documented without overclaiming. |

---

## Historical Summary Claim (49 `ISS-*` IDs — Superseded, Do Not Cite as Current)
- **Historical Claimed `Fixed & Verified`:** `40` IDs *(inaccurate per subsequent audit; superseded by `04_MASTER_ISSUE_LEDGER.json`)*
- **Implemented / Statically Verified (`NOT_TESTED_ENVIRONMENT`):** `4` IDs (`ISS-XPLAT-01..03`, `ISS-DEP-01`)
- **Delivered + Documented Scope Boundary (`ACCEPTED_LIMITATION` / scope):** `5` IDs (`ISS-SEC-01`, `ISS-FUT-01..04`)

---

## 1. Critical Defects (`ISS-CRIT-01..04`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-CRIT-01` | Fresh `enforce` startup self-lockout | **Fixed & Verified** | Default `Settings.policy_mode = "balanced"` & `console_hid_self_protect = True` (`core/config.py`), wired to `PolicyEngine(..., protect_initial_console_hid=...)` (`api/main.py`, `windows.py`, `linux.py`), baseline HID safeguard (`monitor.py`) | `test_device_monitor.py`, `test_policy.py` |
| `ISS-CRIT-02` | `detect_spoofed_identity()` blocks legitimate twin units | **Fixed & Verified** | `expected_serials` set comparison across `(VID, PID)` rules in `device_monitor/fingerprint.py` | `test_fingerprint.py`, `test_device_monitor.py` |
| `ISS-CRIT-03` | `WindowsRawInputBackend` missing x64 `ctypes` signatures & execution tests | **Fixed & Verified** | Explicit `.argtypes`/`.restype` (`HMODULE`, `HWND`, `UINT`, `WPARAM`, `LPARAM`, `c_ssize_t`) in `hid_detector/detector.py` | `test_hid_detector.py` desktop message-loop start/stop tests |
| `ISS-CRIT-04` | `LinuxEvdevBackend` misses hot-plugged USB keyboards | **Fixed & Verified** | Dynamic `pyudev`/poll hotplug discovery & wake pipe inside `LinuxEvdevBackend` (`hid_detector/detector.py`) | `test_hid_detector.py` (`test_linux_evdev_backend_hotplug_discovery`), `test_cross_platform_capabilities.py` |

## 2. Security Vulnerabilities (`ISS-SEC-01..04`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-SEC-01` | Post-connection PnP race window & Linux `"pre-driver"` phrasing | **Delivered + Documented Scope Boundary** | SetupAPI + `cfgmgr32` (`30.86 ms`) speedup + WMI `Win32_DeviceChangeEvent` (`windows.py`), `pyudev` netlink (`linux.py`), truthful Windows PnP timing & Linux udev/sysfs notes (`capabilities.py`, `SECURITY_THREAT_MODEL.md`) | Live host `30.86 ms` measurement, `test_cross_platform_capabilities.py` |
| `ISS-SEC-02` | Permissive Windows DACLs (`BUILTIN\Users:(F)`) & token TOCTOU | **Fixed & Verified** | Shared `restrict_path_permissions()` (`core/config.py`) using `win32security` SIDs (`S-1-5-18`, `S-1-5-32-544`, owner, inheritance removed) + `icacls` fallback, POSIX `0700`/`0600` | `test_service.py`, `test_quarantine.py`, `test_database.py` |
| `ISS-SEC-03` | Omitted serial spoof bypass & `hDevice == 0` physical keyboard false blame | **Fixed & Verified** | `serial_omitted_or_placeholder` anomaly flag (`fingerprint.py`), `hDevice == 0` isolated to `"SOFTWARE\\UNATTRIBUTED_INPUT"` (`detector.py`) | `test_fingerprint.py`, `test_hid_detector.py` |
| `ISS-SEC-04` | Unauthenticated sensitive read endpoints, `"testserver"` in default Origin allowlist, missing port & session TTL | **Fixed & Verified** | All `16` sensitive GET + `12` POST + `3` DELETE + WS routes behind `AuthDep` (`api/main.py`), `"testserver"` gated to test opt-in, loopback scheme/port check & HMAC TTL (`session_token_ttl_seconds = 3600`) in `api/security.py`, `Blob` report fetch in `client.ts` | `test_api.py` (`401`/`403` + TTL + Origin port tests), `test_e2e_browser.py` |

## 3. Functional Gaps (`ISS-FUNC-01..05`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-FUNC-01` | `QuarantineVault` competing DDL & broken post-block/remapped-drive restore | **Fixed & Verified** | Removed DDL from `QuarantineVault`, delegated to `migrate_database()`, unlinks source before DB commit, checks `_is_reparse_point` & `_assert_no_intermediate_reparse` (including dangling symlinks & `target_dir` before `.resolve()`), supports `target_dir` cross-drive restore (`quarantine.py`, `api/main.py`, `QuarantineConfirmDialog.tsx`) | `test_quarantine.py`, `test_api.py` |
| `ISS-FUNC-02` | UASP `SCSI\DISK` unscanned & `USB\`/`USBSTOR\` split identity | **Fixed & Verified** | `CM_Get_Parent` & WMI ancestor resolution in `windows.py`, `_resolve_canonical_usb_id` in `monitor.py`, unified whitelist & `session_allows` matching in `policy/engine.py` | `test_windows_volume_mapping.py`, `test_device_monitor.py`, `test_policy.py` |
| `ISS-FUNC-03` | Unconditional `pnputil /enable-device` fails Code 50 on Win11 Home | **Fixed & Verified** | `_probe_cfgmgr32_status` (`CM_Locate_DevNodeW` / `CM_Get_DevNode_Status`) skips `/enable-device` when `started` & cleanly classifies `disconnected`/`missing` (`policy/enforcement.py`) | Live `cfgmgr32` test on connected device + `test_policy.py` |
| `ISS-FUNC-04` | Swallowed dialog errors, phantom `device_class`, prefilled `deviceId` serial, stale `Isolate` | **Fixed & Verified** | Rethrow failed modal actions + inline error banners (`App.tsx`, dialogs), `serial !== "N/A"` check, disabled repeat `Isolate` on quarantined files (`InspectionSection.tsx`) | `npx tsc --noEmit`, `npx biome check src`, `test_e2e_browser.py` |
| `ISS-FUNC-05` | Unwired `purge_older_than()`, missing backup/restore UI, global `app` in volume lookup, schema downgrade risk | **Fixed & Verified** | Startup retention purge + `POST /system/retention/purge`, `GET /database/backups`, `POST /database/restore`, `_resolve_mounted_volumes` per-runtime helper (`api/main.py`), `SettingsDialog.tsx` UI, `user_version > 3` `RuntimeError` guard (`migrations.py`), `capabilities.py` `schema_version >= SCHEMA_VERSION` check | `test_database.py`, `test_api.py`, `vite build` |

## 4. Detection Limitations (`ISS-DET-01..02`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-DET-01` | Encrypted/corrupt ZIPs returning `0/100 SAFE`, `CD001` offset `>8192`, missing `.tar`/OOXML/`>5 MiB`/ADS | **Fixed & Verified** | Encrypted ZIP/RAR/7z & corrupted/truncated `.zip`/`.tar` & `.iso`/`.img` classify as `unable_to_scan` / `partially_scanned` (not `informational` or `medium_suspicious`), `_HEADER_SAMPLE_BYTES = 36864` ISO fix, `.tar`/`.tgz`/OOXML member scan, tail YARA scan, Windows ADS scan (`signatures.py`, `analyzer.py`, `scanner.py`) | `test_signatures.py`, `test_storage_scanner.py` |
| `ISS-DET-02` | Bare PE API false positives & short BadUSB burst evasion | **Fixed & Verified** | Bare PE MZ + API rules in `usb_malware.yar:153-235` remain `"warning"` and classify below `confirmed_malicious` via `classify_file_risk_verdict()`; 8-key short robotic burst detection (`hid_detector/tracker.py`) | `test_signatures.py` (`SignedHelper.exe != confirmed_malicious`), `test_hid_detector.py` |

## 5. Architecture Weaknesses (`ISS-ARCH-01..03`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-ARCH-01` | API <-> Monitor split-brain policy mode, heartbeat & Session-0 HID visibility | **Fixed & Verified** | `DeviceMonitor._sync_policy_mode_from_store()` + `_publish_heartbeat()` -> `policy_settings` -> `capabilities.py` `_read_monitor_heartbeat()` propagating Session-0 `UNAVAILABLE` / live status | `test_cross_platform_capabilities.py` (`test_monitor_heartbeat_and_capabilities_sync`) |
| `ISS-ARCH-02` | `async def` FastAPI routes blocked by synchronous SQLite/WMI/scan/PDF calls | **Fixed & Verified** | Offloaded blocking endpoints & mutations via `asyncio.to_thread` + `scan_mutex` serialization (`api/main.py`) + `_state_lock` (`storage_scanner/service.py`) | `test_api.py`, `test_e2e_browser.py` |
| `ISS-ARCH-03` | Module import side-effect & global `app` coupling | **Fixed & Verified** | Per-request `app.state.runtime` + `_resolve_mounted_volumes` helper avoiding module-global `app` coupling (`api/main.py`), `reconfigure_for_tests()` clean isolation | `test_api.py` |

## 6. Performance Problems (`ISS-PERF-01..03`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-PERF-01` | `4.76s–6.85s` WMI polling & sync `_snapshot_volume()` blocking monitor | **Fixed & Verified** | Native SetupAPI + `cfgmgr32` enumeration + async `check_and_reschedule_async` (`windows.py`, `monitor.py`, `storage_scanner/service.py`) | Live host **`30.86 ms`** vs **`4391.0 ms`** WMI (`142.3x`), `test_storage_scan_service.py` |
| `ISS-PERF-02` | `/api/v1/capabilities` recompiles YARA-X per call (`191 ms`) | **Fixed & Verified** | Cached `SignatureEngine` & 15s-TTL `av_probe` on `ApiRuntime` passed to `collect_system_capabilities` | Live cached probe **`5.03 ms`** |
| `ISS-PERF-03` | Single-event SQLite commits (`92 ev/s`), index bypass, `10k` summary cap | **Fixed & Verified** | Atomic `EventStore.add_many` (`json_each` + `executemany`), SQLite v3 composite indexes (`idx_events_device_time`, `idx_events_sev_type_time`, `idx_quarantine_status_created`), full-DB `get_summary_counts()` + UI banner | `223.35 ms` / 2k events (`~8,955 ev/s`), `test_database.py`, `test_api.py` |

## 7. Reliability Issues (`ISS-REL-01..04`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-REL-01` | PID reuse termination risk & partial-death duplicate monitor | **Fixed & Verified** | `_is_verified_usb_analyzer_pid` checks process command line & fails closed on `AccessDenied`/`Error`, single-instance cleanup (`service.py`) | `test_service.py` |
| `ISS-REL-02` | Dual writer race on `monitor.log` & mid-scan unplug `WARNING` errors | **Fixed & Verified** | Dedicated `*.boot.log` stdout/stderr redirection (`service.py`), clean disconnect/read handling (`scanner.py`) | `test_service.py`, `test_storage_scanner.py` |
| `ISS-REL-03` | Backup leaving `-wal`/`-shm` sidecars & `restore_file` DB/unlink race | **Fixed & Verified** | WAL checkpoint + `DELETE` mode cleanup in `create_backup` (`database.py`); DB transitions strictly verify `.quar` integrity (`quarantine.py`) | `test_database.py`, `test_quarantine.py` |
| `ISS-REL-04` | Localized Windows `pnputil` text parsing false success | **Fixed & Verified** | Expanded multi-locale tokens & `cfgmgr32` `CM_Get_DevNode_Status` verification (`policy/enforcement.py`) | `test_policy.py` |

## 8. Cross-Platform Gaps (`ISS-XPLAT-01..04`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-XPLAT-01` | No live Linux kernel/hardware execution on Windows host | **Implemented / Statically Verified (Host Limitation)** | Explicit verification status banners across `README.md`, `CAPABILITY_MATRIX.md`, `DEPLOYMENT.md` | Mocked `test_linux_monitor.py`, `test_cross_platform_capabilities.py`, Git Bash `bash -n` |
| `ISS-XPLAT-02` | `systemd` `Environment=` overriding `EnvironmentFile=` | **Implemented / Statically Verified (Host Limitation)** | Re-ordered defaults BEFORE `EnvironmentFile=`, parameterized `--host`/`--port` in `usb-analyzer-api.service`, updated `install.sh` (`balanced`, `version < 3`, `systemd-analyze verify`) | Git Bash `bash -n` exit `0`, LF normalization |
| `ISS-XPLAT-03` | `ProtectSystem=strict` EROFS on `/sys` / USB quarantine & `udisks2` `0700` mount constraint | **Implemented / Statically Verified (Host Limitation)** | Granted `ReadWritePaths` to `/var/lib/usb-analyzer /var/log/usb-analyzer /sys -/media -/mnt -/run/media` in BOTH `usb-analyzer-api.service` & `usb-analyzer-monitor.service`; documented `udisks2` desktop ACL constraint in `DEPLOYMENT.md` | Unit file review + `DEPLOYMENT.md` |
| `ISS-XPLAT-04` | Linux `1s` polling without `pyudev.Monitor` / LUKS & udev capability check | **Fixed & Verified** | `pyudev.Monitor` netlink wakeup + LUKS `/dev/mapper` sysfs correlation (`linux.py`), group/udev checks in `capabilities.py` | `test_linux_monitor.py`, `test_cross_platform_capabilities.py` |

## 9. Deployment Blockers (`ISS-DEP-01..03`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-DEP-01` | Standalone installer & offline Linux wheelhouse (signing external) | **Implemented / Statically Verified (Host Limitation)** | Created `deploy/windows/{bootstrap_venv.ps1,build_bundle.ps1,usb_analyzer.iss}` (consistent `-UseLocalAppData`) and `deploy/linux/build_wheelhouse.sh` + offline `--wheelhouse` in `install.sh`; clearly documented unsigned developer build | `build_bundle.ps1 -SkipInstaller` (`131` hashed files), `uv build --wheel` (`119` files), AST & `bash -n` OK |
| `ISS-DEP-02` | `upgrade_backup.ps1` missing `-DataDir`/`-UseLocalAppData`; `stop_usb_analyzer.bat` vs Task Scheduler | **Fixed & Verified** | Added `-DataDir` / `-UseLocalAppData` to `upgrade_backup.ps1`, defaulted `install_service.ps1` to `balanced`, updated `start_usb_analyzer.bat` & `TROUBLESHOOTING.md` | PowerShell AST check OK |
| `ISS-DEP-03` | `ci.yml` missing `improvements` branch & deploy syntax checks | **Fixed & Verified** | Added `improvements`, `bash -n`, PowerShell AST check, and wheel content assertions to `.github/workflows/ci.yml` | Validated via `PyYAML` + local equivalent checks |

## 10. UI/UX & Accessibility (`ISS-UI-01..05`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-UI-01` | WCAG AA light & dark contrast failures | **Fixed & Verified** | `.btn-danger` `#b92b17` + `#fff` (`6.14:1`), `.btn-accent` `#f0422a` + `#0b140f` (`4.92:1`), `--loden-text: #8ad4ac` (`7.60:1`–`9.61:1` dark), `--danger-text: #ffb4a8` (`9.35:1` dark), replaced hardcoded `#f3ede2`/`#f6f2ea`/`#ffffff`/`#e6ddd0` on `.topbar`, `.search-wrapper`, `.btn-table-inspect`, `.audit-tab-switcher` (`console.css`) | `test_dashboard.py`, `test_e2e_browser.py` dark-mode CSS assertions |
| `ISS-UI-02` | Collapsed sidebar focus trap (`aria-hidden` focusable elements) | **Fixed & Verified** | Native HTML `inert` attribute applied dynamically to `<aside>` in `CommandSidebar.tsx` | `tsc`, `biome`, `test_e2e_browser.py` |
| `ISS-UI-03` | Premature `<dialog>` unmount & duplicate `onClose()` calls | **Fixed & Verified** | `closingViaPropRef` guard cleanly synchronizing Escape/backdrop/button closes (`ModalDialog.tsx`) | `test_e2e_browser.py` modal tests |
| `ISS-UI-04` | `390px` mobile horizontal clipping inside dialog tables | **Fixed & Verified** | Wrapped `<table className="detail-factor-table">` in `<section className="table-responsive">` (`DeviceInspectionDialog.tsx`) and `<div className="table-responsive">` (`FileForensicDialog.tsx`) | `test_e2e_browser.py` `390x844` `scrollWidth <= innerWidth` |
| `ISS-UI-05` | Search debounce/`AbortController`, verdict/audit filters, unlabelled menus, mobile posture pill, `WS 1008` refresh | **Fixed & Verified** | 180ms search debounce + `AbortController` (`App.tsx`, `client.ts`), `ariaLabel` on `CustomMenu`s, visible `.topbar-posture-pill` on `<=768px`, `WS 1008` session re-bootstrap | `test_e2e_browser.py`, `tsc`, `biome` |

## 11. Documentation & Maintainability (`ISS-DOC-01..02`, `ISS-MNT-01..03`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-DOC-01` | Stale `DEPLOYMENT.md` / `ARCHITECTURE.md` vs Linux `ProtectSystem=strict` / `90d` retention / auth | **Fixed & Verified** | Updated `README.md` and all 5 `docs/*.md` files to v3 / `balanced` / full auth / real benchmarks & exact symbols | Full doc consistency check |
| `ISS-DOC-02` | Stale `code/.env.example` & env/venv path clarity | **Fixed & Verified** | Populated all `Settings` keys cleanly in `code/.env.example` & updated `DEPLOYMENT.md` | Matches `core/config.py` `Settings` fields |
| `ISS-MNT-01` | Duplicated verdict & `VALID_POLICY_MODES` helpers | **Fixed & Verified** | Shared `classify_file_risk_verdict` & `format_scan_file_csv_row` (`reports/common.py`) | `test_reports.py`, `test_api.py` |
| `ISS-MNT-02` | `__version__` `"0.1.0"` drift & 4 bare `except Exception` catches | **Fixed & Verified** | Aligned `__version__ = "0.2.0"` across `usb_analyzer/__init__.py`, `config.py`, `pyproject.toml`, `package.json`; narrowed all catches cleanly | `ruff=0`, `mypy=0` |
| `ISS-MNT-03` | `device_monitor` / `hid_detector` / `service` live OS coverage gaps | **Fixed & Verified** | Expanded tests across `test_hid_detector.py`, `test_cross_platform_capabilities.py`, `test_policy.py`, `test_database.py`, `test_signatures.py` | `pytest --cov=usb_analyzer` |

## 12. Optional Enhancements & Future Items (`ISS-OPT-01..03`, `ISS-FUT-01..04`)

| ID | Issue | Status | Code Changes | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `ISS-OPT-01` | Dark Mode CSS tokens & theme toggle | **Fixed & Verified** | Full `[data-theme="dark"]` & `prefers-color-scheme: dark` Horchata/Loden/Pachino token palette, FOUC `<head>` script (`index.html`), Light/Dark/System toggle (`SettingsDialog.tsx`), dark Chart.js colors (`ActivityTimelineCard.tsx`) | `test_e2e_browser.py` dark-mode checks across 4 viewports |
| `ISS-OPT-02` | Persist sound toggle, DB backup/restore & retention UI, `10k` banner, animated `.toast-progress` | **Fixed & Verified** | `localStorage` persistence + cross-tab sync (`App.tsx`), `SettingsDialog.tsx` backup list/restore + retention purge UI, `>10k` banner (`OverviewSection.tsx`), `.toast-progress` `@keyframes toast-shrink` | `tsc`, `biome`, `test_e2e_browser.py` |
| `ISS-OPT-03` | `project.license = "MIT"` SPDX (`pyproject.toml`) | **Fixed & Verified** | Updated `[build-system]` (`setuptools>=77.0.3`) & `license = "MIT"` (`code/pyproject.toml`) | `uv lock --check` & `uv build --wheel` exit `0` |
| `ISS-FUT-01` | Opt-in Host AV integration | **Delivered + Documented Scope Boundary** | Added `USB_ANALYZER_HOST_AV_SCAN_ENABLED=false` (opt-in bounded CLI scan via `MpCmdRun.exe`/`clamscan`, no cloud telemetry exfiltration) | `test_storage_scanner.py`, `capabilities.py` |
| `ISS-FUT-02` | Session-0 desktop HID sidecar / WDM filter scope | **Delivered + Documented Scope Boundary** | Propagated Session-0 `UNAVAILABLE` via `monitor_heartbeat`; documented interactive desktop task mode (`AtLogOn`) vs WDM EV cert limit | `test_cross_platform_capabilities.py`, `TROUBLESHOOTING.md` |
| `ISS-FUT-03` | Native Linux pre-driver `udev` / `usbguard` guidance | **Delivered + Documented Scope Boundary** | Documented `99-usb-analyzer.rules` sysfs authorization model & root/group options in `SECURITY_THREAT_MODEL.md` / `DEPLOYMENT.md` | Static review |
| `ISS-FUT-04` | Signed compressed OOXML parsers & Authenticode whitelist | **Delivered + Documented Scope Boundary** | Added OOXML `.zip`/XML macro inspection (`signatures.py`) & classified bare PE API hits cleanly as `warning` below `confirmed_malicious`; WinVerifyTrust documented for future release | `test_signatures.py` |
