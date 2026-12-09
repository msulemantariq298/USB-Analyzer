# 17 — Release Readiness Gate and Production Acceptance Criteria

**Audited Artifact:** `USB Analyzer v0.2.0` (`remediation/comprehensive`, `HEAD c1f5693e84a0734e18b2a69a4a23304928843374`)  
**Audit Date:** `2026-12-07T22:34:35+05:00`

---

## Final Production Decision: **NO-GO — RELEASE BLOCKED**

USB Analyzer at `HEAD c1f5693` is **not suitable for production deployment**. While authentication hardening, commit-before-unlink quarantine restore, staged DB backup recovery, MS-OVBA/sliding-window scanning, and frontend accessibility received genuine fixes, **13 release-blocking defects (`2 P0`, `11 P1`)** remain active, Playwright E2E fails live, local frontend type/unit checks (`tsc`, `vitest`) fail offline due to incomplete `node_modules`, and neither Linux runtime behavior, packaged installers, nor physical UASP/HID enforcement has been executed in a live target environment.

---

## 1. Domain Go / No-Go Gate Scorecard

| Release Domain | Gate Verdict | Blocking `AUD-*` IDs | Non-Blocking `AUD-*` IDs | Current Measured Evidence |
| :--- | :---: | :--- | :--- | :--- |
| **1. API Auth & Security Boundaries** | **NO-GO** | `AUD-SEC-001` (`P0`), `AUD-SEC-002` (`P1`), `AUD-SEC-003` (`P1`) | `AUD-SEC-004`, `AUD-SEC-005`, `AUD-SEC-006` | `A10-05` & `A10-13` pass; Monitor scan DB persistence (`A10-02`), `//` UNC (`A10-01`), & `confirm_console_hid` (`A10-04`) fail. |
| **2. Database & Quarantine Data Integrity** | **NO-GO** | `AUD-DB-001` (`P0`), `AUD-DB-002` (`P1`) | `AUD-DB-003` | `NEW-02`/`NEW-05` staging work; `reconcile()` deletes unvalidated external paths (`A10-12`) & DB restore skips `verify_chain()` (`A10-03`). |
| **3. Storage Malware & Archive Inspection** | **NO-GO** | `AUD-SCAN-001` (`P1`), `AUD-SCAN-002` (`P1`) | `AUD-SCAN-003` | YARA/OVBA/WinVerifyTrust work; TAR skip DoS ran `12.179s` vs `0.05s` (`A10-06`), trailing corrupt TAR = `clean`, `SVI` excluded = `SAFE`. |
| **4. Windows USB, UASP & HID Protection** | **NO-GO** | `AUD-WIN-001` (`P1`), `AUD-HID-001` (`P1`) | `—` | `CM_Get_Parent` API route works; `StorageScanService._scan` keeps `SCSI\DISK`, serial whitelist leaves orphans, NTFS mounts & `WM_INPUT` untested. |
| **5. Linux Kernel, `udev` & `evdev` Support** | **BLOCKED / NO-GO** | `AUD-LINUX-001` (`P1`) | `—` | `mypy --platform linux` passes; zero real kernel execution; `LinuxEvdevBackend` retains `select()` dead-FD crash bug (`ISS-CRIT-04`). |
| **6. Frontend Workflows, Contracts & A11y** | **NO-GO** | `AUD-FE-001` (`P1`) | `AUD-FE-002`, `AUD-PERF-001` | `biome` & offline `vite build` pass; `refreshAll()` blocks modals (`A11-01`), `/summary` drops `enforcement_status`, `"(unreadable)"` quarantine bug. |
| **7. QA Automation, Coverage & CI Gates** | **NO-GO** | `AUD-TEST-001` (`P1`) | `—` | Non-E2E `627 passed, 7 skipped` (`81%` cov), **but E2E fails line `465`**, `tsc` exits `2`, `vitest` exits `1` offline, `37` weak/vacuous tests remain. |
| **8. Windows/Linux Packaging & Deployment** | **BLOCKED / NO-GO** | `AUD-DEPLOY-001` (`P1`) | `—` | Syntax/AST/LF checks pass; `< 3` schema guards, broken rollback order (`install.sh` & Windows), unbracketed `::1`, and zero VM runs. |
| **9. Operator Documentation & Report Honesty** | **CONDITIONAL / WARN** | `—` *(resolved before GA)* | `AUD-DOC-001` (`P2`), `AUD-DOC-002` (`P4`) | Report/PDF strings (`A11-11`), UI overclaims (`A11-12`), & stale `README`/`docs` (`A11-03..10`) directly mislead operators on enforcement state. |

---

## 2. Authoritative Release Blocker Register (`13` Must-Fix Items)

| Order | `AUD-*` ID | Sev | Core Failure Blocking Production |
| :---: | :--- | :---: | :--- |
| 1 | `AUD-SEC-001` | **P0** | Monitor `StorageScanService` writes via `POST /events`, which `A10-02` stripped of DB scan persistence -> empty `Files` tab, `403` C5 quarantine, failing E2E (`line 465`). |
| 2 | `AUD-DB-001` | **P0** | `QuarantineVault.reconcile()` deletes arbitrary host files named in SQLite `restoring`/`pending` rows (`A10-12`); `delete_record` unlinks `.quar` pre-commit without lock. |
| 3 | `AUD-SEC-002` | **P1** | Forward-slash UNC admin shares (`//127.0.0.1/c$/Windows`) bypass `A10-01` restore validation, and `QuarantineConfirmDialog.tsx:40` still accepts UNC input. |
| 4 | `AUD-DB-002` | **P1** | DB restore skips `verify_chain()` (returning `integrity="ok"` on broken chains `A10-03`), backfills null hashes, allows foreign tables, and omits `audit_log` chain/FKs. |
| 5 | `AUD-SCAN-001` | **P1** | TAR streaming member skipping ignores `Deadline`/size limits (`12.179s` vs `0.05s` `A10-06`) and trailing corrupt TAR headers after valid entries classify `"clean"`. |
| 6 | `AUD-SCAN-002` | **P1** | Excluded `System Volume Information` payloads emit `verdict="SAFE"` / `"Verified Clean"`; folder traversal `stat` errors & ADS edge gaps persist. |
| 7 | `AUD-WIN-001` | **P1** | UASP `SCSI\DISK` breaks `block_threat`, C5 `/quarantine`, and serial-bound `reconcile_whitelist_entry`; NTFS folder mounts fail reparse checks; `TerminateProcess` skips flush. |
| 8 | `AUD-LINUX-001` | **P1** | Linux stack has `0` kernel/hardware runs (`ISS-XPLAT-01`), and `LinuxEvdevBackend` exits permanently on `select()` dead FD + keeps `0.5s` poll loop (`ISS-CRIT-04`). |
| 9 | `AUD-SEC-003` | **P1** | Manual `POST /api/v1/devices/block` executes OS block on enrolled console keyboard without `confirm_console_hid` (`A10-04` lockout risk). |
| 10 | `AUD-HID-001` | **P1** | `detect_spoofed_identity` bypasses `port:`/`bus:`/`synthesized:`/`a&b&c` serials; `WindowsRawInputBackend` leaks trackers; `detector.py:540` cites nonexistent helper. |
| 11 | `AUD-FE-001` | **P1** | Modal `onClose()` awaits slow 11-request `refreshAll()` (`A11-01`); `/summary` drops `enforcement_status`; `"(unreadable)"` sha256 bug; phantom `device_class`. |
| 12 | `AUD-DEPLOY-001` | **P1** | `< 3` schema guards (`UsbAnalyzerDeploy.psm1`, `install.sh`), broken upgrade rollbacks, unbracketed `::1`, omitted `--since`, `ci.yml` gaps, and `0` VM installer runs. |
| 13 | `AUD-TEST-001` | **P1** | Live Playwright E2E fails at line `465`; local `tsc` (`21` errors) & `vitest` fail due to missing `node_modules` devDeps; `37` weak/vacuous assertions remain (`ISS-MNT-03`). |

> [!WARNING]
> **P2 Findings (`AUD-DOC-001`, `AUD-SEC-004..006`, `AUD-DB-003`, `AUD-SCAN-003`, `AUD-PERF-001`, `AUD-FE-002`):** Although classified Medium outside the 13 strict P0/P1 blockers, **`AUD-DOC-001`** (`A11-03..12` misleading `"Verified Safe"`, `"Ports isolated"`, `"Linux Pre-Driver"`, and wrong SQLite/auth docs) and **`AUD-DB-003`** (`NUL`/`CON.db`/ADS backup filenames) should also be resolved before customer distribution because they directly misrepresent containment guarantees.

---

## 3. Non-Mocked Environment & Physical Hardware Acceptance Matrix

No simulated unit test may substitute for the following mandatory pre-release sign-off checks:

1. **Windows 11 Elevated + Physical Hardware Sign-Off:**
   - **UASP Bridge SSD:** Insert physical USB-attached SCSI SSD -> confirm Monitor detects child `SCSI\DISK`, resolves parent `USB\VID_...`, auto-scans mounted letter, persists `file_scans` under parent ID, allows C5 quarantine, blocks parent on threat (`cfgmgr32` status confirmed), and unblocks via **serial-only** whitelist entry.
   - **NTFS Folder Mount & Eicar/OVBA Macro Drive:** Mount removable partition under an empty NTFS directory (no drive letter) -> confirm scan executes cleanly (`_is_reparse_point` allows volume mount) and quarantine moves files cleanly.
   - **Console HID Protection & Live RawInput (`USB_ANALYZER_LIVE_HID_TESTS=1`):** Verify `POST /devices/block` on active keyboard returns `409` requiring `confirm_console_hid`; inject rapid synthetic HID keystroke burst and confirm non-blocking detection + clean disconnect cleanup.
   - **Inno Setup (`ISCC.exe`) Clean Install, Upgrade & Uninstall:** Compile installer, install clean as LocalService + interactive Task, upgrade from `v0.1.0`/SQLite `v3`, simulate failed `post_install.ps1` verifying full rollback, and uninstall confirming `IDNO` default preserves data cleanly.
2. **Real Linux Host / VM (`systemd`, `udev`, `pyudev`, `evdev`, `udisks2`) Sign-Off:**
   - Verify offline/source build of `evdev 2.0.0` (sdist) in clean wheelhouse environment; run `sudo ./install.sh` -> inspect active `usb-analyzer-api.service` & `usb-analyzer-monitor.service`, check simulated failed upgrade rollback preserves `usb-analyzer.env`.
   - Plug/unplug physical or `vhci-hcd` virtual USB storage & HID devices -> confirm `pyudev.Monitor` zero-poll wakeups, `LinuxEvdevBackend` clean hot-plug removal without crashing `_read_loop`, LUKS `dm-*` resolution, `sysfs` `authorized=0/1` de-authorization timing, and desktop `udisks2 0700` mount scan/quarantine ACL documentation or group permission behavior.

---

## 4. Quantitative Go-Live Exit Criteria

A subsequent audit may flip the verdict to **GO** only when **every** criterion below holds simultaneously on a clean commit:
1. **Zero Open Release Blockers:** All `13` `AUD-*` blockers (`AUD-SEC-001..003`, `AUD-DB-001..002`, `AUD-SCAN-001..002`, `AUD-WIN-001`, `AUD-LINUX-001`, `AUD-HID-001`, `AUD-FE-001`, `AUD-DEPLOY-001`, `AUD-TEST-001`) + high-visibility accuracy bugs (`AUD-DOC-001` `A11-11`/`A11-12`) are verified closed.
2. **All Automated Gates Green Locally & in CI:**
   - `ruff check`, `mypy` (Windows + `--platform linux`), `bandit -r usb_analyzer -ll`, `uv lock --check`, `pip-audit`, `npm audit`: all Exit `0`.
   - `npx tsc --noEmit` Exit `0`; `npx biome check src` Exit `0`; `npx vitest run` (`101+` tests) Exit `0`; `vite build` matches committed `static/dist` byte-for-byte with LF gitattributes.
   - `pytest tests -W error::ResourceWarning` passes **both** non-E2E tests (`0` failures, zero Section 6.5 vacuous assertions) **and** Playwright `test_e2e_browser.py` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1`) Exit `0`.
3. **Real OS & Hardware Evidence Logged:** Signed verification logs/screenshots from clean Windows Admin + Inno Setup VM, real Linux `systemd` VM, physical UASP + flash drive, and BadUSB HID burst injection test attached to the release record.
