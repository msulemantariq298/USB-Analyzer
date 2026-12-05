# USB Analyzer — Product Transformation Implementation Master Plan

**Repository:** `d:\NUST\Third Semester\Information Security\Project\USB-Analyzer`  
**Target Version:** `0.2.0` (aligned across Python package, runtime config, API, frontend, and installers)  
**Baseline Branch:** `improvements` (`1655a4a`)  
**Audit Grounding:** 11 Post-Implementation Audit Documents (`01_EXECUTIVE_SUMMARY.md` – `11_AUDIT_EVIDENCE_INDEX.md`, covering 49 `ISS-*` IDs)

---

## 1. Mission, Scope & Non-Goals

Transform USB Analyzer from an Advanced Development Build into a **reliable, secure, honest, cross-platform local-first USB endpoint security monitoring, storage inspection, BadUSB/HID anomaly detection, policy control, quarantine containment, and forensic reporting product**.

### In-Scope Capabilities
1. **Cross-Platform USB Discovery & Identity Normalization:** Fast SetupAPI + `cfgmgr32` (`30.86 ms` live) + WMI `Win32_DeviceChangeEvent` / COM STA fallback + UASP (`SCSI\DISK...`) USB parent traversal on Windows; `pyudev` netlink monitor + sysfs + LUKS `/dev/mapper` correlation on Linux.
2. **Safe Policy Modes & Hardware-Safe Defaults:** `audit_only` (observe only), `balanced` (default safe mode: protect active console HID + permit standard peripherals while inspecting/guarding spoofs and threats), `enforce` (strict block with active-console HID safeguard).
3. **Storage Threat Analysis & Safe Quarantine:** Content inspection (`21` YARA-X rules, `7` hash IOCs), PE/script/OOXML/.tar/ISO-9660/ADS heuristics, explicit `unable_to_scan` / `partially_scanned` triage for encrypted/corrupt/unscannable containers, opt-in host AV CLI integration (`MpCmdRun.exe`/`clamscan`), and transactionally safe quarantine/restore (including `target_dir` cross-drive fallback on mounted USB volumes).
4. **HID / BadUSB Anomaly Detection:** x64-safe Win32 Raw Input + Linux hot-plug `evdev`, strict `hDevice == 0` isolation to `"SOFTWARE\\UNATTRIBUTED_INPUT"`, adaptive cadence + 8-key short robotic burst heuristics.
5. **Hardened Local-First Web Console & Daemon Lifecycle:** Scoped loopback Origin/port/WebSocket checks, authenticated `16` sensitive GET + `12` POST + `3` DELETE endpoints, TTL-bounded sessions, `asyncio.to_thread` offload, unified SQLite `policy_settings` IPC state + `monitor_heartbeat`, WCAG 2.2 AA Light/Dark UI accessibility, and backup/restore/retention workflows.
6. **Packaging & Operations:** Repeatable Windows bundle/Inno Setup/Scheduled Task scripts + Linux offline wheelhouse/`systemd`/`udev` installers (syntax/AST/wheel-verified; live Linux kernel hardware execution flagged honestly as host-constrained on Windows 11 Home).

### Explicit Non-Goals (Out of Scope)
- Unsigned kernel-mode Windows file-system minifilters or WDM port-filter drivers (requires EV code signing + WHQL/WDK).
- Generic endpoint EDR/antivirus full-disk scanning, SIEM aggregation, or cloud telemetry exfiltration.
- Modifying archived post-implementation audit source files (`01_*`–`11_*`).

---

## 2. Competitor Capability Matrix

Grounded in **Microsoft Defender for Endpoint (Device Control)**, **USBGuard**, and **ManageEngine Device Control Plus**:

| Capability Axis | Microsoft Defender Device Control | USBGuard (Linux) | ManageEngine Device Control Plus | USB Analyzer Target (`0.2.0`) | Architecture Honesty Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Granular Device Identifiers** | `HardwareId`, `InstancePathId`, `SerialNumberId`, `VID_PID` | `with-interface`, `via-port`, `serial`, `hash`, `parent-hash`, `name` | Device class, Vendor/Product ID, Serial | Canonical parent VID/PID/Serial + `InstanceId` + UASP/USBSTOR child linking | **Software-Realizable** |
| **Pre-Driver Hardware Blocking** | Kernel PnP + Minifilter (`Deny` before mount) | Kernel sysfs `authorized_default=0` via Netlink uevent + daemon policy | Kernel filter driver block on Windows | **Windows:** Post-enum PnP disable (`pnputil` + `cfgmgr32` requires Admin). **Linux:** `udev authorized` sysfs | **Partially Privileged** (truthfully reported by `/capabilities`) |
| **Safe Rollout / Audit Mode** | `AuditAllowed` / `AuditDenied` telemetry-first policies | `PresentDevicePolicy` / `InsertedDevicePolicy` | Trusted device onboarding + temporary access codes | Default `balanced` mode + `audit_only` mode + `console_hid_self_protect` safeguard | **Fully Realizable** |
| **Storage Content Inspection** | AV/Defender real-time minifilter on read/write | None (port/interface gatekeeper only) | File Tracing + File Shadowing | YARA-X (`21` rules) + PE/script/OOXML/TAR/ISO-9660/ADS + `unable_to_scan` + opt-in Host AV CLI | **Fully Realizable** (user-mode on mount) |
| **BadUSB / HID Keystroke Injection** | Limited to hardware class rules | Class/interface mask (`03:*:*`) blocks new HIDs | Blocks unapproved HID class devices | Win32 Raw Input + Linux hot-plug `evdev` timing/burst heuristics (`>0` non-zero `hDevice` attribution) | **Differentiator** (desktop/udev input access required) |
| **Forensic Containment & Audit** | Defender Timeline + Advanced Hunting | `usbguard` IPC audit log + D-Bus signals | Shadowing + compliance reports | Hash-chained SQLite v3 WAL events + isolated `.quar` vault with cross-drive restore + PDF/JSON/CSV reports | **Fully Realizable** |
| **Authentication & IPC Security** | MDE Cloud / Intune RBAC + OS ACLs | `libqb`/Protobuf IPC + Polkit | Agent TLS + server RBAC | Local `.api_token` + strict `win32security` SID DACLs/`0600` POSIX + scoped Origin/WS auth + TTL sessions | **Fully Realizable** |

---

## 3. Shared Architectural Contracts (Cross-Phase Invariants)

1. **`DeviceIdentity` Normalization Contract:** Every USB storage volume (`USBSTOR`, UASP `SCSI\DISK`, Linux `/dev/sd*` / `/dev/mapper/*`) resolves upward through PnP/sysfs ancestors to canonical root `VID_XXXX&PID_YYYY`, storing `canonical_usb_id`, `child_instance_ids`, and synthesized vs hardware serial provenance. Whitelist and `session_allows` evaluate linked candidate IDs consistently.
2. **Safe Policy Modes (`VALID_POLICY_MODES`):** Single source of truth in `core/config.py`: `("enforce", "balanced", "audit_only")` with `"balanced"` default and `console_hid_self_protect = True`.
3. **Storage Scan Classification (`classify_file_risk_verdict`):** Encrypted archives, corrupted/truncated containers, `.iso`/`.img`, and unreadable files fail closed (`unable_to_scan` / `partially_scanned`) rather than returning `0/100 SAFE`.
4. **Unified SQLite Schema v3 (`core/migrations.py`):** **Only** `core/migrations.py` declares/migrates all 8 tables (`events`, `file_scans`, `file_analyses`, `quarantine_records`, `audit_log`, `whitelist`, `policy_settings`, `session_allows`). `QuarantineVault` declares zero competing DDL. Opening `user_version > 3` raises `RuntimeError`.
5. **Capability Truth Contract (`core/capabilities.py`):** Reports verified runtime capabilities (`ACTIVE`, `DEGRADED`, `INACTIVE`, `UNAVAILABLE`, `UNSUPPORTED`, `ERROR`), caching `SignatureEngine` & `15s` TTL AV probe cleanly on `ApiRuntime` while reading live `monitor_heartbeat`.

---

## 4. Phase Plan, Dependencies & Disjoint Ownership Matrix

| Phase | Scope | Primary Files Owned | Key `ISS-*` IDs |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Core Safety, Defaults & Version Alignment | `core/config.py`, `__init__.py`, `policy/engine.py`, `device_monitor/fingerprint.py`, `hid_detector/{detector.py,tracker.py}` | `ISS-CRIT-01..04`, `ISS-SEC-03`, `ISS-MNT-02` |
| **Phase 1** | Event-Driven USB Discovery & UASP/LUKS Identity | `device_monitor/{windows.py,linux.py,monitor.py,fingerprint.py}` | `ISS-SEC-01`, `ISS-FUNC-02`, `ISS-PERF-01`, `ISS-XPLAT-04` |
| **Phase 2** | Storage Scanner Precision, Quarantine & DB/Retention/ACLs | `storage_scanner/*`, `core/{database.py,migrations.py,logging_config.py,capabilities.py}`, `service.py` | `ISS-SEC-02`, `ISS-FUNC-01`, `ISS-FUNC-05`, `ISS-DET-01..02`, `ISS-PERF-02..03`, `ISS-REL-01..03` |
| **Phase 3–4** | Policy Enforcement & Capability Honesty | `policy/{enforcement.py,models.py,store.py}`, `core/capabilities.py` | `ISS-FUNC-03`, `ISS-REL-04` |
| **Phase 5–6** | API Security, Async Offload, Split-Brain Sync & Reports | `api/{main.py,security.py,schemas.py}`, `reports/{common.py,incident_pdf.py}` | `ISS-SEC-04`, `ISS-ARCH-01..03`, `ISS-MNT-01` |
| **Phase 7** | Frontend UX, Error Preservation, Onboarding, WCAG 2.2 AA, Dark Mode | `code/frontend/src/**` | `ISS-FUNC-04`, `ISS-UI-01..05`, `ISS-OPT-01..02` |
| **Phase 8–9** | Windows/Linux Packaging, Systemd/Udev, Scripts & CI/CD | `deploy/linux/**`, `deploy/windows/**`, `*.bat`, `.github/workflows/ci.yml`, `code/{pyproject.toml,.env.example}` | `ISS-XPLAT-01..03`, `ISS-DEP-01..03`, `ISS-OPT-03` |
| **Phase 10–12** | Verification Suite, Docs, Productization Reports & Challenger Review | `code/tests/**`, `README.md`, `docs/**`, `productization/**` | `ISS-DOC-01..02`, `ISS-MNT-03`, `ISS-FUT-01..04` |

---

## 5. Remediation Allocation Across All 49 `ISS-*` IDs

- **Fixed & Verified (`40` IDs):** `ISS-CRIT-01..04`, `ISS-SEC-02..04`, `ISS-FUNC-01..05`, `ISS-DET-01..02`, `ISS-ARCH-01..03`, `ISS-PERF-01..03`, `ISS-REL-01..04`, `ISS-XPLAT-04`, `ISS-DEP-02..03`, `ISS-UI-01..05`, `ISS-DOC-01..02`, `ISS-MNT-01..03`, `ISS-OPT-01..03`.
- **Implemented / Statically Verified (Host Limitation, `4` IDs):** `ISS-XPLAT-01..03`, `ISS-DEP-01`.
- **Delivered + Documented Scope Boundary (`5` IDs):** `ISS-SEC-01`, `ISS-FUT-01..04`.
