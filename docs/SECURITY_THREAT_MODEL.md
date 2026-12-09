# USB Analyzer v0.2.0 — Security Threat Model

This threat model documents the assets, trust boundaries, concrete defensive controls, and explicit architectural limits of **USB Analyzer v0.2.0**.

---

## 1. Protected Assets & Trust Boundaries

| Asset / Surface | Security Goal | Trust Boundary |
| :--- | :--- | :--- |
| **Host OS & User Session** | Prevent unauthorized USB peripherals, BadUSB keystroke injection, and removable-media malware execution without self-lockout | Physical USB port -> OS PnP/`udev` -> Monitor process |
| **Typed Keystroke Confidentiality** | Detect automated keystroke injection without ever logging user keystrokes or misattributing software-injected input | HID hardware -> `WM_INPUT` / `evdev` -> `KeystrokeDynamicsTracker` |
| **Removable Storage & Host Filesystem** | Inspect USB files read-only; fail closed on unreadable/encrypted archives; isolate suspicious files strictly within removable roots without traversal or symlink escape | Untrusted removable filesystem -> `StorageScanService` -> `QuarantineVault` |
| **Forensic Telemetry & Audit Log** | Preserve complete, tamper-evident SQLite v3 history, verified clean backups, and quarantine custody records under restrictive OS DACLs | Local non-admin users / unprivileged edits vs `usb_analyzer.db` |
| **Local Control Plane & Web Console** | Authenticate every sensitive endpoint and WebSocket while blocking cross-origin / CSWSH / XSS / test-origin leaks | Browser tabs / local processes -> FastAPI (`127.0.0.1:8000`) |

---

## 2. Non-Keylogging HID Privacy Model & Safe Rollout

USB Analyzer enforces strict non-keylogging and anti-lockout invariants (`code/usb_analyzer/hid_detector/detector.py`, `tracker.py`, `device_monitor/monitor.py`):

1. **Immediate Ephemeral Salted Hashing**:
   - `WindowsRawInputBackend` and `LinuxEvdevBackend` hash scancodes / `ev.code` immediately using ephemeral 16-byte per-instance BLAKE2b keys, and `KeystrokeDynamicsTracker` applies a second per-tracker 16-byte salt before storing `KeystrokeMetric(timestamp, key_token)`.
   - Plaintext Unicode characters (`ToUnicode`, `MapVirtualKey`, X11 keysyms) are **never** translated, logged, persisted in SQLite, or transmitted over HTTP/WebSockets.
2. **Timing Cadence & Short-Burst Detection**:
   - Detects both sustained high-CPS robotic streams (`window_size = 15`, `burst_threshold_cps = 22.0`, `max_avg_iki_ms = 45.0`, `robotic_std_dev_ms = 8.0`) and short `8`-key robotic injection bursts (`<= 3.0 ms` std dev, `< 20.0 ms` avg IKI, distinct non-repeat transitions).
   - Filters OS auto-repeat events (`is_auto_repeat` / `ev.value == 2`) cleanly to prevent false positives on sustained human key presses or barcode scans where applicable.
3. **`hDevice == 0` Synthetic Input Isolation & Safe Console HID Self-Protection**:
   - Win32 Raw Input `SendInput`/RDP frames with `hDevice == 0` are attributed strictly to `"SOFTWARE\\UNATTRIBUTED_INPUT"`—never falsely blaming or blocking the user's primary physical keyboard (`registered[-1]`).
   - Safe default `policy_mode = "balanced"` with `console_hid_self_protect = true` safeguards active baseline console keyboards/mice connected at startup against accidental PnP port lockout.
4. **Twin-Device & Missing-Serial Spoof Precision**:
   - `detect_spoofed_identity()` checks observed serials against `expected_serials` collected across all matching `(VID, PID)` whitelist entries so legitimate twin devices are allowed cleanly, while empty/placeholder serials emit `serial_omitted_or_placeholder` rather than bypassing validation.

---

## 3. Tamper-Evidence Boundary (SQLite v3 SHA-256 Hash Chain)

- Every row inserted into `events` (single or batch `add_many`) computes `record_hash = SHA256(canonical_json(prev_hash, id, time, device_id, source, severity, event_type, details, scan_id, app_version))` inside a `BEGIN IMMEDIATE` transaction (`core/migrations.py`, `core/database.py`).
- `GENESIS_HASH = "0" * 64` anchors row 1; `/api/v1/events/integrity` runs `EventStore.verify_chain()` to flag missing or altered links (`broken_ids`). Opening a database with `PRAGMA user_version > 3` raises an explicit downgrade protection `RuntimeError`.
- **Explicit Security Boundary**: SQLite SHA-256 hash chaining provides **tamper-evidence** against accidental database corruption or unprivileged partial SQL edits. It **does not** stop a privileged local attacker with `SYSTEM` or `root` control who can rewrite the entire database file and recompute all hashes from genesis.

---

## 4. Port Isolation Scope: Post-Connection PnP vs Linux `sysfs` vs Pre-Driver IOMMU Limits

| Mechanism | Timing / Layer | Privilege Required | Security Limit |
| :--- | :--- | :--- | :--- |
| **Windows `pnputil /disable-device` + `cfgmgr32`** (`WindowsPnpUtilBlocker`) | **Post-connection** (after PnP bus enumeration & initial driver binding) | Administrator (`is_process_admin()`) | Validated via `is_valid_windows_usb_device_id()`; verifies live `CM_Get_DevNode_Status` & multi-locale errors. Cannot stop sub-second BadUSB payloads injected prior to monitor enforcement. |
| **Linux `sysfs` `authorized=0`** (`LinuxSysfsBlocker`) | USB core `authorized` attribute | `root` (`euid=0`) or `usb_analyzer` udev ACL (`0664` on `authorized`) | Validated via `extract_linux_usb_port()`; protects non-root daemon via dedicated `usb_analyzer` group (`99-usb-analyzer.rules`). Cannot block electrical or pre-IOMMU DMA attacks if VT-d/AMD-Vi is off. |
| **IOMMU / Kernel Filter Drivers / USB Killer** | Hardware / PCIe / Signed WDM Driver | BIOS / Kernel / EV Cert | **Out of scope** for user-space Python tooling without signed kernel drivers (`WHQL`/`WDK`). |

---

## 5. Quarantine Vault, Archive Hardening & Host ACL Defenses

1. **Read-Only Scanning, Fail-Closed Archives & `audit_only` Refusal**:
   - `scan_path()` never modifies scanned files; `QuarantineVault` refuses all mutations (`403`) in `audit_only`.
   - Encrypted ZIPs (bit flag `0x1`), corrupted/truncated ZIP/TAR payloads, `.iso`/`.img` containers, and unreadable/locked files emit **`unable_to_scan` / `partially_scanned`** with non-zero warning score instead of masquerading as `0/100 SAFE`.
   - Inspects `.zip`, `.tar`/`.tgz`/`.tar.gz`, OOXML containers (bounded members/bytes/compression ratio against zip bombs and ZipSlip), ISO-9660 signatures (`36 KiB` header read), NTFS Alternate Data Streams (`zone.identifier` / hidden payloads), and `>5 MiB` file tails.
2. **Removable-Root Containment & Cross-Drive Restore**:
   - `/api/v1/storage/scan`, `/api/v1/quarantine`, and `/api/v1/quarantine/{id}/restore` validate `allowed_roots` independently via `get_mounted_usb_volumes()`, explicitly skipping Windows `SYSTEMDRIVE`, rejecting `..` traversal, symlinks (`S_ISLNK`), and NTFS reparse points / junctions across target paths and all intermediate parents (`_assert_no_intermediate_reparse`, including dangling symlinks).
   - Restore verifies `_is_reparse_point(target_dir)` prior to resolution, validates post-copy SHA-256, and supports explicit `target_dir` when a removable drive remounts on a new drive letter/mount point while rejecting non-removable destinations.
   - `quarantine_file()` unlinks the removable source file **before** committing the `quarantine_records` DB row (attempting compensating restore of the verified `.quar` artifact if DB insertion fails), preventing phantom database records when unlinking fails.
3. **Host File Permissions (`restrict_path_permissions`)**:
   - Applies strict ACLs to `.api_token`, databases, logs, and quarantine paths using native `win32security` well-known SIDs (`S-1-5-18` `SYSTEM`, `S-1-5-32-544` `Administrators`, and current owner token SID with `PROTECTED_DACL_SECURITY_INFORMATION`, `icacls` fallback) on Windows and `0600`/`0700` on POSIX, eliminating inherited `BUILTIN\Users:(F)` access.

---

## 6. Local API, Origin, CSRF, TTL Sessions & WebSocket Security

Implemented in `code/usb_analyzer/api/security.py` and `code/usb_analyzer/api/main.py`:

- **Production Origin & Loopback Port Guard**: Rejects foreign `Origin` headers, `Origin: null`, non-loopback hosts, unexpected loopback ports (resolving omitted ports via `80`/`443` scheme defaults against the API port only), and `Sec-Fetch-Site: cross-site` requests (`403`). Vite dev origins 5173/4173 are **off by default** and allowed only with `USB_ANALYZER_ALLOW_DEV_ORIGINS=true`. `"testserver"` is **removed** from default `ALLOWED_ORIGIN_HOSTS` and gated strictly to the explicit `allow_testserver_origin` setting (`USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN`); the test suite sets it in `conftest.py`, and nothing infers test mode from the process environment (`PYTEST_CURRENT_TEST` is ignored).
- **DNS-Rebinding Host Guard**: A `Host` header that is not a loopback name/address on an allowed port is rejected with `421` before routing, so a hostname that resolves to 127.0.0.1 cannot reach the API.
- **Complete Route Authentication & Bounded TTL Sessions**: When `USB_ANALYZER_AUTH_ENABLED=true`, all `16` sensitive GET routes plus all `12` POST and `3` DELETE endpoints require valid `X-API-Token` / `Bearer` token (`secrets.compare_digest`) OR an HMAC-SHA256-signed `HttpOnly; SameSite=Strict` cookie (`usb_analyzer_session`) paired with `X-CSRF-Token`. A session can only be created by redeeming a one-time launch ticket (`POST /auth/launch-ticket`, then `POST /auth/session`, default TTL 120 s, single use); no `GET` mints or mutates a session. Cookies are versioned and carry `issued_at`/`expires_at`; they expire after `session_token_ttl_seconds` (3600 default) and can be renewed only up to `session_absolute_ttl_seconds` (43200 default). Tampered, legacy or unsigned cookies are refused.
- **WebSocket Telemetry (`/api/v1/ws/telemetry`)**: Validates Origin and authenticates via `HttpOnly` cookie or 1st-frame JSON auth within `5.0s` (never accepts `?token=` query params); frontend automatically refreshes auth and reconnects cleanly on `1008` policy closure.
- **Process Shutdown PID Safety (`service.py`)**: `_is_verified_usb_analyzer_pid` validates process command-line markers before terminating tracked PIDs and fails closed (`False`) on `psutil.AccessDenied` / `psutil.Error`.
- **UI XSS & Content Hardening**: Zero `dangerouslySetInnerHTML`, zero external CDN requests, offline Vite bundle, WCAG 2.2 AA Light/Dark themes, and formula-injection-neutralized CSV exports.
