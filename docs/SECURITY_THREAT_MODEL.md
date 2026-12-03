# USB Analyzer v0.2.0 — Security Threat Model

This threat model documents the assets, trust boundaries, concrete defensive controls, and explicit architectural limits of **USB Analyzer v0.2.0**.

---

## 1. Protected Assets & Trust Boundaries

| Asset / Surface | Security Goal | Trust Boundary |
| :--- | :--- | :--- |
| **Host OS & User Session** | Prevent unauthorized USB peripherals, BadUSB keystroke injection, and removable-media malware execution | Physical USB port -> OS PnP/udev -> Monitor process |
| **Typed Keystroke Confidentiality** | Detect automated keystroke injection without ever logging user keystrokes | HID hardware -> `WM_INPUT` / `evdev` -> `KeystrokeDynamicsTracker` |
| **Removable Storage & Host Filesystem** | Inspect USB files read-only; isolate suspicious files strictly within removable roots without path traversal or symlink escape | Untrusted removable filesystem -> `StorageScanService` -> `QuarantineVault` |
| **Forensic Telemetry & Audit Log** | Preserve complete, tamper-evident SQLite history and quarantine custody records | Local non-admin users / accidental DB edits vs `usb_analyzer.db` |
| **Local Control Plane & Web Console** | Prevent remote or cross-origin web pages from reading quarantine/audit data or mutating policy/ports | Browser tabs / local processes -> FastAPI (`127.0.0.1:8000`) |

---

## 2. Non-Keylogging HID Privacy Model

Keystroke injection detection requires timing visibility across keyboards, which creates a potential privacy risk if implemented naively. USB Analyzer enforces a strict non-keylogging invariant (`code/usb_analyzer/hid_detector/detector.py`, `tracker.py`):

1. **Immediate Ephemeral Salted Hashing**:
   - `WindowsRawInputBackend` creates a 16-byte random salt per instance (`secrets.token_bytes(16)`) and hashes `(MakeCode, VKey, Flags & 0x06)` using `hashlib.blake2b(..., digest_size=8)`.
   - `LinuxEvdevBackend` hashes `ev.code` with a random 16-byte per-instance salt via BLAKE2b (`digest_size=8`).
   - `KeystrokeDynamicsTracker` applies a second ephemeral 16-byte salt (`_hash_key_token`) before storing `KeystrokeMetric(timestamp, key_token)`.
   - Plaintext Unicode characters (`ToUnicode`, `MapVirtualKey`, X11 keysyms) are **never** translated, logged, persisted in SQLite, or transmitted over HTTP/WebSockets.
2. **Timing & Cadence Signals Only**:
   - Tracks sliding-window inter-keystroke intervals (`window_size = 15`, `burst_threshold_cps = 22.0`, `max_avg_iki_ms = 45.0`, `robotic_std_dev_ms = 8.0`).
   - Filters human single-key holding / OS typematic auto-repeat via `is_auto_repeat` flags (`ev.value == 2` on Linux) and `min_distinct_transitions = 3`, `min_distinct_keys = 2`.
3. **Hardware Attribution**:
   - Uses Windows `GetRawInputDeviceInfoW(RIDI_DEVICENAME)` + PnP handle parsing and Linux `evdev` `dev.phys` / `vendor` / `product` / `uniq` so alerts isolate only the offending USB device handle (`device_attribution_method`).

---

## 3. Tamper-Evidence Boundary (SQLite SHA-256 Hash Chain)

- Every row inserted into `events` computes `record_hash = SHA256(canonical_json(prev_hash, id, time, device_id, source, severity, event_type, details, scan_id, app_version))` inside a `BEGIN IMMEDIATE` transaction (`core/migrations.py`, `core/database.py`).
- `GENESIS_HASH = "0" * 64` anchors row 1; `/api/v1/events/integrity` runs `EventStore.verify_chain()` to flag missing/broken links (`broken_ids`).
- **Explicit Security Boundary**: As documented in `EventStore.verify_chain()`, SHA-256 hash chaining provides **tamper-evidence** against accidental database corruption or unprivileged partial SQL modifications. It **does not** provide hardware-enforced immutability or WORM protection against a privileged local attacker running as `SYSTEM` or `root` who controls the host OS and can rewrite the entire SQLite file and recompute the chain from genesis. (For enterprise immutability, ship `data/logs/*.log` JSON lines or periodic verified backups off-host.)

---

## 4. Port Isolation Scope: Post-Connection PnP vs Linux `sysfs` vs Pre-Driver IOMMU Limits

| Mechanism | Timing / Layer | Privilege Required | Security Limit |
| :--- | :--- | :--- | :--- |
| **Windows `pnputil /disable-device`** (`WindowsPnpUtilBlocker`) | **Post-connection** (after PnP bus enumeration & initial driver binding) | Administrator (`is_process_admin()`) | Validated via `is_valid_windows_usb_device_id()` (blocks `USB\ROOT_HUB*`, PCI, non-USB paths, shell metacharacters). Cannot stop sub-second BadUSB payloads injected during initial HID enumeration before the monitor loop completes its `pnputil` call. |
| **Linux `sysfs` `authorized=0`** (`LinuxSysfsBlocker`) | USB core `authorized` attribute (`pre-driver` interface binding when de-authorized before probe, or post-discovery de-authorization) | `root` (`euid=0`) or `usb_analyzer` udev ACL (`0664` on `authorized`) | Validated via `extract_linux_usb_port()` (`^[0-9]+-[0-9]+(\.[0-9]+)*$`). Does not protect against electrical hardware attacks or malicious DMA if host IOMMU/VT-d is disabled. |
| **IOMMU / Firmware USB Guard / USB Killer** | Hardware / PCIe / Kernel boot boundary | BIOS / Kernel | **Out of scope** for user-space Python tooling; rely on OS Kernel DMA Protection (`VT-d`/`AMD-Vi`), BIOS USB port disablement, and physical port blockers where pre-enumeration hardware threats are unacceptable. |

---

## 5. Quarantine Vault & Scanner Path / TOCTOU Defenses

`QuarantineVault` (`storage_scanner/quarantine.py`) and `scan_path` (`storage_scanner/scanner.py`) defend against host-escape, symlink/junction attacks, and file-swap TOCTOU races:

1. **Read-Only Scanning & `audit_only` Refusal**:
   - `scan_path()` opens files read-only (`rb`) and never unlinks or modifies media.
   - `QuarantineVault.quarantine_file()` raises `PermissionError` (API HTTP `403`) if `policy_mode == "audit_only"`.
2. **Removable-Root Containment**:
   - `/api/v1/storage/scan` and `/api/v1/quarantine` obtain `allowed_roots` independently from `get_mounted_usb_volumes()`, explicitly skipping Windows `SYSTEMDRIVE` (`C:\`) and checking `_is_reparse_point()`.
   - Source paths containing `..` traversal or outside `allowed_roots` are rejected (`ValueError` -> HTTP `400`/`403`).
3. **Symlink & NTFS Reparse-Point / Junction Blocking**:
   - Rejects `stat.S_ISLNK` and Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`) on the target file, every `allowed_root`, and every intermediate parent directory (`_assert_no_intermediate_reparse`) up to the removable root.
   - `scan_path()` likewise skips reparse points during directory traversal.
4. **Atomic Copy & Triple SHA-256 Verification**:
   - Computes pre-copy `sha256` and `size`.
   - Creates destination `<quarantine_dir>/<uuid>.quar` using `os.open(..., os.O_WRONLY | os.O_CREAT | os.O_EXCL)` + `os.fsync(fd)` and applies `0o600` / Windows `icacls` user-only ACLs.
   - Re-hashes persisted `.quar` file and asserts `copied_sha256 == pre_sha256 == persisted_sha256` and `copied_size == pre_size` before inserting SQLite `quarantine_records` + `audit_log` and unlinking the original file (rolling back DB and `.quar` if unlink fails).
   - `restore_file()` verifies `quarantine_records` containment, checks SHA-256 against `record.sha256`, refuses to overwrite existing files (`FileExistsError` -> HTTP `409`), and verifies post-copy SHA-256 on the mounted removable root.
5. **Bounded ZIP Archive & CSV Formula Defenses**:
   - ZIP inspection in `SignatureEngine._scan_zip_stream()` enforces `max_members = 64`, `max_total_bytes = 8 MiB`, `max_ratio = 100.0`, `max_depth = 2`, flagging `zip_bomb_blocked`, `zip_slip_path_traversal`, and `archive_limit_exceeded`.
   - `/api/v1/reports/events.csv` prefixes dangerous spreadsheet formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`) via `csv_safe_cell()`.

---

## 6. Local API, Origin, CSRF, Rate Limiting & WebSocket Security

Implemented in `code/usb_analyzer/api/security.py` and `code/usb_analyzer/api/main.py`:

- **Loopback Binding & Origin/Fetch-Metadata Guard**:
  - Defaults to `127.0.0.1:8000`.
  - Middleware rejects any request with an `Origin` header whose scheme is not `http`/`https`, contains credentials/paths, or whose host is outside `ALLOWED_ORIGIN_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}` (HTTP `403`).
  - Blocks `Sec-Fetch-Site: cross-site` requests (HTTP `403`) except top-level non-API `GET` navigation (`sec-fetch-mode == "navigate"`).
- **HTTP Security Headers**: Every response attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-cache, no-store, must-revalidate`, and `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site`.
- **Dual Authentication Model** (when `USB_ANALYZER_AUTH_ENABLED=true`):
  - **Machine/Monitor Clients**: `X-API-Token` or `Authorization: Bearer <token>` validated in constant time (`secrets.compare_digest`) against `<data_dir>/.api_token` (bootstrapped via `secrets.token_urlsafe(32)` at `0600` / `icacls` user-only ACL).
  - **Browser Dashboard Sessions**: `GET /api/v1/auth/session` mints an HMAC-SHA256-signed `HttpOnly; SameSite=Lax` cookie (`usb_analyzer_session`) and a bound `csrf_token`. Protected routes require **both** the cookie and matching `X-CSRF-Token` header; cookie alone returns HTTP `401`.
- **WebSocket Telemetry Security (`/api/v1/ws/telemetry`)**:
  - Rejects missing or non-loopback `Origin` and `Sec-Fetch-Site: cross-site` before `accept()` (close `1008`).
  - Authenticates via `HttpOnly` session cookie OR a first-frame JSON auth message `{"type": "auth", "token": "<api_token>"}` within `WS_AUTH_TIMEOUT_SECONDS = 5.0`. Query-string tokens (`?token=...`) and `Sec-WebSocket-Protocol` tokens are **never** accepted.
- **Sliding-Window Rate Limiting**: `SlidingWindowRateLimiter` (`max_requests = 60`, `window_seconds = 60.0`) guards mutating/expensive endpoints (`events.clear`, `devices.block`, `devices.allow`, `devices.scan`, `storage.scan`, `quarantine.*`, `database.backup`, `policy.*`), returning HTTP `429` with `Retry-After`.
