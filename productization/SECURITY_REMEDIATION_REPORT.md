# USB Analyzer v0.2.0 — Security Remediation Report

This report summarizes the concrete security controls implemented, statically scanned, and dynamically tested across **USB Analyzer v0.2.0**.

---

## 1. Static Security & Dependency Audits (Clean Zero Findings)

| Check Tool | Scope & Command | Result |
| :--- | :--- | :--- |
| **`bandit -r code/usb_analyzer -ll -q`** | Python AST SAST scan across **`16,551` lines (`38` Python files)** | **0 Medium/High issues** (eliminated prior Medium `B608` via SQLite parameterized `json_each(?)` query in `core/database.py:add_many`) |
| **`pip-audit --desc on`** | Installed dependency vulnerability check (`77` locked packages) | **0 known vulnerabilities found** (local editable `usb-analyzer` skipped cleanly) |
| **`ruff check --no-cache code`** | Security (`S`), bugbear (`B`), bare exceptions (`BLE`), simplify (`SIM`), flake8/isort | **All checks passed! (`0` errors)** |
| **`mypy --config-file code/pyproject.toml code/usb_analyzer`** | Strict static type verification across **`38` Python modules** | **Success: no issues found (`0` errors)** |
| **`npx biome check src`** | React/TS security (`noDangerouslySetInnerHtml`), lint & formatting (`26` files) | **0 errors, 0 warnings** |

---

## 2. Remediated Vulnerability Highlights

1. **Access Control & Origin Hardening (`ISS-SEC-04`)**:
   - Protected all **16** sensitive GET endpoints (plus **12** POST and **3** DELETE endpoints) behind `AuthDep`.
   - Removed `"testserver"` from production `ALLOWED_ORIGIN_HOSTS`; enabled only via `allow_testserver_origin`, `USB_ANALYZER_ALLOW_TESTSERVER=1`, or `PYTEST_CURRENT_TEST`.
   - Enforced loopback scheme-default (`80`/`443`) + explicit port allowlist validation (`{api_port, 5173, 4173}`) even when an `Origin` header omits an explicit port.
   - Enforced HMAC-bound `expires_at` (`session_token_ttl_seconds = 3600`) inside browser session cookies and automatic session re-bootstrap on WebSocket `1008` closure.
   - Switched browser CSV/JSON/PDF report downloads (`code/frontend/src/api/client.ts`) to authenticated `fetch()` + `X-CSRF-Token` + local `Blob` URLs.
2. **OS Permission & Shutdown Process Safety (`ISS-SEC-02`, `ISS-REL-01`)**:
   - Implemented `restrict_path_permissions()` (`core/config.py`) using `win32security` well-known SIDs (`S-1-5-18`, `S-1-5-32-544`, owner SID with `PROTECTED_DACL_SECURITY_INFORMATION`) and `icacls` fallback (`0700`/`0600` POSIX).
   - Updated `_is_verified_usb_analyzer_pid()` (`service.py`) to inspect command lines and fail **closed** (`False`) on `psutil.AccessDenied` / `psutil.Error`.
3. **Quarantine & Storage Inspection Integrity (`ISS-FUNC-01`, `ISS-DET-01`)**:
   - Encrypted `.zip` (flag `0x1`), corrupted/truncated `.zip`/`.tar`, `.iso`/`.img`, and unreadable/locked files fail closed as **`unable_to_scan` / `partially_scanned`** rather than `0/100 SAFE`.
   - Fixed ISO-9660 `CD001` detection (`_HEADER_SAMPLE_BYTES = 36864`), added `.tar`/`.tgz`/OOXML member scanning, tail YARA scanning (`>5 MiB`), and Windows ADS inspection.
   - `QuarantineVault` unlinks the source **before** committing `quarantine_records` (with compensating recovery on DB failure), validates `_is_reparse_point` & `_assert_no_intermediate_reparse` (including dangling symlinks and cross-drive `target_dir` before resolution), and requires `O_EXCL` + `fsync` + triple SHA-256 verification.
4. **Hardware & HID Attribution Safety (`ISS-CRIT-01..04`, `ISS-SEC-03`)**:
   - Wired `policy_mode = "balanced"` default + `console_hid_self_protect = True` into `PolicyEngine` across API, Windows, and Linux monitors.
   - Typed all Win64 `ctypes` `user32`/`kernel32`/`cfgmgr32` signatures explicitly.
   - Isolated `hDevice == 0` synthetic events (`SendInput`/RDP) strictly to `"SOFTWARE\\UNATTRIBUTED_INPUT"`.
   - Fixed `(VID, PID)` twin validation via `expected_serials` and flagged missing/placeholder serials via `serial_omitted_or_placeholder`.
