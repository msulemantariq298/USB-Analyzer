# 08 — Wave 3A API Security, Contracts & Performance Report (`backend-sec-architect`)

## Completed Fixes
- **`AUD-SEC-003` (`A10-04`):** Added `confirm_console_hid: bool = False` to `DeviceBlockRequest` (`api/schemas.py`). `POST /api/v1/devices/block` returns HTTP `409` (`error_code: "console_hid_confirmation_required"`) when targeting an enrolled console HID without explicit confirmation.
- **`AUD-SEC-004` (`A10-08` WS CSRF + `A10-09` Session Revocation):** Added thread-safe `SessionRevocationStore` (`api/security.py`), `POST /api/v1/auth/logout`, immediate revocation of rotated session IDs during `/auth/session` renewal, rejection of revoked cookies in `GET /auth/session`, and mandatory first-frame `{"type": "auth", "csrf_token": ...}` WebSocket verification (`WS_AUTH_TIMEOUT_SECONDS = 5.0`, `4401` on failure) plus `ws_manager.close_session()` disconnect on logout.
- **`AUD-SEC-005` (`A10-10`):** Removed `USB_ANALYZER_ALLOW_TESTSERVER` env backdoor (`api/security.py`) and `__module__` test detection from `api/main.py` (`inspect.signature` used instead). *(Note: `policy/enforcement.py:117` still contains a `__module__` check to be cleaned in Wave 4.)*
- **`AUD-SEC-006`:** Made `GET /api/v1/capabilities` strictly read-only (`capabilities.py` no longer creates `quarantine_dir` or opens `OfflineEventSpool` write DB); failed closed in `restrict_path_permissions` (`core/config.py:389-392`); introduced `NotificationDispatcher` in `core/windows_notifier.py`.
- **`AUD-DB-002` & `AUD-DB-003` (API):** Hardened `_resolve_safe_backup_path` against reserved DOS device names, ADS colons, trailing dots/spaces, and missing `.db`; wired `DatabaseBackupManager.list_backups` and `chain_valid`/`broken_event_ids`/`anchored_gaps` + `422` mapping on `POST /api/v1/database/restore`.
- **`AUD-FE-001` (Backend) & `AUD-PERF-001`:** Added `enforcement_status` to `SummaryDeviceItem`, removed unused `VolumePresence` from `core/contracts.py`, replaced 10,000-row quarantine scan in `/summary` with SQL `COUNT(*)`, consolidated `/capabilities` read-only DB & PID probes, offloaded remaining sync calls via `asyncio.to_thread`, and added `code/usb_analyzer/api/static/dist/** -text` to `.gitattributes`.

## Verification (`backend-sec-architect`)
- `197 passed in 42.19s` + `94 passed in 19.46s` (with `-W error::ResourceWarning`).
- `ruff check`, `mypy` (Windows), and `mypy --platform linux` across all `41` files exited `0`.
