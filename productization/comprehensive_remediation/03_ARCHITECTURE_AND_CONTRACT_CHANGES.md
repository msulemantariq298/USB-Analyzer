# 03 — Architecture and Contract Changes

The architecture is unchanged: local-first FastAPI + SQLite backend, a separate monitor process, a React/TypeScript
dashboard served as static files, Windows (SetupAPI/WMI/pnputil) and Linux (sysfs/udev/evdev) platform providers.
No new services, queues, databases or network dependencies were introduced. Every change below was required by a
specific finding; the "Compatibility" column states what an existing caller experiences.

Route check at the first checkpoint (after wave 1): all **36** baseline routes were still present (extracted from the
decorators at `b86a4d9` and at HEAD) and the database kept all **8** baseline tables. The only additions were
`POST /auth/launch-ticket`, `POST /auth/session` and the `event_chain_anchors` table. Wave 2 and later edits changed
handler bodies only and added response fields. A11's independent re-verification is recorded in
`02_FEATURE_PRESERVATION_REGISTER.md`.

## 1. Shared contracts (`core/contracts.py`, new)

One module defines the status vocabulary so eight workstreams could not invent conflicting names.

| Contract | Content | Compatibility |
| :--- | :--- | :--- |
| C1 `EnforcementStatus` | `detection_only`, `block_pending`, `blocked_active_port`, `block_failed`, `block_requires_elevation`, `block_requires_reboot`, `unavailable`, `unverified`, `unblocked_active_port`, `unblock_failed`. `EnforcementResult` carries it; `as_legacy_tuple()` keeps the old `(bool, str)` shape. | Additive. Existing `details.blocked` and `details.action_taken` remain; `blocked` is now `true` **only** for `blocked_active_port`. |
| C1 `ScanClassification` | `clean`, `suspicious`, `confirmed_malicious`, `untrusted`, `unable_to_scan`, `partially_scanned`, `excluded`, `error`, with a precedence so incomplete coverage always outranks `clean`. `normalize_scan_classification()` maps stored legacy values; **unknown → `error`, never `clean`**. | Legacy values (`informational`, `low/medium/high_suspicious`, `malicious`, …) are normalized on read, so stored scans still display. See 2.4. |
| C1 `QuarantineState` | `pending → quarantined → restoring → restored / failed`, plus `deleted`. | Additive; existing statuses preserved. |
| C1 `VolumePresence` | `mounted`, `previously_mounted`, `disconnected`, `blocked`. | **Defined but not yet returned by any endpoint** (see 09). |
| C7 blocker result | `disable_device_result()` / `enable_device_result()` on both blockers; legacy methods remain as wrappers. The policy engine prefers the new methods and falls back to `enforcement_result_from_legacy()`. | Callers using the old boolean methods keep working. |

## 2. API changes

### 2.1 Session bootstrap (NEW-01, NEW-10) — **breaking change, intentional**

| Before | After |
| :--- | :--- |
| `GET /auth/session` minted a session for any same-origin request, so any local process or page that could reach the loopback port obtained authenticated access. | `GET /auth/session` is a **read-only probe** and never sets a cookie. |
| — | `POST /auth/launch-ticket` (requires the API token) returns a **single-use**, hashed-at-rest, 120 s ticket and `dashboard_url = http://127.0.0.1:<port>/#launch=<ticket>`. |
| — | `POST /auth/session` issues a session only for a valid unused ticket, a valid cookie (renewal, bounded by an absolute lifetime), or the API token. Otherwise 401. |
| Cookie `SameSite=Lax`, legacy payload | `HttpOnly; SameSite=Strict`, HMAC-signed versioned payload with `session_id`, `issued_at`, `expires_at`. Legacy, unsigned and tampered cookies are refused. |

**Compatibility impact.** (a) Anything that relied on `GET /auth/session` to obtain a cookie must use the ticket flow;
the supplied launchers (`usb-analyzer open`, `start_usb_analyzer.bat`, the Start Menu shortcut) already do. (b) Existing
browser sessions are invalidated once and the user must reopen the dashboard from a launcher. (c) Scripts that use the
`X-API-Token` header are unaffected. The fragment (`#launch=`) never reaches server logs or `Referer`, and the frontend
removes it from the URL after the first POST.

### 2.2 Network guards

* **Host validation (DNS rebinding):** every HTTP and WebSocket request must carry a loopback `Host` on the API port;
  otherwise `421`. `Origin`, when present, must match the same allowlist.
* Vite dev ports 5173/4173 are **off by default** (`allow_dev_origins`); `testserver` only when
  `allow_testserver_origin`. The implicit `PYTEST_CURRENT_TEST` detection was removed from product code; the test suite
  sets the explicit switches in `conftest.py`.
* WebSocket auth failure closes with **4401**, policy failure with **1008**.
* The default app is now created lazily (`__getattr__` in `api/main.py`), removing import-time side effects; existing
  startup commands are unchanged.

### 2.3 Enforcement responses

`POST /devices/block` and `/devices/allow` gain `enforcement_status`, `enforcement_message`, `console_hid_protected`;
`blocked` and `port_enabled` are true only for confirmed states. The string "Isolated & Disabled" was removed from the
backend and from report fallbacks. A block of an enrolled console keyboard/mouse still proceeds on explicit operator
action but returns a warning.

**Device-id canonicalization (orchestrator):** Block, Allow and Isolate map an id the strict validator refuses (for
example a UASP `SCSI\DISK…` node) to its physical USB parent via the live inventory. Ids that were already enforceable
(`USB\`, `USBSTOR\`, `…&MI_xx`) are **deliberately left untouched** and never trigger an inventory query, so existing
behaviour does not change. This is narrower than contract C5's wording ("map SCSI/USBSTOR ids to the parent before
enforcement"); it was chosen to avoid changing the enforcement target of working flows. Unmappable or injection-shaped
ids are still refused with 400.

### 2.4 Scan results (C4)

Per file: `classification`, `confidence`, `coverage {bytes_total, bytes_scanned, complete, method, gaps}`, `scan_notes`,
structured `matches` (rule, namespace, tags, tactic, severity, confidence, description, source, matched_patterns, and
optionally `archive_member`, `vba_module`, `alternate_data_stream`). Per scan: `scan_complete`, `cancelled`,
`partially_scanned_count`, `unable_to_scan_count`, `error_count`, `excluded_count`, `files_analysis_truncated`, and an
aggregate `classification` that is **never `clean` when anything was incomplete**. Existing keys are kept.

**Compatibility impact.** The scanner no longer *emits* `informational` / `low_suspicious` / `medium_suspicious` /
`high_suspicious`; `/storage/results` normalizes stored rows onto the new vocabulary, and the frontend maps legacy
values. External consumers that match the old strings need updating. Heuristic scores are now capped at 79, so a
"critical" level implies confirmed evidence; scores for some inputs therefore **differ from earlier versions**
(for example a generic PE with keylogger-like strings went from 100 / `confirmed_malicious` to 20 / `untrusted`).

### 2.5 Other additive changes

* `/health`: `monitor_status` (`running` / `stalled` / `stopped` / `absent`) and `monitor_heartbeat_age_seconds`;
  `status` still describes the API and database only.
* `/policy/status`: `blocked_devices`, `protected_console_devices`, `console_hid_self_protect`.
* `/scanner/rules`: `rule_count`, `namespaces`, `limits`, and per-rule metadata.
* `/storage/scan`: deduplicates targets, adds aggregate classification and completeness fields.
* `/database/restore`, `/quarantine/{id}/restore`: richer, sanitized errors (403/404/409/422/423/503/507) and
  `safety_backup` / `target_dir` handling; see report 05.

## 3. Data model changes (all additive)

* New table `event_chain_anchors` (hash-chain anchoring across retention purges).
* Shared policy state stored as rows in the existing `policy_settings` table (`blocked_device:<id>`,
  `console_hid_identity:<key>`, `console_hid_device:<id>`, `policy_state_rev`, `monitor_heartbeat`) — **no schema
  migration** was needed for this.
* Coverage, scan notes and absolute paths are kept inside the existing `metadata_json` column; no new columns.
* `monitor_heartbeat` now also carries `is_admin` and `enforcement_dry_run`.

## 4. Process model

* One authoritative shared state in SQLite (no new IPC). Cross-process readers use a revision counter and a bounded
  refresh interval.
* A fresh monitor heartbeat counts as "monitor running", so Scheduled-Task / systemd deployments no longer get a second,
  unelevated monitor. Process identity is verified by command line **and** create time; a recycled PID is never
  terminated. `start` is serialised by an OS lock. `open --no-start` / `service_managed` prevent spawning under a
  manager.
* Detection model: HID injection confidence is multi-signal (rate, sustained burst, key diversity, cadence); low and
  medium confidence alert only, high confidence blocks only in enforce mode (or balanced for a newly attached device)
  and never blocks an enrolled console device or one whitelisted by exact identity. Unattributed input never blocks.

## 5. New and changed settings

`allow_dev_origins`, `session_token_ttl_seconds`, `session_absolute_ttl_seconds`, `launch_ticket_ttl_seconds`,
`enforcement_dry_run`, `service_managed`, `monitor_heartbeat_max_age_seconds`, `service_lock_timeout_seconds`,
`disable_notifications`, and a block of scanner limits (`scan_window_bytes`, `scan_window_overlap_bytes`,
`scan_full_buffer_bytes`, `scan_max_file_bytes`, `scan_file_time_budget_seconds`, `yara_scan_timeout_seconds`,
`scan_max_files`, `scan_analysis_limit`, `archive_max_*`, `office_max_container_bytes`, `scan_ads_max_streams`,
`scan_authenticode_check`, `scan_max_workers`, `scan_max_queued`, `host_av_timeout_seconds`). **No existing setting was
removed or renamed and no existing default changed**; `get_repo_root()` now returns `None` for an installed layout so
defaults can no longer point into Program Files.

## 6. Deliberately not changed

* The relative-path anchoring rules for `DATA_DIR` / `DATABASE_PATH` (documented in `.env.example`) — changing them would
  alter existing behaviour.
* The legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` environment alias in `api/security.py` is still honoured as an explicit
  opt-in (never implicit). It is flagged for the security review.
