# USB Analyzer — Comprehensive Remediation: Implementation Master Plan

## Baseline

| Item | Value |
| :--- | :--- |
| Source branch | `improvements` (tracking `origin/improvements`) |
| Starting commit | `b86a4d9a71700e62d48c7bc3d48832119340162a` (matches the audited HEAD) |
| Implementation branch | `claude/comprehensive-remediation` |
| Working tree at start | Clean (no uncommitted user changes) |
| Product version | `0.2.0` (`code/pyproject.toml`, `core/config.py::APP_VERSION`) |
| Host | Windows 11 Home x64, Python 3.14.0 (repo `venv/`), Node 24.16 / npm 11.13 |
| Live data | `data/usb_analyzer.db` and `code/data/usb_analyzer.db` exist. **Never opened for writing, moved, or deleted.** All tests use temp dirs via `tests/conftest.py`. |
| Running processes | None (no USB Analyzer python processes at start) |
| Baseline backend tests | `pytest --ignore=tests/test_e2e_browser.py`: all passed, 2 skipped (directory symlink privilege on this host) |
| Baseline frontend | `tsc --noEmit` clean; `biome check src` fails on formatting only (CRLF working-tree line endings) |

**Audit input:** the post-improvement audit folder `productization/post_improvement_audit/` named in the
remediation prompt is **not present** in the repository, its history, or the operator's machine. The operator
instructed: *"Audit will be done after implementation."* Therefore findings are taken from (a) the `NEW-*`
findings described in the remediation prompt, (b) the prior 49 `ISS-*` items in
`productization/REMEDIATION_TRACEABILITY.md`, and (c) each agent's own verification against the current code.
Every finding is re-verified in code before it is fixed.

## Ground rules for every agent

1. Preserve every feature, page, dialog, endpoint, table, config option, and the existing UI design. Repair, don't remove.
2. Never touch the real databases in `data/` or `code/data/`, real quarantine contents, or user settings. Use `tmp_path`.
3. Do **not** run any `git` command that writes (commit, checkout, reset, stash, clean, switch, add). The orchestrator commits.
4. Edit only files you own (matrix below). For a file in "shared regions", edit only your region and re-read the file immediately before each edit (other agents edit other regions concurrently).
5. Never disable or enforce against the real keyboard/mouse. Enforcement in tests must run with `enforcement_dry_run=True` or a fake blocker.
6. A GateGuard hook asks you to state facts before the first edit of each file and before the first Bash call. Answer it truthfully and retry; do not try to disable it.
7. Run only the tests relevant to your area while working (`..\venv\Scripts\python.exe -m pytest tests/<file> -q` from `code/`). The orchestrator runs the full suite at checkpoints.
8. Add a behavioral regression test for every significant fix. Use explicit `pytest.skip("reason")`, never a silent `return`.
9. Report: files changed, root causes, fixes, tests added, test commands + results, contract changes, limitations, conflicts.

## File ownership matrix

| Agent | Workstream | Owns (exclusive) | Shared regions |
| :--- | :--- | :--- | :--- |
| A1 | API auth & app security | `api/security.py`, `api/schemas.py` (auth models), `tests/test_api_security.py` (new) | `api/main.py`: app factory, middleware, `/auth/*`, WebSocket endpoint, `ConnectionManager`, `ApiRuntime.__init__`/lifespan, module bottom (`app = ...`, `reconfigure_for_tests`). `service.py`: `ensure_api_token`, launch-ticket helpers, `open_dashboard`/browser opening. `tests/test_api.py`: session-bootstrap tests only. |
| A2 | DB, backup/restore, quarantine | `core/database.py`, `core/migrations.py`, `storage_scanner/quarantine.py`, `tests/test_database.py`, `tests/test_quarantine.py`, new `tests/test_data_integrity_*.py` | `api/main.py`: bodies of the `/database/*` and `/quarantine*` route handlers (+ helper `_resolve_safe_backup_path`). |
| A3 | Windows discovery & identity | `device_monitor/windows.py`, `device_monitor/fingerprint.py`, `policy/enforcement.py`, `tests/test_windows_volume_mapping.py`, `tests/test_fingerprint.py`, new `tests/test_windows_*.py` | — |
| A4 | Linux discovery | `device_monitor/linux.py`, `tests/test_linux_monitor.py`, new `tests/test_linux_*.py`, `tests/fixtures/sysfs/**` | — |
| A5 | HID / BadUSB / policy | `hid_detector/*`, `policy/engine.py`, `policy/models.py`, `policy/store.py`, `device_monitor/monitor.py`, `tests/test_hid_detector.py`, `tests/test_policy.py`, `tests/test_device_monitor.py`, new `tests/test_hid_lockout_*.py` | `api/main.py`: bodies of `/devices/block`, `/devices/allow`, `/policy/*` handlers. |
| A6 | Storage scanner | `storage_scanner/{analyzer,scanner,signatures,service}.py`, `storage_scanner/rules/*`, `tests/test_storage_scanner.py`, `tests/test_signatures.py`, `tests/test_storage_scan_service.py`, new `tests/test_scanner_*.py` | `core/config.py`: only the `storage scanner limits` block. `api/main.py`: body of `/storage/scan` and `/storage/results`. |
| A7 | Frontend & UX | `code/frontend/**` (incl. `package.json`, test infra), `api/static/dist/**` (build output) | — |
| A8 | Deployment (Windows + Linux) | `deploy/**`, root `*.bat`, `.env.example` files, `docs/DEPLOYMENT.md`, `docs/TROUBLESHOOTING.md` | — |
| A9 | QA & CI (wave 2) | `tests/conftest.py`, `.github/workflows/ci.yml`, `tests/test_e2e_browser.py`, `tests/test_dashboard.py`, `tests/test_benchmarks.py`, `tests/test_cross_platform_capabilities.py` | — |
| A12 | Process lifecycle & state (wave 2) | `service.py` (process/PID/monitor lifecycle parts), `core/capabilities.py`, `core/api_client.py`, `core/spool.py`, `tests/test_service.py` | `core/config.py`: only the `process lifecycle` block. |
| A10 | Independent security review (wave 3) | read-only; files findings back to owners | — |
| A11 | Product acceptance review (wave 3) | read-only | — |
| A0 | Orchestrator | `core/contracts.py`, `core/config.py` (outside agent blocks), `core/events.py`, `productization/comprehensive_remediation/**`, integration of everything | all |

## Shared contracts (authoritative)

### C1. Status enums — `usb_analyzer/core/contracts.py`

* `EnforcementStatus`: `detection_only`, `block_pending`, `blocked_active_port`, `block_failed`, `block_requires_elevation`, `block_requires_reboot`, `unavailable`, `unverified`, `unblocked_active_port`, `unblock_failed`. Every block/unblock event carries `details.enforcement_status` and `details.enforcement_message`; legacy `details.blocked` (bool) and `details.action_taken` (text) remain, and `blocked` is `true` **only** for `blocked_active_port`.
* `ScanClassification`: `clean`, `suspicious`, `confirmed_malicious` (UI label "Malicious indicator confirmed"), `untrusted`, `unable_to_scan`, `partially_scanned`, `excluded`, `error`. Use `normalize_scan_classification()` when reading stored data; unknown → `error`, never `clean`. Aggregate verdicts use `worst_scan_classification()`.
* `QuarantineState`: `pending`, `quarantined`, `restoring`, `restored`, `deleted`, `failed` (transitions documented in the enum docstring).
* `VolumePresence`: `mounted`, `previously_mounted`, `disconnected`, `blocked`.
* Runtime capability truth: existing `core.capabilities.CapabilityState` (`ACTIVE`, `INACTIVE`, `DEGRADED`, `UNAVAILABLE`, `UNSUPPORTED`, `ERROR`).

### C2. Browser session bootstrap (fixes NEW-01, NEW-10)

* `POST {prefix}/auth/launch-ticket` — requires the API token (`X-API-Token` or `Authorization: Bearer`). Returns `{"ticket": str, "expires_in": int, "dashboard_url": "http://127.0.0.1:<port>/#launch=<ticket>"}`. The ticket is single-use, random 32 bytes, stored **hashed** in API-process memory (bounded, max 32 outstanding), TTL `settings.launch_ticket_ttl_seconds` (120 s).
* `POST {prefix}/auth/session` — body `{"launch_ticket": str | null}`. Issues a session (HttpOnly, `SameSite=Strict`, `Path=/` cookie + CSRF token in JSON) **only if** one of:
  1. a valid, unused, unexpired launch ticket (consumed atomically), or
  2. a valid, unexpired session cookie (renewal: rotates the session id, keeps the original issue time, refuses beyond `session_absolute_ttl_seconds`), with an allowed `Origin` header present, or
  3. a valid API token header (CLI/tests).
  Otherwise `401`. Response: `{"csrf_token": str, "auth_enabled": bool, "expires_at": int, "absolute_expires_at": int}`.
* `GET {prefix}/auth/session` — **never mints credentials.** Read-only probe: `{"authenticated": bool, "auth_enabled": bool, "expires_at": int | null}` (cookie validity only). Documented breaking change (was a minting endpoint — the vulnerability).
* `auth_enabled=False` keeps its current dev-only meaning.
* Cookie payload carries `session_id`, `issued_at`, `expires_at`; HMAC key derived from the API token (unchanged), so sessions survive API restarts but die on token rotation.
* Launchers/CLI (`usb-analyzer open`, `start`, Start-menu shortcut, `.bat`) mint a ticket with the token and open `dashboard_url`. The fragment never reaches server logs/Referer. The frontend reads `#launch=`, POSTs it, then `history.replaceState` removes it.
* No ticket and no valid cookie → frontend shows a non-destructive "Session required — open USB Analyzer from its launcher (or run `usb-analyzer open`)" state inside the existing shell (no redesign).
* **Host validation** (DNS rebinding): every HTTP and WebSocket request must carry `Host` ∈ {`127.0.0.1`, `localhost`, `[::1]`} with port = `settings.api_port` (dev ports 5173/4173 only when `allow_dev_origins`), or `testserver` only when `allow_testserver_origin`. Otherwise `421 Misdirected Request` (JSON `detail`). `Origin`, when present, must match the same allowlist. Dev origins are **not** allowed unless `allow_dev_origins`.
* Implicit `PYTEST_CURRENT_TEST` checks are removed from product code. Tests set `USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN=1` and `USB_ANALYZER_ENFORCEMENT_DRY_RUN=1` explicitly (done in `tests/conftest.py`).
* **WebSocket**: authenticated by session cookie (or first-frame API-token auth, unchanged). Auth failure closes with code **4401**; origin/host policy failure closes with **1008**. The client refreshes the session once via `POST /auth/session` (cookie renewal) on 4401, then reconnects; on a second 4401 or any 1008 it stops and shows the session-required state. Reconnects trigger a full core-data refresh (backfill).
* No GET request mutates state. The `?toast_action=` URL parameter only opens the existing decision dialog for an operator click; it never calls block/allow by itself.

### C3. API token handling

* `ensure_api_token` writes through the exclusive `O_EXCL` descriptor (no close-then-reopen TOCTOU), fsyncs, restricts ACLs before `os.replace`.
* `security.py` caches the token in memory keyed by `(path, st_mtime_ns, st_size)`; ACL tightening runs only at creation/rotation, not per request.

### C4. Scan result evidence (per file analysis dict)

```
classification: ScanClassification
risk_score: int 0-100
confidence: "low" | "medium" | "high"
coverage: {"bytes_total": int, "bytes_scanned": int, "complete": bool, "method": "full"|"sliding_window"|"sampled", "gaps": [str]}
scan_notes: [str]                         # human-readable reasons for unable/partial/excluded
yara_matches / matches: [ {
    "rule": str, "namespace": str, "tags": [str], "tactic": str, "severity": str,
    "description": str, "source": "yara-x"|"heuristic"|"hash-ioc"|"host-av",
    "matched_patterns": [ {"identifier": str, "offset": int, "length": int} ],
    "confidence": "low"|"medium"|"high" } ]
```
Per scan: `files_total_seen`, `files_scanned`, `files_analysis_truncated` (bool) + `analysis_limit`, `partially_scanned_count`, `unable_to_scan_count`, `excluded_count`, `scan_complete` (bool), `cancelled` (bool), and an aggregate `classification` via `worst_scan_classification`. Existing keys are kept.

### C5. Quarantine without a mounted source (NEW-07)

* Quarantine requires the source file to be inside a currently mounted, verified USB volume **or** to match a recorded `file_analyses` row (same scan_id/device, same path, same SHA-256 re-verified at copy time).
* Restore never writes back to an arbitrary stale path. Restore targets: (a) the original path only if its volume is currently mounted and verified, or (b) an operator-selected `target_dir` that is validated (absolute, exists, not a reparse point, not inside the vault, the app data dir, or a system directory). The frontend offers destination selection.
* Device identity for UASP/SCSI storage resolves to the parent USB device id (`USB\VID_xxxx&PID_xxxx\...`) via `fingerprint`/`windows.py`; `is_enforceable_usb_device_id` accepts the canonical parent id, and handlers map SCSI/USBSTOR ids to the parent before enforcement.

### C6. Database restore (NEW-05)

`DatabaseBackupManager.restore_backup` validates a read-only candidate (integrity, `user_version` ≤ current, required tables/columns), stages a copy, migrates the staged copy only, verifies it, takes a pre-restore safety backup of the live DB (WAL-checkpointed), then atomically replaces via `os.replace` with rollback. Any failure before replacement leaves the live DB byte-identical. API returns `422` with a sanitized message.

## Execution waves

* **Checkpoint A** — baseline, contracts, config flags (this document). Commit.
* **Wave 1 (parallel)** — A1, A2, A3, A4, A5, A6, A7, A8.
* **Checkpoints B–F** — orchestrator reviews each agent's diff and evidence, runs the full suite, resolves `api/main.py` region conflicts, commits per workstream.
* **Wave 2** — A12 (process lifecycle/shared state/capabilities truth), A9 (QA/CI, conftest, E2E isolation, skips), follow-up fixes from review.
* **Wave 3** — A10 independent security review, A11 acceptance review; owners fix confirmed findings.
* **Checkpoint H** — full regression: pytest (all), ruff, mypy, bandit, frontend tsc/biome/vitest/build, Playwright E2E, PowerShell/bash syntax checks; reports 01–10.

### C7. Blocker result type

`core.contracts.EnforcementResult(status, message, device_id)` with `.succeeded` and `.as_legacy_tuple()`. Blockers (A3 Windows, A4/A3 Linux in `policy/enforcement.py`) add `disable_device_result()` / `enable_device_result()`; legacy `(bool, str)` methods stay as wrappers. The policy engine (A5) prefers the `*_result` methods and falls back to `enforcement_result_from_legacy()`.

## Wave 1 interruption and recovery (2026-12-06)

All eight wave-1 agents were terminated mid-edit by an API usage limit. No work was lost:
their partial edits were committed as WIP checkpoint `8321f48`.

Orchestrator actions during recovery:

1. **Unblocked the build.** A6's in-progress rule edits referenced two YARA globals it had
   documented at the top of `rules/usb_malware.yar` but not yet declared, so rule compilation
   failed and *every* consumer of `SignatureEngine` (including API startup and test collection)
   raised `CompileError`. Completed that contract in `signatures.py`: declared
   `scan_window_offset` (int) and `file_is_pe` (bool) on the compiler, threaded
   `window_offset` / `file_is_pe` through `scan_content_detailed` and `scan_content`, and
   derived `file_is_pe` via the existing `analyzer.header_is_pe` when the caller passes a whole
   buffer at offset 0. Sliding-window callers must pass the file-level `file_is_pe` explicitly,
   because a mid-file window does not contain the header. Verified: 23 rules compile, EICAR
   matches, a benign mid-file window matches nothing.
2. **Measured the real state:** backend suite 237 passed / 12 failed / 6 skipped. All 12
   failures were unfinished-rewrite boundaries inside a single owner's area (A1 1, A2 1, A4 2,
   A5 1, A6 7); none were cross-workstream integration breaks.
3. **Reviewed the unreviewed work** for injected instructions and destructive behaviour. New
   outbound URLs were npm-registry entries from the Vitest/testing-library install only.
   `DatabaseBackupManager._rollback(None)` deleting the live database was examined closely and
   is correct: the safety backup is only skipped when no live database existed, so that branch
   restores the prior state (no database) rather than destroying user data.
4. **Confirmed feature preservation** against the `b86a4d9` baseline: all 36 routes present
   (plus `POST /auth/launch-ticket` and `POST /auth/session` per contract C2), all 8 tables
   present (plus `event_chain_anchors` for retention/hash-chain anchoring).
5. **Resumed all eight agents** with their transcripts intact and the specific remaining work.

Standing rule reaffirmed for the failing pre-existing tests: where a test encodes superseded
vocabulary or the old unsafe behaviour it is rewritten to the agreed contract and listed in the
owner's report; assertions are never loosened merely to go green.

### Carried into wave 2 — A12 (capabilities truth), raised by A4

* Report Linux discovery truthfully via `linux.probe_linux_discovery_capability()` and
  `LinuxUdevProvider.get_discovery_status()` (both return `ACTIVE` / `DEGRADED` /
  `UNAVAILABLE` matching `CapabilityState`): the capability must read DEGRADED when the mount
  table or `/dev/input/event*` nodes are unreadable, or when pyudev is absent.
* Linux evdev capability status must use the probe's readable-node counts, not the mere
  presence of code.
* The enforcement mechanism text describes Linux blocking as "pre-driver". That is inaccurate
  unless `authorized_default=0` is set on the root hub (writing `authorized` only de-authorizes
  a device after enumeration and driver bind). A8 owns the rules/docs wording; A12 owns the
  capability string. Both must agree and must not overclaim.
* When sysfs `authorized` cannot be read, device status is now reported as `"Unknown"` rather
  than `"Authorized"` — keep that honesty when surfacing it.

### Accepted design notes (orchestrator review)

* `device_monitor/linux.py` carries an explicit module-level test seam, `_COLON_ESCAPE`
  (default `None`), because Windows test runners cannot store `:` in fixture filenames. Reviewed
  and accepted: it only decodes fixture *filenames*, defaults to off, and alters no security or
  enforcement decision — unlike the implicit `PYTEST_CURRENT_TEST` bypasses that were removed.
  It must never gain production behaviour.
* Blocker dry-run deliberately keeps the legacy `(bool, str)` return as `True` for backward
  compatibility while the contract result reports `unverified`, so no caller can read a dry run
  as a confirmed block.
