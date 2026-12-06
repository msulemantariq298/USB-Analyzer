# 02 - Feature Preservation Register (A11 independent acceptance review)

Baseline: `b86a4d9` (pre-remediation). HEAD: `claude/comprehensive-remediation` at `1961635` plus the orchestrator's
uncommitted edits present in the working tree during review (`code/usb_analyzer/api/main.py`,
`code/tests/test_uasp_device_identity_api.py`). Reviewer: A11 (read-only; did not author this code).
Status legend: UNCHANGED, IMPROVED, CHANGED (behaviour differs; justification judged), REMOVED (regression).

**Headline: no REMOVED items were found.** Every route, table, column, index, Settings field, CLI command,
frontend component file, element id, report column, YARA rule, hash IOC, launcher shortcut and policy mode present at
`b86a4d9` is present at HEAD. All schema/response-shape deltas are additive. Behaviour changes are listed under CHANGED
with a judgement.

## 1. API surface (extracted by `ast` from `api/main.py`, both commits)

36 route decorators at baseline, 38 at HEAD (the 2 additions are `POST /auth/launch-ticket`, `POST /auth/session`).
Method+path set: all 36 baseline entries present, none renamed.

| Feature / Area | Baseline evidence (b86a4d9) | HEAD evidence | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Route set (36 baseline routes) | `api/main.py` decorators | same 36 + 2 | UNCHANGED (+2 IMPROVED) | AST diff of both files (`scratchpad/a11/routes_*.txt`) | Only diff: `GET /auth/session` handler/response model, below |
| `GET /auth/session` | `bootstrap_auth_session` -> `SessionBootstrapResponse` (minted cookie on GET) | `get_auth_session_status` -> `SessionStatusResponse` (read-only probe) | CHANGED (justified, documented breaking change) | AST diff + live probe | GET minting was the vulnerability (NEW-01). Dashboard must be opened via launcher/ticket |
| `POST /auth/session`, `POST /auth/launch-ticket` | absent | present | IMPROVED (new) | walkthrough: ticket -> session 200, replay 401, `GET` probe `authenticated:true` | Cookie `HttpOnly`, `SameSite=Strict` |
| Response shapes (summary, devices/connected, events, analytics, capabilities, health, policy/status, whitelist, scanner/rules, storage/results, quarantine, audit, integrity, backups, POST storage/scan, POST backup) | baseline app driven with TestClient | HEAD app driven identically | IMPROVED (additive only) | recursive key-shape diff, `scratchpad/a11/cmp.py`: zero REMOVED/CHANGED keys on 16 endpoints, only `added` keys | e.g. `health.monitor_status`, `storage scan.classification/scan_complete`, `capabilities.*.metadata.enforcement_status` |
| `schemas.py` | baseline models | additions only (`SessionCreateRequest`, `SessionStatusResponse`, `LaunchTicketResponse`, optional fields on quarantine/restore/health/DB restore) | IMPROVED | `git diff` of schemas.py: no `-` lines other than none | no field removed/renamed |
| `POST /devices/block|allow|quarantine` device-id validation | accepted `USB\VID_1&PID_2\S` (non-hex) -> 200 | rejects non-canonical ids with 400 "Invalid or non-USB device_id" | CHANGED (justified) | A/B run with fake id (400 at HEAD, 200 at baseline); real ids (`VID_1234&PID_5678`) work | Tightened for UASP identity/enforcement; real devices unaffected |
| `DELETE /events` | requires `?confirm=true` | same | UNCHANGED | code + walkthrough (400 without confirm) | |
| `POST /devices/block` response | `{status, device_id, blocked, summary,...}` | same keys + `enforcement_status`, `enforcement_message`, `console_hid_protected`; `blocked:false` and `unverified` in dry run | IMPROVED | walkthrough in dry-run | honest labelling |
| Host header validation (421), origin policy | n/a | new | IMPROVED | `test_api_security.py` (passes) | could block unusual loopback host aliases; documented |

## 2. Database

| Feature / Area | Baseline evidence | HEAD evidence | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Tables (8) and every column | `core/migrations.py` v3 | all present | UNCHANGED | created fresh DB with baseline code and HEAD code, diffed `sqlite_master`/`table_info` (`scratchpad/a11/schema_*.txt`) | |
| `event_chain_anchors` table + index | absent | present (v4) | IMPROVED (new) | same diff | additive |
| `quarantine_records` | 16 columns | + `state_changed_at, source_removed, restore_target, last_error, scan_id, file_analysis_id, authorization` | IMPROVED | same diff | additive |
| Indexes | all baseline indexes | all present | UNCHANGED | same diff | only +1 index |
| Migration v3 -> v4 on real baseline data | n/a | non-destructive | UNCHANGED data | built a 5-event baseline v3 DB with the baseline code, opened with HEAD `EventStore`: version 4, `integrity ok`, count 5, hash chain valid, head hash identical | forward-only, backward-conscious |
| Backup / list / restore | `DatabaseBackupManager` | same + validation, safety backup, rollback | IMPROVED | walkthrough (temp DB): backup 200, list, restore 200 with `safety_backup`, `quarantine_reconciliation` | |
| Retention purge, event clear, integrity verify | present | present | UNCHANGED | walkthrough: purge 200, integrity valid | clear needs `?confirm=true` (baseline too) |

## 3. Configuration (`core/config.py`, `.env.example`)

| Feature / Area | Baseline | HEAD | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Every `Settings` field | `config.py` | all present, no `-` lines other than the `get_repo_root` docstring/rename | UNCHANGED | `git diff` filtered on `^-` | defaults unchanged |
| New settings (`allow_dev_origins`, `session_absolute_ttl_seconds`, `launch_ticket_ttl_seconds`, `enforcement_dry_run`, ~25 scanner limits, lifecycle block, `service_managed`, `disable_notifications`) | absent | present, validated | IMPROVED | diff | `disable_notifications` formerly a raw env read; same env var still honoured |
| `get_repo_root()` | returns checkout/app root | returns `None` for installed layouts; new `get_app_root()` | CHANGED (justified) | read | prevents defaults landing in read-only `Program Files`; callers must handle `None` |

## 4. CLI, launchers, packaging

| Feature / Area | Baseline | HEAD | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `usb-analyzer` commands `start stop open open_dashboard dashboard status` + `--no-browser --monitor --json` | `service.py:540-561` | all present | UNCHANGED | read argparse | |
| `launch-url` command, `--no-start` | absent | present | IMPROVED (new) | read | |
| `start_usb_analyzer.bat` / `stop_usb_analyzer.bat` | present | present (rewritten for path safety, ticket open) | CHANGED (justified) | `git diff --stat`, `test_deploy_static.py` | not executed end to end here |
| Start-menu icons (Start Console, Stop, Uninstall), `installtasks` task, `[Run]`/`[UninstallRun]` | `usb_analyzer.iss` | same three icons, task kept (description clarified), post-install open launcher added | UNCHANGED/IMPROVED | grep of `.iss` sections | installer not built/run here (no ISCC) |
| Windows scripts (`bootstrap_venv`, `build_bundle`, `install_service`, `uninstall_service`, `upgrade_backup`) | present | all present (+`preinstall`, `post_install`, `run_component`, psm1) | UNCHANGED + IMPROVED | `git diff --name-status` | not executed (no admin/installer) |
| Linux systemd units | `usb-analyzer-api.service`, `usb-analyzer-monitor.service` (static files) | replaced by `*.service.in` templates rendered by `install.sh`, plus `usb-analyzer.env.in` | CHANGED (justified: path templating) | `git diff --name-status` shows D+A | **docs still cite the old filenames (CAPABILITY_MATRIX.md:33)** |
| Linux `99-usb-analyzer.rules`, `install.sh`, `uninstall.sh`, `build_wheelhouse.sh` | present | present (modified) | UNCHANGED/IMPROVED | diff | not run on Linux |

## 5. Frontend (`code/frontend/src`, 31 baseline files)

No baseline file removed; added `ScrollRegion.tsx`, `ConfirmActionDialog.tsx`, `utils/status.ts`, test files, `vitest.config.ts`.
Every element `id=` attribute present at baseline is present at HEAD (diffed). Component tree in `App.tsx` unchanged
(OverviewSection, InspectionSection, ActivityTimelineCard, WhitelistPolicyCard, CommandSidebar, ToastStack and all 9 dialogs each rendered once, same as baseline). `console.css`: additions only (toast popover reset, backup-row wrapping, table focus ring, phone topbar); no colour/token/font/layout-structure rule removed or altered. Built bundle reproduces committed `static/dist` byte-for-byte hash (`index-DIC5Mkki.js`, `index-BL1zJu11.css`).

| Feature / Area | Baseline | HEAD | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| API client methods | `api/client.ts` | all baseline methods present (`bootstrapSession` kept, no longer `async` signature); +session-status helpers | IMPROVED | regex method diff | |
| TS API types | `types/api.ts` | all baseline exports present | UNCHANGED | export diff | |
| Dashboard Overview (health ring, Safe/Warnings/Threats cards, posture, capability cards) | `OverviewSection.tsx` | same layout; honest states ("-" when no data/offline/incomplete scans) | CHANGED (justified) | diff review | see text-change table |
| Inspection tabs (Devices, Events, Scans/Storage, Quarantine, Audit), verdict filter, export menu (CSV/JSON/PDF), pagination | `InspectionSection.tsx` | all present; `<section>` wrappers replaced by keyboard-focusable `ScrollRegion` | UNCHANGED (+a11y IMPROVED) | diff review, vitest | |
| Settings dialog (policy mode, sound, retention purge, backup list/restore) | `SettingsDialog.tsx` | all present; purge and restore now go through a new confirm dialog; backup list errors surfaced | IMPROVED | diff review, `quarantine-and-backup.test.ts` | extra confirmation click on destructive actions |
| Whitelist dialog (connected-device and manual modes) | `WhitelistDialog.tsx` | present | UNCHANGED | diff review, `WhitelistDialog.test.tsx` | |
| Device inspection dialog incl. "Let It Run" | present | present (two places) | UNCHANGED | grep | |
| Threat alert decision flow (block / let it run) | `ThreatAlertDecisionDialog.tsx`, `?toast_action=` URL auto-executed block/allow | dialog kept; URL parameter now only opens the decision dialog, never calls the API | CHANGED (justified, security) | `App.tsx:100-125` | operator click required |
| Quarantine dialogs (isolate/restore/delete) | `QuarantineConfirmDialog.tsx` | present; restore wording now "original (mounted) USB path" + optional target dir | CHANGED (justified by contract C5) | diff | cross-drive restore to arbitrary attached USB roots replaced by operator-selected validated `target_dir` |
| MITRE matrix dialog | `MitreMatrixDialog.tsx` | present; header "N of M Techniques Covered (P Partial)", per-row Covered/Partial/Not Covered | CHANGED (justified: previously counted "Fully Active") | diff | |
| Backup result / Clear-log dialogs | present | present; title "Database Backup Not Verified" shown if integrity not ok | IMPROVED | diff | |
| Toasts | `ToastStack.tsx` | same, now top-layer popover so toasts appear over modals | IMPROVED | diff, CSS reset keeps placement | |
| Themes (Light/Dark/System), fonts, sound toggle, onboarding | present | unchanged (CSS additive) | UNCHANGED | css diff | not visually screenshot-compared (see limits) |
| New states: "Session Required", "Access Forbidden", "API Unreachable", "Polling Only" | absent | present in sidebar status text | IMPROVED (new) | diff | replaces silent "Reconnecting..." |

### Visible text that changed (judged)

| Baseline text | HEAD text | Where | Judgement |
| :--- | :--- | :--- | :--- |
| "Blocked" (hero card, donut label) | "Threats" | OverviewSection | Justified: count is threat devices, not confirmed port disables |
| "Threats Contained" (always when blocked>0) | "Threats Contained" only if all OS-confirmed, else "Threats Detected"; also "Awaiting Data", "API Unreachable" | OverviewSection | Justified honesty fix |
| "Ports isolated" | "N threat device(s) not port-blocked" / "Ports disabled (OS-confirmed)" / "No ports disabled" | OverviewSection | Justified |
| "Enforce posture: unapproved or malicious USB ports isolated." | "...block attempted on..." | OverviewSection | Justified |
| Health "100%" default | "-" with sub "No Device Data / Scans Incomplete / API Unreachable" | OverviewSection | Justified (was claiming perfect with no data) |
| Verdict menu "Contained / Warnings", "Blocked Threats" | "Warnings / Held", "Threats" (+ subtitles) | InspectionSection | Justified; "Blocked Threats" subtitle fine |
| Badges "BLOCKED"/"CONTAINED" | "BLOCKED" only if OS-confirmed else "THREAT"; "Warnings" | InspectionSection | Justified |
| "CRITICAL HARDWARE THREAT INTERCEPTED" | "...THREAT BLOCKED" / "...DETECTED - NOT BLOCKED" | App.tsx:1189 | Justified |
| File verdict "CRITICAL RISK / HIGH RISK / SUSPICIOUS / CLEAN" | classification labels ("Clean - fully inspected, no indicators", "Malicious indicator confirmed", "Unable to scan", "Partially scanned", ...) | FileForensicDialog / status.ts | Justified: clean must not be asserted without coverage |
| "Standard peripheral verified" | "Standard peripheral - no anomalies detected" (UI remap) | format.ts | Justified; backend `reports/common.py:315` still emits old string |
| "Polling Active" / "Reconnecting..." | "Polling Only" / "Reconnecting..." / "API Unreachable" | CommandSidebar | Justified |
| "YARA-X ... real-time file inspection" admin banner | "YARA-X file inspection is available" or heuristics-only text | OverviewSection | Justified |
| "Isolated & Disabled" fallback action | "Isolated" only with evidence, else status-specific text | reports/common.py | Justified |
| Restore dialog: "...or another attached removable USB folder" | operator-selected validated directory | QuarantineConfirmDialog | Justified (C5) |
| Toast "Device marked SAFE in policy (...)" and similar | restructured via `deviceActionOutcome` | App.tsx / status.ts | Justified (status-aware) |

None of the changes is gratuitous; all trace to a correctness/honesty or security rationale. Residual
inconsistencies are listed in the review report (overclaims section).

## 6. Scanner, quarantine, HID, policy, reports

| Feature / Area | Baseline | HEAD | Status | Verified how | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| YARA rules | 18 rules in `usb_malware.yar` | 20 (all 18 names retained, + `Credential_Dumping_Tool_Reference`, `Macro_AutoExec_Suspicious_Call`) | IMPROVED | rule-name diff | |
| Hash IOCs | `malware_hashes.txt` 13 lines | 13 lines | UNCHANGED | `wc` | |
| Archives, ADS, double-extension/RTLO, entropy, heuristics, host AV (opt-in) | present | present with coverage accounting | IMPROVED | `test_scanner_*` suites pass; walkthrough flagged `invoice.pdf.exe` (79, `Double_Extension_Masquerade`), `packed.dat` (25) | |
| Honest unreadable file | would score low/benign | `unable_to_scan`, `scan_complete:false`, never clean | IMPROVED | walkthrough: Windows Defender blocked read of runtime EICAR file (Errno 22) -> classified `unable_to_scan` | EICAR detection itself NOT demonstrable on this host |
| Quarantine isolate / list / restore / delete / purge | `quarantine.py` | present (state machine, authorization) | UNCHANGED functionally | walkthrough on temp vault: isolate 200 (source removed), list, restore 200 (file back), isolate, delete 200 | |
| Report formats | CSV 22 columns, JSON, PDF | identical CSV header, JSON keys; PDF 200 `%PDF-` | UNCHANGED | header/keys diff base vs HEAD, walkthrough | CSV formula-injection hardening added |
| Policy modes enforce/balanced/audit_only | `policy/models.py` | no `-` lines | UNCHANGED | walkthrough: all three set via API and read back | |
| Whitelist (add, list, delete incl. model-level and device entries) | present | present | UNCHANGED | walkthrough add 200, delete 204 | |
| Manual block/allow | present | present; dry-run returns `blocked:false`, `unverified` | IMPROVED | walkthrough | no real device touched |
| HID BadUSB detection (no plaintext keylogging, console self-protect) | `hid_detector/*` | rewritten/extended | not independently re-proved | `test_hid_detector.py`, `test_hid_lockout_regressions.py` pass | no live HID hardware test possible |
| Fingerprint / UASP / spoof detection | `fingerprint.py` | extended | UNCHANGED+ | tests pass | |
| MITRE matrix rows | frontend list | same rows | UNCHANGED | read | |
| WebSocket telemetry | `/ws/telemetry` | same path; auth by cookie, close 4401/1008 | CHANGED (justified) | walkthrough: connect with session cookie succeeds | docs still say refresh on `1008` (ARCHITECTURE.md:142) |
| Dark/light themes, notifications | present | present | UNCHANGED | read | Windows toast not exercised (disabled in tests) |
