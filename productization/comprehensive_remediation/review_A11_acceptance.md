# A11 - Independent Product-Acceptance / Feature-Preservation Review

Reviewer: A11 (did not write this code). Baseline `b86a4d9`; reviewed HEAD moved during the review
(`1961635` -> `44e86cc` -> `eb63271`); gates were run against the working tree as it stood (clean tree at the
end, no tracked file modified by this review). Companion deliverable: `02_FEATURE_PRESERVATION_REGISTER.md`.

## 1. Verdict on preservation

**No feature, route, table, column, index, setting, CLI command, frontend component, element id, report column,
YARA rule, hash IOC, launcher shortcut or policy mode was removed or renamed.** All API/schema deltas verified
additive (36/36 baseline routes present, +2; 16 GET/POST responses compared by recursive key diff against the
baseline app: zero removed keys). A v3 database produced by the baseline code opens at HEAD as v4 with
`integrity ok`, same row count and an unbroken, identical-head-hash event chain. Visual identity: `console.css` has
only additive rules (no token/colour/font/layout rule altered); component tree in `App.tsx` identical.

Deliberate behaviour changes (all justified, all documented in the register):
* `GET /auth/session` no longer mints a session (security fix; dashboard must be opened through the launcher/ticket).
* `?toast_action=allow|block` URL no longer auto-executes; it only opens the decision dialog.
* Quarantine restore: cross-drive restore to "any attached removable USB root" replaced by operator-selected,
  validated `target_dir` (contract C5).
* Device-id validation tightened (non-canonical `VID_1&PID_2` ids now 400; real ids unaffected).
* Wording changes: "Blocked"->"Threats", "Contained"->only when OS-confirmed, health ring shows "-" without data,
  file verdicts now classification labels. Judged: all justified correctness fixes, none gratuitous.
* Linux systemd unit files became `*.service.in` templates (docs still cite old names, see section 3).

## 2. Gate results (exact)

All run from `code/` with `..\venv\Scripts\python.exe`.

| Gate | Command | Result |
| :--- | :--- | :--- |
| Backend tests | `-m pytest tests --ignore=tests/test_e2e_browser.py -q -p no:cacheprovider --basetemp=<scratch>` | run 1: exit 0, **598 passed, 7 skipped** (419 s); run 2 (after orchestrator added tests): exit 0, **610 passed, 7 skipped** (619 s) |
| Skip reasons (run 2 `-rs`) | | 1 opt-in live Raw Input HID test (needs `USB_ANALYZER_LIVE_HID_TESTS=1`, touches real keyboard, deliberately not run); 4 `test_linux_sysfs_tree` + 2 `test_storage_scanner` symlink tests (WinError 1314, symlink privilege not held) |
| Ruff | `-m ruff check usb_analyzer tests` | exit 0, "All checks passed!" |
| Mypy | `-m mypy usb_analyzer` | exit 0, "no issues found in 41 source files" |
| **Bandit** | `-m bandit -r usb_analyzer -ll -q` (the exact CI step, `.github/workflows/ci.yml:142`, and `scripts/run_all_checks.ps1:24`) | **exit 1 - FAILS**: B613 trojansource (High) `storage_scanner/scanner.py:364` (literal U+202E RTLO char in source); B608 (Medium) `storage_scanner/quarantine.py:494` and `:586` (`# noqa: S608` silences ruff but not bandit; needs `# nosec B608` with justification). Baseline `b86a4d9` bandit run was clean, so this is a **new regression that will fail CI** |
| Frontend typecheck | `npm run typecheck` | exit 0 |
| Frontend lint | `npm run lint` (biome check src) | exit 0, 38 files |
| Frontend tests | `npm test` (vitest) | exit 0, **8 files, 101 tests passed** |
| Frontend build | `vite build --outDir <scratch> --emptyOutDir` (NOT `npm run build`, to avoid rewriting tracked `static/dist`) | exit 0; emitted `index-DIC5Mkki.js` / `index-BL1zJu11.css`, identical hashed names to the committed dist, i.e. committed dist is up to date with source. `git status` clean afterwards |
| Browser E2E | `tests/test_e2e_browser.py` with `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE` -> `chrome-headless-shell.exe` (Chromium 1248) | **exit 1, 1 failed** (timing; see section 5) |

## 3. Overclaims and stale statements (file:line -> correct wording)

Product code is largely honest now (capability text explicitly says "not pre-driver", dry-run reports
`enforcement_status:"unverified"`, `blocked:false`). Remaining items:

1. `README.md:11,21,24,30,48,130` and `docs/ARCHITECTURE.md:37,57,64,86,94,136`, `docs/SECURITY_THREAT_MODEL.md:14,37`,
   `docs/CAPABILITY_MATRIX.md:17`: "SQLite v3" / "SCHEMA_VERSION = 3" - now **v4**; "21 rules" - now **23** (20 `.yar` + 3 built-in); "cross-drive restore" / "target_dir cross-drive fallback" - now operator-selected validated `target_dir` (C5).
2. `README.md:30`: "`HttpOnly; SameSite=Lax` cookie" - the cookie is **`SameSite=Strict`** (verified live). Also "TTL `3600s`" omits the 12 h absolute cap and launch-ticket bootstrap; and README never mentions that opening the URL directly yields "Session required".
3. `docs/CAPABILITY_MATRIX.md:31`: row title "Linux Pre-Driver Port Authorization" - write "Linux post-enumeration port de-authorization (`authorized=0`); not pre-driver unless `authorized_default=0` is configured". Contradicts `core/capabilities.py:860,926` and `docs/DEPLOYMENT.md:206`.
4. `docs/CAPABILITY_MATRIX.md:33`: cites `usb-analyzer-api.service` / `usb-analyzer-monitor.service`, which no longer exist (now `*.service.in` + `usb-analyzer.env.in`). README/CAPABILITY_MATRIX/Linux claims were not touched at all by the remediation (neither file is in the diff).
5. `docs/ARCHITECTURE.md:142`: WebSocket "refreshes session on `1008`" - contract is close **4401** triggers one session renewal; 1008 is origin/host policy failure.
6. `README.md:11` and `docs/CAPABILITY_MATRIX.md` "Verified on Windows ... prebuilt dashboard ... `30.86 ms` ... `142.3x`", "wheel build verification (`119` files)", "`build_bundle.ps1` (`131` hashed files)": stale numbers from a prior session, not re-measured in this remediation. Mark as historical or re-measure.
7. `README.md:26` heading "Safe Zero-Trust Policy Engine" / `:30` "authenticates all 16 sensitive GET + 12 POST + 3 DELETE": counts are right for the data routes (16/12/3) but exclude the 2 new auth routes; say "plus the launch-ticket and session endpoints".
8. `usb_analyzer/reports/incident_pdf.py:809`: BLOCKED tile sub-label hard-coded **"Ports isolated"** regardless of enforcement outcome -> "Threat devices (port block only where confirmed)".
9. `usb_analyzer/reports/common.py:190-196`: fallback action text "Isolated & Blocked" (when `blocked` is not `False`) and verdict names `BLOCKED`/`CONTAINED` still derived from event severity, not enforcement status; "Contained / Review" action string. Same dishonesty the UI fixed (the UI maps these conservatively; the PDF/CSV do not). Use the `_BLOCK_ACTION_BY_STATUS` mapping and "Held / Review".
10. `usb_analyzer/reports/common.py:315`: reason "Standard peripheral verified" (frontend remaps it; CSV/PDF/API still say "verified") -> "Standard peripheral - no anomalies detected".
11. `frontend/src/components/InspectionSection.tsx:152`: filter subtitle "Verified and authorized peripherals" -> "Authorized peripherals".
12. `frontend/src/App.tsx:1379`, `ThreatAlertDecisionDialog.tsx:109`: dialog title "Real-Time Threat Decision" -> "Threat Decision" (detection is post-enumeration, user space).
13. (Checked, not an issue: `BackupResultDialog` body is conditional on integrity.) No references remain to `PYTEST_CURRENT_TEST`, `SameSite=Lax` (other than README:30) or GET session minting in product code or docs other than item 2.

## 4. Mock / placeholder scan

Searched product code (`usb_analyzer/`, `frontend/src` excluding tests and `static/dist`) for TODO/FIXME/mock/stub/
fake/dummy/lorem/placeholder/canned/hard-coded. Findings: no TODO/FIXME/lorem; no canned data or fake-success
return. Hits are legitimate: `MockDeviceBlocker` (pre-existing at baseline, exported, only used when explicitly
injected), serial-number "placeholder" detection logic, `scanner._append_stub` (records an `unable_to_scan` row for
unreadable files, never a clean result). Dry-run (`USB_ANALYZER_ENFORCEMENT_DRY_RUN=1`) honesty verified live:
`POST /devices/block` -> `blocked:false`, `enforcement_status:"unverified"`, message "[DryRun] ... device state not
changed"; `GET /capabilities` Port Enforcement -> `status INACTIVE`, `verified:false`, `enforcement_mode:"dry_run"`,
"no containment is applied and none is verified". Frontend maps `unverified` to "Block not verified - port state
unconfirmed". Caveat: `POST /devices/allow` in dry run returns `port_enabled:false` with `status:"allowed"` (policy
allow recorded, port untouched) - accurate but easy to misread.

## 5. User-flow walkthrough (isolated temp instance, `TestClient`, dry-run, fresh temp dirs)

Script: `scratchpad/a11/walk.py`. A real USB volume was simulated by monkeypatching `get_mounted_usb_volumes` to a
temp directory (no real USB, no real data touched).

| Flow | Result | Evidence |
| :--- | :--- | :--- |
| Launch ticket -> session -> probe | WORKS | ticket 200; session 200 with `HttpOnly`/Strict cookie; replay of consumed ticket 401; `GET /auth/session` -> `authenticated:true` |
| Dashboard reads: summary, devices/connected, events, analytics, capabilities, health, policy/status, whitelist, scanner/rules, storage/results, quarantine, audit, integrity, backups | WORKS (14/14 200); unauthenticated summary -> 401 | |
| Policy mode enforce/audit_only/balanced | WORKS | set + read back |
| Whitelist add / delete | WORKS | add 200, delete 204, list empty |
| Manual block / allow (dry run) | WORKS, honestly labelled | `blocked:false`, `unverified` |
| Storage scan (benign + `invoice.pdf.exe` + high-entropy file + runtime EICAR) | WORKS / DEGRADED for EICAR | benign `clean` 0; `invoice.pdf.exe` 79 `Double_Extension_Masquerade`; packed 25 `suspicious`. **Windows Defender blocked reading the EICAR file (Errno 22)**; scanner reported `unable_to_scan`, `scan_complete:false`, aggregate `unable_to_scan` (honest, not clean). EICAR signature detection could not be demonstrated on this host |
| Results retrieval | WORKS | 4 analyses returned |
| Quarantine isolate -> list -> restore -> isolate -> delete | WORKS | source removed, record listed, restored file back, delete 200 (done with `invoice.pdf.exe`, because EICAR was unreadable) |
| DB backup -> list -> restore (temp live DB) | WORKS | v4, integrity ok, `safety_backup` created, quarantine reconciliation reported |
| Retention purge, event clear (`?confirm=true`), integrity after clear | WORKS | `deleted:9`, chain valid, empty head `000..` |
| CSV / JSON / PDF export | WORKS | CSV `text/csv` 22-col header identical to baseline; JSON keys identical; PDF starts `%PDF-` |
| WebSocket with session cookie | WORKS | connected |
| Baseline DB (v3) opened by HEAD | WORKS | migrated to v4, data and hash chain intact |

Real-browser dashboard: see E2E result below.

### Real-browser E2E (`tests/test_e2e_browser.py`, Chromium 1248 headless shell)

**FAILED, reproducibly (2 of 2 runs, plus an instrumented third run), on this host.** Command:
`USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE=<chrome-headless-shell.exe> pytest tests/test_e2e_browser.py -q -p no:cacheprovider --basetemp=<scratch>`; exit 1,
`1 failed in ~222 s`, at `test_e2e_browser.py:478` (`expect(modal).to_be_hidden()` after clicking "Isolate to Quarantine"; default 5 s timeout).
What the real browser run DID prove before failing: dashboard loaded via launch ticket, theme tokens/fonts asserts
passed, "Live WebSocket" status, 1,250-event pagination + `X-Total-Count`, search, Files tab with scan-error banner,
File Forensic dialog opened, and the backend completed the isolation (audit log `quarantine.pending/isolate/source_removed`,
record `quarantined`, source file gone, vault file present) about 370 ms after the click.
Diagnosis: the dialog waits for `await refreshAll()` (12 dashboard requests against a 1,250-event DB) before closing, same
structure as baseline (`App.tsx:682` at b86a4d9). On this host the modal closed after **4.63 s** (instrumented copy with a 60 s
timeout), i.e. just beyond the test's 5 s window; the copy then failed on the next identical 5 s wait (Restore dialog). So this is a
test-timing margin on a slow host plus a UX that blocks the modal on a full refresh, not a functional break. Read-endpoint
timings, 1,250 events, TestClient: baseline total 0.85 s vs HEAD 1.41 s (about 1.7x; `/summary` 0.14 -> 0.37 s, `/capabilities` 0.18 -> 0.30 s),
so a modest slowdown exists and contributes. I could not run the baseline browser test for a like-for-like comparison.
Recommendation: close the dialog as soon as the POST succeeds and refresh in the background (or give the test
`timeout=30000` on post-action hides); look at why `/summary` is ~2.6x slower than baseline.
The E2E must be treated as NOT green for release until rerun on a faster host or fixed.

## 6. What I could not verify

* Real USB hardware, real port disable/enable (pnputil/sysfs), real HID keystroke injection - dry-run and
  fixtures only; Linux paths never executed on Linux.
* EICAR content detection (Defender blocks reads on this host).
* Installer (`ISCC`), Windows Scheduled Task install/upgrade/uninstall scripts, `.bat` launchers end to end,
  Linux `install.sh`/systemd - static/unit-test level only.
* Pixel-level visual regression of themes/layout (reviewed by CSS/diff and the E2E theme-token assertions only).
* Windows toast notification action flow (notifications disabled in tests).
* The one opt-in live Raw Input test and 6 symlink-privilege tests are skipped here.

## 7. Fix list for the orchestrator (ranked)

1. **CI-blocking:** bandit exits 1 (B613 `scanner.py:364`, B608 `quarantine.py:494,586`). Replace the literal U+202E with `"‮"` and add justified `# nosec B608`.
2. E2E fails on this host at the 5 s post-action modal-hide waits (section 5): make the modal close on POST success / raise test timeouts, and investigate the `/summary` and `/capabilities` slowdown vs baseline.
3. Doc truthfulness sweep (items 1-7 above): README, CAPABILITY_MATRIX (untouched by remediation), ARCHITECTURE 142/136.
4. Report honesty: `incident_pdf.py:809` "Ports isolated", `reports/common.py` "Isolated & Blocked"/"CONTAINED"/"verified".
5. Small UI wording: "Verified and authorized peripherals", "Real-Time Threat Decision".
6. Add a short note in README that opening the bare URL requires the launcher/ticket (breaking change for bookmarks).
