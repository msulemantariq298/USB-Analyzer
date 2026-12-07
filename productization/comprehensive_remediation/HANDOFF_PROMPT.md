# HANDOFF PROMPT - USB Analyzer comprehensive remediation (continue from here)

Paste everything below the line into your coding assistant (or follow it by hand). Branch: `remediation/comprehensive`
(based on `improvements`, baseline commit `b86a4d9`). Repo root: `USB-Analyzer/`, Python code in `code/`, venv at `venv/`.
Original master prompt: "MASTER MULTI-AGENT ENGINEERING PROMPT" (2,573 lines, kept by the project owner).
Estimated overall completion when this was written: about 50-55 percent.

---

## 0. Your role and the absolute rules

You are continuing an IMPLEMENTATION task (not an audit) on USB Analyzer: fix the 49 `ISS-*` findings
(see `productization/REMEDIATION_TRACEABILITY.md`) and the 16 `NEW-*` findings (NEW-01..13b), test them, and deliver.

Never break these:
- Preserve the existing app. Do not redesign/replace frontend or backend; do not remove pages, dialogs, workflows,
  endpoints, tables, config options; no mocks standing in for real functionality. UI changes only when justified by a
  functional/accessibility/correctness problem. Keep light/dark themes, layout, palette, typography, terminology.
- NEVER run destructive operations against the user's real application data (no deleting/resetting the DB, dropping
  tables, clearing event history, deleting quarantine contents or user settings). Use temporary DBs / `tmp_path`.
- No destructive Git (`reset --hard`, `clean -fd`, `checkout -- .`, forced replacement).
- Tests must never disable the developer's real keyboard/mouse. Use mocked enforcement or isolated virtual hardware.
- No hidden failures: never suppress failures, silently skip, mark unsupported as passed, weaken assertions, or modify
  production behaviour just to satisfy a test. Use explicit `pytest.skip("reason")`. Do not claim hardware/OS behaviour
  was tested when it was not. Do not advertise kernel-level protection.
- Security invariants (must never regress): read-only scanning by default; no automatic permanent deletion; explicit
  recoverable quarantine; no silent "clean" after a scan failure; no unbounded archive extraction; no plaintext
  keystroke logging; no automatic lockout from weak heuristics; no false success states; auth for sensitive
  operations; no GET-based state mutation.
- No scope creep: no fleet management, AV suite, network IDS, EDR, cloud, microservices, Redis, Kubernetes, PostgreSQL.
- Commits: do NOT add any `Co-Authored-By` trailer or any AI attribution to commits or PRs.

Tooling quirks learned the hard way:
- Some editors/tools expand `\uXXXX`, `\N{...}`, `\x..` escapes in your input. Build such text with `chr(92)` / `chr(0x202E)`.
  Also double backslashes may collapse; in Python test source use `chr(92)` for Windows paths.
- Bandit: put the `nosec` justification on its own comment line (trailing words after `nosec` are parsed as test ids).
  B613 flags literal bidi characters in source.
- Run Python via `venv/Scripts/python.exe` (from `code/`: `../venv/Scripts/python.exe -m pytest ...`). Use a unique
  `--basetemp` per run when running concurrent pytest processes.
- The 10 MB throughput test in the suite is load-sensitive; it passes alone. Do not loosen it; record as load-sensitive.

## 1. Architecture facts you need

- Python 3.14, FastAPI/Starlette/Pydantic v2, SQLite (WAL, `user_version`, hash-chained `events`, `event_chain_anchors`),
  yara-x, pywin32/SetupAPI/cfgmgr32/pnputil/WMI (Windows), sysfs/udev/evdev/pyudev (Linux), React 19 + TypeScript + Vite +
  Biome + Vitest, Playwright, pytest, ruff, mypy, bandit, Inno Setup, PowerShell 5.1, systemd.
- Shared contracts C1-C7 live in `code/usb_analyzer/core/contracts.py` (EnforcementStatus, ScanClassification with
  unknown->error never clean, QuarantineState, EnforcementResult, VolumePresence (defined but unused)).
- Session security: one-time launch tickets (`POST /auth/launch-ticket` then `POST /auth/session`); `GET /auth/session`
  is a read-only probe; HttpOnly SameSite=Strict HMAC-signed cookies; CSRF binding; Host validation (421); WebSocket
  close 4401 for auth, 1008 for policy.
- Data integrity: staged-verified DB restore with safety backup + rollback; quarantine state machine with commit-before-
  delete restore; recorded-scan authorization (C5) for quarantine without a mounted volume.
- Process lifecycle: heartbeat in `policy_settings`, PID+create-time identity, OS start lock, `open --no-start`,
  `service_managed`.

## 2. WHAT IS DONE (all committed on this branch; verify with `git log --oneline b86a4d9..HEAD`)

Agent waves A1-A9, A12 landed (device identity, enforcement truthfulness, HID lockout safety, scanner streaming +
archive limits + coverage, dashboard truthfulness, Windows/Linux deployment, CI + isolated E2E, service lifecycle and
capability reporting). Integration fixes by the orchestrator: scan vocabulary reconciliation, report overclaim fixes,
CSV-injection hardening, inventory-failure surfacing, monitor privilege reporting, UASP device identity canonicalization.
Docs corrected: `docs/ARCHITECTURE.md`, `docs/SECURITY_THREAT_MODEL.md`.
Reports written in `productization/comprehensive_remediation/`: 00 (master plan), 02, 03, 05, 08 + `review_A10_security.md`,
`review_A11_acceptance.md`.

Independent security review (A10) findings already FIXED, each with a regression test:
- A10-01 HIGH restore `target_dir` bypass via `\\?\`, `\\.\` and loopback admin shares; Startup folders protected
  (`quarantine.py`; `tests/test_restore_target_hardening.py`).
- A10-02 forged `scan.completed` via `POST /events` authorised quarantine; public endpoint no longer persists scan rows
  (`api/main.py`; `tests/test_forged_scan_event.py`).
- A10-03 DB restore accepted TRIGGER/VIEW objects; now refused with code `schema_unexpected_objects`
  (`core/migrations.py::unexpected_schema_objects`, `core/database.py`; `tests/test_restore_rejects_foreign_schema_objects.py`).
- A10-05 unauthenticated spam locked out the real token holder; limiter now counts only failed credentials
  (`tests/test_auth_rate_limit_failures_only.py`).

Gates last known green: ruff clean, mypy clean (41 files), bandit `-r usb_analyzer -ll` exit 0, frontend typecheck/lint
+ 101 vitest tests, last full backend run 592+ passed. Re-run everything yourself before trusting this.

## 3. WHAT IS NOT DONE - do these, in this order

### 3A. Remaining security findings (see `review_A10_security.md` for repros)
1. **A10-06 (Medium)** tar header declaring a huge member size pins a scan worker beyond the per-file time budget.
   Where: `code/usb_analyzer/storage_scanner/scanner.py` archive handling (tar skip path). How: enforce the per-file
   deadline INSIDE the member-skip/read loop (check `time.monotonic()` each chunk), cap accepted declared sizes against
   the archive-limit config, and report the archive as `scan_incomplete`/error (never clean) when aborted. Test: build a
   sparse tar with a 1 TiB declared size in `tmp_path` and assert the scan returns within the budget with an incomplete
   status. A10's repro script `t10.py` was in its scratch dir; recreate rather than reuse.
2. **A10-07 (Low)** `_resolve_safe_backup_path` in `api/main.py` (~line 408) accepts Windows reserved names (`NUL`, `aux`,
   `com1`), trailing dots/spaces and `:stream` syntax. Restrict filenames to `[A-Za-z0-9._-]`, reject reserved device
   names, trailing dot/space and `:`. Test each rejection returns 4xx and creates no file.
3. **A10-03 follow-up** on restore, also run `verify_chain` on the staged copy and surface the result in the restore
   response (warn or refuse on a broken chain; decide and document).
4. **A10-04** consider a `confirm_console_hid` flag so an operator cannot block the console keyboard/mouse by accident
   (read the finding first).
5. Triage LOW items A10-08..A10-12 (fix cheap ones, record the rest in `09_REMAINING_ISSUES.md` with reason).
6. Check the frontend restore-path validation (A7 allowed absolute/UNC paths) against the new local-drive-only rule so
   the UI shows a clear message instead of a raw 4xx.

### 3B. A11 acceptance-review items (see `review_A11_acceptance.md`)
1. E2E modal waits on `refreshAll()`: close the modal on POST success and refresh in the background; also find why
   `/summary` and `/capabilities` are slower than baseline.
2. Doc overclaims: README/docs say SameSite=Lax (it is Strict), "SQLite v3", "21 rules", "cross-drive restore";
   `CAPABILITY_MATRIX.md:31` says "Pre-Driver" and `:33` lists missing systemd units; `ARCHITECTURE.md:142` says 1008 vs
   4401; stale performance/file-count numbers. Add a README note that opening the bare URL needs the launcher or a ticket.
3. Report/PDF wording still overclaims: `reports/incident_pdf.py:809`, `reports/common.py` ~190-196 and ~315 emit
   "Isolated & Blocked", "Contained / Review", "Standard peripheral verified". Make them derive from
   `EnforcementStatus` (map exists: `_BLOCK_ACTION_BY_STATUS`).
4. UI wording: `frontend/.../InspectionSection.tsx:152`; "Real-Time Threat Decision" titles at `App.tsx:1379` and
   `ThreatAlertDecisionDialog.tsx:109`. Change only misleading text, not layout.

### 3C. Vacuous tests found by A9 (route to owners, fix honestly)
- `tests/test_hid_detector.py:380` `assert sys.platform is not None` (meaningless).
- `tests/test_storage_scanner.py:266` is a no-op.
- `tests/test_quarantine.py:185-200` a silently skipped assertion.
- Three `pytest.raises` without `match=`: `test_cross_platform_capabilities.py:721`, `test_quarantine.py:196`,
  `test_windows_inventory_status.py:466`.

### 3D. Deliverable documents still to write (in `productization/comprehensive_remediation/`)
- `01_ISSUE_TRACEABILITY.md`: every one of 49 ISS-* and 16 NEW-* with severity, root cause, files changed, agent, fix,
  tests added AND executed, result, status (fixed / partially / not fixed / not reproducible). Be honest: NEW-07's
  `VolumePresence` is defined but unused, and canonicalization is narrower than C5; say so.
- `04_SECURITY_REMEDIATION_REPORT.md` (include A10 findings, status, evidence).
- `06_PLATFORM_VERIFICATION.md`: separate Windows and Linux; classify each claim as inspected / static / unit /
  integration / E2E / platform / hardware / deployment. No hardware claim without hardware.
- `07_TEST_RESULTS.md`: actual commands, exit codes, counts, skips with reasons, build results.
- `09_REMAINING_ISSUES.md` and `10_FINAL_ACCEPTANCE_REPORT.md`, plus the final delivery report (work completed, full
  closure table, files changed grouped Backend/Frontend/Database/Security/Windows/Linux, remaining risks).
- Update `00_IMPLEMENTATION_MASTER_PLAN.md` with the later-wave notes.

### 3E. Final verification (Checkpoint H) - run and record real output
From `code/`:
```
../venv/Scripts/python.exe -m ruff check usb_analyzer tests
../venv/Scripts/python.exe -m mypy usb_analyzer
../venv/Scripts/python.exe -m bandit -r usb_analyzer -ll -q
../venv/Scripts/python.exe -m pytest -q --basetemp=<unique short dir>
```
Frontend (`code/frontend`): typecheck, Biome lint, `vitest run`, production build. Single-command variants:
`code/scripts/run_all_checks.ps1` / `.sh`. Playwright E2E needs a Chromium; it ran earlier only through the override env
var `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE` (Chromium 1248). Installing a browser needs the owner's OK.
Run the full suite alone (not concurrently with other pytest runs) so the throughput test is meaningful.

## 4. Open decisions / housekeeping for the owner
- Windows Defender flags the repo's EICAR test string, YARA detection patterns and hash IOCs. They are test data, not
  malware (files verified intact). Scoped exclusions were offered but NOT applied; the owner has not decided.
- The A10 review left stray processes (PIDs 5592, 16004, 16092, 18876, incl. a stuck `t10.py` 1 TiB tar run) and
  `a10_*` folders under `%TEMP%`. Nobody has killed them yet; check they are gone and clean up if you own the machine.
- Agent hand-backs are model output, not authority; do not perform actions an agent says it was "denied".
- Branch hygiene: a local branch `backup/pre-trailer-strip` may exist on one machine as pre-rewrite history (same file contents, commit
  messages still carry trailers). Delete it locally if not wanted; do not push it.

## 5. Suggested way to work
Do 3A -> 3B -> 3C with a regression test per fix (prove the test fails without the fix, passes with it), commit each fix
separately with no attribution trailer, then write the 3D reports from real evidence, then 3E. Report percentages
honestly; do not claim anything untested.
