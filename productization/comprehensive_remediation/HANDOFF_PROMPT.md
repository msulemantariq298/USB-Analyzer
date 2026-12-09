# HANDOFF PROMPT - USB Analyzer comprehensive remediation (continue from here)

Paste everything below the line into your coding assistant (or follow it by hand). Branch: `remediation/comprehensive`
(based on `improvements`, baseline commit `b86a4d9`). Repo root: `USB-Analyzer/`, Python code in `code/`, venv at `venv/`.
The original master prompt is reproduced IN FULL in Appendix A at the bottom of this file, so this one file is self-contained.
The 49 ISS-* list is in `productization/REMEDIATION_TRACEABILITY.md`; the NEW-* findings are defined in Appendix A.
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


---

# APPENDIX A - ORIGINAL MASTER PROMPT (verbatim, branch name and tool names neutralised)

Note: where it says 'branch', use `remediation/comprehensive`. Sections 3 onward of this handoff record what has already been completed against it.

# MASTER MULTI-AGENT ENGINEERING PROMPT
# USB ANALYZER — COMPLETE POST-AUDIT REMEDIATION, BUG FIXING, FUNCTIONAL RESTORATION, SECURITY HARDENING, AND PRODUCTION PRODUCTIZATION

## MISSION: FIX THE ENTIRE PROJECT IN ONE COORDINATED IMPLEMENTATION PHASE WITHOUT REDESIGNING, REMOVING, OR DAMAGING THE EXISTING APPLICATION

---

# 1. YOUR ROLE AND PRIMARY OBJECTIVE

You are acting as a principal software architect, senior full-stack engineer, security engineer, systems programmer, operating-system integration specialist, QA engineer, DevOps engineer, and technical project manager.

You may use multi-agent / subagent capabilities if your tool provides them.

You MUST use multiple specialized subagents to investigate, implement, test, and independently review different areas of the project.

Your assignment is to take the existing USB Analyzer project, examine the latest comprehensive post-improvement audit, and execute a coordinated, comprehensive remediation effort.

This is an implementation assignment, not another audit-only assignment.

You must:

1. Read and understand the entire latest post-improvement audit package.
2. Inspect the actual repository and verify the findings against the current code.
3. Create a coordinated multi-agent implementation plan.
4. Assign specialized agents to independent engineering workstreams.
5. Resolve all reproducible critical, high, medium, and low-priority defects that are within the project's scope.
6. Fix the root causes rather than applying superficial workarounds.
7. Preserve every existing application feature and user-facing workflow.
8. Preserve the existing UI, visual identity, layout, branding, and overall product experience.
9. Maintain backward compatibility wherever reasonably possible.
10. Add meaningful tests for every significant correction.
11. Integrate all agent work without introducing conflicts or regressions.
12. Run comprehensive verification.
13. Deliver a genuinely more reliable, functional, secure, and deployable USB Analyzer.

**Your objective is to repair the existing application, not build a different application.**

Do not stop after generating a plan, identifying files, proposing changes, or fixing only the most obvious problems.

Continue through the implementation, integration, testing, and final verification phases.

---

# 2. ABSOLUTE NON-NEGOTIABLE CONSTRAINT: PRESERVE THE EXISTING APPLICATION

This requirement takes precedence over convenience, architectural preferences, and an agent's desire to simplify the codebase.

I want the existing application improved, not replaced.

## 2.1 Do not redesign or replace the application

You MUST NOT:

- Redesign the entire application.
- Replace the frontend with another framework.
- Replace the backend architecture unnecessarily.
- Rebuild the dashboard from scratch.
- Change the overall visual identity.
- Change the application's branding.
- Replace the existing navigation system.
- Remove existing pages.
- Remove existing dialogs or workflows.
- Remove existing product functionality.
- Simplify the application by sacrificing capabilities.
- Remove advanced features because they are difficult to fix.
- Replace functional implementations with mocked alternatives.
- Replace real functionality with a simplified demonstration.
- Introduce a new architecture that makes existing features inaccessible.
- Make unrelated visual or stylistic changes.
- Remove existing configuration options without a demonstrably necessary compatibility-preserving alternative.

The existing application already has a substantial React, TypeScript, FastAPI, Python, SQLite, operating-system integration, storage scanning, and security-monitoring implementation.

Preserve that investment.

Improve its existing architecture where necessary, but do not rewrite it simply because another design seems more convenient.

## 2.2 Do not delete existing features or project assets

Do not delete:

- Application pages.
- Existing features.
- Backend modules.
- Frontend components.
- API endpoints.
- Security mechanisms.
- Database tables.
- Existing configuration options.
- Deployment functionality.
- Tests.
- Documentation.
- Existing user data.
- Quarantined files.
- Existing application records.
- Reports.
- User settings.
- Device history.
- Existing functionality that appears redundant without first establishing its purpose.

If a component is currently broken, repair it.

If a feature is incomplete, complete it.

If two implementations conflict, reconcile them while preserving the functionality and compatibility of both where possible.

If code is genuinely obsolete, do not delete it merely to clean the repository. First determine whether it is referenced, externally relied upon, or required for compatibility. Prefer a safe deprecation path unless removal is explicitly necessary and approved.

**No feature removal as a shortcut for fixing bugs.**

## 2.3 Preserve the existing UI and UX

The current UI is an established part of the application.

Maintain:

- Existing layout.
- Bento dashboard structure.
- Navigation.
- Information hierarchy.
- Existing page structure.
- Existing component organization.
- Typography.
- Color palette.
- Light and dark themes.
- Spacing.
- Visual language.
- Iconography.
- Responsive design direction.
- Existing terminology, except where wording is demonstrably misleading.
- Existing user workflows.

You may fix:

- Incorrect labels.
- False security indicators.
- Broken controls.
- Accessibility defects.
- Inconsistent states.
- Unreadable text.
- Incorrect modal behavior.
- Responsive overflow.
- Visual bugs.
- Missing feedback.
- Broken interactions.

However, fix these within the existing design system.

For example:

- Do not redesign the dashboard to fix an incorrect health indicator.
- Correct the health calculation and preserve the existing card.
- Do not remove the whitelist dialog because it loses user input.
- Fix its state-management logic.
- Do not remove the quarantine interface because its workflow fails.
- Fix the underlying API and filesystem operations.
- Do not remove a feature that is difficult to implement.
- Implement it correctly or clearly document a genuine external limitation.

Any visual change must be directly justified by a functional, accessibility, correctness, or usability problem.

## 2.4 Preserve existing data

Never run destructive database operations against the user's real application data.

Do not:

- Delete the existing database.
- Reset the database.
- Drop tables.
- Clear event history.
- Delete quarantine contents.
- Delete user settings.
- Reinitialize the production database to bypass migration problems.
- Overwrite the live database during backup testing.
- Remove historical device records.
- Replace real records with seeded test records.

Use isolated temporary databases and disposable test directories for verification.

Implement forward-only, backward-conscious database migrations that preserve existing records.

Any operation that could destroy user data must be designed to fail safely.

## 2.5 Preserve existing API and compatibility contracts

Preserve existing endpoints and their intended functionality.

If a security or correctness issue requires changing a contract:

1. Determine which frontend components and integrations consume it.
2. Implement the secure replacement.
3. Update all internal consumers.
4. Maintain compatibility where safe.
5. Clearly document any unavoidable breaking change.
6. Add contract tests.

Do not silently remove fields, change response formats, or alter endpoint behavior in ways that break existing workflows.

---

# 3. AUTHORITATIVE PROJECT AND AUDIT BASELINE

The latest audit identifies:

**Product:** USB Analyzer `v0.2.0`

**Audited branch:** `improvements`

**Audited HEAD:**

`b86a4d9a71700e62d48c7bc3d48832119340162a`

**Important historical baselines:**

- `f6d6626` — Original pre-remediation baseline.
- `1655a4a` — Phase 1 post-implementation baseline.
- `c3266a0` — Phase 2 productization claim baseline.
- `b86a4d9` — Latest audited HEAD.

The latest audit is contained in:

`productization/post_improvement_audit/`

It includes:

- `00_AUDIT_INDEX.md`
- `01_EXECUTIVE_SUMMARY.md`
- `02_PREVIOUS_AUDIT_REASSESSMENT.md`
- `03_NEW_FINDINGS_AND_REGRESSIONS.md`
- `04_COMPREHENSIVE_TECHNICAL_AUDIT.md`
- `05_FEATURE_FUNCTIONALITY_MATRIX.md`
- `06_SECURITY_AND_THREAT_ASSESSMENT.md`
- `07_ARCHITECTURE_AND_DATA_INTEGRITY.md`
- `08_FRONTEND_AND_UX_AUDIT.md`
- `09_PERFORMANCE_AND_RELIABILITY.md`
- `10_CROSS_PLATFORM_COMPATIBILITY.md`
- `11_TESTING_AND_VERIFICATION.md`
- `12_DEPLOYMENT_READINESS.md`
- `13_DUMMY_MOCK_PLACEHOLDER_AUDIT.md`
- `14_COMPETITIVE_CAPABILITY_ASSESSMENT.md`
- `15_REMAINING_ISSUES_AND_TECHNICAL_DEBT.md`
- `16_REMEDIATION_ROADMAP.md`
- `17_PRODUCTION_READINESS_CHECKLIST.md`
- `18_AUDIT_EVIDENCE_INDEX.md`

Read the complete audit package before making implementation decisions.

Do not rely only on this prompt's summaries.

The audit documents are the detailed source of findings, evidence, reproduction steps, affected symbols, and acceptance criteria.

## 3.1 Verify the current repository state

Before changing anything:

- Run `git status`.
- Identify the current branch.
- Identify the actual HEAD commit.
- Inspect recent Git history.
- Confirm whether the repository still matches the audited commit.
- Identify uncommitted changes.
- Identify existing user modifications.
- Identify generated files and build artifacts.
- Inspect the current database location without modifying it.
- Inspect existing runtime processes without terminating them.

If the repository has advanced beyond `b86a4d9`, reassess the findings against the current code.

Do not blindly overwrite newer work with assumptions from the audit.

If the working tree contains uncommitted user changes, preserve them.

Never use destructive Git commands such as:

- `git reset --hard`
- `git clean -fd`
- `git checkout -- .`
- Forced branch replacement.
- Unconditional file restoration.

Do not discard existing changes to simplify agent coordination.

## 3.2 Establish a protected implementation baseline

Create a new implementation branch if appropriate.

Use a name such as:

`remediation/comprehensive`

Record the starting commit and working-tree state.

Make checkpoints at meaningful milestones.

If a fix introduces a regression, revert only that specific change through a controlled, non-destructive process.

Never use a broad reset that could erase unrelated work.

---

# 4. MANDATORY MULTI-AGENT ENGINEERING STRUCTURE

You MUST use multiple specialized subagents.

Do not merely describe a multi-agent plan and then complete everything as a single undifferentiated task.

Use the available subagent/task mechanisms.

The parent agent is the principal engineer, orchestrator, integration owner, and final decision-maker.

Subagents must work on clearly bounded areas.

## 4.1 Agent 0 — Principal Engineer and Orchestrator

**Ownership:** Overall project integrity and integration.

Responsibilities:

- Read the entire audit.
- Establish the implementation baseline.
- Create the agent task plan.
- Assign file ownership.
- Identify dependencies.
- Coordinate parallel execution.
- Resolve design disagreements.
- Maintain shared contracts.
- Review agent deliverables.
- Integrate completed changes.
- Run cross-system tests.
- Maintain the master issue tracker.
- Ensure no application functionality is removed.
- Ensure no destructive modifications occur.
- Perform final verification.

This agent must remain responsible for the overall product.

Do not allow subagents to independently redefine the product's scope or architecture.

## 4.2 Agent 1 — API Authentication and Application Security

**Primary ownership:**

- `code/usb_analyzer/api/main.py`
- `code/usb_analyzer/api/security.py`
- Related API security tests.

Responsibilities:

- Fix the unauthenticated session bootstrap vulnerability.
- Fix DNS rebinding and Host validation.
- Review Origin and Fetch Metadata checks.
- Review CSRF.
- Review session issuance and expiry.
- Review API-token authentication.
- Review WebSocket authentication.
- Review sensitive endpoint authorization.
- Fix GET-based state mutation.
- Improve safe token caching and lifecycle.
- Remove production exposure of development-only origins.
- Preserve legitimate browser startup and session workflows.

Do not weaken authentication to make the frontend work.

Coordinate the secure session-bootstrap design with the frontend agent.

## 4.3 Agent 2 — Database, Quarantine, Backup, and Data Integrity

**Primary ownership:**

- `code/usb_analyzer/core/database.py`
- `code/usb_analyzer/core/migrations.py`
- `code/usb_analyzer/storage_scanner/quarantine.py`
- Related database and quarantine tests.

Responsibilities:

- Fix restore atomicity.
- Fix backup validation order.
- Preserve existing user data.
- Validate SQLite schemas before restore.
- Ensure WAL-aware backup.
- Handle database corruption safely.
- Reconcile quarantine metadata and files.
- Improve migration safety.
- Preserve audit and event history.
- Improve retention and hash-chain integrity.
- Prevent filesystem/database split-brain.
- Test failure injection and rollback.

This agent has the highest data-integrity responsibility.

It must never use the real production database for destructive tests.

## 4.4 Agent 3 — USB Discovery, Identity, and Windows Integration

**Primary ownership:**

- `code/usb_analyzer/device_monitor/windows.py`
- `code/usb_analyzer/device_monitor/fingerprint.py`
- Relevant Windows device inventory and tests.

Responsibilities:

- Validate SetupAPI enumeration.
- Fix silent failure and fallback behavior.
- Validate device identity.
- Improve composite-device mapping.
- Correct UASP parent USB mapping.
- Fix volume association.
- Validate identical devices.
- Improve spoof-detection robustness.
- Verify device arrival and removal handling.
- Validate Windows device-control identifiers.
- Review Windows API error handling.
- Preserve the existing fast SetupAPI implementation.

Do not regress the approximately 26–29 ms discovery improvement without a compelling, measured reason.

## 4.5 Agent 4 — Linux USB Discovery, HID, and Deployment Integration

**Primary ownership:**

- `code/usb_analyzer/device_monitor/linux.py`
- Linux-specific HID integration.
- Linux-specific tests.
- Relevant `deploy/linux/` integration.

Responsibilities:

- Fix real sysfs path handling.
- Correct pyudev interface detection.
- Fix LVM/LUKS device matching.
- Improve USB parent resolution.
- Correct mount discovery.
- Improve hot-plug event handling.
- Validate evdev behavior.
- Preserve user input group permissions.
- Review udev rules.
- Review USB authorization behavior.
- Fix systemd permission and path configuration.
- Ensure non-root operation behaves honestly and predictably.

Do not claim Linux support is fully verified through mocks alone.

## 4.6 Agent 5 — HID and BadUSB Security Specialist

**Primary ownership:**

- `code/usb_analyzer/hid_detector/`
- `code/usb_analyzer/policy/` HID-related logic.
- HID-specific tests.

Responsibilities:

- Prevent legitimate keyboard/mouse lockout.
- Correct initial console HID enrollment order.
- Handle generic HID class `00` devices safely.
- Fix balanced-mode HID category handling.
- Review fast typing thresholds.
- Improve robotic timing discrimination.
- Protect enrolled console devices.
- Correct unknown-device attribution.
- Review Windows Raw Input.
- Review Linux evdev.
- Preserve zero-plaintext-keylogging behavior.
- Ensure actual monitoring status is reported honestly.
- Validate recovery and whitelist behavior.

Do not weaken all detection rules merely to eliminate false positives.

Improve the classification and confidence logic while preserving meaningful detection capability.

## 4.7 Agent 6 — Storage Scanner and Malware Detection Specialist

**Primary ownership:**

- `code/usb_analyzer/storage_scanner/`
- `code/usb_analyzer/storage_scanner/rules/`
- Scanner tests.

Responsibilities:

- Fix large-file sampling blind spots.
- Improve streaming analysis.
- Prevent archive memory exhaustion.
- Fix TAR and ZIP processing.
- Improve encrypted archive classification.
- Fix corrupt archive classification.
- Improve ISO detection.
- Add safe MS-OVBA decompression where feasible.
- Correct YARA false positives.
- Improve detection evidence.
- Fix silent file-analysis truncation.
- Fix scanner I/O error classification.
- Improve scan cancellation.
- Prevent incomplete scans from appearing clean.
- Preserve read-only scanning by default.
- Preserve legitimate host antivirus integrations.

Do not simply increase every heuristic score.

Do not classify generic API imports as confirmed malware without adequate contextual evidence.

## 4.8 Agent 7 — Frontend and UX Reliability Specialist

**Primary ownership:**

- `code/frontend/src/`
- `code/frontend/src/styles/`
- Frontend tests.

Responsibilities:

- Fix whitelist dialog input resets.
- Fix modal lifecycle and focus restoration.
- Fix toast layering.
- Fix session-refresh races.
- Fix WebSocket reconnect behavior.
- Fix stale search results.
- Fix swallowed errors.
- Fix broken forms.
- Fix YARA forensic metadata bindings.
- Fix misleading security indicators.
- Fix backup result states.
- Fix mobile layout issues.
- Fix contrast and accessibility.
- Preserve the current visual design and page structure.

This agent must not redesign the product.

## 4.9 Agent 8 — Windows and Linux Deployment Specialist

**Primary ownership:**

- `deploy/windows/`
- `deploy/linux/`
- Root launch scripts.
- Relevant deployment documentation.

Responsibilities:

- Fix Windows launcher paths.
- Fix scheduled task lifecycle.
- Fix virtual environment upgrades.
- Fix Inno Setup lifecycle.
- Fix installer preflight checks.
- Fix backup-before-upgrade ordering.
- Fix uninstall cleanup.
- Fix Linux custom path handling.
- Fix systemd templates.
- Fix udev permissions.
- Fix upgrade rollback.
- Fix offline wheelhouse behavior.
- Fix environment configuration.
- Preserve existing deployment options.

Do not delete installation features or replace the installers with development-only startup instructions.

## 4.10 Agent 9 — QA, Regression, and Test Infrastructure

**Primary ownership:**

- `code/tests/`
- `.github/workflows/ci.yml`
- Test configuration and QA support.

Responsibilities:

- Review the existing test suite.
- Add regression tests for every critical and high finding.
- Improve tests that give false confidence.
- Add frontend component tests.
- Add API security tests.
- Add database failure-injection tests.
- Add Linux canonical sysfs fixtures.
- Improve Windows API tests.
- Add packaging smoke tests.
- Improve CI matrices.
- Ensure explicit test skips.
- Remove implicit test-only enforcement bypasses.
- Ensure E2E tests use isolated data.

Tests must verify behavior, not merely the presence of code.

## 4.11 Agent 10 — Independent Security Reviewer

This agent must review the work of the other agents.

It must not simply trust their reports.

Responsibilities:

- Reassess the original security findings.
- Review the new authentication implementation.
- Review filesystem and database safety.
- Review privilege boundaries.
- Review HID self-lockout protections.
- Review OS enforcement claims.
- Review scanner behavior.
- Review dependency security.
- Review deployment security.
- Search for regressions and newly introduced attack surfaces.

It should challenge questionable fixes and request corrections from the responsible agent.

## 4.12 Agent 11 — Product Integration and Acceptance Reviewer

Responsibilities:

- Verify that existing user workflows remain available.
- Check that no pages or features have disappeared.
- Check that no real functionality has been replaced with mocks.
- Verify backend/frontend contract compatibility.
- Verify that security states are truthful.
- Review first-run experience.
- Review user-facing errors.
- Review product usability.
- Review documentation consistency.
- Produce the final acceptance assessment.

---

# 5. MULTI-AGENT COORDINATION AND FILE OWNERSHIP RULES

Parallel work must not turn into uncontrolled simultaneous editing.

Follow these rules.

## 5.1 Define ownership before implementation

Before delegating:

1. Create an agent task matrix.
2. Assign primary file ownership.
3. Identify shared interfaces.
4. Identify dependencies.
5. Identify files that must only be edited by the orchestrator.
6. Identify tasks that can run in parallel.
7. Identify tasks that must be completed sequentially.

Subagents must not independently modify the same high-conflict files.

Shared files such as `api/main.py`, policy models, migration definitions, and central API schemas require explicit ownership or coordinated patch proposals.

## 5.2 Shared contracts

Before parallel implementation, agree on:

- API request and response schemas.
- Device identity representation.
- Device status semantics.
- Enforcement result semantics.
- Scan classification semantics.
- Quarantine lifecycle states.
- Authentication/session behavior.
- Database migration ownership.
- Frontend capability states.

For example, define a consistent security action result that distinguishes:

- Detection only.
- Enforcement requested.
- Enforcement succeeded.
- Enforcement failed.
- Enforcement requires elevation.
- Enforcement requires reboot.
- Enforcement unavailable.
- Enforcement unverified.

Do not allow agents to invent conflicting status names or data structures.

## 5.3 Integration checkpoints

Use the following integration checkpoints:

- Checkpoint A: Baseline and contracts.
- Checkpoint B: Critical safety and security.
- Checkpoint C: Database and storage integrity.
- Checkpoint D: USB discovery and HID.
- Checkpoint E: Scanner and detection.
- Checkpoint F: Frontend integration.
- Checkpoint G: Deployment integration.
- Checkpoint H: Complete regression and acceptance.

At each checkpoint, the orchestrator must inspect the resulting changes before allowing dependent work to proceed.

## 5.4 Agent communication

Agents must report:

- Files changed.
- Problems resolved.
- Root causes addressed.
- Tests added.
- Tests executed.
- Test results.
- Remaining limitations.
- Contract changes.
- Potential integration conflicts.

The orchestrator must reject incomplete work.

Do not accept an agent's claim that a feature is fixed without reviewing its implementation and evidence.

---

# 6. IMPLEMENTATION PRIORITY 0 — CRITICAL SECURITY AND DATA-SAFETY FIXES

These fixes take precedence over all cosmetic improvements and feature expansion.

Do not defer them.

## 6.1 NEW-01 — Fix unauthenticated session bootstrap

**Severity:** CRITICAL  
**Priority:** P0

Affected areas:

- `api/main.py`
- `api/security.py`
- `service.py`
- Frontend API client and bootstrap logic.

The audit demonstrated that:

`GET /api/v1/auth/session`

can mint a valid session cookie and CSRF token without requiring authentication.

An unprivileged local caller was able to use the issued credentials to read events, read the whitelist, export reports, and modify policy settings.

This is a fundamental authentication bypass.

### Required outcome

Design a secure browser-session bootstrap flow.

The browser must not be able to obtain a privileged authenticated session simply by requesting a public endpoint.

Use an appropriate secure bootstrap mechanism, such as a protected launch credential exchange, a narrowly scoped one-time nonce, or another design compatible with the existing local application architecture.

The design must:

- Prevent arbitrary local scripts from obtaining a session.
- Prevent cross-origin session issuance.
- Protect against CSRF.
- Protect against session fixation.
- Use secure token handling.
- Expire sessions appropriately.
- Support normal application startup.
- Support legitimate browser refresh.
- Avoid exposing the API token to browser JavaScript.
- Preserve the existing frontend experience.

Test:

- Anonymous session bootstrap.
- Invalid token.
- Expired token.
- Reused nonce.
- Cross-origin request.
- CSRF failure.
- Legitimate browser startup.
- Legitimate session renewal.
- WebSocket authentication.
- Unauthorized sensitive endpoint access.

All negative cases must fail safely.

## 6.2 NEW-10 — DNS rebinding, Host validation, and GET mutation

**Severity:** HIGH  
**Priority:** P1, with the authentication fix.

Implement exact, validated Host and Origin handling.

Requirements:

- Validate allowed loopback hostnames and addresses.
- Validate ports.
- Reject malicious Host values.
- Reject unexpected DNS-rebinding origins.
- Ensure development-only origins are not automatically allowed in production.
- Make development-origin allowances explicitly configurable.
- Do not rely on CORS alone.
- Prevent GET requests from modifying device policy or other state.

The existing `?toast_action=allow` behavior must no longer perform a state-changing operation merely because a URL is opened.

Preserve the intended user workflow by requiring an explicit authenticated operator action.

## 6.3 NEW-02 — Fix permanent data loss in quarantine restore

**Severity:** CRITICAL  
**Priority:** P0

Affected file:

`storage_scanner/quarantine.py`

The audit found that `restore_file()` removes the `.quar` file before the database transaction is safely committed.

An SQLite failure can lead to both the vault copy and restored target being deleted.

### Required outcome

Implement a genuinely recoverable restoration process.

Requirements:

- Never destroy the only verified copy.
- Preserve the quarantine source until the restored target has been safely written and verified.
- Verify file integrity.
- Handle existing targets.
- Handle missing target directories.
- Handle permission failures.
- Handle SQLite lock errors.
- Handle process termination during restoration.
- Handle disk-full conditions.
- Handle transaction failure.
- Reconcile filesystem and database states after restart.
- Never report success before the operation is actually complete.

Use a well-defined state machine, for example:

`QUARANTINED → RESTORING → RESTORED`

Only transition to `RESTORED` after verifying the target and committing the corresponding metadata.

If the operation fails, preserve a recoverable copy and report the actual failure.

Add failure-injection tests at every destructive boundary.

## 6.4 NEW-05 — Fix destructive database backup restoration

**Severity:** CRITICAL  
**Priority:** P0

Affected file:

`core/database.py`

The audit reproduced a failure where a backup with `user_version=999` overwrote the live database before schema validation failed.

### Required outcome

The live database must never be overwritten by an invalid backup.

Implement:

1. Validate backup existence.
2. Validate backup file type and readability.
3. Open the candidate in read-only mode.
4. Validate SQLite integrity.
5. Validate schema version.
6. Validate required tables and structural invariants.
7. Validate compatibility.
8. Stage the candidate in a separate temporary database.
9. Run necessary migrations on the staged copy only.
10. Verify the staged database.
11. Create a recoverable pre-restore backup of the current database.
12. Replace the live database atomically using a safe lifecycle.
13. Handle WAL/SHM state correctly.
14. Reconcile quarantine records and filesystem contents.
15. Verify the restored database after replacement.

If anything fails before the final atomic replacement, the live database must remain untouched.

If anything fails during replacement, recover the previous database safely.

Return clear, appropriate API errors rather than exposing raw internal tracebacks.

Test:

- Future schema version.
- Older supported schema.
- Corrupt SQLite file.
- Missing tables.
- Missing columns.
- Invalid backup.
- Locked database.
- Insufficient disk space.
- Failed staging.
- Failed replacement.
- WAL sidecars.
- Existing production records preserved.

## 6.5 NEW-03 — Eliminate keyboard and mouse self-lockout risks

**Severity:** CRITICAL  
**Priority:** P0

Affected areas:

- `device_monitor/monitor.py`
- `policy/engine.py`
- `policy/models.py`
- `hid_detector/tracker.py`
- API whitelist and recovery routes.

This is a particularly sensitive area.

The audit identified:

- Spoof and attacker checks executing before baseline HID enrollment.
- Generic HID class `00` devices missing from balanced-mode protection.
- Fast typing and short-burst rules triggering without sufficient robotic behavior confidence.
- Protected console devices not consistently exempted.
- Whitelisting not reliably restoring previously blocked devices.

### Required outcome

Preserve the ability to detect BadUSB behavior without disabling legitimate user input devices.

Requirements:

- Identify essential console HID devices before applying automatic blocking.
- Include legitimate generic HID devices in the protection model.
- Preserve protection across reconnection and resume.
- Avoid relying exclusively on VID/PID.
- Handle missing serial numbers.
- Handle composite devices.
- Handle multiple identical devices.
- Require adequate confidence before automatic blocking.
- Distinguish suspicious behavior from confirmed malicious behavior.
- Use cadence consistency, timing variance, burst behavior, and context together.
- Protect enrolled console devices against low-confidence rules.
- Provide a safe recovery mechanism.
- Ensure whitelist operations update the effective enforcement state.
- Provide a clear operator-visible recovery path.

A high typing speed alone must not be enough to disable a user's keyboard.

A short burst alone must not be enough to disable an essential device.

Preserve genuine BadUSB detection capability.

### Mandatory regression cases

- Fast human typist with natural timing variance.
- Barcode scanner.
- Legitimate NKRO keyboard.
- Generic HID class `00` keyboard.
- Composite wireless receiver.
- Multiple identical keyboards.
- Missing serial number.
- Replugged trusted keyboard.
- Suspicious scripted input with consistent timing.
- Protected console keyboard.
- Whitelist recovery after a block.
- Startup before user interaction.

No test should disable the actual keyboard or mouse on the development machine.

Use mocked enforcement or isolated virtual hardware for destructive tests.

## 6.6 NEW-04 — Fix Linux pyudev interface detection

**Severity:** CRITICAL  
**Priority:** P0 for Linux.

Affected file:

`device_monitor/linux.py`

The audit identified incorrect handling of the real sysfs hierarchy.

The implementation passes `sys_path.parent` rather than the correct device path to `_collect_sysfs_interfaces()`.

This loses interface descriptors on real Linux devices.

### Required outcome

- Handle canonical `/sys/devices/...` paths.
- Handle `/sys/bus/usb/devices` symlinks.
- Correctly enumerate `MI_xx` interfaces.
- Correctly identify composite devices.
- Preserve HID interface detection.
- Handle device arrival and removal.
- Handle malformed or incomplete sysfs records.
- Avoid misclassifying root hubs.
- Preserve existing event structure and API compatibility.

Replace unrealistic flat fake sysfs test fixtures with realistic directory structures.

## 6.7 NEW-11 — Fix Linux dm-device matching

**Severity:** HIGH  
**Priority:** P1

Affected file:

`device_monitor/linux.py`

Prevent false matching between:

- `/dev/dm-10`
- `/dev/dm-1`

Device matching must use exact identifiers and verified parent/holder relationships.

Do not use ambiguous substring matching.

Correctly distinguish:

- USB storage devices.
- Partitions.
- LVM logical volumes.
- LUKS mappings.
- Device-mapper targets.
- Host system volumes.

Never associate an unrelated host volume with a USB storage device.

---

# 7. IMPLEMENTATION PRIORITY 1 — CORE FUNCTIONALITY AND DATA CONSISTENCY

## 7.1 NEW-07 — Repair quarantine and isolation workflows after port blocking

The audit identified a broken sequence:

1. A device is scanned.
2. Its port is blocked.
3. The mounted volume disappears.
4. The operator clicks Isolate or Restore.
5. The backend checks currently mounted USB volumes.
6. The operation fails with HTTP 403.

UASP devices also use SCSI identifiers that are rejected by the current enforcement implementation.

### Required outcome

Rework the device-to-storage-to-quarantine relationship without weakening security validation.

Requirements:

- Canonicalize physical USB parent identity.
- Maintain a verified association between scanned volume, storage device, and USB parent.
- Preserve sufficient device and scan metadata after disconnection or isolation.
- Distinguish currently mounted, previously mounted, disconnected, and blocked volumes.
- Ensure quarantine can operate on a verified file and recorded source without requiring the original drive to remain mounted.
- Ensure restoration can target a safe, user-selected destination.
- Require destination validation.
- Verify file integrity.
- Handle unavailable source devices.
- Handle UASP devices.
- Preserve audit evidence.
- Never trust a stale arbitrary path.

The API must not use a simplistic mounted-volume check as the only proof that a previously scanned file belongs to a USB device.

## 7.2 UASP and device identity consistency

Unify storage-device identity across:

- Windows SetupAPI.
- Windows SCSI/UASP device nodes.
- USB parent devices.
- Volume GUIDs.
- Drive letters.
- Linux sysfs block devices.
- Partitions.
- Mount points.
- Device-mapper relationships.

The same physical USB device must not become several unrelated security entities merely because its interface or storage representation differs.

Do not destroy existing historical device associations.

## 7.3 NEW-13a — Fix process lifecycle and split-brain state

The application has multiple processes and components that may maintain separate copies of policy, monitoring, scan, and enforcement state.

Fix:

- Duplicate Monitor process creation on API restart.
- Unsafe Windows `TerminateProcess` shutdown behavior.
- Inadequate PID verification.
- Stale process status.
- Monitor heartbeat handling.
- Shared `blocked_device_ids`.
- `protected_console_ids` consistency.
- Dual `StorageScanService` state.
- Policy mode synchronization.
- Case-sensitive `session_allows` lookup.

Use a clear authoritative state model.

Where cross-process communication is necessary, use the existing database or an appropriately bounded IPC mechanism.

Do not introduce unnecessary infrastructure.

Requirements:

- No duplicate monitor process.
- Graceful shutdown where possible.
- Process identity verification using PID and process creation time.
- Accurate service health.
- Recoverable state after process restart.
- No stale frontend claims of monitoring activity.
- Consistent policy state between Monitor and API.
- Consistent scan state between services.

## 7.4 NEW-13b — Fix API blocking and token lifecycle

Review all synchronous operations running inside async FastAPI handlers.

Offload appropriate operations:

- WMI.
- YARA.
- Filesystem traversal.
- Backup and restore.
- External commands.
- Database-heavy retention.
- Device enumeration.
- ACL operations.

Use bounded concurrency.

Do not create unlimited threads or unbounded queues.

Improve `.api_token` handling:

- Fix file creation and write-order TOCTOU.
- Do not close the exclusive file descriptor before safely writing the token.
- Avoid repeated disk reads and ACL subprocess calls on every authenticated request.
- Use a safe in-memory cache where appropriate.
- Define cache invalidation and rotation behavior.
- Preserve restrictive filesystem permissions.

Fix import-time side effects in `api/main.py`.

Use an appropriate application factory/lifecycle structure without breaking existing startup commands.

## 7.5 API and WebSocket reliability

Ensure:

- Authentication remains valid across reconnects.
- Session refresh is not issued simultaneously by multiple requests.
- WebSocket authentication failures do not create infinite reconnect loops.
- Expired sessions can be refreshed through a secure flow.
- Missed events can be backfilled after reconnection.
- One slow WebSocket client cannot block every other client.
- Client disconnection is handled safely.
- The frontend reflects actual connection state.

---

# 8. IMPLEMENTATION PRIORITY 2 — STORAGE SCANNING AND DETECTION QUALITY

The scanner is a core differentiating capability of USB Analyzer.

Do not weaken it to make tests pass.

Improve both detection quality and safety.

## 8.1 NEW-12 — Large-file sampling blind spots

The audit reproduced a 20 MiB executable with an EICAR string and suspicious API strings in the middle of the file that was not detected by current head/tail sampling.

### Required outcome

Implement bounded, streaming, sliding-window scanning.

Requirements:

- Do not scan only the beginning and end of large files.
- Cover the entire file or explicitly classify the portions not examined.
- Use overlapping chunks where signatures may cross chunk boundaries.
- Avoid loading huge files into memory.
- Use appropriate worker limits.
- Support cancellation.
- Preserve file consistency checks where necessary.
- Report scan coverage.
- Report skipped sections honestly.
- Distinguish full scan from partial scan.

A large file must not be silently classified clean when meaningful sections were not inspected.

## 8.2 Archive safety

Fix:

- `tarfile.getmembers()` memory exhaustion.
- ZIP central directory exhaustion.
- Excessive archive nesting.
- Excessive member counts.
- Decompression bombs.
- High decompression ratios.
- Large extracted content.
- Encrypted archives.
- Corrupted archives.
- Temporary-file leakage.

Apply limits before expensive materialization.

Use streaming archive inspection where possible.

All limits must be configurable within safe bounds and reported accurately.

## 8.3 Office macro inspection

Investigate safe MS-OVBA decompression and inspection for relevant macro-enabled Office files, particularly:

- `.docm`
- `.xlsm`

Do not claim macro inspection works if the actual VBA stream is not decompressed and examined.

If a format cannot be inspected safely, report `UNABLE_TO_SCAN` or `PARTIALLY_SCANNED`, with an explicit reason.

## 8.4 Detection calibration

The audit demonstrated two opposite failures:

- Suspicious content in the middle of a large file was missed.
- A generic PE executable using common Win32 APIs was scored `100/100 confirmed_malicious`.

Correct both.

Requirements:

- Separate confirmed signatures from heuristics.
- Use contextual evidence.
- Avoid classifying common API imports as confirmed malware on their own.
- Review YARA rules individually.
- Add benign regression samples.
- Add known-malicious test samples.
- Explain every match.
- Record detection source and confidence.
- Preserve false-positive reviewability.
- Use Authenticode/WinVerifyTrust where supported and appropriate.
- Never treat an invalid or unavailable signature check as proof of maliciousness.
- Preserve offline operation.

Do not silently change severity thresholds without documenting the reasoning.

## 8.5 Scanner failure classifications

Correct the cases where:

- `OSError` becomes `clean`.
- Corrupt archives appear clean.
- Unsupported compressed formats appear clean.
- Large files are incompletely inspected but appear clean.
- Unreadable files are incorrectly represented as suspicious without explanation.

Use accurate states such as:

- `CLEAN`
- `SUSPICIOUS`
- `MALICIOUS_INDICATOR_CONFIRMED`
- `UNTRUSTED`
- `UNABLE_TO_SCAN`
- `PARTIALLY_SCANNED`
- `EXCLUDED`
- `ERROR`

Keep backend and frontend classifications aligned.

## 8.6 Other scanner defects

Investigate and correct:

- Silent 100-file analysis truncation.
- `IGNORED_SYSTEM_DIRS` depth bypass.
- Multi-gigabyte ISO hashing stalls.
- Missing cancellation.
- Scan concurrency.
- `_BUNDLE_CACHE` unbounded growth.
- Duplicate USB directory traversal.
- NTFS Alternate Data Stream coverage.
- Host antivirus discovery and invocation.
- Correct command argument separation.
- Missing error reporting for optional antivirus integrations.

Preserve existing useful scanning capabilities.

---

# 9. IMPLEMENTATION PRIORITY 3 — FRONTEND FUNCTIONALITY AND UX REPAIR

**Preserve the existing application design.**

Do not redesign the interface.

The objective is to make every existing screen, dialog, action, and status truthful and dependable.

## 9.1 NEW-06 — WhitelistDialog state loss

The audit demonstrated that the dialog resets manually entered fields every 12 seconds due to polling and prop changes.

Fix the underlying React state lifecycle.

Requirements:

- Preserve manually entered values.
- Do not overwrite active form input with background polling.
- Avoid stale asynchronous results overwriting operator input.
- Separate form initialization from periodic data refresh.
- Preserve selected mode.
- Correct the segmented-tab glider measurement timing.
- Preserve keyboard accessibility.
- Preserve the current visual design.

## 9.2 Modal lifecycle and focus

Fix the five dialogs that unmount before native `.close()`.

Ensure:

- Dialog remains mounted until closure completes.
- Focus returns to the initiating element.
- Escape behavior is consistent.
- Background interaction is prevented where required.
- Dialog state is reset correctly.
- Validation errors remain visible until resolved or dismissed.
- Multiple dialogs cannot produce broken focus behavior.

## 9.3 Toast layering

Fix ToastStack rendering behind native modal dialogs.

Preserve the existing toast design and notifications.

Use an appropriate top-layer or dialog-compatible rendering approach.

## 9.4 WebSocket and authentication recovery

Fix:

- Infinite 1008 reconnect loops.
- Missing session refresh.
- Duplicate simultaneous session refresh.
- Missing event backfill.
- Reconnect without core-data refresh.
- Stale connection indicators.

## 9.5 Frontend request and search races

Fix:

- Stale search responses overwriting newer results.
- Missing AbortSignal support.
- Background refresh racing with user input.
- Duplicate requests.
- Swallowed errors.
- Unhandled promise rejections.
- Incorrect empty states.

A failed API call must never be presented as a successful empty result.

## 9.6 Forensic dialog and metadata

Correct the YARA metadata contract.

The frontend currently reads keys such as:

- `namespace`
- `tags`
- `meta`

while the backend emits fields such as:

- `rule`
- `tactic`
- `severity`
- `description`
- `source`
- `matched_patterns`

Fix the actual contract while preserving the existing forensic dialog.

## 9.7 Security terminology and indicators

Correct all misleading status presentation.

The interface must distinguish:

- `BLOCKED_ACTIVE_PORT`
- `DETECTION_ONLY`
- `BLOCK_FAILED`
- `BLOCK_PENDING`
- `BLOCK_REQUIRES_ELEVATION`
- `BLOCK_REQUIRES_REBOOT`
- `UNAVAILABLE`
- `UNVERIFIED`

Use a consistent model that accurately represents actual backend state.

Correct:

- False `BLOCKED` badges.
- False `Threats Contained` counters.
- False `100% Safe Ratio`.
- False `Healthy` state when offline.
- False `Device Monitor: Active` when the monitor process is stopped.
- `Standard peripheral verified` wording when no verification occurred.
- `Isolated & Disabled` fallbacks.
- Hardcoded YARA availability.
- Inflated MITRE capability state.
- Backup success banner when integrity is not confirmed.

Do not hide uncertainty.

A security product must be honest even when its actual capabilities are degraded.

## 9.8 Additional frontend repairs

Fix:

- Toast stacking.
- Unconfirmed destructive Purge and Restore actions.
- Backup list truncation without explanation.
- Quarantine destination selection.
- Search and filtering race conditions.
- Missing error states.
- Missing scan-gap warnings.
- Incorrect `UNABLE_TO_SCAN` presentation.
- Mobile search width.
- Settings backup overflow.
- Dark-mode contrast.
- Heading hierarchy.
- Custom menu accessible names.
- Mobile drawer focus return.
- Keyboard navigation.
- Reduced-motion support.
- Table scrolling accessibility.
- Report KPI inconsistencies.
- CSV formula neutralization edge cases.

Keep the current UI's appearance and design language.

---

# 10. IMPLEMENTATION PRIORITY 4 — WINDOWS AND LINUX DEPLOYMENT

Both operating systems must be treated as independent deployment targets.

Do not claim support where it has not been verified.

## 10.1 NEW-08a / NEW-08b — Windows installer and launchers

Review:

- `deploy/windows/usb_analyzer.iss`
- `deploy/windows/build_bundle.ps1`
- `deploy/windows/bootstrap_venv.ps1`
- `deploy/windows/install_service.ps1`
- `deploy/windows/upgrade_backup.ps1`
- Root `.bat` launchers.

Fix:

- Start Menu shortcut data-directory mismatch.
- `%LOCALAPPDATA%` configuration propagation.
- Program Files write-permission failures.
- Virtual environment upgrade skipping.
- Existing service shutdown before code replacement.
- Backup-before-upgrade ordering.
- Uninstaller cleanup.
- Scheduled task stopping.
- Python version preflight.
- Health checks.
- Monitor heartbeat checks.
- UAC account mismatch.
- Session 0 HID limitations.
- Missing log path references.
- Wheelhouse dependency handling.
- Installer manifest verification.

Preserve the existing Windows installation model wherever possible.

## 10.2 NEW-08c — Linux installer and systemd

Review:

- `deploy/linux/install.sh`
- `deploy/linux/uninstall.sh`
- systemd service templates.
- udev rules.
- Environment files.

Fix:

- Custom installation paths.
- Hardcoded systemd paths.
- Live code replacement while services are running.
- Missing upgrade rollback.
- Offline wheelhouse upgrade handling.
- Port configuration drift.
- udev root-hub access.
- `setfacl` fallback behavior.
- Preservation of `GROUP="input"`.
- `udevadm settle` lifecycle.
- Unnecessary writable `/sys`.
- Non-root access to desktop-mounted removable volumes.
- ProtectHome behavior.
- Safe uninstall path validation.
- Service permissions.
- Environment variable consistency.

Do not weaken systemd hardening indiscriminately to make installation work.

Use narrowly scoped writable paths and privileges.

## 10.3 NEW-09 — Environment configuration

Fix the `data/data/...` relative path issue.

Review all environment examples and configuration resolution.

Requirements:

- Document the correct paths.
- Ensure `.env.example` actually works when copied.
- Avoid conflicting defaults.
- Preserve explicit user overrides.
- Ensure Windows and Linux resolve paths correctly.
- Implement or remove no functionality through silent ignored variables; because existing options must be preserved, implement the declared notification setting if it is intended to be supported.
- Keep documentation synchronized with the actual runtime.

---

# 11. IMPLEMENTATION PRIORITY 5 — RELIABILITY, PERFORMANCE, AND TEST QUALITY

## 11.1 Windows SetupAPI failure handling

Do not silently return an empty inventory when enumeration fails.

Distinguish:

- No devices found.
- Enumeration completed.
- Enumeration partially failed.
- API unavailable.
- Access denied.
- Device query failed.
- Fallback required.

Use WMI fallback only where appropriate and without reintroducing unnecessary multi-second stalls into normal operation.

## 11.2 Monitor lifecycle

Fix:

- Duplicate monitor spawn.
- Unsafe termination.
- PID reuse risks.
- Stale heartbeat.
- Missing command-line verification.
- Incorrect capability state.
- Unexpected background process duplication.

## 11.3 Performance

Preserve existing performance improvements.

Investigate:

- SetupAPI enumeration.
- SQLite query performance.
- Event batching.
- WebSocket broadcast.
- Scanner concurrency.
- Large-file analysis.
- Archive processing.
- Repeated token I/O.
- Event retention.
- Directory traversal.
- YARA cache growth.

Use measured improvements rather than arbitrary optimization.

Do not introduce premature distributed infrastructure, Kubernetes, Redis, or external databases.

## 11.4 Test infrastructure

The current audit reported:

- 174 passing non-E2E tests.
- 2 skipped tests.
- 77% statement/branch coverage.
- 0 frontend unit/component tests.
- Missing live hardware verification.
- Several tests whose fake environments mask actual Linux behavior.

Improve the test suite.

Mandatory improvements:

1. Add meaningful frontend component tests.
2. Add regression tests for every P0/P1 finding.
3. Replace unrealistic sysfs fixtures.
4. Fix tests that never invoke the functionality named by the test.
5. Use explicit `pytest.skip()` instead of silent returns.
6. Remove automatic enforcement dry-run based solely on `PYTEST_CURRENT_TEST`.
7. Require explicit test-only configuration.
8. Isolate all databases.
9. Prevent E2E tests from touching the real `data/` directory.
10. Add installation smoke tests.
11. Add migration tests.
12. Add backup/restore failure injection.
13. Add security negative tests.
14. Add frontend API error tests.
15. Add WebSocket expiry/reconnect tests.
16. Add realistic scanner adversarial tests.
17. Add CI for supported Python versions.
18. Add Linux extras to Linux CI.
19. Add packaging smoke tests.
20. Add platform-specific test reporting.

Never let tests silently skip the behavior that they are supposed to validate.

---

# 12. DATABASE MIGRATION AND BACKWARD-COMPATIBILITY POLICY

The application must preserve its existing data and installations.

Any database changes must use the authoritative migration system.

Requirements:

- Never drop existing tables to rebuild the database.
- Never reset `user_version` without validated migration logic.
- Preserve existing rows.
- Preserve existing device history.
- Preserve event records.
- Preserve quarantine records.
- Preserve policy settings.
- Preserve user configuration.
- Maintain indexes and constraints.
- Validate old database schemas.
- Handle interrupted migrations.
- Ensure migrations are transactional where SQLite permits.
- Ensure backups are available before risky migrations.
- Test migration from the actual previous schema versions.

If a new column, index, or constraint is needed, add it through a forward migration.

If a data transformation is necessary, preserve the original information and make the transformation recoverable.

Do not make a clean installation work at the expense of breaking existing installations.

---

# 13. SECURITY AND SAFETY PRINCIPLES THAT MUST NEVER REGRESS

Maintain these invariants throughout implementation.

## 13.1 Storage scanning

- Read-only by default.
- No automatic permanent file deletion.
- No arbitrary path scanning without validation.
- Explicit, recoverable quarantine.
- No silent clean classification after scan failure.
- No unbounded archive extraction.
- No unsafe temporary files.
- No data destruction during restoration.

## 13.2 HID privacy

- No plaintext keystroke logging.
- No plaintext input persistence.
- No hidden key capture.
- No attribution of unknown input to arbitrary devices.
- No automatic lockout from weak heuristics.
- No misleading monitoring claims.

## 13.3 Device enforcement

- No unsupported enforcement claims.
- No false success states.
- No automatic essential-input-device lockout.
- No uncontrolled policy changes.
- Safe recovery.
- Verify actual OS results.
- Distinguish requested action from confirmed outcome.

## 13.4 API security

- Authentication for sensitive operations.
- Authorization for privileged operations.
- Exact origin validation.
- Host validation.
- CSRF protection.
- WebSocket authentication.
- Session expiry.
- Rate limiting where appropriate.
- Safe token handling.
- No GET-based state mutation.

## 13.5 Data protection

- Preserve existing user data.
- Restrictive permissions.
- Safe backup.
- Safe restore.
- Atomic file operations where feasible.
- Integrity verification.
- Recoverable failure states.
- No destructive cleanup without explicit, safe lifecycle handling.

---

# 14. FEATURE PRESERVATION AND FUNCTIONAL COMPLETENESS

Before implementation, extract every feature from the existing application and its audit feature matrix.

Create a feature preservation register.

For each existing feature, record:

- Feature name.
- Current UI location.
- Backend implementation.
- API endpoint.
- Database dependency.
- Platform dependency.
- Current status.
- Responsible agent.
- Regression tests.

After implementation, verify that every feature remains available.

At minimum, preserve:

- Dashboard.
- USB device inventory.
- Device inspection.
- Device history.
- Device discovery.
- Storage scanning.
- File analysis.
- YARA detections.
- Hash IOC detections.
- Archive inspection.
- HID monitoring.
- BadUSB behavioral analysis.
- Device whitelist.
- Policy modes.
- Device isolation.
- Quarantine.
- File restoration.
- Event log.
- Event search.
- Activity timeline.
- Audit trail.
- Reports.
- CSV export.
- JSON export.
- PDF export.
- Database backup.
- Database restoration.
- Event-chain integrity verification.
- Settings.
- Notifications.
- Light mode.
- Dark mode.
- Existing deployment options.

If the actual repository contains additional features, preserve those too.

Do not treat this list as exhaustive.

## 14.1 No dummy replacements

The objective is to make existing features genuinely functional.

Do not:

- Replace real USB discovery with sample devices.
- Replace real scanning with simulated scan results.
- Replace actual enforcement with a fake success response.
- Replace real event history with seeded records.
- Replace real capability detection with hardcoded `ACTIVE`.
- Use fake progress to imitate actual work.
- Use a mock implementation in production configuration.

Mocks are permitted only in clearly isolated tests.

All runtime feature statuses must be derived from actual capability and execution results.

---

# 15. CROSS-PLATFORM REQUIREMENTS

## 15.1 Windows

Target the supported Windows 10/11 x64 environments declared by the project.

Verify:

- Device discovery.
- Composite USB identity.
- UASP.
- Volume mapping.
- Storage scanning.
- HID monitoring.
- Policy evaluation.
- Device blocking.
- Device recovery.
- Quarantine.
- Backup and restore.
- API security.
- Service lifecycle.
- Installation.
- Upgrade.
- Uninstallation.

Do not regress SetupAPI performance.

## 15.2 Linux

Target the distributions and kernel versions the project actually claims to support.

Verify:

- pyudev.
- Canonical sysfs paths.
- USB interfaces.
- Composite HID.
- evdev.
- Hot-plug.
- Storage discovery.
- LUKS/LVM.
- Mount mapping.
- USB authorization.
- Quarantine.
- systemd.
- udev.
- Permissions.
- Installation.
- Upgrade.
- Uninstallation.

If physical Linux hardware is unavailable, use appropriate VM or virtual USB test infrastructure where feasible.

Report any remaining real-hardware verification requirements honestly.

## 15.3 Platform-specific truth

Do not force unsupported parity.

A feature may have different implementations on Windows and Linux.

The UI must accurately reflect platform capabilities.

Do not display a feature as active simply because its code exists.

---

# 16. COMPETITIVE PRODUCT QUALITY WITHOUT SCOPE CREEP

The goal is to make USB Analyzer a high-quality product within its intended scope.

Use the latest audit's competitor assessment as context.

Relevant reference products include:

- Microsoft Defender removable-drive scanning and device control.
- Microsoft Defender for Endpoint device control.
- ManageEngine Device Control Plus.
- USBGuard.

Improve the product's relevant capabilities:

- USB device intelligence.
- USB monitoring.
- Storage scanning.
- Threat analysis.
- HID behavioral analysis.
- Device trust.
- Policy management.
- Device isolation.
- Quarantine.
- Forensic investigation.
- Reporting.
- Local-first operation.
- Deployment.
- Reliability.

Do not attempt to imitate unrelated enterprise systems.

Do not introduce:

- A fleet-management platform.
- A generic antivirus suite.
- Network IDS.
- A generic EDR process-monitoring platform.
- Unnecessary cloud services.
- Unnecessary microservices.
- Redis solely for architectural fashion.
- Kubernetes.
- PostgreSQL without a demonstrated need.

Preserve the local-first architecture and the product's USB Analyzer identity.

---

# 17. TESTING AND VERIFICATION — NO SUPERFICIAL COMPLETION

Testing is a mandatory part of implementation.

Do not stop after code changes compile.

## 17.1 Backend verification

Run:

- Complete backend test suite.
- Unit tests.
- Integration tests.
- API tests.
- Authentication tests.
- Authorization tests.
- Database tests.
- Migration tests.
- Scanner tests.
- Quarantine tests.
- HID tests.
- Policy tests.
- Platform-specific tests.
- Concurrency tests.
- Failure-injection tests.

## 17.2 Frontend verification

Run:

- TypeScript checks.
- Biome checks.
- Production build.
- Component tests.
- API client tests.
- Modal lifecycle tests.
- Form persistence tests.
- WebSocket recovery tests.
- Search race tests.
- Accessibility tests.
- Responsive tests.
- Playwright end-to-end tests.

Test the existing interface at desktop and mobile widths.

Do not redesign the interface to make tests easier.

## 17.3 Security verification

Test the original exploit conditions.

At minimum:

- Anonymous `/auth/session` access.
- Malicious Host header.
- DNS rebinding scenarios.
- Cross-origin requests.
- CSRF.
- WebSocket authentication.
- Unauthorized data access.
- Unauthorized policy changes.
- Arbitrary scan paths.
- Unsafe file restore.
- Invalid database backup.
- File path traversal.
- Archive bombs.
- Scanner resource exhaustion.
- Quarantine permissions.
- Service privilege boundaries.

## 17.4 Data-integrity verification

Use isolated temporary databases.

Test:

- Restore from a valid backup.
- Restore from an invalid backup.
- Restore from a future schema.
- Restore after simulated commit failure.
- Restore with database lock.
- Restore with missing destination.
- Quarantine interrupted during copy.
- Quarantine interrupted before metadata commit.
- Quarantine interrupted after metadata commit.
- Process restart during restore.
- Database migration failure.
- WAL and SHM handling.

Verify that no failure causes loss of the only file or database copy.

## 17.5 Windows verification

Where the environment permits:

- SetupAPI enumeration.
- Real USB flash drive.
- UASP storage.
- Multiple identical devices.
- Composite HID receiver.
- Elevated `pnputil` behavior.
- Device re-enable.
- Device reconnection.
- Reboot persistence.
- Actual WM_INPUT behavior.
- Windows installer.
- Upgrade.
- Rollback.
- Uninstallation.

Never test potentially destructive device enforcement on the developer's primary keyboard or mouse.

## 17.6 Linux verification

Where the environment permits:

- Real sysfs hierarchy.
- pyudev discovery.
- Interface enumeration.
- evdev hot-plug.
- USB storage.
- UASP.
- LUKS.
- LVM.
- Device mapper.
- Mount discovery.
- systemd startup.
- udev rules.
- USB authorization.
- Non-root scanning.
- Installer and upgrade.

If the required environment is unavailable, create appropriate tests and report the remaining hardware requirement.

## 17.7 Performance verification

Compare against the audit baseline.

At minimum, preserve or improve:

- Windows SetupAPI enumeration.
- API response time.
- SQLite performance.
- Frontend responsiveness.
- Scanner throughput.
- Memory behavior.
- Large-file scanning.
- Archive processing.
- Event processing.

Record measurements and methodology.

Do not invent benchmark results.

## 17.8 No hidden failures

Every test must have a visible result.

Never:

- Suppress failures.
- Silently skip tests.
- Mark unsupported tests as passed.
- Catch and ignore exceptions merely to produce green CI.
- Lower assertions to make tests pass.
- Use a mock to claim actual hardware verification.
- Modify production behavior just to satisfy a test.

If a test is blocked by missing privileges or hardware, report it explicitly.

---

# 18. CONTINUOUS INTEGRATION AND QUALITY GATES

Improve the existing CI workflow without unnecessarily changing the project's toolchain.

Inspect the actual manifests before adding commands.

Ensure the CI pipeline includes, where appropriate:

### Python

- Supported Python version matrix.
- Linux-specific optional dependencies.
- Windows-specific validation.
- Ruff.
- Mypy.
- Pytest.
- Branch coverage.
- Bandit.
- pip-audit.
- Lockfile validation.
- Wheel build.
- Installed-wheel smoke test.

### Frontend

- TypeScript.
- Biome.
- npm audit.
- Vitest.
- React Testing Library.
- Vite production build.
- Playwright E2E.

### Deployment

- PowerShell syntax validation.
- Shell syntax validation.
- systemd unit validation.
- Packaging checks.
- Installer manifest validation.
- Environment-file validation.

Keep test environments isolated.

Do not let CI access real user data.

---

# 19. DOCUMENTATION AND PRODUCT CONSISTENCY

Update documentation only where implementation changes require it.

Preserve the existing documentation and improve it.

Review:

- README.
- Installation instructions.
- Configuration guide.
- API documentation.
- Security model.
- Policy mode documentation.
- Device enforcement limitations.
- HID monitoring limitations.
- Quarantine and restoration.
- Backup and restore.
- Windows deployment.
- Linux deployment.
- Troubleshooting.
- First-run experience.

Correct false claims.

Clearly document:

- Detection versus prevention.
- User-space versus pre-driver blocking.
- Windows Session 0 limitations.
- Linux privilege requirements.
- Hardware requirements.
- Supported operating systems.
- Unsupported capabilities.
- Failure recovery.
- Data storage locations.

Do not advertise kernel-level protection unless it has actually been implemented and verified.

Do not advertise a capability as fully functional when it remains unverified.

---

# 20. IMPLEMENTATION EXECUTION STRATEGY

Execute the project in a coordinated sequence.

Do not attempt to merge all changes blindly at the end.

## Stage 0 — Repository protection and discovery

- Read all audit documents.
- Inspect the repository.
- Record Git state.
- Identify current application version.
- Identify user changes.
- Build the feature preservation register.
- Build the issue tracker.
- Assign agent ownership.
- Agree on shared contracts.

**Exit criterion:** The implementation baseline is understood and the application is protected.

## Stage 1 — Critical safety and security

Prioritize:

- NEW-01 authentication bypass.
- NEW-02 quarantine data loss.
- NEW-03 HID lockout.
- NEW-04 Linux interface detection.
- NEW-05 database restore destruction.
- NEW-10 DNS rebinding and GET mutation.
- NEW-11 Linux mount matching.

**Exit criterion:** No known P0 defect remains unresolved in the implementation scope, and regression tests exist.

## Stage 2 — Core functionality and consistency

Fix:

- NEW-07 quarantine after blocking.
- UASP identity.
- Device-to-volume mapping.
- Process lifecycle.
- Shared state.
- Token handling.
- Async blocking.
- SetupAPI fallback.
- Service monitoring.

**Exit criterion:** Existing USB workflows operate consistently across backend, OS integration, and frontend.

## Stage 3 — Scanner and detection

Fix:

- Large-file coverage.
- Archive limits.
- Macro inspection.
- YARA calibration.
- False positives.
- Error classifications.
- Scanner cancellation.
- File-analysis truncation.
- Resource exhaustion.

**Exit criterion:** Scanner results are trustworthy, bounded, explainable, and correctly classified.

## Stage 4 — Frontend and UX

Fix:

- NEW-06.
- Modal lifecycle.
- Toast layering.
- WebSocket recovery.
- API errors.
- Search races.
- Security indicators.
- Accessibility.
- Mobile layout.
- Backup and quarantine workflows.

**Exit criterion:** All existing pages and interactions work correctly without a redesign.

## Stage 5 — Deployment and operations

Fix:

- Windows installers.
- Launchers.
- Upgrade.
- Rollback.
- Uninstallation.
- Linux custom paths.
- systemd.
- udev.
- Configuration.
- CI.
- Packaging.

**Exit criterion:** Deployment paths are internally consistent and verified to the extent possible.

## Stage 6 — Complete integration and independent review

- Integrate all agent work.
- Resolve conflicts.
- Run all test suites.
- Review every previous finding.
- Review new regressions.
- Review feature preservation.
- Review security.
- Review platform behavior.
- Run final builds.

**Exit criterion:** No known unresolved implementation defect is hidden, ignored, or falsely marked complete.

## Stage 7 — Final product acceptance

Verify:

- Existing app is preserved.
- Existing functionality remains.
- All fixable audit findings are resolved.
- New regressions are absent.
- Tests pass.
- Build succeeds.
- Deployment scripts are consistent.
- Remaining external limitations are documented.

---

# 21. DEFINITION OF DONE

A task is not complete merely because the responsible agent has edited the relevant file.

A finding can be marked resolved only if:

1. Its root cause has been corrected.
2. Its original failure condition has been reproduced in a regression test.
3. The regression test now passes.
4. Related functionality still works.
5. Relevant integration tests pass.
6. No new security or data-integrity issue has been introduced.
7. The frontend and backend contracts remain consistent.
8. The affected platform has been verified to the available level.
9. The implementation has been reviewed by the orchestrator.
10. The evidence is documented.

Use these final statuses:

- `RESOLVED_AND_VERIFIED`
- `RESOLVED_BUT_PLATFORM_UNVERIFIED`
- `RESOLVED_BUT_HARDWARE_UNVERIFIED`
- `PARTIALLY_RESOLVED`
- `STILL_OPEN`
- `BLOCKED_BY_EXTERNAL_CONSTRAINT`
- `ACCEPTED_PRODUCT_LIMITATION`

Do not label an issue `RESOLVED_AND_VERIFIED` if only a mocked unit test exists for an OS-specific behavior.

---

# 22. REQUIRED IMPLEMENTATION DOCUMENTATION

Create a new implementation record, separate from the previous audit.

Suggested directory:

`productization/comprehensive_remediation/`

Create:

### `00_IMPLEMENTATION_MASTER_PLAN.md`

- Starting commit.
- Implementation objectives.
- Agent assignments.
- Shared contracts.
- Execution phases.
- Dependencies.

### `01_ISSUE_TRACEABILITY.md`

For every issue:

- Issue ID.
- Original severity.
- Original audit finding.
- Root cause.
- Files changed.
- Agent responsible.
- Fix implemented.
- Tests added.
- Tests executed.
- Result.
- Final status.

Include all original `ISS-*` findings and all new `NEW-*` findings.

Do not omit issues simply because they are inconvenient.

### `02_FEATURE_PRESERVATION_REGISTER.md`

Document every existing feature and verify that it remains present and functional.

### `03_ARCHITECTURE_AND_CONTRACT_CHANGES.md`

Document any necessary internal architecture or API changes.

Explain why they were required and how backward compatibility was preserved.

### `04_SECURITY_REMEDIATION_REPORT.md`

Document the security changes and their verification.

### `05_DATABASE_AND_DATA_INTEGRITY_REPORT.md`

Document migrations, backup, restore, quarantine, and data-preservation testing.

### `06_PLATFORM_VERIFICATION.md`

Separate Windows and Linux verification.

Clearly distinguish:

- Code inspected.
- Static verification.
- Unit tested.
- Integration tested.
- End-to-end tested.
- Platform tested.
- Hardware tested.
- Deployment tested.

### `07_TEST_RESULTS.md`

Record actual commands, exit codes, failures, skips, coverage, and build results.

### `08_DEPLOYMENT_AND_PACKAGING_REPORT.md`

Document installer changes, upgrade, rollback, uninstallation, and limitations.

### `09_REMAINING_ISSUES.md`

List anything genuinely unresolved.

### `10_FINAL_ACCEPTANCE_REPORT.md`

Provide the final product status, evidence, and release recommendation.

These reports must reflect the actual implementation.

Do not write optimistic completion reports before testing.

---

# 23. FINAL DELIVERY REQUIREMENTS

At the end of the implementation, provide a clear final report.

It must include:

## A. Work completed

- What each agent accomplished.
- Which subsystems were repaired.
- Which issues were resolved.
- Which regressions were prevented.

## B. Original audit issue closure

Provide a complete table of all `ISS-*` and `NEW-*` findings.

Do not omit any issue.

## C. Files changed

Group changed files by:

- Backend.
- Frontend.
- Database.
- Security.
- Windows.
- Linux.
- Deployment.
- Tests.
- Documentation.

Explain the purpose of significant changes.

## D. Feature preservation

Explicitly confirm which existing features were preserved and tested.

List any feature whose behavior or availability changed.

There should be no silently removed functionality.

## E. Test results

Provide:

- Backend test results.
- Frontend test results.
- Security test results.
- Database test results.
- Cross-platform test results.
- Build results.
- CI results.
- Performance measurements.

## F. Remaining limitations

Identify:

- Hardware tests that could not be performed.
- OS behaviors that remain unverified.
- External privileges required.
- Features constrained by operating-system architecture.
- Genuine product limitations.

## G. Deployment readiness

Provide separate conclusions for:

- Windows 10/11.
- Linux distributions actually tested.

Do not claim production readiness if mandatory hardware or deployment verification remains outstanding.

---

# 24. FINAL OPERATING INSTRUCTIONS

This project needs substantial engineering work. Use the available context window, subagents, and tools efficiently.

Do not rush through the repository.

Do not stop at the planning stage.

Do not fix only the first few findings and leave the rest untouched.

Do not produce a long report instead of implementing the fixes.

Do not make superficial edits simply to claim completion.

Do not replace the application with a new implementation.

Do not delete existing features.

Do not remove UI components to avoid fixing them.

Do not sacrifice existing functionality for convenience.

Do not modify the user's real database or delete user data during testing.

Do not hide failures.

Do not claim that physical hardware or operating-system behavior was tested when it was not.

Do not mark a task complete merely because an agent says it is complete.

If a subagent encounters a blocker, investigate it, reassign the task if necessary, and continue.

If a proposed change would alter the existing UI, remove a feature, change an API contract, or require a database migration, have the orchestrator review the impact before proceeding.

If a feature cannot be implemented safely because the operating system does not provide the necessary capability, preserve the feature's interface where practical, report the limitation accurately, and avoid pretending that it works.

If a task is too large for one agent, divide it into smaller independently verifiable subtasks.

If two agents need the same file, coordinate their changes through the orchestrator rather than allowing conflicting edits.

Continue until all feasible implementation work has been completed and all available verification has been performed.

**The objective is to get as much of the entire project fixed, integrated, and working as possible in this single coordinated remediation effort—not to stop after producing another roadmap.**

---

# 25. THE MOST IMPORTANT FINAL REQUIREMENT

USB Analyzer already has an established identity, architecture, interface, and substantial functionality.

I do not want a replacement application.

I do not want a simplified application.

I do not want a visually redesigned application.

I do not want features removed to make the code easier to maintain.

I do not want a project that only looks functional.

I want the existing USB Analyzer to become a genuinely reliable, secure, polished, fully functioning product.

**Preserve what exists. Repair what is broken. Complete what is incomplete. Strengthen what is weak. Verify what is claimed. Protect existing data. Maintain the application's identity and user experience.**

Use multiple specialized subagents, coordinate their work, challenge their assumptions, and integrate everything carefully.

Resolve every issue that can be safely and technically resolved within the project's scope.

If something cannot be fully resolved or verified, explain precisely why rather than concealing it.

**Do not finish by merely telling me what needs to be done. Actually do the engineering work, test it, and deliver the repaired application.**
