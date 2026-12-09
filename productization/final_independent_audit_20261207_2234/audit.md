# 00 — Audit Purpose, Scope, Methodology, and Deliverable Index

**Project:** USB Analyzer (`usb-analyzer`, `v0.2.0`)
**Target Repository:** `d:\NUST\Third Semester\Information Security\Project\USB-Analyzer`
**Branch / Commit Audited:** `remediation/comprehensive` at `c1f5693e84a0734e18b2a69a4a23304928843374` (23 commits above baseline `b86a4d9a71700e62d48c7bc3d48832119340162a`)
**Audit Date:** 2026-12-07T22:34:35+05:00
**Audit Mode:** Independent, read-only, evidence-driven post-implementation audit (zero source/test/config edits made)

---

## 1. Purpose & Mandate

This independent audit establishes the factual engineering, security, functional, architectural, UX, deployment, and QA state of USB Analyzer after the multi-agent remediation work committed on `remediation/comprehensive` (`b86a4d9..c1f5693`) and documented in `productization/comprehensive_remediation/`.

This audit explicitly avoids relying on prior handoff summaries (`HANDOFF_PROMPT.md` claims of `"50-55%"` completion or `"592+ passed"`), self-reported traceability matrices (`REMEDIATION_TRACEABILITY.md` claiming 40/49 fixed), or test presence as proof of correctness. Every claim below is tied to directly inspected source lines, executed static/test gates, offline build verification, or isolated reproducible adversarial probes run during this session.

---

## 2. Audit Methodology

1. **Historical Baseline & Documentation Audit (Checkpoint 1):** Inspected `productization/REMEDIATION_TRACEABILITY.md`, `productization/post_improvement_audit/*`, `productization/comprehensive_remediation/*`, `.github/workflows/ci.yml`, `code/scripts/run_all_checks.{ps1,sh}`, `README.md`, and `docs/*.md` to enumerate all 49 `ISS-*`, 20 unique `NEW-*` identifiers (`16` handoff items + parent/sub-split variants), 13 `A10-*`, and 12 `A11-*` items.
2. **Independent Static, Build, Coverage & E2E Execution (Checkpoint 3):**
   - Executed backend static gates (`ruff`, `mypy` on both Windows & `--platform linux`, `bandit -r usb_analyzer -ll`, `uv lock --check`, `pip-audit`) without mutating repository artifacts.
   - Executed frontend checks (`npx tsc --noEmit`, `npx biome check src`, `npx vitest run`, `npm audit`, offline `vite build` written strictly to an isolated scratch `--outDir` so tracked `code/usb_analyzer/api/static/dist/` remained unmodified).
   - Executed full non-E2E `pytest` sequentially (`-W error::ResourceWarning`), Playwright E2E browser suite (`tests/test_e2e_browser.py` with `USB_ANALYZER_E2E_REQUIRE_BROWSER=1`), branch+statement coverage (`--cov=usb_analyzer --cov-branch`), and cross-platform syntax/encoding checks (`bash -n`, LF check matching CI, PowerShell AST).
3. **Parallel Read-Only Specialist Inspection (Checkpoint 2):** Six isolated read-only subagents audited every module in `code/usb_analyzer/`, `code/frontend/src/`, `deploy/`, `docs/`, `.github/`, `code/scripts/`, and all 49 backend + 8 frontend test suites.
4. **Isolated Adversarial & Red-Team Verification (Checkpoint 4):** Ran bounded, isolated Python probes in unique temporary directories (`tempfile.TemporaryDirectory`) against `HEAD c1f5693` code to confirm or refute P0/P1 findings (`A10-01..12`, Monitor `POST /events` scan persistence, UASP whitelist reconcile, `System Volume Information` excluded-dir verdict, `/summary` & `/capabilities` behavior and timing) without touching user USB devices or quarantine artifacts.
5. **Canonical Reconciliation (Checkpoint 5):** Compiled unified `issue_ledger.json`, `issue_ledger.csv`, and this 20-document report set using strict Section 17 verification statuses (`VERIFIED_PASS`, `VERIFIED_FAIL`, `PARTIAL`, `NOT_TESTED_ENVIRONMENT`, `NOT_TESTED_TOOL_UNAVAILABLE`, `INSUFFICIENT_EVIDENCE`, `ACCEPTED_LIMITATION`, `NOT_APPLICABLE`).

---

## 3. Scope Boundaries, Environment Constraints, and Disclosed Audit Side-Effect

### Hard Environment & Safety Constraints
- **Operating System:** Windows 11 (`10.0.26300-SP0 x64`), Python `3.14.7`, Node `v24.4.1`, `npm 11.18.0`, Git Bash `5.2.37(1)-release`.
- **Linux Runtime Unavailable (`NOT_TESTED_ENVIRONMENT`):** No native Linux host or active WSL kernel was available on this host; Linux `pyudev`, `evdev`, `sysfs`, `systemd`, `udevadm`, and `udisks2` runtime behaviors are verified by source inspection, Windows-host `--platform linux` type checking, Git Bash `bash -n`, and mocked unit tests only.
- **Installer Compilers & Admin Privileges Unavailable (`NOT_TESTED_ENVIRONMENT`):** Inno Setup compiler (`ISCC.exe`) and clean elevated Windows/Linux VMs were unavailable; installers were verified via source inspection and PowerShell AST/bash syntax checks only.
- **Hardware & Live HID Unexercised:** No physical USB storage drives, UASP bridges, or BadUSB HID injectors were attached or disabled. `tests/test_hid_detector.py:390` (`USB_ANALYZER_LIVE_HID_TESTS=1`) was skipped by design to avoid attaching an unapproved sink to the operator's real keyboard. Enforcement tests ran strictly under `USB_ANALYZER_ENFORCEMENT_DRY_RUN=1` / `MockDeviceBlocker`.
- **Local Frontend Dev Dependencies Incomplete (`NOT_TESTED_TOOL_UNAVAILABLE`):** `code/frontend/node_modules` lacks `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom` declared in `code/frontend/package.json`. Per the audit rule forbidding unapproved dependency modifications, `npm ci` was not executed; `tsc --noEmit` failed (`exit 2`, 21 errors on missing test types) and `vitest` could not run offline (`exit 1`).
- **Tools Not Installed:** `semgrep`, `gitleaks`, `trivy`, `rg`, `PSScriptAnalyzer`, and `shellcheck` were not present on the host.

### Transparent Side-Effect Disclosure (`AUD-DOC-002`)
- At `2026-12-07T22:36:59+05:00` (`17:36:59Z`), Step 1 read-only check confirmed `data/usb_analyzer.db` was at `PRAGMA user_version = 3` (`8` tables, last modified `2026-12-05T03:10:17Z`).
- At `17:41:38Z`, read-only audit subagent `dd3efbf1` executed `api_main.create_app()` in an inline Python command without setting `Settings` overrides in order to count FastAPI routes. Because `code/.env` sets `USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db`, `create_app()` opened `data/usb_analyzer.db` at `17:41:57.636Z` and ran `migrate_database()`, upgrading local schema `3 -> 4` (adding empty `event_chain_anchors` table; all existing `67` events, `21` audit entries, `2` whitelist rules, `1` scan, `3` file analyses preserved intact).
- Two subsequent `sqlite3.connect`-guarded full pytest runs (`task-3889` and `task-3895`) verified that `code/tests/` itself has **zero** DB isolation leaks into `data/` or `code/data/`.

---

## 4. Deliverable Package Index

All deliverables live under `productization/final_independent_audit_20261207_2234/`:

| Artifact | Content Summary |
| :--- | :--- |
| [`00_README_AND_AUDIT_SCOPE.md`](00_README_AND_AUDIT_SCOPE.md) | Audit mandate, methodology, constraints, side-effect disclosure, package index |
| [`01_EXECUTIVE_SUMMARY.md`](01_EXECUTIVE_SUMMARY.md) | Release readiness verdict, scorecard, check matrix, completion accounting, 14 executive Q&A |
| [`02_REPOSITORY_STATE_AND_METHOD.md`](02_REPOSITORY_STATE_AND_METHOD.md) | Git state, commit history, tool availability, exact command logs, isolation verification |
| [`03_ARCHITECTURE_AND_FEATURE_MAP.md`](03_ARCHITECTURE_AND_FEATURE_MAP.md) | Complete module/route/table/component inventory, C1-C7 contracts, architectural risks |
| [`04_MASTER_FINDINGS_LEDGER.md`](04_MASTER_FINDINGS_LEDGER.md) | Full 24-field specification for all 22 `AUD-*` findings + canonical summary tables |
| [`05_SECURITY_AND_THREAT_MODEL_REASSESSMENT.md`](05_SECURITY_AND_THREAT_MODEL_REASSESSMENT.md) | Security invariants, `A10-01`..`A10-13` reassessment, threat model gaps |
| [`06_DATABASE_INTEGRITY_AND_RECOVERY.md`](06_DATABASE_INTEGRITY_AND_RECOVERY.md) | SQLite v4 migrations, backup/restore staging, chain anchoring, quarantine lifecycle |
| [`07_USB_DEVICE_AND_ENFORCEMENT_AUDIT.md`](07_USB_DEVICE_AND_ENFORCEMENT_AUDIT.md) | Windows SetupAPI/UASP/NTFS mounts, Linux sysfs/udev/dm, HID/BadUSB, PolicyEngine |
| [`08_SCANNER_AND_DETECTION_AUDIT.md`](08_SCANNER_AND_DETECTION_AUDIT.md) | YARA-X rules, IOCs, archives (`A10-06`), `System Volume Information`, Host AV (`A10-11`) |
| [`09_FRONTEND_AND_UX_AUDIT.md`](09_FRONTEND_AND_UX_AUDIT.md) | React workflows, `A11` modal blocking/labels, contrast, WCAG, vocabulary fidelity |
| [`10_PLATFORM_AND_DEPLOYMENT_AUDIT.md`](10_PLATFORM_AND_DEPLOYMENT_AUDIT.md) | Windows Inno/PS/BAT, Linux systemd/udev, `.env.example`, CI workflow |
| [`11_TEST_QUALITY_AND_COVERAGE.md`](11_TEST_QUALITY_AND_COVERAGE.md) | Pytest, E2E, coverage table (`81%`), Vitest gap, Section 6.5 vacuous tests & 32 `raises` |
| [`12_PERFORMANCE_RELIABILITY_AND_CONCURRENCY.md`](12_PERFORMANCE_RELIABILITY_AND_CONCURRENCY.md) | `/summary` & `/capabilities` latency, async loop blockers, process locks, shutdown |
| [`13_DUMMY_MOCK_PLACEHOLDER_AND_FEATURE_TRUTH.md`](13_DUMMY_MOCK_PLACEHOLDER_AND_FEATURE_TRUTH.md) | Feature-truth matrix (`Feature | Advertised | Implemented | Runtime-connected | Tested | Platform-verified | Status`), dead code |
| [`14_DOCUMENTATION_AND_CLAIM_ACCURACY.md`](14_DOCUMENTATION_AND_CLAIM_ACCURACY.md) | Line-by-line claim audit of `README.md`, `docs/*.md`, reports/PDF, UI copy, remediation reports |
| [`15_REGRESSION_AND_HISTORICAL_GAP_ANALYSIS.md`](15_REGRESSION_AND_HISTORICAL_GAP_ANALYSIS.md) | Full 49 `ISS-*`, 20 `NEW-*`, 13 `A10-*`, 12 `A11-*` reconciliation and closure analysis |
| [`16_PRIORITIZED_REMEDIATION_ROADMAP.md`](16_PRIORITIZED_REMEDIATION_ROADMAP.md) | Dependency-aware Phases A–G execution plan for subsequent implementation agents |
| [`17_RELEASE_READINESS_AND_ACCEPTANCE.md`](17_RELEASE_READINESS_AND_ACCEPTANCE.md) | Go/No-Go gate scorecard, release blockers, hardware/OS exit criteria |
| [`18_EVIDENCE_INDEX.md`](18_EVIDENCE_INDEX.md) | Direct file:line, probe output, and command log index |
| [`19_AGENT_HANDOFFS_AND_TOOL_LOG.md`](19_AGENT_HANDOFFS_AND_TOOL_LOG.md) | Specialist subagent assignments, discrepancies resolved, complete tool & probe log |
| [`issue_ledger.json`](issue_ledger.json) | Machine-readable canonical JSON ledger (22 `AUD-*`, 49 `ISS-*`, 20 `NEW-*`, 13 `A10-*`, 12 `A11-*`) |
| [`issue_ledger.csv`](issue_ledger.csv) | Flat machine-readable CSV export (116 rows) |

# 01 — Executive Summary

## Release Verdict: **NO-GO — NOT PRODUCTION READY**

At `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374`), USB Analyzer (`v0.2.0`) shows substantial engineering progress over pre-remediation `b86a4d9`: browser session authentication (`NEW-01`), commit-before-unlink quarantine restore (`NEW-02`), staged database safety-backup/rollback (`NEW-05`), MS-OVBA macro decompression, sliding-window YARA scanning (`1 MiB` windows up to `1 GiB`), Authenticode PE evidence, SQLite v4 hash-chain retention anchors (`event_chain_anchors`), `WhitelistDialog` 12s reset (`NEW-06`), `ModalDialog` focus retention (`ISS-UI-03`), `ToastStack` popover top-layer, `A10-05` failure-only rate limiting, and `A10-13` Bandit `B608`/`B613` fixes are genuinely implemented and verified.

However, the branch is an explicitly mid-flight handoff state (`HANDOFF_PROMPT.md`), **13 release-blocking defects** remain open across **22 canonical `AUD-*` findings**, **Playwright E2E fails live (`tests/test_e2e_browser.py:465`)**, **local frontend `tsc` and `vitest` fail** due to missing `node_modules` test packages, and critical workflows (including automatic Monitor USB scan persistence & UASP containment/quarantine, DB restore hash-chain verification, TAR DoS bounds, and console HID confirmation) are broken or incomplete. Additionally, Linux kernel runtime, Windows/Linux installers, and real USB/HID hardware enforcement remain unverified in live environments.

---

## 1. Quantitative Findings Summary (`issue_ledger.json`)

| Track | Total | `VERIFIED_PASS` | `PARTIAL` | `VERIFIED_FAIL` | `NOT_TESTED_ENVIRONMENT` | `ACCEPTED_LIMITATION` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Current `AUD-*` Findings** | **22** | 1 *(info audit note)* | 1 | **18** | 2 *(Env-blocked + code bugs)* | 0 |
| **Historical `ISS-*` (49 IDs)** | **49** | **11** | **28** | **3** | **5** | **2** |
| **Historical `NEW-*` (20 unique IDs)** | **20** | **4** | **16** | 0 | 0 | 0 |
| **Security Review `A10-*`** | **13** | **2** (`A10-05`, `A10-13`) | **4** (`A10-01/02/03/10`) | **7** (`A10-04/06/07/08/09/11/12`) | 0 | 0 |
| **Acceptance Review `A11-*`** | **12** | 0 | **1** (`A11-02`) | **11** | 0 | 0 |

**Current `AUD-*` Breakdown by Severity (`22` total):**
- **P0 — Critical (`2`):** `AUD-SEC-001` (Monitor storage scans lost to `A10-02`, breaking Files UI, C5 quarantine, & E2E), `AUD-DB-001` (`QuarantineVault.reconcile()` deletes unvalidated SQLite `quarantine_path` outside vault `A10-12` + `delete_record` unlinks pre-commit).
- **P1 — High (`11`):** `AUD-SEC-002` (forward-slash UNC `A10-01` bypass + UI regex mismatch), `AUD-DB-002` (DB restore skips `verify_chain()` `A10-03` + backfill laundering), `AUD-SCAN-001` (TAR DoS `A10-06` + corrupt trailing header `clean`), `AUD-SCAN-002` (`System Volume Information` `EXCLUDED` -> `SAFE` verdict + entry stat/ADS gaps), `AUD-WIN-001` (UASP `SCSI\DISK` auto-block/`quarantine`/whitelist orphans + NTFS folder mounts + `TerminateProcess`), `AUD-LINUX-001` (Linux kernel untested + `LinuxEvdevBackend` `select()` crash/0.5s polling), `AUD-SEC-003` (missing `confirm_console_hid` `A10-04`), `AUD-HID-001` (`port:`/`&` spoof bypass + Windows HID tracker leak), `AUD-FE-001` (`refreshAll()` blocking modals + dead `device_class` + `/summary` status drop + unreadable Isolate/`VolumePresence`), `AUD-DEPLOY-001` (`<3` schema checks + rollback bugs + `::1` URL + untested installers + CI gaps), `AUD-TEST-001` (live E2E failure + missing `vitest` in `node_modules` + 37 weak/vacuous tests).
- **P2 — Medium (`8`):** `AUD-DOC-001` (PDF/report/UI overclaims + stale docs), `AUD-SEC-004` (`A10-08` WS CSRF + `A10-09` session revocation), `AUD-DB-003` (`A10-07` reserved/ADS backup names + listing mismatch), `AUD-SCAN-003` (`A10-11` `shutil.which` `MpCmdRun.exe`), `AUD-SEC-005` (`A10-10` `USB_ANALYZER_ALLOW_TESTSERVER=1` + `__module__`), `AUD-SEC-006` (`GET /capabilities` disk creation + ACL fallbacks), `AUD-PERF-001` (`/summary`/`/capabilities` latency + event-loop sync I/O + `static/dist` CRLF), `AUD-FE-002` (WCAG `<3:1` contrast + Label-in-Name + mobile `inert` + reduced motion).
- **P4 — Informational (`1`):** `AUD-DOC-002` (disclosed subagent invocation migrating local `data/usb_analyzer.db` v3 -> v4; pytest isolation verified clean).

---

## 2. Live Execution Verification Scorecard

| Check | Outcome | Exact Measured Result |
| :--- | :---: | :--- |
| Backend Lint (`ruff check`) | `VERIFIED_PASS` | Exit `0`, all checks passed |
| Backend Typecheck (`mypy --ignore-missing-imports`) | `VERIFIED_PASS` | Exit `0`, `41` files clean on BOTH Windows target & `--platform linux` |
| Backend Security (`bandit -r usb_analyzer -ll`) | `VERIFIED_PASS` | Exit `0`, `0` Medium/High (`15` Low, `2` suppressed `#nosec B608`), `22,002` LoC (`A10-13` fixed) |
| Lockfile / Python Vulns (`uv lock --check`, `pip-audit`) | `VERIFIED_PASS` | Exit `0` (`77` packages resolved, `0` known CVEs) |
| Non-E2E Backend Suite (`pytest -W error::ResourceWarning`) | `VERIFIED_PASS` | Exit `0`: **`627 passed, 7 skipped`** in `156.23s` |
| Backend Branch Coverage (`--cov=usb_analyzer --cov-branch`) | `PARTIAL` | Exit `0`: **`81%`** (`13,040` stmts, `2,131` miss, `4,354` branch, `804` brpart); `detector.py` `57%`, `service.py` `68%`, `windows.py` `71%` |
| **Playwright E2E (`tests/test_e2e_browser.py`)** | **`VERIFIED_FAIL`** | **Exit `1`: `1 failed in 32.60s`** at line `465` (`Files` tab empty `0 scan(s) · 0 file(s)` after `POST /events`) |
| Frontend Biome (`npx biome check src`) | `VERIFIED_PASS` | Exit `0` across `38` files |
| **Frontend Typecheck (`npx tsc --noEmit`)** | **`VERIFIED_FAIL`** | **Exit `2` (`21` errors)** — `vitest`, `@testing-library/react`, `jsdom` missing from local `node_modules` |
| **Frontend Vitest (`npx vitest run`)** | **`NOT_TESTED_TOOL_UNAVAILABLE`** | **Exit `1`** — cannot load `vitest` offline without `npm ci` |
| Offline Vite Production Build (`--outDir scratch`) | `VERIFIED_PASS` | Exit `0`, `1,626` modules built (`74/74` paths match tracked `static/dist`; LF normalized `index.html`/`.css`/`.js` match byte-for-byte) |
| Deploy Syntax & LF Check (`bash -n`, PS AST, LF check) | `VERIFIED_PASS` | `3` Linux scripts `bash -n` OK, `8` Linux files LF (`0` CRLF), `9` Windows PS files `0` AST errors |

---

## 3. Completion Reconciliation Methodology (Section 6.2)

We **do not reuse** `HANDOFF_PROMPT.md`'s informal `"50-55%"` estimate. Evaluating completion across the **94 distinct tracked engineering requirements** audited here (`49 ISS-* + 20 NEW-* + 13 A10-* + 12 A11-*` with exact observed statuses):

- **Requirement Classification Definition:**
  - *Completed (`VERIFIED_PASS`)*: Behavior matches specification in code AND ran via real execution/unit/integration tests without known regressions or missing verification: **`17 / 94` (`18.1%`)** (`11 ISS`, `4 NEW`, `2 A10`, `0 A11`).
  - *Partially Completed (`PARTIAL`)*: Core remediation landed, but a documented sub-defect, edge bypass, missing integration, or regression remains: **`49 / 94` (`52.1%`)** (`28 ISS`, `16 NEW`, `4 A10`, `1 A11`).
  - *Failed / Unfixed (`VERIFIED_FAIL`)*: Defect remains active or reproduces directly at `HEAD c1f5693`: **`21 / 94` (`22.3%`)** (`3 ISS`, `7 A10`, `11 A11`).
  - *Environment / Hardware Blocked (`NOT_TESTED_ENVIRONMENT`)*: Cannot be proven without physical Linux kernel / Inno / real USB hardware: **`5 / 94` (`5.3%`)** (`ISS-XPLAT-01..04`, `ISS-DEP-01` — note many also overlap partial code defects in `AUD-LINUX-001` / `AUD-DEPLOY-001`).
  - *Accepted Product Limitation (`ACCEPTED_LIMITATION`)*: Intentionally user-space scope boundary accurately reflected when docs are fixed: **`2 / 94` (`2.1%`)** (`ISS-FUT-02`, `ISS-FUT-03`).
- Notice this metric counts requirement items equally and overlaps related IDs across audit waves (`ISS`/`NEW`/`A10`/`A11`), so **it is a work-item closure ledger ratio, not a weighted product-readiness score** — release readiness is strictly binary (**NO-GO**) until all 13 `blocks_release` `AUD-*` findings pass.

---

## 4. Direct Answers to All 14 Final Acceptance Questions (Section 22)

1. **What is the actual current state of USB Analyzer?**
   An actively remediated desktop/localhost security tool (`v0.2.0`) with strong improvements to browser auth, quarantine file atomicity, DB staged restore mechanics, sliding-window YARA/OVBA analysis, and React modal accessibility, **currently broken in automated Monitor-to-DB scan persistence, Playwright E2E, local TypeScript/Vitest checks, and carrying 13 release-blocking defects**.
2. **What genuinely works?**
   `GET /auth/session` read-only enforcement + launch-ticket/CSRF/Host-421/failure-only rate limiting (`NEW-01`, `A10-05`), `QuarantineVault.quarantine_file()` & `restore_file()` commit-before-unlink (`NEW-02`), `DatabaseBackupManager` staged safety-backup/rollback (`NEW-05` staging, triggers/views refusal `A10-03`), pure-Python MS-OVBA macro extraction, `1 MiB` sliding-window YARA-X scanning (`HEURISTIC_SCORE_CAP=79`), `WinVerifyTrust` Authenticode metadata capture, `WhitelistDialog` 12s poll stability (`NEW-06`), `ToastStack` popover & `ModalDialog` focus retention (`ISS-UI-03`), `ruff`/`mypy`/`bandit -ll`, and `627` backend unit/integration tests.
3. **What does not work?**
   Detached Monitor storage scan DB persistence (`POST /events` regression `AUD-SEC-001`), live Playwright `test_e2e_browser.py:465`, local `npx tsc --noEmit` & `npx vitest run` (missing `node_modules` packages), `QuarantineVault.reconcile()` path containment (`A10-12`), DB restore chain verification (`A10-03`), `confirm_console_hid` manual-block gate (`A10-04`), bounded TAR seeking (`A10-06`) & corrupt trailing TAR detection, Windows backup reserved-name/ADS rejection (`A10-07`), UASP `SCSI\DISK` auto-block & post-block quarantine & serial-bound whitelist unblock (`AUD-WIN-001`), NTFS folder USB mounts, and `System Volume Information` excluded-folder threat safety (`AUD-SCAN-002`).
4. **What is only partially implemented?**
   `A10-01` (backslash `\\` blocked, forward-slash `//127.0.0.1/c$` & frontend UNC regex broken), `A10-10` (`PYTEST_CURRENT_TEST` removed, legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` & `__module__` hooks remain), `A10-11` (`clamscan --` added, `shutil.which("MpCmdRun.exe")` precedence broken), `A11` modal/perf improvements (`refreshAll()` still blocks close; `/summary` & `/capabilities` still unpooled/10k-row reads), UASP parent canonicalization (partial API routes only), Linux discovery fixes (source fixed for `pyudev`/`dm-10`, `LinuxEvdevBackend` broken & zero kernel runs), Windows/Linux installers (modernized, but `<3` schema checks & broken rollbacks), accessibility contrast, and `VolumePresence` contract (defined, unused).
5. **What is misleadingly represented as complete?**
   `REMEDIATION_TRACEABILITY.md` (`40/49` claimed Fixed & Verified), `System Volume Information` exclusions (`verdict="SAFE"` / `"Verified Clean"`), DB restore (`integrity="ok"` on broken SHA-256 hash chain), `reports/common.py` (`"Isolated & Blocked"`, `"Contained / Review"`, `"Standard peripheral verified"`), `incident_pdf.py:809` (`"Ports isolated"` alongside mismatched DB count KPIs), frontend `pushToast` (`"Verified Safe"`, `"Threat Intercepted"` on errors), `"Real-Time Threat Decision"`, `CAPABILITY_MATRIX.md` (`"Linux Pre-Driver"`, `21 YARA rules`, `.service` files), `README.md` (`SameSite=Lax`, `SQLite v3`, cross-drive restore), and `detector.py:540` (`"interactive desktop HID helper"`).
6. **What previous defects remain unresolved?**
   Specifically `A10-04`, `A10-06`, `A10-07`, `A10-08`, `A10-09`, `A10-11`, `A10-12`, follow-up `A10-03`, `A10-01` forward-slash gap, all `11`/`12` `A11-*` findings (partial `A11-02`), `ISS-CRIT-04` (`LinuxEvdevBackend`), `ISS-XPLAT-01..04`, `ISS-DEP-01..03`, `ISS-DOC-01`, `ISS-MNT-03` (including all 5 cited Section 6.5 weak tests), and partial remainders of `28 ISS-*` & `16 NEW-*` items.
7. **What new defects have appeared?**
   (a) **`AUD-SEC-001` (`P0` Regression):** `A10-02` broke Monitor -> DB scan persistence (`file_scans`/`file_analyses`), C5 recorded-scan quarantine, and Playwright E2E (`test_e2e_browser.py:465`); (b) **Trailing corrupt TAR `clean` verdict** (`tarfile r|*` treats post-valid garbage header as EOF); (c) **`System Volume Information` `EXCLUDED` -> `"SAFE"` / `"Verified Clean"`** (`StorageScanService._SAFE_AGGREGATES`); (d) **`//127.0.0.1/c$/Windows`** bypass + frontend UNC mismatch; (e) **Stale `< 3` schema guards** (`UsbAnalyzerDeploy.psm1:475`, `install.sh:379`) after v4 bump; (f) **`SummaryDevice` missing `enforcement_status`** collapsing UI badges to `"unverified"`, **`InspectionSection` `"(unreadable)"` sha256 quarantine/Isolate** bug, **`tsc`/`vitest` broken offline** due to missing `node_modules` devDeps, and **`static/dist` CRLF checkout drift**.
8. **What are the most serious risks?**
   (1) Automatic USB storage scans silently fail to record files or support quarantine once a drive port is disabled (`AUD-SEC-001`); (2) crafted `restoring` row in restored DB deletes arbitrary files outside vault (`AUD-DB-001`/`A10-12`); (3) UASP drives bypass automatic `block_threat`, C5 quarantine, and serial-bound whitelist unblocking (`AUD-WIN-001`); (4) attackers hide payloads in `System Volume Information` for a `SAFE` verdict or append garbage/1 TiB TAR headers to evade/pin scanners (`AUD-SCAN-001/002`); (5) unverified DB chains on restore (`A10-03`) & forward-slash admin shares (`A10-01`) & operator console HID lockout (`A10-04`).
9. **What must be fixed first?**
   **Phase A (Immediate P0/CI unblocking):** Fix `AUD-DB-001` (`reconcile()` path validation + `delete_record` lock) and `AUD-SEC-001` (trusted Monitor `StorageScanService` scan persistence + fix `test_e2e_browser.py` + `npm ci` for `node_modules`).
10. **What can be fixed independently?**
    `AUD-SCAN-001` (`_inspect_tar`), `AUD-SCAN-002` (`_SAFE_AGGREGATES`/SVI/stat errors), `AUD-SCAN-003` (`MpCmdRun.exe` PATH order), `AUD-DB-002` (`verify_chain` on restore/backfill lock), `AUD-DB-003` (`_resolve_safe_backup_path`), `AUD-HID-001` (spoof prefix + tracker eviction), `AUD-SEC-005`/`006` (`ALLOW_TESTSERVER`, `GET /capabilities` mkdir), `AUD-FE-002` (contrast/WCAG), and `AUD-DOC-001` (reports/PDF/docs) have minimal cross-dependencies.
11. **What requires Windows, Linux, or physical hardware access?**
    Live SetupAPI/WMI + UASP `SCSI\DISK` + NTFS folder mounts + elevated `pnputil` + `WM_INPUT` (`USB_ANALYZER_LIVE_HID_TESTS=1`) + Inno Setup compile/upgrade/uninstall require Windows Admin + hardware; real `sysfs`/`pyudev`/`evdev`/`uinput`/`udisks2` `0700`/systemd execution requires a real Linux kernel host/VM + hardware/virtual gadget (`vhci-hcd`).
12. **What is still unverified?**
    Playwright E2E full flow (blocked after line `465`), Vitest `101`-test suite (`node_modules` missing `vitest`), real `WindowsRawInputBackend` `WM_INPUT` keystroke bursts, `cfgmgr32.dll` Code 50 / exit 3010 against physical hardware, elevated `pnputil`, Host AV live CLI execution (`analyzer.py:869-903`), entire Linux runtime & `systemd` hardening (`ISS-XPLAT-01..03`), and Inno/Linux installers end-to-end (`ISS-DEP-01`).
13. **What prevents release readiness?**
    The `13` release-blocking `AUD-*` defects (`2 P0`, `11 P1`), active Playwright E2E failure, incomplete local frontend test environment (`tsc`/`vitest` failures), and complete absence of real Linux kernel, Windows installer, and physical hardware validation.
14. **What is the shortest safe path to a genuinely reliable release?**
    Execute Phases A–G in [`16_PRIORITIZED_REMEDIATION_ROADMAP.md`](16_PRIORITIZED_REMEDIATION_ROADMAP.md) (~5–7 engineering days): restore Monitor scan persistence & `reconcile()` safety first; close remaining `A10`/`AUD-SCAN`/`AUD-WIN`/`AUD-FE` bugs; repair E2E + sync `node_modules` + eliminate weak assertions; fix installers (`<4`, rollback, `::1`) & reports/docs; then pass clean-VM Windows (Inno + UASP/HID hardware) and Linux (`systemd`/`pyudev`/`evdev`/`udisks2`) acceptance runs.

# 02 — Repository State, Environment, Tooling, and Verification Method

## 1. Repository & Git Baseline

| Property | Observed Value |
| :--- | :--- |
| Repository Root | `d:\NUST\Third Semester\Information Security\Project\USB-Analyzer` |
| Active Branch | `remediation/comprehensive` |
| Audited Commit (`HEAD`) | `c1f5693e84a0734e18b2a69a4a23304928843374` (`23` commits atop `b86a4d9`) |
| Pre-Remediation Baseline (`HEAD` of prior audit) | `b86a4d9a71700e62d48c7bc3d48832119340162a` |
| Working Tree Status (Start & End) | Clean (`git status --short` = `''`; zero tracked files modified, created audit artifacts only) |
| Declared Package Version (`v0.2.0`) | `0.2.0` (`code/pyproject.toml:3`, `usb_analyzer/__init__.py`, `core/config.py`, `frontend/package.json`) |
| `.env` Present | `code/.env` (keys verified safe/non-secret: `USB_ANALYZER_APP_NAME`, `USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db`, `USB_ANALYZER_API_PREFIX`, `USB_ANALYZER_API_BASE_URL`, `USB_ANALYZER_API_TIMEOUT_SECONDS`, `USB_ANALYZER_LOG_LEVEL`) |

### Remediated Commit Sequence (`b86a4d9..c1f5693`, verified via git log)
- `393cb7c` contracts & master plan (`core/contracts.py`, `HANDOFF` / Wave 0)
- `189b0b6` `EnforcementResult` contract (`C7`)
- `05912e5` / `f2406c5` Wave 1 checkpoint & recovery (`usb_analyzer` YARA globals & fixes)
- `0f79613` Linux `sysfs` / `holders` / `pyudev` (`A4`)
- `2b09e76` Windows identity / enforcement / HID (`A3`, `A5`)
- `bb3673a` Storage scanner / archives / MS-OVBA (`A6`)
- `7f26557` Scan vocabulary & report updates
- `2b18f53` Dashboard & React remediation (`A7`)
- `05583b9` Deployment scripts & templates (`A8`)
- `bf60bce` Documentation updates (`README`, `docs/`)
- `d1e36bf` CI/CD, Playwright E2E, `conftest.py`, `run_all_checks.{ps1,sh}` (`A9`)
- `f72ac15` Process lifecycle & capabilities truth (`A12`)
- `cca3a06`, `c815e37`, `79ff37e` Inventory failure surfacing, UASP parent canonicalization, reports `03`/`05`/`08`
- `0e4c7cb` (`A10-01` + Bandit `B608`/`B613` `A10-13`), `c3f77a3` (`A10-02`), `1cf3b4d` (`A10-05`), `7864240` (`A10-03`)
- `742c779` / `8ebc015` / `c1f5693` `HANDOFF_PROMPT.md` & `review_A10_security.md` / `review_A11_acceptance.md`

---

## 2. Host Environment & Tool Availability

| Tool / Runtime | Status | Version / Location | Notes |
| :--- | :---: | :--- | :--- |
| Host OS | Available | Windows 11 (`10.0.26300-SP0 x64`) | No WSL kernel (`bash.exe` on `PATH` is WSL shim) |
| Python Virtualenv | Available | `3.14.7` at `.\venv\Scripts\python.exe` | `code\.venv` contains runtime pkgs only (no `pytest`/`ruff`) |
| `uv` | Available | Installed globally | `uv lock --check` resolved `77` packages cleanly |
| `pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`, `playwright` | Available | Installed inside root `venv\Scripts\` | Used directly from `code/` |
| Node / npm | Available | `v24.4.1` / `11.18.0` | Local `code\frontend\node_modules` has `vite 6.4.6`, `typescript 5.9.3`, `@biomejs/biome 1.9.4` |
| **Vitest / Testing Library / jsdom** | **Missing locally** | **Absent from `code\frontend\node_modules`** | Declared in `package.json`/`package-lock.json`; `tsc --noEmit` & `vitest` fail offline |
| Playwright Chromium | Available | `chromium_headless_shell-1255` (`chrome-headless-shell.exe`) & `chromium-1255` (`chrome.exe`) in `%LOCALAPPDATA%\ms-playwright` | Passed via `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE` |
| Git Bash | Available | `5.2.37(1)-release` (`C:\Program Files\Git\bin\bash.exe`) | Verified `bash -n` on `deploy/linux/*.sh` |
| `semgrep`, `gitleaks`, `trivy`, `rg`, `ISCC`, `shellcheck`, `PSScriptAnalyzer` | Not Installed | — | Documented as `NOT_TESTED_TOOL_UNAVAILABLE` |

---

## 3. Verification Execution Log (All Checks Executed Directly on `HEAD c1f5693`)

1. **Ruff Static Lint** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m ruff check --no-cache usb_analyzer tests` -> **Exit `0`** (`All checks passed!`).
2. **Mypy Windows Target** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m mypy --ignore-missing-imports --no-incremental usb_analyzer` -> **Exit `0`** (`Success: no issues found in 41 source files`).
3. **Mypy Linux Target** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m mypy --platform linux --ignore-missing-imports --no-incremental usb_analyzer` -> **Exit `0`** (`Success: no issues found in 41 source files`).
4. **Bandit Security Scan (`-ll` Med/High)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m bandit -r usb_analyzer -ll -q` -> **Exit `0`** (`No issues identified`; `22,002` LoC scanned; `2` `#nosec B608` annotations in `quarantine.py:527,629`; verbose `-ll` logged `15` Low findings). Running `-l` (including Low) returned **Exit `1`** with `227` output lines.
5. **Lockfile & Vulnerability Audits**:
   `uv lock --check` (`cwd=code/`) -> **Exit `0`** (`Resolved 77 packages in 68ms`); `pip_audit --desc on` -> **Exit `0`** (`No known vulnerabilities found`, skips local `usb-analyzer`); `npm audit` (`cwd=code\frontend`) -> **Exit `0`** (`found 0 vulnerabilities`).
6. **Non-E2E Backend Pytest (`-W error::ResourceWarning`)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests --ignore=tests/test_e2e_browser.py -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_1` -> **Exit `0`**, **`627 passed, 7 skipped` in `156.23s`** (`159.13s` wall).
   - 7 Skips: `tests\test_hid_detector.py:390` (`[1]` opt-in `USB_ANALYZER_LIVE_HID_TESTS=1`), `tests\test_linux_sysfs_tree.py:98` (`[4]` WinError 1314 symlink privilege), `tests\test_storage_scanner.py:106` & `:150` (`[2]` WinError 1314 symlink privilege).
7. **Backend Branch + Statement Coverage (`pytest-cov`)** (`cwd=code/`):
   `..\venv\Scripts\python.exe -m pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_cov` -> **Exit `0`**, **`627 passed, 7 skipped` in `155.76s`**, total **`81%`** (`13,040` statements, `2,131` missed, `4,354` branches, `804` partial branches).
8. **Playwright E2E Suite** (`cwd=code/`):
   `USB_ANALYZER_E2E_REQUIRE_BROWSER=1`, `USB_ANALYZER_E2E_CHROMIUM_EXECUTABLE=...\chromium_headless_shell-1255\...\chrome-headless-shell.exe`:
   `..\venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests/test_e2e_browser.py -q -rs -p no:cacheprovider --basetemp=<scratch>\pytest_basetemp_e2e` -> **Exit `1`**, **`1 failed in 32.60s`** (`test_e2e_browser_full_workflow` failed `AssertionError` at `tests\test_e2e_browser.py:465`: header `Scans: 1 | Flagged: 1`, `Files` tab `0 scan(s) · 0 file(s)`).
9. **Frontend TypeScript / Biome / Vitest / Vite Build** (`cwd=code\frontend/`):
   - `npx tsc --noEmit` -> **Exit `2` (`21` errors)** (`TS2307` missing `vitest` / `@testing-library/react`, `TS7006` implicit `any` in test files). (Even an isolated scratch tsconfig excluding tests hit `TS2688 Cannot find type definition file for 'vite/client'` outside `code\frontend`.)
   - `npx biome check src` -> **Exit `0`** (`Checked 38 files in 294ms`).
   - `npx vitest run` -> **Exit `1`** (`Cannot find package 'vitest'`; killed `npx` auto-install prompt to preserve offline/clean rule).
   - `.\node_modules\.bin\vite.cmd build --outDir <scratch>\vite_dist_audit --emptyOutDir` -> **Exit `0`** in `5.60s` (`1,626` modules, `74` files). Exact relative path set matches tracked `code/usb_analyzer/api/static/dist/` (`74/74`); `71` font/vendor files match SHA-256 identically, while `index.html`, `index-BL1zJu11.css`, and `index-DIC5Mkki.js` match **byte-for-byte after normalizing Windows git checkout CRLF -> LF** (`AUD-PERF-001`).
10. **Deploy Syntax & LF Checks**:
    - `C:\Program Files\Git\bin\bash.exe -n deploy\linux\*.sh` -> **Exit `0`** (`build_wheelhouse.sh`, `install.sh`, `uninstall.sh`).
    - Python byte check across `git ls-files -- 'deploy/linux/*' '*.sh' '*.rules' '*.service' '*.in'` -> **`8/8` LF OK (`0` CRLF)**.
    - PowerShell AST parser on `deploy\windows\*.{ps1,psm1}` -> **`9/9` files, `0` parse errors**.

---

## 4. Test DB Isolation Verification & Audit Side-Effect Accounting

- Before running `pytest`, `data/usb_analyzer.db` was observed read-only at `PRAGMA user_version = 3` (`mtime 2026-12-05T03:10:17.864819Z`).
- During Step 3, subagent `dd3efbf1` ran `api_main.create_app()` in an inline Python snippet (`17:41:38Z`) without overriding `USB_ANALYZER_DATABASE_PATH`, triggering `EventStore.__init__` -> `migrate_database()` at `17:41:57.636185Z` (`user_version = 4`, adding empty `event_chain_anchors`; preserving `67` events, `21` audit logs, `1` scan, `3` file analyses, `2` whitelist rows, `2` policy_settings rows; `.api_token`, `backups`, `logs`, `quarantine`, `spool` untouched).
- To verify conclusively whether any test inside `code/tests/` can touch `data/` or `code/data/`, two dedicated pytest runs wrapped `sqlite3.connect` to fail loudly on any path inside `data/` or `code/data/`:
  - `task-3889` (`cwd=repo root`, all 634 non-E2E tests): **0 breaches**, `627 passed, 7 skipped` in `146.39s`.
  - `task-3895` (`cwd=code/`, 215 tests in `test_database`, `test_process_lifecycle`, `test_reports*`, `test_scanner_api`, `test_service`, `test_storage_scan_service`, `test_uasp*`, `test_windows*`): **0 breaches**, `215 passed` in `25.95s`.
- Result: `tests/conftest.py` and `tests/test_e2e_browser.py` isolation works cleanly (`AUD-DOC-002` is solely an artifact of the ad-hoc subagent `create_app()` call).

# 03 — Architecture, Contracts, and Feature Dependency Map

## 1. Repository & Subsystem Inventory (`268` Tracked Files)

| Layer / Directory | Tracked Modules / Files | Lines / Count | Purpose |
| :--- | :--- | :---: | :--- |
| **Core Package (`usb_analyzer/core/`)** | `__init__.py`, `api_client.py` (217), `capabilities.py` (1,218), `config.py` (408), `contracts.py` (203), `database.py` (1,383), `events.py` (36), `logging_config.py` (147), `migrations.py` (501), `process_lifecycle.py` (281), `spool.py` (165), `win32_ctypes.py` (27), `windows_notifier.py` (68) | `13` modules | Config/ACLs, shared contracts C1-C7, SQLite v4 WAL event store, offline spool, capability truth, PID/heartbeat lifecycle, desktop notifications |
| **API Layer (`usb_analyzer/api/`)** | `main.py` (2,294), `schemas.py` (189), `security.py` (747), `static/dist/` (74 built SPA assets) | `3` modules + `74` assets | FastAPI REST+WebSocket host, Host/Origin/CSRF/session auth, launch-ticket bootstrap, Swagger UI & static dashboard serving |
| **Device Monitor (`usb_analyzer/device_monitor/`)** | `windows.py` (1,846), `linux.py` (1,407), `fingerprint.py` (504), `monitor.py` (914) | `5` modules | SetupAPI/cfgmgr32/WMI (Windows) & sysfs/pyudev/dm-LUKS (Linux) enumeration, hardware fingerprinting/spoof detection, polling/change loop |
| **HID Detector (`usb_analyzer/hid_detector/`)** | `detector.py` (1,418), `tracker.py` (290) | `3` modules | Windows Raw Input `WM_INPUT` + Linux `evdev` hashed keystroke cadence collector & BadUSB injection detector |
| **Policy & Enforcement (`usb_analyzer/policy/`)** | `enforcement.py` (606), `engine.py` (1,139), `models.py` (154), `store.py` (569) | `5` modules | `enforce`/`balanced`/`audit_only` decision engine, whitelist/session-allows/shared SQLite state, `pnputil`/`cfgmgr32` & Linux `sysfs` `authorized` blockers |
| **Storage Scanner (`usb_analyzer/storage_scanner/`)** | `analyzer.py` (1,483), `quarantine.py` (1,369), `scanner.py` (964), `service.py` (614), `signatures.py` (1,412), `rules/{usb_malware.yar (387), malware_hashes.txt (13)}` | `6` modules + `2` rule files | Read-only volume traversal, `1 MiB` sliding-window YARA-X (`23` reported / `24` total rules, `7` IOCs), ZIP/TAR/GZIP/BZ2/XZ/MS-OVBA/ADS/Authenticode/Host AV, reversible SHA-256 quarantine |
| **Reports (`usb_analyzer/reports/`)** | `common.py` (559), `incident_pdf.py` (1,134) | `3` modules | Telemetry summary, CSV formula-neutralized export, pure-Python PDF 1.4 Horchata/Loden/Pachino report generator |
| **Service CLI (`usb_analyzer/service.py`)** | `service.py` (855) | `1` module | CLI (`start`, `stop`, `open`, `open_dashboard`, `dashboard`, `status`, `launch-url`), atomic token creation, lock & process teardown |
| **Frontend SPA (`code/frontend/src/`)** | `App.tsx` (1,454), `api/client.ts` (623), `types/api.ts` (562), `hooks/useTelemetryWebSocket.ts` (217), `utils/{format (339), status (621)}`, `styles/console.css` (3,518), `11` layout/view components + `9` modal dialogs + `8` test files | `39` src files | React 19 + TypeScript + Chart.js + Lucide operator console |
| **Deploy & Scripts** | `deploy/common/{deploy_helpers.py, launcher_check.py}`, `deploy/windows/*` (10 files), `deploy/linux/*` (7 files), `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`, `code/scripts/run_all_checks.{ps1,sh}`, `.github/workflows/ci.yml` | `24` files | Windows Inno Setup + Scheduled Tasks + PowerShell helpers, Linux `.service.in` systemd + udev + bash installer/uninstaller |
| **Tests & Docs** | `code/tests/` (`49` `test_*.py` modules + `conftest.py` + `fixtures/`), `README.md`, `docs/*.md` (`5` files), `code/.env.example` | `58` files | Backend pytest (`634` tests w/ E2E), frontend Vitest (`8` suites), user/architecture/threat/deploy docs |

---

## 2. API Surface & Database Schema Inventory

- **FastAPI Routes (`42` total routes; `38` explicit `@fastapi_app.*` decorators + FastAPI `/docs`, `/redoc`, `/openapi.json` + `/docs/oauth2-redirect` + `/assets` mount):**
  - `24 GET` total (`16 AuthDep`: `/capabilities`, `/summary`, `/events`, `/events/integrity`, `/devices/connected`, `/scanner/rules`, `/storage/results`, `/quarantine`, `/audit`, `/database/backups`, `/policy/whitelist`, `/policy/status`, `/reports/incident/pdf`, `/reports/events.csv`, `/reports/events.json`, `/analytics/activity`; `4` open SPA/probe: `/`, `/favicon.ico`, `/api/v1/health`, `/api/v1/auth/session`; plus `4` OpenAPI/Swagger routes).
  - `14 POST` total (`2` auth: `/auth/launch-ticket` requiring API token, `/auth/session` requiring ticket/token/cookie+Origin; `12 AuthDep`: `/events`, `/devices/block`, `/devices/allow`, `/devices/scan`, `/storage/scan`, `/quarantine`, `/quarantine/{record_id}/restore`, `/database/backup`, `/database/restore`, `/system/retention/purge`, `/policy/whitelist`, `/policy/mode`).
  - `3 DELETE` (`AuthDep`): `/events`, `/quarantine/{record_id}`, `/policy/whitelist/{entry_id}`.
  - `1 WEBSOCKET`: `/api/v1/ws/telemetry` (origin/Host guarded `1008`, session cookie or first-frame token `4401`).
- **Database Schema (`SCHEMA_VERSION = 4` in `code/usb_analyzer/core/migrations.py`, `9` tables):**
  - `events`, `whitelist`, `session_allows`, `policy_settings`, `quarantine_records` (+v4 state machine columns), `file_scans`, `file_analyses`, `audit_log`, `event_chain_anchors` (new in v4), plus composite indexes (`idx_events_device_time`, `idx_events_sev_type_time`, `idx_quarantine_status_created`, `idx_anchors_event`).

---

## 3. Feature-to-Stack Dependency Matrix

| Feature | Frontend Entry | API Route | Service / Core | DB Tables | OS Integration | Tests & Docs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Session Auth & Launch** | `client.ts` (`takeLaunchTicketFromLocation`) | `POST /auth/launch-ticket`, `POST`/`GET /auth/session` | `api/security.py`, `service.py` | — (in-memory tickets, `.api_token`) | `win32security` / `icacls` / `0600` | `test_api_security.py`, `test_api.py`, `client.test.ts` (docs drift `SameSite=Lax`) |
| **USB Device Discovery** | `OverviewSection`, `InspectionSection` (`Devices`) | `GET /devices/connected`, `POST /devices/scan`, `GET /summary` | `monitor.py`, `windows.py`, `linux.py`, `fingerprint.py` | `events`, `policy_settings` (heartbeat) | Windows SetupAPI/cfgmgr32/WMI; Linux sysfs/`pyudev`/mounts | `test_windows_*`, `test_linux_*`, `test_fingerprint.py`, `test_device_monitor.py` |
| **HID / BadUSB Defense** | `ThreatAlertDecisionDialog`, `CommandSidebar` | `POST /devices/block`, `POST /devices/allow`, `GET /capabilities` | `hid_detector/{detector,tracker}.py`, `policy/engine.py` | `events`, `policy_settings` (`console_hid_*`) | Windows `WM_INPUT` (`user32.dll`); Linux `evdev` (`/dev/input/event*`) | `test_hid_detector.py` (57% cov), `test_hid_lockout_regressions.py` |
| **Policy & Containment** | `WhitelistDialog`, `WhitelistPolicyCard`, `DeviceInspectionDialog` | `GET/POST/DELETE /policy/*`, `POST /devices/{block,allow}` | `policy/{engine,store,enforcement,models}.py` | `whitelist`, `session_allows`, `policy_settings`, `audit_log` | Windows `pnputil` + `cfgmgr32`; Linux `/sys/bus/usb/devices/*/authorized` | `test_policy.py`, `test_windows_enforcement_results.py`, `test_uasp_device_identity_api.py` |
| **Storage Scan & YARA/AV** | `InspectionSection` (`Files`), `FileForensicDialog` | `POST /storage/scan`, `GET /storage/results`, `GET /scanner/rules` | `storage_scanner/{service,scanner,signatures,analyzer}.py` | `events`, `file_scans`, `file_analyses` | Win32 ADS, `WinVerifyTrust`, Defender/ClamAV CLI | `test_scanner_*`, `test_signatures.py`, `test_storage_*` (**Monitor broken `AUD-SEC-001`**) |
| **Quarantine Vault** | `InspectionSection` (`Quarantine Vault`), `QuarantineConfirmDialog` | `GET/POST /quarantine`, `POST /restore`, `DELETE /{id}` | `storage_scanner/quarantine.py` | `quarantine_records`, `file_scans`, `file_analyses`, `audit_log` | Windows reparse checks / ACLs; POSIX `0600` | `test_quarantine.py`, `test_data_integrity_quarantine.py`, `test_restore_target_hardening.py` |
| **DB Integrity & Recovery** | `SettingsDialog`, `BackupResultDialog`, `ConfirmActionDialog` | `GET /events/integrity`, `GET/POST /database/*`, `POST /system/retention/purge` | `core/database.py`, `core/migrations.py` | All `9` tables | SQLite WAL online backup + `os.replace` | `test_database.py`, `test_data_integrity_{api,migrations,restore}.py`, `test_restore_rejects_foreign_schema_objects.py` |
| **Telemetry & Reporting** | `InspectionSection`, `ActivityTimelineCard`, `ToastStack` | `GET /events`, `DELETE /events`, `GET /analytics/activity`, `GET /reports/*`, `WS /ws/telemetry` | `reports/{common,incident_pdf}.py`, `core/api_client.py`, `core/spool.py` | `events`, `audit_log`, `file_*`, `event_spool.db` | Offline spool DB, Windows Toast (opt-out env) | `test_reports.py`, `test_report_and_contract_integrity.py`, `test_e2e_browser.py` (**E2E FAIL**) |

---

## 4. Shared Architectural Contracts (`core/contracts.py`) Audit

| Contract (`contracts.py`) | Expected Role | Verification Finding |
| :--- | :--- | :--- |
| **`EnforcementStatus`** (`10` values) & **`EnforcementResult`** (`L20-64, 70-96`) | Distinguish requested, attempted, reboot, unverified, elevation-required, unavailable, and OS-confirmed blocks; prevent false `"blocked": true` | Backend blockers & `PolicyEngine` use `EnforcementResult` cleanly; **GAP:** `GET /api/v1/summary` (`api/main.py:864-878`) omits `enforcement_status` on `SummaryDevice`, causing `status.ts:175-186` to collapse `"Isolated"`, `block_requires_reboot`, `block_pending`, and `unavailable` into `"unverified"`. Also `reports/common.py:190` and `incident_pdf.py:809` still bypass `_BLOCK_ACTION_BY_STATUS`. |
| **`ScanClassification`** (`8` values, `L109-163`) | Enforce `normalize_scan_classification()` mapping unknowns to `error` (never `clean`) and aggregate via `worst_scan_classification()` | Core scanner & API results honor C4; **GAP 1:** `StorageScanService` (`service.py:44`) puts `EXCLUDED` into `_SAFE_AGGREGATES` (`verdict="SAFE"` on `System Volume Information`); **GAP 2:** Trailing corrupt TAR -> `clean` (`AUD-SCAN-001`); **GAP 3:** `InspectionSection.tsx:962-972` collapses `"untrusted"` into `"SUSPICIOUS"`. |
| **`QuarantineState`** (`6` values, `L166-181`) | State transitions `pending -> quarantined -> restoring -> restored/deleted/failed` | `quarantine_file()` & `restore_file()` (`NEW-02`) follow C1 safely; **GAP:** `delete_record()` unlinks before commit without a lock, and `_reconcile_restoring()` trusts unvalidated SQLite paths (`A10-12`). |
| **`VolumePresence`** (`4` values, `L184-190`) | Represent `mounted` / `previously_mounted` / `disconnected` / `blocked` volume states | **`VERIFIED_FAIL` (Dead Contract):** Exported in `contracts.py:200` and mirrored in `frontend/src/types/api.ts:73`, **never imported, populated, or read anywhere in backend or frontend**. |

---

## 5. Primary Structural Weaknesses & Architectural Coupling

1. **Broken Split-Process Storage Scan Persistence (`AUD-SEC-001`):** Fixing `A10-02` (`c3f77a3`) severed the only path (`POST /api/v1/events` -> `_persist_scan_if_completed`) by which the Monitor daemon persisted `StorageScanService` findings into SQLite `file_scans`/`file_analyses`, leaving `StorageScanService` writing `scan.completed` into an unpersisted event sink.
2. **Process-Local State Split Across API & Monitor:** While `PolicyEngine` successfully shared mode/blocked/console-HID state via SQLite `policy_settings`, `StorageScanService` (`_volume_manifests`, `_last_scan_times`) and `BadUsbDetector` (`_recent_hid_devices`, `_trackers_by_device`) remain process-local in-memory structures, causing scan diffing and tracker state divergence between API and Monitor.
3. **Weak Cross-Process Write Locking on DB Restore:** `api/main.py:1761` holds `EventStore._lock` in-process during `restore_backup_detailed()`, providing no file/OS lock against concurrent `WhitelistStore`, `QuarantineVault`, or detached Monitor writes between checkpoint and `os.replace()`.
4. **Short-Circuit Parent Canonicalization (`AUD-WIN-001`):** Returning early on `USBSTOR\` / `&MI_xx` in `_ensure_enforceable_device_id()` (`api/main.py:415`), ignoring canonicalization in `StorageScanService` (`SCSI\DISK`) and `POST /policy/whitelist`, and storing `serial_number=None` in `_blocked` create brittle asymmetric behavior between physical parent `USB\...` and storage child `SCSI\DISK...` / `USBSTOR\...`.
5. **Unpooled Connection Explosion & Async Blocking (`AUD-PERF-001`):** `sqlite_connection()` opens/configures/commits/closes a fresh SQLite connection on every policy/heartbeat/summary query, compounding hot-route overhead and leaving synchronous disk/SQLite calls inside `async def` handlers (`_content_security_policy`, WS auth, `/quarantine`, backups, `lifespan`).

# 04 — Master Findings Ledger & Historical Reconciliation

Canonical register generated from [`issue_ledger.json`](issue_ledger.json) ([`issue_ledger.csv`](issue_ledger.csv)).
All **22 `AUD-*` findings** carry the full 24-field Section 17 schema, paired with complete reconciliation of all **49 `ISS-*`**, **20 `NEW-*`**, **13 `A10-*`**, and **12 `A11-*`** identifiers.

---

## 1. Current Audit Findings Summary (`22` Total)

| Issue ID | Severity | Confidence | Status | Blocks Release | Affected Component | Previous ID |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| [`AUD-SEC-001`](#aud-sec-001) | P0 - Critical | Confirmed | `VERIFIED_FAIL` | YES | API Events Ingestion / Monitor Storage Scan Service / Quarantine Authorization | `A10-02, NEW-07` |
| [`AUD-DB-001`](#aud-db-001) | P0 - Critical | Confirmed | `VERIFIED_FAIL` | YES | Quarantine Vault Lifecycle & DB Restore Reconciliation | `A10-12, ISS-FUNC-01, NEW-02` |
| [`AUD-SEC-002`](#aud-sec-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Quarantine Restore Target Validation (Backend + Frontend) | `A10-01` |
| [`AUD-DB-002`](#aud-db-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Database Backup/Restore, Schema Migrations, Retention Purge & Integrity API | `A10-03, ISS-FUNC-05, NEW-05` |
| [`AUD-SCAN-001`](#aud-scan-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Storage Scanner Container Inspection (TAR/TAR.GZ/TAR.BZ2/TAR.XZ) | `A10-06, ISS-DET-01, NEW-12` |
| [`AUD-SCAN-002`](#aud-scan-002) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Storage Scanner Traversal, ScanResult Classification & StorageScanService Verdict Mapping | `NEW-12, ISS-DET-01, ISS-ARCH-01` |
| [`AUD-WIN-001`](#aud-win-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Windows Device Discovery, UASP Identity, Storage Scan/Quarantine, Whitelist Reconcile & Process Shutdown | `NEW-07, NEW-11, NEW-13a, ISS-FUNC-02, ISS-REL-04` |
| [`AUD-LINUX-001`](#aud-linux-001) | P1 - High | Confirmed | `NOT_TESTED_ENVIRONMENT` | YES | Linux Device Discovery, Evdev HID Backend, Systemd/Udev Enforcement | `ISS-XPLAT-01, ISS-CRIT-04, NEW-04, NEW-11` |
| [`AUD-SEC-003`](#aud-sec-003) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | API Manual Block Endpoint & PolicyEngine | `A10-04, ISS-CRIT-01` |
| [`AUD-HID-001`](#aud-hid-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Device Fingerprinting & HID BadUSB Detector | `ISS-SEC-03, ISS-CRIT-03, ISS-FUT-02, NEW-03` |
| [`AUD-FE-001`](#aud-fe-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | React Dashboard Workflows, TypeScript State & Backend /summary Contract | `A11-01, ISS-FUNC-04, ISS-UI-05, NEW-07, NEW-13` |
| [`AUD-DEPLOY-001`](#aud-deploy-001) | P1 - High | Confirmed | `NOT_TESTED_ENVIRONMENT` | YES | Windows/Linux Installers, Scheduled Tasks, Batch Launchers, Config & GitHub Actions CI | `NEW-08, NEW-08a, NEW-08b, NEW-08c, ISS-DEP-01, ISS-DEP-02, ISS-DEP-03, ISS-XPLAT-02, ISS-XPLAT-03` |
| [`AUD-TEST-001`](#aud-test-001) | P1 - High | Confirmed | `VERIFIED_FAIL` | YES | Automated Test Suite, Local Dev Tooling & QA Coverage | `A11-01, ISS-MNT-03` |
| [`AUD-DOC-001`](#aud-doc-001) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Incident PDF, CSV/Report Helpers, Frontend Copy & Project Documentation | `A11-03..A11-12, ISS-DOC-01, NEW-13c` |
| [`AUD-SEC-004`](#aud-sec-004) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | WebSocket & Session Management | `A10-08, A10-09, ISS-SEC-04` |
| [`AUD-DB-003`](#aud-db-003) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Database Backup Filename Validation & Listing | `A10-07` |
| [`AUD-SCAN-003`](#aud-scan-003) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Storage Scanner Opt-In Host AV Probe | `A10-11, ISS-FUT-01` |
| [`AUD-SEC-005`](#aud-sec-005) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | API Host Middleware, Enforcement Status Probe & Mounted Volume Helper | `A10-10` |
| [`AUD-SEC-006`](#aud-sec-006) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Capabilities Probe, Token ACLs & Notification Settings | `ISS-SEC-02, NEW-13b` |
| [`AUD-PERF-001`](#aud-perf-001) | P2 - Medium | Confirmed | `PARTIAL` | No | API Performance, Asyncio Event Loop Hygiene, Git Packaging | `A11-02, ISS-ARCH-02` |
| [`AUD-FE-002`](#aud-fe-002) | P2 - Medium | Confirmed | `VERIFIED_FAIL` | No | Frontend CSS Contrast Tokens & Accessibility / UX Edge Cases | `ISS-OPT-01, ISS-UI-02, ISS-UI-05, NEW-13c` |
| [`AUD-DOC-002`](#aud-doc-002) | P4 - Informational | Confirmed | `VERIFIED_PASS` | No | Local Host State / Audit Process Observation | `N/A` |

---

## 2. Full Finding Specifications (Section 17 Required Schema)

### `AUD-SEC-001` — Monitor-triggered storage scans no longer persist to file_scans/file_analyses (A10-02 regression)

- **1. Issue ID:** `AUD-SEC-001`
- **2. Title:** Monitor-triggered storage scans no longer persist to file_scans/file_analyses (A10-02 regression)
- **3. Severity:** P0 - Critical
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Events Ingestion / Monitor Storage Scan Service / Quarantine Authorization
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/storage_scanner/service.py; code/tests/test_e2e_browser.py`
- **8. Relevant Symbol(s):** `create_event, _persist_scan_if_completed, _ApiScanEventSink.add, StorageScanService._scan, ApiEventClient.add`
- **9. Line Range(s):** `api/main.py:277-289,971-983; windows.py:1806-1827; linux.py:1367-1388; storage_scanner/service.py:516-559; test_e2e_browser.py:381-465`
- **10. Description:** Removing _persist_scan_if_completed() from POST /api/v1/events (commit c3f77a3) stopped forged scan persistence from external callers, but left detached Monitor processes with no scan-persistence path. MonitorStorageScan uses ApiEventClient -> POST /api/v1/events and never writes EventStore.save_scan_results() directly.
- **11. Expected Behaviour:** Trusted local Monitor-initiated storage scans persist to file_scans and file_analyses (populating /api/v1/storage/results and C5 recorded-scan quarantine authorization), while untrusted public event submissions cannot forge scan rows.
- **12. Actual Behaviour:** POST /api/v1/events returns 201 and increments /summary storage_scans, while file_scans/file_analyses stay empty (0 scans/0 files on /storage/results), C5 recorded-scan POST /quarantine returns 403, and Playwright test_e2e_browser.py:465 fails live.
- **13. Root Cause:** _persist_scan_if_completed() is now wired only to _ApiScanEventSink.add inside POST /api/v1/storage/scan; StorageScanService has no direct EventStore or internal trusted scan-persistence channel when running in the monitor daemon.
- **14. Security / Reliability / User Impact:** Automatic USB storage scan results disappear from the Files inspection tab, recorded-scan quarantine fails HTTP 403 after a port is auto-blocked on Windows/Linux monitors, and the CI E2E suite fails.
- **15. Reproduction Steps / Evidence:** Isolated adversarial probe_1_a10_02_monitor_scan: POST /api/v1/events (scan.completed with file_analyses) -> 201; /summary.storage_scans=1; /storage/results returned 0 scans/0 files; POST /quarantine -> 403 Forbidden. Live E2E pytest tests/test_e2e_browser.py -> FAILED at line 465.
- **16. Relevant Tests:** `code/tests/test_forged_scan_event.py; code/tests/test_e2e_browser.py`
- **17. Regression Test Exists:** Yes (test_forged_scan_event.py verifies rejection; test_e2e_browser.py fails on the broken workflow; no test covers Monitor StorageScanService -> DB persistence)
- **18. Previous Issue ID(s):** `A10-02, NEW-07`
- **19. New or Previously Known:** New Regression (introduced in c3f77a3)
- **20. Dependencies / Blockers:** Must preserve A10-02 forged-event fix when adding trusted monitor persistence.
- **21. Recommended Correction:** Have Monitor's StorageScanService persist verified scans directly to EventStore.save_scan_results() (under shared DB locking) or authenticate a dedicated internal/local worker scan-result endpoint restricted from arbitrary event replay; update test_e2e_browser.py to trigger/seed via trusted scan path.
- **22. Acceptance Criteria:** 1. Automatic Monitor scans populate file_scans and file_analyses and support C5 recorded-scan quarantine. 2. Public POST /api/v1/events still cannot forge file_scans/file_analyses. 3. test_e2e_browser.py passes with USB_ANALYZER_E2E_REQUIRE_BROWSER=1.
- **23. Suggested Verification:** Run test_forged_scan_event.py, add integration test simulating detached Monitor StorageScanService scan + post-block C5 quarantine, and re-run test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-8 hours) · Blocks Release: **YES**

### `AUD-DB-001` — QuarantineVault.reconcile() deletes unvalidated sqlite quarantine_path outside vault (A10-12) & delete_record unlinks before commit

- **1. Issue ID:** `AUD-DB-001`
- **2. Title:** QuarantineVault.reconcile() deletes unvalidated sqlite quarantine_path outside vault (A10-12) & delete_record unlinks before commit
- **3. Severity:** P0 - Critical
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Quarantine Vault Lifecycle & DB Restore Reconciliation
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `QuarantineVault._reconcile_restoring, QuarantineVault._reconcile_pending, QuarantineVault.delete_record, restore_database_backup`
- **9. Line Range(s):** `quarantine.py:1108-1154,1229-1311; api/main.py:1766`
- **10. Description:** _reconcile_restoring() and _reconcile_pending() trust quarantine_path and restore_target directly from SQLite without verifying vault containment, _validate_restore_dir, _is_non_local_windows_path, protected dirs, or intermediate reparse points. Triggered automatically after POST /database/restore via reconcile(). Separately, delete_record() unlinks .quar before DB commit without a concurrency lock against restore_file().
- **11. Expected Behaviour:** Reconciliation validates that vault files resolve strictly inside quarantine_dir (no reparse points) and restore targets pass full restore validation before touching any filesystem path; delete_record() serializes against restore_file() and commits or marks deleting cleanly.
- **12. Actual Behaviour:** A SQLite row with status='restoring' pointing quarantine_path at an arbitrary host file caused vault.reconcile() to permanently delete the external file outside quarantine_dir.
- **13. Root Cause:** Path hardening checks added to isolate_file(), restore_file(), and delete_record() were never applied to _reconcile_restoring() and _reconcile_pending().
- **14. Security / Reliability / User Impact:** Restoring a crafted/tampered database backup (or tampered local DB) enables arbitrary file deletion or target probing outside the quarantine vault.
- **15. Reproduction Steps / Evidence:** Isolated probe_4_a10_03_and_a10_12: inserted status='restoring' row with quarantine_path pointing to outside_secret/important_host_file.txt; vault2.reconcile() reported 'resolved' and deleted outside_file (a10_12_outside_file_still_exists_after_reconcile: false).
- **16. Relevant Tests:** `code/tests/test_data_integrity_quarantine.py`
- **17. Regression Test Exists:** No (reconcile tests only use valid in-vault paths)
- **18. Previous Issue ID(s):** `A10-12, ISS-FUNC-01, NEW-02`
- **19. New or Previously Known:** Previously Known (A10-12 explicitly unfixed in HANDOFF_PROMPT)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** In _reconcile_pending/_reconcile_restoring, require quarantine_path to be strictly within resolved quarantine_dir (no symlinks/reparse points), require restore_target to pass _validate_restore_dir (and reject unknown/protected paths into FAILED state), and add per-vault locking or transitional DELETING state in delete_record().
- **22. Acceptance Criteria:** Out-of-vault quarantine_path or unsafe restore_target in pending/restoring records transitions cleanly to failed without touching external files; concurrent delete/restore cannot unlink an actively restoring artifact.
- **23. Suggested Verification:** Add regression tests in test_data_integrity_quarantine.py asserting external files survive reconcile() on tampered restoring/pending rows and concurrent delete/restore isolation.
- **24. Estimated Effort / Blocks Release:** Medium (3-5 hours) · Blocks Release: **YES**

### `AUD-SEC-002` — Forward-slash UNC & loopback admin-share paths bypass restore target validation (A10-01 gap & frontend mismatch)

- **1. Issue ID:** `AUD-SEC-002`
- **2. Title:** Forward-slash UNC & loopback admin-share paths bypass restore target validation (A10-01 gap & frontend mismatch)
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Quarantine Restore Target Validation (Backend + Frontend)
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/quarantine.py; code/frontend/src/components/dialogs/QuarantineConfirmDialog.tsx; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts`
- **8. Relevant Symbol(s):** `_is_non_local_windows_path, QuarantineVault._validate_restore_dir, QuarantineVault._is_protected, validateRestoreTargetDir`
- **9. Line Range(s):** `quarantine.py:150-164,875-902; QuarantineConfirmDialog.tsx:37-49; quarantine-and-backup.test.ts:9`
- **10. Description:** _is_non_local_windows_path() only checks text.startswith('\\\\'), missing forward-slash UNC, loopback admin shares, and namespace spellings (//127.0.0.1/c$/Windows, //localhost/admin$/System32, //?/UNC/127.0.0.1/c$/Windows). Simultaneously, frontend QuarantineConfirmDialog accepts backslash UNC paths (^\\\\[^\\]+\\[^\\]+) conflicting with backend local-drive-only policy.
- **11. Expected Behaviour:** Backend normalizes slashes before checking Windows non-local/UNC/device prefixes and resolves SMB/loopback targets cleanly; frontend validates against the same local-drive-only contract.
- **12. Actual Behaviour:** _is_non_local_windows_path('//127.0.0.1/c$/Windows') returns False and _is_protected() returns False against C:\Windows; frontend client-side validation admits \\server\share and receives raw HTTP 400 from backend.
- **13. Root Cause:** Prefix check operates on raw backslash string without slash normalization; frontend validation regex was not updated when A10-01 changed backend policy to local-drive-only.
- **14. Security / Reliability / User Impact:** API callers using forward-slash loopback admin shares (//127.0.0.1/c$/Windows) can bypass protected-directory blocks and write quarantined malware over network shares/admin shares; UI operators receive raw 400 errors after passing client validation.
- **15. Reproduction Steps / Evidence:** Isolated probe_2 & probe_final: _is_non_local_windows_path('//127.0.0.1/c$/Windows') == False; _is_protected(Path('//127.0.0.1/c$/Windows'), [C:\Windows]) == False. QuarantineConfirmDialog.tsx:40 explicitly matches ^\\\\[^\\]+\\[^\\]+.
- **16. Relevant Tests:** `code/tests/test_restore_target_hardening.py; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts`
- **17. Regression Test Exists:** Partial (backslash paths tested in test_restore_target_hardening.py; forward-slash bypass untested; frontend test locks in wrong UNC permission)
- **18. Previous Issue ID(s):** `A10-01`
- **19. New or Previously Known:** Previously Known (incomplete fix in 0e4c7cb + missed frontend sync)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Reject any target_dir whose leading two characters (after '/' -> '\\' normalization) are '\\', plus any resolved Path.drive starting with '\\'; update QuarantineConfirmDialog.tsx and its test to require local drive paths on Windows and document why UNC paths are disallowed.
- **22. Acceptance Criteria:** All forward/backslash UNC, //?/, //./, //127.0.0.1/c$, //localhost/admin$ inputs raise RestoreTargetError(400, code='target_dir_not_local'); QuarantineConfirmDialog rejects them cleanly before POST.
- **23. Suggested Verification:** Expand test_restore_target_hardening.py with forward-slash UNC/admin-share/UNC-extended vectors and update Vitest quarantine-and-backup.test.ts.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **YES**

### `AUD-DB-002` — Database restore does not verify/surface event hash chain (A10-03), backfills nulled hashes, and lacks audit_log integrity/foreign keys

- **1. Issue ID:** `AUD-DB-002`
- **2. Title:** Database restore does not verify/surface event hash chain (A10-03), backfills nulled hashes, and lacks audit_log integrity/foreign keys
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Database Backup/Restore, Schema Migrations, Retention Purge & Integrity API
- **7. Exact File Path(s):** `code/usb_analyzer/core/database.py; code/usb_analyzer/core/migrations.py; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py`
- **8. Relevant Symbol(s):** `DatabaseBackupManager.restore_backup_detailed, inspect_candidate, _backfill_event_hashes, unexpected_schema_objects, EventStore.purge_older_than, EventsIntegrityResponse`
- **9. Line Range(s):** `database.py:317-396,641-721,1049-1106,1167-1246,1288-1295; migrations.py:162-225; api/main.py:1738-1816; schemas.py:126-131,180-189`
- **10. Description:** 1) restore_backup_detailed() never runs EventStore.verify_chain() on the candidate/staged DB and DatabaseRestoreResponse omits chain_valid (reporting integrity='ok' purely from PRAGMA integrity_check). 2) _backfill_event_hashes() recomputes/overwrites prev_hash/record_hash when any row has record_hash IS NULL during v0->v3 migration, laundering tampered records. 3) purge_older_than() anchors surviving rows without checking if the deleted predecessor was already broken, and EventsIntegrityResponse strips anchored_gaps/errors/first_broken_id. 4) unexpected_schema_objects() only rejects TRIGGER/VIEW (ignoring foreign tables), and audit_log lacks a hash chain / schema lacks FOREIGN KEY constraints.
- **11. Expected Behaviour:** Restore runs verify_chain() on the staged DB and surfaces chain_valid (or refuses/flags tampered chains per explicit policy); migration fails or records tamper if record_hash is partially nulled; purge refuses/flags pre-broken chains.
- **12. Actual Behaviour:** POST /api/v1/database/restore on a tampered SHA-256 chain DB returned HTTP 200 {'status':'ok', 'integrity':'ok'} while subsequent GET /events/integrity immediately returned valid=False.
- **13. Root Cause:** A10-03 follow-up item ('run verify_chain on the staged copy and surface result') was explicitly deferred in HANDOFF_PROMPT §3A.3; backfill and anchor helpers prioritize repair over tamper refusal.
- **14. Security / Reliability / User Impact:** Operators restoring a tampered or corrupted backup are told integrity is 'ok' with zero warning that the audit event log is broken or laundered.
- **15. Reproduction Steps / Evidence:** Isolated probe_4_a10_03_and_a10_12: restored tampered_chain.db -> HTTP 200 status='ok', integrity='ok'; subsequent GET /api/v1/events/integrity -> valid=False, broken_ids=[...].
- **16. Relevant Tests:** `code/tests/test_restore_rejects_foreign_schema_objects.py; code/tests/test_data_integrity_restore.py; code/tests/test_data_integrity_migrations.py`
- **17. Regression Test Exists:** No (only tests schema objects/triggers/views, not event hash chain verification on restore)
- **18. Previous Issue ID(s):** `A10-03, ISS-FUNC-05, NEW-05`
- **19. New or Previously Known:** Previously Known (A10-03 follow-up explicit backlog + deep audit findings)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Run verify_chain() on staged DB in restore_backup_detailed(), refuse broken chains unless an explicit operator override flag is given and include chain_valid/broken_count in RestoreReport & DatabaseRestoreResponse; surface anchored_gaps in EventsIntegrityResponse; verify predecessor integrity in purge_older_than(); block partial NULL record_hash laundering; reject unexpected base/virtual tables in unexpected_schema_objects().
- **22. Acceptance Criteria:** Restoring a tampered-chain backup refuses with 422 (or explicitly returns chain_valid=False with warning banner per chosen policy) and passes regression tests covering tampered details, nulled record_hash, and foreign tables.
- **23. Suggested Verification:** Add tampered-chain and foreign-table restore tests to test_restore_rejects_foreign_schema_objects.py and test_data_integrity_api.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **YES**

### `AUD-SCAN-001` — TAR stream member skipping bypasses deadline/size limits (A10-06 DoS) & trailing corrupt headers classify clean

- **1. Issue ID:** `AUD-SCAN-001`
- **2. Title:** TAR stream member skipping bypasses deadline/size limits (A10-06 DoS) & trailing corrupt headers classify clean
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Container Inspection (TAR/TAR.GZ/TAR.BZ2/TAR.XZ)
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/signatures.py`
- **8. Relevant Symbol(s):** `SignatureEngine._inspect_tar`
- **9. Line Range(s):** `signatures.py:1198-1270`
- **10. Description:** _inspect_tar opens TAR containers with CPython tarfile mode='r|*'. When a member stops early at archive_max_member_bytes or is skipped via continue, the next tf.next() executes CPython _Stream.seek() in 10 KiB chunks with no time.monotonic() Deadline check, no CancelToken check, no member.size pre-check, and no compression-ratio cap. Additionally, GNUTYPE_LONGNAME/PAX headers read declared sizes before tf.next() returns, _proc_gnusparse_10 ValueError is uncaught here, and tarfile r|* with ignore_zeros=False interprets trailing garbage headers after >=1 valid member as EOF returning clean.
- **11. Expected Behaviour:** TAR inspection pre-checks declared member sizes/PAX headers against ScanLimits, enforces Deadline/CancelToken on every read/skip chunk, bounds memory/expansion, and flags trailing corrupt blocks as unable_to_scan.
- **12. Actual Behaviour:** Bounded 64 MiB .tar.gz with 0.05s budget ran 12.179s (~243x budget overrun); valid entry + trailing garbage bytes classified as 'clean' with flags=[] and scan_notes=[].
- **13. Root Cause:** Reliance on CPython tarfile.open(..., mode='r|*') tf.next() seeking instead of deadline-aware bounded skipping and explicit post-header corruption verification.
- **14. Security / Reliability / User Impact:** A small compressed TAR declaring large members pins a storage scanner worker for minutes/hours (DoS); truncated/corrupted TARs with valid first entries falsely report Clean.
- **15. Reproduction Steps / Evidence:** Isolated probe_3_a10_06_tar: huge_skip.tar.gz elapsed=12.179s (budget=0.05s); trailing_corrupt.tar returned classification='clean', flags=[], scan_notes=[].
- **16. Relevant Tests:** `code/tests/test_scanner_archives.py`
- **17. Regression Test Exists:** No (A10-06 explicitly listed as unfinished in HANDOFF_PROMPT §3A.1)
- **18. Previous Issue ID(s):** `A10-06, ISS-DET-01, NEW-12`
- **19. New or Previously Known:** Previously Known (A10-06 unfixed + newly proved trailing-corrupt false clean)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Wrap the underlying stream with a deadline/cancel/budget-checking reader passed into tarfile, pre-validate declared member.size and PAX/longname header sizes before reading/skipping, stop immediately when member size exceeds remaining budget/cap or non-regular types exceed limits, catch ValueError in tar loop, and inspect trailing bytes after tf.next() returns None to detect mid-stream header corruption.
- **22. Acceptance Criteria:** Sparse/compressed 1 TiB declared TAR aborts within ScanLimits.file_time_budget_seconds and classifies partially_scanned/unable_to_scan; trailing corrupt TAR classifies unable_to_scan.
- **23. Suggested Verification:** Add bounded 1 TiB sparse TAR, compressed skip-overrun, and post-valid trailing-garbage TAR tests to test_scanner_archives.py.
- **24. Estimated Effort / Blocks Release:** Medium (4-8 hours) · Blocks Release: **YES**

### `AUD-SCAN-002` — Excluded system directory bypass emits SAFE verdict (System Volume Information) + directory stat & ADS gaps

- **1. Issue ID:** `AUD-SCAN-002`
- **2. Title:** Excluded system directory bypass emits SAFE verdict (System Volume Information) + directory stat & ADS gaps
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Traversal, ScanResult Classification & StorageScanService Verdict Mapping
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/storage_scanner/signatures.py`
- **8. Relevant Symbol(s):** `IGNORED_SYSTEM_DIRS, is_excluded_dir_name, _Scanner._walk, _SAFE_AGGREGATES, StorageScanService._scan, _record_os_error, _enumerate_ntfs_alternate_streams`
- **9. Line Range(s):** `scanner.py:87-96,128-132,593-607,780-813; service.py:44,182-183,237,345-353,479,498-511`
- **10. Description:** 1) Any folder named 'System Volume Information' / '$RECYCLE.BIN' etc. at any depth skips scanning; ScanResult.classification returns 'excluded', yet StorageScanService includes ScanClassification.EXCLUDED in _SAFE_AGGREGATES and emits verdict='SAFE', severity='INFO', action_taken='Verified Clean'. 2) Directory entry stat/reparse OSError at scanner.py:604-607 appends error without 'kind':'directory' or WinError 225 check, leaving ScanResult.classification='clean'. 3) ADS scanning skips directories and ignores WinError 225. 4) StorageScanService maintains process-local _volume_manifests with mismatched key normalization (.casefold vs .resolve) and updates manifest before queued scheduling.
- **11. Expected Behaviour:** Excluded directories on removable media cannot make StorageScanService claim 'Verified Clean'; folder exclusions outside root OS metadata paths are flagged/configurable; entry OSError/WinError 225 never classifies clean; scan manifests stay consistent across API and Monitor.
- **12. Actual Behaviour:** Creating System Volume Information\evil.ps1 on USB produced files_scanned=0, excluded_count=1, scan_classification='excluded', verdict='SAFE', action_taken='Verified Clean'.
- **13. Root Cause:** StorageScanService._SAFE_AGGREGATES treats EXCLUDED as safe without distinguishing root OS metadata or surfacing incomplete coverage; scanner error accounting omits non-file entry stat exceptions.
- **14. Security / Reliability / User Impact:** An attacker can place arbitrary malware inside a folder named 'System Volume Information' on a USB drive and receive a green SAFE / Verified Clean verdict.
- **15. Reproduction Steps / Evidence:** Isolated probe_7_svi_excluded: System Volume Information\evil.ps1 -> files_scanned=0, excluded_count=1, excluded_in_safe_aggregates=True, service_emitted_verdict='SAFE', service_emitted_action_taken='Verified Clean'.
- **16. Relevant Tests:** `code/tests/test_storage_scanner.py; code/tests/test_storage_scan_service.py; code/tests/test_scanner_traversal.py`
- **17. Regression Test Exists:** No (System Volume Information at depth / SAFE verdict untested)
- **18. Previous Issue ID(s):** `NEW-12, ISS-DET-01, ISS-ARCH-01`
- **19. New or Previously Known:** New Finding (expanding NEW-12)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Remove ScanClassification.EXCLUDED from _SAFE_AGGREGATES (emit WARNING/Coverage Incomplete when any files are skipped), scan or restrict exclusion strictly to depth==1 configurable OS folders, classify entry stat OSError as unable_to_scan/WinError 225, and scan directory ADSs.
- **22. Acceptance Criteria:** USB drive containing excluded directories is never emitted as verdict='SAFE'/'Verified Clean'; entry stat/reparse errors prevent clean verdict.
- **23. Suggested Verification:** Add regression tests in test_storage_scan_service.py and test_scanner_traversal.py for nested System Volume Information and entry stat OSError.
- **24. Estimated Effort / Blocks Release:** Small-Medium (3-4 hours) · Blocks Release: **YES**

### `AUD-WIN-001` — UASP SCSI\DISK auto-block/quarantine mismatch, whitelist reconcile orphans, NTFS mount reparse block, and TerminateProcess shutdown

- **1. Issue ID:** `AUD-WIN-001`
- **2. Title:** UASP SCSI\DISK auto-block/quarantine mismatch, whitelist reconcile orphans, NTFS mount reparse block, and TerminateProcess shutdown
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Windows Device Discovery, UASP Identity, Storage Scan/Quarantine, Whitelist Reconcile & Process Shutdown
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/api/main.py; code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/service.py`
- **8. Relevant Symbol(s):** `StorageScanService._scan, _ensure_enforceable_device_id, get_mounted_usb_volumes, _is_reparse_point, PolicyEngine.reconcile_whitelist_entry, _consolidate_usb_entities, _terminate_pid_tree, _verify_device_state`
- **9. Line Range(s):** `storage_scanner/service.py:531-532; api/main.py:384-423,471,1178,1361,1492,1858; scanner.py:922,942-946; engine.py:533-536,1124-1139; windows.py:501-508,982-1003,1166-1255; service.py:585; enforcement.py:298-328`
- **10. Description:** 1) StorageScanService._scan calls block_threat(device_id=SCSI\DISK...) uncanonicalized -> WindowsPnpUtilBlocker rejects with UNAVAILABLE. 2) API /storage/scan saves SCSI\DISK to file_scans while /quarantine overwrites device_id to USB parent -> mismatches _find_recorded_analysis. 3) reconcile_whitelist_entry() stores serial_number=None in _blocked (so serial-bound rules never unblock) and fails unblocking orphaned alternate SCSI\DISK rows when device_id rules match. 4) USBSTOR\ and &MI_xx skip parent canonicalization in _ensure_enforceable_device_id and POST /policy/whitelist; windows.py parent child_device_ids omits SCSI\DISK/USBSTOR\. 5) _is_reparse_point & SYSTEMDRIVE filter reject Windows NTFS folder mounts. 6) service.py:_terminate_pid_tree uses TerminateProcess (skipping clean finally: flush), and enforcement.py _verify_device_state parses English-only status strings.
- **11. Expected Behaviour:** Physical USB parent ID is canonicalized consistently for blocks, scans, quarantine recorded-scan authorization, session allows, and whitelist reconciliation; NTFS volume mount points (IO_REPARSE_TAG_MOUNT_POINT) scan safely; Windows service stop allows graceful monitor teardown.
- **12. Actual Behaviour:** probe_final proved adding serial-bound whitelist rule left both USB parent and SCSI child blocked (reconcile_results=[]), and device_id rule orphaned SCSI\DISK; code confirms SCSI\DISK block_threat failure and NTFS mount-point reparse rejection.
- **13. Root Cause:** Canonicalization in C5 was added narrowly at only three API handlers; block_threat callers omit serial_number in details and persist non-enforceable child IDs into _blocked.
- **14. Security / Reliability / User Impact:** UASP SSDs/flash drives fail automatic malware port blocking, fail post-block C5 quarantine, stay orphaned/blocked after whitelisting, and fail scanning when mounted on NTFS folders; service stop leaves stale 'running' heartbeat.
- **15. Reproduction Steps / Evidence:** probe_final JSON: reconcile_whitelist_serial_only -> reconcile_results=[]; reconcile_whitelist_device_id -> blocked_ids_after=['SCSI\\DISK...']; source inspection of storage_scanner/service.py:531, api/main.py:415,1361,1492, scanner.py:942-946.
- **16. Relevant Tests:** `code/tests/test_uasp_device_identity_api.py; code/tests/test_windows_volume_mapping.py; code/tests/test_windows_enforcement_results.py`
- **17. Regression Test Exists:** Partial (test_uasp_device_identity_api.py seeds PARENT manually into save_scan_results, masking the live SCSI\DISK mismatch)
- **18. Previous Issue ID(s):** `NEW-07, NEW-11, NEW-13a, ISS-FUNC-02, ISS-REL-04`
- **19. New or Previously Known:** Previously Known (partially fixed in c815e37; core scan/reconcile/mount bugs remain)
- **20. Dependencies / Blockers:** Windows hardware required for physical UASP SSD & NTFS mount-point verification.
- **21. Recommended Correction:** Canonicalize UASP/USBSTOR/MI_xx to physical USB parent before StorageScanService._scan, /storage/scan, block_threat(), and whitelist rules; store alternate IDs cleanly without trying pnputil on child SCSI nodes during whitelist reconcile; include serial_number in block_threat details; check IO_REPARSE_TAG_MOUNT_POINT against SetupAPI volume GUIDs for NTFS mounts; add Windows named Event/pipe stop signal before TerminateProcess.
- **22. Acceptance Criteria:** UASP storage scan, auto-block, post-block C5 quarantine, whitelist unblocking, and NTFS folder mounts work end-to-end across mocked & physical hardware checks.
- **23. Suggested Verification:** Expand test_uasp_device_identity_api.py to scan under SCSI\DISK and quarantine under parent/child without manual DB seeding; add test_windows_volume_mapping.py NTFS mount-point test; test reconcile_whitelist_entry with serial-bound rules and alternate IDs.
- **24. Estimated Effort / Blocks Release:** Large (1-2 days) · Blocks Release: **YES**

### `AUD-LINUX-001` — Linux stack completely unverified on real kernel & LinuxEvdevBackend retains 0.5s polling + select() dead-FD termination bug

- **1. Issue ID:** `AUD-LINUX-001`
- **2. Title:** Linux stack completely unverified on real kernel & LinuxEvdevBackend retains 0.5s polling + select() dead-FD termination bug
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `NOT_TESTED_ENVIRONMENT`
- **6. Affected Component:** Linux Device Discovery, Evdev HID Backend, Systemd/Udev Enforcement
- **7. Exact File Path(s):** `code/usb_analyzer/hid_detector/detector.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/policy/enforcement.py`
- **8. Relevant Symbol(s):** `LinuxEvdevBackend._read_loop, LinuxEvdevBackend._scan_new_keyboards, LinuxEvdevBackend.get_status, LinuxUdevProvider.wait_for_change, probe_linux_discovery_capability, _block_matches_device`
- **9. Line Range(s):** `detector.py:576-846; linux.py:731-743,1091-1131,1169-1251`
- **10. Description:** While NEW-04 (_list_devices_pyudev sys_path) and NEW-11 (dm-10 prefix in _block_matches_device & LUKS stacks) were repaired in linux.py, ZERO live Linux kernel execution has occurred anywhere (CI omits --extra linux, dev host has no WSL/Linux). Source inspection also shows LinuxEvdevBackend still polls every 0.5s without pyudev wake pipe, discards hotplug permission_denied counts, sets _status='ERROR' and permanently exits _read_loop when select() raises OSError/ValueError without fd < 0 (e.g. unplugged device or EINTR), leaves _devices/_device_id_cache uncleaned on dead FDs, and lacks thread.is_alive() check in get_status().
- **11. Expected Behaviour:** LinuxEvdevBackend handles unplugged keyboards / EBADF / EINTR without killing monitoring for remaining keyboards, uses event-driven pyudev hotplug, surfaces hotplug permission failures, and all Linux modules are verified on a real Linux kernel.
- **12. Actual Behaviour:** All Linux tests run only with mocked sysfs/SimpleNamespace objects on Windows/Ubuntu CI without --extra linux; source code in detector.py:750-795 contains the select() termination bug and 0.5s polling.
- **13. Root Cause:** Wave 1 Linux remediation modified linux.py discovery/stack logic but did not fix LinuxEvdevBackend._read_loop in detector.py or procure a Linux test environment.
- **14. Security / Reliability / User Impact:** Unplugging a keyboard on Linux can permanently crash BadUSB keystroke monitoring until service restart; Linux deployment, udev rules, udisks2 ACLs, and sysfs port blocking remain unproved in real operation.
- **15. Reproduction Steps / Evidence:** Source inspection of detector.py:757,782-795,839-846; ci.yml:109 lacks '--extra linux'; task-3753 test_linux_* all mocked.
- **16. Relevant Tests:** `code/tests/test_linux_monitor.py; code/tests/test_linux_sysfs_discovery.py; code/tests/test_linux_sysfs_tree.py; code/tests/test_hid_detector.py; code/tests/test_cross_platform_capabilities.py`
- **17. Regression Test Exists:** No real-kernel test; mocked unit test exists for hotplug polling
- **18. Previous Issue ID(s):** `ISS-XPLAT-01, ISS-CRIT-04, NEW-04, NEW-11`
- **19. New or Previously Known:** Previously Known (NEW-04/NEW-11 fixed in source; ISS-CRIT-04 & ISS-XPLAT-01 remain open)
- **20. Dependencies / Blockers:** Requires physical Linux VM/host with kernel sysfs, udev, evdev/uinput, udisks2, and systemd.
- **21. Recommended Correction:** Use select() + wake pipe/pyudev Monitor inside LinuxEvdevBackend, probe individual fds with non-blocking select/fstat to remove dead keyboards cleanly without breaking the loop, clean caches, check thread liveness in get_status(), enable '--extra linux' in Ubuntu CI, and validate in a real Linux VM.
- **22. Acceptance Criteria:** Unplugging one virtual uinput keyboard does not stop evdev monitoring of remaining keyboards; Ubuntu/Fedora VM verifies pyudev, evdev, udev rules, and systemd services end-to-end.
- **23. Suggested Verification:** Add dead-FD recovery unit test in test_hid_detector.py; run full integration test on Linux host with uinput/vhci-hcd/systemd.
- **24. Estimated Effort / Blocks Release:** Medium-Large (1 day code + Linux VM verification) · Blocks Release: **YES**

### `AUD-SEC-003` — Manual block endpoint lacks console HID confirmation gate (A10-04 self-lockout risk)

- **1. Issue ID:** `AUD-SEC-003`
- **2. Title:** Manual block endpoint lacks console HID confirmation gate (A10-04 self-lockout risk)
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Manual Block Endpoint & PolicyEngine
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/policy/engine.py`
- **8. Relevant Symbol(s):** `block_device_manually, DeviceBlockRequest, PolicyEngine.block_threat`
- **9. Line Range(s):** `api/main.py:1055-1167; schemas.py:61-63; engine.py:980-1060`
- **10. Description:** POST /api/v1/devices/block passes operator_action=True into PolicyEngine.block_threat(), which bypasses protect_initial_console_hid (`if protected and not (force or operator_action)`) without requiring an explicit confirmation flag (confirm_console_hid=True) or returning HTTP 409 confirmation-required.
- **11. Expected Behaviour:** Attempting to block an enrolled protected console keyboard/mouse requires explicit opt-in confirmation (confirm_console_hid=True) before invoking pnputil/sysfs disable.
- **12. Actual Behaviour:** POST /api/v1/devices/block against an enrolled console keyboard immediately calls the OS blocker and returns HTTP 200 with only a post-facto warning in summary.
- **13. Root Cause:** confirm_console_hid was deferred in HANDOFF_PROMPT §3A.4.
- **14. Security / Reliability / User Impact:** An accidental operator click or API call disables the active console keyboard/mouse when elevated, locking the user out of the desktop.
- **15. Reproduction Steps / Evidence:** Isolated probe_final: POST /devices/block on enrolled keyboard returned HTTP 200 and invoked DryRun pnputil /disable-device immediately (console_hid_protected=True, post-facto WARNING).
- **16. Relevant Tests:** `code/tests/test_api.py; code/tests/test_hid_lockout_regressions.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-04, ISS-CRIT-01`
- **19. New or Previously Known:** Previously Known (A10-04 unfixed)
- **20. Dependencies / Blockers:** Frontend DeviceInspectionDialog / ThreatAlertDecisionDialog should surface confirmation step when 409/console_hid_protected is returned.
- **21. Recommended Correction:** Add optional confirm_console_hid: bool = False to DeviceBlockRequest; return HTTP 409 (code='console_hid_confirmation_required') when blocking an enrolled console HID without confirm_console_hid=True, and wire an explicit UI confirmation step.
- **22. Acceptance Criteria:** POST /devices/block without confirm_console_hid=True refuses blocking an enrolled console HID with 409 without invoking the OS blocker; with confirm_console_hid=True it proceeds.
- **23. Suggested Verification:** Add API & UI tests asserting 409 guard without confirm_console_hid and 200 with confirm_console_hid=True.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **YES**

### `AUD-HID-001` — Spoof detection bypass via reserved serial prefixes, Windows HID tracker leak, and phantom desktop helper message

- **1. Issue ID:** `AUD-HID-001`
- **2. Title:** Spoof detection bypass via reserved serial prefixes, Windows HID tracker leak, and phantom desktop helper message
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Device Fingerprinting & HID BadUSB Detector
- **7. Exact File Path(s):** `code/usb_analyzer/device_monitor/fingerprint.py; code/usb_analyzer/hid_detector/detector.py`
- **8. Relevant Symbol(s):** `detect_spoofed_identity, is_synthesized_serial, BadUsbDetector.unregister_hid_device, BadUsbDetector._source_key, WindowsRawInputBackend._run_message_loop`
- **9. Line Range(s):** `fingerprint.py:68-78,417-420; detector.py:465,535-541,985-991,1144-1148`
- **10. Description:** 1) detect_spoofed_identity() returns False whenever is_synthesized_serial(serial_number) is True — an attacker device reporting serial 'port:1', 'bus:0', 'synthesized:x', or 'a&b&c' completely bypasses spoofed-identity detection against a serial-bound whitelist. 2) Windows Raw Input events set device_id=None/device_path='HID\...', so unregister_hid_device('USB\...') never evicts Windows _trackers_by_device keys on disconnect. 3) WindowsRawInputBackend._run_message_loop still directs Session-0 admins to a non-existent 'interactive desktop HID helper'. 4) WindowsRawInputBackend WM_INPUT handler has 0% runtime test execution without opt-in hardware flag.
- **11. Expected Behaviour:** Spoof detection relies on provenance serial_is_synthesized rather than raw device serial prefixes; disconnect evicts per-device Windows HID trackers cleanly; Session-0 status explains supported interactive Task Scheduler logon mode accurately.
- **12. Actual Behaviour:** detect_spoofed_identity checks is_synthesized_serial(fingerprint.serial_number); _trackers_by_device keyed by device_path persists past USB disconnect until 256-entry clear; detector.py:540 references nonexistent desktop HID helper.
- **13. Root Cause:** Helper is_synthesized_serial conflates genuine OS-synthesized IDs with literal string values from descriptors; Windows/Monitor keyspaces differ (HID\ device_path vs USB\ device_id).
- **14. Security / Reliability / User Impact:** An attacker BadUSB cloning a trusted VID:PID with serial 'port:0' or 'a&b&c' avoids spoof detection; HID tracker timing state can bleed across replugs; admins receive misleading troubleshooting instructions.
- **15. Reproduction Steps / Evidence:** Source inspection of fingerprint.py:417-420, detector.py:465,535-541,985-991,1144-1148; test coverage on hid_detector/detector.py is 57% (WM_INPUT wndproc untested at 262-573).
- **16. Relevant Tests:** `code/tests/test_fingerprint.py; code/tests/test_hid_detector.py; code/tests/test_hid_lockout_regressions.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-SEC-03, ISS-CRIT-03, ISS-FUT-02, NEW-03`
- **19. New or Previously Known:** Previously Known (ISS-SEC-03 & ISS-CRIT-03 partially fixed; gaps remain)
- **20. Dependencies / Blockers:** Live WM_INPUT test requires interactive desktop + physical or synthetic HID injection.
- **21. Recommended Correction:** Trust serial_is_synthesized provenance flag rather than parsing literal attacker serial prefixes in detect_spoofed_identity; evict matching USB/HID child keys on unregister_hid_device; update Session-0 detail string; add synthetic WM_INPUT/GetRawInputData unit test.
- **22. Acceptance Criteria:** Crafted serials ('port:1', 'a&b&c') trigger spoof detection when matching serial-bound whitelist VID:PID; disconnect evicts matching HID tracker entries; WM_INPUT parsing has automated mocked unit tests.
- **23. Suggested Verification:** Add crafted serial spoof tests in test_fingerprint.py and tracker eviction + WM_INPUT struct tests in test_hid_detector.py.
- **24. Estimated Effort / Blocks Release:** Small-Medium (3-5 hours) · Blocks Release: **YES**

### `AUD-FE-001` — Frontend workflow & contract bugs: refreshAll blocks modals, phantom device_class, unreadable Isolate/alreadyQuarantined, /summary status drop

- **1. Issue ID:** `AUD-FE-001`
- **2. Title:** Frontend workflow & contract bugs: refreshAll blocks modals, phantom device_class, unreadable Isolate/alreadyQuarantined, /summary status drop
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** React Dashboard Workflows, TypeScript State & Backend /summary Contract
- **7. Exact File Path(s):** `code/frontend/src/App.tsx; code/frontend/src/components/dialogs/WhitelistDialog.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/FileForensicDialog.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/utils/status.ts; code/frontend/src/types/api.ts; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/core/contracts.py`
- **8. Relevant Symbol(s):** `handleIsolateFile, handleQuarantineConfirm, WhitelistDialog, FileForensicDialog, InspectionSection, resolveDeviceEnforcement, VolumePresence, SummaryDevice`
- **9. Line Range(s):** `App.tsx:716,729,806,862,887,901,912,973,1002; WhitelistDialog.tsx:55,583-599; FileForensicDialog.tsx:119,129; InspectionSection.tsx:936,962-972,1075; status.ts:175-186; api/main.py:864-878; contracts.py:184`
- **10. Description:** 1) All 9 modal mutation handlers await refreshAll()/refreshCoreData() before onClose(), blocking dialog close for 11 parallel fetches (A11 slowdown). 2) WhitelistDialog/WhitelistPolicyCard/DeviceInspectionDialog still expose and submit dead device_class dropped silently by backend. 3) FileForensicDialog Close/View USB footer buttons bypass error state cleanup, leaving stale isolateError on reopen. 4) InspectionSection allows Isolate on unreadable score=20 files and matches alreadyQuarantined against sentinel '(unreadable)' or shared empty sha256. 5) /api/v1/summary omits enforcement_status, causing status.ts to collapse 'Isolated'/reboot/pending/unavailable into 'unverified'; InspectionSection collapses 'untrusted' into 'SUSPICIOUS'. 6) VolumePresence contract (contracts.py:184) is completely unused.
- **11. Expected Behaviour:** Modals close immediately after verified POST success and refresh asynchronously; dead device_class is removed (or persisted cleanly); dialog error state resets cleanly on every close path; unreadable/non-hex digests cannot trigger/match quarantine; /summary preserves authoritative EnforcementStatus & ScanClassification.
- **12. Actual Behaviour:** Every listed bug is active in HEAD source (note NEW-06 12s reset bug, ToastStack popover top-layer, ModalDialog focus return, WS 4401/1008, and Settings ConfirmActionDialog were fixed).
- **13. Root Cause:** Incomplete wave follow-ups from A7/A11 review.
- **14. Security / Reliability / User Impact:** Operators encounter sluggish modal closes/timeouts, misleading dead form fields, stale error banners, broken Quarantine button state on unreadable/empty files, and degraded enforcement status fidelity on the Overview tab.
- **15. Reproduction Steps / Evidence:** Source inspection across App.tsx, dialogs, status.ts, and api/main.py; Vitest & Playwright E2E failures prevent full frontend gate green.
- **16. Relevant Tests:** `code/tests/test_e2e_browser.py; code/frontend/src/utils/status.test.ts; code/frontend/src/components/dialogs/WhitelistDialog.test.tsx`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A11-01, ISS-FUNC-04, ISS-UI-05, NEW-07, NEW-13`
- **19. New or Previously Known:** Previously Known + Newly identified contract mismatches
- **20. Dependencies / Blockers:** Must also fix AUD-SEC-002 UNC validation in QuarantineConfirmDialog.tsx.
- **21. Recommended Correction:** Close modals upon POST success and fire background refresh; remove dead device_class UI inputs (or add schema/store support); reset FileForensicDialog isolateError on open/close; validate 64-hex digest and !incomplete before enabling Isolate/matching quarantine; expose enforcement_status in SummaryDevice and render 'UNTRUSTED' badge distinctly; either integrate VolumePresence or remove dead contract.
- **22. Acceptance Criteria:** Modals close in <200ms after POST 200/201; no dead form fields remain; Overview/Files badges match contracts.py 1:1.
- **23. Suggested Verification:** Run updated Vitest suite after npm ci, verify typecheck/biome/vite build, and pass test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Medium (1 day) · Blocks Release: **YES**

### `AUD-DEPLOY-001` — Installer/deployment runtime unverified on Windows/Linux, stale <3 schema checks, broken rollback scope, unbracketed ::1, CI omissions

- **1. Issue ID:** `AUD-DEPLOY-001`
- **2. Title:** Installer/deployment runtime unverified on Windows/Linux, stale <3 schema checks, broken rollback scope, unbracketed ::1, CI omissions
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `NOT_TESTED_ENVIRONMENT`
- **6. Affected Component:** Windows/Linux Installers, Scheduled Tasks, Batch Launchers, Config & GitHub Actions CI
- **7. Exact File Path(s):** `deploy/windows/UsbAnalyzerDeploy.psm1; deploy/windows/install_service.ps1; deploy/windows/preinstall.ps1; deploy/windows/post_install.ps1; deploy/linux/install.sh; deploy/linux/usb-analyzer.env.in; start_usb_analyzer.bat; code/usb_analyzer/core/config.py; .github/workflows/ci.yml; code/scripts/run_all_checks.ps1`
- **8. Relevant Symbol(s):** `Test-UAMigration, install_service.ps1, Invoke-Rollback, cmd_check_health, Settings._resolve_paths, ci.yml, run_all_checks.ps1`
- **9. Line Range(s):** `UsbAnalyzerDeploy.psm1:475; install.sh:239-280,338-356,379; install_service.ps1:201; config.py:277,306; start_usb_analyzer.bat:117; ci.yml:5,87,109,188; run_all_checks.ps1:13,31`
- **10. Description:** 1) Windows UsbAnalyzerDeploy.psm1:475 and Linux install.sh:379 still reject schema version < 3 instead of < 4 (SCHEMA_VERSION=4). 2) Windows preinstall/post_install rollback omits usb_analyzer_layout.cmd & Scheduled Task definitions; Linux install.sh overwrites ENV_FILE/INSTALL_CONF before stop/backup/switch and never rolls them back. 3) install_service.ps1:201 & config.py:306 produce invalid unbracketed http://::1:8000 URLs for IPv6 localhost. 4) start_usb_analyzer.bat:117 omits --since (and deploy_helpers.heartbeat_is_fresh lacks PID liveness check); usb_analyzer_layout.cmd & usb-analyzer.env.in omit USB_ANALYZER_SERVICE_MANAGED=true. 5) Real Windows Inno build/install/upgrade/uninstall and Linux install.sh/systemd/udev/udisks2 0700 behavior remain unexecuted. 6) ci.yml omits Python 3.11/3.12, '--extra linux', and wheel-install smoke tests (note wheel currently would fail runtime outside checkout without venv sync check); run_all_checks mutates tracked static/dist/.
- **11. Expected Behaviour:** Installers check SCHEMA_VERSION=4, perform atomic/complete rollback, support [::1] cleanly, set service_managed under service managers, and are tested in clean Windows/Linux environments + expanded CI.
- **12. Actual Behaviour:** Verified statically only (PowerShell AST 0 errors, bash -n 0, LF 0 CRLF); defects above verified in code; real installer execution untested.
- **13. Root Cause:** Schema bumped to v4 after deployment wave without updating preflight guards; no ISCC.exe or Linux VM available during implementation.
- **14. Security / Reliability / User Impact:** Upgrades leaving broken v3 DBs pass preflight, failed upgrades leave orphaned Scheduled Task/env configuration, IPv6 ::1 service checks fail, and real installer regressions remain unknown.
- **15. Reproduction Steps / Evidence:** Source inspection of UsbAnalyzerDeploy.psm1:475, install.sh:379,239-356, install_service.ps1:201, config.py:306, start_usb_analyzer.bat:117, ci.yml.
- **16. Relevant Tests:** `code/tests/test_deploy_static.py; code/tests/test_process_lifecycle.py`
- **17. Regression Test Exists:** Partial (test_deploy_static.py checks syntax & backup helpers only; zero installer execution tests)
- **18. Previous Issue ID(s):** `NEW-08, NEW-08a, NEW-08b, NEW-08c, ISS-DEP-01, ISS-DEP-02, ISS-DEP-03, ISS-XPLAT-02, ISS-XPLAT-03`
- **19. New or Previously Known:** Previously Known (partially refactored in 05583b9; runtime & rollback gaps remain)
- **20. Dependencies / Blockers:** Inno Setup compiler (ISCC.exe), Windows Admin VM, Linux systemd VM.
- **21. Recommended Correction:** Update schema checks to < 4, bracket IPv6 hosts in config.py & install_service.ps1, backup/restore layout/tasks/env files in rollback, set USB_ANALYZER_SERVICE_MANAGED=true in service envs, pass --since in start_usb_analyzer.bat, run Vite --outDir tmp in run_all_checks, expand CI matrix (3.11/3.12, --extra linux, wheel smoke test), and execute full install/upgrade/rollback/uninstall tests on Windows & Linux VMs.
- **22. Acceptance Criteria:** Clean install -> upgrade -> forced rollback -> uninstall passes on Windows 11 VM (Inno Setup) and Ubuntu Linux VM (systemd/udev); CI passes on all supported Python versions with --extra linux.
- **23. Suggested Verification:** Run full VM deployment matrix and extend test_deploy_static.py for schema < 4 and IPv6 bracketing.
- **24. Estimated Effort / Blocks Release:** Large (1-2 days including VM runs) · Blocks Release: **YES**

### `AUD-TEST-001` — Playwright E2E fails live, local frontend node_modules lacks Vitest (tsc exits 2), and 37 weak/vacuous tests remain

- **1. Issue ID:** `AUD-TEST-001`
- **2. Title:** Playwright E2E fails live, local frontend node_modules lacks Vitest (tsc exits 2), and 37 weak/vacuous tests remain
- **3. Severity:** P1 - High
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Automated Test Suite, Local Dev Tooling & QA Coverage
- **7. Exact File Path(s):** `code/tests/test_e2e_browser.py; code/frontend/package.json; code/frontend/node_modules; code/tests/test_hid_detector.py; code/tests/test_storage_scanner.py; code/tests/test_quarantine.py; code/tests/test_cross_platform_capabilities.py; code/tests/test_windows_inventory_status.py; code/tests/test_forged_scan_event.py`
- **8. Relevant Symbol(s):** `test_e2e_browser_full_workflow, test_linux_evdev_backend_hotplug_discovery, test_scan_rejects_reparse_point, test_quarantine_rejects_reparse_point_escape, test_inventory_returns_unusable_status, test_forged_scan_event`
- **9. Line Range(s):** `test_e2e_browser.py:381-465; test_hid_detector.py:380; test_storage_scanner.py:266; test_quarantine.py:185-207; test_cross_platform_capabilities.py:727; test_windows_inventory_status.py:466; test_forged_scan_event.py:47`
- **10. Description:** 1) Live Playwright test_e2e_browser.py:465 FAILS because the test seeds scan.completed via POST /api/v1/events (blocked from persisting file_scans by A10-02). 2) code/frontend/node_modules does not contain vitest, @testing-library/react, or jsdom listed in package.json, causing npx tsc --noEmit (exit 2, 21 errors) and npx vitest run (exit 1) to fail in the workspace. 3) All 5 HANDOFF_PROMPT §3C vacuous/weak tests remain unfixed (tautology assert sys.platform is not None; no-op _ = _os.name; silent return on mklink non-zero exit; 32 pytest.raises without match=/exc inspection across 14 files; operator-precedence bug at test_forged_scan_event.py:47).
- **11. Expected Behaviour:** E2E test triggers/persists authentic scans and passes cleanly with Playwright Chromium; frontend dev dependencies match package-lock.json so tsc and vitest pass; every assertion proves contract behavior with specific exception matching and explicit skips.
- **12. Actual Behaviour:** test_e2e_browser.py failed 1/1 in 32.60s; tsc failed exit 2; vitest failed exit 1; non-E2E pytest passed 627, skipped 7 (81% branch+stmt coverage; detector.py 57%, service.py 68%, windows.py 71%).
- **13. Root Cause:** A10-02 fix omitted updating test_e2e_browser.py; node_modules was not refreshed after Vitest adoption; HANDOFF_PROMPT §3C backlog remained unstarted.
- **14. Security / Reliability / User Impact:** CI E2E is broken at HEAD, local frontend verification is blocked without npm ci, and weak test assertions mask potential regressions.
- **15. Reproduction Steps / Evidence:** Executed pytest tests/test_e2e_browser.py -> FAILED lines 465 (1 failed in 32.60s). Executed npx tsc --noEmit -> exit 2 (21 errors missing vitest/@testing-library). Executed npx vitest run -> Startup Error missing vitest.
- **16. Relevant Tests:** `All 49 code/tests/*.py and 8 code/frontend/src/**/*.test.*`
- **17. Regression Test Exists:** Yes (the tests themselves exist and are defective/failing)
- **18. Previous Issue ID(s):** `A11-01, ISS-MNT-03`
- **19. New or Previously Known:** Previously Known + Live Regression (E2E failure + missing node_modules)
- **20. Dependencies / Blockers:** Requires fix for AUD-SEC-001 / E2E test seeding and approved npm ci in code/frontend.
- **21. Recommended Correction:** Update E2E flow alongside AUD-SEC-001; run npm ci in code/frontend (check dist reproducibility too); replace all 5 cited vacuous assertions, fix test_forged_scan_event.py:47 parentheses, add match=/exc checks on all 32 bare pytest.raises, convert silent conditional branches to explicit pytest.skip, and add targeted tests for uncovered OS/error branches.
- **22. Acceptance Criteria:** ruff, mypy (Windows+Linux), bandit -ll, all non-E2E pytest, test_e2e_browser.py, tsc --noEmit, biome check, vitest run, and vite build all pass with exit 0.
- **23. Suggested Verification:** Re-run full verification gate suite sequentially after fixes.
- **24. Estimated Effort / Blocks Release:** Medium (1 day) · Blocks Release: **YES**

### `AUD-DOC-001` — Overclaiming PDF/report/toast/UI strings (A11) and stale technical documentation across README and docs/

- **1. Issue ID:** `AUD-DOC-001`
- **2. Title:** Overclaiming PDF/report/toast/UI strings (A11) and stale technical documentation across README and docs/
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Incident PDF, CSV/Report Helpers, Frontend Copy & Project Documentation
- **7. Exact File Path(s):** `code/usb_analyzer/reports/common.py; code/usb_analyzer/reports/incident_pdf.py; code/frontend/src/App.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/dialogs/ThreatAlertDecisionDialog.tsx; code/frontend/src/components/dialogs/MitreMatrixDialog.tsx; README.md; docs/ARCHITECTURE.md; docs/CAPABILITY_MATRIX.md; docs/DEPLOYMENT.md; docs/SECURITY_THREAT_MODEL.md; docs/TROUBLESHOOTING.md; code/.env.example`
- **8. Relevant Symbol(s):** `classify_event_verdict, _summarize_single_device, csv_safe_cell, generate_incident_pdf, export_incident_report_pdf, pushToast, MitreMatrixDialog`
- **9. Line Range(s):** `reports/common.py:188-197,245,272,315,535-559; incident_pdf.py:809,1119-1128; api/main.py:1955-1962; App.tsx:260-266,1379; InspectionSection.tsx:152; MitreMatrixDialog.tsx:17-24,90; README.md:11,30,64-113; CAPABILITY_MATRIX.md:31,33; ARCHITECTURE.md:142`
- **10. Description:** 1) reports/common.py still emits 'Isolated & Blocked' when blocked is missing, 'Contained / Review', and 'Standard peripheral verified', and omits ';' neutralization in csv_safe_cell; incident_pdf.py:809 still labels blocked KPI 'Ports isolated' while mixing DB-wide store.count() with 500-event window KPIs. 2) UI still displays 'Real-Time Threat Decision' (App.tsx:1379/ThreatAlertDecisionDialog.tsx:109), 'Verified and authorized peripherals' (InspectionSection.tsx:152), pushToast 'Verified Safe'/'Threat Intercepted' on error/deletion toasts, and MITRE 'Partial' inflation + unconditional YARA-X rule counts. 3) Docs claim SameSite=Lax (code Strict), SQLite v3 / 8 tables (code v4 / 9 tables), 21 YARA rules / 36 KiB / 5 MiB tail (code 23 rules / 40 KiB / 1 GiB sliding window), cross-drive restore vs local target_dir, WS 1008 refresh vs 4401, 'Linux Pre-Driver', deleted static .service filenames, missing README bare-URL ticket note, and README .venv/code\.venv drift.
- **11. Expected Behaviour:** Reports, PDFs, toasts, and dialogs derive status strings strictly from contracts.py (never overclaiming port isolation or verification); PDF window KPIs state their 500-event scope; docs match HEAD implementation accurately.
- **12. Actual Behaviour:** Verified overclaiming strings and stale claims in every cited file.
- **13. Root Cause:** A11 documentation/UI wording items (§3B.2-4 of HANDOFF_PROMPT) were explicitly deferred.
- **14. Security / Reliability / User Impact:** Auditors, operators, and installers are given inaccurate security claims (e.g., claiming port isolation when dry-run/elevated-required, SameSite=Lax, pre-driver Linux blocking, or obsolete systemd filenames).
- **15. Reproduction Steps / Evidence:** Direct line-by-line source comparison against contracts.py, security.py, migrations.py, signatures.py, and deploy/linux/.
- **16. Relevant Tests:** `code/tests/test_reports.py; code/tests/test_report_and_contract_integrity.py`
- **17. Regression Test Exists:** Partial (test_report_and_contract_integrity.py only covers _summarize_single_device, missing classify_event_verdict and incident_pdf.py:809)
- **18. Previous Issue ID(s):** `A11-03..A11-12, ISS-DOC-01, NEW-13c`
- **19. New or Previously Known:** Previously Known (A11 open backlog)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Wire classify_event_verdict and incident_pdf.py to _BLOCK_ACTION_BY_STATUS / summary.ports_isolated vs threat counts and fix PDF 500-event KPI clarity; neutralize ';' in csv_safe_cell; fix UI toast titles, filter subtitles, dialog titles, and MITRE counts; sync README.md and all 5 docs/*.md files plus .env.example to HEAD truth.
- **22. Acceptance Criteria:** Zero overclaiming 'Blocked'/'Verified' fallback strings remain; PDF KPI matches window totals with explicit DB total annotation; all docs match HEAD schema/auth/YARA/deploy facts.
- **23. Suggested Verification:** Add classify_event_verdict and PDF label regression tests to test_report_and_contract_integrity.py and re-audit docs against code constants.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **No**

### `AUD-SEC-004` — WebSocket cookie auth lacks CSRF/cross-port isolation (A10-08) and browser sessions cannot be revoked/logged out (A10-09)

- **1. Issue ID:** `AUD-SEC-004`
- **2. Title:** WebSocket cookie auth lacks CSRF/cross-port isolation (A10-08) and browser sessions cannot be revoked/logged out (A10-09)
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** WebSocket & Session Management
- **7. Exact File Path(s):** `code/usb_analyzer/api/security.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `authenticate_websocket_connection, issue_session, renew_session, verify_session_cookie_and_csrf`
- **9. Line Range(s):** `security.py:430-533,660-711; api/main.py:741-803,889-908`
- **10. Description:** 1) A10-08: When SESSION_COOKIE_NAME is present on WebSocket upgrade, authenticate_websocket_connection verifies the cookie alone with no CSRF token check on upgrade/first frame; since cookies on loopback are host-scoped (Path=/), another local port can inherit the cookie and non-browser clients can spoof loopback Origin. 2) A10-09: No /auth/logout endpoint or server-side session revocation list exists, and renew_session() does not invalidate the superseded session token before its expiry.
- **11. Expected Behaviour:** WebSocket session auth binds a short-lived single-use WS ticket or first-frame CSRF token alongside Origin/Host validation; operators can log out / revoke active sessions and renewal invalidates superseded tokens.
- **12. Actual Behaviour:** probe_6 reproduced WS telemetry streaming ({'type':'connected'}) with session cookie alone and no CSRF token; grep confirmed zero logout routes.
- **13. Root Cause:** Stateless HMAC cookie design lacks a revocation/session-generation table and WS handshake CSRF check (left in HANDOFF_PROMPT §3A.5).
- **14. Security / Reliability / User Impact:** Multi-tenant or multi-service loopback hosts share WS telemetry cookie exposure; compromised cookies stay valid up to 1-12h unless .api_token on disk is rotated.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: ws_cookie_without_csrf_type='connected'; security.py inspection confirms no revocation set or logout handler.
- **16. Relevant Tests:** `code/tests/test_api_security.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-08, A10-09, ISS-SEC-04`
- **19. New or Previously Known:** Previously Known (A10-08 & A10-09 open backlog)
- **20. Dependencies / Blockers:** Requires coordinated frontend WS auth handshake + Logout action if implemented.
- **21. Recommended Correction:** Require first-frame CSRF/ephemeral WS ticket from authenticated REST session before streaming telemetry; add in-memory bounded revoked/active session ID store and POST /api/v1/auth/logout endpoint.
- **22. Acceptance Criteria:** WS without valid CSRF/WS-ticket closes 4401; POST /auth/logout and renew_session immediately invalidate prior cookie IDs.
- **23. Suggested Verification:** Add WS CSRF rejection and session revocation/logout tests in test_api_security.py and test_e2e_browser.py.
- **24. Estimated Effort / Blocks Release:** Small-Medium (4 hours) · Blocks Release: **No**

### `AUD-DB-003` — Backup filenames allow Windows reserved names, colons/ADS, trailing dots (A10-07); list_database_backups WAL & reparse mismatch

- **1. Issue ID:** `AUD-DB-003`
- **2. Title:** Backup filenames allow Windows reserved names, colons/ADS, trailing dots (A10-07); list_database_backups WAL & reparse mismatch
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Database Backup Filename Validation & Listing
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/core/database.py`
- **8. Relevant Symbol(s):** `_resolve_safe_backup_path, list_database_backups, DatabaseBackupManager.create_backup`
- **9. Line Range(s):** `api/main.py:434-463,1650-1676; database.py:1008,1109-1159`
- **10. Description:** 1) A10-07: _resolve_safe_backup_path accepts Windows reserved device names (NUL, CON.db, COM1.db), alternate data streams (good.db:hid), trailing dots (backup..db), and control chars. 2) list_database_backups uses path.is_symlink() rather than _is_reparse_point() and _readonly_uri uses immutable=1, so backups with uncheckpointed -wal sidecars list as integrity='ok' yet fail HTTP 422 on restore; create_backup does not run unexpected_schema_objects().
- **11. Expected Behaviour:** Backup filenames allow only safe [A-Za-z0-9._-] characters without reserved Windows device stems, leading/trailing dots/spaces, or colons; backup listing reflects exact restore usability and skips NTFS junctions.
- **12. Actual Behaviour:** probe_5_a10_07_backup_names accepted all 7 hostile names ('NUL'->'NUL.db', 'CON.db', 'COM1.db', 'good.db:hid'->'good.db:hid.db', 'backup.'->'backup..db').
- **13. Root Cause:** Validation checks only '/', '\\', '..', and Path.name equality; A10-07 remained unstarted in HANDOFF_PROMPT §3A.2.
- **14. Security / Reliability / User Impact:** Malicious/accidental filenames can create hidden NTFS alternate data streams, trigger Win32 reserved device behavior, or produce confusing restore 422 errors after listing 'ok'.
- **15. Reproduction Steps / Evidence:** probe_5_a10_07_backup_names verified all 7 invalid names passed _resolve_safe_backup_path without HTTPException.
- **16. Relevant Tests:** `code/tests/test_database.py; code/tests/test_data_integrity_api.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-07`
- **19. New or Previously Known:** Previously Known (A10-07 explicitly unfixed)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Restrict backup filenames to ^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$ with no '..' and reject Windows reserved stems (CON/PRN/AUX/NUL/COM1-9/LPT1-9); detect uncheckpointed -wal and NTFS junctions in list_database_backups().
- **22. Acceptance Criteria:** POST /database/backup and /database/restore return HTTP 400 for NUL, CON.db, COM1, good.db:hid, backup., leading/trailing spaces, creating zero files.
- **23. Suggested Verification:** Add parameterized invalid-backup-name tests in test_data_integrity_api.py.
- **24. Estimated Effort / Blocks Release:** Small (1-2 hours) · Blocks Release: **No**

### `AUD-SCAN-003` — Windows Defender CLI discovery prefers untrusted PATH via shutil.which (A10-11) & AV errors omit classification impact

- **1. Issue ID:** `AUD-SCAN-003`
- **2. Title:** Windows Defender CLI discovery prefers untrusted PATH via shutil.which (A10-11) & AV errors omit classification impact
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Storage Scanner Opt-In Host AV Probe
- **7. Exact File Path(s):** `code/usb_analyzer/storage_scanner/analyzer.py; code/usb_analyzer/storage_scanner/scanner.py`
- **8. Relevant Symbol(s):** `_find_windows_defender_cli, run_host_antivirus_scan, _Scanner._analyze`
- **9. Line Range(s):** `analyzer.py:862-936; scanner.py:841-874`
- **10. Description:** _find_windows_defender_cli calls shutil.which('MpCmdRun.exe') BEFORE checking canonical %ProgramFiles%\Windows Defender\MpCmdRun.exe and %ProgramData%\Microsoft\Windows Defender\Platform paths (A10-11). Additionally, Host AV timeouts/errors (only run when opt-in USB_ANALYZER_HOST_AV_SCAN_ENABLED=true) only append scan_notes without marking coverage incomplete or testing enabled-mode integration.
- **11. Expected Behaviour:** Trusted system directories (%ProgramFiles%, %ProgramData%\Microsoft\Windows Defender\Platform latest) are resolved strictly before (or instead of) PATH lookups; clamscan/MpCmdRun invocations are unit-tested.
- **12. Actual Behaviour:** shutil.which('MpCmdRun.exe') is evaluated first at analyzer.py:914; if a writable PATH entry contains MpCmdRun.exe, USB Analyzer executes it when opt-in host AV scan is enabled.
- **13. Root Cause:** Resolution order prioritizes PATH lookup over fixed OS installation paths.
- **14. Security / Reliability / User Impact:** Local PATH planting vulnerability when optional Host AV scanning is enabled; zero test coverage on actual enabled host_av_scan_enabled=True path.
- **15. Reproduction Steps / Evidence:** Source inspection of analyzer.py:913-918; coverage report shows analyzer.py:869-903 is 0% covered.
- **16. Relevant Tests:** `code/tests/test_storage_scanner.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `A10-11, ISS-FUT-01`
- **19. New or Previously Known:** Previously Known (A10-11 backlog; clamscan '--' fixed)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Remove/demote shutil.which('MpCmdRun.exe') behind canonical %ProgramFiles% / %ProgramData% platform checks (and similarly resolve clamscan from trusted locations if desired), and add mocked unit tests for host_av_scan_enabled=True.
- **22. Acceptance Criteria:** Defender resolution picks ProgramFiles/ProgramData over PATH-planted MpCmdRun.exe; unit tests cover MpCmdRun, clamscan '--', timeout, and threat exit code.
- **23. Suggested Verification:** Add host AV binary preference & mocked subprocess tests in test_storage_scanner.py.
- **24. Estimated Effort / Blocks Release:** Small (2 hours) · Blocks Release: **No**

### `AUD-SEC-005` — Legacy USB_ANALYZER_ALLOW_TESTSERVER=1 backdoor & __module__ test-awareness checks remain active (A10-10)

- **1. Issue ID:** `AUD-SEC-005`
- **2. Title:** Legacy USB_ANALYZER_ALLOW_TESTSERVER=1 backdoor & __module__ test-awareness checks remain active (A10-10)
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** API Host Middleware, Enforcement Status Probe & Mounted Volume Helper
- **7. Exact File Path(s):** `code/usb_analyzer/api/security.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/api/main.py`
- **8. Relevant Symbol(s):** `_is_testserver_allowed, _probe_cfgmgr32_status, _resolve_mounted_volumes, _HOST_HEADER_RE`
- **9. Line Range(s):** `security.py:72-74,151-168; enforcement.py:83; api/main.py:429`
- **10. Description:** 1) _is_testserver_allowed() still accepts legacy env var USB_ANALYZER_ALLOW_TESTSERVER=1 even when Settings.allow_testserver_origin=False (reproduced HTTP 200 with Host: testserver). 2) _probe_cfgmgr32_status() and _resolve_mounted_volumes() still branch behavior via __module__ inspection. 3) allow_dev_origins widens Host header ports to 5173/4173, and _HOST_HEADER_RE accepts zero-padded ports (08000).
- **11. Expected Behaviour:** Origin/Host allowances depend exclusively on typed Settings fields (no legacy raw os.environ backdoor), internal helpers avoid __module__ test magic, and dev origin ports do not widen Host validation.
- **12. Actual Behaviour:** probe_6 verified setting USB_ANALYZER_ALLOW_TESTSERVER=1 bypasses allow_testserver_origin=False; code contains __module__ checks at enforcement.py:83 & api/main.py:429.
- **13. Root Cause:** Backward-compatibility shim for USB_ANALYZER_ALLOW_TESTSERVER and monkeypatch helpers left after C2.
- **14. Security / Reliability / User Impact:** Unexpected environment inheritance bypasses Host validation; __module__ magic creates fragile coupling between production logic and mock paths.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: a10_10_legacy_env_testserver_status=200 when allow_testserver_origin=False.
- **16. Relevant Tests:** `code/tests/test_api.py; code/tests/test_api_security.py; code/tests/test_process_lifecycle.py`
- **17. Regression Test Exists:** No (test_process_lifecycle.py:453 only checks core/ service.py, missing api/security.py)
- **18. Previous Issue ID(s):** `A10-10`
- **19. New or Previously Known:** Previously Known (A10-10 partial fix)
- **20. Dependencies / Blockers:** Verify no test depends on legacy USB_ANALYZER_ALLOW_TESTSERVER before removing.
- **21. Recommended Correction:** Remove os.environ.get('USB_ANALYZER_ALLOW_TESTSERVER') from security.py:160, replace __module__ checks with explicit DI/args, and keep dev ports out of Host allowlist when API listens on api_port.
- **22. Acceptance Criteria:** Setting USB_ANALYZER_ALLOW_TESTSERVER=1 no longer disables Host validation when allow_testserver_origin=False; zero raw os.environ backdoors remain in security.py.
- **23. Suggested Verification:** Update test_api_security.py to assert USB_ANALYZER_ALLOW_TESTSERVER=1 alone yields HTTP 421.
- **24. Estimated Effort / Blocks Release:** Small (1-2 hours) · Blocks Release: **No**

### `AUD-SEC-006` — GET /capabilities writes directories/spool DB on disk, ACL Edge Fallbacks, & Global Notifier Singleton

- **1. Issue ID:** `AUD-SEC-006`
- **2. Title:** GET /capabilities writes directories/spool DB on disk, ACL Edge Fallbacks, & Global Notifier Singleton
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Capabilities Probe, Token ACLs & Notification Settings
- **7. Exact File Path(s):** `code/usb_analyzer/core/capabilities.py; code/usb_analyzer/core/config.py; code/usb_analyzer/service.py; code/usb_analyzer/core/windows_notifier.py`
- **8. Relevant Symbol(s):** `_probe_quarantine, _probe_event_queue_health, restrict_path_permissions, ensure_api_token, ensure_private_data_dir, send_desktop_notification`
- **9. Line Range(s):** `capabilities.py:959,1095; config.py:277,389-390; service.py:77,146-149; windows_notifier.py:51`
- **10. Description:** 1) GET /api/v1/capabilities violates read-only GET invariant by creating quarantine_dir (`mkdir`) and opening event_spool.db read-write (`OfflineEventSpool` DDL) when missing. 2) restrict_path_permissions returns silently if win32security ImportError occurs and icacls.exe is absent; ensure_private_data_dir suppresses PermissionError/OSError on data_dir; os.link loser returns existing token without verifying/tightening target ACLs. 3) windows_notifier reads global get_settings().disable_notifications singleton rather than per-app runtime settings; config.py only runs expanduser() when path.is_absolute() (missing '~/...').
- **11. Expected Behaviour:** GET /capabilities probes filesystem/spool paths read-only without creating missing directories or databases; ACL helper fails closed if neither win32security nor icacls is available; notifier respects runtime settings.
- **12. Actual Behaviour:** probe_6 verified caps_get_created_quarantine_dir=True on first GET /capabilities call.
- **13. Root Cause:** _probe_quarantine reuses directory initialization helper instead of checking parent writability read-only; capabilities.py instantiates OfflineEventSpool to count pending rows.
- **14. Security / Reliability / User Impact:** Unexpected filesystem mutations during GET health/capability probes and edge-case silent ACL degradation.
- **15. Reproduction Steps / Evidence:** probe_6_auth_ws_caps_lat: caps_get_created_quarantine_dir=True; source inspection of capabilities.py:959,1095, config.py:389-390, windows_notifier.py:51.
- **16. Relevant Tests:** `code/tests/test_capabilities_truth.py; code/tests/test_windows_notifier.py; code/tests/test_api_security.py`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-SEC-02, NEW-13b`
- **19. New or Previously Known:** New / Residual refinement
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Make _probe_quarantine and _probe_event_queue_health strictly read-only (`?mode=ro` if spool exists, `os.access` on existing/parent dir otherwise); fail closed if ACL backend missing on Windows; pass disable_notifications into notifier.
- **22. Acceptance Criteria:** GET /capabilities creates zero files or directories in a clean data_dir; tilde paths expand consistently.
- **23. Suggested Verification:** Add assertion in test_capabilities_truth.py that collect_system_capabilities leaves missing dirs/spool untouched.
- **24. Estimated Effort / Blocks Release:** Small (2-3 hours) · Blocks Release: **No**

### `AUD-PERF-001` — A11 /summary & /capabilities slowdown, unpooled SQLite probes, event-loop sync I/O, and static/dist CRLF gitattributes drift

- **1. Issue ID:** `AUD-PERF-001`
- **2. Title:** A11 /summary & /capabilities slowdown, unpooled SQLite probes, event-loop sync I/O, and static/dist CRLF gitattributes drift
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `PARTIAL`
- **6. Affected Component:** API Performance, Asyncio Event Loop Hygiene, Git Packaging
- **7. Exact File Path(s):** `code/usb_analyzer/api/main.py; code/usb_analyzer/core/capabilities.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/api/security.py; .gitattributes`
- **8. Relevant Symbol(s):** `_sync_policy_mode, _assess_monitor_liveness, _content_security_policy, isolate_file_to_quarantine, authenticate_websocket_connection, create_database_backup, restore_database_backup, lifespan, get_system_summary`
- **9. Line Range(s):** `api/main.py:322-335,565-615,633-658,829-885,890-908,1484-1495,1683-1755; capabilities.py:177-208,1054,1095; .gitattributes`
- **10. Description:** 1) /summary & /capabilities execute _sync_policy_mode -> refresh_shared_state opening extra unpooled SQLite connections; /capabilities double-parses service_pids.json, runs 3-4 psutil calls (incl. cmdline()), opens heartbeat DB + spool DB, and runs PRAGMA integrity_check; /summary loads up to 10,000 events + 10,000 quarantine rows into Python; frontend fires 11 parallel requests incl. verifyEventsIntegrity() on every refresh. 2) Sync file/DB calls remain inside async def handlers (_content_security_policy dist_index_path.stat() on every HTTP request, _sync_policy_mode on /quarantine, authenticate_websocket_connection, backup/restore path checks, lifespan purge_older_than). 3) .gitattributes converts static/dist HTML/JS/CSS to CRLF on Windows checkout, causing size/hash mismatch vs fresh Vite build.
- **11. Expected Behaviour:** /summary & /capabilities avoid redundant SQLite/psutil/10k-row scans; async routes offload blocking I/O and cache static CSP; tracked built dist assets preserve LF binary fidelity.
- **12. Actual Behaviour:** probe_6 measured /capabilities=44.07ms & /summary=16.41ms even on a 0-event DB; vite build comparison found CRLF vs LF diff on index.html (31B), JS (33B), CSS (1B).
- **13. Root Cause:** Additive Wave 1-2 features added per-request SQLite/process checks on hot polling paths without caching or SQL aggregation; .gitattributes did not mark dist/** eol=lf.
- **14. Security / Reliability / User Impact:** Under 1,250+ events and 11-request polls, UI refresh latencies compound into seconds (blocking A11 modal closes); Windows checkouts alter dist asset hashes.
- **15. Reproduction Steps / Evidence:** Source inspection + probe_6 timing + offline Vite build LF_NORMALIZED_MATCH=True vs raw SHA-256 diff.
- **16. Relevant Tests:** `code/tests/test_benchmarks.py; code/tests/test_e2e_browser.py`
- **17. Regression Test Exists:** No (no API latency regression or event-loop blocking test)
- **18. Previous Issue ID(s):** `A11-02, ISS-ARCH-02`
- **19. New or Previously Known:** Previously Known (A11-02 + residual ARCH-02 + new dist CRLF finding)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Aggregate summary recent telemetry/device states with SQL queries instead of fetching 10,000 records, debounce verifyEventsIntegrity() and PRAGMA integrity_check, read service_pids.json once in _assess_monitor_liveness, cache _content_security_policy() across requests unless file mtime changes cleanly off loop (or once at startup), offload sync calls in WS/quarantine/backup/lifespan, and add eol=lf rule for code/usb_analyzer/api/static/dist/** in .gitattributes.
- **22. Acceptance Criteria:** Zero sync DB/disk calls on asyncio event loop in hot routes; /summary with 10k rows responds <50ms; Windows checkout dist matches vite build byte-for-byte.
- **23. Suggested Verification:** Add asyncio loop-blocking guard & 10k-event /summary benchmark test in test_benchmarks.py; verify git checkout LF stability.
- **24. Estimated Effort / Blocks Release:** Medium (4-6 hours) · Blocks Release: **No**

### `AUD-FE-002` — Frontend WCAG 3:1 dark/light UI contrast failures, WCAG 2.5.3 Label-in-Name mismatches, mobile inert gap & reduced-motion Chart animation

- **1. Issue ID:** `AUD-FE-002`
- **2. Title:** Frontend WCAG 3:1 dark/light UI contrast failures, WCAG 2.5.3 Label-in-Name mismatches, mobile inert gap & reduced-motion Chart animation
- **3. Severity:** P2 - Medium
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_FAIL`
- **6. Affected Component:** Frontend CSS Contrast Tokens & Accessibility / UX Edge Cases
- **7. Exact File Path(s):** `code/frontend/src/styles/console.css; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/ActivityTimelineCard.tsx; code/frontend/src/components/OverviewSection.tsx; code/frontend/src/App.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/SettingsDialog.tsx`
- **8. Relevant Symbol(s):** `console.css checkbox/input/metric-bar tokens, CustomMenu ariaLabel, ActivityTimelineCard, #app-main-wrap, OverviewSection ShieldCheck, ScrollRegion`
- **9. Line Range(s):** `console.css:81-82,777,1038,2323-2351,2771,2853-2880; InspectionSection.tsx:456-470; WhitelistPolicyCard.tsx:51-70,84; App.tsx:519,611-617,1002,1030,1113; ActivityTimelineCard.tsx:65-118; OverviewSection.tsx:424-430,626; DeviceInspectionDialog.tsx:511`
- **10. Description:** 1) CSS contrast <3:1 for non-text UI components: dark checkbox fill/focus outline 2.07:1, unchecked border 2.01-2.28:1, form input borders 2.28-2.62:1, search border 1.23-1.27:1, dark metric bars 1.77-2.24:1, empty donut 2.21:1. 2) CustomMenu ariaLabel violates WCAG 2.5.3 Label-in-Name on Verdict and Policy menus. 3) #app-main-wrap lacks inert when mobile sidebar is open; WhitelistPolicyCard table and DeviceInspectionDialog <pre> lack tabIndex=0; ActivityTimelineCard Chart.js omits prefers-reduced-motion; InspectionSection/ActivityTimeline gliders lack ResizeObserver. 4) OverviewSection renders ShieldCheck icon on API Unreachable/Awaiting Data and keeps stale cached cap.sub when offline; App.tsx lacks pagination reset on purge and abort on analytics range change.
- **11. Expected Behaviour:** UI borders/controls/bars achieve >=3:1 contrast; CustomMenu accessible names start with visible labels; mobile overlay traps focus via inert; Chart.js honors prefers-reduced-motion; offline Overview shows honest icons/clear stale text.
- **12. Actual Behaviour:** Contrast calculations & component source inspection confirmed all listed defects.
- **13. Root Cause:** CSS theme polish and a11y fixes in Wave 1 focused on text contrast and 5 modal wrappers, missing secondary component contrast ratios and menus.
- **14. Security / Reliability / User Impact:** Reduced visibility in Dark Mode / low-vision accessibility barriers, voice-control Label-in-Name failures on CustomMenus, focus escape behind mobile drawer.
- **15. Reproduction Steps / Evidence:** Source inspection + WCAG relative luminance contrast calculations on console.css tokens.
- **16. Relevant Tests:** `code/tests/test_e2e_browser.py; code/frontend/src/App.test.tsx`
- **17. Regression Test Exists:** No
- **18. Previous Issue ID(s):** `ISS-OPT-01, ISS-UI-02, ISS-UI-05, NEW-13c`
- **19. New or Previously Known:** Previously Known (remaining sub-items from ISS-OPT-01 & NEW-13c)
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Adjust dark/light border and metric bar color tokens to >=3:1; align CustomMenu aria-labels with visible prefixes; bind inert on #app-main-wrap when mobileOpen; disable Chart.js animation when prefers-reduced-motion matches; fix offline Overview icon & subtext.
- **22. Acceptance Criteria:** Automated WCAG contrast assertions and Vitest/Playwright checks verify >=3:1 UI component contrast, Label-in-Name match, mobile inert focus containment, and reduced-motion charts.
- **23. Suggested Verification:** Verify CSS contrast via Playwright computed styles and add Vitest a11y assertions.
- **24. Estimated Effort / Blocks Release:** Small-Medium (4 hours) · Blocks Release: **No**

### `AUD-DOC-002` — Audit execution side-effect: read-only audit subagent invoked create_app() without env override, migrating local host DB v3 -> v4

- **1. Issue ID:** `AUD-DOC-002`
- **2. Title:** Audit execution side-effect: read-only audit subagent invoked create_app() without env override, migrating local host DB v3 -> v4
- **3. Severity:** P4 - Informational
- **4. Confidence:** Confirmed
- **5. Verification Status:** `VERIFIED_PASS`
- **6. Affected Component:** Local Host State / Audit Process Observation
- **7. Exact File Path(s):** `data/usb_analyzer.db; code/.env`
- **8. Relevant Symbol(s):** `ApiRuntime, create_app, EventStore.__init__, migrate_database`
- **9. Line Range(s):** `code/usb_analyzer/api/main.py:560-561; code/.env:2`
- **10. Description:** During initial repository audit exploration at 2026-12-07T17:41:57Z, subagent dd3efbf1 executed create_app() without explicit Settings/env isolation to enumerate FastAPI routes. Because code/.env sets USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db, create_app() opened the local host database and ran idempotent schema migration v3 -> v4 (creating empty event_chain_anchors table; existing 67 events, 21 audit_log, 2 whitelist, 1 scan rows preserved). Two subsequent guarded pytest runs (task-3889 & task-3895) confirmed zero test suite isolation leaks.
- **11. Expected Behaviour:** Read-only audit inspections should inspect FastAPI routes statically or pass Settings pointing to a scratch directory, leaving host data/usb_analyzer.db untouched.
- **12. Actual Behaviour:** Host data/usb_analyzer.db mtime updated to 2026-12-07T17:41:57.636Z and user_version migrated 3 -> 4; git tracked working tree remains clean and all row counts/data preserved.
- **13. Root Cause:** Running api_main.create_app() in a direct ad-hoc Python command picks up code/.env unless overridden.
- **14. Security / Reliability / User Impact:** Low/Informational on local workspace only (schema upgrade is backward-compatible v3->v4 and confirmed zero data loss; incidentally demonstrated live v3->v4 migration integrity on real host telemetry).
- **15. Reproduction Steps / Evidence:** Step 1 read-only check showed user_version=3 (2026-12-05); transcript check proved dd3efbf1 ran create_app() at 17:41:38Z matching mtime 17:41:57.636Z; guarded pytest runs task-3889 & task-3895 confirmed zero test suite DB leaks.
- **16. Relevant Tests:** `code/tests/conftest.py`
- **17. Regression Test Exists:** Yes (conftest.py & test_e2e_browser.py protect pytest runs cleanly)
- **18. Previous Issue ID(s):** `N/A`
- **19. New or Previously Known:** New Audit Observation
- **20. Dependencies / Blockers:** None
- **21. Recommended Correction:** Include a safety backup note if the operator needs a v3 copy (no code bug; create_app() worked as designed when invoked against code/.env).
- **22. Acceptance Criteria:** Documented transparently in 02_REPOSITORY_STATE_AND_METHOD.md and 19_AGENT_HANDOFFS_AND_TOOL_LOG.md.
- **23. Suggested Verification:** Verified zero test suite DB writes via sqlite3.connect hook in task-3889 and task-3895.
- **24. Estimated Effort / Blocks Release:** None (documentation note) · Blocks Release: **No**

---

## 3. Historical `ISS-*` Reconciliation (`49 / 49` Accounted)

| ID | Orig. Severity | Claim (`REMEDIATION_TRACEABILITY.md`) | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ISS-CRIT-01` | Critical | Fixed & Verified | `PARTIAL` | `AUD-SEC-003`, `AUD-HID-001` | Default balanced + startup console baseline enrollment resolved startup lockout; balanced includes HID category; however POST /devices/block still lacks confirm_console_hid (A10-04) and tracker cache/spoof gaps remain. |
| `ISS-CRIT-02` | Critical | Fixed & Verified | `VERIFIED_PASS` | — | expected_serials set across shared (VID, PID) entries verified passing in test_fingerprint.py and test_device_monitor.py. |
| `ISS-CRIT-03` | Critical | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | x64 ctypes signatures added and loop starts/stops cleanly, but wndproc/WM_INPUT path (57% module coverage) remains unexercised unless USB_ANALYZER_LIVE_HID_TESTS=1; tracker disconnect leak remains. |
| `ISS-CRIT-04` | Critical | Fixed & Verified | `VERIFIED_FAIL` | `AUD-LINUX-001` | Uses 0.5s polling (not pyudev/wake pipe), ignores hotplug permission_denied, permanently exits _read_loop on select() dead FD bug (L790-794), and has 0 Linux kernel execution. |
| `ISS-SEC-01` | Critical (Scope) | Delivered + Documented Scope Boundary | `PARTIAL` | `AUD-DOC-001` | SetupAPI speeds Windows discovery; capabilities.py Linux string fixed, but docs/CAPABILITY_MATRIX.md:31 still overclaims 'Linux Pre-Driver Port Authorization'; kernel pre-driver remains out of user-space scope. |
| `ISS-SEC-02` | High | Fixed & Verified | `PARTIAL` | `AUD-SEC-006` | O_EXCL fd write+DACL and in-memory token cache implemented (C3), but config.py:389-390 falls through silently if win32security & icacls both fail, os.link loser lacks ACL check, and data_dir PermissionError suppressed. |
| `ISS-SEC-03` | High | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | hDevice==0 software isolation works, but detect_spoofed_identity returns False for 'port:'/'bus:'/'synthesized:'/'a&b&c' serials and Session-0 string cites nonexistent 'desktop HID helper'. |
| `ISS-SEC-04` | Medium | Fixed & Verified | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | GET /auth/session read-only, POST launch-ticket+session, Host 421, SameSite=Strict, and failure-only rate limit implemented; WS cookie CSRF (A10-08), logout/revocation (A10-09), and legacy USB_ANALYZER_ALLOW_TESTSERVER=1 (A10-10) remain. |
| `ISS-FUNC-01` | High | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-SEC-002`, `AUD-SEC-001` | Unified DDL & NEW-02 commit-before-unlink fixed; however A10-12 reconcile arbitrary unlink, A10-01 forward-slash UNC bypass, and A10-02 Monitor C5 recorded-scan 403 break remain. |
| `ISS-FUNC-02` | High | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | SetupAPI CM_Get_Parent resolves USB parent and /devices/block|allow canonicalizes SCSI\DISK; however StorageScanService._scan block_threat, /storage/scan -> /quarantine C5, whitelist reconcile, and NTFS folder mounts remain broken. |
| `ISS-FUNC-03` | High | Fixed & Verified | `VERIFIED_PASS` | — | _probe_cfgmgr32_status skips enable when already started and detects disconnected/missing cleanly (Windows mocked & prior host logs; hardware pnputil test requires admin). |
| `ISS-FUNC-04` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-DOC-001` | 12s WhitelistDialog reset & Device/Clear/Settings/Backup modal error surfacing fixed; however phantom device_class still present, FileForensicDialog footer Close leaks isolateError, and InspectionSection matches '(unreadable)' sha256. |
| `ISS-FUNC-05` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DB-002`, `AUD-DB-003`, `AUD-PERF-001` | Staged backup restore + safety backup + v>4 check implemented and Settings confirms destructive actions; however A10-03 chain verification on restore, A10-07 backup filenames, and purge PDF/anchor issues remain. |
| `ISS-DET-01` | High | Fixed & Verified | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002` | Streaming 1 MiB sliding window, MS-OVBA decompression, ZIP bomb/ZipSlip, and 40 KiB ISO header fixed; however A10-06 TAR 1 TiB skip DoS, trailing corrupt TAR clean verdict, and SVI EXCLUDED->SAFE bypass remain. |
| `ISS-DET-02` | High | Fixed & Verified | `VERIFIED_PASS` | — | HEURISTIC_SCORE_CAP=79 + PE checks + WinVerifyTrust prevent bare PE from confirmed_malicious; KeystrokeDynamicsTracker gates medium/high alerts on cadence/is_robotic and rate. |
| `ISS-ARCH-01` | Medium | Fixed & Verified | `PARTIAL` | `AUD-SEC-001`, `AUD-SCAN-002`, `AUD-WIN-001` | SQLite policy_settings syncs mode, blocked_device_ids, console_hid, and monitor_heartbeat (though 1s cache TTL & StorageScanService manifests / BadUsbDetector trackers / Monitor->DB scan persistence remain split-brain). |
| `ISS-ARCH-02` | High | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | Most mutation routes use asyncio.to_thread + scan_mutex, but lifespan, WS auth, _content_security_policy().stat(), _sync_policy_mode in /quarantine, and backup/restore prechecks still run sync I/O on event loop. |
| `ISS-ARCH-03` | Low-Med | Fixed & Verified | `VERIFIED_PASS` | — | PEP 562 lazy __getattr__ / create_app factory eliminates import-time side effects (verified in test_api_security.py:652). |
| `ISS-PERF-01` | High | Fixed & Verified | `VERIFIED_PASS` | — | SetupAPI + cfgmgr32 enumeration and async check_and_reschedule_async implemented (unit tested; live WMI/SetupAPI fallback edge at windows.py:501 noted under AUD-WIN-001). |
| `ISS-PERF-02` | Low | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | SignatureEngine and 15s AV probe cached on ApiRuntime, but new process/heartbeat/DB checks keep /capabilities at 44.07ms empty DB and slower under load (A11). |
| `ISS-PERF-03` | Low | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | add_many + composite indexes + get_summary_counts implemented; /summary still loads 10,000 events & 10,000 quarantine rows for Python aggregation. |
| `ISS-REL-01` | Medium | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | Service lock + cmdline+create_time verification prevent duplicate monitor spawn and PID reuse; however _terminate_pid_tree still uses Windows TerminateProcess skipping graceful flush. |
| `ISS-REL-02` | Medium | Fixed & Verified | `VERIFIED_PASS` | — | Boot logs separated and mid-scan unplug sets cancelled=True / partially_scanned cleanly. |
| `ISS-REL-03` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-DB-003` | create_backup deletes WAL sidecars and restore_file commits RESTORED before unlinking .quar (fixing NEW-02); however delete_record unlinks before commit without lock and _reconcile_restoring lacks validation (A10-12). |
| `ISS-REL-04` | High | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | cfgmgr32 bitmask probe + exit codes 5/3010/1641 + EN/DE/FR/ES access-denied tokens fixed primary path; fallback _verify_device_state regex/tokens remain English-only. |
| `ISS-XPLAT-01` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | Zero real Linux kernel, udev, evdev, udisks2, or systemd execution performed; CI ubuntu-latest omits --extra linux. |
| `ISS-XPLAT-02` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | .service.in templates render paths cleanly and preserve EnvironmentFile precedence; install.sh rollback and schema < 3 check defects remain; never executed on Linux systemd. |
| `ISS-XPLAT-03` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | ReadWritePaths=/sys removed in templates; udisks2 0700 mount/scan/quarantine ACL constraint documented as unverified on desktop Linux. |
| `ISS-XPLAT-04` | Med-High | Fixed & Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | pyudev.Monitor wait_for_change, sys_path fix, dm-10 exact match, and probe_linux_discovery_capability implemented in code, tested with mocks only (no real Linux run; wait_for_change returns immediately if no monitor & no stop_event). |
| `ISS-DEP-01` | High | Implemented / Statically Verified (Host Limitation) | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | PowerShell/bash scripts, bootstrap fingerprint+rollback, and Inno script authored and AST/syntax checked, but schema < 3 checks & rollback gaps remain and real install/upgrade/uninstall never ran. |
| `ISS-DEP-02` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001` | start/stop .bat now source usb_analyzer_layout.cmd and stop Scheduled Tasks; however start .bat omits --since, install_service.ps1 produces unbracketed ::1 URL, and schema < 3 check persists. |
| `ISS-DEP-03` | Medium | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001`, `AUD-TEST-001` | Added bash -n, PS AST, LF check, wheel check; however ci.yml omits Python 3.11/3.12, '--extra linux', wheel install smoke test, and currently fails E2E at HEAD. |
| `ISS-UI-01` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Primary text/button AA ratios fixed, but Settings checkboxes (2.07:1), input borders (1.23-2.62:1), dark metric bars (1.77-2.24:1), and empty donut (2.21:1) still fail 3:1. |
| `ISS-UI-02` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | inert on collapsed <aside> & mobile opener focus return implemented; #app-main-wrap still lacks inert while mobile drawer is open. |
| `ISS-UI-03` | High | Fixed & Verified | `VERIFIED_PASS` | — | useRetainedValue keeps <dialog> mounted across close animation so dialog.close() restores focus cleanly (all 5 wrappers verified). |
| `ISS-UI-04` | High | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | ScrollRegion wraps main tables/dialogs with tabIndex=0; Settings backup row wraps; WhitelistPolicyCard & DeviceInspectionDialog <pre> still lack tabIndex=0. |
| `ISS-UI-05` | Low-Med | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002` | Search debounce/seq guard, 4401 renew, 1008 forbidden stop, and ToastStack popover fixed; CustomMenu Label-in-Name (WCAG 2.5.3) & handleRangeChange un-aborted fetch remain. |
| `ISS-DOC-01` | Medium | Fixed & Verified | `VERIFIED_FAIL` | `AUD-DOC-001` | README/docs lag behind HEAD: cite SameSite=Lax, SQLite v3/8 tables, 21 YARA rules, cross-drive restore, WS 1008 refresh, Pre-Driver Linux, deleted .service units, and omit bare-URL ticket note in README. |
| `ISS-DOC-02` | Low-Med | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | .env.example path hazard resolved via commented paths and tested; README still mixes code\.venv and .\venv, and 21 new Settings keys are undocumented in .env.example. |
| `ISS-MNT-01` | Low | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | Shared helpers extracted, but classify_event_verdict still hard-codes 'Isolated & Blocked' / 'Contained / Review' instead of using _BLOCK_ACTION_BY_STATUS. |
| `ISS-MNT-02` | Low | Fixed & Verified | `VERIFIED_PASS` | — | __version__ == 0.2.0 unified across package metadata and runtime; bare except Exception narrowed cleanly. |
| `ISS-MNT-03` | Medium | Fixed & Verified | `VERIFIED_FAIL` | `AUD-TEST-001` | Backend coverage reaches 81% (627 passed, 7 skipped) across non-E2E suite, but E2E fails, local Vitest unavailable, 5 HANDOFF vacuous tests + 32 bare pytest.raises remain, and detector.py stays 57%. |
| `ISS-OPT-01` | Low (Enh) | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Dark Mode theme system & FOUC script complete; remaining contrast <3:1 on checkboxes/bars/borders and missing Chart.js prefers-reduced-motion in ActivityTimelineCard. |
| `ISS-OPT-02` | Low (Enh) | Fixed & Verified | `VERIFIED_PASS` | — | ConfirmActionDialog wraps Purge/Restore, BackupResultDialog checks integrity, sound persists, >10k banner & backup truncation caption implemented. |
| `ISS-OPT-03` | Low (Enh) | Fixed & Verified | `VERIFIED_PASS` | — | pyproject.toml updated cleanly; uv lock --check resolved 77 packages exit 0. |
| `ISS-FUT-01` | Info (Opt) | Delivered + Documented Scope Boundary | `PARTIAL` | `AUD-SCAN-003` | clamscan '--' & honest capabilities implemented, but shutil.which('MpCmdRun.exe') precedence bug (A10-11) & 0% enabled-mode tests remain. |
| `ISS-FUT-02` | Info (Fut) | Delivered + Documented Scope Boundary | `ACCEPTED_LIMITATION` | `AUD-HID-001` | Session-0 DEGRADED telemetry works and interactive task mode is default; detector.py:540 text still refers to nonexistent desktop helper. |
| `ISS-FUT-03` | Info (Fut) | Delivered + Documented Scope Boundary | `ACCEPTED_LIMITATION` | `AUD-DOC-001` | Intentionally post-enumeration de-authorization; CAPABILITY_MATRIX.md:31 still mislabels it Pre-Driver. |
| `ISS-FUT-04` | Info (Fut) | Delivered + Documented Scope Boundary | `VERIFIED_PASS` | — | Pure-Python MS-CFB/OVBA decompression & Windows WinVerifyTrust Authenticode evidence implemented cleanly. |

---

## 4. Historical `NEW-*` Reconciliation (`20 / 20` Unique Identifiers Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `NEW-01` | P0 - Critical | `VERIFIED_PASS` | — | GET /auth/session is strictly read-only probe; launch requires POST /auth/launch-ticket -> POST /auth/session with one-time hashed ticket in #launch=. |
| `NEW-02` | P0 - Critical | `VERIFIED_PASS` | — | Commits RESTORING -> RESTORED before unlinking .quar and rolls back target without deleting .quar. |
| `NEW-03` | P0 - Critical | `PARTIAL` | `AUD-SEC-003`, `AUD-WIN-001`, `AUD-HID-001` | Startup baseline order, BALANCED HID category, & cadence gating fixed; however A10-04 confirm_console_hid, reconcile_whitelist_entry bugs, & Windows HID tracker leak remain. |
| `NEW-04` | P0 (Linux) | `PARTIAL` | `AUD-LINUX-001` | Fixed in source (passes sys_path directly & falls back to parent for flat bus fixtures); NOT verified on a real Linux kernel. |
| `NEW-05` | P0 - Critical | `PARTIAL` | `AUD-DB-002`, `AUD-DB-001`, `AUD-DB-003` | Staged verification + safety backup + atomic os.replace + 422 mapping fixed; however A10-03 chain verification, A10-07 filename validation, and A10-12 reconcile validation remain open. |
| `NEW-06` | P1 - High | `PARTIAL` | `AUD-FE-001` | 12s reset, .seg-glider ResizeObserver, and async loadConnected race fixed; dead device_class input/submit remains. |
| `NEW-07` | P1 - High | `PARTIAL` | `AUD-SEC-001`, `AUD-WIN-001`, `AUD-FE-001` | C5 recorded-scan quarantine & /devices/block|allow canonicalization added, but A10-02 broke Monitor -> DB recorded scans (403 on quarantine), StorageScanService block_threat passes raw SCSI\DISK, and VolumePresence is unused. |
| `NEW-08` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | Refactored across Windows & Linux scripts, but stale <3 schema checks, incomplete rollbacks, unbracketed ::1, & zero VM verification remain. |
| `NEW-08a` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | Layout file aligns %LOCALAPPDATA%, bootstrap fingerprints venvs, uninstall safely defaults IDNO; schema <3 check, incomplete rollback, --since omission & ::1 URL remain; ISCC/installer untested. |
| `NEW-08b` | P1 - High | `VERIFIED_PASS` | — | Sources usb_analyzer_layout.cmd and executes schtasks /End before service stop (requires elevation if tasks run elevated). |
| `NEW-08c` | P1 - High | `PARTIAL` | `AUD-DEPLOY-001` | .service.in templates render custom paths and remove /sys WritePaths; install.sh mutates env/conf before rollback & checks schema <3; never run on Linux. |
| `NEW-09` | P1 - High | `PARTIAL` | `AUD-DOC-001` | .env.example path hazard fixed (tested by test_deploy_static.py) & disable_notifications added to Settings; README still mixes .venv paths & .env.example omits 21 Settings fields. |
| `NEW-10` | P1 - High | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | Host 421 middleware, allow_dev_origins=False default, and safe ?toast_action= dialog-only flow fixed; legacy USB_ANALYZER_ALLOW_TESTSERVER=1, WS CSRF, and logout remain. |
| `NEW-10b` | P1 - High | `VERIFIED_PASS` | — | CORS/Origin strictly validated per C2 & allow_dev_origins defaults False. |
| `NEW-11` | P1 - High | `PARTIAL` | `AUD-WIN-001` | dm-10 exact match fixed in linux.py and missing target_dir returns clean 404/target_dir_missing; Windows NTFS folder mounts still fail _is_reparse_point & SYSTEMDRIVE. |
| `NEW-12` | P1 - High | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002`, `AUD-SCAN-003` | 1 MiB sliding window, MS-OVBA, HEURISTIC_SCORE_CAP=79, Authenticode & FileForensicDialog bindings fixed; A10-06 TAR DoS, trailing corrupt TAR clean, SVI EXCLUDED->SAFE, and A10-11 AV PATH remain. |
| `NEW-13` | P2 - Medium | `PARTIAL` | `AUD-WIN-001`, `AUD-PERF-001`, `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` | Most sub-items fixed; TerminateProcess, async loop I/O, contrast, and report/PDF/UI wording remain open. |
| `NEW-13a` | P1 - Medium | `PARTIAL` | `AUD-WIN-001`, `AUD-SEC-001` | Duplicate monitor lock, cmdline+create_time, policy_settings shared sync, & LOWER() session_allows fixed; TerminateProcess & Monitor->DB scan persistence remain. |
| `NEW-13b` | P1-P2 | `PARTIAL` | `AUD-PERF-001`, `AUD-HID-001`, `AUD-WIN-001` | Token mtime/size cache, O_EXCL write, & lazy app factory fixed; async loop I/O, spoof prefix bypass, English fallback pnputil, & Windows HID tracker leak remain. |
| `NEW-13c` | P2 - Medium | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` | ToastStack popover, 5 Modal wrappers, WS 4401/1008, Settings ConfirmActionDialog, & CSV whitespace fixed; refreshAll modal wait, phantom device_class, contrast, PDF/report overclaims & KPI mismatch remain. |

---

## 5. Security Review `A10-*` Reconciliation (`13 / 13` Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `A10-01` | P1 - High | `PARTIAL` | `AUD-SEC-002` | Backslash \\..., 8.3 names, Startup, and dangling junctions rejected; forward-slash UNC/admin shares (//127.0.0.1/c$/Windows) STILL bypass _is_non_local_windows_path & _is_protected, and frontend regex still admits \\server\share. |
| `A10-02` | P0/P1 | `PARTIAL` | `AUD-SEC-001`, `AUD-TEST-001` | Public POST /events no longer writes file_scans/file_analyses (forged C5 blocked), BUT legitimate Monitor scans also go through POST /events and now fail persistence, breaking /storage/results, C5 quarantine, & test_e2e_browser.py:465. |
| `A10-03` | P1 - High | `PARTIAL` | `AUD-DB-002` | Triggers & views rejected cleanly via unexpected_schema_objects; HOWEVER verify_chain() is NOT called or surfaced on restore (HTTP 200 on broken chain reproduced) and foreign base tables are allowed. |
| `A10-04` | P1 - High | `VERIFIED_FAIL` | `AUD-SEC-003` | Unimplemented: operator_action=True bypasses protect_initial_console_hid and executes OS block immediately on enrolled keyboard. |
| `A10-05` | P1 - High | `VERIFIED_PASS` | — | Fixed in 1cf3b4d: SlidingWindowRateLimiter tracks failed auth proofs only; reproduced valid token & launch-ticket getting 200 after 35 failed 429s. |
| `A10-06` | P1 - High | `VERIFIED_FAIL` | `AUD-SCAN-001` | Unfixed: _inspect_tar uses tarfile r|* tf.next() seeking without Deadline/size guard (12.18s overrun on 64 MiB .tar.gz vs 0.05s budget) and trailing corrupt TAR headers after a valid entry classify 'clean'. |
| `A10-07` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DB-003` | Unfixed: NUL, CON.db, COM1.db, good.db:hid, backup., backup.db. all accepted by _resolve_safe_backup_path. |
| `A10-08` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: WS upgrade accepts cookie alone without CSRF token and streams Telemetry connected event. |
| `A10-09` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: no logout route or revocation list; renewed old cookies stay valid until expires_at. |
| `A10-10` | P2 - Medium | `PARTIAL` | `AUD-SEC-005` | PYTEST_CURRENT_TEST removed, but legacy USB_ANALYZER_ALLOW_TESTSERVER=1 still bypasses allow_testserver_origin=False (reproduced 200) & __module__ branches remain. |
| `A10-11` | P2 - Medium | `VERIFIED_FAIL` | `AUD-SCAN-003` | clamscan '--' fixed, but _find_windows_defender_cli still calls shutil.which('MpCmdRun.exe') first at line 914. |
| `A10-12` | P0 - Critical | `VERIFIED_FAIL` | `AUD-DB-001` | Unfixed: reproduced deletion of external file outside quarantine_dir when a restoring DB row points outside vault. |
| `A10-13` | P2 - Medium | `VERIFIED_PASS` | — | Fixed in 0e4c7cb: zero literal bidi chars (uses \N{RIGHT-TO-LEFT OVERRIDE}), Bandit -r usb_analyzer -ll passes exit 0 with 0 Medium/High issues. |

---

## 6. Acceptance Review `A11-*` Reconciliation (`12 / 12` Accounted)

| ID | Severity | Independent Status | Linked `AUD-*` | Evidence Summary |
| :--- | :--- | :--- | :--- | :--- |
| `A11-01` | P1 - High | `VERIFIED_FAIL` | `AUD-FE-001`, `AUD-TEST-001` | Every modal handler still awaits refreshAll() before onClose(); E2E currently fails at line 465 from A10-02 regression. |
| `A11-02` | P2 - Medium | `PARTIAL` | `AUD-PERF-001` | Capabilities=44.07ms, Summary=16.41ms on 0-event DB, but redundant SQLite connects, 3-4 psutil calls, and 10k-row reads persist. |
| `A11-03` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | README.md:30 still claims 'HttpOnly; SameSite=Lax cookie'. |
| `A11-04` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | README.md, ARCHITECTURE.md, CAPABILITY_MATRIX.md, SECURITY_THREAT_MODEL.md, TROUBLESHOOTING.md all cite v3/8 tables. |
| `A11-05` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs cite 21 rules (18+3), 36 KiB header, 5 MiB tail vs 23 rules (20+3), 40 KiB header, 1 GiB sliding window. |
| `A11-06` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs still say 'cross-drive' and 'unlinks before committing'; code requires validated local target_dir & commits before source unlink. |
| `A11-07` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | CAPABILITY_MATRIX.md:31 still claims 'Linux Pre-Driver' contradicting capabilities.py post-enumeration wording. |
| `A11-08` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | CAPABILITY_MATRIX.md:33 cites usb-analyzer-api.service instead of *.service.in & usb-analyzer.env.in. |
| `A11-09` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | 3 docs claim WS 1008 triggers refresh; code uses 4401 for auth renewal and 1008 for policy violation. |
| `A11-10` | P3 - Low | `VERIFIED_FAIL` | `AUD-DOC-001` | Docs retain legacy point-in-time timings & README:30 lacks bare-URL launch-ticket note. |
| `A11-11` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001` | common.py:190,192,315 & incident_pdf.py:809 still emit 'Isolated & Blocked', 'Contained / Review', 'Standard peripheral verified', 'Ports isolated'. |
| `A11-12` | P2 - Medium | `VERIFIED_FAIL` | `AUD-DOC-001`, `AUD-FE-001` | InspectionSection.tsx:152 ('Verified and authorized peripherals'), App.tsx:1379/ThreatAlertDecisionDialog.tsx:109 ('Real-Time Threat Decision'), and pushToast misleading defaults persist. |

# 05 — Independent Security & Threat Model Reassessment

## 1. Security Invariants Audit (Section 9)

Every mandatory invariant from Section 9 was audited across source code, runtime configuration, and isolated probes:

| Invariant | Required Behaviour | Verdict at `c1f5693` | Evidence & Exceptions |
| :--- | :--- | :---: | :--- |
| **Scan default** | Scanning must be read-only by default | `VERIFIED_PASS` | `scanner.py`/`signatures.py`/`analyzer.py` open files `"rb"`, `SpooledTemporaryFile` auto-closes; `service.py:437-438` `deleted_threats=[]`, `quarantined_threats=[]`; `host_av_scan_enabled=False` default (Defender `-DisableRemediation`, ClamAV `--no-summary --infected`). |
| **Permanent deletion** | No automatic permanent deletion of user files | `VERIFIED_FAIL` | Normal scan never deletes files and quarantine is explicit, **HOWEVER `QuarantineVault.reconcile()` (`quarantine.py:1266-1311`, `AUD-DB-001`/`A10-12`) deleted an external file outside `quarantine_dir` when a `restoring` row pointed outside the vault**. |
| **Quarantine** | Recoverable with clear state transitions | `PARTIAL` | `NEW-02` fixed `quarantine_file()` & `restore_file()` commit-before-unlink; **gap:** `delete_record()` (`1130`) unlinks `.quar` before `_transition` commit without vault locking (`AUD-DB-001`), and C5 post-block monitor scan persistence broke (`AUD-SEC-001`). |
| **Scan failure** | Must never silently become a `clean` result | `VERIFIED_FAIL` | `scan_file_detailed` & corrupt ZIP fixed; **failures remain:** corrupt trailing TAR headers after >=1 valid entry classify **`clean`** (`AUD-SCAN-001`), nested `System Volume Information` triggers **`SAFE`/`Verified Clean`** (`AUD-SCAN-002`), and entry `stat()`/`_is_reparse_point` `OSError` (`scanner.py:604-607`) leaves `classification="clean"`. |
| **Archive extraction** | Must be resource-bounded | `VERIFIED_FAIL` | ZIP EOCD/ratio/ZipSlip bounded cleanly (`signatures.py:1073-1196`), **but `_inspect_tar` (`1198-1270`, `A10-06`) calls `tarfile` `r|*` `tf.next()` seeking without `Deadline`/size caps (`12.18s` on `0.05s` budget)** and global `members_scanned` isn't bounded across nested 0-byte archives. |
| **HID detection** | Weak heuristics must not auto-lock keyboards | `PARTIAL` | `Tracker` gates blocks on cadence/`is_robotic` + `BALANCED` HID category; **gaps:** `POST /devices/block` lacks `confirm_console_hid` (`A10-04`/`AUD-SEC-003`), `detect_spoofed_identity` skips `"port:"`/`"a&b&c"` serials, and Windows tracker keys never evict on disconnect (`AUD-HID-001`). |
| **Input logging** | No plaintext keystroke logging | `VERIFIED_PASS` | `WindowsRawInputBackend`, `LinuxEvdevBackend`, and `KeystrokeDynamicsTracker` hash scancodes/ev codes immediately with 16-byte ephemeral `secrets.token_bytes` salts; only timing/diversity stats are emitted. |
| **Authentication** | Sensitive operations must be protected | `PARTIAL` | `GET /auth/session` read-only (`NEW-01`), launch-ticket/CSRF/`SameSite=Strict`, `Host` 421, and failure-only rate limit (`A10-05`) work; **gaps:** WS cookie auth lacks CSRF (`A10-08`), no logout/revocation (`A10-09`), legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` honored (`A10-10`). |
| **HTTP GET** | Must not silently mutate application state | `VERIFIED_FAIL` | Auth GET endpoints (`GET /auth/session`, `?toast_action=`) fixed; **however `GET /api/v1/capabilities` creates missing `quarantine_dir` on disk (`capabilities.py:959`) and opens `event_spool.db` read-write (`capabilities.py:1095`, `AUD-SEC-006`)**. |
| **Restore** | Validate targets and preserve recoverability | `VERIFIED_FAIL` | Backslash `\\` UNC & Startup dirs blocked, **but forward-slash `//127.0.0.1/c$/Windows` bypasses both `_is_non_local_windows_path` & `_is_protected` (`A10-01`/`AUD-SEC-002`), frontend admits `\\` UNC, and DB restore ignores SHA-256 chain (`A10-03`/`AUD-DB-002`)**. |
| **Event integrity** | Decisions must not rely on forged public events | `PARTIAL` | Public `POST /events` no longer writes `file_scans`/`file_analyses` (`A10-02` security goal passed), **but broke legitimate Monitor scans (`AUD-SEC-001`), forged `scan.completed` still alters `/summary` & PDF reports, `verify_chain()` isn't run on restore (`A10-03`), and `audit_log` has no hash chain**. |
| **Enforcement** | UI status must reflect actual enforcement state | `PARTIAL` | Dry-run & `block_requires_elevation` fixed in `/devices/block`; **gaps:** `/api/v1/summary` omits `enforcement_status` (`status.ts` collapses `"Isolated"`/`reboot`/`pending`/`unavailable` into `"unverified"`), `reports/common.py` & `incident_pdf.py` still overclaim `"Isolated & Blocked"` / `"Ports isolated"`. |
| **Privileges** | Required privileges identified honestly | `VERIFIED_PASS` | Windows non-admin elevation requirements and Linux `usb_analyzer`/`input` group requirements are surfaced accurately in `capabilities.py`. |
| **Platform support** | Unsupported capabilities disclosed | `PARTIAL` | `capabilities.py` is honest, **but `docs/CAPABILITY_MATRIX.md:31` still overclaims `"Linux Pre-Driver Port Authorization"`** (`AUD-DOC-001`). |
| **Error handling** | Failures visible, logged, classified cleanly | `PARTIAL` | Most API/UI dialogs surface errors; **gaps:** `FileForensicDialog` footer closes leak stale `isolateError`, `service.py:77`/`config.py:389-390` suppress ACL/dir edge errors, `windows.py:501` swallows `GetLastError()==0`, `scanner.py:604` entry errors leave `clean`. |

---

## 2. Independent Reassessment of All 13 Security Review `A10-*` Findings

| ID | Claimed Status in `HANDOFF_PROMPT` | Independent Verdict at `c1f5693` | Probe / Source Proof |
| :--- | :--- | :---: | :--- |
| **`A10-01`** | Claimed Fixed (`0e4c7cb`) | **`PARTIAL`** (`VERIFIED_FAIL` on forward-slash UNC + frontend) | `quarantine.py:152` checks `text.startswith("\\\\")` only; `"//127.0.0.1/c$/Windows"` returned `_is_non_local=False` and `_is_protected=False`. `QuarantineConfirmDialog.tsx:40` still permits `^\\\\[^\\]+\\[^\\]+`. (`\\?\`, `\\.\`, backslash UNC, Startup, 8.3 short names blocked cleanly.) |
| **`A10-02`** | Claimed Fixed (`c3f77a3`) | **`PARTIAL`** (`P0` Regression `AUD-SEC-001`) | Forged `POST /events` blocked from `file_scans`/`file_analyses`, **but** Monitor `StorageScanService` ALSO sends `scan.completed` via `POST /events` (`ApiEventClient`), breaking Monitor `/storage/results`, C5 quarantine (`403`), and `test_e2e_browser.py:465`. |
| **`A10-03`** | Trigger/View Fixed (`7864240`); follow-up open | **`PARTIAL`** (`AUD-DB-002`) | `unexpected_schema_objects` rejects `TRIGGER`/`VIEW` (`migrations.py:162-169`, ignores extra tables); **`verify_chain()` is NOT called on restore**, returning `HTTP 200 integrity="ok"` on tampered hash chains (`probe_4`). |
| **`A10-04`** | Open backlog (`§3A.4`) | **`VERIFIED_FAIL`** (`AUD-SEC-003`) | `POST /devices/block` (`api/main.py:1082`) hardcodes `operator_action=True`, bypassing `protect_initial_console_hid` without confirmation (`probe_final`: `HTTP 200`, invokes blocker immediately with post-facto warning). |
| **`A10-05`** | Claimed Fixed (`1cf3b4d`) | **`VERIFIED_PASS`** | `api/main.py:722-778` meters failed auth proofs only; after 35 failed requests (`429`), valid API token & `/auth/launch-ticket` both succeeded `HTTP 200` (`probe_6`). |
| **`A10-06`** | Open backlog (`§3A.1`) | **`VERIFIED_FAIL`** (`AUD-SCAN-001`) | `signatures.py:1198-1270` `_inspect_tar` relies on `tarfile r|*` `tf.next()` seeking with zero chunk deadline/size checks (`12.179s` elapsed on bounded 64 MiB `.tar.gz` with `0.05s` budget), and trailing corrupt TAR headers after valid member classify **`clean`**. |
| **`A10-07`** | Open backlog (`§3A.2`) | **`VERIFIED_FAIL`** (`AUD-DB-003`) | `api/main.py:434-463` `_resolve_safe_backup_path` accepted `NUL`, `CON.db`, `COM1.db`, `good.db:hid`, `good:hid.db`, `backup.`, `backup.db.` (`probe_5`). |
| **`A10-08`** | Open backlog (`§3A.5`) | **`VERIFIED_FAIL`** (`AUD-SEC-004`) | `security.py:676-680` accepts WS `SESSION_COOKIE_NAME` alone with zero CSRF binding (`probe_6`: `ws_cookie_without_csrf_type="connected"`). |
| **`A10-09`** | Open backlog (`§3A.5`) | **`VERIFIED_FAIL`** (`AUD-SEC-004`) | No `/auth/logout`, no server-side revocation store, and `renew_session()` leaves old cookies valid until `expires_at` unless `.api_token` rotates. |
| **`A10-10`** | Backlog (`§3A.5`) | **`PARTIAL`** (`AUD-SEC-005`) | `PYTEST_CURRENT_TEST` detection removed (`VERIFIED_PASS`), **but** legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` still disables Host check (`security.py:160`, `probe_6` `200 OK`) and `__module__` checks remain in `enforcement.py:83` / `api/main.py:429`. |
| **`A10-11`** | Backlog (`§3A.5`) | **`VERIFIED_FAIL`** (`AUD-SCAN-003`) | `clamscan --` separator added (`analyzer.py:883`), **but `_find_windows_defender_cli` (`914`) still runs `shutil.which("MpCmdRun.exe")` before ProgramFiles/ProgramData**. |
| **`A10-12`** | Backlog (`§3A.5`) | **`VERIFIED_FAIL`** (`AUD-DB-001`) | `_reconcile_restoring` & `_reconcile_pending` (`quarantine.py:1229-1311`) execute `lstat` & `_unlink_file` on unvalidated SQLite `quarantine_path`; **`probe_4` proved external file deletion outside `quarantine_dir` on `reconcile()`**. |
| **`A10-13`** | Fixed in `0e4c7cb` | **`VERIFIED_PASS`** | Zero literal Bidi chars under `code/usb_analyzer/`; `bandit -r usb_analyzer -ll` exits `0` (`0` Medium/High issues). |

---

## 3. Threat Model & Scope Honesty Assessment

- **What User-Space Controls Genuinely Provide:** Authenticated local dashboard (one-time SHA-256-hashed launch ticket in `#launch=`, `HttpOnly; SameSite=Strict`, HMAC CSRF, Host `421`, failure-only rate limit); read-only USB file scanning (`1 MiB` sliding windows, MS-OVBA macro extraction, `23` YARA-X rules, `7` IOCs); crash-safe reversible quarantine (`O_EXCL` + SHA-256 + commit-before-unlink); hashed BadUSB cadence telemetry without keylogging; and SQLite WAL backups + event hash chains.
- **Architectural Boundaries That Must Be Stated Honestly:**
  1. **No Pre-Driver Hardware Blocking:** Both Windows (SetupAPI/PnP `~29ms`) and Linux (`udev`/sysfs `authorized=0`) act post-enumeration unless external kernel drivers (`WDK` KMDF/UMDF/minifilter) or `usbguard`/`authorized_default=0` are deployed (`docs/CAPABILITY_MATRIX.md:31` violates this).
  2. **Not a Full Antivirus:** `7` static hash IOCs and `20` USB YARA rules plus heuristics (`cap 79`) cannot substitute for kernel AV/EDR; `System Volume Information` exclusion (`AUD-SCAN-002`) and TAR DoS/corruption (`AUD-SCAN-001`) currently weaken scanner trust.
  3. **Local Admin / Root Elevation Required for Blocking:** Standard-user Windows/Linux sessions operate in visibility/software-quarantine mode; Session-0 Windows tasks lose desktop Raw Input visibility (`DEGRADED`).

# 06 — Database Integrity, Recovery, Quarantine, and Reports Audit

## 1. Schema v4 & Migrations (`core/migrations.py`, `core/database.py`)

- **Schema Version:** `SCHEMA_VERSION = 4` (`migrations.py:36`).
- **Tables (`9`):** `events`, `whitelist`, `session_allows`, `policy_settings`, `quarantine_records` (expanded with `state_changed_at`, `source_removed`, `restore_target`, `last_error`, `scan_id`, `file_analysis_id`, `authorization`), `file_scans`, `file_analyses`, `audit_log`, `event_chain_anchors` (`event_id`, `anchored_prev_hash`, `deleted_count`, `last_deleted_event_id`, `reason`, `audit_id`, `created_at`).
- **Observed Schema Migration on Real DB (`AUD-DOC-002`):** `v3 -> v4` migration on host `data/usb_analyzer.db` (`67` events, `21` audit logs, `1` scan, `3` file analyses, `2` whitelist) preserved every row non-destructively.

### Integrity & Data-Design Findings (`AUD-DB-002`)
1. **`_backfill_event_hashes()` Hash-Chain Laundering (`migrations.py:184-225`):** When migrating legacy DBs (`< v3`), if any `events` row has `record_hash IS NULL` (including tampered backups with one row nulled), `_backfill_event_hashes` recomputes and overwrites `prev_hash` and `record_hash` from that row onward.
2. **Retention Purge + Chain Anchors (`database.py:641-721`):** `purge_older_than(days)` deletes expired events and writes `anchored_prev_hash = row["prev_hash"]` blindly (`669-670`) **without verifying that the link being cut was valid**. Pre-existing middle-row deletions get silently anchored into `valid=True` (`anchored_gaps` incremented). Furthermore, `EventsIntegrityResponse` (`schemas.py:126-131`) drops `anchored_gaps`, `errors`, and `first_broken_id`; `POST /system/retention/purge` (`api/main.py:1831`) writes a redundant second `audit_log` entry; and `EventStore.clear()` (`723-728`) empties `events` without clearing `event_chain_anchors`.
3. **Zero Foreign Keys Despite `PRAGMA foreign_keys = ON`:** `sqlite_connection()` (`migrations.py:95`) enables foreign keys, yet zero tables declare `REFERENCES` constraints. `DatabaseBackupManager` raw `sqlite3.connect` calls omit `PRAGMA foreign_keys = ON`.
4. **`audit_log` Unchained:** `audit_log` (`migrations.py:384-399`) has no `prev_hash`/`record_hash` chain and no integrity verifier.

---

## 2. Backup, Listing & Restore Pipeline (`NEW-05`, `C6`, `A10-03`, `A10-07`)

### Positives Verified (`VERIFIED_PASS` parts)
- **`create_backup()` (`database.py:1109-1159`):** Online SQLite `backup()` into `.tmp`, converts `PRAGMA journal_mode=DELETE`, fsyncs, verifies read-only (`integrity_check=="ok"`, `user_version`, `missing_schema_objects`), atomically promotes via `os.replace`, and unlinks `-wal`/`-shm` sidecars (`ISS-REL-03` resolved for backup creation).
- **Staged Restore & Rollback (`database.py:1167-1377`):** `restore_backup_detailed()` validates candidate read-only (`lstat`, rejects symlinks/reparse `0x400`, checks `SQLite format 3`, rejects uncheckpointed `-wal`, enforces `0 <= user_version <= 4`, rejects `TRIGGER`/`VIEW` via `unexpected_schema_objects`), checks free space, stages temp DB, migrates & checkpoints staged copy, takes a pre-restore safety backup, replaces via `os.replace`, verifies post-replace, and rolls back on failure. `InvalidBackupError` maps cleanly to `HTTP 422` (`api/main.py:1788-1800`), `DatabaseLockedError` to `423`, `InsufficientStorageError` to `507`.

### Critical/Medium Failures Verified
1. **`A10-03` Follow-Up Unfixed (`AUD-DB-002`):** Neither `DatabaseBackupManager.restore_backup_detailed()` nor `POST /database/restore` calls `verify_chain()`, nor does `RestoreReport`/`DatabaseRestoreResponse` expose event-chain status. Probe `probe_4` restored a tampered-chain backup (`tampered_chain.db`) returning **`HTTP 200 {"status":"ok", "integrity":"ok"}`**, while subsequent `GET /events/integrity` reported `valid=False`. Moreover, `unexpected_schema_objects` (`migrations.py:162-169`) checks `type IN ('trigger', 'view')` only, allowing unknown base/virtual `table` entries.
2. **In-Process-Only Restore Lock (`api/main.py:1761`):** `store.write_lock()` synchronizes `EventStore` only; it does not lock `WhitelistStore`, `QuarantineVault`, or detached Monitor processes between `_checkpoint_live()` and `_replace_live()`.
3. **`A10-07` Unfixed Backup Filenames (`AUD-DB-003`):** `_resolve_safe_backup_path` (`api/main.py:434-463`) accepted `NUL` (`NUL.db`), `CON.db`, `COM1.db`, `good.db:hid` (`good.db:hid.db`), `good:hid.db`, `backup.` (`backup..db`), and `backup.db.` (`backup.db..db`) in `probe_5`. `list_database_backups` (`api/main.py:1660`) uses `is_symlink()` (misses NTFS junctions) and marks `-wal` backups `"ok"` (`&immutable=1`) even though restore rejects them with `422`. `create_backup` also skips `unexpected_schema_objects()`.

---

## 3. Quarantine Vault State Machine & Path Hardening (`NEW-02`, `A10-01`, `A10-12`, `C1`, `C5`)

### Fixed State Machine Mechanics
- **`isolate_file()` (`quarantine.py:668-872`) & `restore_file()` (`932-1105`) — `VERIFIED_PASS` for `NEW-02`:** Commits `PENDING`, writes `<id>.quar.partial` via `O_EXCL | O_CREAT` + fsync, verifies SHA-256, `os.replace`, re-verifies SHA-256, commits `QUARANTINED`, then deletes source. On restore: verifies `.quar` SHA-256, commits `RESTORING`, writes `.qrestore` (`O_EXCL` + fsync), verifies, moves non-clobberingly, commits `RESTORED` with retry, and **only after commit** unlinks `.quar`.

### Remaining Critical/High Defects
1. **`AUD-DB-001` (`A10-12`) Arbitrary External Delete in `reconcile()`:** `_reconcile_restoring()` (`1266-1311`) and `_reconcile_pending()` (`1229-1264`) read `rec.quarantine_path` and `rec.restore_target` from SQLite without verifying containment inside `quarantine_dir` or calling `_validate_restore_dir`. In `probe_4`, inserting a `status='restoring'` record pointing `quarantine_path` outside `quarantine_dir` caused `vault.reconcile()` to delete the external file permanently. Meanwhile, `delete_record()` (`1130`) still unlinks `.quar` *before* `_transition -> DELETED` with no concurrency lock against `restore_file()`.
2. **`AUD-SEC-002` (`A10-01`) Forward-Slash UNC Bypass & Frontend Mismatch:** `_is_non_local_windows_path()` (`quarantine.py:150-152`) checks `text.startswith("\\\\")` only. `//127.0.0.1/c$/Windows`, `//localhost/admin$/System32`, and `//?/UNC/127.0.0.1/c$/Windows` evaluate `_is_non_local=False` and `_is_protected=False` against `C:\Windows` (`probe_2`, `probe_final`). Frontend `QuarantineConfirmDialog.tsx:40` still permits `\\server\share` client-side.
3. **`AUD-SEC-001` & `AUD-WIN-001` Break `C5` Recorded-Scan Quarantine:** Because Monitor `StorageScanService` events go through `POST /events` (which stopped writing `file_scans`/`file_analyses` per `A10-02`), and UASP `/storage/scan` saves `SCSI\DISK` while `/quarantine` canonicalizes to `USB\VID_...`, `C5` recorded-scan authorization fails `HTTP 403` (`probe_1`).
4. **`VolumePresence` Dead Contract (`contracts.py:184-190`):** Exported in Python and TypeScript, never computed or returned anywhere.

---

## 4. Reports & Incident PDF (`A11`, `reports/common.py`, `reports/incident_pdf.py`)

- **CSV Neutralization (`common.py:535-559`):** Neutralizes leading `=`, `+`, `@`, non-numeric `-`, `\t`, `\r`, `\n`, and embedded `\r`/`\n` (tested in `test_report_and_contract_integrity.py`). **Gap:** `;` is not escaped (semicolon CSV locale injection), nor leading `\v`/`\f` without formula triggers.
- **Persistent Overclaims (`AUD-DOC-001` / `A11-11`):**
  - `reports/common.py:190` `classify_event_verdict()` emits `"Blocked (Elevate for PnP Disable)"` when `blocked is False` and `"Isolated & Blocked"` when `blocked` is omitted; `:192` emits `"Contained / Review"` (ignoring `_BLOCK_ACTION_BY_STATUS`).
  - `reports/common.py:315` `_summarize_single_device()` fallback emits `"Standard peripheral verified"` without verification evidence.
  - `reports/incident_pdf.py:809` hardcodes `"Ports isolated"` under `BLOCKED` KPI count, AND `api/main.py:1955-1962` pairs full-DB `store.count()` in `"EVENTS & SCANS"` alongside 500-event window KPIs (`CONNECTED`, `CRITICAL ALERTS`, `Scans`, `Flagged`, `BLOCKED`, chart) with zero window label.

# 07 — USB Device Discovery, UASP Identity, HID/BadUSB, and Policy Enforcement Audit

## 1. Windows Device Discovery, SetupAPI, UASP & Volume Mapping

### Verified Improvements (`ISS-PERF-01`, `ISS-FUNC-03`)
- `_NativeSetupApiBackend` (`windows.py:257-783`) enumerates `("USB", "USBSTOR", "SCSI", "HID")` using SetupAPI + `CM_Get_Parent` (`_MAX_ANCESTOR_HOPS = 8`), falling back explicitly to `_collect_wmi_inventory()` when `InventoryStatus` is `API_UNAVAILABLE`, `ACCESS_DENIED`, `DEVICE_QUERY_FAILED`, or `PARTIAL` (`windows.py:1369-1410`), and raising `InventoryEnumerationError` (`1429-1434`) to prevent false unplug floods in `monitor.py`.
- `api/main.py:352-358` stores `runtime.last_inventory_error` for `/capabilities`.
- `_probe_cfgmgr32_status` (`policy/enforcement.py:27-106`) prevents spurious `Code 50` errors by detecting `"started"` before calling `pnputil /enable-device`.

### Remaining Windows & UASP Defects (`AUD-WIN-001`)
1. **Uncanonicalized Auto-Block on UASP Drives (`storage_scanner/service.py:531-532`):** `DeviceMonitor._schedule_storage_scans` schedules `StorageScanService` using child volume ID (`SCSI\DISK...` for UASP, `USBSTOR\...` for Mass Storage). `StorageScanService._scan` invokes `policy_engine.block_threat(device_id=device_id, ...)` **without canonicalizing `SCSI\DISK...`**, causing `WindowsPnpUtilBlocker` (`enforcement.py:333-336`) to fail with `EnforcementStatus.UNAVAILABLE`.
2. **Quarantine C5 UASP ID Mismatch (`api/main.py:399, 415, 1361, 1492` vs `quarantine.py:625`):** `POST /storage/scan` persists `file_scans.device_id` as `SCSI\DISK...`, whereas `POST /quarantine` runs `_ensure_enforceable_device_id()`, overwriting `req.device_id` to parent `USB\VID_...` when live (`_find_recorded_analysis` fails matching `SCSI\DISK...`), or returning HTTP `400` once blocked because the child devnode vanished and `windows.py:982-1003` (`child_device_ids`) omits `SCSI\DISK` and `USBSTOR\` IDs on the parent!
3. **Narrow Short-Circuit Canonicalization:** `api/main.py:415` returns early whenever `is_enforceable_usb_device_id(raw)` is True, skipping canonicalization for `USBSTOR\...` and `USB\...&MI_xx`; `POST /policy/whitelist` (`1858-1898`) never canonicalizes `entry.device_id`.
4. **Whitelist Reconciliation Failures (`policy/engine.py:533-536, 1124-1139`, verified in `probe_final`):**
   - Callers of `block_threat` omit `serial_number` in `details`, storing `"serial_number": None` in `_blocked`; adding a serial-bound whitelist rule yields `reconcile_results=[]` (fails to unblock).
   - `_disable()` persists both canonical parent and `alternate_device_ids` (`SCSI\DISK...`) into `_blocked`; adding a `device_id` whitelist rule unblocks `USB\...` while leaving `SCSI\DISK...` orphaned in `_blocked` (or generating false warnings).
5. **NTFS Folder Mount Points Broken (`windows.py:678-688`, `api/main.py:384-392`, `scanner.py:922, 942-946`, `quarantine.py:308`):** `GetVolumePathNamesForVolumeNameW` returns NTFS folder mount paths (e.g. `C:\mnt\usb\`), which are dropped by `vol_path.drive.casefold() == system_drive` (`"c:"`) and rejected everywhere by `_is_reparse_point()` checking `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`) without inspecting `IO_REPARSE_TAG_MOUNT_POINT`.
6. **Edge Enumeration / Fallback Gaps:** `windows.py:501-508` treats `GetLastError() == 0` loop termination without `ERROR_NO_MORE_ITEMS` as clean `NO_DEVICES` without WMI fallback; WMI fallback (`1167-1172`) drops `SCSI\DISK` nodes if `GetDeviceProperties` fails; `service.py:585` (`_terminate_pid_tree`) uses Win32 `TerminateProcess`, bypassing `monitor.py` `finally:` heartbeat `"stopped"` & spool flush; `enforcement.py:298-328` `_verify_device_state` fallback parses English-only `pnputil /enum-devices` text, and `enforcement.py:83` inspects `subprocess.run.__module__`.

---

## 2. Linux Device Discovery & Enforcement (`NEW-04`, `NEW-11`, `AUD-LINUX-001`)

### Source Fixes Verified (`NEW-04`, `NEW-11`)
- **`_list_devices_pyudev()` (`linux.py:1266-1301`):** Fixed — passes `sys_path` (`dev.sys_path`) directly and `_collect_sysfs_interfaces` (`368-415`) checks direct child interfaces before falling back to `root.parent` for flat test fixtures (`_interface_dirs` uses `_LINUX_INTERFACE_RE` preventing `1-1` / `1-10` collision).
- **`_block_matches_device` & DM/LUKS Stack (`linux.py:596-743`):** Fixed — `_block_matches_device` compares exact stripped names (`dm-10 != dm-1`, though `_block_matches_device` is dead in production); `resolve_usb_block_stack` attributes encrypted/LVM/md holders using exact `major:minor` and requires **all** slaves to belong to the USB subtree (`mixed_block_holders` separated).
- **Sysfs `authorized` Honesty (`linux.py:833-838`):** Unreadable `authorized` now reports `"Unknown"` rather than `"Authorized"`, and `LinuxSysfsBlocker` (`enforcement.py:446-544`) cleanly maps `PermissionError -> BLOCK_REQUIRES_ELEVATION` / readback -> `BLOCKED_ACTIVE_PORT` / `UNVERIFIED`.
- **Capability Truth (`linux.py:1091-1131`):** `probe_linux_discovery_capability` downgrades to `DEGRADED` when mountinfo, sysfs, `pyudev`, or `/dev/input/event*` nodes are unreadable (`detail` minor quirk: statically says `interval polling` even when `pyudev` is present because `stats.netlink_events` starts `False`). Note `wait_for_change` (`1216-1229`) returns `False` immediately without sleeping if `monitor is None` and `stop_event is None`.

### Critical Linux Verification Blockers (`ISS-XPLAT-01`, `AUD-LINUX-001`)
1. **Zero Real Kernel Execution (`NOT_TESTED_ENVIRONMENT`):** Linux `sysfs`, `pyudev` netlink, `evdev`, `udisks2`, and `LinuxSysfsBlocker` have NEVER executed on a Linux kernel (CI ubuntu-latest omits `--extra linux`).
2. **`LinuxEvdevBackend` Defects (`hid_detector/detector.py:576-846`, `ISS-CRIT-04`):** Uses `0.5s` polling instead of `pyudev`/wake pipe; line `757` discards hotplug `permission_denied`; lines `782-795` set `_status="ERROR"` and permanently exit `_read_loop` (`break`) when `select()` raises `(OSError, ValueError)` with `dead_fds == []` (e.g. unplugged device before `fd < 0` or `EINTR`); `dead_fds` cleanup omits `_devices`/`_device_id_cache`; `get_status()` (`839-846`) omits `self._thread.is_alive()`.

---

## 3. HID / BadUSB & Self-Lockout Safety (`AUD-SEC-003`, `AUD-HID-001`)

- **Confirmed Safe Improvements:** Startup `_enroll_console_baseline` (`monitor.py:441, 511-561`) runs before device evaluation (`DEFAULT_BALANCED_PERIPHERAL_CATEGORIES` includes `"Human Interface Device (HID)"`); `KeystrokeDynamicsTracker` (`tracker.py:162-238`) ignores auto-repeat, gates speed-only events below alert, requires `is_robotic` (`std_dev <= 8ms` / `cv <= 0.20`) or sustained extreme bursts with distinct-key diversity, and restricts `BALANCED` auto-block to `newly_attached` devices within 120s (`engine.py:953-957`); `hDevice == 0` stays isolated to `"SOFTWARE\\UNATTRIBUTED_INPUT"`; **zero plaintext keylogging** exists anywhere.
- **Unresolved Vulnerabilities:**
  1. **`A10-04` (`AUD-SEC-003`):** `POST /devices/block` (`api/main.py:1082`) sets `operator_action=True`, bypassing `protect_initial_console_hid` without requiring `confirm_console_hid=True` (`probe_final`: `HTTP 200`, calls blocker on enrolled keyboard).
  2. **`detect_spoofed_identity()` Prefix Bypass (`fingerprint.py:68-78, 417-420`, `AUD-HID-001`):** Checking `is_synthesized_serial(fingerprint.serial_number)` allows an attacker hardware descriptor presenting `"port:1"`, `"bus:0"`, `"synthesized:x"`, or `"a&b&c"` to skip spoof comparison against serial-bound whitelist entries (and causes Windows vs Linux asymmetry for unserialized clones).
  3. **Windows HID Tracker Leak & Session-0 Text (`detector.py:465, 540, 985-991, 1144-1148`):** Windows `RawInputBackend` keys `_trackers_by_device` by `"HID\\..."` `device_path`, while `unregister_hid_device` pops `"USB\\..."` `device_id`, leaking per-device Windows trackers until 256-entry `.clear()`. `detector.py:540` still instructs admins to launch nonexistent `"interactive desktop HID helper"`. `WindowsRawInputBackend` `wndproc` (`262-573`) has **0%** runtime execution in default CI tests.

# 08 — Storage Scanner, YARA-X, IOCs, Archives, and Detection Audit

## 1. Engine Specifications & Exact Inventories (`HEAD c1f5693`)

- **YARA-X Rule Inventory (`SignatureEngine`, `signatures.py`, `rules/usb_malware.yar`):**
  - `usb_malware.yar`: **20** named rules (all 18 baseline rules preserved + `Credential_Dumping_Tool_Reference`, `Macro_AutoExec_Suspicious_Call`).
  - `_BUILTIN_YARA_SOURCE` (`signatures.py:111-149`): **3** built-in heuristics (`Double_Extension_Masquerade`, `RTLO_Character_Spoof`, `Disguised_PE_Executable`).
  - `_INDICATOR_YARA_SOURCE` (`153-171`): **1** internal indicator accumulator (`USB_Indicator_Tokens`, excluded from public `get_rule_inventory()`).
  - **Public `rule_count` / `rules_evaluated` = `23`**, total compiled YARA-X rules = **24**, `rule_set_version = 987e38ed3fd1be54f4f5b3dc094202616c5472779e80fb429924e9c2715d0a78`.
- **Hash IOC Inventory (`rules/malware_hashes.txt`):** **13 lines** (`6` comments/headers, **7** unique non-comment hashes: `5` SHA-256 + `2` MD5). `SignatureEngine.known_hashes` = **7**.
- **Default `ScanLimits` (`core/config.py:140-169`, `analyzer.py:180-203`):**
  `window_bytes = 1 MiB`, `overlap_bytes = 64 KiB`, `full_buffer_bytes = 16 MiB`, `max_file_bytes = 1 GiB`, `file_time_budget_seconds = 300.0`, `yara_timeout_seconds = 30`, `max_files = 100,000`, `analysis_limit = 1,000`, `archive_max_members = 512`, `archive_max_total_bytes = 128 MiB`, `archive_max_member_bytes = 32 MiB`, `archive_max_ratio = 100.0`, `archive_max_depth = 3`, `archive_max_central_directory_entries = 65,535`, `ads_max_streams = 16`, `scan_authenticode_check = True`, `host_av_scan_enabled = False`.

---

## 2. Verified Detection & Resource Hardening Gains (`ISS-DET-01`, `ISS-DET-02`)

1. **Large-File Sliding Window (`>5 MiB` blind spot fixed):** Files `> 16 MiB` stream in `1 MiB` windows with `64 KiB` overlap up to `1 GiB`, threading `scan_window_offset` and file-level `file_is_pe` across windows and accumulating cross-window PE indicators (`USB_Indicator_Tokens`). Multi-GB ISOs cap hashing/scanning at `1 GiB` and mark `coverage.complete = False` (`FLAG_CONTENT_PARTIAL` + `FLAG_DISK_IMAGE`, never `clean`).
2. **Pure-Python MS-OVBA Macro Inspection (`analyzer.py:1144-1465`):** Extracts and decompresses `vbaProject.bin` from OOXML (`.docm`/`.xlsm`) and MS-CFB/OLE streams (`8 MiB` decompression cap), scanning UTF-8 source with YARA-X and `inspect_vba_source()`.
3. **ZIP & Standalone Compression Protections (`signatures.py:1073-1196, 1272-1299`):** Preflights EOCD/Zip64 counts (`65,535`) and CD size (`64 MiB`), flags ZipSlip without extracting to disk, checks declared bomb ratios + `_GuardedReader`, marks encrypted/unsupported archives `unable_to_scan`, and streams `.gz`/`.bz2`/`.xz` boundedly.
4. **PE API False-Positive Calibration & Authenticode (`analyzer.py:75, 746, 957-1024`):** Non-confirmed heuristic/PE hits cap at `HEURISTIC_SCORE_CAP = 79` (`suspicious`, not `confirmed_malicious`); complete PE files invoke offline Windows `WinVerifyTrust` (`metadata["authenticode"]`, evidence-only).
5. **Bidi Safety (`A10-13`):** `scanner.py:364` uses named escape `"\N{RIGHT-TO-LEFT OVERRIDE}"`; zero literal Bidi chars remain (`bandit -ll` passes).

---

## 3. Critical & Medium Detection / Resource Vulnerabilities (`AUD-SCAN-001..003`)

### 3.1 `AUD-SCAN-001` (`A10-06`) — TAR Resource Exhaustion & Corrupt Header False-`clean`
- **Source (`signatures.py:1198-1270`):** `_inspect_tar` wraps input with `tarfile.open(..., mode="r|*")` and iterates `tf.next()`.
  1. **No Per-Chunk Deadline in Skip Path:** When a member stops at `archive_max_member_bytes` (`32 MiB`) or is skipped (`not member.isfile()`), `tf.next()` invokes CPython `tarfile._Stream.seek()` reading 10 KiB chunks with **no `time.monotonic()` `Deadline` check, no `CancelToken`, no budget check, and no `_GuardedReader` compression ratio limit**. **Reproduced (`probe_3`):** A bounded `64 MiB` `.tar.gz` with `file_time_budget_seconds=0.05` took **`12.179s` (~243x over budget)** inside `tf.next()`.
  2. **No Pre-Check of Declared `member.size` & Long/PAX Allocation:** `member.size` is not checked against limits before `tf.extractfile(member)` / `tf.next()`; CPython `_proc_gnulong`/`_proc_pax` allocate `self._block(self.size)` in RAM on large `L`/`K`/`x`/`g` headers before returning to caller. `_proc_gnusparse_10` `ValueError` is uncaught at line `1230`.
  3. **Trailing Corrupt TAR Header Classifies `clean`:** Because `tarfile` `mode="r|*"` uses `ignore_zeros=False`, `tf.next()` treats `InvalidHeaderError`/`TruncatedHeaderError` after `>=1` valid entry as EOF returning `None`. **Reproduced (`probe_3`):** `a.txt` + trailing `GARBAGE!` classified as **`"clean"`, `flags=[]`, `scan_notes=[]`**.

### 3.2 `AUD-SCAN-002` — `System Volume Information` Excluded-Dir Bypass & Error Accounting Gaps
- **`IGNORED_SYSTEM_DIRS` + `_SAFE_AGGREGATES` (`scanner.py:87-96, 597-600`, `service.py:44, 479, 498-511`):**
  - Creating a folder named `System Volume Information` (or `$RECYCLE.BIN`, `.Trashes`, etc.) at **any depth** on a USB drive skips its contents.
  - `ScanResult.classification` evaluates `"excluded"`, **yet `StorageScanService._SAFE_AGGREGATES` includes `ScanClassification.EXCLUDED`**, emitting **`verdict="SAFE"`, `severity=INFO`, `action_taken="Verified Clean"`** (`probe_7` reproduced).
- **Additional Coverage / Integrity Gaps:**
  - `scanner.py:604-607`: `OSError` on `entry.is_dir()`/`_is_reparse_point` omits `"kind":"directory"` & `WinError 225`, allowing `ScanResult.classification == "clean"`.
  - `_container_kind` (`signatures.py:467-495`) has no extension fallback for `.gz`/`.bz2`/`.xz`/`.docx` without magic bytes; `signatures.py:735-738` swallows `read(1)` error at cap (`complete=True`).
  - Nested 0-byte archives check `archive_max_members` per container (`512`), not globally across nested containers.
  - **ADS gaps (`scanner.py:779-813`):** Skips directory ADSs, ignores `WinError 225` (maps OS-blocked ADS to `suspicious` gap instead of `confirmed_malicious`), omits ADS `entropy` checking (`FLAG_HIGH_ENTROPY`), and uses `size_hint=0` (`full_mode=True`).
  - **Manifest & Volume Mount Split (`service.py:182-183, 217, 237, 345-353`, `scanner.py:922, 942-946`):** Process-local `_volume_manifests` (.casefold keys vs `_active_scans` `.resolve()` keys) diverges between API & Monitor; `check_and_reschedule` mutates `_volume_manifests` *before* verifying `schedule()` didn't drop the task; `_is_reparse_point` rejects Windows NTFS folder mounts.

### 3.3 `AUD-SCAN-003` (`A10-11`, `ISS-FUT-01`) — Host AV Binary Discovery
- `analyzer.py:913-918` `_find_windows_defender_cli` calls `shutil.which("MpCmdRun.exe")` **before** `%ProgramFiles%` / `%ProgramData%` (allowing local `PATH` binary planting when `host_av_scan_enabled=True`), and lines `869-903` have **0%** automated test coverage. (`clamscan` `--` arg IS fixed at line `883`.)

# 09 — Frontend React Application, Workflows, UX, and Accessibility Audit

## 1. Frontend Build & Test Tooling Status

- Stack: React `19.x`, TypeScript `~5.7.3` (`5.9.3` installed), Vite `6.2.0` (`6.4.6` installed), Biome `1.9.4`, Chart.js `4.4.8`, Lucide `0.475.0`, bundled offline Fontsource Montserrat + JetBrains Mono (`0` external CDN requests).
- `npx biome check src` passed cleanly (`38` files, exit `0`).
- Offline `vite build --outDir <scratch>` succeeded (`1,626` modules, exit `0`), producing all `74` files matching tracked `code/usb_analyzer/api/static/dist/` (`71` exact SHA-256 + `3` LF-vs-CRLF git checkout text diffs on `index.html`/`.css`/`.js`).
- **Tooling Blocker (`AUD-TEST-001`):** `code/frontend/node_modules` lacks `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom` declared in `package.json`/`package-lock.json`, causing `npx tsc --noEmit` to fail (`exit 2`, `21` missing-module errors in test files) and `npx vitest run` to fail offline (`exit 1`).

---

## 2. Remediations Verified Present vs Open Functional Bugs (`AUD-FE-001`)

### What Was Genuinely Fixed (`VERIFIED_PASS`)
- **`NEW-06` 12s Input Reset, Async Race & Glider:** `WhitelistDialog.tsx` (`L67-77, 197-265`) tracks `wasOpenRef`, `loadSeqRef`, `dirtyRef`, and uses `requestAnimationFrame` + `ResizeObserver` so `12s` polls no longer wipe typed input or collapse `.seg-glider` to `opacity: 0`. *(Note: `InspectionSection.tsx:275-292` and `ActivityTimelineCard.tsx:163-180` still lack `ResizeObserver` on sidebar collapse/badge count changes.)*
- **`ModalDialog.tsx` & 5 Wrappers (`ISS-UI-03`):** `useRetainedValue` (`L65-72`) keeps `<dialog>` mounted during close so `dialog.close()` and `resolveFocusTarget` restore opener focus cleanly across chained modals.
- **`ToastStack.tsx`:** Uses `popover="manual"` + `showPopover()`/`hidePopover()` + `MODAL_LAYER_EVENT` so toasts render above `<dialog>` top layer without losing position. *(Caveat: modal `showModal()` makes background toasts non-interactive for pointer clicks; `ToastCard` pauses timer on hover only, not keyboard focus.)*
- **`FileForensicDialog` C4 Schema Bindings (`NEW-12` UI part):** `describeMatch` / `formatMatchedPatterns` (`L23-53, 328-354`) bind `tactic`, `severity`, `description`, `source`, `confidence`, and `matched_patterns` (`identifier`, hex `offset`, `length`), with legacy fallback.
- **Session / WS / Search Races (`ISS-UI-05`, `client.ts`, `useTelemetryWebSocket.ts`):** `WS 1008` stops in `"forbidden"` state; `4401` attempts single session renewal + reconnect backfill; single-flight `sessionPromise` + `csrfToken === tokenAtSend` guard prevents `401` stampedes across `runCoreRefresh`; monotonic `eventsSeqRef` + 180ms `AbortController` prevents search overwrite; `?toast_action=` strips query params via `replaceState` and never mutates without click; `ClearLogConfirmDialog`, `DeviceInspectionDialog`, `SettingsDialog`, and `BackupResultDialog` cleanly confirm actions (`ConfirmActionDialog`) and display errors/integrity badges.

### Open Functional & Contract Defects (`AUD-FE-001`, `AUD-SEC-002`, `AUD-DOC-001`)
1. **Modal Closure Awaits `refreshAll()` (`A11-01`):** Every modal handler in `App.tsx` (`716, 729, 806, 862, 887, 901, 912, 973, 1002`) awaits `refreshAll()` / `refreshCoreData()` (which triggers `11` parallel HTTP calls including full-table `verifyEventsIntegrity()`) *before* `onClose()`, stalling dialog dismissal and risking E2E 5s timeout failures.
2. **`QuarantineConfirmDialog` UNC Regex Mismatch (`A10-01`):** `QuarantineConfirmDialog.tsx:40` permits `^\\\\[^\\]+\\[^\\]+` (`\\server\share`, `\\localhost\C$`, `\\?\`, `\\.\`), whereas backend `quarantine.py:150-152` rejects ALL leading `\\` paths with `HTTP 400` (`target_dir_not_local`); dialog hint omits Windows local-drive-only requirement, and `:169` prints raw `threat_classification` (`"high_suspicious"`).
3. **Phantom `device_class` Input & Column (`WhitelistDialog`, `WhitelistPolicyCard`, `DeviceInspectionDialog`):** `#wl-device-class` is still collected, prefilled, displayed (`Class: ...`), and submitted (`WhitelistDialog.tsx:55,583-599`; `types/api.ts:438`), then silently dropped by backend `WhitelistEntry` (`policy/models.py:82-92`).
4. **`FileForensicDialog` Error State Leak (`L119, 129`):** Footer `Close` and `View Host USB Device` call prop `onClose()` directly instead of `ModalDialog`'s wrapper, preserving stale `isolateError` banners across reopen.
5. **Unreadable `"(unreadable)"` / Empty SHA-256 Bug (`InspectionSection.tsx:936-942, 1075-1092`, `App.tsx:1345-1355`):** `alreadyQuarantined` matches `f.sha256` without requiring 64-hex (`"(unreadable)"`, `"(locked by OS Antivirus)"`, or colliding empty-file SHA-256 `e3b0c442...`), and `"Isolate"` remains enabled for unreadable `score=20` entries (`"unable_to_scan"`).
6. **`/summary` Contract Drop & `"untrusted"` Badge Collapse:** Backend `/summary` (`api/main.py:864-878`) omits `enforcement_status` on `SummaryDevice`, forcing `status.ts:175-186` to map `"Isolated"`, `block_requires_reboot`, `block_pending`, and `unavailable` to **`"unverified"`**. On the Files tab (`InspectionSection.tsx:962-972`), `"untrusted"` (`score>=20`) renders as `"SUSPICIOUS"`, and `"suspicious"` >=50/>=80 renders `"HIGH"`/`"CRITICAL"` instead of matching C4 labels. `VolumePresence` (`types/api.ts:73`) is unused.
7. **Misleading Copy (`A11-12` / `AUD-DOC-001`):** `InspectionSection.tsx:152` (`"Verified and authorized peripherals"`), `App.tsx:1379` & `ThreatAlertDecisionDialog.tsx:109` (`"Real-Time Threat Decision"`), `pushToast` default titles (`App.tsx:260-266`: `"Verified Safe"`, `"Threat Intercepted"` on error toasts, `"Containment Alert"` on whitelist revocation/delete), `MitreMatrixDialog.tsx:17-24, 90` (`combineCapabilityStates` inflates `"Partial"` when primary control is `INACTIVE`/`UNAVAILABLE` & labels `T1027` rules as `"active YARA-X rules"` even when `yara_x_active=False`), and `OverviewSection.tsx:424-430, 626` (renders `<ShieldCheck />` on `"API Unreachable"`/`"Awaiting Data"` & leaves stale cached capability subtext when offline).

---

## 3. UI/UX, State & Accessibility Contrast Gaps (`AUD-FE-002`)

| Area | Exact Reference | Defect / Measurement |
| :--- | :--- | :--- |
| **WCAG 1.4.11 UI Contrast `<3:1`** | `console.css:2853-2880, 2771, 1038, 777, 2323-2351`; `OverviewSection.tsx:128` | Dark Settings checkbox checked fill & `:focus-visible` = **`2.07:1`**; unchecked borders = **`2.01-2.28:1`** (dark) / **`2.62:1`** (light); `.form-input`/`select` borders = **`2.23-2.62:1`**; `.search-input` = **`1.23-1.27:1`**; dark metric bars = **`1.77:1`** (`.fill-blue`) & **`2.24:1`** (`.fill-danger`); empty donut = **`2.21:1`**; `--purple` tokens un-themed in dark mode. |
| **WCAG 2.5.3 Label-in-Name** | `InspectionSection.tsx:456-470`; `WhitelistPolicyCard.tsx:51-70` | Visible `"Verdict: All"` / `"Policy: Enforce"` omitted/broken inside `"Filter by security verdict: All Verdicts"` / `"Security policy mode: Enforce Mode"` `aria-label`s. |
| **Mobile Focus Containment** | `App.tsx:1113`; `CommandSidebar.tsx:60-84` | Collapsed `<aside>` uses `inert`, **but `#app-main-wrap` is not `inert`** while mobile drawer overlay (`mobileOpen`) is open, letting Tab escape behind the backdrop. |
| **Keyboard Scroll Regions** | `WhitelistPolicyCard.tsx:84`; `DeviceInspectionDialog.tsx:511` | Do not use `ScrollRegion` / `tabIndex={0}` (while `InspectionSection` and `Dialog` tables do). |
| **Reduced Motion (`prefers-reduced-motion`)** | `ActivityTimelineCard.tsx:65-118` | Chart.js line chart omits `animation: false` under reduced motion (unlike `OverviewSection.tsx:140` & `console.css:3493`). |
| **Minor State / Request Bugs** | `App.tsx:519, 611-617, 1002, 1030-1038`; `ModalDialog.tsx:26` | Redundant `getStorageResults` on mount; `handlePurgeRetention` fails to reset `eventsPage=0`; `handleRangeChange` lacks abort/sequence guard; `handleWsFrame` overwrites open `threatDecision`; unused `countOpenModals` export; `Quarantine` filter omits `pending`/`restoring`/`failed`. |

---

## 4. Section 11 Operator Status Distinguishability Check

| Required State | Distinguishable Clearly? | Notes |
| :--- | :---: | :--- |
| Detected / Suspected / Verified | `PARTIAL` | Files tab overrides `"untrusted"` -> `"SUSPICIOUS"`, `"Safe"` subtitle still says `"Verified"`, toasts default `"Verified Safe"`. |
| Scanning / Completed / Incomplete / Failed | `VERIFIED_PASS` | Distinct `partially_scanned`, `unable_to_scan`, `cancelled`, `error` pills & coverage gaps (`InspectionSection`, `FileForensicDialog`, `status.ts`). *(Minor: empty-file/unreadable `Isolate` bug.)* |
| Quarantined / Quarantine Failed | `PARTIAL` | `QUARANTINED`/`RESTORED`/`DELETED` pills exist; filter tabs omit `pending`/`restoring`/`failed` (`All` shows them). |
| Blocked / Block Requested / Enforcement Confirmed / Unavailable | `PARTIAL` | `/devices/block` & Devices tab preserve `EnforcementStatus`; **`/summary` strips `enforcement_status`** collapsing statuses into `"unverified"`, PDF `"Ports isolated"` overclaims. |
| Device Disconnected / Identity Uncertain | `PARTIAL` | Disconnected/spoof statuses exist; `VolumePresence` contract unused (`contracts.py:184`). |
| Restore Pending / Completed / Failed | `VERIFIED_PASS` | `QuarantineState` transitions (`restoring` -> `restored` / `failed`) exist in `status.ts` & DB; visible under `All` filter. |

# 10 — Platform Support, Deployment, CI/CD, and Dependency Audit

## 1. Honest Platform Verification Matrix (Section 12 Hierarchy)

Following Section 12, lower verification levels are **never** promoted into higher OS/hardware/deployment claims:

| Platform & Subsystem | Source Inspected | Static Analysis | Unit Tests | Integration Tests | E2E Browser | Real OS Execution | Real Hardware | Real Deploy / Recovery | Overall Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Windows Discovery (SetupAPI/WMI)** | Yes | Yes (`ruff`, `mypy`) | Yes (mocked) | Yes (temp API) | — | Prior host logs only (`NOT_TESTED` in this audit) | No USB/UASP attached | — | `PARTIAL` (UASP/NTFS mount defects remain) |
| **Windows Enforcement (`pnputil`/`cfgmgr32`)** | Yes | Yes | Yes (`Mock` / fake `run`) | Dry-run only | Dry-run only | Not run (Standard User) | No (`0` live port blocks) | — | `NOT_TESTED_ENVIRONMENT` |
| **Windows HID (`WM_INPUT` RawInput)** | Yes | Yes | Start/stop only (`0% wndproc`) | No | No | Opt-in skipped (`L390`) | No live BadUSB | — | `PARTIAL` (tracker leak, `0%` wndproc tests) |
| **Windows Storage Scanner & Quarantine** | Yes | Yes | Yes (`tmp_path`) | Yes (API/DB temp) | Partial (E2E fail @465) | Temp NTFS files only | No physical removable flash | — | `VERIFIED_FAIL` (`A10-06`, `SVI`, `A10-01`, `A10-12`, Monitor C5) |
| **Windows Installer / Tasks / `.bat`** | Yes | Yes (PS AST `0` err) | Partial (`test_deploy_static.py`) | No | — | **No** (`ISCC.exe`/Admin absent) | — | **No** | `NOT_TESTED_ENVIRONMENT` (`<3` check, rollback, `::1`, `--since`) |
| **Linux Discovery (`sysfs`/`pyudev`/LUKS)** | Yes | Yes (`mypy --platform linux`) | Yes (mocked sysfs/JSON) | Mocked fixtures | — | **Never executed** | **Never** | — | `NOT_TESTED_ENVIRONMENT` (`NEW-04/11` code fixed, untested on kernel) |
| **Linux HID (`evdev`)** | Yes | Yes | Mocked `SimpleNamespace` | No | No | **Never executed** | **Never** | — | `VERIFIED_FAIL` (`select()` dead-FD bug + `NOT_TESTED_ENVIRONMENT`) |
| **Linux Systemd / `udev` / `install.sh`** | Yes | Yes (`bash -n` 0, LF 0 CRLF) | Template check only | No | — | **Never executed** | — | **Never** | `NOT_TESTED_ENVIRONMENT` (`<3` check, rollback, `udisks2 0700` unproved) |

---

## 2. Deployment, Script & Configuration Defects (`AUD-DEPLOY-001`)

### Windows Deployment (`deploy/windows/*`, `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`)
- **Resolved Positively:** `deploy/windows/UsbAnalyzerDeploy.psm1:187-253, 371-392` resolves interactive `explorer.exe` user & grants `icacls *SID:(OI)(CI)F` on data dirs; `post_install.ps1` + `install_service.ps1` generate `usb_analyzer_layout.cmd` aligned across `start_usb_analyzer.bat` & `stop_usb_analyzer.bat` (`NEW-08b`); `bootstrap_venv.ps1` fingerprints `pyproject.toml`/wheels & rotates `.venv.previous`; Inno `[Code]` defaults uninstall data deletion prompt to `IDNO` safely validated by `Test-UASafePurgePath`.
- **Remaining Bugs (`VERIFIED_FAIL` / `PARTIAL`):**
  1. **Stale SQLite `< 3` Check (`deploy/windows/UsbAnalyzerDeploy.psm1:475`):** `if not ok or version < 3:` misses `SCHEMA_VERSION = 4`.
  2. **Unbracketed IPv6 `::1` (`install_service.ps1:201` & `core/config.py:306`):** Generates invalid `http://::1:8000` for health polling (`launcher_check.py`) when `ApiHost = "::1"`.
  3. **Incomplete Upgrade Rollback (`preinstall.ps1:73-87`, `post_install.ps1:57-99`):** Does not snapshot `usb_analyzer_layout.cmd` or existing Scheduled Task XMLs; `usb_analyzer.iss:158-162` shows only a message box if `post_install.ps1` fails (Uninstall version stays new; rolled-back code runs under new task definitions).
  4. **Heartbeat `--since` & Service Flag Omissions:** `start_usb_analyzer.bat:117` calls `launcher_check.py --expect-running --timeout 30` **without `--since`**, letting stale 30s-old heartbeats pass (`deploy_helpers.heartbeat_is_fresh` checks timestamps + `status=="running"` only, never PID liveness); `usb_analyzer_layout.cmd` never exports `USB_ANALYZER_SERVICE_MANAGED=true`; `bootstrap_venv.ps1:89` smoke-checks dependencies without importing `usb_analyzer`; `install_service.ps1:22,177` describes Session-0 HID as `"UNAVAILABLE"` instead of `"DEGRADED"`.

### Linux Deployment (`deploy/linux/*`)
- **Resolved Positively:** `*.service.in` templates (`usb-analyzer-api.service.in`, `usb-analyzer-monitor.service.in`) render custom dirs cleanly, keep `EnvironmentFile` precedence, and omit `ReadWritePaths=/sys` (`ISS-XPLAT-03`); `99-usb-analyzer.rules` excludes root hubs (`KERNEL=="[0-9]*-[0-9]*"`), never sets `authorized_default=0`, and grants `GROUP="input"` + `setfacl` (`MODE="0660"`); `uninstall.sh` uses `realpath -m` `safe_dir` + marker check.
- **Remaining Bugs & Unverified Constraints:**
  1. **Broken Rollback Order (`install.sh:239-280, 293-356`):** Overwrites `ENV_FILE` (`usb-analyzer.env`) and `INSTALL_CONF` *before* stopping services, DB backup, `current` symlink switch, and unit rendering; `rollback()` leaves mutated env/conf/systemd units/udev rules on failure.
  2. **Stale SQLite `< 3` Check (`install.sh:379`):** Rejects only `< 3` instead of `< 4`.
  3. **`USB_ANALYZER_SERVICE_MANAGED=true` Omitted (`deploy/linux/usb-analyzer.env.in`):** Direct `usb-analyzer open` without `--no-start` does not know systemd owns services (`install.sh:430` also relies on `grep -v '^#' | xargs` env parsing).
  4. **`udisks2` `0700` Desktop Mounts (`NOT_TESTED_ENVIRONMENT`):** Under `User=usb-analyzer`, `/run/media/<user>` (`0700`) blocks both scanning and quarantine unless desktop ACLs/groups permit access, and systemd `ProtectSystem=strict` + mount propagation remains unexecuted on Linux.

---

## 3. CI Workflow & Developer Check Scripts Audit

- **`.github/workflows/ci.yml`:**
  - Runs TypeScript, Biome, **Vitest** (`npx vitest run`), Vite build + offline CDN verify on Ubuntu (`Node 24`), then passes built artifact to Windows/Ubuntu Python matrix (`["3.13", "3.14"]`) running LF checks, `ruff`, `mypy`, `bandit -ll`, `pip-audit`, deploy tests, `pytest -W error::ResourceWarning` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1`), `bash -n`/PS AST, and wheel asset assertions.
  - **Gaps:** (1) Triggers only on `[main, master, improvements]` (`ci.yml:5`); (2) matrix omits Python `3.11` & `3.12` despite `requires-python >= 3.11` (`pyproject.toml:9`); (3) never runs `uv sync --extra linux` (leaving `evdev`/`pyudev` untested on CI); (4) overwrites `static/dist` from `frontend-dist` artifact without checking committed `static/dist` staleness; (5) builds wheel (`uv build --wheel`) without installing/smoke-testing it outside checkout; (6) **live E2E at `HEAD c1f5693` FAILS (`test_e2e_browser.py:465`)**, so CI would be red on both OS runners.
- **`code/scripts/run_all_checks.{ps1,sh}`:**
  - Hardcodes `..\venv\...` (missing `code\.venv`); runs `npm run build` (`ps1:31`, `sh:36`), **mutating tracked `code/usb_analyzer/api/static/dist/`** on every invocation; skips `pip-audit`, coverage, and wheel smoke tests.

---

## 4. Dependency & Supply-Chain Inventory (Section 16)

- **Python (`code/pyproject.toml`, `code/uv.lock` — `77` packages resolved, `0` known CVEs via `pip-audit`):**
  - Runtime: `fastapi`, `httpx`, `psutil`, `pydantic-settings`, `pywin32` (Win32 marker), `uvicorn[standard]`, `wmi` (Win32 marker), `yara-x`; Linux extra: `evdev 2.0.0` (**sdist-only (`wheels=0`) in `uv.lock`, requiring C compiler/kernel headers on offline Linux build hosts**), `pyudev`.
  - Dev: `bandit`, `httpx2` (**actively used by `starlette.testclient` `2.17.0`**, verified via runtime import `starlette.testclient.httpx`), `mypy`, `pip-audit`, `playwright`, `pytest`, `pytest-cov`, `ruff`. Note `pyproject.toml` specifies lower bounds `>=` rather than exact pins (reproducibility relies on `code/uv.lock` + `uv sync --locked`).
- **Frontend (`code/frontend/package.json`, `package-lock.json` — `0` vulnerabilities via `npm audit`):**
  - Runtime: React `19`, Chart.js `4.4.8`, Lucide `0.475.0`, Fontsource `@fontsource/{montserrat,jetbrains-mono}`.
  - Dev: `vite`, `typescript`, `@biomejs/biome`, `vitest ^4.1.12`, `@testing-library/{react,dom}`, `jsdom` (last four absent from local `node_modules` -> `AUD-TEST-001`).
- **Checkout Git Encoding (`.gitattributes`, `AUD-PERF-001`):** `.gitattributes` fixes LF on Linux scripts/units/rules and CRLF on `.bat`/`.cmd`, **but omits `code/usb_analyzer/api/static/dist/** eol=lf` (or `-text`)**, causing Windows git checkout (`core.autocrlf=true`) to rewrite LF -> CRLF in `index.html`, `.css`, and `.js`, altering byte length/SHA-256 vs fresh Vite build.

# 11 — Test Execution, Test Quality, Coverage, and Verification Gaps

## 1. Executed Test Suite Summary (`HEAD c1f5693`)

| Suite / Command | CWD & Env | Exit | Passed | Failed | Skipped | Duration | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning -q -rs -p no:cacheprovider --basetemp=...` | `code/` | `0` | **627** | `0` | **7** | `156.23s` | Zero `ResourceWarning`s; 7 explicit env skips (`hid:390`, `linux_sysfs_tree:98 [4]`, `storage_scanner:106,150`). |
| `pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing` | `code/` | `0` | **627** | `0` | **7** | `155.76s` | **`81%`** combined stmt+branch coverage (`13,040` stmts, `2,131` miss, `4,354` branch, `804` brpart). |
| `pytest tests/test_e2e_browser.py -W error::ResourceWarning -q -rs` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1` + local Chromium) | `code/` | **`1`** | `0` | **`1`** | `0` | `32.60s` | **FAILED `AssertionError` at line `465`** (`Files` tab empty `0 scan(s) · 0 file(s)` after `POST /events`, broken by `A10-02` `AUD-SEC-001`). |
| `npx tsc --noEmit` | `code/frontend/` | **`2`** | — | `21` err | — | <2s | Fails because `vitest`, `@testing-library/react`, `jsdom` are missing from local `node_modules`. |
| `npx vitest run` (`8` test suites) | `code/frontend/` | **`1`** | `0` | — | — | — | Cannot load `vitest` offline without `npm ci` (`NOT_TESTED_TOOL_UNAVAILABLE`). |
| `pytest tests` + in-process `sqlite3.connect` guard (`task-3889` & `task-3895`) | repo root & `code/` | `0` | `627` / `215` | `0` | `7` / `0` | `146.39s` / `25.95s` | Zero DB writes into `data/` or `code/data/`. |

---

## 2. Exact Per-Module Coverage (`pytest-cov` Branch + Statement, Non-E2E)

| Module | Stmts | Miss | Branch | BrPart | Cover | Primary Uncovered Risk Areas |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `usb_analyzer\hid_detector\detector.py` | 750 | 310 | 224 | 36 | **`57%`** | `WindowsRawInputBackend` `wndproc`/`WM_INPUT`/`GetRawInputData` (`262-573`); `LinuxEvdevBackend` `select()` dead-FD recovery (`782-817`) |
| `usb_analyzer\service.py` | 508 | 144 | 168 | 30 | **`68%`** | Live OS `Popen`, `_terminate_pid_tree`, error paths (`570-596`), `main()` interactive CLI (`652-682, 828-855`) |
| `usb_analyzer\core\logging_config.py` | 80 | 20 | 22 | 4 | **`69%`** | Console / fallback handlers (`79-99`) |
| `usb_analyzer\device_monitor\windows.py` | 1,083 | 272 | 376 | 65 | **`71%`** | Native Win32 `SetupDi*`/`CM_Get_Parent`/`GetVolumePathNamesForVolumeNameW` (`564-688`), WMI prop lookup (`1669-1690`), `__main__` |
| `usb_analyzer\policy\enforcement.py` | 409 | 77 | 170 | 25 | **`77%`** | Native `cfgmgr32.dll` calls (`85-106`), Linux `sysfs` `authorized` I/O errors (`486-513`), exit `3010` / localized paths |
| `usb_analyzer\storage_scanner\analyzer.py` | 857 | 174 | 342 | 59 | **`77%`** | **`run_host_antivirus_scan` (`869-903`) 0%**, `verify_authenticode` (`964-1024`) `WinVerifyTrust` paths |
| `usb_analyzer\storage_scanner\quarantine.py` | 733 | 137 | 262 | 78 | **`77%`** | Reparse checks, disk-full/permission error mappers (`116-127, 375-421`), `reconcile` edge errors |
| `usb_analyzer\storage_scanner\signatures.py` | 838 | 168 | 322 | 63 | **`78%`** | Compressed `.bz2`/`.xz` (`1277-1291`), TAR/ZIP corruption/bomb branches, timeout/cap edge branches |
| `usb_analyzer\policy\store.py` | 258 | 44 | 78 | 20 | **`80%`** | DB edge catches, `upsert_console_enrollment` (dead `434-435`), `delete_console_device` |
| `usb_analyzer\core\config.py` | 231 | 33 | 64 | 16 | **`81%`** | Windows `win32security`/`icacls` failure branches (`380-406`), platform dir lookup (`68-77`) |
| `usb_analyzer\core\capabilities.py` | 462 | 54 | 164 | 19 | **`88%`** | Live Linux probes (`1140-1148`), Defender/ClamAV error branches (`1017-1033`) |
| `usb_analyzer\api\main.py` | 1,093 | 137 | 288 | 63 | **`83%`** | Startup/shutdown error paths, NTFS mount/UNC/500 paths, audit/analytics edge filters |
| `usb_analyzer\device_monitor\linux.py` | 880 | 130 | 360 | 63 | **`83%`** | Real `pyudev` netlink branches (`1174-1251`), error branches (100% mocked) |
| Remaining 16 modules (`database.py` 85%, `scanner.py` 82%, `service.py` 85%, `engine.py` 84%, `monitor.py` 88%, `common.py` 89%, `fingerprint.py` 90%, `security.py` 91%, `migrations.py` 91%, `process_lifecycle.py` 91%, `tracker.py` 94%, `incident_pdf.py` 94%, `contracts.py` 96%, `models.py` 98%, `schemas.py`/`events.py` 100%) | — | — | — | — | `82–100%` | Total across all 41 modules: **81%** |

---

## 3. Section 6.5 Vacuous & Weak Test Audit (All 5 Cited Cases + 33 Newly Identified)

### 3.1 All 5 Examples Cited in `HANDOFF_PROMPT` §3C / Master Prompt §6.5 Remain Unfixed
1. **`code/tests/test_hid_detector.py:380`:** Literal tautology `assert sys.platform is not None` inside `test_linux_evdev_backend_hotplug_discovery` (plus dead `del tmp_path` at `:321`).
2. **`code/tests/test_storage_scanner.py:266`:** No-op statement `_ = _os.name` (paired with unused local `import os as _os` at `:191`).
3. **`code/tests/test_quarantine.py:185-207`:** Wraps junction escape check in `if res.returncode == 0:` — silently passes with **zero assertion and no `pytest.skip()`** whenever `mklink /J` exits non-zero; `:196` uses bare `pytest.raises(ValueError)`.
4. **`code/tests/test_cross_platform_capabilities.py:727` (`comment L721`):** Uses `with pytest.raises(OSError):` without `match=` or `as exc_info`.
5. **`code/tests/test_windows_inventory_status.py:466`:** Uses `with pytest.raises(RuntimeError):` without `match=` (and `:224` uses bare `with pytest.raises(InventoryEnumerationError):`).

### 3.2 Newly Cataloged Weak / Buggy Test Patterns Across Suite
- **Assertion Precedence Bug (`code/tests/test_forged_scan_event.py:47`):**
  `assert resp.status_code in (403, 404, 422) and "recorded scan" in resp.text or resp.status_code == 403, resp.text` — Python's `and` binds tighter than `or`, so any HTTP `403` skips validating `"recorded scan" in resp.text`.
- **`32` Bare `pytest.raises(...)` Blocks Without `match=` or `exc_info` Verification Across `14` Files:**
  - `test_api.py:330, 337`; `test_api_client.py:85`; `test_cross_platform_capabilities.py:727`; `test_data_integrity_quarantine.py:85, 134, 229, 250, 297, 303, 345`; `test_data_integrity_restore.py:131, 243, 257, 290`; `test_database.py:297`; `test_process_lifecycle.py:252, 277`; `test_quarantine.py:196`; `test_restore_rejects_foreign_schema_objects.py:52`; `test_restore_target_hardening.py:144`; `test_scanner_macros.py:251, 253, 255, 257, 262, 268`; `test_scanner_streaming.py:182, 184`; `test_storage_scanner.py:160`; `test_windows_inventory_status.py:224, 466`.
- **Silent Conditional Assertion Skips (No `else` / `pytest.skip`):**
  - `test_cross_platform_capabilities.py:614-618` (`if signal.SIGINT in prev:` skips assertion silently).
  - `test_api.py:392-395` (`if not caps["is_admin"]:` silently skips assertions when run elevated).
  - `test_quarantine.py:175-184` (`if symlink_supported:` skips assertion instead of explicit `pytest.skip` unlike `test_storage_scanner.py:106`).
- **False Sense of Coverage / Masking:**
  - `test_uasp_device_identity_api.py:124-130` manually seeds `PARENT` into `save_scan_results()`, masking the live bug where `/storage/scan` persists `SCSI\DISK` (`AUD-WIN-001`).
  - `test_quarantine_and_backup.test.ts:9` in frontend locks in the invalid UNC acceptance (`AUD-SEC-002`).
  - `status.test.ts:135` asserts `.toBeTruthy()` without checking exact badge label.
- **Note on `conftest.py` Fix (`VERIFIED_PASS`):** `PYTEST_CURRENT_TEST` implicit bypasses are gone (`conftest.py:14-70`), and `task-3889`/`task-3895` proved `pytest` writes strictly inside isolated temp directories.

# 12 — Performance, Resource Boundaries, Concurrency, and Runtime Reliability Audit

## 1. Realistic Worst-Case Boundary Analysis (Section 14)

| Boundary Scenario | Current Implementation Limit / Behavior | Classification | Evidence |
| :--- | :--- | :---: | :--- |
| **Thousands of files (`>1,000` / `100k`)** | Bounded by `scan_max_files = 100,000` & `scan_analysis_limit = 1,000` (worst-first rank kept in `file_analyses`; `files_analysis_truncated` set). | **Performance Concern** | `core/config.py:148-151`, `scanner.py:294-340` *(note: files beyond top 1,000 are not in SQLite `file_analyses` -> C5 recorded-scan auth unavailable for truncated low-score files)*. |
| **Large files (`>16 MiB`..`1 GiB`) & Multi-GB ISOs** | Streams `1 MiB` sliding windows (`64 KiB` overlap) with `Deadline` check per chunk; caps at `1 GiB` clearing hashes & marking `partially_scanned` + `FLAG_DISK_IMAGE`. | **VERIFIED_PASS (Reproducible)** | `signatures.py:677-793`, `analyzer.py:421-428`. |
| **Extremely large TAR declared members (`A10-06`)** | `tarfile` `mode="r|*"` `tf.next()` executes CPython `_Stream.seek()` skipping unread member bytes in `10 KiB` chunks with **zero `Deadline`, `CancelToken`, or size cap**; PAX/`L`/`K` headers allocate `_block(self.size)` eagerly. | **Reproducible Defect (`AUD-SCAN-001`)** | `probe_3`: `64 MiB` `.tar.gz` with `0.05s` budget took **`12.179s` (243x overrun)**! |
| **Corrupted archives** | Encrypted/corrupt ZIP (`<0` or EOCD) marks `unable_to_scan`; **valid first TAR entry + trailing garbage returns `None` (`clean`)**; `tarfile` 513th corrupt entry swallowed; `_proc_gnusparse_10` raises unhandled `ValueError`. | **Reproducible Defect (`AUD-SCAN-001`)** | `probe_3`: `trailing_corrupt.tar` -> **`clean` (`flags=[]`)**. |
| **Nested archives (`0`-byte fanout)** | `archive_max_depth = 3` (`512` members/level), but `ctx.members_scanned` is per-archive rather than global — `512^2` tiny members spin until 300s `file_time_budget_seconds`. | **Potential Defect (Code Analysis)** | `signatures.py:1016, 1062, 1144`. |
| **Excluded folder bypass (`System Volume Information`)** | Folder name excluded at any depth; `StorageScanService` classifies `EXCLUDED` inside `_SAFE_AGGREGATES` (`verdict="SAFE"`). | **Reproducible Defect (`AUD-SCAN-002`)** | `probe_7`: `System Volume Information\evil.ps1` -> **`SAFE` / `Verified Clean`**. |
| **Disconnected USB drives mid-scan** | `not root.exists()` cancels scan (`cancelled=True`, never `clean`); mid-scan unmount sets `volume_disconnected`. | **VERIFIED_PASS** | `scanner.py:581-585, 614-618`. *(Entry stat `OSError` at `:604-607` omits directory/225 tag -> `clean`.)* |
| **NTFS folder mount points** | Rejected by `_is_reparse_point` (`0x400`) & `SYSTEMDRIVE` check across API, scanner, service, and quarantine. | **Potential Defect (`AUD-WIN-001`)** | `windows.py:678-688`, `scanner.py:942-946`, `api/main.py:384-392`. |
| **Windows UASP `SCSI\DISK` & `pnputil` failure** | `StorageScanService` auto-block passes raw `SCSI\DISK` -> `UNAVAILABLE`; `reconcile_whitelist_entry` orphans `SCSI\DISK` & ignores serial-bound blocked rows. | **Reproducible Defect (`AUD-WIN-001`)** | `probe_final` + `storage_scanner/service.py:531`. |
| **Worker termination / Service Stop** | `service.py:585` invokes Win32 `TerminateProcess` (and `UsbAnalyzerDeploy.psm1:346` uses `Stop-Process -Force`), skipping monitor `finally:` heartbeat `"stopped"` & spool flush. | **Reproducible Defect (Source Confirmed)** | `service.py:585`, `windows.py:1744-1763, 1828-1835`. |
| **Process crash mid-quarantine/restore** | `QuarantineVault` transitions `PENDING`/`RESTORING` safely **on normal flows**, **but** `reconcile()` trusts unvalidated SQLite `quarantine_path` (`A10-12`); `delete_record` unlinks pre-commit without lock. | **Reproducible Defect (`AUD-DB-001`)** | `probe_4`: external file deleted during `vault.reconcile()`. |
| **Database contention during DB restore** | `api/main.py:1761` locks `EventStore._lock` in-process only; concurrent `WhitelistStore`, `QuarantineVault`, or detached Monitor processes are NOT locked between checkpoint & `os.replace`. | **Potential Defect (`AUD-DB-002`)** | `api/main.py:1761`, `database.py:1200-1201`. |

---

## 2. API Latency & Async Event-Loop Blocking Analysis (`AUD-PERF-001` / `A11-02`)

- **Measured Latency (`probe_6`, 0-event empty DB):** `GET /api/v1/capabilities` = **`44.07 ms`**; `GET /api/v1/summary` = **`16.41 ms`** (plus creates `quarantine_dir` on disk during `GET`!). Under 1,250+ events and modal-triggered 11-request `runCoreRefresh`, delays compound to multiple seconds, directly contributing to the A11 >5s modal-hide timeout when `App.tsx` handlers `await refreshAll()`.
- **Root Causes on Hot Endpoints:**
  1. **Unpooled Fresh SQLite Connects:** `sqlite_connection()` (`migrations.py:87-102`) executes `sqlite3.connect()` + WAL/synchronous/temp_store PRAGMAs + `commit()`/`close()` on every single read helper. `_sync_policy_mode(rt)` (`api/main.py:322-335`) invokes `refresh_shared_state()` cleanly after 1s TTL -> opening `1–2` extra SQLite connections on `/summary` and `/capabilities`.
  2. **`/capabilities` Multi-Probe Tax (`capabilities.py:177-208, 1054, 1095`):** Executes `read_monitor_heartbeat()` (SQLite connect), double JSON parse of `service_pids.json`, `3–4` separate `psutil.Process` calls (`cmdline()`, `create_time()`), `PRAGMA integrity_check`, and `OfflineEventSpool(spool_dir)` (if `event_spool.db` exists: DDL + `COUNT(*)`), plus Linux `/proc/self/mountinfo` & `os.access` scans.
  3. **`/summary` 10,000-Row Fetch (`api/main.py:836-840`):** Loads up to `10,000` `DeviceEvent` models and `10,000` `QuarantineRecord` models into Python on every poll despite SQL `get_summary_counts()` already existing.
  4. **Sync Calls Still Inside `async def` Handlers:**
     - `security_headers_and_origin_guard` (`api/main.py:650-651`) -> `_content_security_policy()` executes `dist_index_path.stat()` on the event loop on **every** HTTP request.
     - `isolate_file_to_quarantine` (`1484-1489`) runs `_sync_policy_mode(rt)` synchronously before `to_thread`.
     - `websocket_telemetry_endpoint` (`890-899`) -> `authenticate_websocket_connection` (`security.py:660-705`) executes synchronous `.api_token` `stat()` / rotation (`ensure_api_token` + `icacls`/`win32security`) on the event loop.
     - `create_database_backup` (`1689-1691, 1735`) & `restore_database_backup` (`1749-1751`) execute synchronous `resolve()`, `mkdir()`, `is_file()`, and `stat()` on the event loop.
     - `lifespan` (`565-615`) executes startup `purge_older_than()` and shutdown `storage_scan_service.close()` / `inventory_service.close()` synchronously.
- **Positive Reliability Gains Kept Intact:**
  - Duplicate Monitor spawn blocked by `service_lock` (`process_lifecycle.py`) & `RUNNING`/`STALLED` check (`service.py:478`).
  - `WS 4401` retry-once (`renewedSinceLastAuth`) + single-flight `sessionPromise` in `client.ts` prevents 11x `401` stampedes and infinite WS reconnect storms (`ISS-UI-05`).
  - `storage_scanner/service.py` uses bounded `ThreadPoolExecutor` + `_reschedule_lock` offloading volume snapshots off `monitor.py` poll loop (`ISS-PERF-01`).

# 13 — Dummy, Mock, Placeholder, Dead Code, and Feature-Truth Matrix

## 1. Placeholder, `TODO`/`FIXME`, Stub & Dead Code Audit (Section 10)

### Repository Sweep Results (`code/usb_analyzer/`, `code/frontend/src/`, `deploy/`)
- **`TODO` / `FIXME` / `XXX` / `HACK` / `NotImplementedError` stubs / `lorem` / `...`-only stubs / pass-only functions:** **0** found across production Python, TypeScript, and deploy scripts. (The `MockDeviceBlocker`, `FakeWmiObj`, `_FakeUdevDev`, and `sitecustomize.py` harnesses sit strictly inside tests/dry-run opt-in and are **not** used in production runtime.)

### Active Dead Inputs, Broken Bindings & Unreferenced Production Code
| Location | Symbol / Item | Classification | Reachable in Prod? | Disposition Needed |
| :--- | :--- | :--- | :---: | :--- |
| `WhitelistDialog.tsx:55,583-599`; `WhitelistPolicyCard.tsx:124`; `DeviceInspectionDialog.tsx:300`; `types/api.ts:438` | `device_class` UI field & table text | **Dead Input / Broken Feature** | **Yes** (user types/submits it; silently dropped by `WhitelistEntry`) | Remove UI field or implement backend storage & matching (`AUD-FE-001`). |
| `core/contracts.py:184-190,200`; `types/api.ts:73` | `VolumePresence` | **Dead Shared Contract** | No (0 runtime refs) | Wire into API device/volume payloads or remove (`AUD-FE-001`). |
| `hid_detector/detector.py:540` | `"launch interactive desktop HID helper"` | **Phantom Feature Copy** | **Yes** (Session-0 detail) | Update copy to accurate Task Scheduler logon guidance (`AUD-HID-001`). |
| `OverviewSection.tsx:128` vs `:513-568` (`hero-mini-wave`) | Decorative SVG wave accent (`aria-hidden="true"`) | Benign visual styling | Yes (strictly decorative) | Keep decorative `aria-hidden` styling; clean `<ShieldCheck />` offline mismatch (`AUD-FE-002`). |
| `device_monitor/linux.py:731` | `_block_matches_device` | Dead helper (tests only) | No | Clean up or route through shared helper. |
| `device_monitor/windows.py:785, 1436` | `_collect_devices_setupapi` (tests only), `wait_for_device_change` | Dead methods | No | Clean up or test/wire cleanly. |
| `device_monitor/fingerprint.py:475, 502` | `STANDARD_PERIPHERAL_CATEGORIES`, `is_standard_peripheral` | Dead export (tests only) | No | Keep tested or deprecate cleanly. |
| `policy/engine.py:61, 375`; `policy/store.py:432, 487`; `policy/enforcement.py:580, 591` | `CONSOLE_HID_SELF_PROTECT_CATEGORIES`, `register_console_hid_baseline`, `upsert_console_enrollment`, `map_console_device`, `disable_device_with_result` | Dead aliases / test-only wrappers | No | Consolidate/remove duplicates. |
| `core/database.py:295, 1162`; `quarantine.py:1155`; `events.py:27`; `windows_notifier.py:14` | `get_device_events`, `restore_backup` wrapper, `delete_quarantined`, `sqlite_values`, `DEFAULT_DASHBOARD_URL` | Dead / superseded helpers | No | Remove dead helpers. |
| `api/main.py:134`; `api/security.py:62-63, 456, 504`; `capabilities.py:211` | `ConnectionManager.connect`, `ALLOWED_DEV_ORIGIN_PORTS`, `ALLOWED_ORIGIN_HOSTS`, `create_session_tokens`, `verify_session_cookie`, `_detect_monitor_process_running` | Dead / test-only legacy helpers | No | Remove or clean legacy exports (`AUD-SEC-005`). |
| `storage_scanner/analyzer.py:157, 291, 341, 546`; `scanner.py:102, 906`; `signatures.py:555` | `ScanCancelledError`, `calculate_shannon_entropy`, `analyze_file_stream`, `classify_entropy_band`, `_NON_THREAT_YARA_WARNINGS`, `detect_keyword_indicator`, unused `chunk_size` param | Dead code / ignored parameter | Partial (`chunk_size` only validated `>0`) | Remove dead helpers / wire `chunk_size` cleanly. |
| `ModalDialog.tsx:26-28` | `countOpenModals` | Unused TS export | No | Clean up. |

---

## 2. Complete Feature-Truth Matrix (Section 10 Required Schema)

| Feature | Advertised | Implemented | Runtime-connected | Tested | Platform-verified | Actual Status |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| **Authenticated Browser Session & Launch Tickets** | Yes (`README`, `ARCHITECTURE`, `SECURITY_THREAT_MODEL`) | Partial (`WS` CSRF & logout missing) | Yes (`service.py` -> `#launch=` -> `POST /auth/session`) | Backend unit/API pass; WS CSRF gap; `client.test.ts` blocked (`node_modules`) | Static/API local HTTP (`TestClient`); live ticket tested until `E2E:465` | `PARTIAL` (`AUD-SEC-004`, `AUD-SEC-005`) |
| **Windows USB Discovery (`SetupAPI`/`cfgmgr32`/WMI)** | Yes (`README`, `CAPABILITY_MATRIX`) | Partial (NTFS folder mount & empty-err edges) | Yes (`monitor.py`, `/devices/connected`) | Mocked SetupAPI/WMI pass (`71%` cov) | Historical host logs only; no live physical USB run here | `PARTIAL` (`AUD-WIN-001`) |
| **UASP `SCSI\DISK` Canonical Identity** | Yes (`03_ARCHITECTURE`, `REMEDIATION_TRACEABILITY`) | Partial (`/devices/block|allow` fixed; scan/quarantine/whitelist broken) | **Broken** in Monitor scan block & C5 quarantine | Masked by manual parent seeding in `test_uasp_device_identity_api.py` | No physical UASP drive | `VERIFIED_FAIL` (`AUD-WIN-001`) |
| **Linux Device Discovery & LUKS (`sysfs`/`pyudev`/DM)** | Yes (`README`, `CAPABILITY_MATRIX`, `DEPLOYMENT`) | Yes (`NEW-04` & `NEW-11` fixed in code) | Wired in `device_monitor/linux.py` | Mocked sysfs/JSON pass; CI lacks `--extra linux` | **Zero real Linux execution** | `NOT_TESTED_ENVIRONMENT` |
| **Windows RawInput & BadUSB Cadence** | Yes (`README`, `SECURITY_THREAT_MODEL`) | Partial (tracker leak, Phantom Session-0 copy, `0%` wndproc tests) | Yes (`windows.py`, `tracker.py` hashes scancodes) | Tracker pass (`94%`); `detector.py` `57%` (`L390` skipped) | Opt-in skipped; no real BadUSB hardware | `PARTIAL` (`AUD-HID-001`) |
| **Linux `evdev` Keystroke Cadence** | Yes (`CAPABILITY_MATRIX`, `DEPLOYMENT`) | Buggy (`select()` dead-FD crash, 0.5s polling) | Wired in `linux.py` | Mocked `SimpleNamespace` pass; vacuous assert `:380` | **Zero real Linux execution** | `VERIFIED_FAIL` (`AUD-LINUX-001`) |
| **Port Blocking (`pnputil` / `sysfs` `authorized`)** | Yes (`README`, `CAPABILITY_MATRIX` overclaims Pre-Driver) | Partial (`A10-04` no `confirm_console_hid`; UASP `service.py:531` fails; English fallback) | Yes (`PolicyEngine`, `/devices/{block,allow}`) | Mocked subprocess/sysfs pass (`77%` cov) | **Dry-run only** (zero live elevated PnP/sysfs blocks) | `PARTIAL` (`AUD-SEC-003`, `AUD-WIN-001`, `AUD-DOC-001`) |
| **Whitelist & Policy Modes (`enforce`/`balanced`/`audit_only`)** | Yes | Partial (`reconcile_whitelist_entry` orphans SCSI & skips serial=None; dead `device_class` UI) | Yes (`/policy/*`, `policy_settings`) | Backend policy tests pass (`84%` cov) | API integration pass; `WhitelistDialog.test.tsx` blocked | `PARTIAL` (`AUD-WIN-001`, `AUD-FE-001`) |
| **Read-Only USB Storage Scan, YARA-X, MS-OVBA, Archives** | Yes | Partial (`A10-06` TAR DoS, trailing corrupt TAR `clean`, `SVI` `EXCLUDED`->`SAFE`, Monitor scan DB persistence broken) | **Broken** on Monitor daemon scans (`AUD-SEC-001`); manual `/storage/scan` works | `test_scanner_*` pass; no `A10-06`/`SVI` tests | Temp local files only; no live USB flash E2E | `VERIFIED_FAIL` (`AUD-SEC-001`, `AUD-SCAN-001`, `AUD-SCAN-002`) |
| **Opt-In Host AV Probe (Defender / ClamAV)** | Yes (`README`, `.env.example`, `DEPLOYMENT`) | Partial (`A10-11` `shutil.which("MpCmdRun.exe")` first) | Yes (`analyzer.py`, `scanner.py`) | **0% test execution (`analyzer.py:869-903`)** | Windows Defender present, probe disabled by default | `PARTIAL` (`AUD-SCAN-003`) |
| **Reversible SHA-256 Quarantine Vault** | Yes (`README`, `SECURITY_THREAT_MODEL`) | Partial (`NEW-02` restore fixed; `A10-12` `reconcile()` arbitrary delete; `A10-01` `//` UNC bypass; `delete_record` pre-commit unlink; C5 broken for Monitor) | Yes (`/quarantine*`, `QuarantineVault`) | Quarantine unit/API pass; E2E blocked before Vault tab | Temp local FS only | `VERIFIED_FAIL` (`AUD-DB-001`, `AUD-SEC-002`, `AUD-SEC-001`) |
| **SQLite v4 Hash-Chained Telemetry, Retention & Backup/Restore** | Yes | Partial (Backup/restore staging works, `A10-03` skips `verify_chain()`, `A10-07` `NUL`/ADS names, purge anchors pre-broken gaps, `audit_log` unchained) | Yes (`EventStore`, `DatabaseBackupManager`, `/database/*`) | Backend DB/migration tests pass; `A10-03`/`07` fail | Temp SQLite + inadvertent live v3->v4 DB migration | `PARTIAL` (`AUD-DB-002`, `AUD-DB-003`) |
| **Dashboard SPA & WebSocket Live Telemetry** | Yes | Partial (`await refreshAll()` modal lag, `/summary` omits `enforcement_status`, contrast `<3:1`, misleading toast/titles) | Yes (`App.tsx`, `WS /ws/telemetry`) | `vite build` passes; `tsc`/`vitest` fail; **E2E fails at `:465`** | Built offline bundle verified | `VERIFIED_FAIL` (`AUD-FE-001`, `AUD-FE-002`, `AUD-TEST-001`) |
| **CSV / JSON / Incident PDF Exports** | Yes | Partial (`reports/common.py` & `incident_pdf.py` still overclaim `"Blocked"`/`"Verified"`, PDF mixes 500-event & DB counts, `;` CSV missed) | Yes (`/reports/*`) | `test_reports.py` passes (misses overclaim assertions) | PDF binary checked in unit tests | `PARTIAL` (`AUD-DOC-001`) |
| **Windows / Linux Packaged Installers & Service** | Yes (`DEPLOYMENT.md`, `README.md`) | Partial (`<3` schema checks, rollback gaps, `::1`, missing `--since`/`SERVICE_MANAGED`) | Launchers invoke `service.py` | Syntax AST/`bash -n`/helpers pass | **Zero real install/upgrade/uninstall execution** | `NOT_TESTED_ENVIRONMENT` (`AUD-DEPLOY-001`) |

# 14 — Documentation, Report Copy, UI Labels, and Prior Remediation Claim Accuracy

## 1. Primary Documentation (`README.md`, `docs/*.md`, `code/.env.example`) vs Code Truth (`AUD-DOC-001`)

| Document & Lines | Claimed in Docs | Verified Ground Truth at `HEAD c1f5693` | Status |
| :--- | :--- | :--- | :---: |
| `README.md:30` | `"HttpOnly; SameSite=Lax cookie"` | `security.py:529` sets **`SameSite=Strict`** (`samesite="strict"`) | `VERIFIED_FAIL` (`A11-03`) |
| `README.md:30` | Interactive launch not noted on bare URL overview | Bare `http://127.0.0.1:8000/` shows `"Session required"`; requires launcher ticket (`POST /auth/launch-ticket`) | `VERIFIED_FAIL` (`A11-10`) |
| `README.md:3,11,30,48,130`; `docs/ARCHITECTURE.md:3,64,66,79,94,96`; `docs/CAPABILITY_MATRIX.md:17`; `docs/SECURITY_THREAT_MODEL.md:14,37,40`; `docs/TROUBLESHOOTING.md:80` | `"SQLite schema v3"` / `"8 tables"` / `"SCHEMA_VERSION = 3"` / `"user_version > 3"` | `core/migrations.py:36` **`SCHEMA_VERSION = 4`** with **`9` tables** (added `event_chain_anchors`) | `VERIFIED_FAIL` (`A11-04`) |
| `README.md:11,21-22`; `docs/ARCHITECTURE.md:37,86`; `docs/CAPABILITY_MATRIX.md:13`; `docs/SECURITY_THREAT_MODEL.md:60` | `"21 rules (18 .yar + 3 built-in)"`, stale `e600cd7e...`, `"36 KiB header read"`, `">5 MiB tail YARA check"`, `"32 MiB/64 MiB ZIP/TAR streaming"` | **`23` reported rules (`20 .yar + 3 built-in` + 1 internal = `24` compiled)**, hash **`987e38ed3fd1...`**, `_HEADER_BYTES = 40 KiB`, **`1 MiB` sliding windows up to `1 GiB`** (`config.py:137-146`), `_inspect_tar` uses `tarfile r|*` without Skip-budget guard | `VERIFIED_FAIL` (`A11-05`) |
| `docs/TROUBLESHOOTING.md:42` | Cites `"informational (0/100 SAFE)"` | Legacy `informational` remapped to `ScanClassification` (`unable_to_scan`/`partially_scanned`/`clean`) | `VERIFIED_FAIL` |
| `README.md:11,24`; `docs/ARCHITECTURE.md:57,136`; `docs/CAPABILITY_MATRIX.md:14`; `docs/SECURITY_THREAT_MODEL.md:61-64`; `docs/TROUBLESHOOTING.md:51` | `"cross-drive target_dir restore on mounted USB volumes"`, `"Host system drives (C:\\) rejected"`, `"unlinks removable source file before committing"` | Restore permits **any validated local directory** (`target_dir`, incl. e.g. `C:\Recovered` outside OS protected dirs; UNC rejected); **`quarantine.py:766-816` commits `QUARANTINED` FIRST, then unlinks source** (`NEW-02` fix!) | `VERIFIED_FAIL` (`A11-06`) |
| `docs/ARCHITECTURE.md:142`; `docs/CAPABILITY_MATRIX.md:19`; `docs/SECURITY_THREAT_MODEL.md:77` | Frontend attempts session refresh on WebSocket close **`1008`** | Close **`4401`** refreshes once; **`1008`** is Origin/Host policy violation (`useTelemetryWebSocket.ts:161-186`) | `VERIFIED_FAIL` (`A11-09`) |
| `docs/CAPABILITY_MATRIX.md:31` | **`"Linux Pre-Driver Port Authorization"`** | Post-enumeration `authorized=0` de-authorization (`capabilities.py:871,924-930`) — overclaim | `VERIFIED_FAIL` (`A11-07`) |
| `docs/CAPABILITY_MATRIX.md:33` | Cites deleted static `deploy/linux/{usb-analyzer-api.service, usb-analyzer-monitor.service}` & `ReadWritePaths=/sys` | Replaced by `*.service.in` + `usb-analyzer.env.in`; `ReadWritePaths=/sys` removed | `VERIFIED_FAIL` (`A11-08`) |
| `README.md:30`, `ARCHITECTURE.md:56`, `CAPABILITY_MATRIX.md:19`, `SECURITY_THREAT_MODEL.md:76` | Lists `"16 GET + 12 POST + 3 DELETE + WS"` | Actual routes = **`24 GET` (16 Auth + 8 open/docs) + `14 POST` + `3 DELETE` + `1 WS` = `42`** | `VERIFIED_FAIL` |
| `README.md:64-113` | Setup creates `code\.venv`, CLI commands run `.\venv` | Both venvs exist; inconsistent dev instructions | `VERIFIED_FAIL` |
| `README.md:11`, `CAPABILITY_MATRIX.md:11-22`, `ARCHITECTURE.md:113` | Point-in-time historical benchmark metrics (`30.86ms`/`142.3x`, `131`/`119` files, etc.) | Historical numbers un-refreshed on `c1f5693` | `PARTIAL` (`A11-10`) |
| `code/.env.example` | Path anchoring & `Settings` parity (`NEW-09`) | Path anchoring fixed & verified (`test_deploy_static.py:119-148`), 17 active + 11 commented keys accurate, omits 21 newer `Settings` fields (19 scanner/worker limits, `app_version`, `host_av_timeout_seconds`) | `PARTIAL` (`NEW-09`) |

---

## 2. User-Facing Outputs, PDF/Reports, & Remediation Claims Accuracy

### Report & UI Strings That Still Mislead Operators (`A11-11`, `A11-12`)
1. `code/usb_analyzer/reports/common.py:188-197` (`classify_event_verdict`): returns `"Blocked (Elevate for PnP Disable)"` when `blocked is False` and `"Isolated & Blocked"` when `blocked` is omitted (instead of deriving from `_BLOCK_ACTION_BY_STATUS` & `enforcement_status`); line `192` returns `"Contained / Review"`; line `315` still falls back to `"Standard peripheral verified"`.
2. `code/usb_analyzer/reports/incident_pdf.py:809`: KPI box `"BLOCKED"` hardcodes `"Ports isolated"` unconditionally, AND lines `728, 805-811, 1119-1128` (`api/main.py:1955-1962`) mix DB-wide `store.count()` into Cell 4 next to `500`-event-window KPIs without clarifying the window limit.
3. `code/frontend/src/components/InspectionSection.tsx:152`: Verdict menu `safe` subtitle says `"Verified and authorized peripherals"`.
4. `code/frontend/src/App.tsx:1379` & `ThreatAlertDecisionDialog.tsx:109`: Dialog defaults to **`"Real-Time Threat Decision"`** (implies real-time/pre-execution interception).
5. `code/frontend/src/App.tsx:260-266` (`pushToast`): Default toast titles label `danger` errors (including failed scans, failed quarantine, API failures) **`"Threat Intercepted"`**, `safe` actions (Clear Log, Whitelist add, Policy switch) **`"Verified Safe"`**, and `warning` actions (Whitelist revoke, Delete) **`"Containment Alert"`**.
6. `code/frontend/src/components/dialogs/MitreMatrixDialog.tsx:17-24, 90`: Treats paired technique as `"Partial"` even when containment/primary control is `INACTIVE`/`UNAVAILABLE`, and labels `T1027` rules as `"active YARA-X rules"` without checking `yara_x_active`.

### Verification of Prior Remediation Documents (`productization/`)
- **`productization/REMEDIATION_TRACEABILITY.md`:** Over-optimistic (`40 / 49` claimed `"Fixed & Verified"` vs `11 / 49` `VERIFIED_PASS` verified independently here).
- **`productization/comprehensive_remediation/HANDOFF_PROMPT.md`:** Accurately disclosed incomplete `A10-06`, `A10-07`, `A10-03` follow-up, `A10-04`, `A10-08..12`, `A11` items, and 5 vacuous tests, **but** omitted the `A10-02` regression breaking Monitor scan persistence (`AUD-SEC-001`) + failing Playwright E2E, the `//127.0.0.1/c$` bypass (`A10-01`), the trailing corrupt TAR `clean` verdict (`AUD-SCAN-001`), the `System Volume Information` `SAFE` verdict (`AUD-SCAN-002`), the UASP `StorageScanService`/`reconcile_whitelist_entry` bugs (`AUD-WIN-001`), missing `node_modules` `vitest` (`AUD-TEST-001`), and the informal `"50-55%"` estimate.
- **`02_FEATURE_PRESERVATION_REGISTER.md` & `03_ARCHITECTURE_AND_CONTRACT_CHANGES.md` & `05_DATABASE_AND_DATA_INTEGRITY_REPORT.md` & `08_DEPLOYMENT_AND_PACKAGING_REPORT.md`:** Generally accurate architectural summaries at commit `1961635`, except omitting later regressions (`A10-02` / Monitor disconnect, `/summary` omitting `enforcement_status`), noting `Bandit` B613/B608 reported in `review_A11_acceptance.md` WAS subsequently fixed in `0e4c7cb`, and confirming `VolumePresence` remains unused (`03`, `HANDOFF_PROMPT`).

# 15 — Regression Analysis and Historical Gap Reconciliation

**Audited Baseline Comparison:** `b86a4d9a71700e62d48c7bc3d48832119340162a` -> `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374`, `23` commits)  
**Machine-Readable Source of Truth:** [`issue_ledger.json`](issue_ledger.json) & [`issue_ledger.csv`](issue_ledger.csv) (`116` total tracked records: `22 AUD-*`, `49 ISS-*`, `20 NEW-*`, `13 A10-*`, `12 A11-*`)

---

## 1. Executive Reconciliation: Claimed Progress vs Verified Truth

| Historical Claim Source | Stated Claim at `HEAD c1f5693` | Independently Verified Outcome |
| :--- | :--- | :--- |
| `productization/REMEDIATION_TRACEABILITY.md` | `"40 / 49 ISS-*"` marked `Fixed & Verified`, `"5"` `Delivered + Documented Scope Boundary`, `"4"` `Implemented / Statically Verified` (`0` Failed) | **`11 / 49` `VERIFIED_PASS`**, **`28 / 49` `PARTIAL`**, **`3 / 49` `VERIFIED_FAIL`** (`ISS-CRIT-04`, `ISS-DOC-01`, `ISS-MNT-03`), **`5 / 49` `NOT_TESTED_ENVIRONMENT`**, **`2 / 49` `ACCEPTED_LIMITATION`** |
| `productization/comprehensive_remediation/HANDOFF_PROMPT.md` | Informal `"50-55%"` estimate; `"592+ passed"`; omits `A10-02` Monitor scan regression and live E2E break | Across all **94 distinct historical requirements** (`49 ISS + 20 NEW + 13 A10 + 12 A11`): **`17 / 94` (`18.1%`) `VERIFIED_PASS`**, **`49 / 94` (`52.1%`) `PARTIAL`**, **`21 / 94` (`22.3%`) `VERIFIED_FAIL`**, **`5 / 94` (`5.3%`) `NOT_TESTED_ENVIRONMENT`**, **`2 / 94` (`2.1%`) `ACCEPTED_LIMITATION`** |

> [!NOTE]
> The `17 / 94` ratio measures requirement-item closure equally across the overlapping `ISS`, `NEW`, `A10`, and `A11` backlogs. It is **not** a weighted measure of engineering completeness (many `PARTIAL` items reflect `80–90%` completed implementation with one remaining edge defect), nor does it override the binary release gate (`NO-GO` due to `13` release-blocking `AUD-*` findings).

---

## 2. Newly Introduced Regressions and Defects (`b86a4d9..c1f5693`)

1. **`AUD-SEC-001` (`P0 - Critical`) — `A10-02` Fix (`c3f77a3`) Broke Monitor Scan DB Persistence & Live E2E:**
   - **What changed:** Commit `c3f77a3` removed `_persist_scan_if_completed()` from `POST /api/v1/events` (`api/main.py:971-983`) to stop external clients from forging `file_scans`/`file_analyses` rows for C5 quarantine authorization, attaching persistence instead only to `_ApiScanEventSink` inside `POST /api/v1/storage/scan` (`api/main.py:277-289`).
   - **Regression caused:** Both Windows (`device_monitor/windows.py:1806-1827`) and Linux (`device_monitor/linux.py:1367-1388`) detached Monitor daemons run `StorageScanService` (`storage_scanner/service.py:516-559`) over `ApiEventClient -> POST /api/v1/events`, which still returns `HTTP 201` and increments `/summary` `storage_scans`, **but persists zero `file_scans`/`file_analyses` rows**. Consequence: `Files` tab stays empty (`0 scan(s) · 0 file(s)`), post-block C5 quarantine returns `HTTP 403 Forbidden`, and `pytest tests/test_e2e_browser.py:465` fails live (`AssertionError` in `32.60s`).
2. **`AUD-SCAN-001` (`P1 - High`) — Trailing Corrupt TAR Headers Classify as `"clean"`:**
   - After a valid TAR entry, switching `_inspect_tar` (`storage_scanner/signatures.py:1198-1270`) to streaming `tarfile.open(..., mode="r|*")` hits Python's `tarfile` EOF termination on corrupted trailing headers without raising `TarError`, causing valid-prefix / corrupted-tail TARs to return `scan_classification = "clean"` (confirmed in `probe_3`: `trailing_corrupt_classification: "clean"`). Simultaneously, `A10-06` bounded seeking remains unimplemented (`64 MiB` `.tar.gz` with `0.05s` budget ran `12.179s`).
3. **`AUD-SCAN-002` (`P1 - High`) — `System Volume Information` Excluded Files Emit `"SAFE"` / `"Verified Clean"`:**
   - Adding `"excluded"` to `StorageScanService._SAFE_AGGREGATES` (`storage_scanner/service.py:44, 498-511`) causes a drive whose only non-empty hidden payload lives inside `System Volume Information\evil.ps1` (`files_scanned=0`, `excluded_count=1`) to emit `verdict="SAFE"` and `action_taken="Verified Clean"` (confirmed in `probe_7`).
4. **`AUD-SEC-002` (`P1 - High`) — Forward-Slash UNC Bypass & Frontend Regex Mismatch (Incomplete `A10-01` in `0e4c7cb`):**
   - `quarantine.py:150-164` rejects backslash `\\...`, `\\?\`, `\\.\`, and protected Windows prefixes, but does not normalize `/` -> `\` before prefix checks, leaving `//127.0.0.1/c$/Windows` and `//localhost/admin$/System32` returning `_is_non_local_windows_path = False` and `_is_protected = False` (confirmed in `probe_2`), while `QuarantineConfirmDialog.tsx:40` and `quarantine-and-backup.test.ts:9` still accept UNC paths rejected by the backend.
5. **`AUD-DEPLOY-001` (`P1 - High`) — Schema `3 -> 4` Broke Installer Pre-Upgrade Guards:**
   - `core/migrations.py:36` bumped `SCHEMA_VERSION = 4`, leaving stale `< 3` checks in `deploy/windows/UsbAnalyzerDeploy.psm1:475` and `deploy/linux/install.sh:379`.
6. **`AUD-FE-001` (`P1 - High`) — `/summary` Contract Drop & `"unreadable"` Quarantine UI Bugs:**
   - `api/main.py:864-878` constructs `SummaryDevice` without `enforcement_status`, collapsing `Isolated`, `block_requires_reboot`, and `unavailable` devices to `"unverified"` on Overview (`status.ts:175-186`). Meanwhile `InspectionSection.tsx:936-942, 1075` matches non-hex `"(unreadable)"` / empty `sha256` against quarantined hashes and enables `Isolate` on unreadable `score=20` entries.
7. **`AUD-TEST-001` & `AUD-PERF-001` — Local `node_modules` Gap & `static/dist` CRLF Checkout Drift:**
   - `code/frontend/node_modules` omits `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom`, failing `npx tsc --noEmit` (`exit 2`, 21 errors) and `npx vitest run` (`exit 1`) offline. `.gitattributes` omits `code/usb_analyzer/api/static/dist/**`, producing CRLF checkout diffs on `index.html`, `index-BL1zJu11.css`, and `index-DIC5Mkki.js` vs clean Vite builds.

---

## 3. Complete Historical `ISS-*` Reconciliation (`49 / 49` Items)

| ID | Original Severity | Component | Traceability Claim | Independent Status | Linked `AUD-*` | Verified Summary / Remaining Gap |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `ISS-CRIT-01` | Critical | `engine.py`, `monitor.py`, `api/main.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-003`, `AUD-HID-001` | Startup console baseline + balanced HID fixed; `POST /devices/block` lacks `confirm_console_hid` (`A10-04`). |
| `ISS-CRIT-02` | Critical | `fingerprint.py`, `monitor.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `expected_serials` set per `(VID, PID)` verified passing in `test_fingerprint.py` & `test_device_monitor.py`. |
| `ISS-CRIT-03` | Critical | `detector.py`, `win32_ctypes.py` | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | x64 ctypes signatures added; `wndproc`/`WM_INPUT` path (`57%` cov) unexecuted without opt-in env; tracker disconnect leak remains. |
| `ISS-CRIT-04` | Critical | `hid_detector/detector.py` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-LINUX-001` | `LinuxEvdevBackend` keeps `0.5s` polling, exits `_read_loop` on `select()` dead-FD bug (`L790-794`), and has zero Linux kernel execution. |
| `ISS-SEC-01` | Critical (Scope) | `windows.py`, `linux.py`, `capabilities.py`, `docs/` | Delivered + Scope Boundary | `PARTIAL` | `AUD-DOC-001` | SetupAPI & `capabilities.py` wording improved; `docs/CAPABILITY_MATRIX.md:31` still claims `"Linux Pre-Driver Port Authorization"`. |
| `ISS-SEC-02` | High | `config.py`, `service.py`, `security.py`, `quarantine.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-006` | `O_EXCL` + in-memory token cache fixed; `config.py:389-390` falls through if `win32security` & `icacls` both fail, `os.link` loser ACL & `data_dir` errors unchecked. |
| `ISS-SEC-03` | High | `fingerprint.py`, `detector.py` | Fixed & Verified | `PARTIAL` | `AUD-HID-001` | `hDevice==0` software attribution isolated; `detect_spoofed_identity` still returns `False` on `port:`/`bus:`/`synthesized:`/`a&b&c` serials; phantom helper message at `:540`. |
| `ISS-SEC-04` | Medium | `api/main.py`, `api/security.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-004`, `AUD-SEC-005` | Launch-ticket, Host `421`, `SameSite=Strict`, & `A10-05` rate limit fixed; WS CSRF (`A10-08`), logout/revocation (`A10-09`), & `ALLOW_TESTSERVER` (`A10-10`) remain. |
| `ISS-FUNC-01` | High | `quarantine.py`, `api/main.py`, `QuarantineConfirmDialog.tsx` | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-SEC-002`, `AUD-SEC-001` | Unified DDL & `NEW-02` commit-before-unlink fixed; `A10-12` `reconcile()` arbitrary unlink, `A10-01` `//` UNC, & `A10-02` Monitor C5 `403` remain. |
| `ISS-FUNC-02` | High | `windows.py`, `engine.py`, `enforcement.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | `CM_Get_Parent` & `/devices/block\|allow` parent canonicalization work; `StorageScanService._scan`, C5 `/quarantine`, whitelist reconcile, & NTFS mounts remain broken. |
| `ISS-FUNC-03` | High | `enforcement.py`, `api/main.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `_probe_cfgmgr32_status` handles already-started, disabled, and missing ports cleanly (mocked & prior host logs; hardware requires admin). |
| `ISS-FUNC-04` | High | `frontend/src/*` | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-DOC-001` | 12s reset & dialog error displays improved; phantom `device_class`, `FileForensicDialog` leaked `isolateError`, & `"(unreadable)"` sha256 match remain. |
| `ISS-FUNC-05` | Medium | `database.py`, `migrations.py`, `api/main.py` | Fixed & Verified | `PARTIAL` | `AUD-DB-002`, `AUD-DB-003`, `AUD-PERF-001` | Staged restore, safety backup, & `v>4` guard added; `A10-03` chain verify missing on restore, `A10-07` backup names, & purge anchor/PDF gaps remain. |
| `ISS-DET-01` | High | `storage_scanner/{signatures,analyzer,scanner,service}.py` | Fixed & Verified | `PARTIAL` | `AUD-SCAN-001`, `AUD-SCAN-002` | Sliding 1 MiB window, MS-OVBA, ZIP bomb/ZipSlip, 40 KiB ISO header fixed; `A10-06` TAR skip DoS, corrupt tail clean, & SVI `EXCLUDED -> SAFE` remain. |
| `ISS-DET-02` | High | `usb_malware.yar`, `analyzer.py`, `tracker.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `HEURISTIC_SCORE_CAP=79`, PE checks, Authenticode evidence, & `KeystrokeDynamicsTracker` cadence/`is_robotic` gating verified passing. |
| `ISS-ARCH-01` | Medium | `monitor.py`, `capabilities.py`, `policy/store.py`, `service.py` | Fixed & Verified | `PARTIAL` | `AUD-SEC-001`, `AUD-SCAN-002`, `AUD-WIN-001` | SQLite `policy_settings` syncs mode/blocked IDs/heartbeat; 1s cache TTL, `StorageScanService` manifests, HID trackers, & Monitor->DB scan persistence remain split. |
| `ISS-ARCH-02` | High | `api/main.py`, `api/security.py` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | Most mutations offloaded via `asyncio.to_thread`; lifespan, WS auth, `.stat()` CSP, `/quarantine` sync, & backup/restore prechecks still run sync on event loop. |
| `ISS-ARCH-03` | Low-Med | `api/main.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | PEP 562 lazy `__getattr__` + `create_app()` factory eliminates import-time side effects (`test_api_security.py:652`). |
| `ISS-PERF-01` | High | `windows.py`, `storage_scanner/service.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | SetupAPI + `cfgmgr32` enumeration and async `check_and_reschedule_async` verified (live WMI fallback edge noted in `AUD-WIN-001`). |
| `ISS-PERF-02` | Low | `api/main.py`, `core/capabilities.py` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | `SignatureEngine` & `15s` AV probe cached; repeated SQLite/psutil/process probes keep `/capabilities` at `44.07ms` on empty DB. |
| `ISS-PERF-03` | Low | `database.py`, `migrations.py`, `OverviewSection.tsx` | Fixed & Verified | `PARTIAL` | `AUD-PERF-001` | `add_many`, composite indexes, & `get_summary_counts` added; `/summary` still loads up to `10,000` events + `10,000` quarantine rows in Python. |
| `ISS-REL-01` | Medium | `service.py`, `process_lifecycle.py`, `capabilities.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | Service lock + `cmdline`/`create_time` guard prevent duplicate spawn & PID reuse; `_terminate_pid_tree` still invokes `TerminateProcess` without graceful IPC stop. |
| `ISS-REL-02` | Medium | `service.py`, `scanner.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Separate boot logs & mid-scan unplug sets `cancelled=True` / `partially_scanned` cleanly. |
| `ISS-REL-03` | Medium | `database.py`, `quarantine.py` | Fixed & Verified | `PARTIAL` | `AUD-DB-001`, `AUD-DB-003` | WAL backup sidecar cleanup & `NEW-02` restore ordering fixed; `delete_record` unlinks pre-commit without lock & `reconcile()` lacks validation (`A10-12`). |
| `ISS-REL-04` | High | `policy/enforcement.py` | Fixed & Verified | `PARTIAL` | `AUD-WIN-001` | `cfgmgr32` bitmask, exit codes `5/3010/1641`, & EN/DE/FR/ES tokens added; fallback `_verify_device_state` regex/tokens stay English-only. |
| `ISS-XPLAT-01` | High | `deploy/linux/*`, `linux.py`, `detector.py` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | Zero live Linux kernel/udev/evdev/systemd runs; CI `ubuntu-latest` omits `--extra linux`. |
| `ISS-XPLAT-02` | High | `deploy/linux/{*.service.in, install.sh}` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | `.service.in` renders custom paths cleanly; `install.sh` has rollback order & `< 3` check bugs; never run on systemd. |
| `ISS-XPLAT-03` | High | `deploy/linux/*.service.in`, `docs/DEPLOYMENT.md` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | `ReadWritePaths=/sys` removed; `udisks2 0700` mount constraint & `ProtectSystem=strict` unverified on desktop Linux. |
| `ISS-XPLAT-04` | Med-High | `device_monitor/linux.py`, `capabilities.py` | Fixed & Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-LINUX-001` | `pyudev.Monitor`, `sys_path` fix, `dm-10` exact match, & Linux capability probe added in code; mocked tests only (`wait_for_change` returns immediately without monitor/`stop_event`). |
| `ISS-DEP-01` | High | `deploy/windows/*`, `deploy/linux/*`, `*.bat` | Impl / Statically Verified | `NOT_TESTED_ENVIRONMENT` | `AUD-DEPLOY-001` | Scripts authored and syntax-checked (`PS AST 0 err`, `bash -n 0`), but `< 3` schema & rollback bugs remain and no live install/upgrade ran. |
| `ISS-DEP-02` | Medium | `deploy/windows/*`, `*.bat`, `docs/` | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001` | Layout alignment & `stop_usb_analyzer.bat` Task Scheduler stop fixed; `start_usb_analyzer.bat` omits `--since`, `install_service.ps1` emits unbracketed `::1`, `< 3` check remains. |
| `ISS-DEP-03` | Medium | `.github/workflows/ci.yml` | Fixed & Verified | `PARTIAL` | `AUD-DEPLOY-001`, `AUD-TEST-001` | Added `bash -n`, PS AST, LF check, wheel check; omits Python `3.11`/`3.12`, `--extra linux`, wheel install test, and live E2E currently fails. |
| `ISS-UI-01` | High | `console.css` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Primary text/buttons meet AA; Settings checkboxes (`2.07:1`), borders (`1.23–2.62:1`), dark metric bars (`1.77–2.24:1`), & empty donut (`2.21:1`) fail `3:1`. |
| `ISS-UI-02` | High | `CommandSidebar.tsx`, `App.tsx` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Collapsed `<aside>` uses `inert`; `#app-main-wrap` lacks `inert` when mobile drawer overlay is open. |
| `ISS-UI-03` | High | `ModalDialog.tsx` + 5 wrappers | Fixed & Verified | **`VERIFIED_PASS`** | `—` | `useRetainedValue` keeps `<dialog>` mounted through close animation and restores focus cleanly. |
| `ISS-UI-04` | High | `ScrollRegion.tsx` + dialogs/cards | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | `ScrollRegion` (`tabIndex=0`) wraps main/dialog tables; `WhitelistPolicyCard` & `DeviceInspectionDialog` `<pre>` lack `tabIndex=0`. |
| `ISS-UI-05` | Low-Med | `App.tsx`, `client.ts`, `CustomMenu.tsx`, `useTelemetryWebSocket.ts` | Fixed & Verified | `PARTIAL` | `AUD-FE-001`, `AUD-FE-002` | Search seq/abort, `4401` renew / `1008` stop, & `ToastStack` popover fixed; `CustomMenu` Label-in-Name & `handleRangeChange` abort guard remain. |
| `ISS-DOC-01` | Medium | `README.md`, `docs/*.md`, `productization/` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-DOC-001` | `README`/`docs` cite `SameSite=Lax`, SQLite `v3`/`8` tables, `21` YARA rules, cross-drive restore, WS `1008` refresh, Linux Pre-Driver, & deleted `.service` units. |
| `ISS-DOC-02` | Low-Med | `code/.env.example`, `config.py`, `README.md` | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | `.env.example` relative path hazard fixed (`test_deploy_static.py`); README mixes `.venv` paths & `.env.example` omits `21` Settings keys. |
| `ISS-MNT-01` | Low | `reports/common.py`, `api/main.py`, `policy/models.py` | Fixed & Verified | `PARTIAL` | `AUD-DOC-001` | Shared helpers extracted; `classify_event_verdict` still hard-codes `"Isolated & Blocked"` / `"Contained / Review"` ignoring `_BLOCK_ACTION_BY_STATUS`. |
| `ISS-MNT-02` | Low | `pyproject.toml`, `package.json`, `__init__.py`, `config.py` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Unified `__version__ == "0.2.0"` and narrowed broad `except Exception` blocks cleanly. |
| `ISS-MNT-03` | Medium | `code/tests/*.py` | Fixed & Verified | **`VERIFIED_FAIL`** | `AUD-TEST-001` | Non-E2E `81%` (`627 passed, 7 skipped`), but E2E fails live, Vitest missing locally, all 5 Section 6.5 vacuous tests + 32 bare `pytest.raises` remain, `detector.py` stays `57%`. |
| `ISS-OPT-01` | Low (Enh) | `index.html`, `console.css`, `SettingsDialog.tsx`, `ActivityTimelineCard.tsx` | Fixed & Verified | `PARTIAL` | `AUD-FE-002` | Dark theme + FOUC guard complete; `<3:1` UI contrast & Chart.js `prefers-reduced-motion` (`ActivityTimelineCard`) remain. |
| `ISS-OPT-02` | Low (Enh) | `App.tsx`, `SettingsDialog.tsx`, `BackupResultDialog.tsx` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | Confirm dialogs wrap Purge/Restore, `BackupResultDialog` shows integrity, sound persists, `>10k` banner & truncation caption implemented. |
| `ISS-OPT-03` | Low (Enh) | `code/pyproject.toml` | Fixed & Verified | **`VERIFIED_PASS`** | `—` | SPDX `license = "MIT"` and `setuptools>=77.0.3` cleanly resolved in `uv.lock` (`77` pkgs). |
| `ISS-FUT-01` | Info (Opt) | `analyzer.py`, `scanner.py`, `capabilities.py` | Delivered + Scope Boundary | `PARTIAL` | `AUD-SCAN-003` | `clamscan --` & capabilities status fixed; `shutil.which("MpCmdRun.exe")` precedence (`A10-11`) & `0%` enabled-mode AV tests remain. |
| `ISS-FUT-02` | Info (Fut) | `detector.py`, `install_service.ps1`, `docs/` | Delivered + Scope Boundary | **`ACCEPTED_LIMITATION`** | `AUD-HID-001` | Session-0 `DEGRADED` status & interactive task default are intentional boundaries (`detector.py:540` text must stop citing nonexistent helper). |
| `ISS-FUT-03` | Info (Fut) | `99-usb-analyzer.rules`, `docs/` | Delivered + Scope Boundary | **`ACCEPTED_LIMITATION`** | `AUD-DOC-001` | Post-enumeration `authorized=0` de-authorization is intentional (`CAPABILITY_MATRIX.md:31` must drop `"Linux Pre-Driver"`). |
| `ISS-FUT-04` | Info (Fut) | `signatures.py`, `analyzer.py` | Delivered + Scope Boundary | **`VERIFIED_PASS`** | `—` | Pure-Python MS-CFB/OVBA decompression & Windows `WinVerifyTrust` Authenticode evidence verified passing. |

---

## 4. Complete Historical `NEW-*`, `A10-*`, and `A11-*` Reconciliations

### 4.1 `NEW-01` through `NEW-13c` (`20` Unique Ledger Entries)
- **`VERIFIED_PASS` (`4`):** `NEW-01` (read-only `GET /auth/session` + launch-ticket flow), `NEW-02` (`restore_file` commits `RESTORED` before `.quar` unlink + rollback), `NEW-08b` (`stop_usb_analyzer.bat` layout + `schtasks /End`), `NEW-10b` (`allow_dev_origins=False` + strict CORS/Origin `C2`).
- **`PARTIAL` (`16`):**
  - `NEW-03` -> `AUD-SEC-003`, `AUD-WIN-001`, `AUD-HID-001` (baseline & cadence fixed; `A10-04`, `reconcile_whitelist_entry`, Windows tracker leak remain).
  - `NEW-04` -> `AUD-LINUX-001` (`sys_path` fixed in source; unverified on Linux kernel).
  - `NEW-05` -> `AUD-DB-001`, `AUD-DB-002`, `AUD-DB-003` (staged restore + safety backup fixed; `A10-03`, `A10-07`, `A10-12` remain).
  - `NEW-06` -> `AUD-FE-001` (12s reset & glider fixed; phantom `device_class` remains).
  - `NEW-07` -> `AUD-SEC-001`, `AUD-WIN-001`, `AUD-FE-001` (C5 recorded-scan + API parent canonicalization added; `A10-02` broke Monitor DB scans, `StorageScanService._scan` uses raw `SCSI\DISK`, `VolumePresence` unused).
  - `NEW-08`, `NEW-08a`, `NEW-08c` -> `AUD-DEPLOY-001` (refactored layout/templates; `< 3` schema guards, upgrade/install rollback gaps, `::1`, `--since`, & zero VM tests remain).
  - `NEW-09` -> `AUD-DOC-001` (`.env.example` paths fixed; `README` `.venv` drift & 21 missing `.env.example` Settings keys).
  - `NEW-10` -> `AUD-SEC-004`, `AUD-SEC-005` (Host `421` & `?toast_action=` fixed; WS CSRF, logout, `ALLOW_TESTSERVER=1` remain).
  - `NEW-11` -> `AUD-WIN-001` (`dm-10` & `404 target_dir_missing` fixed; NTFS folder mounts still fail `_is_reparse_point` & `SYSTEMDRIVE`).
  - `NEW-12` -> `AUD-SCAN-001`, `AUD-SCAN-002`, `AUD-SCAN-003` (`1 MiB` window, OVBA, `HEURISTIC_SCORE_CAP=79`, Authenticode, FileForensic UI fixed; `A10-06` TAR DoS, corrupt tail clean, SVI `SAFE`, `A10-11` PATH remain).
  - `NEW-13`, `NEW-13a`, `NEW-13b`, `NEW-13c` -> `AUD-WIN-001`, `AUD-SEC-001`, `AUD-PERF-001`, `AUD-HID-001`, `AUD-FE-001`, `AUD-FE-002`, `AUD-DOC-001` (locks/`ToastStack`/`ModalDialog`/CSV fixed; `TerminateProcess`, async loop I/O, contrast, `refreshAll()` blocking, PDF/UI copy remain).

### 4.2 Security Review `A10-01`..`A10-13` (`13` Items)
| ID | Sev | Independent Status | Linked `AUD-*` | Exact Evidence at `HEAD c1f5693` |
| :--- | :---: | :---: | :--- | :--- |
| `A10-01` | High | `PARTIAL` | `AUD-SEC-002` | Backslash `\\...` fixed in `0e4c7cb`; forward-slash `//127.0.0.1/c$/Windows` & `//localhost/admin$/System32` bypass `_is_non_local_windows_path` & `_is_protected` (`probe_2`); UI regex accepts `\\server\share`. |
| `A10-02` | Critical | `PARTIAL` | `AUD-SEC-001`, `AUD-TEST-001` | Forged `POST /events` blocked, **but** legitimate Monitor `StorageScanService -> POST /events` lost persistence, returning `0` scans/`403` C5 quarantine & breaking E2E (`probe_1`, `test_e2e_browser.py:465`). |
| `A10-03` | High | `PARTIAL` | `AUD-DB-002` | Triggers & views rejected cleanly (`7864240`), **but** `verify_chain()` not called/surfaced on restore (tampered & NULL-hash DB return `200` `integrity="ok"` in `probe_4`) and foreign base tables allowed. |
| `A10-04` | High | `VERIFIED_FAIL` | `AUD-SEC-003` | Unimplemented: `POST /devices/block` on enrolled console keyboard succeeds `200 OK` without `confirm_console_hid` (`probe_final`). |
| `A10-05` | High | **`VERIFIED_PASS`** | `—` | Fixed in `1cf3b4d`: valid token & launch-ticket return `200` after 35 failed `401`/`429` spam requests (`probe_6`). |
| `A10-06` | High | `VERIFIED_FAIL` | `AUD-SCAN-001` | Unfixed: `64 MiB` `.tar.gz` w/ `0.05s` deadline ran `12.179s`; trailing corrupt TAR after valid member classified `"clean"` (`probe_3`). |
| `A10-07` | Med | `VERIFIED_FAIL` | `AUD-DB-003` | Unfixed: `NUL`, `CON.db`, `COM1.db`, `good.db:hid`, `backup.` accepted by `_resolve_safe_backup_path` (`probe_5`). |
| `A10-08` | Med | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: WebSocket connects with session cookie alone and emits `connected` (`probe_6`). |
| `A10-09` | Med | `VERIFIED_FAIL` | `AUD-SEC-004` | Unfixed: No `/auth/logout` endpoint or token revocation store; rotated cookies remain valid until expiry. |
| `A10-10` | Med | `PARTIAL` | `AUD-SEC-005` | `PYTEST_CURRENT_TEST` removed; legacy `USB_ANALYZER_ALLOW_TESTSERVER=1` returns `200` (`probe_6`) & `__module__` hooks remain. |
| `A10-11` | Med | `VERIFIED_FAIL` | `AUD-SCAN-003` | `clamscan --` fixed; `_find_windows_defender_cli` still runs `shutil.which("MpCmdRun.exe")` first (`analyzer.py:914`). |
| `A10-12` | Critical | `VERIFIED_FAIL` | `AUD-DB-001` | Unfixed: `QuarantineVault.reconcile()` deleted an external file outside `quarantine_dir` via a crafted `restoring` DB row (`probe_4`). |
| `A10-13` | Med | **`VERIFIED_PASS`** | `—` | Fixed in `0e4c7cb`: zero literal U+202E chars; `bandit -r usb_analyzer -ll` exits `0` (`0` Medium/High issues). |

### 4.3 Acceptance Review `A11-01`..`A11-12` (`12` Items)
| ID | Sev | Independent Status | Linked `AUD-*` | Exact Evidence at `HEAD c1f5693` |
| :--- | :---: | :---: | :--- | :--- |
| `A11-01` | High | `VERIFIED_FAIL` | `AUD-FE-001`, `AUD-TEST-001` | All modal handlers in `App.tsx` still `await refreshAll()`/`refreshCoreData()` before `onClose()`; E2E fails live at line `465`. |
| `A11-02` | Med | `PARTIAL` | `AUD-PERF-001` | Measured `44.07ms` (`/capabilities`) & `16.41ms` (`/summary`) on 0-row DB, but redundant SQLite opens, `3-4` `psutil` passes, & 10k-row fetches persist. |
| `A11-03`..`A11-10` | Med/Low | `VERIFIED_FAIL` | `AUD-DOC-001` | Stale `README.md` & `docs/*.md` (`SameSite=Lax`, SQLite `v3`/8 tables, `21` YARA rules, cross-drive restore, Linux Pre-Driver, `.service` units, WS `1008`, legacy timings/missing bare-URL note). |
| `A11-11` | Med | `VERIFIED_FAIL` | `AUD-DOC-001` | `reports/common.py:188-197,315` & `incident_pdf.py:809` emit `"Isolated & Blocked"`, `"Contained / Review"`, `"Standard peripheral verified"`, `"Ports isolated"`, & mix DB-wide counts into 500-row window UI. |
| `A11-12` | Med | `VERIFIED_FAIL` | `AUD-DOC-001`, `AUD-FE-001` | `InspectionSection.tsx:152` (`"Verified and authorized..."`), `ThreatAlertDecisionDialog` (`"Real-Time Threat Decision"`), & `App.tsx:260-266` (`"Threat Intercepted"` / `"Verified Safe"`) remain unchanged. |

---

## 5. Why Gaps Persist Across Remediation Waves

1. **Patch Isolation Over End-to-End Contract Closure:** Fixes (`A10-02` in `c3f77a3`, `0e4c7cb`, UASP parent resolution) targeted the specific offending function or unit test (`test_forged_scan_event.py`, `test_uasp_device_identity_api.py`), leaving adjacent execution paths (`Monitor -> POST /events`, `StorageScanService._scan`, `reconcile_whitelist_entry`, `//` forward slashes, `QuarantineConfirmDialog.tsx`) out of sync.
2. **Documentation & Tests Detached From Later Commits:** `README.md`/`docs/*.md` (`bf60bce`) were not regenerated after `SCHEMA_VERSION = 4`, `SameSite=Strict`, `WS 4401`, or YARA rule additions (`23`), while tests occasionally encoded buggy expectations (`test_quarantine_and_backup.test.ts:9`, `test_forged_scan_event.py:47`, `test_uasp_device_identity_api.py:124-130`).
3. **Host Environment Ceilings:** Without Linux VMs, Inno Setup (`ISCC.exe`), admin privileges, or attached UASP/BadUSB devices, platform scripts and kernel integrations remain statically validated rather than runtime-proven.

# 16 — Prioritized Remediation Roadmap (Phases A–G)

**Purpose:** Actionable, dependency-ordered execution sequence to resolve all `13` release-blocking `AUD-*` findings, clear the `8` non-blocking P2 quality/security/doc findings, and establish OS/hardware verification before any GA release tag.  
**Precondition Check:** Keep every confirmed fix intact (`NEW-01` auth bootstrap, `NEW-02` restore atomicity, `A10-05` failure-only rate limit, `A10-13` zero-bidi/Bandit `-ll`, MS-OVBA, `1 MiB` sliding YARA-X, `NEW-06` 12s poll fix, `ISS-UI-03` modal focus retention).

---

## Dependency Overview (`Phase Execution Graph`)

```
Phase A (P0 Blockers + Test Env Unblock)
   ├──▶ Phase B (DB Restore Chain & Vault Path Hardening)
   ├──▶ Phase C (TAR DoS, Excluded SVI Safe Verdict, Host AV Path)
   ├──▶ Phase D (Frontend Modal Speed, Contract Sync, WCAG Contrast) ──┐
   ├──▶ Phase E (UASP/HID Enforcement Safety, Linux Evdev, Auth/Perf)  ├──▶ Phase F (Tests & CI & Docs) ──▶ Phase G (Deploy Fixes + Clean VM / Hardware Acceptance)
```

---

## Phase A — Immediate P0 Fixes & Test Suite Unblocking (`~1–1.5 days`, Blocks All Downstream Testing)

1. **`AUD-DB-001` (`P0`) — Harden `QuarantineVault.reconcile()` (`A10-12`) & `delete_record` Lock (`quarantine.py:1108-1311`):**
   - In `_reconcile_restoring()` and `_reconcile_pending()`, validate that `quarantine_path` resolves strictly inside resolved `quarantine_dir` with zero intermediate symlinks/reparse points (`_has_reparse_point_component`) before inspecting or unlinking `.quar`; otherwise transition row cleanly to `FAILED` with an explicit error and zero filesystem side effects.
   - Validate `restore_target` through `_validate_restore_dir()` + `_is_non_local_windows_path()` + protected OS dirs before trusting target existence or auto-completing `restored`.
   - Serialize `QuarantineVault.delete_record()` with per-vault lock / `DELETING` DB state committed *before* unlinking `.quar`.
2. **`AUD-SEC-001` (`P0`) — Restore Trusted Monitor Scan Persistence (`A10-02` Regression) & Repair Live E2E (`test_e2e_browser.py`):**
   - **Design option (preferred):** Give `MonitorStorageScan` / `StorageScanService` direct authenticated persistence (`EventStore.save_scan_results()` under DB write lock OR a dedicated internal/local-service `POST /api/v1/storage/scans/internal` proof path distinct from untrusted `POST /api/v1/events`) so Monitor scans populate `file_scans` and `file_analyses` cleanly while public `POST /api/v1/events` stays unable to forge C5 quarantine authorization (`test_forged_scan_event.py`).
   - Fix `code/tests/test_e2e_browser.py:381-465` to exercise the real trusted scan/seed path and pass cleanly with `USB_ANALYZER_E2E_REQUIRE_BROWSER=1`.
3. **Sync Frontend `node_modules` (`AUD-TEST-001` prerequisite):**
   - Run `npm ci` inside `code/frontend` (with lockfile intact) to restore `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom` so `npx tsc --noEmit` and `npx vitest run` execute locally.
   - **Phase A Gate:** `pytest -W error::ResourceWarning` passes **all tests including `tests/test_e2e_browser.py`**, `test_forged_scan_event.py` rejects forged public `/events`, and a crafted `restoring` row outside `quarantine_dir` in `reconcile()` leaves host files untouched.

---

## Phase B — Restore Validation, Chain Integrity & Backup Hardening (`~1 day`)

1. **`AUD-SEC-002` (`P1`, `A10-01`) — Close Forward-Slash UNC & Frontend Mismatch:**
   - Normalize `"/" -> "\\"` (and strip trailing slashes) at the top of `_is_non_local_windows_path()` and protected-path comparisons in `quarantine.py:150-164, 875-902` so `//127.0.0.1/c$/Windows`, `//localhost/admin$/...`, and `//?/UNC/...` always reject cleanly.
   - Remove the UNC branch in `QuarantineConfirmDialog.tsx:40` (`^\\\\[^\\]+\\[^\\]+`), clarify the local-directory-only prompt text (replacing raw `"high_suspicious"` at `:169`), and update `quarantine-and-backup.test.ts:9`.
2. **`AUD-DB-002` (`P1`, `A10-03`) — Verify & Surface Event Hash Chain on Restore + Schema/Integrity Hardening:**
   - In `DatabaseBackupManager.restore_backup()` / `api/main.py:1738-1816`, run `verify_chain()` across `security_events` on the staged DB copy (fail/reject or require explicit override & surface exact `integrity` boolean/`broken_ids` in `DatabaseRestoreResponse` — never return `integrity="ok"` on tampered chains).
   - Remove NULL-hash silent laundering in `migrations.py:162-177`; verify unexpected foreign *base tables* alongside triggers/views; hash-chain `audit_log` or document immutability constraints; enable `PRAGMA foreign_keys = ON` after fixing `file_scans.device_id` -> `NULL` / orphan migration handling.
3. **`AUD-DB-003` (`P2`, `A10-07`) — Harden Backup Names & Listing:**
   - Reject Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` ignoring `.db`/extensions), `:` (ADS), and trailing dots/spaces in `_resolve_safe_backup_path` (`api/main.py:434-463`). Filter `.db-wal`/`.db-shm` out of `list_database_backups` and guard backup inspection against reparse points (`database.py:1109-1159`).
   - **Phase B Gate:** `probe_2`, `probe_4`, and `probe_5` equivalents become automated negative tests passing in pytest.

---

## Phase C — Storage Scanner, Archive DoS, SVI & Host AV Hardening (`~1 day`)

1. **`AUD-SCAN-001` (`P1`, `A10-06`) — Bounded TAR Stream Inspection & Trailing Corruption:**
   - Replace unbounded `tarfile` `mode="r|*"` skipping in `signatures.py:1198-1270` with a bounded/chunked stream reader enforcing `deadline.check()` and `max_uncompressed_bytes` across *discarded/skipped* member bytes (not only inspected files).
   - After reading entries, inspect residual stream framing or checksum framing so corrupted trailing TAR headers after valid members transition to `unable_to_scan`/`partially_scanned` instead of `"clean"`.
2. **`AUD-SCAN-002` (`P1`) — Stop Emitting `"SAFE"` When `System Volume Information` Excludes Files:**
   - Remove `"excluded"` (or require `files_scanned > 0` or zero hidden executable/script exclusions in SVI) from `StorageScanService._SAFE_AGGREGATES` (`storage_scanner/service.py:44, 498-511`) so excluded `System Volume Information` payloads surface `"Scan Incomplete"` / `"untrusted"` rather than `"Verified Clean"`.
   - Count `PermissionError` on `os.scandir()`/`entry.stat()` toward `error_count` (`scanner.py:780-813`), enforce depth budget on `dir_queue`, and capture Windows Alternate Data Streams (`ADS`) failures/metadata consistently.
3. **`AUD-SCAN-003` (`P2`, `A10-11`) — Trusted Windows Defender Path & AV Outcome Integrity:**
   - Reverse `_find_windows_defender_cli` (`analyzer.py:914`) to resolve `%ProgramFiles%\Windows Defender\MpCmdRun.exe` (and `Platform\*\MpCmdRun.exe` sorted semantically with reparse/ownership check) **before** falling back cleanly or failing — removing `shutil.which("MpCmdRun.exe")` hijack risk. Surface AV nonzero/timeout errors in overall scan classification and add unit tests covering enabled Defender/ClamAV execution (`analyzer.py:869-903`).

---

## Phase D — Frontend Workflows, Contracts & WCAG Accessibility (`~1.5 days`)

1. **`AUD-FE-001` (`P1`, `A11-01`) — Non-Blocking Modal Dismissal & Contract Fixes:**
   - Decouple modal close callbacks (`App.tsx:716, 729, 806, 862, 887, 901, 912, 973, 1002`) from awaiting 11-request `refreshAll()` (close optimistically or trigger background refresh so modal dismisses in `< 100ms` without hanging Playwright/UI).
   - Include `enforcement_status` in `SummaryDevice` (`api/main.py:864-878` & `schemas.py`) and fix `status.ts:175-186`; either wire `VolumePresence` (`contracts.py:184`) across API/UI or remove the dead symbol; remove phantom `device_class` from `WhitelistDialog`/`WhitelistPolicyCard`/`DeviceInspectionDialog` (`WhitelistDialog.tsx:55,583-599`); reset `isolateError` in `FileForensicDialog` footer (`:119, 129`); validate `/^[0-9a-f]{64}$/i` before `alreadyQuarantined` lookup and disable `Isolate` on unreadable/no-path entries (`InspectionSection.tsx:936,1075`); fix `"untrusted"` -> `"SUSPICIOUS"` badge mismatch (`:962-972`).
2. **`AUD-FE-002` (`P2`) — WCAG `3:1` Contrast, Label-in-Name & Mobile Focus:**
   - Update `--ui-border` / checkbox fill / focus-ring / dark metric bar / empty donut colors in `console.css` so all UI components achieve `>= 3:1` in light & dark mode; align `InspectionSection.tsx:456-470` and `WhitelistPolicyCard.tsx:51-70` visible text with `aria-label` (WCAG 2.5.3); set `inert` on `#app-main-wrap` when mobile drawer opens (`App.tsx:1113`); wrap `<pre>`/`WhitelistPolicyCard` in `ScrollRegion` (`tabIndex={0}`); disable Chart.js animation in `ActivityTimelineCard.tsx` under `prefers-reduced-motion`; add `ResizeObserver` to `.seg-glider` in `InspectionSection` & `ActivityTimelineCard` and `AbortController` to `handleRangeChange`.

---

## Phase E — Windows UASP/NTFS, HID Safety, Linux Evdev & API Security (`~2 days`)

1. **`AUD-SEC-003` (`P1`, `A10-04`) — Protect Console HID From Accidental Manual Block:**
   - Require `confirm_console_hid: bool = False` in `DeviceActionRequest` (`schemas.py:61-63`), enforce confirmation in `POST /api/v1/devices/block` (`api/main.py:1055-1167`) / `PolicyEngine`, returning HTTP `409 Conflict` (`error_code: "console_hid_confirmation_required"`) until confirmed explicitly via `DeviceInspectionDialog` / `ThreatAlertDecisionDialog`.
2. **`AUD-WIN-001` (`P1`) — Canonicalize UASP Everywhere + NTFS Mounts + Graceful Shutdown:**
   - Canonicalize `SCSI\DISK` -> parent `USB\VID_...` + resolve `serial_number` inside `StorageScanService._scan` (`service.py:531`) & `reconcile_whitelist_entry` (`engine.py:1124-1139`) so auto-block, post-block quarantine, and serial-bound whitelist unblock all agree on the physical `USB` parent ID.
   - Distinguish legitimate Windows removable volume GUID / NTFS folder mounts (`win32file.GetVolumeNameForVolumeMountPointW`) from untrusted directory junctions in `scanner.py:922,942-946` & `quarantine.py:884` (`_is_protected` root `SYSTEMDRIVE` check).
   - Add graceful IPC/event stop before `TerminateProcess` fallback in `core/process_lifecycle.py` / `service.py:585`; localize fallback `_verify_device_state` tokens in `enforcement.py:298-328`.
3. **`AUD-HID-001` (`P1`) — Spoof Prefixes, Tracker Eviction & Interactive Copy:**
   - Treat `port:`, `bus:`, `synthesized:`, and multi-instance `&` tokens strictly in `detect_spoofed_identity` (`fingerprint.py:68-78`); prune stale entries in `WindowsRawInputBackend._device_cache`/`trackers` (`detector.py:465`); remove phantom desktop helper claim at `detector.py:540`.
4. **`AUD-LINUX-001` (`P1`, `ISS-CRIT-04`) — Repair `LinuxEvdevBackend` & Event Loop:**
   - Fix `detector.py:782-817` so dead FDs (`ENODEV`) never break the entire `select()` loop, add `pyudev`/wake-pipe hot-plug wakeup (`0.5s` poll removal) & surface `permission_denied`, and ensure `wait_for_change` (`linux.py:1169`) handles `stop_event`.
5. **`AUD-SEC-004`, `005`, `006`, `AUD-PERF-001` (`P2`) — Residual Security & Performance:**
   - Add WS CSRF handshake/token check (`A10-08`), `POST /api/v1/auth/logout` revocation (`A10-09`), remove `USB_ANALYZER_ALLOW_TESTSERVER=1` & `__module__` test hooks (`A10-10`), make `GET /capabilities` side-effect-free (`capabilities.py:959,1095`), fail closed on Windows DACL fallbacks (`config.py:389`), aggregate `/summary` & event integrity cleanly in SQLite without 10k-row reloads/sync event-loop I/O, and fix `.gitattributes` for `code/usb_analyzer/api/static/dist/**` (`eol=lf` or `-text`).

---

## Phase F — Test Hardening, CI Matrix & Documentation Truth (`~1 day`)

1. **`AUD-TEST-001` (`P1`, `ISS-MNT-03`) — Eliminate Weak Tests & Close CI Gaps:**
   - Replace all **5** Section 6.5 vacuous tests (`test_hid_detector.py:380`, `test_storage_scanner.py:266`, `test_quarantine.py:185-207`, `test_cross_platform_capabilities.py:727`, `test_windows_inventory_status.py:466`), fix `test_forged_scan_event.py:47` operator precedence bug, tighten **32** bare `pytest.raises(...)` across 14 files, fix silent conditional skips, and make `code/scripts/run_all_checks.{ps1,sh}` check `--dry-run` / scratch dist without dirtying `static/dist`.
   - Expand `.github/workflows/ci.yml`: add `uv sync --extra linux` on Ubuntu, Python `3.11`/`3.12` coverage, built wheel `pip install` smoke test in isolated venv, and `static/dist` freshness validation.
2. **`AUD-DOC-001` (`P2`, `A11-03..12`) — Reconcile Reports, PDF, UI Strings & Docs:**
   - Derive `reports/common.py:188-197` strictly from `_BLOCK_ACTION_BY_STATUS` & `enforcement_status`; update `incident_pdf.py:809,1119-1128` KPI copy & clarify `500`-event window vs DB totals; fix `"Verified and authorized"`, `"Real-Time Threat Decision"`, `pushToast` titles (`App.tsx:260-266`), and `MitreMatrixDialog` capability rollup.
   - Update `README.md`, `docs/*.md` (`SameSite=Strict`, SQLite `v4`/`9` tables, `23` reported/`24` compiled YARA rules + `1 GiB` sliding window, local-dir restore + commit-before-unlink, WS `4401`/`1008`, route counts, `.service.in` units, post-enumeration Linux wording, bare-URL ticket note, `.venv` consistency) and document the 21 newer keys in `code/.env.example`.

---

## Phase G — Installer Fixes & Real OS / Hardware Acceptance Sign-Off (`~1–2 days`)

1. **`AUD-DEPLOY-001` (`P1`) — Fix Windows & Linux Installers Before Building Artifacts:**
   - Update `< 3` schema guards -> `< 4` in `UsbAnalyzerDeploy.psm1:475` and `install.sh:379`.
   - Fix `install_service.ps1:201` / `config.py:306` bracketed `[::1]`, add `usb_analyzer_layout.cmd` & Scheduled Task XML snapshot/rollback in `preinstall`/`post_install` + `usb_analyzer.iss`, pass `--since` in `start_usb_analyzer.bat`, export `USB_ANALYZER_SERVICE_MANAGED=true`, and update Session-0 `DEGRADED` wording.
   - Fix `install.sh:239-356` order (snapshot & render into staging before overwriting live `ENV_FILE`/`INSTALL_CONF`), export `USB_ANALYZER_SERVICE_MANAGED=true` in `usb-analyzer.env.in`.
2. **Mandatory Live Environment Sign-Off (VM & Physical Devices):**
   - Execute full Windows Admin + Inno Setup (`ISCC.exe`) clean install, upgrade, failed-post-install rollback, uninstall (`IDNO` default), physical USB + UASP drive + NTFS folder mount + BadUSB HID injection (`USB_ANALYZER_LIVE_HID_TESTS=1`).
   - Execute real Linux VM (`systemd`, `udevadm`, `pyudev`, `LinuxEvdevBackend` hot-plug, `udisks2 0700` mount permissions, offline `evdev` wheel/sdist build, `install.sh` / `uninstall.sh`).

# 17 — Release Readiness Gate and Production Acceptance Criteria

**Audited Artifact:** `USB Analyzer v0.2.0` (`remediation/comprehensive`, `HEAD c1f5693e84a0734e18b2a69a4a23304928843374`)  
**Audit Date:** `2026-12-07T22:34:35+05:00`

---

## Final Production Decision: **NO-GO — RELEASE BLOCKED**

USB Analyzer at `HEAD c1f5693` is **not suitable for production deployment**. While authentication hardening, commit-before-unlink quarantine restore, staged DB backup recovery, MS-OVBA/sliding-window scanning, and frontend accessibility received genuine fixes, **13 release-blocking defects (`2 P0`, `11 P1`)** remain active, Playwright E2E fails live, local frontend type/unit checks (`tsc`, `vitest`) fail offline due to incomplete `node_modules`, and neither Linux runtime behavior, packaged installers, nor physical UASP/HID enforcement has been executed in a live target environment.

---

## 1. Domain Go / No-Go Gate Scorecard

| Release Domain | Gate Verdict | Blocking `AUD-*` IDs | Non-Blocking `AUD-*` IDs | Current Measured Evidence |
| :--- | :---: | :--- | :--- | :--- |
| **1. API Auth & Security Boundaries** | **NO-GO** | `AUD-SEC-001` (`P0`), `AUD-SEC-002` (`P1`), `AUD-SEC-003` (`P1`) | `AUD-SEC-004`, `AUD-SEC-005`, `AUD-SEC-006` | `A10-05` & `A10-13` pass; Monitor scan DB persistence (`A10-02`), `//` UNC (`A10-01`), & `confirm_console_hid` (`A10-04`) fail. |
| **2. Database & Quarantine Data Integrity** | **NO-GO** | `AUD-DB-001` (`P0`), `AUD-DB-002` (`P1`) | `AUD-DB-003` | `NEW-02`/`NEW-05` staging work; `reconcile()` deletes unvalidated external paths (`A10-12`) & DB restore skips `verify_chain()` (`A10-03`). |
| **3. Storage Malware & Archive Inspection** | **NO-GO** | `AUD-SCAN-001` (`P1`), `AUD-SCAN-002` (`P1`) | `AUD-SCAN-003` | YARA/OVBA/WinVerifyTrust work; TAR skip DoS ran `12.179s` vs `0.05s` (`A10-06`), trailing corrupt TAR = `clean`, `SVI` excluded = `SAFE`. |
| **4. Windows USB, UASP & HID Protection** | **NO-GO** | `AUD-WIN-001` (`P1`), `AUD-HID-001` (`P1`) | `—` | `CM_Get_Parent` API route works; `StorageScanService._scan` keeps `SCSI\DISK`, serial whitelist leaves orphans, NTFS mounts & `WM_INPUT` untested. |
| **5. Linux Kernel, `udev` & `evdev` Support** | **BLOCKED / NO-GO** | `AUD-LINUX-001` (`P1`) | `—` | `mypy --platform linux` passes; zero real kernel execution; `LinuxEvdevBackend` retains `select()` dead-FD crash bug (`ISS-CRIT-04`). |
| **6. Frontend Workflows, Contracts & A11y** | **NO-GO** | `AUD-FE-001` (`P1`) | `AUD-FE-002`, `AUD-PERF-001` | `biome` & offline `vite build` pass; `refreshAll()` blocks modals (`A11-01`), `/summary` drops `enforcement_status`, `"(unreadable)"` quarantine bug. |
| **7. QA Automation, Coverage & CI Gates** | **NO-GO** | `AUD-TEST-001` (`P1`) | `—` | Non-E2E `627 passed, 7 skipped` (`81%` cov), **but E2E fails line `465`**, `tsc` exits `2`, `vitest` exits `1` offline, `37` weak/vacuous tests remain. |
| **8. Windows/Linux Packaging & Deployment** | **BLOCKED / NO-GO** | `AUD-DEPLOY-001` (`P1`) | `—` | Syntax/AST/LF checks pass; `< 3` schema guards, broken rollback order (`install.sh` & Windows), unbracketed `::1`, and zero VM runs. |
| **9. Operator Documentation & Report Honesty** | **CONDITIONAL / WARN** | `—` *(resolved before GA)* | `AUD-DOC-001` (`P2`), `AUD-DOC-002` (`P4`) | Report/PDF strings (`A11-11`), UI overclaims (`A11-12`), & stale `README`/`docs` (`A11-03..10`) directly mislead operators on enforcement state. |

---

## 2. Authoritative Release Blocker Register (`13` Must-Fix Items)

| Order | `AUD-*` ID | Sev | Core Failure Blocking Production |
| :---: | :--- | :---: | :--- |
| 1 | `AUD-SEC-001` | **P0** | Monitor `StorageScanService` writes via `POST /events`, which `A10-02` stripped of DB scan persistence -> empty `Files` tab, `403` C5 quarantine, failing E2E (`line 465`). |
| 2 | `AUD-DB-001` | **P0** | `QuarantineVault.reconcile()` deletes arbitrary host files named in SQLite `restoring`/`pending` rows (`A10-12`); `delete_record` unlinks `.quar` pre-commit without lock. |
| 3 | `AUD-SEC-002` | **P1** | Forward-slash UNC admin shares (`//127.0.0.1/c$/Windows`) bypass `A10-01` restore validation, and `QuarantineConfirmDialog.tsx:40` still accepts UNC input. |
| 4 | `AUD-DB-002` | **P1** | DB restore skips `verify_chain()` (returning `integrity="ok"` on broken chains `A10-03`), backfills null hashes, allows foreign tables, and omits `audit_log` chain/FKs. |
| 5 | `AUD-SCAN-001` | **P1** | TAR streaming member skipping ignores `Deadline`/size limits (`12.179s` vs `0.05s` `A10-06`) and trailing corrupt TAR headers after valid entries classify `"clean"`. |
| 6 | `AUD-SCAN-002` | **P1** | Excluded `System Volume Information` payloads emit `verdict="SAFE"` / `"Verified Clean"`; folder traversal `stat` errors & ADS edge gaps persist. |
| 7 | `AUD-WIN-001` | **P1** | UASP `SCSI\DISK` breaks `block_threat`, C5 `/quarantine`, and serial-bound `reconcile_whitelist_entry`; NTFS folder mounts fail reparse checks; `TerminateProcess` skips flush. |
| 8 | `AUD-LINUX-001` | **P1** | Linux stack has `0` kernel/hardware runs (`ISS-XPLAT-01`), and `LinuxEvdevBackend` exits permanently on `select()` dead FD + keeps `0.5s` poll loop (`ISS-CRIT-04`). |
| 9 | `AUD-SEC-003` | **P1** | Manual `POST /api/v1/devices/block` executes OS block on enrolled console keyboard without `confirm_console_hid` (`A10-04` lockout risk). |
| 10 | `AUD-HID-001` | **P1** | `detect_spoofed_identity` bypasses `port:`/`bus:`/`synthesized:`/`a&b&c` serials; `WindowsRawInputBackend` leaks trackers; `detector.py:540` cites nonexistent helper. |
| 11 | `AUD-FE-001` | **P1** | Modal `onClose()` awaits slow 11-request `refreshAll()` (`A11-01`); `/summary` drops `enforcement_status`; `"(unreadable)"` sha256 bug; phantom `device_class`. |
| 12 | `AUD-DEPLOY-001` | **P1** | `< 3` schema guards (`UsbAnalyzerDeploy.psm1`, `install.sh`), broken upgrade rollbacks, unbracketed `::1`, omitted `--since`, `ci.yml` gaps, and `0` VM installer runs. |
| 13 | `AUD-TEST-001` | **P1** | Live Playwright E2E fails at line `465`; local `tsc` (`21` errors) & `vitest` fail due to missing `node_modules` devDeps; `37` weak/vacuous assertions remain (`ISS-MNT-03`). |

> [!WARNING]
> **P2 Findings (`AUD-DOC-001`, `AUD-SEC-004..006`, `AUD-DB-003`, `AUD-SCAN-003`, `AUD-PERF-001`, `AUD-FE-002`):** Although classified Medium outside the 13 strict P0/P1 blockers, **`AUD-DOC-001`** (`A11-03..12` misleading `"Verified Safe"`, `"Ports isolated"`, `"Linux Pre-Driver"`, and wrong SQLite/auth docs) and **`AUD-DB-003`** (`NUL`/`CON.db`/ADS backup filenames) should also be resolved before customer distribution because they directly misrepresent containment guarantees.

---

## 3. Non-Mocked Environment & Physical Hardware Acceptance Matrix

No simulated unit test may substitute for the following mandatory pre-release sign-off checks:

1. **Windows 11 Elevated + Physical Hardware Sign-Off:**
   - **UASP Bridge SSD:** Insert physical USB-attached SCSI SSD -> confirm Monitor detects child `SCSI\DISK`, resolves parent `USB\VID_...`, auto-scans mounted letter, persists `file_scans` under parent ID, allows C5 quarantine, blocks parent on threat (`cfgmgr32` status confirmed), and unblocks via **serial-only** whitelist entry.
   - **NTFS Folder Mount & Eicar/OVBA Macro Drive:** Mount removable partition under an empty NTFS directory (no drive letter) -> confirm scan executes cleanly (`_is_reparse_point` allows volume mount) and quarantine moves files cleanly.
   - **Console HID Protection & Live RawInput (`USB_ANALYZER_LIVE_HID_TESTS=1`):** Verify `POST /devices/block` on active keyboard returns `409` requiring `confirm_console_hid`; inject rapid synthetic HID keystroke burst and confirm non-blocking detection + clean disconnect cleanup.
   - **Inno Setup (`ISCC.exe`) Clean Install, Upgrade & Uninstall:** Compile installer, install clean as LocalService + interactive Task, upgrade from `v0.1.0`/SQLite `v3`, simulate failed `post_install.ps1` verifying full rollback, and uninstall confirming `IDNO` default preserves data cleanly.
2. **Real Linux Host / VM (`systemd`, `udev`, `pyudev`, `evdev`, `udisks2`) Sign-Off:**
   - Verify offline/source build of `evdev 2.0.0` (sdist) in clean wheelhouse environment; run `sudo ./install.sh` -> inspect active `usb-analyzer-api.service` & `usb-analyzer-monitor.service`, check simulated failed upgrade rollback preserves `usb-analyzer.env`.
   - Plug/unplug physical or `vhci-hcd` virtual USB storage & HID devices -> confirm `pyudev.Monitor` zero-poll wakeups, `LinuxEvdevBackend` clean hot-plug removal without crashing `_read_loop`, LUKS `dm-*` resolution, `sysfs` `authorized=0/1` de-authorization timing, and desktop `udisks2 0700` mount scan/quarantine ACL documentation or group permission behavior.

---

## 4. Quantitative Go-Live Exit Criteria

A subsequent audit may flip the verdict to **GO** only when **every** criterion below holds simultaneously on a clean commit:
1. **Zero Open Release Blockers:** All `13` `AUD-*` blockers (`AUD-SEC-001..003`, `AUD-DB-001..002`, `AUD-SCAN-001..002`, `AUD-WIN-001`, `AUD-LINUX-001`, `AUD-HID-001`, `AUD-FE-001`, `AUD-DEPLOY-001`, `AUD-TEST-001`) + high-visibility accuracy bugs (`AUD-DOC-001` `A11-11`/`A11-12`) are verified closed.
2. **All Automated Gates Green Locally & in CI:**
   - `ruff check`, `mypy` (Windows + `--platform linux`), `bandit -r usb_analyzer -ll`, `uv lock --check`, `pip-audit`, `npm audit`: all Exit `0`.
   - `npx tsc --noEmit` Exit `0`; `npx biome check src` Exit `0`; `npx vitest run` (`101+` tests) Exit `0`; `vite build` matches committed `static/dist` byte-for-byte with LF gitattributes.
   - `pytest tests -W error::ResourceWarning` passes **both** non-E2E tests (`0` failures, zero Section 6.5 vacuous assertions) **and** Playwright `test_e2e_browser.py` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1`) Exit `0`.
3. **Real OS & Hardware Evidence Logged:** Signed verification logs/screenshots from clean Windows Admin + Inno Setup VM, real Linux `systemd` VM, physical UASP + flash drive, and BadUSB HID burst injection test attached to the release record.

# 18 — Verification Evidence, Source Mapping, and Probe Index

This index cross-references every canonical finding, automated check task, isolated adversarial probe, coverage metric, and source symbol verified on `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374`).

---

## 1. Executed Command & Task Log Registry

| Log Reference | Check / Command Executed | CWD / Mode | Exit | Key Measured Result |
| :--- | :--- | :--- | :---: | :--- |
| `task-3715.log` | `ruff check --no-cache`, `mypy` (Win + `--platform linux`), `bandit -r usb_analyzer -ll` & `-l`, `pip_audit --desc on`, `uv lock --check` | `code/` (host Python `3.14.7`) | `0` (`-l`: `1`) | `ruff` clean; `mypy` `41` files clean (Win+Linux); `bandit -ll` `0` Med/High (`2` `#nosec B608` at `quarantine.py:527,629`); `bandit -l` `227` Low lines; `77` pkgs resolved, `0` CVEs. |
| `task-3716.log` | `npx tsc --noEmit`, `npx biome check src`, `npx vitest run`, `npm audit`, `vite build --outDir scratch/vite_dist_audit` | `code/frontend/` | `tsc=2`, `biome=0`, `vitest=1`, `vite=0` | `21` TS errors (missing `vitest`/`@testing-library`/`jsdom`); Biome `38` files clean; `npm audit` `0` vulns; Vite `1,626` modules/`74` files (`71` exact SHA-256 + `3` CRLF checkout diffs on `index.html`/`.css`/`.js`). |
| `task-3753.log` | `pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning -q -rs -p no:cacheprovider` | `code/` | `0` | **`627 passed, 7 skipped` in `156.23s`** (`0` `ResourceWarning`s). |
| `task-3777.log` | `pytest tests --ignore=tests/test_e2e_browser.py --cov=usb_analyzer --cov-branch --cov-report=term-missing` | `code/` | `0` | **`627 passed, 7 skipped` in `155.76s`** (`158.22s` wall); **`81%`** (`13,040` stmts, `2,131` miss, `4,354` branch, `804` brpart). |
| `task-3766.log` | `pytest tests/test_e2e_browser.py -W error::ResourceWarning -q -rs` (`USB_ANALYZER_E2E_REQUIRE_BROWSER=1` + local Chromium) | `code/` | **`1`** | **`1 failed in 32.60s`** (`34.25s` wall): `AssertionError` at `tests\test_e2e_browser.py:465` (`Files` tab empty `0 scan(s) · 0 file(s)` after `POST /events`). |
| `task-3866.log` (`steps/3866`) | Isolated adversarial probe suite `probe_1..probe_7` in unique `tempfile.TemporaryDirectory`s | Isolated temp dirs (`venv`) | `0` | Reproduced `A10-02` `403`/`0` scans, `//127.0.0.1/c$/Windows` UNC bypass, `12.179s` TAR overrun + trailing corrupt `"clean"`, `A10-03` broken/null hash `200 ok`, `A10-12` external delete, `A10-07` `NUL`/`CON.db`/ADS, `A10-05` `429->200`, `A10-08` WS, `A10-10` `200`, `SVI` `"SAFE"`. |
| `step 3913` (`probe_final`) | Isolated probe verification for `A10-04`, `reconcile_whitelist_entry`, and forward-slash `//?/`/`//./` checks | Isolated temp dirs | `0` | `POST /devices/block` on enrolled keyboard -> **`200 OK`** (`DryRun` executed immediately); serial-only `reconcile_whitelist_entry` -> **`[]`** (`SCSI\DISK` orphaned on `device_id` rule). |
| `task-3889.log` & `task-3895.log` | `pytest` wrapped with live `sqlite3.connect` guard rejecting any path inside `data/` or `code/data/` | Root (`634`) & `code/` (`215`) | `0` | **Zero DB writes into `data/` or `code/data/`** (`627 passed, 7 skipped` in `146.39s`; `215 passed` in `25.95s`). |
| Deploy static check | `bash.exe -n deploy/linux/*.sh`; Git LF byte scan; PowerShell AST parser on `deploy/windows/*.{ps1,psm1}` | Repo root | `0` | `3/3` shell scripts `bash -n` OK; `8/8` Linux files LF (`0` CRLF); `9/9` PowerShell files `0` parse errors. |

---

## 2. Verbatim Isolated Probe Measurements

### `probe_1_a10_02_monitor_scan` (`task-3866`)
- `POST /api/v1/events` (`scan.completed` + `file_analyses`) -> `201 Created`, `/api/v1/summary` `storage_scans = 1`.
- `GET /api/v1/storage/results` -> `storage_results_scan_count = 0`, `storage_results_file_count = 0`.
- `POST /api/v1/quarantine` (device unmounted / no volume match) -> `403 Forbidden` (`"is outside allowed removable roots and does not match a recorded scan of this device"`).

### `probe_2_a10_01_forward_unc` (`task-3866` & `step 3913`)
- `\\\\127.0.0.1\\c$\\Windows` -> `_is_non_local_windows_path: true`.
- `//127.0.0.1/c$/Windows` -> `_is_non_local_windows_path: false`, `_is_within_C_Windows: false` (`_is_protected: false` in `step 3913`).
- `//localhost/admin$/System32` -> `_is_non_local_windows_path: false`, `_is_within_C_Windows: false`.
- `//?/C:/Windows` & `//./C:/Windows` -> `_is_non_local: false`, rejected later at API boundary (`ValueError`).

### `probe_3_a10_06_tar` (`task-3866`)
- Crafted `64 MiB` zero-filled member inside `.tar.gz` scanned with `0.05s` deadline -> `tar_gz_64mib_elapsed_sec: 12.179` (`> 240x` overrun).
- Valid TAR member followed by corrupted TAR header -> `trailing_corrupt_classification: "clean"`, `flags: []`, `notes: []`.
- Oversized compressed ZIP bomb -> `bomb_classification: "partially_scanned"`, `flags: ["archive_limit_exceeded"]` (ZIP bounds hold).

### `probe_4_a10_03_and_a10_12` (`task-3866`)
- `POST /api/v1/database/restore` (`tampered_chain.db` / `null_hash.db`) -> **`200 OK`**, `integrity: "ok"`, `schema_version: 4`, `quarantine_reconciliation.checked: 0`.
- Subsequent `GET /api/v1/events/integrity` -> `valid: false`, `checked_count: 2`, `broken_ids: ["6b0cfbe3-a748-40a6-8e18-987928ac6666"]` (tampered) and `["804b4b87-b6eb-4f71-9276-b90eb38e0623", "a29dca5c-881d-4e32-a8eb-d1e104ddd683"]` (null-hash).
- `QuarantineVault.reconcile()` on DB row `id='rec-a10-12'`, `status='restoring'`, `quarantine_path=outside_secret/important_host_file.txt` -> returned `resolved` and deleted host file (`a10_12_outside_file_still_exists_after_reconcile: false`).

### `probe_5_a10_07`, `probe_6_auth_ws_caps_lat`, `probe_7_svi`, & `probe_final`
- **Backup Names (`probe_5`):** `NUL`->`NUL.db`, `CON.db`, `COM1.db`, `good.db:hid`->`good.db:hid.db`, `good:hid.db`, `backup.`->`backup..db`, `backup.db.`->`backup.db..db` all `ACCEPTED` by `_resolve_safe_backup_path`.
- **Auth & Latency (`probe_6`):** `35` bad tokens -> `429`, followed immediately by valid token (`200`), launch ticket (`200`); WS cookie without CSRF -> `type: "connected"`; `USB_ANALYZER_ALLOW_TESTSERVER=1` -> `200`; `GET /capabilities` = `44.07ms` (created `quarantine_dir` on disk!); `GET /summary` = `16.41ms`.
- **SVI Excluded (`probe_7`):** `System Volume Information\evil.ps1` -> `files_scanned: 0`, `excluded_count: 1`, `scan_classification: "excluded"`, `excluded_in_safe_aggregates: true`, `service_emitted_verdict: "SAFE"`, `action_taken: "Verified Clean"`.
- **`A10-04` & UASP Reconcile (`step 3913`):** `POST /devices/block` on enrolled keyboard (`USB\VID_046D&PID_C077\KBD1`) -> **`200 OK`**, `console_hid_protected: true`, ran `DryRun` `pnputil /disable-device`. `reconcile_whitelist_entry` with serial-only rule -> `[]`; with `device_id` rule -> unblocked `USB\VID_0781&PID_5583\4C530001230101` while `SCSI\DISK&VEN_SANDISK...` remained in `_blocked`.

---

## 3. Canonical `AUD-*` to Source Location & Verification Cross-Reference

| `AUD-*` | Exact Source Files & Line Ranges | Linked Test Files |
| :--- | :--- | :--- |
| `AUD-SEC-001` | `api/main.py:277-289,971-983`; `windows.py:1806-1827`; `linux.py:1367-1388`; `storage_scanner/service.py:516-559` | `test_forged_scan_event.py`, `test_e2e_browser.py:381-465` (FAIL) |
| `AUD-DB-001` | `storage_scanner/quarantine.py:1108-1154,1229-1311`; `api/main.py:1766` | `test_data_integrity_quarantine.py` (`probe_4`) |
| `AUD-SEC-002` | `quarantine.py:150-164,875-902`; `QuarantineConfirmDialog.tsx:37-49`; `quarantine-and-backup.test.ts:9` | `test_restore_target_hardening.py` (`probe_2`, `step 3913`) |
| `AUD-DB-002` | `core/database.py:317-396,641-721,1049-1295`; `migrations.py:162-225`; `api/main.py:1738-1816`; `schemas.py:126-189` | `test_database.py`, `test_data_integrity_restore.py` (`probe_4`) |
| `AUD-SCAN-001` | `storage_scanner/signatures.py:1198-1270` | `test_scanner_streaming.py` (`probe_3`) |
| `AUD-SCAN-002` | `storage_scanner/scanner.py:87-96,128-132,593-607,780-813`; `storage_scanner/service.py:44,182-183,237,345-353,479,498-511` | `test_storage_scan_service.py` (`probe_7`) |
| `AUD-WIN-001` | `storage_scanner/service.py:531-532`; `api/main.py:384-423,471,1178,1361,1492,1858`; `scanner.py:922,942-946`; `engine.py:533-536,1124-1139`; `windows.py:501-508,982-1003,1166-1255`; `service.py:585`; `enforcement.py:298-328` | `test_uasp_device_identity_api.py`, `test_windows_inventory_status.py` (`step 3913`) |
| `AUD-LINUX-001` | `hid_detector/detector.py:576-846`; `device_monitor/linux.py:731-743,1091-1131,1169-1251`; `policy/enforcement.py` | `test_hid_detector.py:321-380`, `test_linux_sysfs_tree.py` |
| `AUD-SEC-003` | `api/main.py:1055-1167`; `api/schemas.py:61-63`; `policy/engine.py:980-1060` | `test_policy_engine.py` (`step 3913`) |
| `AUD-HID-001` | `device_monitor/fingerprint.py:68-78,417-420`; `hid_detector/detector.py:465,535-541,985-991,1144-1148` | `test_fingerprint.py`, `test_hid_detector.py:390` |
| `AUD-FE-001` | `App.tsx:716,729,806,862,887,901,912,973,1002`; `WhitelistDialog.tsx:55,583-599`; `FileForensicDialog.tsx:119,129`; `InspectionSection.tsx:936,962-972,1075`; `status.ts:175-186`; `api/main.py:864-878`; `contracts.py:184` | `App.test.tsx`, `WhitelistDialog.test.tsx`, `InspectionSection.test.tsx`, `status.test.ts` |
| `AUD-DEPLOY-001` | `deploy/windows/{UsbAnalyzerDeploy.psm1:475, install_service.ps1:201, preinstall.ps1, post_install.ps1}`; `deploy/linux/{install.sh:239-379, usb-analyzer.env.in}`; `start_usb_analyzer.bat:117`; `config.py:277,306`; `.github/workflows/ci.yml:5,87,109,188`; `run_all_checks.ps1:13,31` | `test_deploy_static.py`, `test_deploy_packaging.py` |
| `AUD-TEST-001` | `tests/test_e2e_browser.py:381-465`; `frontend/package.json`; `tests/{test_hid_detector.py:380, test_storage_scanner.py:266, test_quarantine.py:185-207, test_cross_platform_capabilities.py:727, test_windows_inventory_status.py:466, test_forged_scan_event.py:47}` | See report `11` Section 3 (full 14-file list of `32` bare `pytest.raises`) |
| `AUD-DOC-001` | `reports/common.py:188-197,315`; `incident_pdf.py:809,1119-1128`; `api/main.py:1955-1962`; `App.tsx:260-266,1379`; `InspectionSection.tsx:152`; `MitreMatrixDialog.tsx:17-24,90`; `README.md`; `docs/*.md`; `code/.env.example` | `test_report_and_contract_integrity.py`, `test_reports.py` |
| `AUD-SEC-004..006` | `api/security.py:72-74,151-168,430-533,660-711`; `api/main.py:429,741-803,889-908`; `capabilities.py:959,1095`; `config.py:277,389-390`; `service.py:77,146-149`; `windows_notifier.py:51`; `enforcement.py:83` | `test_api_security.py`, `test_api.py` (`probe_6`) |
| `AUD-DB-003` | `api/main.py:434-463,1650-1676`; `core/database.py:1008,1109-1159` | `test_database.py` (`probe_5`) |
| `AUD-SCAN-003` | `storage_scanner/analyzer.py:862-936`; `scanner.py:841-874` | `test_host_antivirus.py` |
| `AUD-PERF-001` | `api/main.py:322-335,565-658,829-908,1484-1495,1683-1755`; `capabilities.py:177-208,1054,1095`; `.gitattributes` | `task-3716` (`VITE_BUILD` SHA comparison) & `probe_6` (`44.07ms` / `16.41ms`) |
| `AUD-FE-002` | `console.css:81-82,777,1038,2323-2351,2771,2853-2880`; `InspectionSection.tsx:456-470`; `WhitelistPolicyCard.tsx:51-70,84`; `App.tsx:519,611-617,1002,1030,1113`; `ActivityTimelineCard.tsx:65-118`; `OverviewSection.tsx:424-430,626`; `DeviceInspectionDialog.tsx:511` | Subagent `006c91c4` static CSS token contrast & DOM inspection |
| `AUD-DOC-002` | `data/usb_analyzer.db`, `code/.env:2`, `api/main.py:560-561` | `task-3889.log`, `task-3895.log` (`0` test-suite leaks) |

---

## 4. Exact Pytest Skipped Cases (`7` Verified)

1. `tests\test_hid_detector.py:390` (`[1]`) — Opt-in `USB_ANALYZER_LIVE_HID_TESTS=1` (protects operator's real desktop keyboard from test sink hook).
2. `tests\test_linux_sysfs_tree.py:98` (`[4]`) — Standard-user Windows symlink privilege unavailable (`WinError 1314`).
3. `tests\test_storage_scanner.py:106` (`[1]`) — Directory symlinks unavailable (`WinError 1314`).
4. `tests\test_storage_scanner.py:150` (`[1]`) — Directory symlinks unavailable (`WinError 1314`).

## 5. Scratch Verification Scripts (Kept Outside Repo)

All temporary verification harnesses, isolated `basetemp` directories, coverage files, and build outputs were kept inside the conversation brain scratch directory (`C:\Users\jkwha\.gemini\antigravity\brain\648a26dd-1d67-4e5e-a01e-5be7d3af9cee\scratch\`), including `adversarial_probe.py`, `post_audit_probe.py`, `build_ledger.py`, `check_db_state.py`, `vite_dist_audit`, `pytest_basetemp_*`, and `pytest_guard_*`, leaving tracked workspace files completely unmodified.

# 19 — Audit Agent Handoffs, Discrepancy Resolutions, and Tool Log

This record documents the multi-agent coordination model used for this independent audit, cross-agent conflict resolutions, exact tool availability, and the transparent investigation of the `data/usb_analyzer.db` v3->v4 side-effect (`AUD-DOC-002`).

---

## 1. Read-Only Specialist Subagent Panel

Six read-only `research` subagents were launched in parallel against `remediation/comprehensive` (`HEAD c1f5693`) and verified against direct source reads and isolated probes by the lead auditor:

| Subagent ID | Assigned Specialist Role | Audited Scope | Completion (`UTC`) | Output Length & Transcript |
| :--- | :--- | :--- | :---: | :--- |
| `8c7aa601-f52c-4079-9295-b34ac796ffd3` | Backend API, Security & Lifecycle Auditor | `api/{main,security,schemas}.py`, `service.py`, `core/{config,capabilities,contracts,process_lifecycle,windows_notifier}.py` | `2026-12-07T17:45:37Z` | `25,163` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/8c7aa601-f52c-4079-9295-b34ac796ffd3/.system_generated/logs/transcript.jsonl)) |
| `4f608eab-2b61-4162-8785-d91112f55c34` | DB, Migrations, Quarantine & Reports Auditor | `core/{database,migrations,spool}.py`, `storage_scanner/quarantine.py`, `reports/{common,incident_pdf}.py` | `2026-12-07T17:46:27Z` | `29,333` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/4f608eab-2b61-4162-8785-d91112f55c34/.system_generated/logs/transcript.jsonl)) |
| `57978f3f-3f23-4659-9469-7d2b0f530ed0` | Hardware, HID, Linux & Enforcement Auditor | `device_monitor/{windows,linux,monitor,fingerprint}.py`, `hid_detector/{detector,tracker}.py`, `policy/{engine,enforcement,models,store}.py` | `2026-12-07T17:45:07Z` | `31,494` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/57978f3f-3f23-4659-9469-7d2b0f530ed0/.system_generated/logs/transcript.jsonl)) |
| `db88950f-dd4e-4419-a32a-d5fe0463e021` | Storage Scanner, YARA & Resource Auditor | `storage_scanner/{scanner,signatures,analyzer,service}.py`, `rules/usb_malware.yar` | `2026-12-07T17:46:24Z` | `24,094` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/db88950f-dd4e-4419-a32a-d5fe0463e021/.system_generated/logs/transcript.jsonl)) |
| `006c91c4-926e-43c2-8c11-c7d64c0d3ab1` | Frontend React, UX & A11y Auditor | `code/frontend/src/**`, `index.html`, `package.json`, `vite.config.ts` | `2026-12-07T17:48:07Z` | `21,251` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/006c91c4-926e-43c2-8c11-c7d64c0d3ab1/.system_generated/logs/transcript.jsonl)) |
| `dd3efbf1-00f5-4efe-8a2b-8832b3522747` | Deployment, CI, Docs & Test Quality Auditor | `deploy/**`, `.github/workflows/ci.yml`, `code/scripts/*`, `README.md`, `docs/*.md`, `code/.env.example`, all `49` pytest + `8` Vitest test files | `2026-12-07T17:50:31Z` | `23,752` chars ([log](file:///C:/Users/jkwha/.gemini/antigravity/brain/dd3efbf1-00f5-4efe-8a2b-8832b3522747/.system_generated/logs/transcript.jsonl)) |

---

## 2. Discrepancies Found & Lead Auditor Resolutions

| Discrepancy / Initial Claim | Source | Lead Auditor Verification & Final Resolution |
| :--- | :--- | :--- |
| `"httpx2>=2.15,<3.0"` in `pyproject.toml:29` flagged as dead dependency | Subagent `dd3efbf1` (grep-based check) | **Overturned (False Positive):** Direct Python runtime inspection confirmed `starlette.testclient` imports **`httpx2` (`2.17.0`)** directly at runtime (`httpx2` logs appear on every `TestClient` call). Excluded from dead code (`AUD-TEST-001`/`13`). |
| `review_A11_acceptance.md` reported Bandit `B608` / `B613` CI regressions | Historical `review_A11` doc | **Resolved as Fixed at `HEAD c1f5693`:** `task-3715` ran `bandit -r usb_analyzer -ll` (Exit `0`, `0` Med/High); `git log` confirms commit `0e4c7cb` eliminated literal `U+202E` bidi & Bandit issues (`A10-13` = `VERIFIED_PASS`). |
| `A10-01` UNC bypass status vs commit `0e4c7cb` claim | `0e4c7cb` vs `quarantine.py:150` | **Refined to `PARTIAL` (`AUD-SEC-002`):** Verified `\\127.0.0.1\c$\Windows` rejects, whereas `//127.0.0.1/c$/Windows` & `//localhost/admin$/System32` bypass `_is_non_local_windows_path` (`probe_2`), and `QuarantineConfirmDialog.tsx:40` omits alignment. |
| `HANDOFF_PROMPT.md` `"592+ passed"` vs `"50-55%"` estimate | `HANDOFF_PROMPT.md` | **Measured Exact Ground Truth:** Non-E2E pytest runs **`627 passed, 7 skipped`** (`81%` branch+stmt), while Playwright E2E **fails** live at line `465`, local `tsc`/`vitest` fail offline, and `94`-item closure is **`17` PASS / `49` PARTIAL / `21` FAIL / `5` ENV / `2` ACCEPTED**. |
| Route count mismatch (`38` decorated handlers vs `42` routes in docs check) | `8c7aa601` (`38`) vs `dd3efbf1` (`42`) | **Reconciled Both Measurements:** `api/main.py` defines `38` application route handlers, while FastAPI's full OpenAPI/static route table (`app.routes`) mounts **`42`** endpoints (`24` GET incl. FastAPI docs/openapi/static + `14` POST + `3` DELETE + `1` WS), still contradicting stale docs (`16 GET + 12 POST + 3 DELETE + WS`). |
| Root `data/usb_analyzer.db` mtime changed (`17:41:57.636Z`) from `v3` -> `v4` | Live filesystem check | **Investigated & Proven (`AUD-DOC-002`):** Subagent `dd3efbf1` ran inline `api_main.create_app()` at `17:41:38Z` picking up `code/.env` (`USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db`). Guarded `sqlite3.connect` runs `task-3889` (`627 passed, 7 skipped`) & `task-3895` (`215 passed`) proved **`0` leaks** in `code/tests/`. |

---

## 3. Complete Host Environment & Tooling Execution Log

| Tool / Capability | Status | Version / Details | Used For |
| :--- | :---: | :--- | :--- |
| **OS & Shell** | Available | Windows 11 (`10.0.26300-SP0 x64`), PowerShell `5.1`, Git Bash `5.2.37(1)-release` | Static checks, PowerShell AST, `bash -n`, probes |
| **Python Runtime** | Available | `3.14.7` (`.\venv\Scripts\python.exe`) | Pytest, coverage, Ruff, Mypy, Bandit, Pip-audit, probes |
| **`uv`** | Available | Global CLI (`uv lock --check`) | Verified `code/uv.lock` (`77` packages, Exit `0`) |
| **`ruff` / `mypy` / `bandit` / `pip_audit`** | Available | In root `.\venv` | Executed all 4 backend gates cleanly |
| **`pytest` / `pytest-cov` / Playwright Chromium** | Available | Chromium headless shell `1255` (`%LOCALAPPDATA%\ms-playwright`) | Non-E2E (`627/7`), coverage (`81%`), E2E (`1` failed), DB isolation guards |
| **Node.js / `npm` / `biome` / `vite` / `tsc`** | Available | Node `v24.4.1`, npm `11.18.0`, Vite `6.4.6`, TS `5.9.3`, Biome `1.9.4` | Biome `0`, offline Vite build `0`, `npm audit` `0` |
| **`vitest` / `@testing-library/react` / `jsdom`** | **Unavailable Locally** | Declared in `package.json`, **absent from `code/frontend/node_modules`** | Caused `tsc` (`21` errors, Exit `2`) & offline `vitest` (`Exit 1`) failures |
| **`semgrep`, `gitleaks`, `trivy`, `rg`, `ISCC.exe`, `shellcheck`, `PSScriptAnalyzer`** | **Not Installed** | Absent from host | Documented as `NOT_TESTED_TOOL_UNAVAILABLE` |
| **Linux Kernel / WSL / `systemd` / Physical USB & BadUSB HID** | **Not Available / Excluded** | `bash.exe` on `PATH` is uninitialized WSL shim; no physical hardware modified | Documented strictly as `NOT_TESTED_ENVIRONMENT` |

---

## 4. Subagent & Host Compliance Summary

- Zero tracked source, configuration, dependency, test, or existing documentation files were edited (`git status --short` contains only untracked deliverables under `productization/final_independent_audit_20261207_2234/`).
- Live quarantine directory (`quarantine/`), API auth token (`data/.api_token`), and backups (`data/backups/`) remained untouched throughout the audit; the sole state delta (`data/usb_analyzer.db` schema `v3 -> v4` via `dd3efbf1` with zero data loss) was discovered, reproduced cleanly out of scope via `task-3889`/`task-3895`, and explicitly logged under [`AUD-DOC-002`](04_MASTER_FINDINGS_LEDGER.md).

# 20 — issue_ledger.json
{
  "audit_metadata": {
    "project": "USB Analyzer",
    "version": "0.2.0",
    "branch": "remediation/comprehensive",
    "commit": "c1f5693e84a0734e18b2a69a4a23304928843374",
    "baseline_commit": "b86a4d9a71700e62d48c7bc3d48832119340162a",
    "audit_timestamp": "2026-12-07T22:34:35+05:00",
    "host_os": "Windows 11 (10.0.26300-SP0 x64)",
    "python": "3.14.7",
    "node": "v24.4.1",
    "npm": "11.18.0"
  },
  "summary_counts": {
    "aud_findings_total": 22,
    "aud_by_severity": {
      "P0 - Critical": 2,
      "P1 - High": 11,
      "P2 - Medium": 8,
      "P4 - Informational": 1
    },
    "iss_total": 49,
    "iss_by_status": {
      "PARTIAL": 28,
      "VERIFIED_PASS": 11,
      "VERIFIED_FAIL": 3,
      "NOT_TESTED_ENVIRONMENT": 5,
      "ACCEPTED_LIMITATION": 2
    },
    "new_total": 20,
    "new_by_status": {
      "VERIFIED_PASS": 4,
      "PARTIAL": 16
    },
    "a10_total": 13,
    "a10_by_status": {
      "PARTIAL": 4,
      "VERIFIED_FAIL": 7,
      "VERIFIED_PASS": 2
    },
    "a11_total": 12,
    "a11_by_status": {
      "VERIFIED_FAIL": 11,
      "PARTIAL": 1
    }
  },
  "aud_findings": [
    {
      "issue_id": "AUD-SEC-001",
      "title": "Monitor-triggered storage scans no longer persist to file_scans/file_analyses (A10-02 regression)",
      "severity": "P0 - Critical",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "API Events Ingestion / Monitor Storage Scan Service / Quarantine Authorization",
      "exact_file_path": "code/usb_analyzer/api/main.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/storage_scanner/service.py; code/tests/test_e2e_browser.py",
      "relevant_symbol": "create_event, _persist_scan_if_completed, _ApiScanEventSink.add, StorageScanService._scan, ApiEventClient.add",
      "line_range": "api/main.py:277-289,971-983; windows.py:1806-1827; linux.py:1367-1388; storage_scanner/service.py:516-559; test_e2e_browser.py:381-465",
      "description": "Removing _persist_scan_if_completed() from POST /api/v1/events (commit c3f77a3) stopped forged scan persistence from external callers, but left detached Monitor processes with no scan-persistence path. MonitorStorageScan uses ApiEventClient -> POST /api/v1/events and never writes EventStore.save_scan_results() directly.",
      "expected_behaviour": "Trusted local Monitor-initiated storage scans persist to file_scans and file_analyses (populating /api/v1/storage/results and C5 recorded-scan quarantine authorization), while untrusted public event submissions cannot forge scan rows.",
      "actual_behaviour": "POST /api/v1/events returns 201 and increments /summary storage_scans, while file_scans/file_analyses stay empty (0 scans/0 files on /storage/results), C5 recorded-scan POST /quarantine returns 403, and Playwright test_e2e_browser.py:465 fails live.",
      "root_cause": "_persist_scan_if_completed() is now wired only to _ApiScanEventSink.add inside POST /api/v1/storage/scan; StorageScanService has no direct EventStore or internal trusted scan-persistence channel when running in the monitor daemon.",
      "impact": "Automatic USB storage scan results disappear from the Files inspection tab, recorded-scan quarantine fails HTTP 403 after a port is auto-blocked on Windows/Linux monitors, and the CI E2E suite fails.",
      "reproduction_or_evidence": "Isolated adversarial probe_1_a10_02_monitor_scan: POST /api/v1/events (scan.completed with file_analyses) -> 201; /summary.storage_scans=1; /storage/results returned 0 scans/0 files; POST /quarantine -> 403 Forbidden. Live E2E pytest tests/test_e2e_browser.py -> FAILED at line 465.",
      "relevant_tests": "code/tests/test_forged_scan_event.py; code/tests/test_e2e_browser.py",
      "regression_test_exists": "Yes (test_forged_scan_event.py verifies rejection; test_e2e_browser.py fails on the broken workflow; no test covers Monitor StorageScanService -> DB persistence)",
      "previous_issue_id": "A10-02, NEW-07",
      "new_or_previously_known": "New Regression (introduced in c3f77a3)",
      "dependencies_or_blockers": "Must preserve A10-02 forged-event fix when adding trusted monitor persistence.",
      "recommended_correction": "Have Monitor's StorageScanService persist verified scans directly to EventStore.save_scan_results() (under shared DB locking) or authenticate a dedicated internal/local worker scan-result endpoint restricted from arbitrary event replay; update test_e2e_browser.py to trigger/seed via trusted scan path.",
      "acceptance_criteria": "1. Automatic Monitor scans populate file_scans and file_analyses and support C5 recorded-scan quarantine. 2. Public POST /api/v1/events still cannot forge file_scans/file_analyses. 3. test_e2e_browser.py passes with USB_ANALYZER_E2E_REQUIRE_BROWSER=1.",
      "suggested_verification": "Run test_forged_scan_event.py, add integration test simulating detached Monitor StorageScanService scan + post-block C5 quarantine, and re-run test_e2e_browser.py.",
      "estimated_effort": "Medium (4-8 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-DB-001",
      "title": "QuarantineVault.reconcile() deletes unvalidated sqlite quarantine_path outside vault (A10-12) & delete_record unlinks before commit",
      "severity": "P0 - Critical",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Quarantine Vault Lifecycle & DB Restore Reconciliation",
      "exact_file_path": "code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/api/main.py",
      "relevant_symbol": "QuarantineVault._reconcile_restoring, QuarantineVault._reconcile_pending, QuarantineVault.delete_record, restore_database_backup",
      "line_range": "quarantine.py:1108-1154,1229-1311; api/main.py:1766",
      "description": "_reconcile_restoring() and _reconcile_pending() trust quarantine_path and restore_target directly from SQLite without verifying vault containment, _validate_restore_dir, _is_non_local_windows_path, protected dirs, or intermediate reparse points. Triggered automatically after POST /database/restore via reconcile(). Separately, delete_record() unlinks .quar before DB commit without a concurrency lock against restore_file().",
      "expected_behaviour": "Reconciliation validates that vault files resolve strictly inside quarantine_dir (no reparse points) and restore targets pass full restore validation before touching any filesystem path; delete_record() serializes against restore_file() and commits or marks deleting cleanly.",
      "actual_behaviour": "A SQLite row with status='restoring' pointing quarantine_path at an arbitrary host file caused vault.reconcile() to permanently delete the external file outside quarantine_dir.",
      "root_cause": "Path hardening checks added to isolate_file(), restore_file(), and delete_record() were never applied to _reconcile_restoring() and _reconcile_pending().",
      "impact": "Restoring a crafted/tampered database backup (or tampered local DB) enables arbitrary file deletion or target probing outside the quarantine vault.",
      "reproduction_or_evidence": "Isolated probe_4_a10_03_and_a10_12: inserted status='restoring' row with quarantine_path pointing to outside_secret/important_host_file.txt; vault2.reconcile() reported 'resolved' and deleted outside_file (a10_12_outside_file_still_exists_after_reconcile: false).",
      "relevant_tests": "code/tests/test_data_integrity_quarantine.py",
      "regression_test_exists": "No (reconcile tests only use valid in-vault paths)",
      "previous_issue_id": "A10-12, ISS-FUNC-01, NEW-02",
      "new_or_previously_known": "Previously Known (A10-12 explicitly unfixed in HANDOFF_PROMPT)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "In _reconcile_pending/_reconcile_restoring, require quarantine_path to be strictly within resolved quarantine_dir (no symlinks/reparse points), require restore_target to pass _validate_restore_dir (and reject unknown/protected paths into FAILED state), and add per-vault locking or transitional DELETING state in delete_record().",
      "acceptance_criteria": "Out-of-vault quarantine_path or unsafe restore_target in pending/restoring records transitions cleanly to failed without touching external files; concurrent delete/restore cannot unlink an actively restoring artifact.",
      "suggested_verification": "Add regression tests in test_data_integrity_quarantine.py asserting external files survive reconcile() on tampered restoring/pending rows and concurrent delete/restore isolation.",
      "estimated_effort": "Medium (3-5 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-SEC-002",
      "title": "Forward-slash UNC & loopback admin-share paths bypass restore target validation (A10-01 gap & frontend mismatch)",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Quarantine Restore Target Validation (Backend + Frontend)",
      "exact_file_path": "code/usb_analyzer/storage_scanner/quarantine.py; code/frontend/src/components/dialogs/QuarantineConfirmDialog.tsx; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts",
      "relevant_symbol": "_is_non_local_windows_path, QuarantineVault._validate_restore_dir, QuarantineVault._is_protected, validateRestoreTargetDir",
      "line_range": "quarantine.py:150-164,875-902; QuarantineConfirmDialog.tsx:37-49; quarantine-and-backup.test.ts:9",
      "description": "_is_non_local_windows_path() only checks text.startswith('\\\\\\\\'), missing forward-slash UNC, loopback admin shares, and namespace spellings (//127.0.0.1/c$/Windows, //localhost/admin$/System32, //?/UNC/127.0.0.1/c$/Windows). Simultaneously, frontend QuarantineConfirmDialog accepts backslash UNC paths (^\\\\\\\\[^\\\\]+\\\\[^\\\\]+) conflicting with backend local-drive-only policy.",
      "expected_behaviour": "Backend normalizes slashes before checking Windows non-local/UNC/device prefixes and resolves SMB/loopback targets cleanly; frontend validates against the same local-drive-only contract.",
      "actual_behaviour": "_is_non_local_windows_path('//127.0.0.1/c$/Windows') returns False and _is_protected() returns False against C:\\Windows; frontend client-side validation admits \\\\server\\share and receives raw HTTP 400 from backend.",
      "root_cause": "Prefix check operates on raw backslash string without slash normalization; frontend validation regex was not updated when A10-01 changed backend policy to local-drive-only.",
      "impact": "API callers using forward-slash loopback admin shares (//127.0.0.1/c$/Windows) can bypass protected-directory blocks and write quarantined malware over network shares/admin shares; UI operators receive raw 400 errors after passing client validation.",
      "reproduction_or_evidence": "Isolated probe_2 & probe_final: _is_non_local_windows_path('//127.0.0.1/c$/Windows') == False; _is_protected(Path('//127.0.0.1/c$/Windows'), [C:\\Windows]) == False. QuarantineConfirmDialog.tsx:40 explicitly matches ^\\\\\\\\[^\\\\]+\\\\[^\\\\]+.",
      "relevant_tests": "code/tests/test_restore_target_hardening.py; code/frontend/src/components/dialogs/quarantine-and-backup.test.ts",
      "regression_test_exists": "Partial (backslash paths tested in test_restore_target_hardening.py; forward-slash bypass untested; frontend test locks in wrong UNC permission)",
      "previous_issue_id": "A10-01",
      "new_or_previously_known": "Previously Known (incomplete fix in 0e4c7cb + missed frontend sync)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Reject any target_dir whose leading two characters (after '/' -> '\\\\' normalization) are '\\\\', plus any resolved Path.drive starting with '\\\\'; update QuarantineConfirmDialog.tsx and its test to require local drive paths on Windows and document why UNC paths are disallowed.",
      "acceptance_criteria": "All forward/backslash UNC, //?/, //./, //127.0.0.1/c$, //localhost/admin$ inputs raise RestoreTargetError(400, code='target_dir_not_local'); QuarantineConfirmDialog rejects them cleanly before POST.",
      "suggested_verification": "Expand test_restore_target_hardening.py with forward-slash UNC/admin-share/UNC-extended vectors and update Vitest quarantine-and-backup.test.ts.",
      "estimated_effort": "Small (2-3 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-DB-002",
      "title": "Database restore does not verify/surface event hash chain (A10-03), backfills nulled hashes, and lacks audit_log integrity/foreign keys",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Database Backup/Restore, Schema Migrations, Retention Purge & Integrity API",
      "exact_file_path": "code/usb_analyzer/core/database.py; code/usb_analyzer/core/migrations.py; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py",
      "relevant_symbol": "DatabaseBackupManager.restore_backup_detailed, inspect_candidate, _backfill_event_hashes, unexpected_schema_objects, EventStore.purge_older_than, EventsIntegrityResponse",
      "line_range": "database.py:317-396,641-721,1049-1106,1167-1246,1288-1295; migrations.py:162-225; api/main.py:1738-1816; schemas.py:126-131,180-189",
      "description": "1) restore_backup_detailed() never runs EventStore.verify_chain() on the candidate/staged DB and DatabaseRestoreResponse omits chain_valid (reporting integrity='ok' purely from PRAGMA integrity_check). 2) _backfill_event_hashes() recomputes/overwrites prev_hash/record_hash when any row has record_hash IS NULL during v0->v3 migration, laundering tampered records. 3) purge_older_than() anchors surviving rows without checking if the deleted predecessor was already broken, and EventsIntegrityResponse strips anchored_gaps/errors/first_broken_id. 4) unexpected_schema_objects() only rejects TRIGGER/VIEW (ignoring foreign tables), and audit_log lacks a hash chain / schema lacks FOREIGN KEY constraints.",
      "expected_behaviour": "Restore runs verify_chain() on the staged DB and surfaces chain_valid (or refuses/flags tampered chains per explicit policy); migration fails or records tamper if record_hash is partially nulled; purge refuses/flags pre-broken chains.",
      "actual_behaviour": "POST /api/v1/database/restore on a tampered SHA-256 chain DB returned HTTP 200 {'status':'ok', 'integrity':'ok'} while subsequent GET /events/integrity immediately returned valid=False.",
      "root_cause": "A10-03 follow-up item ('run verify_chain on the staged copy and surface result') was explicitly deferred in HANDOFF_PROMPT \u00a73A.3; backfill and anchor helpers prioritize repair over tamper refusal.",
      "impact": "Operators restoring a tampered or corrupted backup are told integrity is 'ok' with zero warning that the audit event log is broken or laundered.",
      "reproduction_or_evidence": "Isolated probe_4_a10_03_and_a10_12: restored tampered_chain.db -> HTTP 200 status='ok', integrity='ok'; subsequent GET /api/v1/events/integrity -> valid=False, broken_ids=[...].",
      "relevant_tests": "code/tests/test_restore_rejects_foreign_schema_objects.py; code/tests/test_data_integrity_restore.py; code/tests/test_data_integrity_migrations.py",
      "regression_test_exists": "No (only tests schema objects/triggers/views, not event hash chain verification on restore)",
      "previous_issue_id": "A10-03, ISS-FUNC-05, NEW-05",
      "new_or_previously_known": "Previously Known (A10-03 follow-up explicit backlog + deep audit findings)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Run verify_chain() on staged DB in restore_backup_detailed(), refuse broken chains unless an explicit operator override flag is given and include chain_valid/broken_count in RestoreReport & DatabaseRestoreResponse; surface anchored_gaps in EventsIntegrityResponse; verify predecessor integrity in purge_older_than(); block partial NULL record_hash laundering; reject unexpected base/virtual tables in unexpected_schema_objects().",
      "acceptance_criteria": "Restoring a tampered-chain backup refuses with 422 (or explicitly returns chain_valid=False with warning banner per chosen policy) and passes regression tests covering tampered details, nulled record_hash, and foreign tables.",
      "suggested_verification": "Add tampered-chain and foreign-table restore tests to test_restore_rejects_foreign_schema_objects.py and test_data_integrity_api.py.",
      "estimated_effort": "Medium (4-6 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-SCAN-001",
      "title": "TAR stream member skipping bypasses deadline/size limits (A10-06 DoS) & trailing corrupt headers classify clean",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Storage Scanner Container Inspection (TAR/TAR.GZ/TAR.BZ2/TAR.XZ)",
      "exact_file_path": "code/usb_analyzer/storage_scanner/signatures.py",
      "relevant_symbol": "SignatureEngine._inspect_tar",
      "line_range": "signatures.py:1198-1270",
      "description": "_inspect_tar opens TAR containers with CPython tarfile mode='r|*'. When a member stops early at archive_max_member_bytes or is skipped via continue, the next tf.next() executes CPython _Stream.seek() in 10 KiB chunks with no time.monotonic() Deadline check, no CancelToken check, no member.size pre-check, and no compression-ratio cap. Additionally, GNUTYPE_LONGNAME/PAX headers read declared sizes before tf.next() returns, _proc_gnusparse_10 ValueError is uncaught here, and tarfile r|* with ignore_zeros=False interprets trailing garbage headers after >=1 valid member as EOF returning clean.",
      "expected_behaviour": "TAR inspection pre-checks declared member sizes/PAX headers against ScanLimits, enforces Deadline/CancelToken on every read/skip chunk, bounds memory/expansion, and flags trailing corrupt blocks as unable_to_scan.",
      "actual_behaviour": "Bounded 64 MiB .tar.gz with 0.05s budget ran 12.179s (~243x budget overrun); valid entry + trailing garbage bytes classified as 'clean' with flags=[] and scan_notes=[].",
      "root_cause": "Reliance on CPython tarfile.open(..., mode='r|*') tf.next() seeking instead of deadline-aware bounded skipping and explicit post-header corruption verification.",
      "impact": "A small compressed TAR declaring large members pins a storage scanner worker for minutes/hours (DoS); truncated/corrupted TARs with valid first entries falsely report Clean.",
      "reproduction_or_evidence": "Isolated probe_3_a10_06_tar: huge_skip.tar.gz elapsed=12.179s (budget=0.05s); trailing_corrupt.tar returned classification='clean', flags=[], scan_notes=[].",
      "relevant_tests": "code/tests/test_scanner_archives.py",
      "regression_test_exists": "No (A10-06 explicitly listed as unfinished in HANDOFF_PROMPT \u00a73A.1)",
      "previous_issue_id": "A10-06, ISS-DET-01, NEW-12",
      "new_or_previously_known": "Previously Known (A10-06 unfixed + newly proved trailing-corrupt false clean)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Wrap the underlying stream with a deadline/cancel/budget-checking reader passed into tarfile, pre-validate declared member.size and PAX/longname header sizes before reading/skipping, stop immediately when member size exceeds remaining budget/cap or non-regular types exceed limits, catch ValueError in tar loop, and inspect trailing bytes after tf.next() returns None to detect mid-stream header corruption.",
      "acceptance_criteria": "Sparse/compressed 1 TiB declared TAR aborts within ScanLimits.file_time_budget_seconds and classifies partially_scanned/unable_to_scan; trailing corrupt TAR classifies unable_to_scan.",
      "suggested_verification": "Add bounded 1 TiB sparse TAR, compressed skip-overrun, and post-valid trailing-garbage TAR tests to test_scanner_archives.py.",
      "estimated_effort": "Medium (4-8 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-SCAN-002",
      "title": "Excluded system directory bypass emits SAFE verdict (System Volume Information) + directory stat & ADS gaps",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Storage Scanner Traversal, ScanResult Classification & StorageScanService Verdict Mapping",
      "exact_file_path": "code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/storage_scanner/signatures.py",
      "relevant_symbol": "IGNORED_SYSTEM_DIRS, is_excluded_dir_name, _Scanner._walk, _SAFE_AGGREGATES, StorageScanService._scan, _record_os_error, _enumerate_ntfs_alternate_streams",
      "line_range": "scanner.py:87-96,128-132,593-607,780-813; service.py:44,182-183,237,345-353,479,498-511",
      "description": "1) Any folder named 'System Volume Information' / '$RECYCLE.BIN' etc. at any depth skips scanning; ScanResult.classification returns 'excluded', yet StorageScanService includes ScanClassification.EXCLUDED in _SAFE_AGGREGATES and emits verdict='SAFE', severity='INFO', action_taken='Verified Clean'. 2) Directory entry stat/reparse OSError at scanner.py:604-607 appends error without 'kind':'directory' or WinError 225 check, leaving ScanResult.classification='clean'. 3) ADS scanning skips directories and ignores WinError 225. 4) StorageScanService maintains process-local _volume_manifests with mismatched key normalization (.casefold vs .resolve) and updates manifest before queued scheduling.",
      "expected_behaviour": "Excluded directories on removable media cannot make StorageScanService claim 'Verified Clean'; folder exclusions outside root OS metadata paths are flagged/configurable; entry OSError/WinError 225 never classifies clean; scan manifests stay consistent across API and Monitor.",
      "actual_behaviour": "Creating System Volume Information\\evil.ps1 on USB produced files_scanned=0, excluded_count=1, scan_classification='excluded', verdict='SAFE', action_taken='Verified Clean'.",
      "root_cause": "StorageScanService._SAFE_AGGREGATES treats EXCLUDED as safe without distinguishing root OS metadata or surfacing incomplete coverage; scanner error accounting omits non-file entry stat exceptions.",
      "impact": "An attacker can place arbitrary malware inside a folder named 'System Volume Information' on a USB drive and receive a green SAFE / Verified Clean verdict.",
      "reproduction_or_evidence": "Isolated probe_7_svi_excluded: System Volume Information\\evil.ps1 -> files_scanned=0, excluded_count=1, excluded_in_safe_aggregates=True, service_emitted_verdict='SAFE', service_emitted_action_taken='Verified Clean'.",
      "relevant_tests": "code/tests/test_storage_scanner.py; code/tests/test_storage_scan_service.py; code/tests/test_scanner_traversal.py",
      "regression_test_exists": "No (System Volume Information at depth / SAFE verdict untested)",
      "previous_issue_id": "NEW-12, ISS-DET-01, ISS-ARCH-01",
      "new_or_previously_known": "New Finding (expanding NEW-12)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Remove ScanClassification.EXCLUDED from _SAFE_AGGREGATES (emit WARNING/Coverage Incomplete when any files are skipped), scan or restrict exclusion strictly to depth==1 configurable OS folders, classify entry stat OSError as unable_to_scan/WinError 225, and scan directory ADSs.",
      "acceptance_criteria": "USB drive containing excluded directories is never emitted as verdict='SAFE'/'Verified Clean'; entry stat/reparse errors prevent clean verdict.",
      "suggested_verification": "Add regression tests in test_storage_scan_service.py and test_scanner_traversal.py for nested System Volume Information and entry stat OSError.",
      "estimated_effort": "Small-Medium (3-4 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-WIN-001",
      "title": "UASP SCSI\\DISK auto-block/quarantine mismatch, whitelist reconcile orphans, NTFS mount reparse block, and TerminateProcess shutdown",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Windows Device Discovery, UASP Identity, Storage Scan/Quarantine, Whitelist Reconcile & Process Shutdown",
      "exact_file_path": "code/usb_analyzer/storage_scanner/service.py; code/usb_analyzer/api/main.py; code/usb_analyzer/storage_scanner/scanner.py; code/usb_analyzer/storage_scanner/quarantine.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/device_monitor/windows.py; code/usb_analyzer/service.py",
      "relevant_symbol": "StorageScanService._scan, _ensure_enforceable_device_id, get_mounted_usb_volumes, _is_reparse_point, PolicyEngine.reconcile_whitelist_entry, _consolidate_usb_entities, _terminate_pid_tree, _verify_device_state",
      "line_range": "storage_scanner/service.py:531-532; api/main.py:384-423,471,1178,1361,1492,1858; scanner.py:922,942-946; engine.py:533-536,1124-1139; windows.py:501-508,982-1003,1166-1255; service.py:585; enforcement.py:298-328",
      "description": "1) StorageScanService._scan calls block_threat(device_id=SCSI\\DISK...) uncanonicalized -> WindowsPnpUtilBlocker rejects with UNAVAILABLE. 2) API /storage/scan saves SCSI\\DISK to file_scans while /quarantine overwrites device_id to USB parent -> mismatches _find_recorded_analysis. 3) reconcile_whitelist_entry() stores serial_number=None in _blocked (so serial-bound rules never unblock) and fails unblocking orphaned alternate SCSI\\DISK rows when device_id rules match. 4) USBSTOR\\ and &MI_xx skip parent canonicalization in _ensure_enforceable_device_id and POST /policy/whitelist; windows.py parent child_device_ids omits SCSI\\DISK/USBSTOR\\. 5) _is_reparse_point & SYSTEMDRIVE filter reject Windows NTFS folder mounts. 6) service.py:_terminate_pid_tree uses TerminateProcess (skipping clean finally: flush), and enforcement.py _verify_device_state parses English-only status strings.",
      "expected_behaviour": "Physical USB parent ID is canonicalized consistently for blocks, scans, quarantine recorded-scan authorization, session allows, and whitelist reconciliation; NTFS volume mount points (IO_REPARSE_TAG_MOUNT_POINT) scan safely; Windows service stop allows graceful monitor teardown.",
      "actual_behaviour": "probe_final proved adding serial-bound whitelist rule left both USB parent and SCSI child blocked (reconcile_results=[]), and device_id rule orphaned SCSI\\DISK; code confirms SCSI\\DISK block_threat failure and NTFS mount-point reparse rejection.",
      "root_cause": "Canonicalization in C5 was added narrowly at only three API handlers; block_threat callers omit serial_number in details and persist non-enforceable child IDs into _blocked.",
      "impact": "UASP SSDs/flash drives fail automatic malware port blocking, fail post-block C5 quarantine, stay orphaned/blocked after whitelisting, and fail scanning when mounted on NTFS folders; service stop leaves stale 'running' heartbeat.",
      "reproduction_or_evidence": "probe_final JSON: reconcile_whitelist_serial_only -> reconcile_results=[]; reconcile_whitelist_device_id -> blocked_ids_after=['SCSI\\\\DISK...']; source inspection of storage_scanner/service.py:531, api/main.py:415,1361,1492, scanner.py:942-946.",
      "relevant_tests": "code/tests/test_uasp_device_identity_api.py; code/tests/test_windows_volume_mapping.py; code/tests/test_windows_enforcement_results.py",
      "regression_test_exists": "Partial (test_uasp_device_identity_api.py seeds PARENT manually into save_scan_results, masking the live SCSI\\DISK mismatch)",
      "previous_issue_id": "NEW-07, NEW-11, NEW-13a, ISS-FUNC-02, ISS-REL-04",
      "new_or_previously_known": "Previously Known (partially fixed in c815e37; core scan/reconcile/mount bugs remain)",
      "dependencies_or_blockers": "Windows hardware required for physical UASP SSD & NTFS mount-point verification.",
      "recommended_correction": "Canonicalize UASP/USBSTOR/MI_xx to physical USB parent before StorageScanService._scan, /storage/scan, block_threat(), and whitelist rules; store alternate IDs cleanly without trying pnputil on child SCSI nodes during whitelist reconcile; include serial_number in block_threat details; check IO_REPARSE_TAG_MOUNT_POINT against SetupAPI volume GUIDs for NTFS mounts; add Windows named Event/pipe stop signal before TerminateProcess.",
      "acceptance_criteria": "UASP storage scan, auto-block, post-block C5 quarantine, whitelist unblocking, and NTFS folder mounts work end-to-end across mocked & physical hardware checks.",
      "suggested_verification": "Expand test_uasp_device_identity_api.py to scan under SCSI\\DISK and quarantine under parent/child without manual DB seeding; add test_windows_volume_mapping.py NTFS mount-point test; test reconcile_whitelist_entry with serial-bound rules and alternate IDs.",
      "estimated_effort": "Large (1-2 days)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-LINUX-001",
      "title": "Linux stack completely unverified on real kernel & LinuxEvdevBackend retains 0.5s polling + select() dead-FD termination bug",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "NOT_TESTED_ENVIRONMENT",
      "affected_component": "Linux Device Discovery, Evdev HID Backend, Systemd/Udev Enforcement",
      "exact_file_path": "code/usb_analyzer/hid_detector/detector.py; code/usb_analyzer/device_monitor/linux.py; code/usb_analyzer/policy/enforcement.py",
      "relevant_symbol": "LinuxEvdevBackend._read_loop, LinuxEvdevBackend._scan_new_keyboards, LinuxEvdevBackend.get_status, LinuxUdevProvider.wait_for_change, probe_linux_discovery_capability, _block_matches_device",
      "line_range": "detector.py:576-846; linux.py:731-743,1091-1131,1169-1251",
      "description": "While NEW-04 (_list_devices_pyudev sys_path) and NEW-11 (dm-10 prefix in _block_matches_device & LUKS stacks) were repaired in linux.py, ZERO live Linux kernel execution has occurred anywhere (CI omits --extra linux, dev host has no WSL/Linux). Source inspection also shows LinuxEvdevBackend still polls every 0.5s without pyudev wake pipe, discards hotplug permission_denied counts, sets _status='ERROR' and permanently exits _read_loop when select() raises OSError/ValueError without fd < 0 (e.g. unplugged device or EINTR), leaves _devices/_device_id_cache uncleaned on dead FDs, and lacks thread.is_alive() check in get_status().",
      "expected_behaviour": "LinuxEvdevBackend handles unplugged keyboards / EBADF / EINTR without killing monitoring for remaining keyboards, uses event-driven pyudev hotplug, surfaces hotplug permission failures, and all Linux modules are verified on a real Linux kernel.",
      "actual_behaviour": "All Linux tests run only with mocked sysfs/SimpleNamespace objects on Windows/Ubuntu CI without --extra linux; source code in detector.py:750-795 contains the select() termination bug and 0.5s polling.",
      "root_cause": "Wave 1 Linux remediation modified linux.py discovery/stack logic but did not fix LinuxEvdevBackend._read_loop in detector.py or procure a Linux test environment.",
      "impact": "Unplugging a keyboard on Linux can permanently crash BadUSB keystroke monitoring until service restart; Linux deployment, udev rules, udisks2 ACLs, and sysfs port blocking remain unproved in real operation.",
      "reproduction_or_evidence": "Source inspection of detector.py:757,782-795,839-846; ci.yml:109 lacks '--extra linux'; task-3753 test_linux_* all mocked.",
      "relevant_tests": "code/tests/test_linux_monitor.py; code/tests/test_linux_sysfs_discovery.py; code/tests/test_linux_sysfs_tree.py; code/tests/test_hid_detector.py; code/tests/test_cross_platform_capabilities.py",
      "regression_test_exists": "No real-kernel test; mocked unit test exists for hotplug polling",
      "previous_issue_id": "ISS-XPLAT-01, ISS-CRIT-04, NEW-04, NEW-11",
      "new_or_previously_known": "Previously Known (NEW-04/NEW-11 fixed in source; ISS-CRIT-04 & ISS-XPLAT-01 remain open)",
      "dependencies_or_blockers": "Requires physical Linux VM/host with kernel sysfs, udev, evdev/uinput, udisks2, and systemd.",
      "recommended_correction": "Use select() + wake pipe/pyudev Monitor inside LinuxEvdevBackend, probe individual fds with non-blocking select/fstat to remove dead keyboards cleanly without breaking the loop, clean caches, check thread liveness in get_status(), enable '--extra linux' in Ubuntu CI, and validate in a real Linux VM.",
      "acceptance_criteria": "Unplugging one virtual uinput keyboard does not stop evdev monitoring of remaining keyboards; Ubuntu/Fedora VM verifies pyudev, evdev, udev rules, and systemd services end-to-end.",
      "suggested_verification": "Add dead-FD recovery unit test in test_hid_detector.py; run full integration test on Linux host with uinput/vhci-hcd/systemd.",
      "estimated_effort": "Medium-Large (1 day code + Linux VM verification)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-SEC-003",
      "title": "Manual block endpoint lacks console HID confirmation gate (A10-04 self-lockout risk)",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "API Manual Block Endpoint & PolicyEngine",
      "exact_file_path": "code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/policy/engine.py",
      "relevant_symbol": "block_device_manually, DeviceBlockRequest, PolicyEngine.block_threat",
      "line_range": "api/main.py:1055-1167; schemas.py:61-63; engine.py:980-1060",
      "description": "POST /api/v1/devices/block passes operator_action=True into PolicyEngine.block_threat(), which bypasses protect_initial_console_hid (`if protected and not (force or operator_action)`) without requiring an explicit confirmation flag (confirm_console_hid=True) or returning HTTP 409 confirmation-required.",
      "expected_behaviour": "Attempting to block an enrolled protected console keyboard/mouse requires explicit opt-in confirmation (confirm_console_hid=True) before invoking pnputil/sysfs disable.",
      "actual_behaviour": "POST /api/v1/devices/block against an enrolled console keyboard immediately calls the OS blocker and returns HTTP 200 with only a post-facto warning in summary.",
      "root_cause": "confirm_console_hid was deferred in HANDOFF_PROMPT \u00a73A.4.",
      "impact": "An accidental operator click or API call disables the active console keyboard/mouse when elevated, locking the user out of the desktop.",
      "reproduction_or_evidence": "Isolated probe_final: POST /devices/block on enrolled keyboard returned HTTP 200 and invoked DryRun pnputil /disable-device immediately (console_hid_protected=True, post-facto WARNING).",
      "relevant_tests": "code/tests/test_api.py; code/tests/test_hid_lockout_regressions.py",
      "regression_test_exists": "No",
      "previous_issue_id": "A10-04, ISS-CRIT-01",
      "new_or_previously_known": "Previously Known (A10-04 unfixed)",
      "dependencies_or_blockers": "Frontend DeviceInspectionDialog / ThreatAlertDecisionDialog should surface confirmation step when 409/console_hid_protected is returned.",
      "recommended_correction": "Add optional confirm_console_hid: bool = False to DeviceBlockRequest; return HTTP 409 (code='console_hid_confirmation_required') when blocking an enrolled console HID without confirm_console_hid=True, and wire an explicit UI confirmation step.",
      "acceptance_criteria": "POST /devices/block without confirm_console_hid=True refuses blocking an enrolled console HID with 409 without invoking the OS blocker; with confirm_console_hid=True it proceeds.",
      "suggested_verification": "Add API & UI tests asserting 409 guard without confirm_console_hid and 200 with confirm_console_hid=True.",
      "estimated_effort": "Small (2-3 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-HID-001",
      "title": "Spoof detection bypass via reserved serial prefixes, Windows HID tracker leak, and phantom desktop helper message",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Device Fingerprinting & HID BadUSB Detector",
      "exact_file_path": "code/usb_analyzer/device_monitor/fingerprint.py; code/usb_analyzer/hid_detector/detector.py",
      "relevant_symbol": "detect_spoofed_identity, is_synthesized_serial, BadUsbDetector.unregister_hid_device, BadUsbDetector._source_key, WindowsRawInputBackend._run_message_loop",
      "line_range": "fingerprint.py:68-78,417-420; detector.py:465,535-541,985-991,1144-1148",
      "description": "1) detect_spoofed_identity() returns False whenever is_synthesized_serial(serial_number) is True \u2014 an attacker device reporting serial 'port:1', 'bus:0', 'synthesized:x', or 'a&b&c' completely bypasses spoofed-identity detection against a serial-bound whitelist. 2) Windows Raw Input events set device_id=None/device_path='HID\\...', so unregister_hid_device('USB\\...') never evicts Windows _trackers_by_device keys on disconnect. 3) WindowsRawInputBackend._run_message_loop still directs Session-0 admins to a non-existent 'interactive desktop HID helper'. 4) WindowsRawInputBackend WM_INPUT handler has 0% runtime test execution without opt-in hardware flag.",
      "expected_behaviour": "Spoof detection relies on provenance serial_is_synthesized rather than raw device serial prefixes; disconnect evicts per-device Windows HID trackers cleanly; Session-0 status explains supported interactive Task Scheduler logon mode accurately.",
      "actual_behaviour": "detect_spoofed_identity checks is_synthesized_serial(fingerprint.serial_number); _trackers_by_device keyed by device_path persists past USB disconnect until 256-entry clear; detector.py:540 references nonexistent desktop HID helper.",
      "root_cause": "Helper is_synthesized_serial conflates genuine OS-synthesized IDs with literal string values from descriptors; Windows/Monitor keyspaces differ (HID\\ device_path vs USB\\ device_id).",
      "impact": "An attacker BadUSB cloning a trusted VID:PID with serial 'port:0' or 'a&b&c' avoids spoof detection; HID tracker timing state can bleed across replugs; admins receive misleading troubleshooting instructions.",
      "reproduction_or_evidence": "Source inspection of fingerprint.py:417-420, detector.py:465,535-541,985-991,1144-1148; test coverage on hid_detector/detector.py is 57% (WM_INPUT wndproc untested at 262-573).",
      "relevant_tests": "code/tests/test_fingerprint.py; code/tests/test_hid_detector.py; code/tests/test_hid_lockout_regressions.py",
      "regression_test_exists": "No",
      "previous_issue_id": "ISS-SEC-03, ISS-CRIT-03, ISS-FUT-02, NEW-03",
      "new_or_previously_known": "Previously Known (ISS-SEC-03 & ISS-CRIT-03 partially fixed; gaps remain)",
      "dependencies_or_blockers": "Live WM_INPUT test requires interactive desktop + physical or synthetic HID injection.",
      "recommended_correction": "Trust serial_is_synthesized provenance flag rather than parsing literal attacker serial prefixes in detect_spoofed_identity; evict matching USB/HID child keys on unregister_hid_device; update Session-0 detail string; add synthetic WM_INPUT/GetRawInputData unit test.",
      "acceptance_criteria": "Crafted serials ('port:1', 'a&b&c') trigger spoof detection when matching serial-bound whitelist VID:PID; disconnect evicts matching HID tracker entries; WM_INPUT parsing has automated mocked unit tests.",
      "suggested_verification": "Add crafted serial spoof tests in test_fingerprint.py and tracker eviction + WM_INPUT struct tests in test_hid_detector.py.",
      "estimated_effort": "Small-Medium (3-5 hours)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-FE-001",
      "title": "Frontend workflow & contract bugs: refreshAll blocks modals, phantom device_class, unreadable Isolate/alreadyQuarantined, /summary status drop",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "React Dashboard Workflows, TypeScript State & Backend /summary Contract",
      "exact_file_path": "code/frontend/src/App.tsx; code/frontend/src/components/dialogs/WhitelistDialog.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/FileForensicDialog.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/utils/status.ts; code/frontend/src/types/api.ts; code/usb_analyzer/api/main.py; code/usb_analyzer/api/schemas.py; code/usb_analyzer/core/contracts.py",
      "relevant_symbol": "handleIsolateFile, handleQuarantineConfirm, WhitelistDialog, FileForensicDialog, InspectionSection, resolveDeviceEnforcement, VolumePresence, SummaryDevice",
      "line_range": "App.tsx:716,729,806,862,887,901,912,973,1002; WhitelistDialog.tsx:55,583-599; FileForensicDialog.tsx:119,129; InspectionSection.tsx:936,962-972,1075; status.ts:175-186; api/main.py:864-878; contracts.py:184",
      "description": "1) All 9 modal mutation handlers await refreshAll()/refreshCoreData() before onClose(), blocking dialog close for 11 parallel fetches (A11 slowdown). 2) WhitelistDialog/WhitelistPolicyCard/DeviceInspectionDialog still expose and submit dead device_class dropped silently by backend. 3) FileForensicDialog Close/View USB footer buttons bypass error state cleanup, leaving stale isolateError on reopen. 4) InspectionSection allows Isolate on unreadable score=20 files and matches alreadyQuarantined against sentinel '(unreadable)' or shared empty sha256. 5) /api/v1/summary omits enforcement_status, causing status.ts to collapse 'Isolated'/reboot/pending/unavailable into 'unverified'; InspectionSection collapses 'untrusted' into 'SUSPICIOUS'. 6) VolumePresence contract (contracts.py:184) is completely unused.",
      "expected_behaviour": "Modals close immediately after verified POST success and refresh asynchronously; dead device_class is removed (or persisted cleanly); dialog error state resets cleanly on every close path; unreadable/non-hex digests cannot trigger/match quarantine; /summary preserves authoritative EnforcementStatus & ScanClassification.",
      "actual_behaviour": "Every listed bug is active in HEAD source (note NEW-06 12s reset bug, ToastStack popover top-layer, ModalDialog focus return, WS 4401/1008, and Settings ConfirmActionDialog were fixed).",
      "root_cause": "Incomplete wave follow-ups from A7/A11 review.",
      "impact": "Operators encounter sluggish modal closes/timeouts, misleading dead form fields, stale error banners, broken Quarantine button state on unreadable/empty files, and degraded enforcement status fidelity on the Overview tab.",
      "reproduction_or_evidence": "Source inspection across App.tsx, dialogs, status.ts, and api/main.py; Vitest & Playwright E2E failures prevent full frontend gate green.",
      "relevant_tests": "code/tests/test_e2e_browser.py; code/frontend/src/utils/status.test.ts; code/frontend/src/components/dialogs/WhitelistDialog.test.tsx",
      "regression_test_exists": "No",
      "previous_issue_id": "A11-01, ISS-FUNC-04, ISS-UI-05, NEW-07, NEW-13",
      "new_or_previously_known": "Previously Known + Newly identified contract mismatches",
      "dependencies_or_blockers": "Must also fix AUD-SEC-002 UNC validation in QuarantineConfirmDialog.tsx.",
      "recommended_correction": "Close modals upon POST success and fire background refresh; remove dead device_class UI inputs (or add schema/store support); reset FileForensicDialog isolateError on open/close; validate 64-hex digest and !incomplete before enabling Isolate/matching quarantine; expose enforcement_status in SummaryDevice and render 'UNTRUSTED' badge distinctly; either integrate VolumePresence or remove dead contract.",
      "acceptance_criteria": "Modals close in <200ms after POST 200/201; no dead form fields remain; Overview/Files badges match contracts.py 1:1.",
      "suggested_verification": "Run updated Vitest suite after npm ci, verify typecheck/biome/vite build, and pass test_e2e_browser.py.",
      "estimated_effort": "Medium (1 day)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-DEPLOY-001",
      "title": "Installer/deployment runtime unverified on Windows/Linux, stale <3 schema checks, broken rollback scope, unbracketed ::1, CI omissions",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "NOT_TESTED_ENVIRONMENT",
      "affected_component": "Windows/Linux Installers, Scheduled Tasks, Batch Launchers, Config & GitHub Actions CI",
      "exact_file_path": "deploy/windows/UsbAnalyzerDeploy.psm1; deploy/windows/install_service.ps1; deploy/windows/preinstall.ps1; deploy/windows/post_install.ps1; deploy/linux/install.sh; deploy/linux/usb-analyzer.env.in; start_usb_analyzer.bat; code/usb_analyzer/core/config.py; .github/workflows/ci.yml; code/scripts/run_all_checks.ps1",
      "relevant_symbol": "Test-UAMigration, install_service.ps1, Invoke-Rollback, cmd_check_health, Settings._resolve_paths, ci.yml, run_all_checks.ps1",
      "line_range": "UsbAnalyzerDeploy.psm1:475; install.sh:239-280,338-356,379; install_service.ps1:201; config.py:277,306; start_usb_analyzer.bat:117; ci.yml:5,87,109,188; run_all_checks.ps1:13,31",
      "description": "1) Windows UsbAnalyzerDeploy.psm1:475 and Linux install.sh:379 still reject schema version < 3 instead of < 4 (SCHEMA_VERSION=4). 2) Windows preinstall/post_install rollback omits usb_analyzer_layout.cmd & Scheduled Task definitions; Linux install.sh overwrites ENV_FILE/INSTALL_CONF before stop/backup/switch and never rolls them back. 3) install_service.ps1:201 & config.py:306 produce invalid unbracketed http://::1:8000 URLs for IPv6 localhost. 4) start_usb_analyzer.bat:117 omits --since (and deploy_helpers.heartbeat_is_fresh lacks PID liveness check); usb_analyzer_layout.cmd & usb-analyzer.env.in omit USB_ANALYZER_SERVICE_MANAGED=true. 5) Real Windows Inno build/install/upgrade/uninstall and Linux install.sh/systemd/udev/udisks2 0700 behavior remain unexecuted. 6) ci.yml omits Python 3.11/3.12, '--extra linux', and wheel-install smoke tests (note wheel currently would fail runtime outside checkout without venv sync check); run_all_checks mutates tracked static/dist/.",
      "expected_behaviour": "Installers check SCHEMA_VERSION=4, perform atomic/complete rollback, support [::1] cleanly, set service_managed under service managers, and are tested in clean Windows/Linux environments + expanded CI.",
      "actual_behaviour": "Verified statically only (PowerShell AST 0 errors, bash -n 0, LF 0 CRLF); defects above verified in code; real installer execution untested.",
      "root_cause": "Schema bumped to v4 after deployment wave without updating preflight guards; no ISCC.exe or Linux VM available during implementation.",
      "impact": "Upgrades leaving broken v3 DBs pass preflight, failed upgrades leave orphaned Scheduled Task/env configuration, IPv6 ::1 service checks fail, and real installer regressions remain unknown.",
      "reproduction_or_evidence": "Source inspection of UsbAnalyzerDeploy.psm1:475, install.sh:379,239-356, install_service.ps1:201, config.py:306, start_usb_analyzer.bat:117, ci.yml.",
      "relevant_tests": "code/tests/test_deploy_static.py; code/tests/test_process_lifecycle.py",
      "regression_test_exists": "Partial (test_deploy_static.py checks syntax & backup helpers only; zero installer execution tests)",
      "previous_issue_id": "NEW-08, NEW-08a, NEW-08b, NEW-08c, ISS-DEP-01, ISS-DEP-02, ISS-DEP-03, ISS-XPLAT-02, ISS-XPLAT-03",
      "new_or_previously_known": "Previously Known (partially refactored in 05583b9; runtime & rollback gaps remain)",
      "dependencies_or_blockers": "Inno Setup compiler (ISCC.exe), Windows Admin VM, Linux systemd VM.",
      "recommended_correction": "Update schema checks to < 4, bracket IPv6 hosts in config.py & install_service.ps1, backup/restore layout/tasks/env files in rollback, set USB_ANALYZER_SERVICE_MANAGED=true in service envs, pass --since in start_usb_analyzer.bat, run Vite --outDir tmp in run_all_checks, expand CI matrix (3.11/3.12, --extra linux, wheel smoke test), and execute full install/upgrade/rollback/uninstall tests on Windows & Linux VMs.",
      "acceptance_criteria": "Clean install -> upgrade -> forced rollback -> uninstall passes on Windows 11 VM (Inno Setup) and Ubuntu Linux VM (systemd/udev); CI passes on all supported Python versions with --extra linux.",
      "suggested_verification": "Run full VM deployment matrix and extend test_deploy_static.py for schema < 4 and IPv6 bracketing.",
      "estimated_effort": "Large (1-2 days including VM runs)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-TEST-001",
      "title": "Playwright E2E fails live, local frontend node_modules lacks Vitest (tsc exits 2), and 37 weak/vacuous tests remain",
      "severity": "P1 - High",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Automated Test Suite, Local Dev Tooling & QA Coverage",
      "exact_file_path": "code/tests/test_e2e_browser.py; code/frontend/package.json; code/frontend/node_modules; code/tests/test_hid_detector.py; code/tests/test_storage_scanner.py; code/tests/test_quarantine.py; code/tests/test_cross_platform_capabilities.py; code/tests/test_windows_inventory_status.py; code/tests/test_forged_scan_event.py",
      "relevant_symbol": "test_e2e_browser_full_workflow, test_linux_evdev_backend_hotplug_discovery, test_scan_rejects_reparse_point, test_quarantine_rejects_reparse_point_escape, test_inventory_returns_unusable_status, test_forged_scan_event",
      "line_range": "test_e2e_browser.py:381-465; test_hid_detector.py:380; test_storage_scanner.py:266; test_quarantine.py:185-207; test_cross_platform_capabilities.py:727; test_windows_inventory_status.py:466; test_forged_scan_event.py:47",
      "description": "1) Live Playwright test_e2e_browser.py:465 FAILS because the test seeds scan.completed via POST /api/v1/events (blocked from persisting file_scans by A10-02). 2) code/frontend/node_modules does not contain vitest, @testing-library/react, or jsdom listed in package.json, causing npx tsc --noEmit (exit 2, 21 errors) and npx vitest run (exit 1) to fail in the workspace. 3) All 5 HANDOFF_PROMPT \u00a73C vacuous/weak tests remain unfixed (tautology assert sys.platform is not None; no-op _ = _os.name; silent return on mklink non-zero exit; 32 pytest.raises without match=/exc inspection across 14 files; operator-precedence bug at test_forged_scan_event.py:47).",
      "expected_behaviour": "E2E test triggers/persists authentic scans and passes cleanly with Playwright Chromium; frontend dev dependencies match package-lock.json so tsc and vitest pass; every assertion proves contract behavior with specific exception matching and explicit skips.",
      "actual_behaviour": "test_e2e_browser.py failed 1/1 in 32.60s; tsc failed exit 2; vitest failed exit 1; non-E2E pytest passed 627, skipped 7 (81% branch+stmt coverage; detector.py 57%, service.py 68%, windows.py 71%).",
      "root_cause": "A10-02 fix omitted updating test_e2e_browser.py; node_modules was not refreshed after Vitest adoption; HANDOFF_PROMPT \u00a73C backlog remained unstarted.",
      "impact": "CI E2E is broken at HEAD, local frontend verification is blocked without npm ci, and weak test assertions mask potential regressions.",
      "reproduction_or_evidence": "Executed pytest tests/test_e2e_browser.py -> FAILED lines 465 (1 failed in 32.60s). Executed npx tsc --noEmit -> exit 2 (21 errors missing vitest/@testing-library). Executed npx vitest run -> Startup Error missing vitest.",
      "relevant_tests": "All 49 code/tests/*.py and 8 code/frontend/src/**/*.test.*",
      "regression_test_exists": "Yes (the tests themselves exist and are defective/failing)",
      "previous_issue_id": "A11-01, ISS-MNT-03",
      "new_or_previously_known": "Previously Known + Live Regression (E2E failure + missing node_modules)",
      "dependencies_or_blockers": "Requires fix for AUD-SEC-001 / E2E test seeding and approved npm ci in code/frontend.",
      "recommended_correction": "Update E2E flow alongside AUD-SEC-001; run npm ci in code/frontend (check dist reproducibility too); replace all 5 cited vacuous assertions, fix test_forged_scan_event.py:47 parentheses, add match=/exc checks on all 32 bare pytest.raises, convert silent conditional branches to explicit pytest.skip, and add targeted tests for uncovered OS/error branches.",
      "acceptance_criteria": "ruff, mypy (Windows+Linux), bandit -ll, all non-E2E pytest, test_e2e_browser.py, tsc --noEmit, biome check, vitest run, and vite build all pass with exit 0.",
      "suggested_verification": "Re-run full verification gate suite sequentially after fixes.",
      "estimated_effort": "Medium (1 day)",
      "blocks_release": true
    },
    {
      "issue_id": "AUD-DOC-001",
      "title": "Overclaiming PDF/report/toast/UI strings (A11) and stale technical documentation across README and docs/",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Incident PDF, CSV/Report Helpers, Frontend Copy & Project Documentation",
      "exact_file_path": "code/usb_analyzer/reports/common.py; code/usb_analyzer/reports/incident_pdf.py; code/frontend/src/App.tsx; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/dialogs/ThreatAlertDecisionDialog.tsx; code/frontend/src/components/dialogs/MitreMatrixDialog.tsx; README.md; docs/ARCHITECTURE.md; docs/CAPABILITY_MATRIX.md; docs/DEPLOYMENT.md; docs/SECURITY_THREAT_MODEL.md; docs/TROUBLESHOOTING.md; code/.env.example",
      "relevant_symbol": "classify_event_verdict, _summarize_single_device, csv_safe_cell, generate_incident_pdf, export_incident_report_pdf, pushToast, MitreMatrixDialog",
      "line_range": "reports/common.py:188-197,245,272,315,535-559; incident_pdf.py:809,1119-1128; api/main.py:1955-1962; App.tsx:260-266,1379; InspectionSection.tsx:152; MitreMatrixDialog.tsx:17-24,90; README.md:11,30,64-113; CAPABILITY_MATRIX.md:31,33; ARCHITECTURE.md:142",
      "description": "1) reports/common.py still emits 'Isolated & Blocked' when blocked is missing, 'Contained / Review', and 'Standard peripheral verified', and omits ';' neutralization in csv_safe_cell; incident_pdf.py:809 still labels blocked KPI 'Ports isolated' while mixing DB-wide store.count() with 500-event window KPIs. 2) UI still displays 'Real-Time Threat Decision' (App.tsx:1379/ThreatAlertDecisionDialog.tsx:109), 'Verified and authorized peripherals' (InspectionSection.tsx:152), pushToast 'Verified Safe'/'Threat Intercepted' on error/deletion toasts, and MITRE 'Partial' inflation + unconditional YARA-X rule counts. 3) Docs claim SameSite=Lax (code Strict), SQLite v3 / 8 tables (code v4 / 9 tables), 21 YARA rules / 36 KiB / 5 MiB tail (code 23 rules / 40 KiB / 1 GiB sliding window), cross-drive restore vs local target_dir, WS 1008 refresh vs 4401, 'Linux Pre-Driver', deleted static .service filenames, missing README bare-URL ticket note, and README .venv/code\\.venv drift.",
      "expected_behaviour": "Reports, PDFs, toasts, and dialogs derive status strings strictly from contracts.py (never overclaiming port isolation or verification); PDF window KPIs state their 500-event scope; docs match HEAD implementation accurately.",
      "actual_behaviour": "Verified overclaiming strings and stale claims in every cited file.",
      "root_cause": "A11 documentation/UI wording items (\u00a73B.2-4 of HANDOFF_PROMPT) were explicitly deferred.",
      "impact": "Auditors, operators, and installers are given inaccurate security claims (e.g., claiming port isolation when dry-run/elevated-required, SameSite=Lax, pre-driver Linux blocking, or obsolete systemd filenames).",
      "reproduction_or_evidence": "Direct line-by-line source comparison against contracts.py, security.py, migrations.py, signatures.py, and deploy/linux/.",
      "relevant_tests": "code/tests/test_reports.py; code/tests/test_report_and_contract_integrity.py",
      "regression_test_exists": "Partial (test_report_and_contract_integrity.py only covers _summarize_single_device, missing classify_event_verdict and incident_pdf.py:809)",
      "previous_issue_id": "A11-03..A11-12, ISS-DOC-01, NEW-13c",
      "new_or_previously_known": "Previously Known (A11 open backlog)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Wire classify_event_verdict and incident_pdf.py to _BLOCK_ACTION_BY_STATUS / summary.ports_isolated vs threat counts and fix PDF 500-event KPI clarity; neutralize ';' in csv_safe_cell; fix UI toast titles, filter subtitles, dialog titles, and MITRE counts; sync README.md and all 5 docs/*.md files plus .env.example to HEAD truth.",
      "acceptance_criteria": "Zero overclaiming 'Blocked'/'Verified' fallback strings remain; PDF KPI matches window totals with explicit DB total annotation; all docs match HEAD schema/auth/YARA/deploy facts.",
      "suggested_verification": "Add classify_event_verdict and PDF label regression tests to test_report_and_contract_integrity.py and re-audit docs against code constants.",
      "estimated_effort": "Medium (4-6 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-SEC-004",
      "title": "WebSocket cookie auth lacks CSRF/cross-port isolation (A10-08) and browser sessions cannot be revoked/logged out (A10-09)",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "WebSocket & Session Management",
      "exact_file_path": "code/usb_analyzer/api/security.py; code/usb_analyzer/api/main.py",
      "relevant_symbol": "authenticate_websocket_connection, issue_session, renew_session, verify_session_cookie_and_csrf",
      "line_range": "security.py:430-533,660-711; api/main.py:741-803,889-908",
      "description": "1) A10-08: When SESSION_COOKIE_NAME is present on WebSocket upgrade, authenticate_websocket_connection verifies the cookie alone with no CSRF token check on upgrade/first frame; since cookies on loopback are host-scoped (Path=/), another local port can inherit the cookie and non-browser clients can spoof loopback Origin. 2) A10-09: No /auth/logout endpoint or server-side session revocation list exists, and renew_session() does not invalidate the superseded session token before its expiry.",
      "expected_behaviour": "WebSocket session auth binds a short-lived single-use WS ticket or first-frame CSRF token alongside Origin/Host validation; operators can log out / revoke active sessions and renewal invalidates superseded tokens.",
      "actual_behaviour": "probe_6 reproduced WS telemetry streaming ({'type':'connected'}) with session cookie alone and no CSRF token; grep confirmed zero logout routes.",
      "root_cause": "Stateless HMAC cookie design lacks a revocation/session-generation table and WS handshake CSRF check (left in HANDOFF_PROMPT \u00a73A.5).",
      "impact": "Multi-tenant or multi-service loopback hosts share WS telemetry cookie exposure; compromised cookies stay valid up to 1-12h unless .api_token on disk is rotated.",
      "reproduction_or_evidence": "probe_6_auth_ws_caps_lat: ws_cookie_without_csrf_type='connected'; security.py inspection confirms no revocation set or logout handler.",
      "relevant_tests": "code/tests/test_api_security.py",
      "regression_test_exists": "No",
      "previous_issue_id": "A10-08, A10-09, ISS-SEC-04",
      "new_or_previously_known": "Previously Known (A10-08 & A10-09 open backlog)",
      "dependencies_or_blockers": "Requires coordinated frontend WS auth handshake + Logout action if implemented.",
      "recommended_correction": "Require first-frame CSRF/ephemeral WS ticket from authenticated REST session before streaming telemetry; add in-memory bounded revoked/active session ID store and POST /api/v1/auth/logout endpoint.",
      "acceptance_criteria": "WS without valid CSRF/WS-ticket closes 4401; POST /auth/logout and renew_session immediately invalidate prior cookie IDs.",
      "suggested_verification": "Add WS CSRF rejection and session revocation/logout tests in test_api_security.py and test_e2e_browser.py.",
      "estimated_effort": "Small-Medium (4 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-DB-003",
      "title": "Backup filenames allow Windows reserved names, colons/ADS, trailing dots (A10-07); list_database_backups WAL & reparse mismatch",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Database Backup Filename Validation & Listing",
      "exact_file_path": "code/usb_analyzer/api/main.py; code/usb_analyzer/core/database.py",
      "relevant_symbol": "_resolve_safe_backup_path, list_database_backups, DatabaseBackupManager.create_backup",
      "line_range": "api/main.py:434-463,1650-1676; database.py:1008,1109-1159",
      "description": "1) A10-07: _resolve_safe_backup_path accepts Windows reserved device names (NUL, CON.db, COM1.db), alternate data streams (good.db:hid), trailing dots (backup..db), and control chars. 2) list_database_backups uses path.is_symlink() rather than _is_reparse_point() and _readonly_uri uses immutable=1, so backups with uncheckpointed -wal sidecars list as integrity='ok' yet fail HTTP 422 on restore; create_backup does not run unexpected_schema_objects().",
      "expected_behaviour": "Backup filenames allow only safe [A-Za-z0-9._-] characters without reserved Windows device stems, leading/trailing dots/spaces, or colons; backup listing reflects exact restore usability and skips NTFS junctions.",
      "actual_behaviour": "probe_5_a10_07_backup_names accepted all 7 hostile names ('NUL'->'NUL.db', 'CON.db', 'COM1.db', 'good.db:hid'->'good.db:hid.db', 'backup.'->'backup..db').",
      "root_cause": "Validation checks only '/', '\\\\', '..', and Path.name equality; A10-07 remained unstarted in HANDOFF_PROMPT \u00a73A.2.",
      "impact": "Malicious/accidental filenames can create hidden NTFS alternate data streams, trigger Win32 reserved device behavior, or produce confusing restore 422 errors after listing 'ok'.",
      "reproduction_or_evidence": "probe_5_a10_07_backup_names verified all 7 invalid names passed _resolve_safe_backup_path without HTTPException.",
      "relevant_tests": "code/tests/test_database.py; code/tests/test_data_integrity_api.py",
      "regression_test_exists": "No",
      "previous_issue_id": "A10-07",
      "new_or_previously_known": "Previously Known (A10-07 explicitly unfixed)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Restrict backup filenames to ^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$ with no '..' and reject Windows reserved stems (CON/PRN/AUX/NUL/COM1-9/LPT1-9); detect uncheckpointed -wal and NTFS junctions in list_database_backups().",
      "acceptance_criteria": "POST /database/backup and /database/restore return HTTP 400 for NUL, CON.db, COM1, good.db:hid, backup., leading/trailing spaces, creating zero files.",
      "suggested_verification": "Add parameterized invalid-backup-name tests in test_data_integrity_api.py.",
      "estimated_effort": "Small (1-2 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-SCAN-003",
      "title": "Windows Defender CLI discovery prefers untrusted PATH via shutil.which (A10-11) & AV errors omit classification impact",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Storage Scanner Opt-In Host AV Probe",
      "exact_file_path": "code/usb_analyzer/storage_scanner/analyzer.py; code/usb_analyzer/storage_scanner/scanner.py",
      "relevant_symbol": "_find_windows_defender_cli, run_host_antivirus_scan, _Scanner._analyze",
      "line_range": "analyzer.py:862-936; scanner.py:841-874",
      "description": "_find_windows_defender_cli calls shutil.which('MpCmdRun.exe') BEFORE checking canonical %ProgramFiles%\\Windows Defender\\MpCmdRun.exe and %ProgramData%\\Microsoft\\Windows Defender\\Platform paths (A10-11). Additionally, Host AV timeouts/errors (only run when opt-in USB_ANALYZER_HOST_AV_SCAN_ENABLED=true) only append scan_notes without marking coverage incomplete or testing enabled-mode integration.",
      "expected_behaviour": "Trusted system directories (%ProgramFiles%, %ProgramData%\\Microsoft\\Windows Defender\\Platform latest) are resolved strictly before (or instead of) PATH lookups; clamscan/MpCmdRun invocations are unit-tested.",
      "actual_behaviour": "shutil.which('MpCmdRun.exe') is evaluated first at analyzer.py:914; if a writable PATH entry contains MpCmdRun.exe, USB Analyzer executes it when opt-in host AV scan is enabled.",
      "root_cause": "Resolution order prioritizes PATH lookup over fixed OS installation paths.",
      "impact": "Local PATH planting vulnerability when optional Host AV scanning is enabled; zero test coverage on actual enabled host_av_scan_enabled=True path.",
      "reproduction_or_evidence": "Source inspection of analyzer.py:913-918; coverage report shows analyzer.py:869-903 is 0% covered.",
      "relevant_tests": "code/tests/test_storage_scanner.py",
      "regression_test_exists": "No",
      "previous_issue_id": "A10-11, ISS-FUT-01",
      "new_or_previously_known": "Previously Known (A10-11 backlog; clamscan '--' fixed)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Remove/demote shutil.which('MpCmdRun.exe') behind canonical %ProgramFiles% / %ProgramData% platform checks (and similarly resolve clamscan from trusted locations if desired), and add mocked unit tests for host_av_scan_enabled=True.",
      "acceptance_criteria": "Defender resolution picks ProgramFiles/ProgramData over PATH-planted MpCmdRun.exe; unit tests cover MpCmdRun, clamscan '--', timeout, and threat exit code.",
      "suggested_verification": "Add host AV binary preference & mocked subprocess tests in test_storage_scanner.py.",
      "estimated_effort": "Small (2 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-SEC-005",
      "title": "Legacy USB_ANALYZER_ALLOW_TESTSERVER=1 backdoor & __module__ test-awareness checks remain active (A10-10)",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "API Host Middleware, Enforcement Status Probe & Mounted Volume Helper",
      "exact_file_path": "code/usb_analyzer/api/security.py; code/usb_analyzer/policy/enforcement.py; code/usb_analyzer/api/main.py",
      "relevant_symbol": "_is_testserver_allowed, _probe_cfgmgr32_status, _resolve_mounted_volumes, _HOST_HEADER_RE",
      "line_range": "security.py:72-74,151-168; enforcement.py:83; api/main.py:429",
      "description": "1) _is_testserver_allowed() still accepts legacy env var USB_ANALYZER_ALLOW_TESTSERVER=1 even when Settings.allow_testserver_origin=False (reproduced HTTP 200 with Host: testserver). 2) _probe_cfgmgr32_status() and _resolve_mounted_volumes() still branch behavior via __module__ inspection. 3) allow_dev_origins widens Host header ports to 5173/4173, and _HOST_HEADER_RE accepts zero-padded ports (08000).",
      "expected_behaviour": "Origin/Host allowances depend exclusively on typed Settings fields (no legacy raw os.environ backdoor), internal helpers avoid __module__ test magic, and dev origin ports do not widen Host validation.",
      "actual_behaviour": "probe_6 verified setting USB_ANALYZER_ALLOW_TESTSERVER=1 bypasses allow_testserver_origin=False; code contains __module__ checks at enforcement.py:83 & api/main.py:429.",
      "root_cause": "Backward-compatibility shim for USB_ANALYZER_ALLOW_TESTSERVER and monkeypatch helpers left after C2.",
      "impact": "Unexpected environment inheritance bypasses Host validation; __module__ magic creates fragile coupling between production logic and mock paths.",
      "reproduction_or_evidence": "probe_6_auth_ws_caps_lat: a10_10_legacy_env_testserver_status=200 when allow_testserver_origin=False.",
      "relevant_tests": "code/tests/test_api.py; code/tests/test_api_security.py; code/tests/test_process_lifecycle.py",
      "regression_test_exists": "No (test_process_lifecycle.py:453 only checks core/ service.py, missing api/security.py)",
      "previous_issue_id": "A10-10",
      "new_or_previously_known": "Previously Known (A10-10 partial fix)",
      "dependencies_or_blockers": "Verify no test depends on legacy USB_ANALYZER_ALLOW_TESTSERVER before removing.",
      "recommended_correction": "Remove os.environ.get('USB_ANALYZER_ALLOW_TESTSERVER') from security.py:160, replace __module__ checks with explicit DI/args, and keep dev ports out of Host allowlist when API listens on api_port.",
      "acceptance_criteria": "Setting USB_ANALYZER_ALLOW_TESTSERVER=1 no longer disables Host validation when allow_testserver_origin=False; zero raw os.environ backdoors remain in security.py.",
      "suggested_verification": "Update test_api_security.py to assert USB_ANALYZER_ALLOW_TESTSERVER=1 alone yields HTTP 421.",
      "estimated_effort": "Small (1-2 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-SEC-006",
      "title": "GET /capabilities writes directories/spool DB on disk, ACL Edge Fallbacks, & Global Notifier Singleton",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Capabilities Probe, Token ACLs & Notification Settings",
      "exact_file_path": "code/usb_analyzer/core/capabilities.py; code/usb_analyzer/core/config.py; code/usb_analyzer/service.py; code/usb_analyzer/core/windows_notifier.py",
      "relevant_symbol": "_probe_quarantine, _probe_event_queue_health, restrict_path_permissions, ensure_api_token, ensure_private_data_dir, send_desktop_notification",
      "line_range": "capabilities.py:959,1095; config.py:277,389-390; service.py:77,146-149; windows_notifier.py:51",
      "description": "1) GET /api/v1/capabilities violates read-only GET invariant by creating quarantine_dir (`mkdir`) and opening event_spool.db read-write (`OfflineEventSpool` DDL) when missing. 2) restrict_path_permissions returns silently if win32security ImportError occurs and icacls.exe is absent; ensure_private_data_dir suppresses PermissionError/OSError on data_dir; os.link loser returns existing token without verifying/tightening target ACLs. 3) windows_notifier reads global get_settings().disable_notifications singleton rather than per-app runtime settings; config.py only runs expanduser() when path.is_absolute() (missing '~/...').",
      "expected_behaviour": "GET /capabilities probes filesystem/spool paths read-only without creating missing directories or databases; ACL helper fails closed if neither win32security nor icacls is available; notifier respects runtime settings.",
      "actual_behaviour": "probe_6 verified caps_get_created_quarantine_dir=True on first GET /capabilities call.",
      "root_cause": "_probe_quarantine reuses directory initialization helper instead of checking parent writability read-only; capabilities.py instantiates OfflineEventSpool to count pending rows.",
      "impact": "Unexpected filesystem mutations during GET health/capability probes and edge-case silent ACL degradation.",
      "reproduction_or_evidence": "probe_6_auth_ws_caps_lat: caps_get_created_quarantine_dir=True; source inspection of capabilities.py:959,1095, config.py:389-390, windows_notifier.py:51.",
      "relevant_tests": "code/tests/test_capabilities_truth.py; code/tests/test_windows_notifier.py; code/tests/test_api_security.py",
      "regression_test_exists": "No",
      "previous_issue_id": "ISS-SEC-02, NEW-13b",
      "new_or_previously_known": "New / Residual refinement",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Make _probe_quarantine and _probe_event_queue_health strictly read-only (`?mode=ro` if spool exists, `os.access` on existing/parent dir otherwise); fail closed if ACL backend missing on Windows; pass disable_notifications into notifier.",
      "acceptance_criteria": "GET /capabilities creates zero files or directories in a clean data_dir; tilde paths expand consistently.",
      "suggested_verification": "Add assertion in test_capabilities_truth.py that collect_system_capabilities leaves missing dirs/spool untouched.",
      "estimated_effort": "Small (2-3 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-PERF-001",
      "title": "A11 /summary & /capabilities slowdown, unpooled SQLite probes, event-loop sync I/O, and static/dist CRLF gitattributes drift",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "PARTIAL",
      "affected_component": "API Performance, Asyncio Event Loop Hygiene, Git Packaging",
      "exact_file_path": "code/usb_analyzer/api/main.py; code/usb_analyzer/core/capabilities.py; code/usb_analyzer/policy/engine.py; code/usb_analyzer/api/security.py; .gitattributes",
      "relevant_symbol": "_sync_policy_mode, _assess_monitor_liveness, _content_security_policy, isolate_file_to_quarantine, authenticate_websocket_connection, create_database_backup, restore_database_backup, lifespan, get_system_summary",
      "line_range": "api/main.py:322-335,565-615,633-658,829-885,890-908,1484-1495,1683-1755; capabilities.py:177-208,1054,1095; .gitattributes",
      "description": "1) /summary & /capabilities execute _sync_policy_mode -> refresh_shared_state opening extra unpooled SQLite connections; /capabilities double-parses service_pids.json, runs 3-4 psutil calls (incl. cmdline()), opens heartbeat DB + spool DB, and runs PRAGMA integrity_check; /summary loads up to 10,000 events + 10,000 quarantine rows into Python; frontend fires 11 parallel requests incl. verifyEventsIntegrity() on every refresh. 2) Sync file/DB calls remain inside async def handlers (_content_security_policy dist_index_path.stat() on every HTTP request, _sync_policy_mode on /quarantine, authenticate_websocket_connection, backup/restore path checks, lifespan purge_older_than). 3) .gitattributes converts static/dist HTML/JS/CSS to CRLF on Windows checkout, causing size/hash mismatch vs fresh Vite build.",
      "expected_behaviour": "/summary & /capabilities avoid redundant SQLite/psutil/10k-row scans; async routes offload blocking I/O and cache static CSP; tracked built dist assets preserve LF binary fidelity.",
      "actual_behaviour": "probe_6 measured /capabilities=44.07ms & /summary=16.41ms even on a 0-event DB; vite build comparison found CRLF vs LF diff on index.html (31B), JS (33B), CSS (1B).",
      "root_cause": "Additive Wave 1-2 features added per-request SQLite/process checks on hot polling paths without caching or SQL aggregation; .gitattributes did not mark dist/** eol=lf.",
      "impact": "Under 1,250+ events and 11-request polls, UI refresh latencies compound into seconds (blocking A11 modal closes); Windows checkouts alter dist asset hashes.",
      "reproduction_or_evidence": "Source inspection + probe_6 timing + offline Vite build LF_NORMALIZED_MATCH=True vs raw SHA-256 diff.",
      "relevant_tests": "code/tests/test_benchmarks.py; code/tests/test_e2e_browser.py",
      "regression_test_exists": "No (no API latency regression or event-loop blocking test)",
      "previous_issue_id": "A11-02, ISS-ARCH-02",
      "new_or_previously_known": "Previously Known (A11-02 + residual ARCH-02 + new dist CRLF finding)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Aggregate summary recent telemetry/device states with SQL queries instead of fetching 10,000 records, debounce verifyEventsIntegrity() and PRAGMA integrity_check, read service_pids.json once in _assess_monitor_liveness, cache _content_security_policy() across requests unless file mtime changes cleanly off loop (or once at startup), offload sync calls in WS/quarantine/backup/lifespan, and add eol=lf rule for code/usb_analyzer/api/static/dist/** in .gitattributes.",
      "acceptance_criteria": "Zero sync DB/disk calls on asyncio event loop in hot routes; /summary with 10k rows responds <50ms; Windows checkout dist matches vite build byte-for-byte.",
      "suggested_verification": "Add asyncio loop-blocking guard & 10k-event /summary benchmark test in test_benchmarks.py; verify git checkout LF stability.",
      "estimated_effort": "Medium (4-6 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-FE-002",
      "title": "Frontend WCAG 3:1 dark/light UI contrast failures, WCAG 2.5.3 Label-in-Name mismatches, mobile inert gap & reduced-motion Chart animation",
      "severity": "P2 - Medium",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_FAIL",
      "affected_component": "Frontend CSS Contrast Tokens & Accessibility / UX Edge Cases",
      "exact_file_path": "code/frontend/src/styles/console.css; code/frontend/src/components/InspectionSection.tsx; code/frontend/src/components/WhitelistPolicyCard.tsx; code/frontend/src/components/ActivityTimelineCard.tsx; code/frontend/src/components/OverviewSection.tsx; code/frontend/src/App.tsx; code/frontend/src/components/dialogs/DeviceInspectionDialog.tsx; code/frontend/src/components/dialogs/SettingsDialog.tsx",
      "relevant_symbol": "console.css checkbox/input/metric-bar tokens, CustomMenu ariaLabel, ActivityTimelineCard, #app-main-wrap, OverviewSection ShieldCheck, ScrollRegion",
      "line_range": "console.css:81-82,777,1038,2323-2351,2771,2853-2880; InspectionSection.tsx:456-470; WhitelistPolicyCard.tsx:51-70,84; App.tsx:519,611-617,1002,1030,1113; ActivityTimelineCard.tsx:65-118; OverviewSection.tsx:424-430,626; DeviceInspectionDialog.tsx:511",
      "description": "1) CSS contrast <3:1 for non-text UI components: dark checkbox fill/focus outline 2.07:1, unchecked border 2.01-2.28:1, form input borders 2.28-2.62:1, search border 1.23-1.27:1, dark metric bars 1.77-2.24:1, empty donut 2.21:1. 2) CustomMenu ariaLabel violates WCAG 2.5.3 Label-in-Name on Verdict and Policy menus. 3) #app-main-wrap lacks inert when mobile sidebar is open; WhitelistPolicyCard table and DeviceInspectionDialog <pre> lack tabIndex=0; ActivityTimelineCard Chart.js omits prefers-reduced-motion; InspectionSection/ActivityTimeline gliders lack ResizeObserver. 4) OverviewSection renders ShieldCheck icon on API Unreachable/Awaiting Data and keeps stale cached cap.sub when offline; App.tsx lacks pagination reset on purge and abort on analytics range change.",
      "expected_behaviour": "UI borders/controls/bars achieve >=3:1 contrast; CustomMenu accessible names start with visible labels; mobile overlay traps focus via inert; Chart.js honors prefers-reduced-motion; offline Overview shows honest icons/clear stale text.",
      "actual_behaviour": "Contrast calculations & component source inspection confirmed all listed defects.",
      "root_cause": "CSS theme polish and a11y fixes in Wave 1 focused on text contrast and 5 modal wrappers, missing secondary component contrast ratios and menus.",
      "impact": "Reduced visibility in Dark Mode / low-vision accessibility barriers, voice-control Label-in-Name failures on CustomMenus, focus escape behind mobile drawer.",
      "reproduction_or_evidence": "Source inspection + WCAG relative luminance contrast calculations on console.css tokens.",
      "relevant_tests": "code/tests/test_e2e_browser.py; code/frontend/src/App.test.tsx",
      "regression_test_exists": "No",
      "previous_issue_id": "ISS-OPT-01, ISS-UI-02, ISS-UI-05, NEW-13c",
      "new_or_previously_known": "Previously Known (remaining sub-items from ISS-OPT-01 & NEW-13c)",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Adjust dark/light border and metric bar color tokens to >=3:1; align CustomMenu aria-labels with visible prefixes; bind inert on #app-main-wrap when mobileOpen; disable Chart.js animation when prefers-reduced-motion matches; fix offline Overview icon & subtext.",
      "acceptance_criteria": "Automated WCAG contrast assertions and Vitest/Playwright checks verify >=3:1 UI component contrast, Label-in-Name match, mobile inert focus containment, and reduced-motion charts.",
      "suggested_verification": "Verify CSS contrast via Playwright computed styles and add Vitest a11y assertions.",
      "estimated_effort": "Small-Medium (4 hours)",
      "blocks_release": false
    },
    {
      "issue_id": "AUD-DOC-002",
      "title": "Audit execution side-effect: read-only audit subagent invoked create_app() without env override, migrating local host DB v3 -> v4",
      "severity": "P4 - Informational",
      "confidence": "Confirmed",
      "verification_status": "VERIFIED_PASS",
      "affected_component": "Local Host State / Audit Process Observation",
      "exact_file_path": "data/usb_analyzer.db; code/.env",
      "relevant_symbol": "ApiRuntime, create_app, EventStore.__init__, migrate_database",
      "line_range": "code/usb_analyzer/api/main.py:560-561; code/.env:2",
      "description": "During initial repository audit exploration at 2026-12-07T17:41:57Z, subagent dd3efbf1 executed create_app() without explicit Settings/env isolation to enumerate FastAPI routes. Because code/.env sets USB_ANALYZER_DATABASE_PATH=data/usb_analyzer.db, create_app() opened the local host database and ran idempotent schema migration v3 -> v4 (creating empty event_chain_anchors table; existing 67 events, 21 audit_log, 2 whitelist, 1 scan rows preserved). Two subsequent guarded pytest runs (task-3889 & task-3895) confirmed zero test suite isolation leaks.",
      "expected_behaviour": "Read-only audit inspections should inspect FastAPI routes statically or pass Settings pointing to a scratch directory, leaving host data/usb_analyzer.db untouched.",
      "actual_behaviour": "Host data/usb_analyzer.db mtime updated to 2026-12-07T17:41:57.636Z and user_version migrated 3 -> 4; git tracked working tree remains clean and all row counts/data preserved.",
      "root_cause": "Running api_main.create_app() in a direct ad-hoc Python command picks up code/.env unless overridden.",
      "impact": "Low/Informational on local workspace only (schema upgrade is backward-compatible v3->v4 and confirmed zero data loss; incidentally demonstrated live v3->v4 migration integrity on real host telemetry).",
      "reproduction_or_evidence": "Step 1 read-only check showed user_version=3 (2026-12-05); transcript check proved dd3efbf1 ran create_app() at 17:41:38Z matching mtime 17:41:57.636Z; guarded pytest runs task-3889 & task-3895 confirmed zero test suite DB leaks.",
      "relevant_tests": "code/tests/conftest.py",
      "regression_test_exists": "Yes (conftest.py & test_e2e_browser.py protect pytest runs cleanly)",
      "previous_issue_id": "N/A",
      "new_or_previously_known": "New Audit Observation",
      "dependencies_or_blockers": "None",
      "recommended_correction": "Include a safety backup note if the operator needs a v3 copy (no code bug; create_app() worked as designed when invoked against code/.env).",
      "acceptance_criteria": "Documented transparently in 02_REPOSITORY_STATE_AND_METHOD.md and 19_AGENT_HANDOFFS_AND_TOOL_LOG.md.",
      "suggested_verification": "Verified zero test suite DB writes via sqlite3.connect hook in task-3889 and task-3895.",
      "estimated_effort": "None (documentation note)",
      "blocks_release": false
    }
  ],
  "historical_iss_reconciliation": [
    {
      "issue_id": "ISS-CRIT-01",
      "original_severity": "Critical",
      "affected_component": "policy/engine.py, device_monitor/monitor.py, core/config.py, api/main.py",
      "summary": "Fresh enforce startup self-lockout / HID protection",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-003",
        "AUD-HID-001"
      ],
      "evidence_notes": "Default balanced + startup console baseline enrollment resolved startup lockout; balanced includes HID category; however POST /devices/block still lacks confirm_console_hid (A10-04) and tracker cache/spoof gaps remain."
    },
    {
      "issue_id": "ISS-CRIT-02",
      "original_severity": "Critical",
      "affected_component": "device_monitor/fingerprint.py, device_monitor/monitor.py",
      "summary": "detect_spoofed_identity() blocks legitimate twin units",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "expected_serials set across shared (VID, PID) entries verified passing in test_fingerprint.py and test_device_monitor.py."
    },
    {
      "issue_id": "ISS-CRIT-03",
      "original_severity": "Critical",
      "affected_component": "hid_detector/detector.py, core/win32_ctypes.py",
      "summary": "WindowsRawInputBackend missing x64 ctypes signatures & execution tests",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-HID-001"
      ],
      "evidence_notes": "x64 ctypes signatures added and loop starts/stops cleanly, but wndproc/WM_INPUT path (57% module coverage) remains unexercised unless USB_ANALYZER_LIVE_HID_TESTS=1; tracker disconnect leak remains."
    },
    {
      "issue_id": "ISS-CRIT-04",
      "original_severity": "Critical",
      "affected_component": "hid_detector/detector.py",
      "summary": "LinuxEvdevBackend misses hot-plugged USB keyboards",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-LINUX-001"
      ],
      "evidence_notes": "Uses 0.5s polling (not pyudev/wake pipe), ignores hotplug permission_denied, permanently exits _read_loop on select() dead FD bug (L790-794), and has 0 Linux kernel execution."
    },
    {
      "issue_id": "ISS-SEC-01",
      "original_severity": "Critical (Scope)",
      "affected_component": "windows.py, linux.py, capabilities.py, docs/",
      "summary": "Post-PnP race window & Linux pre-driver phrasing",
      "remediation_traceability_claim": "Delivered + Documented Scope Boundary",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "SetupAPI speeds Windows discovery; capabilities.py Linux string fixed, but docs/CAPABILITY_MATRIX.md:31 still overclaims 'Linux Pre-Driver Port Authorization'; kernel pre-driver remains out of user-space scope."
    },
    {
      "issue_id": "ISS-SEC-02",
      "original_severity": "High",
      "affected_component": "core/config.py, service.py, api/security.py, database.py, quarantine.py",
      "summary": "Permissive Windows DACLs & token TOCTOU",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-006"
      ],
      "evidence_notes": "O_EXCL fd write+DACL and in-memory token cache implemented (C3), but config.py:389-390 falls through silently if win32security & icacls both fail, os.link loser lacks ACL check, and data_dir PermissionError suppressed."
    },
    {
      "issue_id": "ISS-SEC-03",
      "original_severity": "High",
      "affected_component": "device_monitor/fingerprint.py, hid_detector/detector.py",
      "summary": "Omitted serial spoof bypass & hDevice==0 attribution",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-HID-001"
      ],
      "evidence_notes": "hDevice==0 software isolation works, but detect_spoofed_identity returns False for 'port:'/'bus:'/'synthesized:'/'a&b&c' serials and Session-0 string cites nonexistent 'desktop HID helper'."
    },
    {
      "issue_id": "ISS-SEC-04",
      "original_severity": "Medium",
      "affected_component": "api/main.py, api/security.py",
      "summary": "Unauth API / GET session bootstrap / Host / Origin / rate-limit / WS",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-004",
        "AUD-SEC-005"
      ],
      "evidence_notes": "GET /auth/session read-only, POST launch-ticket+session, Host 421, SameSite=Strict, and failure-only rate limit implemented; WS cookie CSRF (A10-08), logout/revocation (A10-09), and legacy USB_ANALYZER_ALLOW_TESTSERVER=1 (A10-10) remain."
    },
    {
      "issue_id": "ISS-FUNC-01",
      "original_severity": "High",
      "affected_component": "storage_scanner/quarantine.py, api/main.py, QuarantineConfirmDialog.tsx",
      "summary": "QuarantineVault competing DDL & broken restore / post-block workflow",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DB-001",
        "AUD-SEC-002",
        "AUD-SEC-001"
      ],
      "evidence_notes": "Unified DDL & NEW-02 commit-before-unlink fixed; however A10-12 reconcile arbitrary unlink, A10-01 forward-slash UNC bypass, and A10-02 Monitor C5 recorded-scan 403 break remain."
    },
    {
      "issue_id": "ISS-FUNC-02",
      "original_severity": "High",
      "affected_component": "device_monitor/windows.py, monitor.py, policy/engine.py, enforcement.py",
      "summary": "UASP SCSI\\DISK unscanned & USB/USBSTOR split identity",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001"
      ],
      "evidence_notes": "SetupAPI CM_Get_Parent resolves USB parent and /devices/block|allow canonicalizes SCSI\\DISK; however StorageScanService._scan block_threat, /storage/scan -> /quarantine C5, whitelist reconcile, and NTFS folder mounts remain broken."
    },
    {
      "issue_id": "ISS-FUNC-03",
      "original_severity": "High",
      "affected_component": "policy/enforcement.py, api/main.py",
      "summary": "Unconditional pnputil /enable-device Code 50 failure",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "_probe_cfgmgr32_status skips enable when already started and detects disconnected/missing cleanly (Windows mocked & prior host logs; hardware pnputil test requires admin)."
    },
    {
      "issue_id": "ISS-FUNC-04",
      "original_severity": "High",
      "affected_component": "frontend App.tsx & dialogs",
      "summary": "Swallowed dialog errors, phantom device_class, serial prefill, stale Isolate",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-001",
        "AUD-DOC-001"
      ],
      "evidence_notes": "12s WhitelistDialog reset & Device/Clear/Settings/Backup modal error surfacing fixed; however phantom device_class still present, FileForensicDialog footer Close leaks isolateError, and InspectionSection matches '(unreadable)' sha256."
    },
    {
      "issue_id": "ISS-FUNC-05",
      "original_severity": "Medium",
      "affected_component": "core/database.py, migrations.py, api/main.py, SettingsDialog.tsx",
      "summary": "Retention purge, backup/restore UI, global app, schema downgrade protection",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DB-002",
        "AUD-DB-003",
        "AUD-PERF-001"
      ],
      "evidence_notes": "Staged backup restore + safety backup + v>4 check implemented and Settings confirms destructive actions; however A10-03 chain verification on restore, A10-07 backup filenames, and purge PDF/anchor issues remain."
    },
    {
      "issue_id": "ISS-DET-01",
      "original_severity": "High",
      "affected_component": "storage_scanner/{signatures,analyzer,scanner,service}.py",
      "summary": "Encrypted/corrupt archives clean, ISO sector 16, >5 MiB, OOXML, ADS",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SCAN-001",
        "AUD-SCAN-002"
      ],
      "evidence_notes": "Streaming 1 MiB sliding window, MS-OVBA decompression, ZIP bomb/ZipSlip, and 40 KiB ISO header fixed; however A10-06 TAR 1 TiB skip DoS, trailing corrupt TAR clean verdict, and SVI EXCLUDED->SAFE bypass remain."
    },
    {
      "issue_id": "ISS-DET-02",
      "original_severity": "High",
      "affected_component": "rules/usb_malware.yar, analyzer.py, hid_detector/tracker.py",
      "summary": "Bare PE API false positives & short BadUSB burst evasion",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "HEURISTIC_SCORE_CAP=79 + PE checks + WinVerifyTrust prevent bare PE from confirmed_malicious; KeystrokeDynamicsTracker gates medium/high alerts on cadence/is_robotic and rate."
    },
    {
      "issue_id": "ISS-ARCH-01",
      "original_severity": "Medium",
      "affected_component": "monitor.py, capabilities.py, policy/{engine,store}.py, service.py",
      "summary": "API <-> Monitor split-brain policy mode, heartbeat & Session-0 visibility",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-001",
        "AUD-SCAN-002",
        "AUD-WIN-001"
      ],
      "evidence_notes": "SQLite policy_settings syncs mode, blocked_device_ids, console_hid, and monitor_heartbeat (though 1s cache TTL & StorageScanService manifests / BadUsbDetector trackers / Monitor->DB scan persistence remain split-brain)."
    },
    {
      "issue_id": "ISS-ARCH-02",
      "original_severity": "High",
      "affected_component": "api/main.py, api/security.py",
      "summary": "async def routes blocked by sync SQLite/WMI/scan/PDF calls",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-PERF-001"
      ],
      "evidence_notes": "Most mutation routes use asyncio.to_thread + scan_mutex, but lifespan, WS auth, _content_security_policy().stat(), _sync_policy_mode in /quarantine, and backup/restore prechecks still run sync I/O on event loop."
    },
    {
      "issue_id": "ISS-ARCH-03",
      "original_severity": "Low-Med",
      "affected_component": "api/main.py",
      "summary": "Module import side-effect & global app coupling",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "PEP 562 lazy __getattr__ / create_app factory eliminates import-time side effects (verified in test_api_security.py:652)."
    },
    {
      "issue_id": "ISS-PERF-01",
      "original_severity": "High",
      "affected_component": "device_monitor/windows.py, storage_scanner/service.py",
      "summary": "WMI polling slowness & sync snapshot blocking monitor",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "SetupAPI + cfgmgr32 enumeration and async check_and_reschedule_async implemented (unit tested; live WMI/SetupAPI fallback edge at windows.py:501 noted under AUD-WIN-001)."
    },
    {
      "issue_id": "ISS-PERF-02",
      "original_severity": "Low",
      "affected_component": "api/main.py, core/capabilities.py",
      "summary": "/api/v1/capabilities YARA-X recompile per call",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-PERF-001"
      ],
      "evidence_notes": "SignatureEngine and 15s AV probe cached on ApiRuntime, but new process/heartbeat/DB checks keep /capabilities at 44.07ms empty DB and slower under load (A11)."
    },
    {
      "issue_id": "ISS-PERF-03",
      "original_severity": "Low",
      "affected_component": "core/database.py, core/migrations.py, OverviewSection.tsx",
      "summary": "Single-event commits, index bypass, 10k summary cap",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-PERF-001"
      ],
      "evidence_notes": "add_many + composite indexes + get_summary_counts implemented; /summary still loads 10,000 events & 10,000 quarantine rows for Python aggregation."
    },
    {
      "issue_id": "ISS-REL-01",
      "original_severity": "Medium",
      "affected_component": "service.py, process_lifecycle.py, capabilities.py",
      "summary": "PID reuse termination risk & duplicate monitor spawn",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001"
      ],
      "evidence_notes": "Service lock + cmdline+create_time verification prevent duplicate monitor spawn and PID reuse; however _terminate_pid_tree still uses Windows TerminateProcess skipping graceful flush."
    },
    {
      "issue_id": "ISS-REL-02",
      "original_severity": "Medium",
      "affected_component": "service.py, storage_scanner/scanner.py",
      "summary": "Dual writer monitor.log race & mid-scan unplug WARNING errors",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Boot logs separated and mid-scan unplug sets cancelled=True / partially_scanned cleanly."
    },
    {
      "issue_id": "ISS-REL-03",
      "original_severity": "Medium",
      "affected_component": "core/database.py, storage_scanner/quarantine.py",
      "summary": "Backup WAL sidecar & restore_file DB/unlink data-loss race",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DB-001",
        "AUD-DB-003"
      ],
      "evidence_notes": "create_backup deletes WAL sidecars and restore_file commits RESTORED before unlinking .quar (fixing NEW-02); however delete_record unlinks before commit without lock and _reconcile_restoring lacks validation (A10-12)."
    },
    {
      "issue_id": "ISS-REL-04",
      "original_severity": "High",
      "affected_component": "policy/enforcement.py",
      "summary": "Localized Windows pnputil parsing false success",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001"
      ],
      "evidence_notes": "cfgmgr32 bitmask probe + exit codes 5/3010/1641 + EN/DE/FR/ES access-denied tokens fixed primary path; fallback _verify_device_state regex/tokens remain English-only."
    },
    {
      "issue_id": "ISS-XPLAT-01",
      "original_severity": "High",
      "affected_component": "deploy/linux/*, linux.py, hid_detector/detector.py",
      "summary": "No live Linux kernel/hardware execution",
      "remediation_traceability_claim": "Implemented / Statically Verified (Host Limitation)",
      "independent_status": "NOT_TESTED_ENVIRONMENT",
      "linked_aud_ids": [
        "AUD-LINUX-001"
      ],
      "evidence_notes": "Zero real Linux kernel, udev, evdev, udisks2, or systemd execution performed; CI ubuntu-latest omits --extra linux."
    },
    {
      "issue_id": "ISS-XPLAT-02",
      "original_severity": "High",
      "affected_component": "deploy/linux/{*.service.in, install.sh}",
      "summary": "systemd Environment= override & custom path failure",
      "remediation_traceability_claim": "Implemented / Statically Verified (Host Limitation)",
      "independent_status": "NOT_TESTED_ENVIRONMENT",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": ".service.in templates render paths cleanly and preserve EnvironmentFile precedence; install.sh rollback and schema < 3 check defects remain; never executed on Linux systemd."
    },
    {
      "issue_id": "ISS-XPLAT-03",
      "original_severity": "High",
      "affected_component": "deploy/linux/*.service.in, docs/DEPLOYMENT.md",
      "summary": "ProtectSystem=strict EROFS & udisks2 0700 mount constraint",
      "remediation_traceability_claim": "Implemented / Statically Verified (Host Limitation)",
      "independent_status": "NOT_TESTED_ENVIRONMENT",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": "ReadWritePaths=/sys removed in templates; udisks2 0700 mount/scan/quarantine ACL constraint documented as unverified on desktop Linux."
    },
    {
      "issue_id": "ISS-XPLAT-04",
      "original_severity": "Med-High",
      "affected_component": "device_monitor/linux.py, capabilities.py",
      "summary": "Linux polling without pyudev.Monitor / LUKS & udev check",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "NOT_TESTED_ENVIRONMENT",
      "linked_aud_ids": [
        "AUD-LINUX-001"
      ],
      "evidence_notes": "pyudev.Monitor wait_for_change, sys_path fix, dm-10 exact match, and probe_linux_discovery_capability implemented in code, tested with mocks only (no real Linux run; wait_for_change returns immediately if no monitor & no stop_event)."
    },
    {
      "issue_id": "ISS-DEP-01",
      "original_severity": "High",
      "affected_component": "deploy/windows/*, deploy/linux/*, start/stop .bat",
      "summary": "Standalone installer, upgrade, uninstall & offline wheelhouse",
      "remediation_traceability_claim": "Implemented / Statically Verified (Host Limitation)",
      "independent_status": "NOT_TESTED_ENVIRONMENT",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": "PowerShell/bash scripts, bootstrap fingerprint+rollback, and Inno script authored and AST/syntax checked, but schema < 3 checks & rollback gaps remain and real install/upgrade/uninstall never ran."
    },
    {
      "issue_id": "ISS-DEP-02",
      "original_severity": "Medium",
      "affected_component": "deploy/windows/{upgrade_backup,install_service}.ps1, *.bat, docs/",
      "summary": "upgrade_backup args, stop_usb_analyzer.bat Task Scheduler & IPv6/layout",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": "start/stop .bat now source usb_analyzer_layout.cmd and stop Scheduled Tasks; however start .bat omits --since, install_service.ps1 produces unbracketed ::1 URL, and schema < 3 check persists."
    },
    {
      "issue_id": "ISS-DEP-03",
      "original_severity": "Medium",
      "affected_component": ".github/workflows/ci.yml",
      "summary": "ci.yml triggers, bash -n, PS AST & wheel assertions",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DEPLOY-001",
        "AUD-TEST-001"
      ],
      "evidence_notes": "Added bash -n, PS AST, LF check, wheel check; however ci.yml omits Python 3.11/3.12, '--extra linux', wheel install smoke test, and currently fails E2E at HEAD."
    },
    {
      "issue_id": "ISS-UI-01",
      "original_severity": "High",
      "affected_component": "code/frontend/src/styles/console.css",
      "summary": "WCAG AA light & dark contrast failures",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-002"
      ],
      "evidence_notes": "Primary text/button AA ratios fixed, but Settings checkboxes (2.07:1), input borders (1.23-2.62:1), dark metric bars (1.77-2.24:1), and empty donut (2.21:1) still fail 3:1."
    },
    {
      "issue_id": "ISS-UI-02",
      "original_severity": "High",
      "affected_component": "CommandSidebar.tsx, App.tsx",
      "summary": "Collapsed sidebar focus trap",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-002"
      ],
      "evidence_notes": "inert on collapsed <aside> & mobile opener focus return implemented; #app-main-wrap still lacks inert while mobile drawer is open."
    },
    {
      "issue_id": "ISS-UI-03",
      "original_severity": "High",
      "affected_component": "ModalDialog.tsx & 5 dialog wrappers",
      "summary": "Premature <dialog> unmount & duplicate onClose()",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "useRetainedValue keeps <dialog> mounted across close animation so dialog.close() restores focus cleanly (all 5 wrappers verified)."
    },
    {
      "issue_id": "ISS-UI-04",
      "original_severity": "High",
      "affected_component": "DeviceInspectionDialog.tsx, FileForensicDialog.tsx, SettingsDialog.tsx, ScrollRegion.tsx",
      "summary": "390px mobile horizontal clipping inside dialog tables",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-002"
      ],
      "evidence_notes": "ScrollRegion wraps main tables/dialogs with tabIndex=0; Settings backup row wraps; WhitelistPolicyCard & DeviceInspectionDialog <pre> still lack tabIndex=0."
    },
    {
      "issue_id": "ISS-UI-05",
      "original_severity": "Low-Med",
      "affected_component": "App.tsx, client.ts, CustomMenu.tsx, useTelemetryWebSocket.ts, InspectionSection.tsx",
      "summary": "Search debounce/abort, menus, WS 1008 vs 4401, ToastStack",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-001",
        "AUD-FE-002"
      ],
      "evidence_notes": "Search debounce/seq guard, 4401 renew, 1008 forbidden stop, and ToastStack popover fixed; CustomMenu Label-in-Name (WCAG 2.5.3) & handleRangeChange un-aborted fetch remain."
    },
    {
      "issue_id": "ISS-DOC-01",
      "original_severity": "Medium",
      "affected_component": "README.md, docs/*.md, productization/",
      "summary": "Stale docs vs auth/DB/scanner/systemd implementation",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "README/docs lag behind HEAD: cite SameSite=Lax, SQLite v3/8 tables, 21 YARA rules, cross-drive restore, WS 1008 refresh, Pre-Driver Linux, deleted .service units, and omit bare-URL ticket note in README."
    },
    {
      "issue_id": "ISS-DOC-02",
      "original_severity": "Low-Med",
      "affected_component": "code/.env.example, core/config.py, README.md",
      "summary": "code/.env.example relative path hazard & venv path clarity",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": ".env.example path hazard resolved via commented paths and tested; README still mixes code\\.venv and .\\venv, and 21 new Settings keys are undocumented in .env.example."
    },
    {
      "issue_id": "ISS-MNT-01",
      "original_severity": "Low",
      "affected_component": "reports/common.py, api/main.py, policy/models.py",
      "summary": "Duplicated verdict & VALID_POLICY_MODES helpers",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "Shared helpers extracted, but classify_event_verdict still hard-codes 'Isolated & Blocked' / 'Contained / Review' instead of using _BLOCK_ACTION_BY_STATUS."
    },
    {
      "issue_id": "ISS-MNT-02",
      "original_severity": "Low",
      "affected_component": "pyproject.toml, package.json, __init__.py, config.py",
      "summary": "__version__ 0.1.0 drift & bare except catches",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "__version__ == 0.2.0 unified across package metadata and runtime; bare except Exception narrowed cleanly."
    },
    {
      "issue_id": "ISS-MNT-03",
      "original_severity": "Medium",
      "affected_component": "code/tests/*.py",
      "summary": "Low OS/hardware test coverage & weak test assertions",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-TEST-001"
      ],
      "evidence_notes": "Backend coverage reaches 81% (627 passed, 7 skipped) across non-E2E suite, but E2E fails, local Vitest unavailable, 5 HANDOFF vacuous tests + 32 bare pytest.raises remain, and detector.py stays 57%."
    },
    {
      "issue_id": "ISS-OPT-01",
      "original_severity": "Low (Enh)",
      "affected_component": "index.html, console.css, SettingsDialog.tsx, ActivityTimelineCard.tsx",
      "summary": "Dark Mode tokens, theme toggle & reduced-motion",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-002"
      ],
      "evidence_notes": "Dark Mode theme system & FOUC script complete; remaining contrast <3:1 on checkboxes/bars/borders and missing Chart.js prefers-reduced-motion in ActivityTimelineCard."
    },
    {
      "issue_id": "ISS-OPT-02",
      "original_severity": "Low (Enh)",
      "affected_component": "App.tsx, SettingsDialog.tsx, BackupResultDialog.tsx, ToastStack.tsx",
      "summary": "Sound persistence, backup/restore UI, >10k banner, toast progress",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "ConfirmActionDialog wraps Purge/Restore, BackupResultDialog checks integrity, sound persists, >10k banner & backup truncation caption implemented."
    },
    {
      "issue_id": "ISS-OPT-03",
      "original_severity": "Low (Enh)",
      "affected_component": "code/pyproject.toml",
      "summary": "SPDX project.license='MIT' & setuptools>=77.0.3",
      "remediation_traceability_claim": "Fixed & Verified",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "pyproject.toml updated cleanly; uv lock --check resolved 77 packages exit 0."
    },
    {
      "issue_id": "ISS-FUT-01",
      "original_severity": "Info (Opt)",
      "affected_component": "storage_scanner/{analyzer,scanner}.py, capabilities.py",
      "summary": "Opt-in Host AV integration hardening & tests",
      "remediation_traceability_claim": "Delivered + Documented Scope Boundary",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SCAN-003"
      ],
      "evidence_notes": "clamscan '--' & honest capabilities implemented, but shutil.which('MpCmdRun.exe') precedence bug (A10-11) & 0% enabled-mode tests remain."
    },
    {
      "issue_id": "ISS-FUT-02",
      "original_severity": "Info (Fut)",
      "affected_component": "hid_detector/detector.py, install_service.ps1, docs/",
      "summary": "Session-0 desktop HID proxy / WDM filter",
      "remediation_traceability_claim": "Delivered + Documented Scope Boundary",
      "independent_status": "ACCEPTED_LIMITATION",
      "linked_aud_ids": [
        "AUD-HID-001"
      ],
      "evidence_notes": "Session-0 DEGRADED telemetry works and interactive task mode is default; detector.py:540 text still refers to nonexistent desktop helper."
    },
    {
      "issue_id": "ISS-FUT-03",
      "original_severity": "Info (Fut)",
      "affected_component": "deploy/linux/99-usb-analyzer.rules, docs/",
      "summary": "Linux pre-driver authorized_default=0 / usbguard engine",
      "remediation_traceability_claim": "Delivered + Documented Scope Boundary",
      "independent_status": "ACCEPTED_LIMITATION",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "Intentionally post-enumeration de-authorization; CAPABILITY_MATRIX.md:31 still mislabels it Pre-Driver."
    },
    {
      "issue_id": "ISS-FUT-04",
      "original_severity": "Info (Fut)",
      "affected_component": "storage_scanner/{signatures,analyzer}.py",
      "summary": "MS-OVBA macro parsing & Authenticode verification",
      "remediation_traceability_claim": "Delivered + Documented Scope Boundary",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Pure-Python MS-CFB/OVBA decompression & Windows WinVerifyTrust Authenticode evidence implemented cleanly."
    }
  ],
  "historical_new_reconciliation": [
    {
      "issue_id": "NEW-01",
      "severity": "P0 - Critical",
      "affected_component": "api/main.py, api/security.py",
      "summary": "Unauthenticated GET /api/v1/auth/session cookie minting",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "GET /auth/session is strictly read-only probe; launch requires POST /auth/launch-ticket -> POST /auth/session with one-time hashed ticket in #launch=."
    },
    {
      "issue_id": "NEW-02",
      "severity": "P0 - Critical",
      "affected_component": "storage_scanner/quarantine.py",
      "summary": "QuarantineVault.restore_file unlinks .quar before commit",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Commits RESTORING -> RESTORED before unlinking .quar and rolls back target without deleting .quar."
    },
    {
      "issue_id": "NEW-03",
      "severity": "P0 - Critical",
      "affected_component": "monitor.py, engine.py, models.py, tracker.py",
      "summary": "Self-lockout vectors, missing HID category, tracker cadence, whitelist unblock",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-003",
        "AUD-WIN-001",
        "AUD-HID-001"
      ],
      "evidence_notes": "Startup baseline order, BALANCED HID category, & cadence gating fixed; however A10-04 confirm_console_hid, reconcile_whitelist_entry bugs, & Windows HID tracker leak remain."
    },
    {
      "issue_id": "NEW-04",
      "severity": "P0 (Linux)",
      "affected_component": "device_monitor/linux.py",
      "summary": "_list_devices_pyudev passes sys_path.parent dropping all interfaces",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-LINUX-001"
      ],
      "evidence_notes": "Fixed in source (passes sys_path directly & falls back to parent for flat bus fixtures); NOT verified on a real Linux kernel."
    },
    {
      "issue_id": "NEW-05",
      "severity": "P0 - Critical",
      "affected_component": "core/database.py, api/main.py",
      "summary": "restore_backup overwrites live DB before schema check / 500 leaks",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DB-002",
        "AUD-DB-001",
        "AUD-DB-003"
      ],
      "evidence_notes": "Staged verification + safety backup + atomic os.replace + 422 mapping fixed; however A10-03 chain verification, A10-07 filename validation, and A10-12 reconcile validation remain open."
    },
    {
      "issue_id": "NEW-06",
      "severity": "P1 - High",
      "affected_component": "WhitelistDialog.tsx",
      "summary": "WhitelistDialog resets inputs every 12s & opacity:0 tab glider",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-001"
      ],
      "evidence_notes": "12s reset, .seg-glider ResizeObserver, and async loadConnected race fixed; dead device_class input/submit remains."
    },
    {
      "issue_id": "NEW-07",
      "severity": "P1 - High",
      "affected_component": "quarantine.py, api/main.py, windows.py, scanner/service.py",
      "summary": "Post-block quarantine 403 & UASP SCSI\\DISK ID rejection",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-001",
        "AUD-WIN-001",
        "AUD-FE-001"
      ],
      "evidence_notes": "C5 recorded-scan quarantine & /devices/block|allow canonicalization added, but A10-02 broke Monitor -> DB recorded scans (403 on quarantine), StorageScanService block_threat passes raw SCSI\\DISK, and VolumePresence is unused."
    },
    {
      "issue_id": "NEW-08",
      "severity": "P1 - High",
      "affected_component": "deploy/**, *.bat",
      "summary": "Overall packaging, installer & launcher breakage (umbrella for 08a/08b/08c)",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": "Refactored across Windows & Linux scripts, but stale <3 schema checks, incomplete rollbacks, unbracketed ::1, & zero VM verification remain."
    },
    {
      "issue_id": "NEW-08a",
      "severity": "P1 - High",
      "affected_component": "deploy/windows/*, *.bat",
      "summary": "Windows Inno shortcuts vs LocalAppData & task/upgrade/uninstall gaps",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": "Layout file aligns %LOCALAPPDATA%, bootstrap fingerprints venvs, uninstall safely defaults IDNO; schema <3 check, incomplete rollback, --since omission & ::1 URL remain; ISCC/installer untested."
    },
    {
      "issue_id": "NEW-08b",
      "severity": "P1 - High",
      "affected_component": "stop_usb_analyzer.bat",
      "summary": "stop_usb_analyzer.bat ignores LocalAppData and Scheduled Tasks",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Sources usb_analyzer_layout.cmd and executes schtasks /End before service stop (requires elevation if tasks run elevated)."
    },
    {
      "issue_id": "NEW-08c",
      "severity": "P1 - High",
      "affected_component": "deploy/linux/*.service.in, install.sh, 99-usb-analyzer.rules",
      "summary": "Linux static systemd units, ProtectSystem=/sys, install upgrades",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DEPLOY-001"
      ],
      "evidence_notes": ".service.in templates render custom paths and remove /sys WritePaths; install.sh mutates env/conf before rollback & checks schema <3; never run on Linux."
    },
    {
      "issue_id": "NEW-09",
      "severity": "P1 - High",
      "affected_component": "code/.env.example, core/config.py, README.md",
      "summary": ".env.example relative paths split data/data/... & README .venv drift",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": ".env.example path hazard fixed (tested by test_deploy_static.py) & disable_notifications added to Settings; README still mixes .venv paths & .env.example omits 21 Settings fields."
    },
    {
      "issue_id": "NEW-10",
      "severity": "P1 - High",
      "affected_component": "api/security.py, App.tsx",
      "summary": "DNS rebinding, dev ports in prod & ?toast_action= GET mutation",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-004",
        "AUD-SEC-005"
      ],
      "evidence_notes": "Host 421 middleware, allow_dev_origins=False default, and safe ?toast_action= dialog-only flow fixed; legacy USB_ANALYZER_ALLOW_TESTSERVER=1, WS CSRF, and logout remain."
    },
    {
      "issue_id": "NEW-10b",
      "severity": "P1 - High",
      "affected_component": "api/main.py, api/security.py",
      "summary": "Open CORS / dev-port exposure & session token hygiene",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "CORS/Origin strictly validated per C2 & allow_dev_origins defaults False."
    },
    {
      "issue_id": "NEW-11",
      "severity": "P1 - High",
      "affected_component": "device_monitor/linux.py, scanner.py, quarantine.py",
      "summary": "Linux dm-10 match, NTFS folder mount reparse rejection, 404 target_dir",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001"
      ],
      "evidence_notes": "dm-10 exact match fixed in linux.py and missing target_dir returns clean 404/target_dir_missing; Windows NTFS folder mounts still fail _is_reparse_point & SYSTEMDRIVE."
    },
    {
      "issue_id": "NEW-12",
      "severity": "P1 - High",
      "affected_component": "storage_scanner/*, usb_malware.yar, FileForensicDialog.tsx",
      "summary": ">5 MiB blind spot, .docm macros, bare PE FP, wrong YARA UI keys",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SCAN-001",
        "AUD-SCAN-002",
        "AUD-SCAN-003"
      ],
      "evidence_notes": "1 MiB sliding window, MS-OVBA, HEURISTIC_SCORE_CAP=79, Authenticode & FileForensicDialog bindings fixed; A10-06 TAR DoS, trailing corrupt TAR clean, SVI EXCLUDED->SAFE, and A10-11 AV PATH remain."
    },
    {
      "issue_id": "NEW-13",
      "severity": "P2 - Medium",
      "affected_component": "service.py, api/, database.py, policy/store.py, frontend/",
      "summary": "Umbrella for NEW-13a/13b/13c multi-process, async & UI gaps",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001",
        "AUD-PERF-001",
        "AUD-FE-001",
        "AUD-FE-002",
        "AUD-DOC-001"
      ],
      "evidence_notes": "Most sub-items fixed; TerminateProcess, async loop I/O, contrast, and report/PDF/UI wording remain open."
    },
    {
      "issue_id": "NEW-13a",
      "severity": "P1 - Medium",
      "affected_component": "service.py, capabilities.py, policy/store.py, api/main.py",
      "summary": "Duplicate monitor, TerminateProcess, state split-brain, session_allows case",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-WIN-001",
        "AUD-SEC-001"
      ],
      "evidence_notes": "Duplicate monitor lock, cmdline+create_time, policy_settings shared sync, & LOWER() session_allows fixed; TerminateProcess & Monitor->DB scan persistence remain."
    },
    {
      "issue_id": "NEW-13b",
      "severity": "P1-P2",
      "affected_component": "api/security.py, api/main.py, fingerprint.py, enforcement.py",
      "summary": "Token ACL churn, async loop blockers, spoof/pnputil gaps",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-PERF-001",
        "AUD-HID-001",
        "AUD-WIN-001"
      ],
      "evidence_notes": "Token mtime/size cache, O_EXCL write, & lazy app factory fixed; async loop I/O, spoof prefix bypass, English fallback pnputil, & Windows HID tracker leak remain."
    },
    {
      "issue_id": "NEW-13c",
      "severity": "P2 - Medium",
      "affected_component": "frontend/, reports/, api/main.py",
      "summary": "ToastStack top-layer, Modal unmount, WS, UI honesty, PDF/CSV",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-FE-001",
        "AUD-FE-002",
        "AUD-DOC-001"
      ],
      "evidence_notes": "ToastStack popover, 5 Modal wrappers, WS 4401/1008, Settings ConfirmActionDialog, & CSV whitespace fixed; refreshAll modal wait, phantom device_class, contrast, PDF/report overclaims & KPI mismatch remain."
    }
  ],
  "a10_reconciliation": [
    {
      "issue_id": "A10-01",
      "severity": "P1 - High",
      "affected_component": "quarantine.py, QuarantineConfirmDialog.tsx",
      "summary": "Restore target_dir bypass via \\\\?\\, \\\\.\\, UNC, admin shares, Startup",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-002"
      ],
      "evidence_notes": "Backslash \\\\..., 8.3 names, Startup, and dangling junctions rejected; forward-slash UNC/admin shares (//127.0.0.1/c$/Windows) STILL bypass _is_non_local_windows_path & _is_protected, and frontend regex still admits \\\\server\\share."
    },
    {
      "issue_id": "A10-02",
      "severity": "P0/P1",
      "affected_component": "api/main.py, storage_scanner/service.py, windows.py, linux.py",
      "summary": "Forged scan.completed via POST /events authorizing quarantine",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-001",
        "AUD-TEST-001"
      ],
      "evidence_notes": "Public POST /events no longer writes file_scans/file_analyses (forged C5 blocked), BUT legitimate Monitor scans also go through POST /events and now fail persistence, breaking /storage/results, C5 quarantine, & test_e2e_browser.py:465."
    },
    {
      "issue_id": "A10-03",
      "severity": "P1 - High",
      "affected_component": "core/migrations.py, core/database.py, api/main.py",
      "summary": "Restore rejects triggers/views; follow-up: verify_chain on staged copy",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-DB-002"
      ],
      "evidence_notes": "Triggers & views rejected cleanly via unexpected_schema_objects; HOWEVER verify_chain() is NOT called or surfaced on restore (HTTP 200 on broken chain reproduced) and foreign base tables are allowed."
    },
    {
      "issue_id": "A10-04",
      "severity": "P1 - High",
      "affected_component": "api/main.py, schemas.py, policy/engine.py",
      "summary": "Missing confirm_console_hid gate on manual /devices/block",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-SEC-003"
      ],
      "evidence_notes": "Unimplemented: operator_action=True bypasses protect_initial_console_hid and executes OS block immediately on enrolled keyboard."
    },
    {
      "issue_id": "A10-05",
      "severity": "P1 - High",
      "affected_component": "api/main.py, api/security.py",
      "summary": "Unauthenticated spam locking out real token holder",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Fixed in 1cf3b4d: SlidingWindowRateLimiter tracks failed auth proofs only; reproduced valid token & launch-ticket getting 200 after 35 failed 429s."
    },
    {
      "issue_id": "A10-06",
      "severity": "P1 - High",
      "affected_component": "storage_scanner/signatures.py",
      "summary": "TAR declared member size resource exhaustion & corrupt tar handling",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-SCAN-001"
      ],
      "evidence_notes": "Unfixed: _inspect_tar uses tarfile r|* tf.next() seeking without Deadline/size guard (12.18s overrun on 64 MiB .tar.gz vs 0.05s budget) and trailing corrupt TAR headers after a valid entry classify 'clean'."
    },
    {
      "issue_id": "A10-07",
      "severity": "P2 - Medium",
      "affected_component": "api/main.py (_resolve_safe_backup_path)",
      "summary": "Windows reserved device names, trailing dots & :stream in backups",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DB-003"
      ],
      "evidence_notes": "Unfixed: NUL, CON.db, COM1.db, good.db:hid, backup., backup.db. all accepted by _resolve_safe_backup_path."
    },
    {
      "issue_id": "A10-08",
      "severity": "P2 - Medium",
      "affected_component": "api/security.py, api/main.py",
      "summary": "WebSocket cookie auth lacks CSRF & cross-port loopback isolation",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-SEC-004"
      ],
      "evidence_notes": "Unfixed: WS upgrade accepts cookie alone without CSRF token and streams Telemetry connected event."
    },
    {
      "issue_id": "A10-09",
      "severity": "P2 - Medium",
      "affected_component": "api/security.py, api/main.py",
      "summary": "Browser sessions non-revocable until expiry / token rotation",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-SEC-004"
      ],
      "evidence_notes": "Unfixed: no logout route or revocation list; renewed old cookies stay valid until expires_at."
    },
    {
      "issue_id": "A10-10",
      "severity": "P2 - Medium",
      "affected_component": "api/security.py, enforcement.py, api/main.py",
      "summary": "Test backdoors (USB_ANALYZER_ALLOW_TESTSERVER=1, __module__ probes)",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-SEC-005"
      ],
      "evidence_notes": "PYTEST_CURRENT_TEST removed, but legacy USB_ANALYZER_ALLOW_TESTSERVER=1 still bypasses allow_testserver_origin=False (reproduced 200) & __module__ branches remain."
    },
    {
      "issue_id": "A10-11",
      "severity": "P2 - Medium",
      "affected_component": "storage_scanner/analyzer.py",
      "summary": "Host AV MpCmdRun.exe resolves shutil.which before Program Files",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-SCAN-003"
      ],
      "evidence_notes": "clamscan '--' fixed, but _find_windows_defender_cli still calls shutil.which('MpCmdRun.exe') first at line 914."
    },
    {
      "issue_id": "A10-12",
      "severity": "P0 - Critical",
      "affected_component": "storage_scanner/quarantine.py",
      "summary": "_reconcile_restoring trusts unvalidated sqlite quarantine_path",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DB-001"
      ],
      "evidence_notes": "Unfixed: reproduced deletion of external file outside quarantine_dir when a restoring DB row points outside vault."
    },
    {
      "issue_id": "A10-13",
      "severity": "P2 - Medium",
      "affected_component": "storage_scanner/scanner.py, quarantine.py",
      "summary": "Literal U+202E bidi & Bandit B608/B613 CI regressions",
      "independent_status": "VERIFIED_PASS",
      "linked_aud_ids": [],
      "evidence_notes": "Fixed in 0e4c7cb: zero literal bidi chars (uses \\N{RIGHT-TO-LEFT OVERRIDE}), Bandit -r usb_analyzer -ll passes exit 0 with 0 Medium/High issues."
    }
  ],
  "a11_reconciliation": [
    {
      "issue_id": "A11-01",
      "severity": "P1 - High",
      "affected_component": "App.tsx, test_e2e_browser.py",
      "summary": "Modal closure waits on slow refreshAll()",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-FE-001",
        "AUD-TEST-001"
      ],
      "evidence_notes": "Every modal handler still awaits refreshAll() before onClose(); E2E currently fails at line 465 from A10-02 regression."
    },
    {
      "issue_id": "A11-02",
      "severity": "P2 - Medium",
      "affected_component": "api/main.py, capabilities.py",
      "summary": "/summary & /capabilities slower than baseline",
      "independent_status": "PARTIAL",
      "linked_aud_ids": [
        "AUD-PERF-001"
      ],
      "evidence_notes": "Capabilities=44.07ms, Summary=16.41ms on 0-event DB, but redundant SQLite connects, 3-4 psutil calls, and 10k-row reads persist."
    },
    {
      "issue_id": "A11-03",
      "severity": "P2 - Medium",
      "affected_component": "README.md",
      "summary": "Docs state SameSite=Lax vs code SameSite=Strict",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "README.md:30 still claims 'HttpOnly; SameSite=Lax cookie'."
    },
    {
      "issue_id": "A11-04",
      "severity": "P2 - Medium",
      "affected_component": "README.md, docs/*.md",
      "summary": "Docs state SQLite v3 / 8 tables vs code v4 / 9 tables",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "README.md, ARCHITECTURE.md, CAPABILITY_MATRIX.md, SECURITY_THREAT_MODEL.md, TROUBLESHOOTING.md all cite v3/8 tables."
    },
    {
      "issue_id": "A11-05",
      "severity": "P2 - Medium",
      "affected_component": "README.md, docs/*.md",
      "summary": "Stale YARA rule counts (21 vs 23) & stale hash/sizes",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "Docs cite 21 rules (18+3), 36 KiB header, 5 MiB tail vs 23 rules (20+3), 40 KiB header, 1 GiB sliding window."
    },
    {
      "issue_id": "A11-06",
      "severity": "P2 - Medium",
      "affected_component": "README.md, docs/*.md",
      "summary": "Cross-drive restore wording & unlink ordering error",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "Docs still say 'cross-drive' and 'unlinks before committing'; code requires validated local target_dir & commits before source unlink."
    },
    {
      "issue_id": "A11-07",
      "severity": "P2 - Medium",
      "affected_component": "docs/CAPABILITY_MATRIX.md",
      "summary": "Capability matrix claims 'Linux Pre-Driver Port Authorization'",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "CAPABILITY_MATRIX.md:31 still claims 'Linux Pre-Driver' contradicting capabilities.py post-enumeration wording."
    },
    {
      "issue_id": "A11-08",
      "severity": "P2 - Medium",
      "affected_component": "docs/CAPABILITY_MATRIX.md",
      "summary": "Docs cite deleted static .service unit filenames",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "CAPABILITY_MATRIX.md:33 cites usb-analyzer-api.service instead of *.service.in & usb-analyzer.env.in."
    },
    {
      "issue_id": "A11-09",
      "severity": "P2 - Medium",
      "affected_component": "docs/{ARCHITECTURE,CAPABILITY_MATRIX,SECURITY_THREAT_MODEL}.md",
      "summary": "Docs claim WS refresh on 1008 vs code 4401",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "3 docs claim WS 1008 triggers refresh; code uses 4401 for auth renewal and 1008 for policy violation."
    },
    {
      "issue_id": "A11-10",
      "severity": "P3 - Low",
      "affected_component": "README.md, docs/{ARCHITECTURE,CAPABILITY_MATRIX}.md",
      "summary": "Stale benchmark & wheel file counts + missing README launcher note",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "Docs retain legacy point-in-time timings & README:30 lacks bare-URL launch-ticket note."
    },
    {
      "issue_id": "A11-11",
      "severity": "P2 - Medium",
      "affected_component": "reports/incident_pdf.py, reports/common.py",
      "summary": "Report & PDF enforcement overclaims",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001"
      ],
      "evidence_notes": "common.py:190,192,315 & incident_pdf.py:809 still emit 'Isolated & Blocked', 'Contained / Review', 'Standard peripheral verified', 'Ports isolated'."
    },
    {
      "issue_id": "A11-12",
      "severity": "P2 - Medium",
      "affected_component": "InspectionSection.tsx, App.tsx, ThreatAlertDecisionDialog.tsx, ToastStack",
      "summary": "Misleading frontend threat-decision & safe/error titles",
      "independent_status": "VERIFIED_FAIL",
      "linked_aud_ids": [
        "AUD-DOC-001",
        "AUD-FE-001"
      ],
      "evidence_notes": "InspectionSection.tsx:152 ('Verified and authorized peripherals'), App.tsx:1379/ThreatAlertDecisionDialog.tsx:109 ('Real-Time Threat Decision'), and pushToast misleading defaults persist."
    }
  ]
}