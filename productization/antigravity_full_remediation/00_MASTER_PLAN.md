# 00 — Master Remediation Plan

**Mission:** Transform USB Analyzer (`v0.2.0`, `remediation/comprehensive` at `c1f5693e84a0734e18b2a69a4a23304928843374`) into a reliable, secure, integrated, tested, cross-platform USB security and monitoring application resolving all `22 AUD-*` findings and reconciling all `94` historical tracked items (`49 ISS-*`, `20 NEW-*`, `13 A10-*`, `12 A11-*`).

## Execution Waves & Checkpoints
- **Checkpoint 0 (Baseline):** Establish git/working-tree baseline, initialize `productization/antigravity_full_remediation/`, seed 116-row `04_MASTER_ISSUE_LEDGER`, restore `code/frontend/node_modules` via `npm ci`.
- **Wave 1 / Checkpoint 3 (P0 Blockers):** `AUD-DB-001` (quarantine `reconcile()` vault containment + `delete_record` commit-before-unlink & lock) and `AUD-SEC-001` (trusted `StorageScanService` `scan_store` persistence + E2E browser repair while preserving `A10-02` forged-event block).
- **Wave 2 / Checkpoint 4 (P1 DB, Scanner, Platform):**
  - `db-quarantine-engineer`: `AUD-SEC-002` (`//` UNC), `AUD-DB-002` (staged `verify_chain()`, no null-hash laundering, strict schema allowlist), `AUD-DB-003` (DB listing WAL/reparse filter).
  - `scanner-detection-engineer`: `AUD-SCAN-001` (`_BoundedArchiveReader` TAR limits + trailing corrupt detection), `AUD-SCAN-002` (`SVI`/excluded no longer `SAFE` + stat/depth/ADS gaps), `AUD-SCAN-003` (`MpCmdRun.exe` trusted path + AV failure gaps).
  - `platform-hid-engineer`: `AUD-WIN-001` (UASP `SCSI\DISK` canonicalization in scan/block/reconcile, NTFS removable volume mounts, graceful stop event/IPC before `TerminateProcess`), `AUD-LINUX-001` (`LinuxEvdevBackend` dead-FD recovery, self-pipe shutdown, `pyudev` wakeups), `AUD-HID-001` (spoof prefixes, tracker eviction, Session-0 copy).
- **Wave 3 / Checkpoints 5 & 6 (API Security, Perf & Frontend/UX):**
  - `backend-sec-architect`: `AUD-SEC-003` (`confirm_console_hid` `409`), `AUD-SEC-004` (WS CSRF first-frame auth + `/auth/logout` revocation + rotation revoke), `AUD-SEC-005` (remove `ALLOW_TESTSERVER` & `__module__`), `AUD-SEC-006` (read-only `GET /capabilities` + fail-closed ACL), `AUD-DB-003` (backup name validator), `AUD-FE-001` contract (`SummaryDeviceItem.enforcement_status`, `DatabaseRestoreResponse`), `AUD-PERF-001` (SQL aggregations, `asyncio.to_thread`, `.gitattributes`).
  - `frontend-ux-engineer`: `AUD-FE-001` (non-blocking modal dismissal `A11-01`, `enforcement_status` mapping, remove `device_class`, reset `FileForensicDialog`, strict 64-hex `alreadyQuarantined`, `QuarantineConfirmDialog` UNC reject, `confirm_console_hid` prompt, WS CSRF + logout), `AUD-FE-002` (WCAG `3:1` contrast, Label-in-Name, mobile `#app-main-wrap` `inert`, scroll regions, reduced motion), `A11-12` honest copy, rebuild `static/dist`.
- **Wave 4 / Checkpoints 6 & 7 (QA/CI, Deployment, Reports/Docs):**
  - `qa-ci-engineer`: Fix 5 Section 6.5 vacuous tests, `test_forged_scan_event.py:47` precedence, 32 bare `pytest.raises`, boost meaningful coverage, fix `run_all_checks.{ps1,sh}`, expand `ci.yml`.
  - `deploy-packaging-engineer`: Fix `<4` schema guards, `[::1]` IPv6, Task/layout rollback, `install.sh` staging/rollback order, `USB_ANALYZER_SERVICE_MANAGED=true`, `--since`, isolated deploy tests + VM acceptance docs.
  - `docs-reports-engineer`: Derive report/PDF enforcement wording from `EnforcementStatus`, fix 500-event KPI clarity, reconcile `README.md`, `docs/*.md`, `code/.env.example`, and `REMEDIATION_TRACEABILITY.md`.
- **Wave 5 / Checkpoints 8 & 9 (Final Verification & Red-Team Audit):** Execute full backend/frontend/E2E/deploy/adversarial verification suite, run independent read-only `research` red-team audit, and finalize all `18` reports + reconciled `116`-row ledger.
