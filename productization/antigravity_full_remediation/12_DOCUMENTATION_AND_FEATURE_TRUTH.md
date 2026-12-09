# 12 — Documentation, Reports, and Feature-Truth Remediation Report

## Issues Addressed (`docs-reports-engineer`)
- **Reports & PDF (`code/usb_analyzer/reports/common.py`, `incident_pdf.py`):**
  - Added `enforcement_status` to `DeviceReportState`, extracted shared `_resolve_block_action(details)` backed by `_BLOCK_ACTION_BY_STATUS` so `classify_event_verdict` never emits unconditional `"Isolated & Blocked"` / `"Contained / Review"` / `"Blocked (Elevate...)"`, and replaced `"Standard peripheral verified"` with `"Standard peripheral telemetry observed"`.
  - Updated `incident_pdf.py` `_summarize_block_kpi` (distinguishing confirmed port isolation vs unverified/detection-only block requests) and disclosed recent-window vs DB-total counts across Cell 1, Cell 4, and subtitles.
- **Documentation & `.env.example`:**
  - Reconciled `README.md`, `docs/{ARCHITECTURE,CAPABILITY_MATRIX,DEPLOYMENT,SECURITY_THREAT_MODEL,TROUBLESHOOTING}.md` against actual `HEAD`: `SameSite=Strict`, bare-URL launch-ticket note, `POST /api/v1/auth/logout`, WS `{type: "auth", csrf_token}` handshake + `4401` vs `1008`, SQLite `v4` / `9` canonical tables + chain-verified restore (`422`), `23` reported/`24` compiled YARA-X rules (`7` IOCs) + `40 KiB` header / `1 GiB` sliding window + bounded TAR / non-SAFE SVI exclusions, local-directory restore + commit-before-unlink, `Post-Enumeration Sysfs De-Authorization` (replacing `"Linux Pre-Driver"`), `*.service.in` templates without `ReadWritePaths=/sys`, `/api/v1` `37`-route table, consistent `.venv` instructions, and all `21` previously undocumented `Settings` fields added cleanly to `code/.env.example`.
  - Added historical supersession notice to `productization/REMEDIATION_TRACEABILITY.md`.

## Verification
- `97 passed in 23.13s` (`test_report_and_contract_integrity.py`, `test_reports.py`, `test_deploy_static.py`).
- `ruff check` Exit `0`; `mypy` Exit `0` across all `5` files.
