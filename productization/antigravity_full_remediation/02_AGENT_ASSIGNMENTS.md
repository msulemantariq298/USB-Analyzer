# 02 — Agent Assignments & File Ownership

| Agent Name | Role | Owned Files / Directories | Assigned Primary Findings |
| :--- | :--- | :--- | :--- |
| Orchestrator (Lead) | Chief Architect & Integrator | `productization/antigravity_full_remediation/**`, cross-domain checks | Governance, shared contracts, integration verification |
| `db-quarantine-engineer` | Database & Quarantine Integrity | `storage_scanner/quarantine.py`, `core/database.py`, `core/migrations.py`, `tests/test_data_integrity_*`, `test_database.py` | `AUD-DB-001`, `AUD-DB-002`, `AUD-DB-003` (DB side), `AUD-SEC-002` (backend) |
| `backend-sec-architect` | API Architecture & Security | `api/{main,security,schemas}.py`, `core/{capabilities,config,contracts,windows_notifier}.py`, `.gitattributes`, `storage_scanner/service.py` (Wave 1 wire), `device_monitor/{windows,linux}.py` (Wave 1 wire) | `AUD-SEC-001`, `AUD-SEC-003..006`, `AUD-DB-003` (API side), `AUD-PERF-001`, `AUD-FE-001` (contract) |
| `scanner-detection-engineer` | Malware Scanner & Detection | `storage_scanner/{signatures,scanner,analyzer,service}.py`, scanner tests | `AUD-SCAN-001`, `AUD-SCAN-002`, `AUD-SCAN-003`, `ISS-DET-01/02`, `NEW-12` |
| `platform-hid-engineer` | Windows/Linux/HID/Policy | `device_monitor/{windows,linux,fingerprint}.py`, `hid_detector/{detector,tracker}.py`, `policy/*`, `core/process_lifecycle.py`, `service.py` | `AUD-WIN-001`, `AUD-LINUX-001`, `AUD-HID-001`, `AUD-SEC-003` (`PolicyEngine`) |
| `frontend-ux-engineer` | Frontend React, UX & A11y | `code/frontend/**`, `code/usb_analyzer/api/static/dist/**` | `AUD-FE-001`, `AUD-FE-002`, `AUD-SEC-002/003/004` UI, `A11-01`, `A11-12` |
| `qa-ci-engineer` | QA, Tests & CI | `code/tests/**`, `.github/workflows/ci.yml`, `code/scripts/run_all_checks.{ps1,sh}` | `AUD-TEST-001`, `ISS-MNT-03`, `ISS-DEP-03` |
| `deploy-packaging-engineer` | Deployment & Installers | `deploy/**`, `start_usb_analyzer.bat`, `stop_usb_analyzer.bat`, `tests/test_deploy_*` | `AUD-DEPLOY-001`, `NEW-08/08a/08b/08c`, `ISS-DEP-01/02` |
| `docs-reports-engineer` | Reports, Docs & Truth | `reports/{common,incident_pdf}.py`, `README.md`, `docs/*.md`, `code/.env.example`, `productization/REMEDIATION_TRACEABILITY.md` | `AUD-DOC-001`, `A11-03..11`, `ISS-DOC-01/02`, `ISS-MNT-01` |
| `independent-red-team` (`research`) | Independent Final Auditor | Read-only across entire repository | Adversarial reproduction & final Go/No-Go gate review |
