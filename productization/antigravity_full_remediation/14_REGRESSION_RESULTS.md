# Regression & Post-Edit Verification Results

**Project:** USB Analyzer (`0.2.0`)
**Branch:** `remediation/comprehensive` (`HEAD c1f5693e84a0734e18b2a69a4a23304928843374` + working-tree remediation & red-team polish)
**Host OS:** Windows 11 (`win32`, Python `3.11.18` in `code/.venv`, Node/npm workspace in `code/frontend`)
**Data Safety Guard:** `data/usb_analyzer.db` (`2026-12-07T17:41:57.6361846Z`, `323584` bytes) remained untouched (`MATCH=True`) throughout every test and probe run.

---

## 1. Final Post-Edit Backend, Static, Security & Packaging Verification

All checks below ran strictly **after the final code and test edits** (`api/main.py`, `core/database.py`, `core/config.py`, `api/schemas.py`, `device_monitor/fingerprint.py`, `storage_scanner/quarantine.py`, `hid_detector/detector.py`, `tests/test_data_integrity_migrations.py`, `tests/test_uasp_device_identity_api.py`, `tests/test_fingerprint.py`, `tests/test_database.py`, `tests/test_api.py`, `tests/test_restore_target_hardening.py`, `tests/test_hid_detector.py`):

| Check | Command | Exit | Observed Result |
| :--- | :--- | :---: | :--- |
| Lint (`ruff`) | `uv run --extra dev ruff check .` | `0` | `All checks passed!` |
| Typecheck (Windows) | `uv run --extra dev mypy usb_analyzer` | `0` | `Success: no issues found in 41 source files` |
| Typecheck (Linux cross-target) | `uv run --extra dev mypy --platform linux usb_analyzer` | `0` | `Success: no issues found in 41 source files` |
| SAST (`bandit`) | `uv run --extra dev bandit -r usb_analyzer -ll -q` | `0` | `0` medium/high issues reported |
| Lockfile integrity | `uv lock --check` | `0` | `Resolved 77 packages in 2ms` |
| Vulnerability audit (Python) | `uv run --extra dev pip-audit` | `0` | `No known vulnerabilities found` (`usb-analyzer 0.2.0` skipped as local non-PyPI package) |
| Full guarded pytest + branch coverage | `USB_ANALYZER_ENFORCEMENT_DRY_RUN=1 uv run --extra dev pytest tests --ignore=tests/test_e2e_browser.py -W error::ResourceWarning --cov=usb_analyzer --cov-branch --cov-report=term-missing --basetemp ..\.tmp_full_basetemp -q -rs` | `0` | **`797 passed, 7 skipped in 230.28s (0:03:50)`** — `81%` combined coverage (`14756` stmts, `2367` miss, `5018` branches, `929` partial) |
| Live Browser E2E (Playwright) | `USB_ANALYZER_E2E_REQUIRE_BROWSER=1 uv run --extra dev pytest tests/test_e2e_browser.py -W error::ResourceWarning --basetemp ..\.tmp_e2e_basetemp -q -rs` | `0` | **`1 passed in 37.86s`** |
| Wheel build, clean-venv install & import | `uv build --wheel` + `uv pip install --no-deps` + `import usb_analyzer` | `0` | Built `usb_analyzer-0.2.0-py3-none-any.whl`; clean Python `3.11.18` venv printed `IMPORT_OK 0.2.0` |
| Live SQLite DB immutability | Before vs After `LastWriteTimeUtc` & `Length` on `data/usb_analyzer.db` | — | `2026-12-07T17:41:57.6361846Z` / `323584` bytes (`MATCH=True`) |

### Exact Breakdown of the 7 Skipped Tests in Final `pytest` Run

Every skip in the final `797 passed, 7 skipped` run is explicit and environment/safety-driven:
1. `[1]` `tests/test_hid_detector.py:393`: Opt-in live Raw Input keyboard hook (`USB_ANALYZER_LIVE_HID_TESTS=1`), intentionally not enabled to avoid hooking the operator's real desktop keyboard.
2. `[4]` `tests/test_linux_sysfs_tree.py:98`: Unprivileged Windows shell lacks directory symlink creation privilege (`symlink privilege unavailable`).
3. `[1]` `tests/test_storage_scanner.py:106`: `[WinError 1314] A required privilege is not held by the client` (`test_scan_skips_symlink_to_dir`).
4. `[1]` `tests/test_storage_scanner.py:150`: `[WinError 1314] A required privilege is not held by the client` (`test_scan_rejects_reparse_point_root`).

---

## 2. Frontend, Packaging & Script Verification

| Check | Command | Exit | Observed Result |
| :--- | :--- | :---: | :--- |
| TypeScript check | `npx tsc --noEmit` | `0` | `0` type errors |
| Lint & formatting | `npx biome check src` | `0` | `Checked 38 files in 126ms. No fixes applied.` |
| Unit / component / hook suite | `npx vitest run` | `0` | **`8 passed (8)` test files, `122 passed (122)` tests** (`App.test.tsx`, `client.test.ts`, `useTelemetryWebSocket.test.tsx`, `status.test.ts`, `ModalDialog.test.tsx`, `WhitelistDialog.test.tsx`, `FileForensicDialog.test.tsx`, `quarantine-and-backup.test.ts`) |
| Dependency security audit (JS) | `npm audit --audit-level=moderate` | `0` | `found 0 vulnerabilities` |
| Production bundle | `npm run build` (`vite build`) | `0` | Built in `5.24s`; `74` files in `code/usb_analyzer/api/static/dist` |
| Frontend lockfile integrity | `git diff --exit-code code/frontend/package.json code/frontend/package-lock.json` | `0` | Unmodified (`package.json` & `package-lock.json` clean) |
| PowerShell deploy AST parse | `[System.Management.Automation.Language.Parser]::ParseFile(...)` across `deploy/` | `0` | `PS_FILES=9 PS_AST_ERRORS=0` |
| Linux shell syntax (`bash -n`) | `C:\Program Files\Git\bin\bash.exe -n deploy/linux/*.sh` | `0` | `GIT_BASH_N_FILES=3 GIT_BASH_N_FAILS=0` (`build_wheelhouse.sh`, `install.sh`, `uninstall.sh`) |
| Linux script line endings | Byte check under `deploy/linux/` | — | `LINUX_CRLF_FILES=[]` |
| Bare `pytest.raises` AST gate | AST scan of `code/tests/*.py` | — | `BARE_EXCEPTION_RAISES=0` |

---

## 3. Red-Team Polish Regressions Verified in Final Suite

Following the independent read-only Red-Team audit (`18_AGENT_REVIEW_REPORTS/red_team_final_audit.md`), all 6 residual issues received targeted fixes and dedicated automated regression assertions verified in the final `797 passed` run:
1. **UASP `POST /api/v1/storage/scan` -> `POST /api/v1/quarantine` canonicalization** (`test_storage_scan_canonicalizes_uasp_scsi_node_for_quarantine` & `test_storage_scan_rejects_ancestor_reparse_point_component` in `code/tests/test_uasp_device_identity_api.py`).
2. **Spoof bypass removal for crafted `<digits>&<hex>&<hex>` serials when `serial_is_synthesized=False`** (`"1&deadbeef&0"` test in `code/tests/test_fingerprint.py`).
3. **Fail-closed hash-chain verification in `purge_older_than` & HTTP `422 event_chain_invalid` + `wal_incomplete` backup reporting + full `EventsIntegrityResponse` schema metadata** (`code/tests/test_database.py`, `code/tests/test_data_integrity_migrations.py`, `code/tests/test_api.py`).
4. **Windows trailing-space / trailing-dot path rejection in `_validate_restore_dir`** (`code/tests/test_restore_target_hardening.py`).
5. **`LinuxEvdevBackend._read_loop` exception handling & dead-thread `ERROR` status detection + Windows monotonic clock zero-window race fix** (`code/tests/test_hid_detector.py`, `code/tests/test_hid_lockout_regressions.py`).
6. **Documentation & `.env.example` synchronization** (`scan_max_dir_depth: int = 64` in `config.py`, `# USB_ANALYZER_SCAN_MAX_DIR_DEPTH=64` in `code/.env.example`, `docs/DEPLOYMENT.md:217` safe env loader, `docs/TROUBLESHOOTING.md:25` Session-0 `DEGRADED` status).

Note also earlier Wave 5 isolated adversarial probes (`task-4180`) exercised forged scan rejection (`403` vs `201`), UNC/drive-relative restore rejection, 64 MiB sparse `.tar.gz` decompression guard (`0.0296s`), external-file survival across `quarantine.reconcile()`, invalid backup stem rejection (`400`), read-only `/capabilities` + WS CSRF + logout revocation (`200` -> `401`), excluded folder `WARNING` verdict (`System Volume Information`), console-HID `409` -> `200`, and PATH `MpCmdRun.exe` hijack refusal.
