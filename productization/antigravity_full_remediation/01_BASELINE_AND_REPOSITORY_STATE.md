# 01 — Baseline and Repository State

- **Repository Root:** `d:\NUST\Third Semester\Information Security\Project\USB-Analyzer`
- **Branch:** `remediation/comprehensive`
- **Starting `HEAD`:** `c1f5693e84a0734e18b2a69a4a23304928843374` (`23` commits above `b86a4d9a71700e62d48c7bc3d48832119340162a`)
- **Starting Working Tree:** Clean on all tracked files; only `?? productization/final_independent_audit_20261207_2234/` present (`22` files: `00`..`19` + `issue_ledger.json` + `issue_ledger.csv`).
- **Baseline Audit Totals (from `issue_ledger.json`):**
  - `22 AUD-*` (`2 P0`, `11 P1`, `8 P2`, `1 P4`; `13` release-blocking, `9` non-blocking)
  - `49 ISS-*` (`11 VERIFIED_PASS`, `28 PARTIAL`, `3 VERIFIED_FAIL`, `5 NOT_TESTED_ENVIRONMENT`, `2 ACCEPTED_LIMITATION`)
  - `20 NEW-*` (`4 VERIFIED_PASS`, `16 PARTIAL`)
  - `13 A10-*` (`2 VERIFIED_PASS`, `4 PARTIAL`, `7 VERIFIED_FAIL`)
  - `12 A11-*` (`1 PARTIAL`, `11 VERIFIED_FAIL`)
- **Baseline Verification Snapshot (`HEAD c1f5693` prior to edits):**
  - `ruff check`, `mypy` (Win + Linux), `bandit -ll`, `uv lock --check`, `pip-audit`, `npm audit`, `biome`, offline `vite build`: Exit `0`.
  - Non-E2E `pytest -W error::ResourceWarning`: `627 passed, 7 skipped` (`81%` branch+stmt coverage).
  - Playwright E2E (`tests/test_e2e_browser.py`): **Exit `1`**, `1 failed` (`line 465`).
  - Frontend `tsc --noEmit` (**Exit `2`**, `21` errors) and `vitest` (**Exit `1`**) blocked locally by missing `node_modules` dev dependencies (`vitest`, `@testing-library/*`, `jsdom`); restoring via `npm ci` in progress.
