#!/usr/bin/env bash
# Run every quality gate: ruff, mypy, bandit, pytest, frontend typecheck/lint/test/build.
# NOTE: frontend-build rewrites usb_analyzer/api/static/dist (tracked build output).
# Usage: scripts/run_all_checks.sh [--skip-frontend] [--skip-e2e]
# Env:   PYTHON=/path/to/python (default: ../venv/bin/python, ../venv/Scripts/python.exe, else python3)
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in ../venv/bin/python ../venv/Scripts/python.exe python3 python; do
    if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then PY="$c"; break; fi
  done
fi
SKIP_FE=0; PYTEST_EXTRA=()
for a in "$@"; do
  case "$a" in
    --skip-frontend) SKIP_FE=1 ;;
    --skip-e2e) PYTEST_EXTRA+=(--ignore=tests/test_e2e_browser.py) ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
failed=()
run() { # name, command...
  local name="$1"; shift
  echo; echo "=== $name ==="
  if "$@"; then echo "--- PASS: $name"; else echo "--- FAIL: $name"; failed+=("$name"); fi
}
run ruff "$PY" -m ruff check --no-cache .
run mypy "$PY" -m mypy --ignore-missing-imports usb_analyzer
run bandit "$PY" -m bandit -r usb_analyzer -ll -q
run pytest "$PY" -m pytest tests -q -rs -p no:cacheprovider ${PYTEST_EXTRA[@]+"${PYTEST_EXTRA[@]}"}
if [ "$SKIP_FE" = 0 ]; then
  run frontend-typecheck npm --prefix frontend run typecheck
  run frontend-lint npm --prefix frontend run lint
  run frontend-test npm --prefix frontend test
  run frontend-build npm --prefix frontend run build
fi
echo
if [ "${#failed[@]}" -gt 0 ]; then echo "FAILED: ${failed[*]}"; exit 1; fi
echo "ALL CHECKS PASSED"
