#!/usr/bin/env bash
# Run every quality gate: ruff, mypy, bandit, pip-audit, pytest (+ branch coverage),
# and frontend tsc/biome/vitest/dist-freshness (without mutating tracked static/dist).
# Usage: scripts/run_all_checks.sh [--skip-frontend] [--skip-e2e]
# Env:   PYTHON=/path/to/python (default: ../venv, ./.venv, else python3/python)
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in ../venv/bin/python ../venv/Scripts/python.exe ./.venv/bin/python ./.venv/Scripts/python.exe python3 python; do
    if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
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
check_dist_freshness() {
  local temp_dist
  temp_dist="$(mktemp -d "${TMPDIR:-/tmp}/usb-analyzer-dist.XXXXXX")"
  trap 'rm -rf "$temp_dist"' RETURN
  npm --prefix frontend exec -- vite build --outDir "$temp_dist" --emptyOutDir || return $?
  "$PY" - "$temp_dist" <<'PY'
import hashlib
import sys
from pathlib import Path

committed = Path("usb_analyzer/api/static/dist")
built = Path(sys.argv[1])
if not committed.is_dir():
    raise SystemExit("Committed static/dist directory is missing")
c_files = {
    p.relative_to(committed).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
    for p in committed.rglob("*")
    if p.is_file()
}
b_files = {
    p.relative_to(built).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
    for p in built.rglob("*")
    if p.is_file()
}
if set(c_files) != set(b_files):
    missing = sorted(set(b_files) - set(c_files))
    extra = sorted(set(c_files) - set(b_files))
    raise SystemExit(f"static/dist path mismatch: missing={missing} extra={extra}")
diffs = [k for k in sorted(c_files) if c_files[k] != b_files[k]]
if diffs:
    raise SystemExit(f"static/dist content drift in {len(diffs)} file(s): {diffs[:5]}")
print(f"Verified static/dist freshness ({len(c_files)} files match Vite build)")
PY
}
run ruff "$PY" -m ruff check --no-cache .
run mypy "$PY" -m mypy --ignore-missing-imports usb_analyzer
run bandit "$PY" -m bandit -r usb_analyzer -ll -q
run pip-audit "$PY" -m pip_audit --desc on
run pytest "$PY" -W error::ResourceWarning -m pytest tests --cov=usb_analyzer --cov-branch --cov-report=term-missing -q -rs -p no:cacheprovider ${PYTEST_EXTRA[@]+"${PYTEST_EXTRA[@]}"}
if [ "$SKIP_FE" = 0 ]; then
  run frontend-typecheck npm --prefix frontend exec -- tsc --noEmit
  run frontend-lint npm --prefix frontend exec -- biome check src
  run frontend-test npm --prefix frontend exec -- vitest run
  run frontend-dist-freshness check_dist_freshness
fi
echo
if [ "${#failed[@]}" -gt 0 ]; then echo "FAILED: ${failed[*]}"; exit 1; fi
echo "ALL CHECKS PASSED"
