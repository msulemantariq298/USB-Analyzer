#!/usr/bin/env bash
# USB Analyzer Linux Offline Wheelhouse Builder (Debian/Ubuntu/Fedora air-gap packaging)
# NOTE: Syntax-checked with bash -n; execute on target Linux architecture (x86_64/aarch64)
# so binary wheels (e.g. yara-x, evdev, psutil) match the target glibc/Python ABI.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/dist/wheelhouse-linux"
PYTHON_BIN="${PYTHON_BIN:-python3}"

usage() {
  cat <<'EOF'
Usage: ./deploy/linux/build_wheelhouse.sh [options]

Options:
  --out-dir DIR    Output wheelhouse directory (default: <repo>/dist/wheelhouse-linux)
  --python BIN     Python 3.11+ interpreter to use (default: python3)
  -h, --help       Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --python)
      PYTHON_BIN="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${REPO_ROOT}/code/pyproject.toml" ]]; then
  echo "[ERROR] Invalid repo root '${REPO_ROOT}': missing code/pyproject.toml." >&2
  exit 1
fi

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  echo "[ERROR] Interpreter '${PYTHON_BIN}' not found on PATH." >&2
  exit 1
fi

DIST_INDEX="${REPO_ROOT}/code/usb_analyzer/api/static/dist/index.html"
if [[ ! -f "${DIST_INDEX}" ]]; then
  if command -v npm >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/code/frontend/package.json" ]]; then
    echo "[*] Building Vite frontend bundle prior to wheel creation..."
    (
      cd "${REPO_ROOT}/code/frontend"
      if [[ ! -d "node_modules" ]]; then
        npm ci
      fi
      npm run build
    )
  else
    echo "[ERROR] Prebuilt frontend missing at '${DIST_INDEX}' and npm is unavailable." >&2
    exit 1
  fi
fi

mkdir -p "${OUT_DIR}"
rm -rf "${REPO_ROOT}/code/build" "${REPO_ROOT}/code"/*.egg-info
echo "[*] Building USB Analyzer Linux wheelhouse at ${OUT_DIR}..."
"${PYTHON_BIN}" -m pip wheel --wheel-dir "${OUT_DIR}" "${REPO_ROOT}/code[linux]"

# ABI metadata: install.sh refuses an interpreter whose MAJOR.MINOR differs from the build.
"${PYTHON_BIN}" -c 'import json, sys, sysconfig; print(json.dumps({"python": f"{sys.version_info.major}.{sys.version_info.minor}", "platform": sysconfig.get_platform()}))' > "${OUT_DIR}/wheelhouse.json"

ls "${OUT_DIR}"/usb_analyzer-*.whl >/dev/null 2>&1 || { echo "[ERROR] No usb_analyzer-*.whl project wheel was built." >&2; exit 1; }

# Checksums of every wheel + metadata file; verified by install.sh before pip runs.
(
  cd "${OUT_DIR}"
  rm -f SHA256SUMS
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum ./*.whl wheelhouse.json > SHA256SUMS
  else
    "${PYTHON_BIN}" - <<'PY' > SHA256SUMS
import glob, hashlib
for name in sorted(glob.glob("*.whl")) + ["wheelhouse.json"]:
    with open(name, "rb") as fh:
        print(f"{hashlib.sha256(fh.read()).hexdigest()}  ./{name}")
PY
  fi
)

echo "[OK] Offline wheelhouse ready: ${OUT_DIR}"
echo "     Install offline on air-gapped Linux host:"
echo "       sudo ./deploy/linux/install.sh --wheelhouse \"${OUT_DIR}\""
