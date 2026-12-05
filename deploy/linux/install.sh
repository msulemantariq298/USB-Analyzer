#!/usr/bin/env bash
# USB Analyzer Linux Installer (systemd + udev + dedicated service account)
# NOTE: Syntax-inspected; test on target Linux host before production rollout.
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_DIR="/opt/usb-analyzer"
DATA_DIR="/var/lib/usb-analyzer"
LOG_DIR="/var/log/usb-analyzer"
CONFIG_DIR="/etc/usb-analyzer"
SERVICE_USER="usb-analyzer"
SERVICE_GROUP="usb_analyzer"
POLICY_MODE="balanced"
WHEELHOUSE_DIR=""
NO_START=0

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/linux/install.sh [options]

Options:
  --source-dir DIR   Source repository checkout (default: auto-detected repo root)
  --install-dir DIR  Target installation directory (default: /opt/usb-analyzer)
  --data-dir DIR     Persistent data, DB, and quarantine dir (default: /var/lib/usb-analyzer)
  --log-dir DIR      Log directory (default: /var/log/usb-analyzer)
  --policy-mode MODE Initial policy mode: enforce, balanced (default), or audit_only
  --wheelhouse DIR   Install Python packages offline from a prebuilt wheelhouse directory
  --no-start         Install units and validate DB without starting systemd services
  -h, --help         Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-dir)
      SOURCE_DIR="$2"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="$2"
      shift 2
      ;;
    --log-dir)
      LOG_DIR="$2"
      shift 2
      ;;
    --policy-mode)
      POLICY_MODE="$2"
      shift 2
      ;;
    --wheelhouse)
      WHEELHOUSE_DIR="$2"
      shift 2
      ;;
    --no-start)
      NO_START=1
      shift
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

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] This installer must run as root (e.g. sudo ./deploy/linux/install.sh)." >&2
  exit 1
fi

if [[ ! -f "${SOURCE_DIR}/code/pyproject.toml" ]]; then
  echo "[ERROR] Invalid source directory '${SOURCE_DIR}': missing code/pyproject.toml." >&2
  exit 1
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  echo "[ERROR] python3 not found on PATH. Install Python 3.11+ and python3-venv." >&2
  exit 1
fi

if ! "${PYTHON_BIN}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "[ERROR] Python 3.11+ is required (found $("${PYTHON_BIN}" --version 2>&1))." >&2
  exit 1
fi

DIST_INDEX="${SOURCE_DIR}/code/usb_analyzer/api/static/dist/index.html"
if [[ ! -f "${DIST_INDEX}" ]]; then
  echo "[WARN] Frontend bundle missing at '${DIST_INDEX}'."
  if command -v npm >/dev/null 2>&1 && [[ -f "${SOURCE_DIR}/code/frontend/package.json" ]]; then
    echo "[*] Building frontend bundle via npm run build..."
    (
      cd "${SOURCE_DIR}/code/frontend"
      if [[ ! -d "node_modules" ]]; then
        if [[ -f "package-lock.json" ]]; then
          npm ci
        else
          npm install
        fi
      fi
      npm run build
    )
  else
    echo "[ERROR] Missing prebuilt frontend '${DIST_INDEX}' and npm is unavailable." >&2
    exit 1
  fi
fi

# 1. Create dedicated groups and unprivileged service user
if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${SERVICE_GROUP}"
  echo "[+] Created system group: ${SERVICE_GROUP}"
fi

if ! getent group "${SERVICE_USER}" >/dev/null 2>&1; then
  groupadd --system "${SERVICE_USER}"
  echo "[+] Created primary group: ${SERVICE_USER}"
fi

SUPP_GROUPS="${SERVICE_GROUP}"
if getent group input >/dev/null 2>&1; then
  SUPP_GROUPS="${SERVICE_GROUP},input"
else
  echo "[WARN] System group 'input' not found; evdev /dev/input/event* relies solely on udev rule permissions."
fi

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  NOLOGIN_BIN="/usr/sbin/nologin"
  if [[ ! -x "${NOLOGIN_BIN}" ]]; then
    NOLOGIN_BIN="/sbin/nologin"
  fi
  useradd \
    --system \
    --no-create-home \
    --home-dir "${DATA_DIR}" \
    --shell "${NOLOGIN_BIN}" \
    --gid "${SERVICE_USER}" \
    --groups "${SUPP_GROUPS}" \
    "${SERVICE_USER}"
  echo "[+] Created dedicated service user: ${SERVICE_USER} (groups: ${SUPP_GROUPS})"
else
  usermod -aG "${SUPP_GROUPS}" "${SERVICE_USER}"
  echo "[*] Verified existing service user '${SERVICE_USER}' membership in: ${SUPP_GROUPS}"
fi

# 2. Install application source and Python virtualenv into INSTALL_DIR
mkdir -p "${INSTALL_DIR}"
rm -rf "${INSTALL_DIR}/code"
cp -a "${SOURCE_DIR}/code" "${INSTALL_DIR}/code"
rm -rf \
  "${INSTALL_DIR}/code/.venv" \
  "${INSTALL_DIR}/code/.pytest_cache" \
  "${INSTALL_DIR}/code/.mypy_cache" \
  "${INSTALL_DIR}/code/.ruff_cache" \
  "${INSTALL_DIR}/code/frontend/node_modules" \
  "${INSTALL_DIR}/code/data"

if [[ ! -x "${INSTALL_DIR}/.venv/bin/python" ]]; then
  "${PYTHON_BIN}" -m venv "${INSTALL_DIR}/.venv"
fi

if [[ ! "${POLICY_MODE}" =~ ^(enforce|balanced|audit_only)$ ]]; then
  echo "[ERROR] Invalid --policy-mode '${POLICY_MODE}': expected enforce, balanced, or audit_only." >&2
  exit 2
fi

if [[ -n "${WHEELHOUSE_DIR}" ]]; then
  if [[ ! -d "${WHEELHOUSE_DIR}" ]]; then
    echo "[ERROR] Wheelhouse directory does not exist: '${WHEELHOUSE_DIR}'." >&2
    exit 1
  fi
  "${INSTALL_DIR}/.venv/bin/python" -m pip install --no-index --find-links "${WHEELHOUSE_DIR}" "usb-analyzer[linux]"
else
  "${INSTALL_DIR}/.venv/bin/python" -m pip install --upgrade pip
  "${INSTALL_DIR}/.venv/bin/python" -m pip install "${INSTALL_DIR}/code[linux]"
fi

# 3. Create persistent data, quarantine, backup, spool, log, and config directories
mkdir -p \
  "${DATA_DIR}" \
  "${DATA_DIR}/quarantine" \
  "${DATA_DIR}/spool" \
  "${DATA_DIR}/backups" \
  "${LOG_DIR}" \
  "${CONFIG_DIR}"

ENV_FILE="${CONFIG_DIR}/usb-analyzer.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  cat > "${ENV_FILE}" <<EOF
USB_ANALYZER_DATA_DIR=${DATA_DIR}
USB_ANALYZER_DATABASE_PATH=${DATA_DIR}/usb_analyzer.db
USB_ANALYZER_QUARANTINE_DIR=${DATA_DIR}/quarantine
USB_ANALYZER_LOG_DIR=${LOG_DIR}
USB_ANALYZER_SPOOL_DIR=${DATA_DIR}/spool
USB_ANALYZER_AUTH_TOKEN_PATH=${DATA_DIR}/.api_token
USB_ANALYZER_POLICY_MODE=${POLICY_MODE}
USB_ANALYZER_AUTH_ENABLED=true
USB_ANALYZER_ALLOW_TESTSERVER_ORIGIN=false
USB_ANALYZER_SESSION_TOKEN_TTL_SECONDS=3600
USB_ANALYZER_MAX_EVENT_RETENTION_DAYS=90
USB_ANALYZER_CONSOLE_HID_SELF_PROTECT=true
USB_ANALYZER_HOST_AV_SCAN_ENABLED=false
USB_ANALYZER_API_HOST=127.0.0.1
USB_ANALYZER_API_PORT=8000
USB_ANALYZER_API_BASE_URL=http://127.0.0.1:8000
USB_ANALYZER_LOG_LEVEL=INFO
EOF
  echo "[+] Created default configuration at ${ENV_FILE}"
fi

chown root:"${SERVICE_USER}" "${ENV_FILE}"
chmod 0640 "${ENV_FILE}"

# 4. Pre-upgrade online SQLite backup (if DB exists) + schema migration & integrity verification
DB_PATH="${DATA_DIR}/usb_analyzer.db"
TOKEN_PATH="${DATA_DIR}/.api_token"
STAMP="$(date -u +%Y%m%d_%H%M%S)"

PYTHONPATH="${INSTALL_DIR}/code" \
USB_ANALYZER_DATA_DIR="${DATA_DIR}" \
USB_ANALYZER_DATABASE_PATH="${DB_PATH}" \
USB_ANALYZER_QUARANTINE_DIR="${DATA_DIR}/quarantine" \
USB_ANALYZER_LOG_DIR="${LOG_DIR}" \
USB_ANALYZER_SPOOL_DIR="${DATA_DIR}/spool" \
USB_ANALYZER_AUTH_TOKEN_PATH="${TOKEN_PATH}" \
"${INSTALL_DIR}/.venv/bin/python" - "${DB_PATH}" "${DATA_DIR}/backups/usb_analyzer_pre_upgrade_${STAMP}.db" "${TOKEN_PATH}" <<'PY'
import json
import sys
from pathlib import Path

from usb_analyzer.core.database import DatabaseBackupManager, EventStore
from usb_analyzer.service import ensure_api_token

db_path = Path(sys.argv[1])
backup_dest = Path(sys.argv[2])
token_path = Path(sys.argv[3])

ensure_api_token(token_path)

if db_path.exists():
    mgr = DatabaseBackupManager(db_path)
    pre = mgr.verify_database()
    print("[PRE-UPGRADE]", json.dumps(pre))
    if not pre["ok"]:
        raise SystemExit(f"Existing SQLite database failed PRAGMA integrity_check: {pre['integrity']}")
    created = mgr.create_backup(backup_dest)
    post_bak = mgr.verify_database(created)
    print("[BACKUP-OK]  ", json.dumps(post_bak))
    if not post_bak["ok"]:
        raise SystemExit(f"Created backup failed PRAGMA integrity_check: {post_bak['integrity']}")

store = EventStore(db_path)
ok, integrity = store.integrity_check()
version = store.get_schema_version()
chain = store.verify_chain()
print("[DB-READY]   ", json.dumps({
    "path": str(db_path),
    "schema_version": version,
    "integrity": integrity,
    "hash_chain_valid": chain["valid"],
    "checked_events": chain["checked_count"],
}))
if not ok or version < 3:
    raise SystemExit(f"Database migration/integrity verification failed: ok={ok}, version={version}")
PY

chown -R "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}" "${LOG_DIR}"
chmod 0750 "${DATA_DIR}" "${DATA_DIR}/quarantine" "${DATA_DIR}/spool" "${DATA_DIR}/backups" "${LOG_DIR}"
if [[ -f "${TOKEN_PATH}" ]]; then
  chmod 0600 "${TOKEN_PATH}"
fi
chown -R root:"${SERVICE_USER}" "${INSTALL_DIR}"
chmod -R a+rX "${INSTALL_DIR}"

# 5. Install udev rules and systemd unit files
install -m 0644 "${SOURCE_DIR}/deploy/linux/99-usb-analyzer.rules" /etc/udev/rules.d/99-usb-analyzer.rules
install -m 0644 "${SOURCE_DIR}/deploy/linux/usb-analyzer-api.service" /etc/systemd/system/usb-analyzer-api.service
install -m 0644 "${SOURCE_DIR}/deploy/linux/usb-analyzer-monitor.service" /etc/systemd/system/usb-analyzer-monitor.service

if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify /etc/systemd/system/usb-analyzer-api.service /etc/systemd/system/usb-analyzer-monitor.service || true
fi

if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules
  udevadm trigger --subsystem-match=usb --subsystem-match=input || true
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable usb-analyzer-api.service usb-analyzer-monitor.service
  if [[ "${NO_START}" -eq 0 ]]; then
    systemctl restart usb-analyzer-api.service
    systemctl restart usb-analyzer-monitor.service
    echo "[*] Waiting for API health endpoint..."
    HEALTH_OK=0
    for _ in $(seq 1 15); do
      if "${INSTALL_DIR}/.venv/bin/python" -c "import urllib.request, json; data = json.loads(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2).read()); raise SystemExit(0 if data.get('database_ok') else 1)" >/dev/null 2>&1; then
        HEALTH_OK=1
        break
      fi
      sleep 0.5
    done
    if [[ "${HEALTH_OK}" -ne 1 ]]; then
      echo "[ERROR] usb-analyzer-api.service failed health verification; check 'journalctl -u usb-analyzer-api -n 50'." >&2
      exit 1
    fi
    echo "[+] systemd services active and API health verified."
  fi
else
  echo "[WARN] systemctl not found; systemd unit files copied but not enabled/started."
fi

echo "[OK] USB Analyzer Linux installation complete."
echo "     Install dir : ${INSTALL_DIR}"
echo "     Data dir    : ${DATA_DIR}"
echo "     Log dir     : ${LOG_DIR}"
echo "     Config file : ${ENV_FILE}"
echo "     Notice      : Validate udev/sysfs/evdev permissions on target Linux hardware via /api/v1/capabilities."
