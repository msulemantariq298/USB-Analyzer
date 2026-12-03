#!/usr/bin/env bash
# USB Analyzer Linux Uninstaller (preserves forensic evidence by default)
set -euo pipefail

INSTALL_DIR="/opt/usb-analyzer"
DATA_DIR="/var/lib/usb-analyzer"
LOG_DIR="/var/log/usb-analyzer"
CONFIG_DIR="/etc/usb-analyzer"
SERVICE_USER="usb-analyzer"
SERVICE_GROUP="usb_analyzer"
PURGE_DATA=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/linux/uninstall.sh [options]

Options:
  --install-dir DIR  Installation directory to remove (default: /opt/usb-analyzer)
  --data-dir DIR     Data/quarantine directory (preserved unless --purge-data)
  --log-dir DIR      Log directory (preserved unless --purge-data)
  --purge-data       Permanently delete SQLite DB, backups, quarantine vault, logs, config, and service user
  --yes              Skip interactive confirmation when --purge-data is passed
  -h, --help         Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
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
    --purge-data)
      PURGE_DATA=1
      shift
      ;;
    --yes)
      ASSUME_YES=1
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
  echo "[ERROR] This uninstaller must run as root (e.g. sudo ./deploy/linux/uninstall.sh)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop usb-analyzer-monitor.service usb-analyzer-api.service >/dev/null 2>&1 || true
  systemctl disable usb-analyzer-monitor.service usb-analyzer-api.service >/dev/null 2>&1 || true
fi

rm -f \
  /etc/systemd/system/usb-analyzer-monitor.service \
  /etc/systemd/system/usb-analyzer-api.service

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
fi

rm -f /etc/udev/rules.d/99-usb-analyzer.rules
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules || true
fi

if [[ -n "${INSTALL_DIR}" && "${INSTALL_DIR}" != "/" ]]; then
  rm -rf "${INSTALL_DIR}"
  echo "[+] Removed application directory: ${INSTALL_DIR}"
fi

if [[ "${PURGE_DATA}" -eq 0 ]]; then
  echo "[OK] USB Analyzer services and udev rules removed."
  echo "     Preserved evidence, SQLite DB, backups, and Quarantine Vault at: ${DATA_DIR}"
  echo "     Preserved logs at: ${LOG_DIR}"
  echo "     Preserved config at: ${CONFIG_DIR}"
  echo "     Pass --purge-data to permanently remove forensic data and service accounts."
  exit 0
fi

for safe_check in "${DATA_DIR}" "${LOG_DIR}" "${CONFIG_DIR}"; do
  if [[ -z "${safe_check}" || "${safe_check}" == "/" ]]; then
    echo "[ERROR] Refusing unsafe purge path: '${safe_check}'" >&2
    exit 1
  fi
done

if [[ "${ASSUME_YES}" -ne 1 ]]; then
  echo "[WARNING] --purge-data will PERMANENTLY DELETE:"
  echo "  - ${DATA_DIR} (SQLite DB, backups, Quarantine Vault .quar files, .api_token)"
  echo "  - ${LOG_DIR}"
  echo "  - ${CONFIG_DIR}"
  echo "  - Service user '${SERVICE_USER}' and group '${SERVICE_GROUP}'"
  read -r -p "Type 'DELETE DATA' to confirm permanent purge: " CONFIRM
  if [[ "${CONFIRM}" != "DELETE DATA" ]]; then
    echo "[ABORTED] Purge cancelled; forensic data was preserved."
    exit 1
  fi
fi

rm -rf "${DATA_DIR}" "${LOG_DIR}" "${CONFIG_DIR}"
if id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  userdel "${SERVICE_USER}" || true
fi
if getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
  groupdel "${SERVICE_GROUP}" || true
fi
if getent group "${SERVICE_USER}" >/dev/null 2>&1; then
  groupdel "${SERVICE_USER}" || true
fi

echo "[OK] USB Analyzer uninstalled and all data purged."
