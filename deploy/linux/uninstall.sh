#!/usr/bin/env bash
# USB Analyzer Linux uninstaller (preserves forensic evidence by default).
# Paths default to <config-dir>/install.conf written by install.sh, so custom --prefix /
# --data-dir installs are removed from where they actually are.  Every directory is validated
# before rm -rf: empty, '/', system directories, $HOME and directories without the installer's
# marker file are refused.
set -euo pipefail

CONFIG_DIR="/etc/usb-analyzer"
INSTALL_DIR=""
DATA_DIR=""
LOG_DIR=""
PURGE_DATA=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/linux/uninstall.sh [options]

Options:
  --config-dir DIR   Configuration directory holding install.conf (default: /etc/usb-analyzer)
  --prefix DIR       Installation directory to remove (alias: --install-dir; default from install.conf)
  --data-dir DIR     Data/quarantine directory (preserved unless --purge-data)
  --log-dir DIR      Log directory (preserved unless --purge-data)
  --purge-data       Permanently delete SQLite DB, backups, quarantine vault, logs, config, and service user
  --yes              Skip interactive confirmation when --purge-data is passed
  -h, --help         Show this help text
EOF
}

die() { echo "[ERROR] $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --prefix|--install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --log-dir) LOG_DIR="$2"; shift 2 ;;
    --purge-data) PURGE_DATA=1; shift ;;
    --yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "${EUID}" -eq 0 ]] || die "This uninstaller must run as root (e.g. sudo ./deploy/linux/uninstall.sh)."

conf_get() {
  [[ -f "$1" ]] || return 0
  sed -n "s/^$2=//p" "$1" | tail -n 1
}
INSTALL_CONF="${CONFIG_DIR%/}/install.conf"
INSTALL_DIR="${INSTALL_DIR:-$(conf_get "${INSTALL_CONF}" INSTALL_DIR)}"; INSTALL_DIR="${INSTALL_DIR:-/opt/usb-analyzer}"
DATA_DIR="${DATA_DIR:-$(conf_get "${INSTALL_CONF}" DATA_DIR)}"; DATA_DIR="${DATA_DIR:-/var/lib/usb-analyzer}"
LOG_DIR="${LOG_DIR:-$(conf_get "${INSTALL_CONF}" LOG_DIR)}"; LOG_DIR="${LOG_DIR:-/var/log/usb-analyzer}"
SERVICE_USER="$(conf_get "${INSTALL_CONF}" SERVICE_USER)"; SERVICE_USER="${SERVICE_USER:-usb-analyzer}"
SERVICE_GROUP="$(conf_get "${INSTALL_CONF}" SERVICE_GROUP)"; SERVICE_GROUP="${SERVICE_GROUP:-usb_analyzer}"
SYSTEMD_DIR="$(conf_get "${INSTALL_CONF}" SYSTEMD_DIR)"; SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
UDEV_RULES_PATH="$(conf_get "${INSTALL_CONF}" UDEV_RULES_PATH)"; UDEV_RULES_PATH="${UDEV_RULES_PATH:-/etc/udev/rules.d/99-usb-analyzer.rules}"

# safe_dir NAME PATH MARKER... -> succeeds only for a dedicated, marked USB Analyzer directory.
safe_dir() {
  local name="$1" raw="$2"; shift 2
  [[ -n "${raw}" ]] || die "Refusing ${name}: empty path."
  [[ "${raw}" == /* ]] || die "Refusing ${name} '${raw}': not an absolute path."
  local path
  path="$(realpath -m -- "${raw}")"
  local home_real=""
  [[ -n "${HOME:-}" ]] && home_real="$(realpath -m -- "${HOME}")"
  case "${path}" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/*|/var|/var/lib|/var/log)
      die "Refusing ${name} '${path}': system directory." ;;
  esac
  [[ "${path}" != "${home_real}" ]] || die "Refusing ${name} '${path}': it is \$HOME."
  if [[ "${path}" =~ ^/home/[^/]+$ ]]; then die "Refusing ${name} '${path}': a home directory."; fi
  local marker
  for marker in "$@"; do
    if [[ -e "${path}/${marker}" ]]; then
      printf '%s\n' "${path}"
      return 0
    fi
  done
  die "Refusing ${name} '${path}': none of the expected markers ($*) exist; not a USB Analyzer directory."
}

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop usb-analyzer-monitor.service usb-analyzer-api.service >/dev/null 2>&1 || true
  systemctl disable usb-analyzer-monitor.service usb-analyzer-api.service >/dev/null 2>&1 || true
fi
rm -f "${SYSTEMD_DIR}/usb-analyzer-monitor.service" "${SYSTEMD_DIR}/usb-analyzer-api.service"
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload

rm -f "${UDEV_RULES_PATH}"
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules || true
  udevadm trigger --action=change --subsystem-match=usb --subsystem-match=input || true
  udevadm settle --timeout=15 || true
fi

if [[ -e "${INSTALL_DIR}" ]]; then
  SAFE_INSTALL="$(safe_dir "--install-dir" "${INSTALL_DIR}" .usb-analyzer-install code/pyproject.toml current)" || exit 1
  rm -rf -- "${SAFE_INSTALL}"
  echo "[+] Removed application directory: ${SAFE_INSTALL}"
fi

if [[ "${PURGE_DATA}" -eq 0 ]]; then
  echo "[OK] USB Analyzer services and udev rules removed."
  echo "     Preserved evidence, SQLite DB, backups, and Quarantine Vault at: ${DATA_DIR}"
  echo "     Preserved logs at: ${LOG_DIR}"
  echo "     Preserved config at: ${CONFIG_DIR}"
  echo "     Pass --purge-data to permanently remove forensic data and service accounts."
  exit 0
fi

PURGE_TARGETS=()
add_purge_target() {  # add_purge_target NAME PATH MARKER...
  local checked
  [[ -e "$2" ]] || return 0
  checked="$(safe_dir "$@")" || exit 1
  PURGE_TARGETS+=("${checked}")
}
add_purge_target "--data-dir" "${DATA_DIR}" .usb-analyzer-data usb_analyzer.db .api_token
add_purge_target "--log-dir" "${LOG_DIR}" .usb-analyzer-logs usb-analyzer-api.log monitor.log
add_purge_target "--config-dir" "${CONFIG_DIR}" install.conf usb-analyzer.env

if [[ "${ASSUME_YES}" -ne 1 ]]; then
  echo "[WARNING] --purge-data will PERMANENTLY DELETE:"
  for t in "${PURGE_TARGETS[@]}"; do echo "  - ${t}"; done
  echo "  - Service user '${SERVICE_USER}' and group '${SERVICE_GROUP}'"
  read -r -p "Type 'DELETE DATA' to confirm permanent purge: " CONFIRM
  if [[ "${CONFIRM}" != "DELETE DATA" ]]; then
    echo "[ABORTED] Purge cancelled; forensic data was preserved."
    exit 1
  fi
fi

for t in "${PURGE_TARGETS[@]}"; do
  rm -rf -- "${t}"
done
if id -u "${SERVICE_USER}" >/dev/null 2>&1; then userdel "${SERVICE_USER}" || true; fi
if getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then groupdel "${SERVICE_GROUP}" || true; fi
if getent group "${SERVICE_USER}" >/dev/null 2>&1; then groupdel "${SERVICE_USER}" || true; fi

echo "[OK] USB Analyzer uninstalled and all data purged."
