#!/usr/bin/env bash
# USB Analyzer Linux installer / upgrader (systemd + udev + dedicated service account).
# NOTE: statically validated (bash -n); exercise on a target Linux host before production rollout.
#
# Layout (all paths configurable; systemd units are RENDERED from *.service.in templates):
#   <install-dir>/releases/<version>-<UTC stamp>/{code,venv,deploy,docs}   immutable releases
#   <install-dir>/current -> releases/<active release>                     atomic symlink switch
#   <config-dir>/usb-analyzer.env   single source of truth for USB_ANALYZER_* (port, paths, ...)
#   <config-dir>/install.conf       paths used by this install (read by upgrade + uninstall)
#
# Upgrade sequence (no live code replacement):
#   preflight -> build + smoke-test the new release while the old services keep running
#   -> stop monitor + API -> verified DB backup -> switch 'current' -> render units/udev
#   -> migrate -> start -> /api/v1/health + monitor heartbeat
#   -> on failure: stop, switch 'current' back, restore DB if the schema changed, restart old.
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_DIR="${PREFIX:-}"
DATA_DIR=""
DATA_DIR_EXPLICIT=0
LOG_DIR=""
LOG_DIR_EXPLICIT=0
CONFIG_DIR="/etc/usb-analyzer"
SYSTEMD_DIR="/etc/systemd/system"
UDEV_RULES_DIR="/etc/udev/rules.d"
SERVICE_USER="usb-analyzer"
SERVICE_GROUP="usb_analyzer"
POLICY_MODE=""
API_PORT=""
WHEELHOUSE_DIR=""
ALLOW_UNVERIFIED_WHEELHOUSE=0
NO_START=0
KEEP_RELEASES=2
HEALTH_TIMEOUT=45

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/linux/install.sh [options]

Options:
  --source-dir DIR     Source checkout/bundle (default: auto-detected repo root)
  --prefix DIR         Installation directory (alias of --install-dir; also honours $PREFIX)
  --install-dir DIR    Installation directory (default: /opt/usb-analyzer, or the previous install)
  --data-dir DIR       Persistent data, DB, and quarantine dir (default: /var/lib/usb-analyzer)
  --log-dir DIR        Log directory (default: /var/log/usb-analyzer)
  --config-dir DIR     Configuration directory (default: /etc/usb-analyzer)
  --api-port PORT      API port written to the env file (default: existing value or 8000)
  --policy-mode MODE   Initial policy mode: enforce, balanced (default), or audit_only
  --wheelhouse DIR     Install offline from a prebuilt wheelhouse (pip --no-index); its
                       SHA256SUMS is verified first
  --allow-unverified-wheelhouse   Accept a wheelhouse without SHA256SUMS (not recommended)
  --keep-releases N    Releases to keep for rollback (default: 2 = current + previous)
  --no-start           Install units and validate DB without starting systemd services
  -h, --help           Show this help text
EOF
}

die() { echo "[ERROR] $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-dir) SOURCE_DIR="$2"; shift 2 ;;
    --prefix|--install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; DATA_DIR_EXPLICIT=1; shift 2 ;;
    --log-dir) LOG_DIR="$2"; LOG_DIR_EXPLICIT=1; shift 2 ;;
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --api-port) API_PORT="$2"; shift 2 ;;
    --policy-mode) POLICY_MODE="$2"; shift 2 ;;
    --wheelhouse) WHEELHOUSE_DIR="$2"; shift 2 ;;
    --allow-unverified-wheelhouse) ALLOW_UNVERIFIED_WHEELHOUSE=1; shift ;;
    --keep-releases) KEEP_RELEASES="$2"; shift 2 ;;
    --no-start) NO_START=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "${EUID}" -eq 0 ]] || die "This installer must run as root (e.g. sudo ./deploy/linux/install.sh)."
[[ -f "${SOURCE_DIR}/code/pyproject.toml" ]] || die "Invalid source directory '${SOURCE_DIR}': missing code/pyproject.toml."
HELPER="${SOURCE_DIR}/deploy/common/deploy_helpers.py"
[[ -f "${HELPER}" ]] || die "Missing ${HELPER}."

# --- previous install defaults (CLI > install.conf > built-in defaults) ----------------------
conf_get() {  # conf_get FILE KEY -> value (no sourcing: never executes file content)
  [[ -f "$1" ]] || return 0
  sed -n "s/^$2=//p" "$1" | tail -n 1
}
INSTALL_CONF="${CONFIG_DIR}/install.conf"
ENV_FILE="${CONFIG_DIR}/usb-analyzer.env"
INSTALL_DIR="${INSTALL_DIR:-$(conf_get "${INSTALL_CONF}" INSTALL_DIR)}"
INSTALL_DIR="${INSTALL_DIR:-/opt/usb-analyzer}"
DATA_DIR="${DATA_DIR:-$(conf_get "${ENV_FILE}" USB_ANALYZER_DATA_DIR)}"
DATA_DIR="${DATA_DIR:-/var/lib/usb-analyzer}"
LOG_DIR="${LOG_DIR:-$(conf_get "${ENV_FILE}" USB_ANALYZER_LOG_DIR)}"
LOG_DIR="${LOG_DIR:-/var/log/usb-analyzer}"

# Paths are substituted into systemd units and udev-adjacent config: keep them simple + absolute.
validate_dir() {
  local name="$1" value="$2"
  [[ "${value}" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "${name} '${value}' must be an absolute path of [A-Za-z0-9._/-] characters."
  [[ "${value}" != *"/../"* && "${value}" != *"/.." ]] || die "${name} '${value}' must not contain '..'."
  case "${value%/}" in
    ""|/|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/*bin|/usr/lib|/usr/local|/var|/var/lib|/var/log)
      die "${name} '${value}' is a system directory; choose a dedicated sub-directory." ;;
  esac
}
INSTALL_DIR="${INSTALL_DIR%/}"; DATA_DIR="${DATA_DIR%/}"; LOG_DIR="${LOG_DIR%/}"; CONFIG_DIR="${CONFIG_DIR%/}"
validate_dir "--install-dir" "${INSTALL_DIR}"
validate_dir "--data-dir" "${DATA_DIR}"
validate_dir "--log-dir" "${LOG_DIR}"
validate_dir "--config-dir" "${CONFIG_DIR}"
for d in "${DATA_DIR}" "${LOG_DIR}"; do
  case "${d}" in
    /home/*|/root/*|/run/user/*)
      echo "[WARN] '${d}' is under a home directory: units grant it via ReadWritePaths (overriding ProtectHome=read-only), but the service user also needs traverse permission on the parent directories." ;;
  esac
done
case "${INSTALL_DIR}" in "${DATA_DIR}"|"${DATA_DIR}"/*) die "--install-dir must not be inside --data-dir." ;; esac
if [[ -n "${API_PORT}" ]] && ! [[ "${API_PORT}" =~ ^[0-9]+$ && "${API_PORT}" -ge 1 && "${API_PORT}" -le 65535 ]]; then
  die "--api-port must be 1-65535."
fi
if [[ -n "${POLICY_MODE}" && ! "${POLICY_MODE}" =~ ^(enforce|balanced|audit_only)$ ]]; then
  die "Invalid --policy-mode '${POLICY_MODE}': expected enforce, balanced, or audit_only."
fi
[[ "${KEEP_RELEASES}" =~ ^[0-9]+$ && "${KEEP_RELEASES}" -ge 2 ]] || die "--keep-releases must be >= 2."

# --- Python preflight --------------------------------------------------------------------------
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "${PYTHON_BIN}" >/dev/null 2>&1 || die "python3 not found on PATH. Install Python 3.11+ and python3-venv."
REQUIRE_MINOR=""
if [[ -n "${WHEELHOUSE_DIR}" ]]; then
  [[ -d "${WHEELHOUSE_DIR}" ]] || die "Wheelhouse directory does not exist: '${WHEELHOUSE_DIR}'."
  WHEELHOUSE_DIR="$(cd "${WHEELHOUSE_DIR}" && pwd)"
  if [[ -f "${WHEELHOUSE_DIR}/wheelhouse.json" ]]; then
    REQUIRE_MINOR="$("${PYTHON_BIN}" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("python",""))' "${WHEELHOUSE_DIR}/wheelhouse.json")"
  fi
fi
if ! "${PYTHON_BIN}" -I "${HELPER}" preflight ${REQUIRE_MINOR:+--require-minor "${REQUIRE_MINOR}"}; then
  die "Python preflight failed: Python 3.11+ is required${REQUIRE_MINOR:+ (the wheelhouse was built for ${REQUIRE_MINOR})}."
fi
"${PYTHON_BIN}" -c 'import venv, ensurepip' 2>/dev/null || die "Python venv/ensurepip missing (install python3-venv)."

if [[ -n "${WHEELHOUSE_DIR}" ]]; then
  if [[ -f "${WHEELHOUSE_DIR}/SHA256SUMS" ]]; then
    "${PYTHON_BIN}" -I "${HELPER}" verify-manifest --root "${WHEELHOUSE_DIR}" --manifest "${WHEELHOUSE_DIR}/SHA256SUMS" \
      || die "Wheelhouse SHA256SUMS verification failed; refusing to install."
  elif [[ "${ALLOW_UNVERIFIED_WHEELHOUSE}" -eq 1 ]]; then
    echo "[WARN] Installing from an UNVERIFIED wheelhouse (no SHA256SUMS)."
  else
    die "Wheelhouse has no SHA256SUMS (rebuild with build_wheelhouse.sh or pass --allow-unverified-wheelhouse)."
  fi
fi

DIST_INDEX="${SOURCE_DIR}/code/usb_analyzer/api/static/dist/index.html"
if [[ ! -f "${DIST_INDEX}" ]]; then
  echo "[WARN] Frontend bundle missing at '${DIST_INDEX}'."
  if command -v npm >/dev/null 2>&1 && [[ -f "${SOURCE_DIR}/code/frontend/package.json" ]]; then
    echo "[*] Building frontend bundle via npm run build..."
    (
      cd "${SOURCE_DIR}/code/frontend"
      if [[ ! -d "node_modules" ]]; then
        if [[ -f "package-lock.json" ]]; then npm ci; else npm install; fi
      fi
      npm run build
    )
  else
    die "Missing prebuilt frontend '${DIST_INDEX}' and npm is unavailable."
  fi
fi

# --- 1. service account ------------------------------------------------------------------------
getent group "${SERVICE_GROUP}" >/dev/null 2>&1 || { groupadd --system "${SERVICE_GROUP}"; echo "[+] Created system group: ${SERVICE_GROUP}"; }
getent group "${SERVICE_USER}" >/dev/null 2>&1 || { groupadd --system "${SERVICE_USER}"; echo "[+] Created primary group: ${SERVICE_USER}"; }
SUPP_GROUPS="${SERVICE_GROUP}"
if getent group input >/dev/null 2>&1; then
  SUPP_GROUPS="${SERVICE_GROUP},input"
else
  echo "[WARN] System group 'input' not found; evdev access relies solely on the udev ACL."
fi
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  NOLOGIN_BIN="/usr/sbin/nologin"; [[ -x "${NOLOGIN_BIN}" ]] || NOLOGIN_BIN="/sbin/nologin"
  useradd --system --no-create-home --home-dir "${DATA_DIR}" --shell "${NOLOGIN_BIN}" \
    --gid "${SERVICE_USER}" --groups "${SUPP_GROUPS}" "${SERVICE_USER}"
  echo "[+] Created dedicated service user: ${SERVICE_USER} (groups: ${SUPP_GROUPS})"
else
  usermod -aG "${SUPP_GROUPS}" "${SERVICE_USER}"
fi

# --- 2. build the new release while the current services keep running -------------------------
VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${SOURCE_DIR}/code/pyproject.toml" | head -n 1)"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
RELEASES_DIR="${INSTALL_DIR}/releases"
RELEASE="${RELEASES_DIR}/${VERSION:-unknown}-${STAMP}"
mkdir -p "${RELEASES_DIR}"
touch "${INSTALL_DIR}/.usb-analyzer-install"

cleanup_failed_release() { echo "[ERROR] Release build failed; running services were not touched." >&2; rm -rf "${RELEASE}"; }
trap cleanup_failed_release ERR
mkdir -p "${RELEASE}"
cp -a "${SOURCE_DIR}/code" "${RELEASE}/code"
rm -rf "${RELEASE}/code/.venv" "${RELEASE}/code/.pytest_cache" "${RELEASE}/code/.mypy_cache" \
  "${RELEASE}/code/.ruff_cache" "${RELEASE}/code/frontend/node_modules" "${RELEASE}/code/data" \
  "${RELEASE}/code/.env"
find "${RELEASE}/code" -name '__pycache__' -type d -prune -exec rm -rf {} +
mkdir -p "${RELEASE}/deploy"
cp -a "${SOURCE_DIR}/deploy/common" "${RELEASE}/deploy/common"
[[ -d "${SOURCE_DIR}/docs" ]] && cp -a "${SOURCE_DIR}/docs" "${RELEASE}/docs"

"${PYTHON_BIN}" -m venv "${RELEASE}/venv"
if [[ -n "${WHEELHOUSE_DIR}" ]]; then
  "${RELEASE}/venv/bin/python" -m pip install --no-index --find-links "${WHEELHOUSE_DIR}" "usb-analyzer[linux]${VERSION:+==${VERSION}}"
else
  "${RELEASE}/venv/bin/python" -m pip install --disable-pip-version-check "${RELEASE}/code[linux]"
fi
"${RELEASE}/venv/bin/python" -c 'import fastapi, uvicorn, httpx, psutil, pydantic_settings, yara_x, usb_analyzer, usb_analyzer.core.config, usb_analyzer.core.database'
"${RELEASE}/venv/bin/python" -m compileall -q "${RELEASE}/code/usb_analyzer"
chown -R root:"${SERVICE_USER}" "${RELEASE}"
chmod -R u+rwX,g+rX,g-w,o+rX,o-w "${RELEASE}"
trap - ERR
echo "[+] Built release ${RELEASE}"

# --- 3. stage configuration + units (no live writes until backup succeeds) ------------------
mkdir -p "${DATA_DIR}" "${DATA_DIR}/quarantine" "${DATA_DIR}/spool" "${DATA_DIR}/backups" "${LOG_DIR}" "${CONFIG_DIR}"
touch "${DATA_DIR}/.usb-analyzer-data" "${LOG_DIR}/.usb-analyzer-logs"

STAGE_WORK="$(mktemp -d "${RELEASES_DIR}/.staging-${STAMP}.XXXXXX")"
chmod 0700 "${STAGE_WORK}"
LIVE_BACKUP="${STAGE_WORK}/backup"
mkdir -p "${LIVE_BACKUP}"

API_UNIT="${SYSTEMD_DIR}/usb-analyzer-api.service"
MON_UNIT="${SYSTEMD_DIR}/usb-analyzer-monitor.service"
UDEV_RULE="${UDEV_RULES_DIR}/99-usb-analyzer.rules"

HAD_ENV_FILE=0
HAD_INSTALL_CONF=0
HAD_API_UNIT=0
HAD_MON_UNIT=0
HAD_UDEV_RULE=0
[[ -f "${ENV_FILE}" ]] && { cp -a "${ENV_FILE}" "${LIVE_BACKUP}/usb-analyzer.env"; HAD_ENV_FILE=1; }
[[ -f "${INSTALL_CONF}" ]] && { cp -a "${INSTALL_CONF}" "${LIVE_BACKUP}/install.conf"; HAD_INSTALL_CONF=1; }
[[ -f "${API_UNIT}" ]] && { cp -a "${API_UNIT}" "${LIVE_BACKUP}/usb-analyzer-api.service"; HAD_API_UNIT=1; }
[[ -f "${MON_UNIT}" ]] && { cp -a "${MON_UNIT}" "${LIVE_BACKUP}/usb-analyzer-monitor.service"; HAD_MON_UNIT=1; }
[[ -f "${UDEV_RULE}" ]] && { cp -a "${UDEV_RULE}" "${LIVE_BACKUP}/99-usb-analyzer.rules"; HAD_UDEV_RULE=1; }

render() {  # render TEMPLATE DEST
  sed -e "s|@INSTALL_DIR@|${INSTALL_DIR}|g" -e "s|@DATA_DIR@|${DATA_DIR}|g" -e "s|@LOG_DIR@|${LOG_DIR}|g" \
      -e "s|@CONFIG_DIR@|${CONFIG_DIR}|g" -e "s|@SERVICE_USER@|${SERVICE_USER}|g" \
      -e "s|@SERVICE_GROUP@|${SERVICE_GROUP}|g" -e "s|@API_PORT@|${API_PORT:-8000}|g" \
      -e "s|@POLICY_MODE@|${POLICY_MODE:-balanced}|g" "$1" > "$2.tmp"
  if grep -q '@[A-Z_]*@' "$2.tmp"; then rm -f "$2.tmp"; die "Unrendered placeholder in $2"; fi
  mv -f "$2.tmp" "$2"
}
set_env_key() {  # set_env_key TARGET_FILE KEY VALUE  (replace or append in TARGET_FILE)
  local target="$1" k="$2" v="$3" tmp="${target}.tmp"
  awk -v k="${k}" -v v="${v}" 'BEGIN{done=0} $0 ~ "^"k"=" {print k"="v; done=1; next} {print} END{if(!done) print k"="v}' "${target}" > "${tmp}"
  mv -f "${tmp}" "${target}"
}

STAGED_ENV="${STAGE_WORK}/usb-analyzer.env.staged"
STAGED_CONF="${STAGE_WORK}/install.conf.staged"
STAGED_API_UNIT="${STAGE_WORK}/usb-analyzer-api.service.staged"
STAGED_MON_UNIT="${STAGE_WORK}/usb-analyzer-monitor.service.staged"

if [[ "${HAD_ENV_FILE}" -eq 0 ]]; then
  render "${SOURCE_DIR}/deploy/linux/usb-analyzer.env.in" "${STAGED_ENV}"
else
  cp -a "${ENV_FILE}" "${STAGED_ENV}"
  # Explicit CLI choices win and are written back; custom operator paths/subpaths stay intact on upgrade.
  [[ -n "${API_PORT}" ]] && set_env_key "${STAGED_ENV}" USB_ANALYZER_API_PORT "${API_PORT}"
  [[ -n "${POLICY_MODE}" ]] && set_env_key "${STAGED_ENV}" USB_ANALYZER_POLICY_MODE "${POLICY_MODE}"
  if [[ "${DATA_DIR_EXPLICIT}" -eq 1 ]]; then
    set_env_key "${STAGED_ENV}" USB_ANALYZER_DATA_DIR "${DATA_DIR}"
    set_env_key "${STAGED_ENV}" USB_ANALYZER_DATABASE_PATH "${DATA_DIR}/usb_analyzer.db"
    set_env_key "${STAGED_ENV}" USB_ANALYZER_QUARANTINE_DIR "${DATA_DIR}/quarantine"
    set_env_key "${STAGED_ENV}" USB_ANALYZER_SPOOL_DIR "${DATA_DIR}/spool"
    set_env_key "${STAGED_ENV}" USB_ANALYZER_AUTH_TOKEN_PATH "${DATA_DIR}/.api_token"
  else
    grep -q '^USB_ANALYZER_DATA_DIR=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_DATA_DIR "${DATA_DIR}"
    grep -q '^USB_ANALYZER_DATABASE_PATH=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_DATABASE_PATH "${DATA_DIR}/usb_analyzer.db"
    grep -q '^USB_ANALYZER_QUARANTINE_DIR=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_QUARANTINE_DIR "${DATA_DIR}/quarantine"
    grep -q '^USB_ANALYZER_SPOOL_DIR=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_SPOOL_DIR "${DATA_DIR}/spool"
    grep -q '^USB_ANALYZER_AUTH_TOKEN_PATH=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_AUTH_TOKEN_PATH "${DATA_DIR}/.api_token"
  fi
  if [[ "${LOG_DIR_EXPLICIT}" -eq 1 ]]; then
    set_env_key "${STAGED_ENV}" USB_ANALYZER_LOG_DIR "${LOG_DIR}"
  else
    grep -q '^USB_ANALYZER_LOG_DIR=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_LOG_DIR "${LOG_DIR}"
  fi
  grep -q '^USB_ANALYZER_API_HOST=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_API_HOST 127.0.0.1
  grep -q '^USB_ANALYZER_API_PORT=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_API_PORT 8000
  grep -q '^USB_ANALYZER_SERVICE_MANAGED=' "${STAGED_ENV}" || set_env_key "${STAGED_ENV}" USB_ANALYZER_SERVICE_MANAGED true
  if grep -q '^USB_ANALYZER_API_BASE_URL=' "${STAGED_ENV}"; then
    sed -i '/^USB_ANALYZER_API_BASE_URL=/d' "${STAGED_ENV}"
    echo "[*] Removed USB_ANALYZER_API_BASE_URL from staged ${ENV_FILE}: it is derived from API_HOST/API_PORT (prevents port drift)."
  fi
fi

API_HOST="$(conf_get "${STAGED_ENV}" USB_ANALYZER_API_HOST)"
API_PORT="$(conf_get "${STAGED_ENV}" USB_ANALYZER_API_PORT)"
case "${API_HOST}" in 127.0.0.1|localhost) HEALTH_HOST="${API_HOST}" ;; ::1) HEALTH_HOST="[::1]" ;; *) rm -rf "${STAGE_WORK}"; die "USB_ANALYZER_API_HOST must be loopback (got '${API_HOST}')." ;; esac
HEALTH_URL="http://${HEALTH_HOST}:${API_PORT}/api/v1/health"
DB_PATH="${DATA_DIR}/usb_analyzer.db"
TOKEN_PATH="${DATA_DIR}/.api_token"

cat > "${STAGED_CONF}" <<EOF
# Written by deploy/linux/install.sh; read by install.sh (upgrades) and uninstall.sh.
INSTALL_DIR=${INSTALL_DIR}
DATA_DIR=${DATA_DIR}
LOG_DIR=${LOG_DIR}
CONFIG_DIR=${CONFIG_DIR}
SERVICE_USER=${SERVICE_USER}
SERVICE_GROUP=${SERVICE_GROUP}
SYSTEMD_DIR=${SYSTEMD_DIR}
UDEV_RULES_PATH=${UDEV_RULE}
EOF

render "${SOURCE_DIR}/deploy/linux/usb-analyzer-api.service.in" "${STAGED_API_UNIT}"
render "${SOURCE_DIR}/deploy/linux/usb-analyzer-monitor.service.in" "${STAGED_MON_UNIT}"

# --- 4. stop -> backup -> commit staged config -> switch ---------------------------------------
have_systemctl=0; command -v systemctl >/dev/null 2>&1 && have_systemctl=1
stop_services() {
  [[ "${have_systemctl}" -eq 1 ]] || return 0
  systemctl stop usb-analyzer-monitor.service usb-analyzer-api.service >/dev/null 2>&1 || true
}
start_services() {
  [[ "${have_systemctl}" -eq 1 ]] || return 0
  systemctl start usb-analyzer-api.service
  systemctl start usb-analyzer-monitor.service
}
stop_services

SCHEMA_BEFORE="$("${RELEASE}/venv/bin/python" -I "${HELPER}" schema-version --db "${DB_PATH}" | sed -n 's/.*"user_version": \([0-9]*\).*/\1/p')"
BACKUP_PATH="${DATA_DIR}/backups/usb_analyzer_pre_upgrade_${STAMP}.db"
if ! "${RELEASE}/venv/bin/python" -I "${HELPER}" backup-db --db "${DB_PATH}" --dest "${BACKUP_PATH}" --allow-missing; then
  echo "[ERROR] Pre-upgrade backup failed; restarting the previous version unchanged." >&2
  start_services || true
  rm -rf "${RELEASE}" "${STAGE_WORK}"
  exit 1
fi
[[ -f "${BACKUP_PATH}" ]] || BACKUP_PATH=""

PREVIOUS=""
if [[ -L "${INSTALL_DIR}/current" ]]; then
  PREVIOUS="$(readlink -f "${INSTALL_DIR}/current")"
elif [[ -d "${INSTALL_DIR}/code" ]]; then
  # Legacy layout (<install-dir>/code + <install-dir>/.venv): adopt it as a rollback release.
  PREVIOUS="${RELEASES_DIR}/legacy-${STAMP}"
  mkdir -p "${PREVIOUS}"
  mv "${INSTALL_DIR}/code" "${PREVIOUS}/code"
  [[ -d "${INSTALL_DIR}/.venv" ]] && mv "${INSTALL_DIR}/.venv" "${PREVIOUS}/venv"
  echo "[*] Migrated legacy layout into ${PREVIOUS}"
fi

switch_current() {
  ln -sfn "$1" "${INSTALL_DIR}/current.new"
  mv -Tf "${INSTALL_DIR}/current.new" "${INSTALL_DIR}/current"
}

rollback() {
  echo "[ROLLBACK] $1" >&2
  stop_services
  if [[ "${HAD_ENV_FILE}" -eq 1 && -f "${LIVE_BACKUP}/usb-analyzer.env" ]]; then
    cp -a "${LIVE_BACKUP}/usb-analyzer.env" "${ENV_FILE}.rollback"
    mv -f "${ENV_FILE}.rollback" "${ENV_FILE}"
    chown root:"${SERVICE_USER}" "${ENV_FILE}" || true
    chmod 0640 "${ENV_FILE}" || true
  elif [[ "${HAD_ENV_FILE}" -eq 0 ]]; then
    rm -f "${ENV_FILE}"
  fi
  if [[ "${HAD_INSTALL_CONF}" -eq 1 && -f "${LIVE_BACKUP}/install.conf" ]]; then
    cp -a "${LIVE_BACKUP}/install.conf" "${INSTALL_CONF}.rollback"
    mv -f "${INSTALL_CONF}.rollback" "${INSTALL_CONF}"
    chmod 0644 "${INSTALL_CONF}" || true
  elif [[ "${HAD_INSTALL_CONF}" -eq 0 ]]; then
    rm -f "${INSTALL_CONF}"
  fi
  if [[ "${HAD_API_UNIT}" -eq 1 && -f "${LIVE_BACKUP}/usb-analyzer-api.service" ]]; then
    install -m 0644 "${LIVE_BACKUP}/usb-analyzer-api.service" "${API_UNIT}"
  elif [[ "${HAD_API_UNIT}" -eq 0 ]]; then
    rm -f "${API_UNIT}"
  fi
  if [[ "${HAD_MON_UNIT}" -eq 1 && -f "${LIVE_BACKUP}/usb-analyzer-monitor.service" ]]; then
    install -m 0644 "${LIVE_BACKUP}/usb-analyzer-monitor.service" "${MON_UNIT}"
  elif [[ "${HAD_MON_UNIT}" -eq 0 ]]; then
    rm -f "${MON_UNIT}"
  fi
  [[ "${have_systemctl}" -eq 1 ]] && systemctl daemon-reload || true
  if [[ "${HAD_UDEV_RULE}" -eq 1 && -f "${LIVE_BACKUP}/99-usb-analyzer.rules" ]]; then
    install -m 0644 "${LIVE_BACKUP}/99-usb-analyzer.rules" "${UDEV_RULE}"
  elif [[ "${HAD_UDEV_RULE}" -eq 0 ]]; then
    rm -f "${UDEV_RULE}"
  fi
  if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
    udevadm trigger --action=change --subsystem-match=usb --subsystem-match=input || true
  fi
  if [[ -n "${PREVIOUS}" && -d "${PREVIOUS}" ]]; then
    switch_current "${PREVIOUS}"
    echo "[ROLLBACK] 'current' points back to ${PREVIOUS}" >&2
  elif [[ -L "${INSTALL_DIR}/current" ]]; then
    rm -f "${INSTALL_DIR}/current"
  fi
  local schema_now
  schema_now="$("${RELEASE}/venv/bin/python" -I "${HELPER}" schema-version --db "${DB_PATH}" | sed -n 's/.*"user_version": \([0-9]*\).*/\1/p')"
  if [[ -n "${BACKUP_PATH}" && "${schema_now}" != "${SCHEMA_BEFORE}" ]]; then
    "${RELEASE}/venv/bin/python" -I "${HELPER}" restore-db --db "${DB_PATH}" --backup "${BACKUP_PATH}" || true
  fi
  chown -R "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}" "${LOG_DIR}" || true
  if [[ -n "${PREVIOUS}" ]]; then
    start_services || true
    echo "[ROLLBACK] Previous release restarted; new release kept for inspection at ${RELEASE}" >&2
  fi
  rm -rf "${STAGE_WORK}"
  exit 1
}

trap 'rollback "Cutover step failed unexpectedly."' ERR
mv -f "${STAGED_ENV}" "${ENV_FILE}"
chown root:"${SERVICE_USER}" "${ENV_FILE}"
chmod 0640 "${ENV_FILE}"
if [[ "${HAD_ENV_FILE}" -eq 0 ]]; then
  echo "[+] Created configuration ${ENV_FILE}"
fi
mv -f "${STAGED_CONF}" "${INSTALL_CONF}"
chmod 0644 "${INSTALL_CONF}"

switch_current "${RELEASE}"

# --- 5. units + udev (installed from validated staged renders) ---------------------------------
install -m 0644 "${STAGED_API_UNIT}" "${API_UNIT}"
install -m 0644 "${STAGED_MON_UNIT}" "${MON_UNIT}"
chmod 0644 "${API_UNIT}" "${MON_UNIT}"
install -m 0644 "${SOURCE_DIR}/deploy/linux/99-usb-analyzer.rules" "${UDEV_RULE}"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "${API_UNIT}" "${MON_UNIT}" || true
fi
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules
  udevadm trigger --action=change --subsystem-match=usb --subsystem-match=input || true
  udevadm settle --timeout=15 || echo "[WARN] udevadm settle timed out; device permissions may apply a moment later."
fi
[[ "${have_systemctl}" -eq 1 ]] && systemctl daemon-reload
trap - ERR

# --- 6. migrate + token with the new code (writers are stopped) --------------------------------
if ! env PYTHONPATH="${RELEASE}/code" USB_ANALYZER_DATA_DIR="${DATA_DIR}" USB_ANALYZER_DATABASE_PATH="${DB_PATH}" \
  USB_ANALYZER_QUARANTINE_DIR="${DATA_DIR}/quarantine" USB_ANALYZER_LOG_DIR="${LOG_DIR}" \
  USB_ANALYZER_SPOOL_DIR="${DATA_DIR}/spool" USB_ANALYZER_AUTH_TOKEN_PATH="${TOKEN_PATH}" \
  "${RELEASE}/venv/bin/python" - <<'PY'
import json
import sys

from usb_analyzer.core.config import clear_settings_cache, get_settings
from usb_analyzer.core.database import EventStore
from usb_analyzer.service import ensure_api_token

clear_settings_cache()
cfg = get_settings()
ensure_api_token(cfg.auth_token_path)
store = EventStore(cfg.database_path)
ok, integrity = store.integrity_check()
version = store.get_schema_version()
chain = store.verify_chain()
print("[DB-READY]   ", json.dumps({"path": str(cfg.database_path), "schema_version": version,
      "integrity": integrity, "hash_chain_valid": chain["valid"], "checked_events": chain["checked_count"]}))
if not ok or version < 4:
    sys.exit(2)
PY
then
  rollback "Database migration/integrity verification failed."
fi

chown -R "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}" "${LOG_DIR}"
chmod 0750 "${DATA_DIR}" "${DATA_DIR}/quarantine" "${DATA_DIR}/spool" "${DATA_DIR}/backups" "${LOG_DIR}"
[[ -f "${TOKEN_PATH}" ]] && chmod 0600 "${TOKEN_PATH}"
chown root:root "${INSTALL_DIR}"
chmod 0755 "${INSTALL_DIR}" "${RELEASES_DIR}"

# --- 7. start + health -------------------------------------------------------------------------
if [[ "${have_systemctl}" -eq 1 ]]; then
  systemctl enable usb-analyzer-api.service usb-analyzer-monitor.service >/dev/null
  if [[ "${NO_START}" -eq 0 ]]; then
    SINCE="$(date +%s)"
    start_services || rollback "systemctl start failed."
    echo "[*] Waiting for ${HEALTH_URL} and the monitor heartbeat..."
    if ! "${RELEASE}/venv/bin/python" -I "${HELPER}" check-health --url "${HEALTH_URL}" --timeout "${HEALTH_TIMEOUT}" \
         --db "${DB_PATH}" --since "${SINCE}" --heartbeat-timeout "${HEALTH_TIMEOUT}"; then
      echo "[ERROR] Health check failed; see 'journalctl -u usb-analyzer-api -u usb-analyzer-monitor -n 100' and ${LOG_DIR}." >&2
      rollback "New release failed its health check."
    fi
    echo "[+] API healthy and monitor heartbeat fresh."
  fi
else
  echo "[WARN] systemctl not found; units rendered to ${SYSTEMD_DIR} but not enabled/started."
fi

# --- 8. prune old releases (keep current + previous) -------------------------------------------
CURRENT_REAL="$(readlink -f "${INSTALL_DIR}/current")"
mapfile -t ALL_RELEASES < <(find "${RELEASES_DIR}" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | cut -d' ' -f2-)
kept=0
for rel in "${ALL_RELEASES[@]}"; do
  if [[ "${rel}" == "${CURRENT_REAL}" || "${rel}" == "${PREVIOUS}" || "${kept}" -lt "${KEEP_RELEASES}" ]]; then
    kept=$((kept + 1))
    continue
  fi
  rm -rf -- "${rel}"
  echo "[*] Pruned old release ${rel}"
done
rm -rf "${STAGE_WORK}"

echo "[OK] USB Analyzer ${VERSION} installed."
echo "     Install dir : ${INSTALL_DIR} (current -> ${CURRENT_REAL})"
echo "     Data dir    : ${DATA_DIR}"
echo "     Log dir     : ${LOG_DIR}"
echo "     Config file : ${ENV_FILE}"
echo "     API         : ${HEALTH_URL%/api/v1/health}"
echo "     Dashboard   : mint a one-time launch URL (never visit the bare URL; it cannot create a session):"
echo "                   sudo -u ${SERVICE_USER} ${INSTALL_DIR}/current/venv/bin/python -c 'import os,subprocess,sys; env=os.environ.copy(); fh=open(sys.argv[1],encoding=\"utf-8\"); [env.__setitem__(k.strip(), (lambda v: v[1:-1] if len(v)>=2 and v[0]==v[-1] and v[0] in \"\\x27\\x22\" else v)(v.strip())) for l in fh if l.strip() and not l.lstrip().startswith(\"#\") and \"=\" in l for k,v in [l.split(\"=\",1)]]; fh.close(); sys.exit(subprocess.call([sys.argv[2],\"launch-url\"],env=env))' \"${ENV_FILE}\" \"${INSTALL_DIR}/current/venv/bin/usb-analyzer\""
echo "                   then open the printed ${HEALTH_URL%/api/v1/health}/#launch=... URL in the desktop browser within its TTL."
echo "     Notice      : validate udev/sysfs/evdev permissions on target hardware via /api/v1/capabilities."
