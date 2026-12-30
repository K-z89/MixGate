#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"
BIN_PATH="/usr/local/bin/mixgate-master"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
DATA_DIR="${MIXGATE_DATA_DIR:-/var/lib/mixgate}"
ENV_FILE="/etc/mixgate/master.env"
CONFIG_ENV_FILE="/etc/mixgate/config.env"
SERVICE_NAME="mixgate.service"
BOT_DIR="/opt/mixgate-bot"
BOT_SERVICE_FILE="/etc/systemd/system/mixgate-bot.service"
NODE_DATA_DIR="/var/lib/mixgate/node_mix"
NODE_LEGACY_CRED_DIR="/etc/mixgate/node_mix"
APPLY_UPDATE_HELPER="/usr/local/libexec/mixgate-apply-update"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

log_info() { printf "${CYAN}[MixGate]${RESET} %s\n" "$1"; }
log_ok() { printf "${GREEN}[OK]${RESET} %s\n" "$1"; }
log_warn() { printf "${YELLOW}[WARN]${RESET} %s\n" "$1"; }
log_err() { printf "${RED}[ERROR]${RESET} %s\n" "$1" >&2; }

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    log_err "mix must be run as root."
    exit 1
  fi
}

detect_arch() {
  local m
  m="$(uname -m)"
  case "${m}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv7) echo "armv7" ;;
    *)
      log_err "Unsupported architecture: ${m}"
      exit 1
      ;;
  esac
}

is_port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"
    return $?
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tln 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$"
    return $?
  fi
  return 1
}

pick_random_port() {
  local attempt port excluded skip
  for attempt in $(seq 1 200); do
    port="$(( (RANDOM * 32768 + RANDOM) % 50001 + 10000 ))"
    skip=0
    for excluded in "$@"; do
      if [[ -n "${excluded}" && "${port}" -eq "${excluded}" ]]; then
        skip=1
      fi
    done
    if [[ "${skip}" -eq 0 ]] && ! is_port_in_use "${port}"; then
      echo "${port}"
      return 0
    fi
  done
  echo "0"
}

validate_new_port_input() {
  local val="$1"
  if [[ ! "${val}" =~ ^[0-9]+$ ]] || (( val < 1024 || val > 65535 )); then
    return 1
  fi
  if [[ "${val}" -eq 80 || "${val}" -eq 443 ]]; then
    return 1
  fi
  if is_port_in_use "${val}"; then
    return 1
  fi
  return 0
}
get_env_port() {
  local key="$1"
  if [[ -f "${ENV_FILE}" ]]; then
    grep -E "^${key}=" "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true
  fi
}

get_current_control_port() {
  get_env_port "MIXGATE_CONTROL_PORT"
}

resolve_local_node_data_dir() {
  if [[ -f "${NODE_LEGACY_CRED_DIR}/agent.json" ]]; then
    printf "%s" "${NODE_LEGACY_CRED_DIR}"
  else
    printf "%s" "${NODE_DATA_DIR}"
  fi
}

set_env_value() {
  local file="$1"
  local key="$2"
  local value="$3"
  local tmp_file
  mkdir -p "$(dirname "${file}")"
  tmp_file="$(mktemp)"
  if [[ -f "${file}" ]]; then
    grep -v -E "^${key}=" "${file}" > "${tmp_file}" || true
  fi
  printf "%s=%s\n" "${key}" "${value}" >> "${tmp_file}"
  if [[ -f "${file}" ]]; then
    cat "${tmp_file}" > "${file}"
  else
    install -m 0640 "${tmp_file}" "${file}"
    if id -u mixgate >/dev/null 2>&1; then
      chown mixgate:mixgate "${file}" || true
    fi
  fi
  rm -f "${tmp_file}"
}

sync_local_agent_control_port() {
  local port="$1"
  local dir agent_file tmp_file
  for dir in "${NODE_DATA_DIR}" "${NODE_LEGACY_CRED_DIR}"; do
    agent_file="${dir}/agent.json"
    if [[ -f "${agent_file}" ]]; then
      tmp_file="$(mktemp)"
      sed -E "s/\"control_port\"[[:space:]]*:[[:space:]]*[0-9]+/\"control_port\": ${port}/" "${agent_file}" > "${tmp_file}"
      cat "${tmp_file}" > "${agent_file}"
      rm -f "${tmp_file}"
      log_ok "Updated local agent.json control_port in ${dir}."
    fi
  done
}

update_control_port_firewall() {
  local old_port="$1"
  local new_port="$2"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
    ufw allow "${new_port}/tcp" >/dev/null 2>&1 || log_warn "Could not allow control port ${new_port}/tcp in ufw; open it manually."
    if [[ "${old_port}" =~ ^[0-9]+$ && "${old_port}" != "${new_port}" ]]; then
      ufw delete allow "${old_port}/tcp" >/dev/null 2>&1 || true
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${new_port}/tcp" >/dev/null 2>&1 || log_warn "Could not allow control port ${new_port}/tcp in firewalld; open it manually."
    if [[ "${old_port}" =~ ^[0-9]+$ && "${old_port}" != "${new_port}" ]]; then
      firewall-cmd --permanent --remove-port="${old_port}/tcp" >/dev/null 2>&1 || true
    fi
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

ensure_local_node_unit_data_dir() {
  local unit_file="/etc/systemd/system/node_mix.service"
  local resolved current tmp_file
  if [[ ! -f "${unit_file}" ]]; then
    return 0
  fi
  resolved="$(resolve_local_node_data_dir)"
  current="$(grep -E '^ExecStart=' "${unit_file}" | tail -n 1 | sed -n -E 's/.*--data-dir[[:space:]]+([^[:space:]]+).*/\1/p' || true)"
  if [[ "${current}" == "${NODE_DATA_DIR}" || "${current}" == "${NODE_LEGACY_CRED_DIR}" ]]; then
    if [[ "${current}" != "${resolved}" ]]; then
      tmp_file="$(mktemp)"
      sed -E "s|--data-dir[[:space:]]+${current}|--data-dir ${resolved}|" "${unit_file}" > "${tmp_file}"
      cat "${tmp_file}" > "${unit_file}"
      rm -f "${tmp_file}"
      systemctl daemon-reload || true
      log_ok "Local node_mix.service data dir set to ${resolved}."
    fi
  fi
}


get_current_db_type() {
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    local val
    val="$(grep -E '^DB_TYPE=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    if [[ -n "${val}" ]]; then
      echo "${val}"
      return 0
    fi
  fi
  echo "sqlite"
}

get_current_db_dsn() {
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    local val
    val="$(grep -E '^DB_DSN=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    if [[ -n "${val}" ]]; then
      echo "${val}"
      return 0
    fi
  fi
  echo "${DATA_DIR}/mixgate.db"
}

is_valid_non_loopback_ipv4() {
  local ip="$1"
  if [[ ! "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    return 1
  fi
  local IFS='.'
  local -a octets
  read -r -a octets <<< "${ip}"
  for o in "${octets[@]}"; do
    if (( o < 0 || o > 255 )); then
      return 1
    fi
  done
  if [[ "${octets[0]}" == "127" || "${ip}" == "0.0.0.0" ]]; then
    return 1
  fi
  return 0
}

detect_public_ipv4() {
  local cand="" ep=""
  for ep in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com"; do
    cand="$(curl -4 -fsSL --max-time 3 "${ep}" 2>/dev/null | tr -d '[:space:]' || true)"
    if is_valid_non_loopback_ipv4 "${cand}"; then
      printf "%s" "${cand}"
      return 0
    fi
  done
  if command -v ip >/dev/null 2>&1; then
    cand="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    if is_valid_non_loopback_ipv4 "${cand}"; then
      printf "%s" "${cand}"
      return 0
    fi
  fi
  for cand in $(hostname -I 2>/dev/null || true); do
    if is_valid_non_loopback_ipv4 "${cand}"; then
      printf "%s" "${cand}"
      return 0
    fi
  done
  return 0
}

run_master_cli() {
  local cur_type cur_dsn pub_ip="" ctrl_port=""
  cur_type="$(get_current_db_type)"
  cur_dsn="$(get_current_db_dsn)"
  if [[ -f "${ENV_FILE}" ]]; then
    pub_ip="$(grep -E '^MIXGATE_PUBLIC_IP=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    ctrl_port="$(get_current_control_port)"
  fi
  if [[ "${ctrl_port}" =~ ^[0-9]+$ ]]; then
    DB_TYPE="${cur_type}" DB_DSN="${cur_dsn}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" MIXGATE_PUBLIC_IP="${pub_ip}" MIXGATE_CONTROL_PORT="${ctrl_port}" "${BIN_PATH}" "$@"
  else
    DB_TYPE="${cur_type}" DB_DSN="${cur_dsn}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" MIXGATE_PUBLIC_IP="${pub_ip}" "${BIN_PATH}" "$@"
  fi
}

generate_random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 12
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

install_local_postgres_for_migration() {
  log_info "Installing and configuring local PostgreSQL..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-contrib
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q postgresql-server postgresql-contrib
    postgresql-setup --initdb || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q postgresql-server postgresql-contrib
    postgresql-setup initdb || true
  else
    log_err "Automatic PostgreSQL install unsupported on this OS."
    return 1
  fi
  systemctl enable --now postgresql
  local pg_pass
  pg_pass="$(generate_random_password)"
  su - postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='mixgate'\"" | grep -q 1 || \
    su - postgres -c "psql -c \"CREATE USER mixgate WITH PASSWORD '${pg_pass}';\""
  su - postgres -c "psql -c \"ALTER USER mixgate WITH PASSWORD '${pg_pass}';\"" >/dev/null
  su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='mixgate'\"" | grep -q 1 || \
    su - postgres -c "psql -c \"CREATE DATABASE mixgate OWNER mixgate;\""
  su - postgres -c "psql -c \"GRANT ALL PRIVILEGES ON DATABASE mixgate TO mixgate;\"" >/dev/null
  TARGET_DB_DSN="postgres://mixgate:${pg_pass}@127.0.0.1:5432/mixgate?sslmode=disable"
  log_ok "Local PostgreSQL ready."
}

ensure_mixgate_user() {
  if ! getent group mixgate >/dev/null 2>&1; then
    groupadd --system mixgate
  fi
  if ! id -u mixgate >/dev/null 2>&1; then
    useradd --system --gid mixgate --no-create-home --shell /usr/sbin/nologin mixgate
  fi
  local grp
  for grp in systemd-journal adm; do
    if getent group "${grp}" >/dev/null 2>&1; then
      usermod -aG "${grp}" mixgate >/dev/null 2>&1 || true
    fi
  done
}

configure_mixgate_polkit() {
  local rules_dir="/etc/polkit-1/rules.d"
  local rules_file="${rules_dir}/50-mixgate-bot.rules"
  if [[ ! -d "${rules_dir}" ]]; then
    return 0
  fi
  cat > "${rules_file}" <<'EOF'
polkit.addRule(function(action, subject) {
    if (subject.user !== "mixgate") {
        return polkit.Result.NOT_HANDLED;
    }
    var unit = action.lookup("unit");
    if (action.id === "org.freedesktop.systemd1.manage-units" && unit === "mixgate-bot.service") {
        var verb = action.lookup("verb");
        if (verb === "start" || verb === "stop" || verb === "restart") {
            return polkit.Result.YES;
        }
    }
    if (action.id === "org.freedesktop.systemd1.manage-unit-files" && unit === "mixgate-bot.service") {
        var verb = action.lookup("verb");
        if (verb === "enable" || verb === "disable" || !verb) {
            return polkit.Result.YES;
        }
    }
    return polkit.Result.NOT_HANDLED;
});
EOF
  chown root:root "${rules_file}"
  chmod 0644 "${rules_file}"
}

patch_mixgate_service_capabilities() {
  local svc_path="/etc/systemd/system/${SERVICE_NAME}"
  if [[ ! -f "${svc_path}" ]]; then
    return 0
  fi
  local tmp_unit
  tmp_unit="$(mktemp)"
  grep -vE '^(CapabilityBoundingSet=|NoNewPrivileges=(true|yes)|ProtectSystem=)' "${svc_path}" > "${tmp_unit}" || true
  if ! grep -q '^UMask=' "${tmp_unit}"; then
    sed -i '/^\[Service\]$/a UMask=0027' "${tmp_unit}"
  fi
  if ! grep -q '^KillMode=' "${tmp_unit}"; then
    sed -i '/^\[Service\]$/a KillMode=mixed' "${tmp_unit}"
  fi
  if ! cmp -s "${tmp_unit}" "${svc_path}"; then
    cat "${tmp_unit}" > "${svc_path}"
    chown root:root "${svc_path}"
    chmod 0644 "${svc_path}"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload || true
    fi
    log_ok "Patched ${SERVICE_NAME}: removed settings that block the sudo update helper (CapabilityBoundingSet/NoNewPrivileges/ProtectSystem)."
  fi
  rm -f "${tmp_unit}"
}

ensure_sudo_present() {
  if command -v sudo >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
    return 0
  fi
  log_warn "sudo or curl is missing; the panel cannot run the privileged update helper without them. Attempting to install..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo curl ca-certificates || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q sudo curl ca-certificates || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q sudo curl ca-certificates || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache sudo curl ca-certificates || true
  fi
  if ! command -v sudo >/dev/null 2>&1; then
    log_warn "sudo is still missing. Install the sudo package manually, then run: mix refresh-update-helper"
  fi
}

refresh_update_helper() {
  ensure_mixgate_user
  ensure_sudo_present
  mkdir -p "${DATA_DIR}/tmp"
  find "${DATA_DIR}" -path "${DATA_DIR}/node_mix" -prune -o -exec chown -h mixgate:mixgate {} + 2>/dev/null || true
  chown mixgate:mixgate "${DATA_DIR}" "${DATA_DIR}/tmp" || true
  chmod 0700 "${DATA_DIR}" "${DATA_DIR}/tmp" || true
  install_apply_update_helper
  configure_mixgate_sudoers
  configure_mixgate_polkit
  patch_mixgate_service_capabilities
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
  log_ok "Privileged update helper, sudoers rule and service unit refreshed for in-panel updates."
}

install_apply_update_helper() {
  ensure_mixgate_user
  mkdir -p /usr/local/libexec "${DATA_DIR}/tmp"
  chown mixgate:mixgate "${DATA_DIR}/tmp"
  chmod 0700 "${DATA_DIR}/tmp"
  local tmp_helper
  tmp_helper="$(mktemp /usr/local/libexec/.mixgate-apply-update.XXXXXX)"
  printf '%s\n' '#!/usr/bin/env bash' > "${tmp_helper}"
  cat >> "${tmp_helper}" <<'EOF'
set -euo pipefail
umask 077
TARGET_BIN="/usr/local/bin/mixgate-master"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
HELPER_PATH="/usr/local/libexec/mixgate-apply-update"
MODE="apply"
TAG=""
if [[ "${1:-}" == "--watchdog" ]]; then
  MODE="watchdog"
  TAG="${2:-}"
  if [[ $# -ne 2 ]]; then
    echo "usage: mixgate-apply-update <release-tag>" >&2
    exit 1
  fi
elif [[ $# -eq 1 ]]; then
  TAG="$1"
else
  echo "usage: mixgate-apply-update <release-tag>" >&2
  exit 1
fi
if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
  echo "invalid release tag" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "must run as root" >&2
  exit 1
fi
resolve_data_dir() {
  local candidate=""
  if [[ -f /etc/mixgate/master.env ]]; then
    candidate="$(grep -E '^MIXGATE_DATA_DIR=' /etc/mixgate/master.env | tail -n 1 | cut -d= -f2- || true)"
  fi
  if [[ "${candidate}" =~ ^/[A-Za-z0-9._/-]+$ && "${candidate}" != *".."* ]]; then
    printf "%s" "${candidate}"
  else
    printf "%s" "/var/lib/mixgate"
  fi
}
DATA_DIR="$(resolve_data_dir)"
current_version() {
  if [[ -x "${TARGET_BIN}" ]]; then
    "${TARGET_BIN}" version 2>/dev/null | awk '{print $2}' || true
  fi
}
write_status() {
  local state="$1"
  local message="$2"
  local code="${3:-}"
  local remediation="${4:-}"
  local status_file="${DATA_DIR}/update-status.json"
  local tmp_status=""
  mkdir -p "${DATA_DIR}" 2>/dev/null || return 0
  tmp_status="$(mktemp "${DATA_DIR}/.update-status.XXXXXX" 2>/dev/null || true)"
  if [[ -z "${tmp_status}" ]]; then
    return 0
  fi
  local err_text=""
  if [[ "${state}" == "failed" || "${state}" == "rolled_back" ]]; then
    err_text="${message}"
  fi
  printf '{"state":"%s","target_version":"%s","current_version":"%s","message":"%s","error":"%s","code":"%s","remediation":"%s","updated_at":"%s"}\n' "${state}" "${TAG}" "$(current_version)" "${message}" "${err_text}" "${code}" "${remediation}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${tmp_status}" || true
  chmod 0600 "${tmp_status}" 2>/dev/null || true
  if id -u mixgate >/dev/null 2>&1; then
    chown mixgate:mixgate "${tmp_status}" 2>/dev/null || true
  fi
  mv -f "${tmp_status}" "${status_file}" 2>/dev/null || rm -f "${tmp_status}"
}
service_main_pid() {
  systemctl show -p MainPID --value mixgate.service 2>/dev/null || true
}
wait_healthy() {
  local want_tag="$1"
  local deadline=$((SECONDS + 90))
  local stable=0
  local last_pid=""
  local pid=""
  local ver=""
  while (( SECONDS < deadline )); do
    if systemctl is-active --quiet mixgate.service 2>/dev/null; then
      ver="$(current_version)"
      pid="$(service_main_pid)"
      if [[ -n "${pid}" && "${pid}" != "0" && ( -z "${want_tag}" || "${ver}" == "${want_tag}" ) ]]; then
        if [[ "${pid}" == "${last_pid}" ]]; then
          stable=$((stable + 1))
        else
          stable=1
          last_pid="${pid}"
        fi
        if (( stable >= 3 )); then
          return 0
        fi
      else
        stable=0
        last_pid=""
      fi
    else
      stable=0
      last_pid=""
    fi
    sleep 2
  done
  return 1
}
restore_backups() {
  if [[ -f "${TARGET_BIN}.bak" ]]; then
    cp -f -- "${TARGET_BIN}.bak" "${TARGET_BIN}.rollback"
    chown root:root "${TARGET_BIN}.rollback"
    chmod 0755 "${TARGET_BIN}.rollback"
    mv -f -- "${TARGET_BIN}.rollback" "${TARGET_BIN}"
  fi
  if [[ -f "${CLI_PATH}.bak" ]]; then
    cp -f -- "${CLI_PATH}.bak" "${CLI_PATH}.rollback"
    chown root:root "${CLI_PATH}.rollback"
    chmod 0755 "${CLI_PATH}.rollback"
    mv -f -- "${CLI_PATH}.rollback" "${CLI_PATH}"
    ln -sf "${CLI_PATH}" "${CLI_ALIAS}"
  fi
}
if [[ "${MODE}" == "watchdog" ]]; then
  write_status "restarting" "watchdog restarting mixgate.service on ${TAG}"
  systemctl restart mixgate.service || true
  if wait_healthy "${TAG}"; then
    write_status "succeeded" "panel updated to ${TAG} and is healthy"
    echo "mixgate update to ${TAG} healthy"
    exit 0
  fi
  echo "mixgate update to ${TAG} failed health check; rolling back" >&2
  restore_backups
  systemctl restart mixgate.service || true
  if wait_healthy ""; then
    write_status "rolled_back" "panel update to ${TAG} failed its health check and the previous binary was restored" "rolled_back" "mix update ${TAG}"
  else
    write_status "failed" "panel update to ${TAG} failed its health check and rollback did not become healthy; check journalctl -u mixgate -n 100" "rolled_back" "mix update ${TAG}"
  fi
  exit 1
fi
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  armv7l|armv7) ARCH="armv7" ;;
  *)
    echo "unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac
ASSET="mixgate-master-linux-${ARCH}"
BASE_URL="https://github.com/Mrzinex/MixGate/releases/download/${TAG}"
TMP_DIR="$(mktemp -d /root/.mixgate-apply-update.XXXXXX)"
chmod 0700 "${TMP_DIR}"
trap 'rm -rf -- "${TMP_DIR}"' EXIT
write_status "downloading" "privileged helper downloading ${TAG}"
curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 600 -o "${TMP_DIR}/checksums.txt" "${BASE_URL}/checksums.txt"
curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 600 -o "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"
curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 120 -o "${TMP_DIR}/mix.sh" "${BASE_URL}/mix.sh"
if [[ ! -s "${TMP_DIR}/${ASSET}" || ! -s "${TMP_DIR}/checksums.txt" || ! -s "${TMP_DIR}/mix.sh" ]]; then
  echo "downloaded release files are empty" >&2
  write_status "failed" "downloaded release files for ${TAG} are empty" "download_failed" "mix update ${TAG}"
  exit 1
fi
ASSET_LINE="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?${ASSET}$" "${TMP_DIR}/checksums.txt" | head -n 1 || true)"
MIX_LINE="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?mix\.sh$" "${TMP_DIR}/checksums.txt" | head -n 1 || true)"
if [[ -z "${ASSET_LINE}" || -z "${MIX_LINE}" ]]; then
  echo "checksum missing for ${ASSET} or mix.sh" >&2
  write_status "failed" "checksum missing for ${ASSET} or mix.sh in ${TAG}" "checksum_failed" "mix update ${TAG}"
  exit 1
fi
(cd "${TMP_DIR}" && printf '%s\n%s\n' "${ASSET_LINE}" "${MIX_LINE}" | sha256sum -c - >/dev/null)
ELF_MAGIC="$(od -An -tx1 -N4 -- "${TMP_DIR}/${ASSET}" | tr -d ' \n\r\t')"
if [[ "${ELF_MAGIC}" != "7f454c46" ]]; then
  echo "downloaded binary is not a valid ELF executable" >&2
  write_status "failed" "downloaded binary for ${TAG} is not a valid ELF executable" "verify_failed" "mix update ${TAG}"
  exit 1
fi
if ! head -n 1 "${TMP_DIR}/mix.sh" | grep -q '^#!/'; then
  echo "downloaded mix.sh has no shebang" >&2
  exit 1
fi
bash -n "${TMP_DIR}/mix.sh"
chmod 0755 "${TMP_DIR}/${ASSET}"
DOWNLOADED_VERSION="$("${TMP_DIR}/${ASSET}" version 2>/dev/null | awk '{print $2}' || true)"
if [[ "${DOWNLOADED_VERSION}" != "${TAG}" ]]; then
  echo "downloaded binary reports ${DOWNLOADED_VERSION:-unknown}, want ${TAG}" >&2
  write_status "failed" "downloaded binary reports ${DOWNLOADED_VERSION:-unknown} instead of ${TAG}; nothing was changed" "verify_failed" "mix update ${TAG}"
  exit 1
fi
write_status "verifying" "privileged helper verified ${TAG}; installing"
if [[ -f "${TARGET_BIN}" ]]; then
  cp -f -- "${TARGET_BIN}" "${TARGET_BIN}.bak"
  chown root:root "${TARGET_BIN}.bak"
  chmod 0755 "${TARGET_BIN}.bak"
fi
if [[ -f "${CLI_PATH}" ]]; then
  cp -f -- "${CLI_PATH}" "${CLI_PATH}.bak"
  chown root:root "${CLI_PATH}.bak"
  chmod 0755 "${CLI_PATH}.bak"
fi
TMP_DEST="/usr/local/bin/.mixgate-master.apply.$$"
CLI_TMP_DEST="/usr/local/bin/.mix.apply.$$"
trap 'rm -rf -- "${TMP_DIR}"; rm -f -- "${TMP_DEST}" "${CLI_TMP_DEST}"' EXIT
install -o root -g root -m 0755 -- "${TMP_DIR}/${ASSET}" "${TMP_DEST}"
mv -f -- "${TMP_DEST}" "${TARGET_BIN}"
install -o root -g root -m 0755 -- "${TMP_DIR}/mix.sh" "${CLI_TMP_DEST}"
mv -f -- "${CLI_TMP_DEST}" "${CLI_PATH}"
ln -sf "${CLI_PATH}" "${CLI_ALIAS}"
trap 'rm -rf -- "${TMP_DIR}"' EXIT
if ! "${CLI_PATH}" refresh-update-helper; then
  echo "refreshing privileged update helper and sudoers failed; rolling back binary and mix CLI" >&2
  restore_backups
  write_status "rolled_back" "refreshing the privileged update helper or sudoers failed for ${TAG}; previous binary and mix CLI restored" "rolled_back" "mix update ${TAG}"
  exit 1
fi
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet mixgate.service 2>/dev/null; then
  if command -v systemd-run >/dev/null 2>&1; then
    WATCHDOG_UNIT="mixgate-update-watchdog-$(date +%s)"
    if systemd-run --unit="${WATCHDOG_UNIT}" --collect --on-active=8s "${HELPER_PATH}" --watchdog "${TAG}" >/dev/null 2>&1; then
      write_status "restarting" "watchdog will restart mixgate.service on ${TAG} and roll back if unhealthy"
      echo "MIXGATE_UPDATE_RESTART_SCHEDULED ${TAG}"
      exit 0
    fi
    echo "systemd-run watchdog scheduling failed; falling back to direct restart without health rollback" >&2
  fi
  write_status "restarting" "restarting mixgate.service on ${TAG} without watchdog health rollback"
  systemctl --no-block restart mixgate.service
else
  write_status "succeeded" "panel binary updated to ${TAG}; mixgate.service was not active so no restart was scheduled"
fi
EOF
  chown root:root "${tmp_helper}"
  chmod 0755 "${tmp_helper}"
  mv -f "${tmp_helper}" "${APPLY_UPDATE_HELPER}"
  chown root:root "${APPLY_UPDATE_HELPER}"
  chmod 0755 "${APPLY_UPDATE_HELPER}"
}

configure_mixgate_sudoers() {
  local sudoers_file="/etc/sudoers.d/mixgate"
  local stale_sudoers_file="/etc/sudoers.d/mixgate-update"
  local tmp_sudoers nginx_bin systemctl_bin
  if [[ ! -d /etc/sudoers.d ]] || ! command -v visudo >/dev/null 2>&1; then
    log_warn "sudoers.d or visudo unavailable; skipping /etc/sudoers.d/mixgate. Web UI updates may fail until you run 'mix' -> Option 2 (Install / Update) once as root to refresh the privileged update helper and sudoers rule."
    return 0
  fi
  nginx_bin="$(command -v nginx 2>/dev/null || echo /usr/sbin/nginx)"
  systemctl_bin="$(command -v systemctl 2>/dev/null || echo /bin/systemctl)"
  tmp_sudoers="$(mktemp /etc/sudoers.d/.mixgate.XXXXXX)"
  cat > "${tmp_sudoers}" <<EOF
Defaults:mixgate !requiretty
mixgate ALL=(root) NOPASSWD: ${nginx_bin} -t, ${systemctl_bin} reload nginx, ${systemctl_bin} start mixgate-bot, ${systemctl_bin} stop mixgate-bot, ${systemctl_bin} restart mixgate-bot, ${systemctl_bin} enable mixgate-bot, ${systemctl_bin} disable mixgate-bot, ${systemctl_bin} daemon-reload, ${APPLY_UPDATE_HELPER} v[0-9]*
EOF
  chown root:root "${tmp_sudoers}"
  chmod 0440 "${tmp_sudoers}"
  if ! visudo -cf "${tmp_sudoers}" >/dev/null 2>&1; then
    rm -f "${tmp_sudoers}"
    log_warn "Failed to validate sudoers rules for mixgate; keeping existing /etc/sudoers.d/mixgate unchanged."
    return 0
  fi
  mv -f "${tmp_sudoers}" "${sudoers_file}"
  chown root:root "${sudoers_file}"
  chmod 0440 "${sudoers_file}"
  if ! visudo -cf "${sudoers_file}" >/dev/null 2>&1; then
    rm -f "${sudoers_file}"
    log_warn "Installed sudoers rules for mixgate failed validation; removed /etc/sudoers.d/mixgate. Run 'mix' -> Option 2 (Install / Update) once as root to refresh the privileged update helper and sudoers rule."
    return 0
  fi
  rm -f "${stale_sudoers_file}"
}

install_bot_prerequisites() {
  if command -v python3 >/dev/null 2>&1 && python3 -c "import venv, ensurepip" >/dev/null 2>&1; then
    return 0
  fi
  log_info "Installing Python 3 prerequisites for Telegram Sales Bot..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq || true
    local py_minor=""
    if command -v python3 >/dev/null 2>&1; then
      py_minor="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
    fi
    if [[ -n "${py_minor}" && "${py_minor}" =~ ^3\.[0-9]+$ ]]; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv "python${py_minor}-venv" python3-pip || \
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip || true
    else
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-pip || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 python3-pip || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 py3-pip || true
  else
    log_warn "No supported package manager found to pre-install python3-venv."
  fi
}

write_bot_systemd_unit() {
  ensure_mixgate_user
  mkdir -p "${BOT_DIR}/data/.matplotlib"
  chown -R mixgate:mixgate "${BOT_DIR}"
  cat > "${BOT_SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Sales Bot
After=network-online.target
Wants=network-online.target
ConditionPathExists=${BOT_DIR}/main.py

[Service]
Type=simple
User=mixgate
Group=mixgate
PrivateTmp=true
ProtectHome=true
NoNewPrivileges=true
UMask=0027
WorkingDirectory=${BOT_DIR}
EnvironmentFile=${BOT_DIR}/.env
ExecStart=${BOT_DIR}/.venv/bin/python ${BOT_DIR}/main.py
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
Environment=MPLCONFIGDIR=${BOT_DIR}/data/.matplotlib

[Install]
WantedBy=multi-user.target
EOF
  chown root:root "${BOT_SERVICE_FILE}"
  chmod 0644 "${BOT_SERVICE_FILE}"
}

prepare_bot_environment() {
  ensure_local_node_unit_data_dir
  install_bot_prerequisites
  write_bot_systemd_unit
  install_apply_update_helper
  configure_mixgate_sudoers
  configure_mixgate_polkit
  patch_mixgate_service_capabilities
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
}

option_prepare_bot_service() {
  log_info "Preparing Telegram Sales Bot prerequisites and systemd service unit..."
  install_apply_update_helper
  configure_mixgate_sudoers
  prepare_bot_environment
  log_ok "mixgate-bot.service and Python 3 venv prerequisites are ready."
}

atomic_upgrade_tag() {
  local tag="$1"
  local arch tmp_dir base_url asset backup_bin
  arch="$(detect_arch)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  if [[ "${tag}" == "latest" ]]; then
    base_url="https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    base_url="https://github.com/${REPO_SLUG}/releases/download/${tag}"
  fi

  asset="mixgate-master-linux-${arch}"
  log_info "Downloading ${asset} (${tag})..."
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"
  if [[ ! -s "${tmp_dir}/checksums.txt" ]]; then
    log_err "Failed to download non-empty checksums.txt."
    return 1
  fi
  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"

  log_info "Verifying SHA-256 checksum..."
  local asset_line
  asset_line="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?${asset}$" "${tmp_dir}/checksums.txt" | head -n 1 || true)"
  if [[ -z "${asset_line}" ]]; then
    log_err "Checksum missing for ${asset} in checksums.txt."
    return 1
  fi
  (cd "${tmp_dir}" && printf '%s\n' "${asset_line}" | sha256sum -c -)

  backup_bin="${BIN_PATH}.bak"
  if [[ -f "${BIN_PATH}" ]]; then
    cp -f "${BIN_PATH}" "${backup_bin}"
  fi

  install -m 0755 "${tmp_dir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"

  curl -fsSL "${base_url}/mix.sh" -o "${tmp_dir}/mix.sh"
  local cli_line
  cli_line="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?mix\.sh$" "${tmp_dir}/checksums.txt" | head -n 1 || true)"
  if [[ -z "${cli_line}" ]]; then
    log_err "Checksum missing for mix.sh in checksums.txt."
    return 1
  fi
  (cd "${tmp_dir}" && printf '%s\n' "${cli_line}" | sha256sum -c -)
  install -m 0755 "${tmp_dir}/mix.sh" "${CLI_PATH}"
  ln -sf "${CLI_PATH}" "${CLI_ALIAS}"

  install_apply_update_helper
  configure_mixgate_sudoers
  patch_mixgate_service_capabilities
  prepare_bot_environment

  local downloaded_ver=""
  downloaded_ver="$("${BIN_PATH}" version 2>/dev/null | awk '{print $2}' || true)"
  if [[ "${tag}" != "latest" && "${downloaded_ver}" != "${tag}" ]]; then
    log_err "Installed binary reports ${downloaded_ver:-unknown}, want ${tag}. Rolling back..."
    if [[ -f "${backup_bin}" ]]; then
      mv -f "${backup_bin}" "${BIN_PATH}"
    fi
    return 1
  fi
  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}"; then
    log_info "Restarting ${SERVICE_NAME}..."
    systemctl restart "${SERVICE_NAME}" || true
    local healthy=0
    local stable=0
    local last_pid=""
    local pid=""
    local attempt=0
    while (( attempt < 45 )); do
      attempt=$((attempt + 1))
      if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        pid="$(systemctl show -p MainPID --value "${SERVICE_NAME}" 2>/dev/null || true)"
        if [[ -n "${pid}" && "${pid}" != "0" && "${pid}" == "${last_pid}" ]]; then
          stable=$((stable + 1))
        else
          stable=1
          last_pid="${pid}"
        fi
        if (( stable >= 3 )); then
          healthy=1
          break
        fi
      else
        stable=0
        last_pid=""
      fi
      sleep 2
    done
    if [[ "${healthy}" -ne 1 ]]; then
      log_err "Service failed health check after restart! Rolling back..."
      if [[ -f "${backup_bin}" ]]; then
        mv -f "${backup_bin}" "${BIN_PATH}"
        systemctl restart "${SERVICE_NAME}" || true
      fi
      return 1
    fi
  fi

  rm -f "${backup_bin}"
  log_ok "Updated successfully: $("${BIN_PATH}" version)"
  log_info "Connected node_mix and mixel agents will automatically sync to the new version when Auto-Update is enabled."
}

option_show_info() {
  printf "\n${BOLD}${CYAN}--- MixGate Panel URL & Access Info ---${RESET}\n"
  if [[ -x "${BIN_PATH}" ]] && run_master_cli show-info; then
    printf "\n"
    return 0
  fi

  log_warn "mixgate-master show-info unavailable; reading fallback config from ${CONFIG_ENV_FILE}"
  local panel_domain="" panel_port="2053" sub_port="2096" panel_path="" db_type="sqlite" host="" scheme="http" svc_state="stopped"
  if [[ -f "${CONFIG_ENV_FILE}" ]]; then
    panel_domain="$(grep -E '^MIXGATE_PANEL_DOMAIN=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    panel_port="$(grep -E '^MIXGATE_PANEL_PORT=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    sub_port="$(grep -E '^MIXGATE_SUB_PORT=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    panel_path="$(grep -E '^MIXGATE_PANEL_PATH=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    db_type="$(grep -E '^DB_TYPE=' "${CONFIG_ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
  fi
  if [[ -f "${ENV_FILE}" ]]; then
    [[ -z "${panel_port}" ]] && panel_port="$(grep -E '^MIXGATE_PANEL_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    [[ -z "${sub_port}" ]] && sub_port="$(grep -E '^MIXGATE_SUB_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
    [[ -z "${panel_domain}" ]] && panel_domain="$(grep -E '^MIXGATE_PANEL_DOMAIN=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true)"
  fi
  panel_port="${panel_port:-2053}"
  sub_port="${sub_port:-2096}"
  db_type="${db_type:-sqlite}"
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    svc_state="running"
  fi
  if [[ -n "${panel_domain}" ]]; then
    host="${panel_domain}"
    if [[ -f /etc/nginx/sites-enabled/mixgate.conf ]] && grep -q "listen 443 ssl" /etc/nginx/sites-enabled/mixgate.conf 2>/dev/null; then
      scheme="https"
      panel_port="443"
    fi
  else
    host="$(detect_public_ipv4)"
    host="${host:-<SERVER_IP>}"
  fi
  local panel_url="${scheme}://${host}:${panel_port}${panel_path}"
  if [[ ( "${scheme}" == "https" && "${panel_port}" == "443" ) || ( "${scheme}" == "http" && "${panel_port}" == "80" ) ]]; then
    panel_url="${scheme}://${host}${panel_path}"
  fi
  printf "Panel URL     : %s\n" "${panel_url}"
  printf "Secret Path   : %s\n" "${panel_path:-unknown}"
  printf "Panel Port    : %s\n" "${panel_port}"
  printf "Sub Port      : %s\n" "${sub_port}"
  printf "DB Engine     : %s\n" "${db_type}"
  printf "Service Status: %s\n\n" "${svc_state}"
}

option_install_update() {
  if [[ ! -x "${BIN_PATH}" ]]; then
    bash <(curl -fsSL "https://raw.githubusercontent.com/${REPO_SLUG}/main/scripts/install.sh")
  else
    atomic_upgrade_tag "latest"
  fi
}

option_change_version() {
  log_info "Fetching available release tags from ${REPO_SLUG}..."
  local tags
  tags="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases?per_page=10" 2>/dev/null | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | cut -d'"' -f4 || true)"
  if [[ -n "${tags}" ]]; then
    printf "${BOLD}Recent Releases:${RESET}\n%s\n\n" "${tags}"
  else
    log_warn "Could not list GitHub releases automatically."
  fi
  read -r -p "Enter target release tag (e.g. v0.3.0): " target_tag
  if [[ -z "${target_tag}" ]]; then
    log_warn "Cancelled."
    return
  fi
  atomic_upgrade_tag "${target_tag}"
}

option_change_database() {
  local cur_type cur_dsn target_type
  cur_type="$(get_current_db_type)"
  cur_dsn="$(get_current_db_dsn)"

  printf "\n${BOLD}${CYAN}--- Database Engine Migration (SQLite <-> PostgreSQL) ---${RESET}\n"
  printf " Active DB Engine : ${BOLD}%s${RESET}\n" "${cur_type}"

  if [[ "${cur_type}" == "postgres" ]]; then
    target_type="sqlite"
    printf " Target DB Engine : ${BOLD}sqlite${RESET}\n"
    read -r -p "Target SQLite file path [${DATA_DIR}/mixgate.db]: " input_sqlite
    TARGET_DB_DSN="${input_sqlite:-${DATA_DIR}/mixgate.db}"
  else
    target_type="postgres"
    printf " Target DB Engine : ${BOLD}postgres${RESET}\n"
    printf "  a) Auto-install & configure local PostgreSQL\n"
    printf "  b) Enter existing PostgreSQL DSN\n"
    read -r -p "Choose option [a/b]: " pg_opt
    if [[ "${pg_opt}" == "a" || "${pg_opt}" == "A" ]]; then
      install_local_postgres_for_migration
    else
      read -r -p "Enter PostgreSQL DSN (postgres://...): " input_dsn
      if [[ -z "${input_dsn}" || "${input_dsn}" != postgres*://* ]]; then
        log_warn "Invalid PostgreSQL DSN. Cancelled."
        return
      fi
      TARGET_DB_DSN="${input_dsn}"
    fi
  fi

  read -r -p "Proceed with automatic backup & migration (${cur_type} -> ${target_type})? [y/N]: " confirm
  if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
    log_info "Migration cancelled."
    return
  fi

  log_info "Stopping ${SERVICE_NAME} during migration..."
  systemctl stop "${SERVICE_NAME}" || true

  if ! MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" "${BIN_PATH}" migrate-db \
    --from-type "${cur_type}" --from-dsn "${cur_dsn}" \
    --to-type "${target_type}" --to-dsn "${TARGET_DB_DSN}" \
    --config-env "${CONFIG_ENV_FILE}"; then
    log_err "Database migration failed! Restarting ${SERVICE_NAME} with original database..."
    systemctl start "${SERVICE_NAME}" || true
    return 1
  fi

  if ! grep -q "EnvironmentFile=-${CONFIG_ENV_FILE}" "/etc/systemd/system/${SERVICE_NAME}" 2>/dev/null; then
    sed -i "/^ExecStart=/i EnvironmentFile=-${CONFIG_ENV_FILE}" "/etc/systemd/system/${SERVICE_NAME}" || true
    systemctl daemon-reload
  fi

  log_info "Starting ${SERVICE_NAME} on ${target_type}..."
  systemctl start "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    log_ok "MixGate is now running on ${target_type}!"
  else
    log_err "MixGate failed to start after migration. Check: journalctl -u ${SERVICE_NAME} -n 50"
  fi
}

option_change_panel_port() {
  read -r -p "Enter Panel Port (press Enter to assign a random available port): " new_port
  if [[ -z "${new_port}" ]]; then
    new_port="$(pick_random_port "$(get_env_port MIXGATE_SUB_PORT)" "$(get_current_control_port)")"
  fi
  out="$(run_master_cli set-panel-port "${new_port}")"
  log_ok "${out}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Restarted ${SERVICE_NAME}."
}

option_change_sub_port() {
  read -r -p "Enter Sub Link Port (press Enter to assign a random available port): " new_port
  if [[ -z "${new_port}" ]]; then
    new_port="$(pick_random_port "$(get_env_port MIXGATE_PANEL_PORT)" "$(get_current_control_port)")"
  fi
  out="$(run_master_cli set-sub-port "${new_port}")"
  log_ok "${out}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Restarted ${SERVICE_NAME}."
}

option_change_control_port() {
  local current_port panel_port sub_port new_port input_port
  current_port="$(get_current_control_port)"
  panel_port="$(get_env_port MIXGATE_PANEL_PORT)"
  sub_port="$(get_env_port MIXGATE_SUB_PORT)"
  printf "\n${BOLD}${CYAN}--- Change Control Port (mTLS) ---${RESET}\n"
  printf " Current Control Port : %s\n" "${current_port:-unset}"
  printf " Panel Port           : %s\n" "${panel_port:-unknown}"
  printf " Sub Link Port        : %s\n" "${sub_port:-unknown}"
  new_port=""
  while true; do
    read -r -p "Enter new Control Port (1024-65535; press Enter for random, 0 to cancel): " input_port || return 0
    if [[ "${input_port}" == "0" ]]; then
      log_info "Control port change cancelled."
      return 0
    fi
    if [[ -z "${input_port}" ]]; then
      new_port="$(pick_random_port "${panel_port}" "${sub_port}" "${current_port}")"
      if [[ "${new_port}" == "0" ]]; then
        log_err "Could not locate a free TCP port in range 10000-60000."
        return 1
      fi
      break
    fi
    if validate_new_port_input "${input_port}" && [[ "${input_port}" != "${panel_port}" && "${input_port}" != "${sub_port}" ]]; then
      new_port="${input_port}"
      break
    fi
    log_warn "Invalid, reserved (80/443), in-use, or conflicts with Panel/Sub Port. Try again."
  done
  if [[ "${new_port}" == "${current_port}" ]]; then
    log_ok "Control Port is already ${new_port}."
    return 0
  fi
  log_info "Changing Control Port from ${current_port:-unset} to ${new_port}..."
  set_env_value "${ENV_FILE}" "MIXGATE_CONTROL_PORT" "${new_port}"
  sync_local_agent_control_port "${new_port}"
  ensure_local_node_unit_data_dir
  update_control_port_firewall "${current_port}" "${new_port}"
  if systemctl cat "${SERVICE_NAME}" >/dev/null 2>&1; then
    systemctl restart "${SERVICE_NAME}" || true
    sleep 1
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
      log_err "${SERVICE_NAME} failed to start on control port ${new_port}; rolling back..."
      if [[ "${current_port}" =~ ^[0-9]+$ ]]; then
        set_env_value "${ENV_FILE}" "MIXGATE_CONTROL_PORT" "${current_port}"
        sync_local_agent_control_port "${current_port}"
        update_control_port_firewall "${new_port}" "${current_port}"
      fi
      systemctl restart "${SERVICE_NAME}" || true
      return 1
    fi
    log_ok "${SERVICE_NAME} restarted on Control Port ${new_port}."
  else
    log_warn "${SERVICE_NAME} unit not found; control port saved to ${ENV_FILE} for next install/start."
  fi
  if systemctl cat node_mix.service >/dev/null 2>&1; then
    systemctl restart node_mix.service || log_warn "node_mix.service restart failed; check: journalctl -u node_mix -n 30"
    log_ok "Local node_mix.service restarted with updated agent.json."
  fi
  log_warn "Remote nodes still use the old control port in their agent.json; re-run the bootstrap command from Master on each remote node (or update its agent.json control_port) to reconnect."
  log_ok "Control Port changed to ${new_port} and persisted to ${ENV_FILE}."
}

option_obtain_ssl() {
  read -r -p "Panel Domain (leave empty to use saved Panel Domain): " ssl_domain
  read -r -p "ACME Email for Let's Encrypt: " ssl_email
  read -r -p "Optional Sub Domain (press Enter to skip): " ssl_sub
  local args=(issue-ssl --email "${ssl_email}")
  if [[ -n "${ssl_domain}" ]]; then
    args+=(--domain "${ssl_domain}")
  fi
  if [[ -n "${ssl_sub}" ]]; then
    args+=(--sub-domain "${ssl_sub}")
  fi
  run_master_cli "${args[@]}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "SSL certificate configured and ${SERVICE_NAME} restarted."
}

option_set_panel_domain() {
  read -r -p "Enter Panel Domain (e.g. panel.example.com): " domain
  run_master_cli set-panel-domain "${domain}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Panel Domain synced with DB & GUI Settings."
}

option_set_sub_domain() {
  read -r -p "Enter Sub Link Domain (leave empty to fall back to Main Panel Domain): " domain
  run_master_cli set-sub-domain "${domain}"
  systemctl restart "${SERVICE_NAME}"
  log_ok "Sub Link Domain synced with DB & GUI Settings."
}

option_reset_admin() {
  printf "\n${BOLD}${CYAN}--- Current Panel Access Info ---${RESET}\n"
  run_master_cli show-info || true
  printf "\n"
  read -r -p "New Super-Admin Username (press Enter to keep current): " new_user
  read -r -s -p "New Super-Admin Password (min 8 chars, Enter to keep current): " new_pass
  printf "\n"
  read -r -p "Reset / Disable TOTP 2FA on Super-Admin? [y/N]: " reset_2fa
  read -r -p "Clear Login Rate-Limit Bans? [y/N]: " clear_bans

  local args=(reset-admin)
  if [[ -n "${new_user}" ]]; then
    args+=(--username "${new_user}")
  fi
  if [[ -n "${new_pass}" ]]; then
    args+=(--password "${new_pass}")
  fi
  if [[ "${reset_2fa}" == "y" || "${reset_2fa}" == "Y" ]]; then
    args+=(--reset-2fa)
  fi
  if [[ "${clear_bans}" == "y" || "${clear_bans}" == "Y" ]]; then
    args+=(--clear-bans)
  fi
  if [[ "${#args[@]}" -eq 1 ]]; then
    log_warn "No changes requested."
    return
  fi

  run_master_cli "${args[@]}"
  if [[ "${clear_bans}" == "y" || "${clear_bans}" == "Y" ]]; then
    systemctl restart "${SERVICE_NAME}" || true
    log_ok "Restarted ${SERVICE_NAME} to flush active login rate limits."
  fi
}

option_reset_database() {
  local confirm was_active=0
  printf "\n${BOLD}${RED}--- Reset Panel Database to Fresh Install ---${RESET}\n"
  printf "This permanently deletes ALL panel database records: admins, resellers, clients,\n"
  printf "nodes, inbounds, tunnels, outbounds, settings, API keys, webhooks, Telegram panel\n"
  printf "settings and the node CA. Migrations rerun and a new initial super-admin is created.\n"
  printf "All existing panel sessions are invalidated and nodes must be re-enrolled.\n"
  printf "Kept untouched: config files, master key, TLS certificate files, and the Telegram\n"
  printf "bot installation including its data directory and wallet.db.\n"
  printf "Panel/sub ports, domains and SSL settings stored only in the database revert\n"
  printf "to config-file values after restart.\n"
  printf "A mandatory encrypted pre-reset backup is written to %s/backups first;\n" "${DATA_DIR}"
  printf "the reset aborts automatically if that backup fails.\n"
  if [[ ! -x "${BIN_PATH}" ]]; then
    log_err "mixgate-master binary not found at ${BIN_PATH}. Install MixGate first."
    return 1
  fi
  read -r -p "Type RESET DATABASE to confirm: " confirm || return 0
  if [[ "${confirm}" != "RESET DATABASE" ]]; then
    log_info "Database reset cancelled."
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    was_active=1
    log_info "Stopping ${SERVICE_NAME} during database reset..."
    systemctl stop "${SERVICE_NAME}" || true
  fi
  if ! run_master_cli reset-db --confirm "RESET DATABASE"; then
    log_err "Database reset failed or was aborted. The pre-reset backup step protects the existing database."
    if [[ "${was_active}" -eq 1 ]]; then
      systemctl start "${SERVICE_NAME}" || true
      log_warn "Restarted ${SERVICE_NAME} with the previous database state."
    fi
    return 1
  fi
  log_warn "Save the new initial super-admin credentials shown above. They are shown only once."
  if command -v systemctl >/dev/null 2>&1; then
    log_info "Starting ${SERVICE_NAME} on the fresh database..."
    systemctl start "${SERVICE_NAME}" || true
    sleep 1
    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
      log_ok "MixGate is running on the fresh database. Sign in with the new credentials above."
      run_master_cli show-info || true
    else
      log_err "MixGate failed to start after database reset. Check: journalctl -u ${SERVICE_NAME} -n 50"
      return 1
    fi
  else
    log_warn "systemctl not available; restart the MixGate panel process manually now."
  fi
}

option_toggle_service() {
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    systemctl stop "${SERVICE_NAME}"
    log_warn "MixGate Panel stopped."
  else
    systemctl start "${SERVICE_NAME}"
    log_ok "MixGate Panel started."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_restart_service() {
  log_info "Restarting ${SERVICE_NAME}..."
  systemctl restart "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    log_ok "MixGate Panel restarted and is active."
  else
    log_err "MixGate Panel failed to start after restart."
  fi
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
}

option_debugger() {
  printf "\n${BOLD}${CYAN}--- Panel Access Info ---${RESET}\n"
  run_master_cli show-info || true
  printf "\n${BOLD}${CYAN}--- MixGate Master Diagnostics ---${RESET}\n"
  run_master_cli debug-check || true
  printf "\n${BOLD}${CYAN}--- Systemd Status ---${RESET}\n"
  systemctl --no-pager -l status "${SERVICE_NAME}" || true
  printf "\n${BOLD}${CYAN}--- Listening TCP Ports ---${RESET}\n"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp | grep -E 'mixgate|State' || true
  fi
  printf "\n${BOLD}${CYAN}--- Firewall Status ---${RESET}\n"
  if command -v ufw >/dev/null 2>&1; then
    ufw status || true
  elif command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --list-ports || true
  else
    log_info "No ufw/firewalld detected."
  fi
  printf "\n${BOLD}${CYAN}--- Recent Logs (last 50 lines) ---${RESET}\n"
  journalctl -u "${SERVICE_NAME}" -n 50 --no-pager || true
}

option_disable_domain_lock() {
  log_info "Disabling strict domain lock and removing MixGate Nginx site..."
  rm -f /etc/nginx/sites-enabled/mixgate.conf
  if command -v nginx >/dev/null 2>&1; then
    nginx -t >/dev/null 2>&1 && (systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true)
  fi
  if [[ -f "${DATA_DIR}/mixgate.db" ]] && command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DATA_DIR}/mixgate.db" "INSERT OR REPLACE INTO settings (key, value, is_secret) VALUES ('strict_domain_lock', 'false', 0);" 2>/dev/null || true
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" set-setting strict_domain_lock false >/dev/null 2>&1 || true
  fi
  systemctl restart "${SERVICE_NAME}" 2>/dev/null || true
  log_ok "Strict domain lock disabled. Direct IP:port panel access restored."
}

option_uninstall() {
  read -r -p "Are you sure you want to uninstall MixGate Master Panel? [y/N]: " confirm
  if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
    log_info "Uninstall cancelled."
    return
  fi
  read -r -p "Optional path to copy database backup before deletion (press Enter to skip): " backup_dest
  if [[ -n "${backup_dest}" && -f "${DATA_DIR}/mixgate.db" ]]; then
    cp -f "${DATA_DIR}/mixgate.db" "${backup_dest}"
    log_ok "Database copied to ${backup_dest}"
  fi
  systemctl stop mixgate-bot.service 2>/dev/null || true
  systemctl disable mixgate-bot.service 2>/dev/null || true
  systemctl stop node_mix.service 2>/dev/null || true
  systemctl disable node_mix.service 2>/dev/null || true
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f /etc/systemd/system/mixgate-bot.service
  rm -f /etc/systemd/system/node_mix.service
  rm -f /etc/systemd/system/mixgate.service
  rm -f /usr/local/bin/node_mix
  rm -f /usr/local/bin/node_mix-bin
  rm -f /usr/local/bin/node_mix-agent
  rm -rf /var/lib/mixgate/node_mix
  rm -rf /etc/mixgate
  rm -f "${BIN_PATH}" "${CLI_PATH}" "${CLI_ALIAS}" "${APPLY_UPDATE_HELPER}" /etc/sudoers.d/mixgate /etc/sudoers.d/mixgate-update
  rm -rf "${DATA_DIR}"
  systemctl daemon-reload
  log_ok "MixGate Master Panel completely uninstalled."
  exit 0
}

option_bbr_manager() {
  local cur_cc cur_qd choice
  cur_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
  cur_qd="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)"
  printf "\n${BOLD}${CYAN}--- TCP BBR Status & Toggle ---${RESET}\n"
  printf "  Congestion Control : %s\n" "${cur_cc}"
  printf "  Default Qdisc      : %s\n" "${cur_qd}"
  printf "  1) Enable / Re-apply TCP BBR\n"
  printf "  2) Disable BBR (switch to cubic)\n"
  printf "  0) Back\n"
  read -r -p "Select [0-2]: " choice || return 0
  case "${choice}" in
    1)
      modprobe tcp_bbr 2>/dev/null || true
      mkdir -p /etc/sysctl.d
      cat > /etc/sysctl.d/99-mixgate-bbr.conf <<'BBREOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
BBREOF
      if sysctl -p /etc/sysctl.d/99-mixgate-bbr.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1; then
        cur_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
        if [[ "${cur_cc}" == "bbr" ]]; then
          log_ok "TCP BBR is now active."
        else
          log_warn "Kernel did not activate BBR (current: ${cur_cc}). Container kernels (LXC/OpenVZ) may restrict sysctl."
        fi
      else
        log_warn "sysctl apply failed (restricted kernel?); BBR could not be enabled."
      fi
      ;;
    2)
      rm -f /etc/sysctl.d/99-mixgate-bbr.conf
      sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
      log_ok "Removed MixGate BBR config and requested cubic congestion control."
      ;;
    *) ;;
  esac
}

option_update_geo() {
  local choice geoip_url geosite_url tmp_dir target_dir="/usr/local/lib/mixgate"
  printf "\n${BOLD}${CYAN}--- Update GeoIP & GeoSite Files ---${RESET}\n"
  printf "  1) Loyalsoldier/v2ray-rules-dat (Official Global)\n"
  printf "  2) chocolate4u/Iran-v2ray-rules (Iran Optimized)\n"
  printf "  0) Back\n"
  read -r -p "Select Geo source [0-2]: " choice || return 0
  case "${choice}" in
    1)
      geoip_url="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
      geosite_url="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
      ;;
    2)
      geoip_url="https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"
      geosite_url="https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"
      ;;
    *) return 0 ;;
  esac
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN
  log_info "Downloading geoip.dat and geosite.dat..."
  if ! curl -fsSL --max-time 60 "${geoip_url}" -o "${tmp_dir}/geoip.dat" || [[ ! -s "${tmp_dir}/geoip.dat" ]]; then
    log_err "Failed to download geoip.dat."
    return 1
  fi
  if ! curl -fsSL --max-time 60 "${geosite_url}" -o "${tmp_dir}/geosite.dat" || [[ ! -s "${tmp_dir}/geosite.dat" ]]; then
    log_err "Failed to download geosite.dat."
    return 1
  fi
  mkdir -p "${target_dir}"
  install -m 0644 "${tmp_dir}/geoip.dat" "${target_dir}/geoip.dat.new"
  install -m 0644 "${tmp_dir}/geosite.dat" "${target_dir}/geosite.dat.new"
  mv -f "${target_dir}/geoip.dat.new" "${target_dir}/geoip.dat"
  mv -f "${target_dir}/geosite.dat.new" "${target_dir}/geosite.dat"
  if systemctl is-active --quiet node_mix.service 2>/dev/null; then
    systemctl restart node_mix.service || true
    log_ok "GeoIP & GeoSite updated and node_mix reloaded."
  else
    log_ok "GeoIP & GeoSite updated in ${target_dir}."
  fi
}

option_cloudflare_dns_ssl() {
  local domain email cf_token wildcard_choice acme_bin="/root/.acme.sh/acme.sh" tls_dir="${DATA_DIR}/tls"
  printf "\n${BOLD}${CYAN}--- Cloudflare DNS-01 SSL Certificate ---${RESET}\n"
  read -r -p "Domain (e.g. panel.example.com): " domain || return 0
  domain="$(printf "%s" "${domain}" | tr -d '[:space:]')"
  if [[ -z "${domain}" ]]; then
    log_warn "Domain is required."
    return 0
  fi
  read -r -p "Include Wildcard (*.${domain})? [y/N]: " wildcard_choice || true
  read -r -p "Email for Let's Encrypt: " email || return 0
  email="$(printf "%s" "${email}" | tr -d '[:space:]')"
  if [[ -z "${email}" ]]; then
    log_warn "Email is required."
    return 0
  fi
  read -r -s -p "Cloudflare API Token (Zone:DNS:Edit): " cf_token || return 0
  printf "\n"
  if [[ -z "${cf_token}" ]]; then
    log_warn "Cloudflare API Token is required."
    return 0
  fi
  if [[ ! -x "${acme_bin}" ]]; then
    log_info "Installing acme.sh..."
    curl -fsSL https://get.acme.sh | sh -s email="${email}" >/dev/null 2>&1 || {
      log_err "Failed to install acme.sh."
      return 1
    }
  fi
  local -a domain_args=("-d" "${domain}")
  if [[ "${wildcard_choice}" == "y" || "${wildcard_choice}" == "Y" ]]; then
    domain_args+=("-d" "*.${domain}")
  fi
  mkdir -p "${tls_dir}"
  log_info "Issuing Let's Encrypt certificate via Cloudflare DNS-01..."
  if CF_Token="${cf_token}" "${acme_bin}" --issue --server letsencrypt --dns dns_cf "${domain_args[@]}" --force; then
    "${acme_bin}" --install-cert -d "${domain}" \
      --fullchain-file "${tls_dir}/cert.pem" \
      --key-file "${tls_dir}/key.pem" \
      --reloadcmd "systemctl restart ${SERVICE_NAME} 2>/dev/null || true"
    chown -R mixgate:mixgate "${tls_dir}" 2>/dev/null || true
    chmod 0640 "${tls_dir}/cert.pem" "${tls_dir}/key.pem" 2>/dev/null || true
    if [[ -x "${BIN_PATH}" ]]; then
      run_master_cli set-panel-domain "${domain}" || true
    fi
    systemctl restart "${SERVICE_NAME}" 2>/dev/null || true
    log_ok "Cloudflare DNS-01 SSL certificate installed to ${tls_dir}."
  else
    log_err "Cloudflare DNS-01 certificate issuance failed."
  fi
  unset cf_token
}

detect_active_ssh_port() {
  local ssh_port=""
  if [[ -f /etc/ssh/sshd_config ]]; then
    ssh_port="$(grep -E '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config 2>/dev/null | tail -n 1 | awk '{print $2}' || true)"
  fi
  if [[ -z "${ssh_port}" ]] && command -v ss >/dev/null 2>&1; then
    ssh_port="$(ss -tlnp 2>/dev/null | grep -E 'sshd' | head -n 1 | awk '{print $4}' | awk -F: '{print $NF}' || true)"
  fi
  if [[ ! "${ssh_port}" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
    ssh_port="22"
  fi
  printf "%s" "${ssh_port}"
}

option_ufw_manager() {
  if ! command -v ufw >/dev/null 2>&1; then
    log_warn "ufw is not installed. Install it with: apt-get install -y ufw"
    return 0
  fi
  local ssh_port panel_port sub_port ctrl_port choice port_spec
  ssh_port="$(detect_active_ssh_port)"
  panel_port="$(grep -E '^MIXGATE_PANEL_PORT=' "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d= -f2 || echo '2053')"
  sub_port="$(grep -E '^MIXGATE_SUB_PORT=' "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d= -f2 || echo '2096')"
  ctrl_port="$(get_current_control_port)"
  panel_port="${panel_port:-2053}"
  sub_port="${sub_port:-2096}"

  printf "\n${BOLD}${CYAN}--- Firewall (UFW) Quick Manager ---${RESET}\n"
  printf "  Detected Safe Ports: SSH=%s, Panel=%s, Sub=%s, Control=%s\n" "${ssh_port}" "${panel_port}" "${sub_port}" "${ctrl_port:-unset}"
  printf "  1) Show UFW Status\n"
  printf "  2) Enable UFW (Auto-Allow SSH + MixGate + 80/443)\n"
  printf "  3) Open Custom Port (e.g. 443/tcp or 51820/udp)\n"
  printf "  4) Close Custom Port\n"
  printf "  5) Disable UFW\n"
  printf "  0) Back\n"
  read -r -p "Select [0-5]: " choice || return 0
  case "${choice}" in
    1) ufw status verbose || true ;;
    2)
      log_info "Allowing SSH (${ssh_port}/tcp) and MixGate ports before enabling UFW..."
      ufw allow "${ssh_port}/tcp" >/dev/null
      ufw allow "${panel_port}/tcp" >/dev/null
      ufw allow "${sub_port}/tcp" >/dev/null
      if [[ "${ctrl_port}" =~ ^[0-9]+$ ]]; then
        ufw allow "${ctrl_port}/tcp" >/dev/null
      else
        log_warn "MIXGATE_CONTROL_PORT is unset in ${ENV_FILE}; set it via menu option 22, then allow that port in UFW."
      fi
      ufw allow 80/tcp >/dev/null
      ufw allow 443/tcp >/dev/null
      ufw --force enable
      log_ok "UFW enabled safely with SSH (${ssh_port}/tcp) and MixGate ports allowed."
      ;;
    3)
      read -r -p "Enter port to allow (e.g. 8443/tcp or 51820/udp): " port_spec || return 0
      [[ -n "${port_spec}" ]] && ufw allow "${port_spec}" && log_ok "Allowed ${port_spec}."
      ;;
    4)
      read -r -p "Enter port to deny/delete (e.g. 8443/tcp): " port_spec || return 0
      if [[ "${port_spec}" == "${ssh_port}" || "${port_spec}" == "${ssh_port}/tcp" ]]; then
        log_err "Refusing to close active SSH port (${ssh_port}) to prevent lockout."
        return 0
      fi
      [[ -n "${port_spec}" ]] && ufw delete allow "${port_spec}" && log_ok "Removed rule for ${port_spec}."
      ;;
    5)
      ufw disable
      log_ok "UFW disabled."
      ;;
    *) ;;
  esac
}

option_speedtest() {
  local choice arch tmp_dir
  printf "\n${BOLD}${CYAN}--- Network Speedtest ---${RESET}\n"
  printf "  1) Ookla Speedtest CLI\n"
  printf "  2) LibreSpeed CLI\n"
  printf "  0) Back\n"
  read -r -p "Select engine [0-2]: " choice || return 0
  case "${choice}" in
    1)
      if ! command -v speedtest >/dev/null 2>&1; then
        log_info "Installing Ookla Speedtest CLI..."
        arch="$(uname -m)"
        local ookla_arch="x86_64"
        [[ "${arch}" == "aarch64" || "${arch}" == "arm64" ]] && ookla_arch="aarch64"
        tmp_dir="$(mktemp -d)"
        trap 'rm -rf "${tmp_dir}"' RETURN
        if curl -fsSL "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-${ookla_arch}.tgz" -o "${tmp_dir}/ookla.tgz"; then
          tar -xzf "${tmp_dir}/ookla.tgz" -C "${tmp_dir}"
          install -m 0755 "${tmp_dir}/speedtest" /usr/local/bin/speedtest
        else
          log_err "Failed to download Ookla Speedtest CLI."
          return 1
        fi
      fi
      speedtest --accept-license --accept-gdpr || true
      ;;
    2)
      if ! command -v librespeed-cli >/dev/null 2>&1; then
        log_info "Installing LibreSpeed CLI..."
        arch="$(uname -m)"
        local ls_arch="amd64"
        [[ "${arch}" == "aarch64" || "${arch}" == "arm64" ]] && ls_arch="arm64"
        tmp_dir="$(mktemp -d)"
        trap 'rm -rf "${tmp_dir}"' RETURN
        if curl -fsSL "https://github.com/librespeed/speedtest-cli/releases/download/v1.0.11/librespeed-cli_1.0.11_linux_${ls_arch}.tar.gz" -o "${tmp_dir}/ls.tgz"; then
          tar -xzf "${tmp_dir}/ls.tgz" -C "${tmp_dir}"
          install -m 0755 "${tmp_dir}/librespeed-cli" /usr/local/bin/librespeed-cli
        else
          log_err "Failed to download LibreSpeed CLI."
          return 1
        fi
      fi
      librespeed-cli || true
      ;;
    *) ;;
  esac
}

option_install_tor() {
  if command -v tor >/dev/null 2>&1; then
    log_ok "Tor is already installed: $(tor --version 2>/dev/null | head -n 1)"
    return 0
  fi
  log_info "Installing Tor for the MixGate Tor outbound..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tor
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q tor
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q tor
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache tor
  else
    log_err "No supported package manager found. Install the tor package manually, then re-sync the node."
    return 1
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now tor >/dev/null 2>&1 || true
    systemctl disable --now tor@default >/dev/null 2>&1 || true
  fi
  if command -v tor >/dev/null 2>&1; then
    log_ok "Tor installed. MixGate manages its own loopback-only tor process per Tor outbound; the system tor service stays disabled."
  else
    log_err "Tor installation did not provide a tor binary in PATH."
    return 1
  fi
}

show_menu() {
  local svc_state ver_str db_eng
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    svc_state="${GREEN}RUNNING${RESET}"
  else
    svc_state="${RED}STOPPED${RESET}"
  fi
  if [[ -x "${BIN_PATH}" ]]; then
    ver_str="$("${BIN_PATH}" version 2>/dev/null || echo unknown)"
  else
    ver_str="not installed"
  fi
  db_eng="$(get_current_db_type)"

  printf "\n${BOLD}${CYAN}==========================================${RESET}\n"
  printf "${BOLD} MixGate Master Panel CLI (mix)${RESET}\n"
  printf " Status    : ${svc_state}\n"
  printf " Version   : %s\n" "${ver_str}"
  printf " DB Engine : %s\n" "${db_eng}"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
  printf "  1) Show Panel URL & Access Info\n"
  printf "  2) Install / Update\n"
  printf "  3) Switch / Downgrade Installed Version\n"
  printf "  4) Change Panel Port\n"
  printf "  5) Change Sub Link Port\n"
  printf "  6) Obtain SSL Certificate for Panel Domain\n"
  printf "  7) Set Panel Domain\n"
  printf "  8) Set Sub Link Domain\n"
  printf "  9) Change Admin Username & Password\n"
  printf " 10) Change Database Engine (SQLite <-> PostgreSQL)\n"
  printf " 11) Start / Stop Panel\n"
  printf " 12) Restart Panel\n"
  printf " 13) Debugger\n"
  printf " 14) Uninstall Panel\n"
  printf " 15) Disable Domain Lock / Reset to IP Access\n"
  printf " 16) Prepare Telegram Bot Prerequisites & Service Unit\n"
  printf " 17) TCP BBR Status & Toggle\n"
  printf " 18) Update GeoIP & GeoSite Files\n"
  printf " 19) Cloudflare DNS-01 SSL Certificate (Wildcard/Proxied)\n"
  printf " 20) Firewall (UFW) Quick Manager\n"
  printf " 21) Network Speedtest (Ookla / LibreSpeed)\n"
  printf " 22) Change Control Port (mTLS)\n"
  printf " 23) Install Tor (for Tor Outbound)\n"
  printf " 24) Reset Panel Database to Fresh Install (Danger Zone)\n"
  printf "  0) Exit\n"
  printf "${BOLD}${CYAN}==========================================${RESET}\n"
}

main() {
  require_root
  if [[ "${1:-}" == "init-bot" ]]; then
    option_prepare_bot_service
    return 0
  fi
  if [[ "${1:-}" == "refresh-update-helper" ]]; then
    refresh_update_helper
    return 0
  fi
  if [[ "${1:-}" == "update" ]]; then
    local target_tag="${2:-latest}"
    if [[ "${target_tag}" != "latest" && ! "${target_tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
      log_err "Usage: mix update <release-tag|latest>"
      return 1
    fi
    atomic_upgrade_tag "${target_tag}"
    return $?
  fi
  while true; do
    show_menu
    read -r -p "Select an option [0-24]: " choice || exit 0
    case "${choice}" in
      1) option_show_info ;;
      2) option_install_update ;;
      3) option_change_version ;;
      4) option_change_panel_port ;;
      5) option_change_sub_port ;;
      6) option_obtain_ssl ;;
      7) option_set_panel_domain ;;
      8) option_set_sub_domain ;;
      9) option_reset_admin ;;
      10) option_change_database ;;
      11) option_toggle_service ;;
      12) option_restart_service ;;
      13) option_debugger ;;
      14) option_uninstall ;;
      15) option_disable_domain_lock ;;
      16) option_prepare_bot_service ;;
      17) option_bbr_manager ;;
      18) option_update_geo ;;
      19) option_cloudflare_dns_ssl ;;
      20) option_ufw_manager ;;
      21) option_speedtest ;;
      22) option_change_control_port ;;
      23) option_install_tor ;;
      24) option_reset_database ;;
      0) exit 0 ;;
      *) log_warn "Invalid choice." ;;
    esac
  done
}

main "$@"
