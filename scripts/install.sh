#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${REPO_SLUG:-Mrzinex/MixGate}"
INSTALL_VERSION="${INSTALL_VERSION:-latest}"
BIN_PATH="/usr/local/bin/mixgate-master"
NODE_BIN_PATH="/usr/local/bin/node_mix-agent"
NODE_MENU_PATH="/usr/local/bin/node_mix"
CLI_PATH="/usr/local/bin/mix"
CLI_ALIAS="/usr/local/bin/mixgate"
DATA_DIR="/var/lib/mixgate"
ENV_FILE="/etc/mixgate/master.env"
CONFIG_ENV_FILE="/etc/mixgate/config.env"
NODE_DATA_DIR="/var/lib/mixgate/node_mix"
NODE_LEGACY_CRED_DIR="/etc/mixgate/node_mix"
NODE_CRED_DIR="${NODE_DATA_DIR}"
CONTROL_PORT=""
CONTROL_PORT_OVERRIDE="${MIXGATE_CONTROL_PORT:-}"
SERVICE_FILE="/etc/systemd/system/mixgate.service"
NODE_SERVICE_FILE="/etc/systemd/system/node_mix.service"
BOT_DIR="/opt/mixgate-bot"
BOT_SERVICE_FILE="/etc/systemd/system/mixgate-bot.service"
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
    log_err "Please run this installer as root (sudo)."
    exit 1
  fi
}

detect_os_arch() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  if [[ "${os}" != "linux" ]]; then
    log_err "Unsupported OS: ${os}. Linux is required."
    exit 1
  fi
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l|armv7) echo "armv7" ;;
    *)
      log_err "Unsupported architecture: ${arch}"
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

is_reserved_port() {
  local port="$1"
  if [[ "${port}" -eq 2083 || "${port}" -eq 80 || "${port}" -eq 443 ]]; then
    return 0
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
    if [[ "${skip}" -eq 1 ]] || is_reserved_port "${port}"; then
      continue
    fi
    if ! is_port_in_use "${port}"; then
      echo "${port}"
      return 0
    fi
  done
  log_err "Could not locate a free TCP port in range 10000-60000."
  exit 1
}

validate_port_input() {
  local val="$1"
  if [[ ! "${val}" =~ ^[0-9]+$ ]] || (( val < 1024 || val > 65535 )); then
    return 1
  fi
  if is_reserved_port "${val}"; then
    return 1
  fi
  if is_port_in_use "${val}"; then
    return 1
  fi
  return 0
}

validate_control_port_input() {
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

resolve_node_data_dir() {
  if [[ -f "${NODE_LEGACY_CRED_DIR}/agent.json" ]]; then
    printf "%s" "${NODE_LEGACY_CRED_DIR}"
  else
    printf "%s" "${NODE_DATA_DIR}"
  fi
}

existing_control_port() {
  if [[ -f "${ENV_FILE}" ]]; then
    grep -E '^MIXGATE_CONTROL_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- || true
  fi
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
    fi
  done
}

allow_control_port_firewall() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
    ufw allow "${port}/tcp" >/dev/null 2>&1 || log_warn "Could not allow control port ${port}/tcp in ufw; open it manually."
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1 || log_warn "Could not allow control port ${port}/tcp in firewalld; open it manually."
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

parse_install_args() {
  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      --control-port)
        if [[ "$#" -lt 2 ]]; then
          log_err "--control-port requires a port number."
          exit 1
        fi
        CONTROL_PORT_OVERRIDE="$2"
        shift 2
        ;;
      --control-port=*)
        CONTROL_PORT_OVERRIDE="${1#--control-port=}"
        shift
        ;;
      *)
        log_err "Unknown installer argument: $1 (supported: --control-port <port>)"
        exit 1
        ;;
    esac
  done
}

generate_random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 12
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

install_local_postgres() {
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
    log_err "Automatic PostgreSQL installation is not supported on this distro. Please provide an existing PostgreSQL DSN."
    exit 1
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

  DB_DSN="postgres://mixgate:${pg_pass}@127.0.0.1:5432/mixgate?sslmode=disable"
  log_ok "Local PostgreSQL configured (database: mixgate, user: mixgate)."
}

prompt_database_engine() {
  printf "\n${BOLD}Select Database Engine:${RESET}\n"
  printf "  1) SQLite (Standard — recommended for up to ~1,000 users, zero setup) [Default]\n"
  printf "  2) PostgreSQL (High-Scale — recommended for high user counts & large clusters)\n"
  read -r -p "Choose database engine [1-2] (default 1): " db_choice || true

  DB_TYPE="sqlite"
  DB_DSN="${DATA_DIR}/mixgate.db"

  if [[ "${db_choice}" == "2" ]]; then
    DB_TYPE="postgres"
    printf "\n${BOLD}PostgreSQL Setup:${RESET}\n"
    printf "  a) Auto-install & configure local PostgreSQL [Default]\n"
    printf "  b) Enter existing PostgreSQL DSN\n"
    read -r -p "Choose option [a/b] (default a): " pg_mode || true
    if [[ "${pg_mode}" == "b" || "${pg_mode}" == "B" ]]; then
      while true; do
        read -r -p "Enter PostgreSQL DSN (e.g. postgres://user:pass@127.0.0.1:5432/mixgate?sslmode=disable): " input_dsn || true
        if [[ -n "${input_dsn}" && "${input_dsn}" == postgres*://* ]]; then
          DB_DSN="${input_dsn}"
          break
        fi
        log_warn "DSN must start with postgres:// or postgresql://"
      done
    else
      install_local_postgres
    fi
  fi
}

resolve_base_url() {
  local tag="$1"
  if [[ "${tag}" == "latest" ]]; then
    echo "https://github.com/${REPO_SLUG}/releases/latest/download"
  else
    echo "https://github.com/${REPO_SLUG}/releases/download/${tag}"
  fi
}

verify_sha256_strict() {
  local tmp_dir="$1"
  local asset="$2"
  local checksums_file="${tmp_dir}/checksums.txt"
  local line

  if [[ ! -s "${checksums_file}" ]]; then
    log_err "checksums.txt is missing or empty; aborting installation."
    rm -f "${tmp_dir}/${asset}"
    exit 1
  fi

  line="$(awk -v target="${asset}" '
    $1 ~ /^[0-9a-fA-F]{64}$/ {
      f = $2
      sub(/^\*/, "", f)
      if (f == target) {
        print $1 "  " target
        exit
      }
    }
  ' "${checksums_file}")"
  if [[ -z "${line}" ]]; then
    log_err "SHA-256 checksum entry missing for ${asset} in checksums.txt; refusing unverified binary."
    rm -f "${tmp_dir}/${asset}"
    exit 1
  fi

  if ! (cd "${tmp_dir}" && printf '%s\n' "${line}" | sha256sum -c - >/dev/null); then
    log_err "SHA-256 checksum mismatch for ${asset}!"
    rm -f "${tmp_dir}/${asset}"
    exit 1
  fi
  log_ok "Checksum verified for ${asset}."
}

download_and_verify() {
  local arch="$1"
  local tag="$2"
  local tmp_dir="$3"
  local base_url asset

  base_url="$(resolve_base_url "${tag}")"
  asset="mixgate-master-linux-${arch}"
  log_info "Downloading ${asset} (${tag}) from ${REPO_SLUG}..."
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"
  if [[ ! -s "${tmp_dir}/checksums.txt" ]]; then
    log_err "Failed to download non-empty checksums.txt from ${base_url}."
    exit 1
  fi

  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
  log_info "Verifying SHA-256 checksum for ${asset}..."
  verify_sha256_strict "${tmp_dir}" "${asset}"

  install -m 0755 "${tmp_dir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"

  log_info "Downloading mix CLI script..."
  curl -fsSL "${base_url}/mix.sh" -o "${tmp_dir}/mix.sh"
  verify_sha256_strict "${tmp_dir}" "mix.sh"
  install -m 0755 "${tmp_dir}/mix.sh" "${CLI_PATH}"
  ln -sf "${CLI_PATH}" "${CLI_ALIAS}"
}

install_and_enroll_local_node() {
  local arch="$1"
  local tmp_dir="$2"
  local pub_ip="$3"
  local installed_ver base_url node_asset

  installed_ver="$("${BIN_PATH}" version 2>/dev/null | awk '{print $2}' || true)"
  if [[ -z "${installed_ver}" || "${installed_ver}" != v* ]]; then
    installed_ver="${INSTALL_VERSION}"
  fi
  base_url="$(resolve_base_url "${installed_ver}")"
  node_asset="node_mix-linux-${arch}"

  log_info "Downloading ${node_asset} (${installed_ver})..."
  curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"
  if [[ ! -s "${tmp_dir}/checksums.txt" ]]; then
    log_err "Failed to download non-empty checksums.txt from ${base_url}."
    exit 1
  fi
  curl -fsSL "${base_url}/${node_asset}" -o "${tmp_dir}/${node_asset}"
  verify_sha256_strict "${tmp_dir}" "${node_asset}"

  install -m 0755 "${tmp_dir}/${node_asset}" "${NODE_BIN_PATH}.new"
  mv -f "${NODE_BIN_PATH}.new" "${NODE_BIN_PATH}"

  curl -fsSL "${base_url}/node_mix_menu.sh" -o "${tmp_dir}/node_mix_menu.sh"
  verify_sha256_strict "${tmp_dir}" "node_mix_menu.sh"
  install -m 0755 "${tmp_dir}/node_mix_menu.sh" "${NODE_MENU_PATH}"

  NODE_CRED_DIR="$(resolve_node_data_dir)"
  mkdir -p "${NODE_CRED_DIR}"
  chmod 0700 "${NODE_CRED_DIR}"
  log_info "Pre-authorizing Local Server mTLS credentials..."
  local enroll_args=(enroll-local-node --name "Local Server" --output-dir "${NODE_CRED_DIR}")
  if [[ -n "${pub_ip}" ]]; then
    enroll_args+=(--public-ip "${pub_ip}")
  fi
  DB_TYPE="${DB_TYPE}" DB_DSN="${DB_DSN}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" MIXGATE_CONTROL_PORT="${CONTROL_PORT}" "${BIN_PATH}" "${enroll_args[@]}"
  sync_local_agent_control_port "${CONTROL_PORT}"
  chown -R mixgate:mixgate "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}"
  chown -R root:root "${NODE_CRED_DIR}"
  chmod 0700 "${NODE_CRED_DIR}"

  cat > "${NODE_SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Local VPN Node Agent (node_mix)
After=network-online.target mixgate.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=${NODE_BIN_PATH} run --data-dir ${NODE_CRED_DIR}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now node_mix.service
  sleep 1
  if systemctl is-active --quiet node_mix.service; then
    log_ok "Local VPN Node (Local Server) is online and ready for Inbounds!"
  else
    log_warn "node_mix.service started with warnings. Check: journalctl -u node_mix -n 30"
  fi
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

ensure_update_prerequisites() {
  if command -v sudo >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
    return 0
  fi
  log_warn "sudo or curl is missing; in-panel updates need both. Attempting to install..."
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

install_apply_update_helper() {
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

enable_bbr() {
  if ! command -v sysctl >/dev/null 2>&1; then
    log_warn "sysctl not found; skipping TCP BBR configuration."
    return 0
  fi
  modprobe tcp_bbr 2>/dev/null || true
  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-mixgate-bbr.conf <<'BBREOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
BBREOF
  if sysctl -p /etc/sysctl.d/99-mixgate-bbr.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1; then
    local cur_cc
    cur_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
    if [[ "${cur_cc}" == "bbr" ]]; then
      log_ok "TCP BBR congestion control enabled (/etc/sysctl.d/99-mixgate-bbr.conf)."
    else
      log_warn "TCP BBR could not be activated on this kernel (current: ${cur_cc:-unknown}); continuing."
    fi
  else
    log_warn "TCP BBR configuration skipped on restricted container kernel; continuing."
  fi
  return 0
}

write_systemd_unit() {
  ensure_mixgate_user
  mkdir -p /etc/mixgate "${DATA_DIR}" /var/www/mixgate-acme "${BOT_DIR}"
  chown -R mixgate:mixgate /etc/mixgate "${DATA_DIR}" /var/www/mixgate-acme "${BOT_DIR}"
  chmod 0750 /etc/mixgate
  chmod 0700 "${DATA_DIR}"

  if [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]]; then
    touch /etc/nginx/sites-available/mixgate.conf
    chown mixgate:mixgate /etc/nginx/sites-available/mixgate.conf
    chmod 0644 /etc/nginx/sites-available/mixgate.conf
    ln -sf /etc/nginx/sites-available/mixgate.conf /etc/nginx/sites-enabled/mixgate.conf
  fi

  ensure_update_prerequisites
  install_apply_update_helper
  configure_mixgate_sudoers
  configure_mixgate_polkit
  install_bot_prerequisites
  write_bot_systemd_unit

  local public_ip
  public_ip="$(detect_public_ipv4)"
  DETECTED_PUBLIC_IP="${public_ip}"

  cat > "${CONFIG_ENV_FILE}" <<EOF
DB_TYPE=${DB_TYPE}
DB_DSN=${DB_DSN}
EOF
  chown mixgate:mixgate "${CONFIG_ENV_FILE}"
  chmod 0640 "${CONFIG_ENV_FILE}"

  cat > "${ENV_FILE}" <<EOF
MIXGATE_DATA_DIR=${DATA_DIR}
MIXGATE_CONFIG_ENV=${CONFIG_ENV_FILE}
MIXGATE_PANEL_PORT=${PANEL_PORT}
MIXGATE_SUB_PORT=${SUB_PORT}
MIXGATE_CONTROL_PORT=${CONTROL_PORT}
MIXGATE_PUBLIC_IP=${public_ip}
MIXGATE_SECURE_COOKIES=auto
TRUSTED_PROXIES=
EOF
  chown mixgate:mixgate "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"

  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=MixGate Master VPN Panel
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=mixgate
Group=mixgate
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateTmp=true
ProtectHome=true
UMask=0027
KillMode=mixed
TimeoutStopSec=30
EnvironmentFile=${ENV_FILE}
EnvironmentFile=-${CONFIG_ENV_FILE}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable mixgate.service
}

main() {
  parse_install_args "$@"
  require_root
  local arch tmp_dir
  arch="$(detect_os_arch)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' EXIT

  printf "${BOLD}${CYAN}=== MixGate Master Panel Installer ===${RESET}\n"
  download_and_verify "${arch}" "${INSTALL_VERSION}" "${tmp_dir}"

  prompt_database_engine

  local preset_control_port=""
  if [[ -n "${CONTROL_PORT_OVERRIDE}" ]]; then
    preset_control_port="${CONTROL_PORT_OVERRIDE}"
  else
    preset_control_port="$(existing_control_port)"
  fi
  PANEL_PORT=""
  while true; do
    read -r -p "Enter Panel Port (1024-65535, excluding 2083; press Enter for random): " input_panel || true
    if [[ -z "${input_panel}" ]]; then
      PANEL_PORT="$(pick_random_port "${preset_control_port}")"
      log_ok "Assigned random Panel Port: ${PANEL_PORT}"
      break
    elif validate_port_input "${input_panel}" && [[ "${input_panel}" != "${preset_control_port}" ]]; then
      PANEL_PORT="${input_panel}"
      break
    else
      log_warn "Invalid, reserved (80/443/2083), or in-use port. Enter an available port between 1024 and 65535, or press Enter."
    fi
  done

  SUB_PORT=""
  while true; do
    read -r -p "Enter Sub Link Port (1024-65535, excluding 2083 & ${PANEL_PORT}; press Enter for random): " input_sub || true
    if [[ -z "${input_sub}" ]]; then
      SUB_PORT="$(pick_random_port "${PANEL_PORT}" "${preset_control_port}")"
      log_ok "Assigned random Sub Link Port: ${SUB_PORT}"
      break
    elif validate_port_input "${input_sub}" && [[ "${input_sub}" -ne "${PANEL_PORT}" ]] && [[ "${input_sub}" != "${preset_control_port}" ]] && [[ "${input_sub}" -ne 2083 ]]; then
      SUB_PORT="${input_sub}"
      break
    else
      log_warn "Invalid, reserved (80/443/2083), in-use, or conflicts with Panel Port (${PANEL_PORT}). Try again."
    fi
  done

  CONTROL_PORT=""
  if [[ -n "${preset_control_port}" ]]; then
    if [[ "${preset_control_port}" =~ ^[0-9]+$ ]] && (( preset_control_port >= 1024 && preset_control_port <= 65535 )) && [[ "${preset_control_port}" -ne 80 && "${preset_control_port}" -ne 443 && "${preset_control_port}" -ne "${PANEL_PORT}" && "${preset_control_port}" -ne "${SUB_PORT}" ]]; then
      if [[ -n "${CONTROL_PORT_OVERRIDE}" && "${preset_control_port}" != "$(existing_control_port)" ]] && is_port_in_use "${preset_control_port}"; then
        log_err "Requested control port ${preset_control_port} is already in use."
        exit 1
      fi
      CONTROL_PORT="${preset_control_port}"
      log_ok "Using Control Port: ${CONTROL_PORT}"
    else
      log_err "Invalid or conflicting control port: ${preset_control_port} (must be 1024-65535 and differ from Panel/Sub ports)."
      exit 1
    fi
  else
    while true; do
      read -r -p "Enter Control Port (1024-65535, excluding ${PANEL_PORT} & ${SUB_PORT}; press Enter for random): " input_control || true
      if [[ -z "${input_control}" ]]; then
        CONTROL_PORT="$(pick_random_port "${PANEL_PORT}" "${SUB_PORT}")"
        log_ok "Assigned random Control Port: ${CONTROL_PORT}"
        break
      elif validate_control_port_input "${input_control}" && [[ "${input_control}" -ne "${PANEL_PORT}" && "${input_control}" -ne "${SUB_PORT}" ]]; then
        CONTROL_PORT="${input_control}"
        break
      else
        log_warn "Invalid, reserved (80/443), in-use, or conflicts with Panel/Sub Port. Enter an available port between 1024 and 65535, or press Enter."
      fi
    done
  fi

  DETECTED_PUBLIC_IP=""
  enable_bbr
  write_systemd_unit

  log_info "Initializing encrypted MixGate database (${DB_TYPE}) and configuration..."
  INIT_OUTPUT="$(DB_TYPE="${DB_TYPE}" DB_DSN="${DB_DSN}" MIXGATE_DATA_DIR="${DATA_DIR}" MIXGATE_CONFIG_ENV="${CONFIG_ENV_FILE}" MIXGATE_CONTROL_PORT="${CONTROL_PORT}" MIXGATE_PUBLIC_IP="${DETECTED_PUBLIC_IP}" "${BIN_PATH}" init-config --panel-port "${PANEL_PORT}" --sub-port "${SUB_PORT}")"
  chown -R mixgate:mixgate "${DATA_DIR}"
  chown mixgate:mixgate "${CONFIG_ENV_FILE}" "${ENV_FILE}"
  chmod 0640 "${CONFIG_ENV_FILE}" "${ENV_FILE}"
  printf "%s\n" "${INIT_OUTPUT}"

  allow_control_port_firewall "${CONTROL_PORT}"
  log_info "Starting mixgate.service..."
  systemctl restart mixgate.service
  sleep 1
  if systemctl is-active --quiet mixgate.service; then
    log_ok "MixGate Master Panel is running!"
  else
    log_err "mixgate.service failed to start. Check: journalctl -u mixgate -n 50"
    exit 1
  fi

  printf "\n"
  read -r -p "Also configure this server as a ready-to-use VPN Node (node_mix)? [Y/n]: " enroll_local || true
  if [[ -z "${enroll_local}" || "${enroll_local}" == "y" || "${enroll_local}" == "Y" ]]; then
    install_and_enroll_local_node "${arch}" "${tmp_dir}" "${DETECTED_PUBLIC_IP}"
  fi

  local pub_ip display_host
  pub_ip="$(grep '^MIXGATE_PUBLIC_IP=' "${ENV_FILE}" | cut -d= -f2 || true)"
  if ! is_valid_non_loopback_ipv4 "${pub_ip}"; then
    pub_ip="$(detect_public_ipv4)"
  fi
  display_host="${pub_ip:-<SERVER_IP>}"
  printf "\n${BOLD}${GREEN}Installation Complete${RESET}\n"
  printf "  DB Engine    : %s\n" "${DB_TYPE}"
  printf "  Panel Port   : %s\n" "${PANEL_PORT}"
  printf "  Sub Port     : %s\n" "${SUB_PORT}"
  printf "  Control Port : %s (mTLS)\n" "${CONTROL_PORT}"
  printf "  Server IP    : %s\n" "${display_host}"
  printf "  CLI Command  : ${BOLD}mix${RESET} (or ${BOLD}mixgate${RESET})\n\n"
}

main "$@"
