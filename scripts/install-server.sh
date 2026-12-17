#!/usr/bin/env bash
# Install / upgrade / rollback / uninstall pit-viper-server with a minimal-privilege systemd unit.
#
# Usage:
#   sudo bash scripts/install-server.sh [install|rollback|uninstall]
#
# Environment overrides:
#   PITVIPER_VERSION            Release version to install (default: 0.1.0)
#   PITVIPER_BASE_URL           Release download base URL (default: GitHub releases for PITVIPER_VERSION)
#   PITVIPER_ADMIN_PASSWORD     Admin password written to server.env when creating it
#   PITVIPER_MASTER_KEY         64 hex-char AES-256 master key written to server.env when creating it
#   PITVIPER_LISTEN             Listen address (default: 127.0.0.1:8080)
#   PITVIPER_DATA_DIR           Data directory (default: /var/lib/pit-viper)
#   PITVIPER_BIN_DIR            Binary directory (default: /usr/local/bin)
#   PITVIPER_CONFIG_DIR         Config directory (default: /etc/pit-viper)
#   PITVIPER_SYSTEMD_DIR        systemd unit directory (default: /etc/systemd/system)
#   PITVIPER_SERVICE_USER       Service user (default: pit-viper-server)
#   PITVIPER_NO_SYSTEMD=1       Skip systemctl calls (for image/CI smoke tests)
#   PITVIPER_ALLOW_INSECURE_DOWNLOAD=1  Allow http:// mirror URLs (local tests only)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/install-common.sh
. "${SCRIPT_DIR}/lib/install-common.sh"

SERVICE_NAME="pit-viper-server"
SERVICE_USER="${PITVIPER_SERVICE_USER:-pit-viper-server}"
SERVICE_GROUP="${SERVICE_USER}"
VERSION="${PITVIPER_VERSION:-0.1.0}"
BASE_URL="${PITVIPER_BASE_URL:-https://github.com/yourwayai/Pit-Viper/releases/download/v${VERSION}}"
BIN_DIR="${PITVIPER_BIN_DIR:-/usr/local/bin}"
BIN_PATH="${BIN_DIR}/${SERVICE_NAME}"
CONFIG_DIR="${PITVIPER_CONFIG_DIR:-/etc/pit-viper}"
ENV_FILE="${CONFIG_DIR}/server.env"
DATA_DIR="${PITVIPER_DATA_DIR:-/var/lib/pit-viper}"
SYSTEMD_DIR="${PITVIPER_SYSTEMD_DIR:-/etc/systemd/system}"
UNIT_PATH="${SYSTEMD_DIR}/${SERVICE_NAME}.service"
LISTEN_ADDR="${PITVIPER_LISTEN:-127.0.0.1:8080}"

write_unit() {
  cat >"$UNIT_PATH" <<EOF
[Unit]
Description=Pit-Viper Monitoring Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
EnvironmentFile=-${ENV_FILE}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=5s

# Files created by the service are private to its group
UMask=0077

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=${DATA_DIR}
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$UNIT_PATH"
  log "wrote systemd unit ${UNIT_PATH}"
}

cmd_install() {
  require_root
  require_cmd tar
  require_cmd install
  local arch asset workdir
  arch="$(detect_arch)"
  asset="pit-viper-server_linux_${arch}.tar.gz"
  workdir="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${workdir}'" EXIT

  log "downloading pit-viper-server v${VERSION} (${arch}) from ${BASE_URL}"
  download "${BASE_URL}/${asset}" "${workdir}/${asset}"
  download "${BASE_URL}/checksums.txt" "${workdir}/checksums.txt"
  verify_sha256 "${workdir}/${asset}" "${workdir}/checksums.txt"

  tar -xzf "${workdir}/${asset}" -C "${workdir}"
  local extracted="${workdir}/${SERVICE_NAME}"
  [ -f "$extracted" ] || die "archive ${asset} does not contain ${SERVICE_NAME}"
  [ -x "$extracted" ] || chmod 0755 "$extracted"

  ensure_system_user "$SERVICE_USER"
  install -d -m 0750 -o root -g "$SERVICE_GROUP" "$CONFIG_DIR"
  install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$DATA_DIR"

  local generated_password=""
  if [ -f "$ENV_FILE" ]; then
    log "keeping existing ${ENV_FILE}"
  else
    local admin_pw="${PITVIPER_ADMIN_PASSWORD:-}" master_key="${PITVIPER_MASTER_KEY:-}"
    if [ -z "$admin_pw" ]; then
      admin_pw="$(generate_hex 12)"
      generated_password="$admin_pw"
    fi
    if [ -z "$master_key" ]; then
      master_key="$(generate_hex 32)"
    fi
    write_env_file "$ENV_FILE" root "$SERVICE_GROUP" 0640 <<EOF
PITVIPER_LISTEN=${LISTEN_ADDR}
PITVIPER_DATA_DIR=${DATA_DIR}
PITVIPER_ADMIN_PASSWORD=${admin_pw}
PITVIPER_MASTER_KEY=${master_key}
EOF
  fi

  service_action stop "$SERVICE_NAME" 2>/dev/null || true
  install_binary_with_backup "$extracted" "$BIN_PATH"
  write_unit
  service_action daemon-reload
  service_action enable --now "$SERVICE_NAME"

  log "pit-viper-server v${VERSION} installed"
  log "  binary:  ${BIN_PATH}"
  log "  config:  ${ENV_FILE}"
  log "  data:    ${DATA_DIR}"
  if [ -n "$generated_password" ]; then
    warn "generated admin password (shown once): ${generated_password}"
    warn "it is also stored in ${ENV_FILE}; change it there and restart the service"
  fi
  log "verify: ${BIN_PATH} -healthcheck && systemctl status ${SERVICE_NAME}"
  log "rollback: sudo bash scripts/install-server.sh rollback"
}

cmd_rollback() {
  require_root
  rollback_binary "$BIN_PATH"
  service_action restart "$SERVICE_NAME"
  log "rollback complete; service restarted with the previous binary"
}

cmd_uninstall() {
  require_root
  service_action disable --now "$SERVICE_NAME" 2>/dev/null || true
  rm -f "$UNIT_PATH"
  service_action daemon-reload || true
  rm -f "$BIN_PATH" "${BIN_PATH}.bak"
  log "removed ${SERVICE_NAME} unit and binary"
  log "preserved data: ${DATA_DIR} (contains the database and master key)"
  log "preserved config: ${CONFIG_DIR}"
  log "to remove everything: userdel ${SERVICE_USER}; rm -rf ${DATA_DIR} ${CONFIG_DIR}"
}

case "${1:-install}" in
  install) cmd_install ;;
  rollback) cmd_rollback ;;
  uninstall) cmd_uninstall ;;
  *)
    die "usage: $0 [install|rollback|uninstall]"
    ;;
esac
