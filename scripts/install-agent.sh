#!/usr/bin/env bash
# Install / upgrade / rollback / uninstall pit-viper-agent (standard or lite) with a minimal-privilege systemd unit.
#
# Usage:
#   PITVIPER_SERVER_URL=https://monitor.example.com \
#   PITVIPER_NODE_ID=node_xxx PITVIPER_AGENT_SECRET=secret \
#   sudo -E bash scripts/install-agent.sh [install|rollback|uninstall]
#
# Environment overrides:
#   PITVIPER_AGENT_FLAVOR       standard (default) or lite (256 MB VPS, no container/SMART support)
#   PITVIPER_VERSION            Release version to install (default: 0.1.0)
#   PITVIPER_BASE_URL           Release download base URL (default: GitHub releases for PITVIPER_VERSION)
#   PITVIPER_SERVER_URL         Required when creating agent.env
#   PITVIPER_NODE_ID            Required when creating agent.env
#   PITVIPER_AGENT_SECRET       Required when creating agent.env
#   PITVIPER_REPORT_INTERVAL_SEC / PITVIPER_CONTAINER_PROXY_URL / PITVIPER_SMART_DEVICES
#                               Optional agent.env entries (container/SMART are standard flavor only)
#   PITVIPER_BIN_DIR            Binary directory (default: /usr/local/bin)
#   PITVIPER_CONFIG_DIR         Config directory (default: /etc/pit-viper)
#   PITVIPER_SYSTEMD_DIR        systemd unit directory (default: /etc/systemd/system)
#   PITVIPER_SERVICE_USER       Service user (default: pit-viper-agent)
#   PITVIPER_NO_SYSTEMD=1       Skip systemctl calls (for image/CI smoke tests)
#   PITVIPER_ALLOW_INSECURE_DOWNLOAD=1  Allow http:// mirror URLs (local tests only)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/install-common.sh
. "${SCRIPT_DIR}/lib/install-common.sh"

SERVICE_NAME="pit-viper-agent"
SERVICE_USER="${PITVIPER_SERVICE_USER:-pit-viper-agent}"
SERVICE_GROUP="${SERVICE_USER}"
FLAVOR="${PITVIPER_AGENT_FLAVOR:-standard}"
VERSION="${PITVIPER_VERSION:-0.1.0}"
BASE_URL="${PITVIPER_BASE_URL:-https://github.com/yourwayai/Pit-Viper/releases/download/v${VERSION}}"
BIN_DIR="${PITVIPER_BIN_DIR:-/usr/local/bin}"
BIN_PATH="${BIN_DIR}/${SERVICE_NAME}"
CONFIG_DIR="${PITVIPER_CONFIG_DIR:-/etc/pit-viper}"
ENV_FILE="${CONFIG_DIR}/agent.env"
SYSTEMD_DIR="${PITVIPER_SYSTEMD_DIR:-/etc/systemd/system}"
UNIT_PATH="${SYSTEMD_DIR}/${SERVICE_NAME}.service"

write_unit() {
  cat >"$UNIT_PATH" <<EOF
[Unit]
Description=Pit-Viper Read-Only Monitoring Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
EnvironmentFile=${ENV_FILE}
Environment=GOMEMLIMIT=10MiB
ExecStart=${BIN_PATH}
Restart=always
RestartSec=5s

# Files created by the service are private to its group
UMask=0077

# Resource guardrails for 256 MB starter VPS
MemoryHigh=12M
MemoryMax=20M
OOMScoreAdjust=500

# Minimal-privilege sandbox
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
PrivateTmp=yes
PrivateDevices=yes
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

  local arch asset binary_name
  arch="$(detect_arch)"
  case "$FLAVOR" in
    standard)
      asset="pit-viper-agent_linux_${arch}.tar.gz"
      binary_name="pit-viper-agent"
      ;;
    lite)
      asset="pit-viper-agent-lite_linux_${arch}.tar.gz"
      binary_name="pit-viper-agent-lite"
      ;;
    *) die "PITVIPER_AGENT_FLAVOR must be 'standard' or 'lite', got '${FLAVOR}'" ;;
  esac

  # Fail fast before downloading when a fresh agent.env would be incomplete.
  if [ ! -f "$ENV_FILE" ] && { [ -z "${PITVIPER_SERVER_URL:-}" ] || [ -z "${PITVIPER_NODE_ID:-}" ] || [ -z "${PITVIPER_AGENT_SECRET:-}" ]; }; then
    die "PITVIPER_SERVER_URL, PITVIPER_NODE_ID and PITVIPER_AGENT_SECRET are required to create ${ENV_FILE}"
  fi

  local workdir
  workdir="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${workdir}'" EXIT

  log "downloading ${binary_name} v${VERSION} (${arch}) from ${BASE_URL}"
  download "${BASE_URL}/${asset}" "${workdir}/${asset}"
  download "${BASE_URL}/checksums.txt" "${workdir}/checksums.txt"
  verify_sha256 "${workdir}/${asset}" "${workdir}/checksums.txt"

  tar -xzf "${workdir}/${asset}" -C "${workdir}"
  local extracted="${workdir}/${binary_name}"
  [ -f "$extracted" ] || die "archive ${asset} does not contain ${binary_name}"
  [ -x "$extracted" ] || chmod 0755 "$extracted"

  ensure_system_user "$SERVICE_USER"
  install -d -m 0750 -o root -g "$SERVICE_GROUP" "$CONFIG_DIR"

  if [ -f "$ENV_FILE" ]; then
    log "keeping existing ${ENV_FILE}"
  else
    local server_url="${PITVIPER_SERVER_URL:-}" node_id="${PITVIPER_NODE_ID:-}" agent_secret="${PITVIPER_AGENT_SECRET:-}"
    {
      printf 'PITVIPER_SERVER_URL=%s\n' "$server_url"
      printf 'PITVIPER_NODE_ID=%s\n' "$node_id"
      printf 'PITVIPER_AGENT_SECRET=%s\n' "$agent_secret"
      if [ -n "${PITVIPER_REPORT_INTERVAL_SEC:-}" ]; then
        printf 'PITVIPER_REPORT_INTERVAL_SEC=%s\n' "$PITVIPER_REPORT_INTERVAL_SEC"
      fi
      if [ "$FLAVOR" = "standard" ]; then
        if [ -n "${PITVIPER_CONTAINER_PROXY_URL:-}" ]; then
          printf 'PITVIPER_CONTAINER_PROXY_URL=%s\n' "$PITVIPER_CONTAINER_PROXY_URL"
        fi
        if [ -n "${PITVIPER_SMART_DEVICES:-}" ]; then
          printf 'PITVIPER_SMART_DEVICES=%s\n' "$PITVIPER_SMART_DEVICES"
        fi
      fi
    } | write_env_file "$ENV_FILE" root "$SERVICE_GROUP" 0640
  fi

  service_action stop "$SERVICE_NAME" 2>/dev/null || true
  install_binary_with_backup "$extracted" "$BIN_PATH"
  write_unit
  service_action daemon-reload
  service_action enable --now "$SERVICE_NAME"

  log "pit-viper-agent (${FLAVOR}) v${VERSION} installed"
  log "  binary:  ${BIN_PATH}"
  log "  config:  ${ENV_FILE}"
  if [ "$FLAVOR" = "standard" ] && [ -n "${PITVIPER_SMART_DEVICES:-}" ]; then
    log "S.M.A.R.T. devices configured; apply deploy/systemd/pit-viper-agent-smart.conf drop-in if needed"
  fi
  log "rollback: sudo bash scripts/install-agent.sh rollback"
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
  service_action daemon-reload
  rm -f "$BIN_PATH" "${BIN_PATH}.bak"
  log "removed ${SERVICE_NAME} unit and binary"
  log "preserved config: ${ENV_FILE}"
  log "to remove everything: userdel ${SERVICE_USER}; rm -rf ${CONFIG_DIR}"
}

case "${1:-install}" in
  install) cmd_install ;;
  rollback) cmd_rollback ;;
  uninstall) cmd_uninstall ;;
  *)
    die "usage: $0 [install|rollback|uninstall]"
    ;;
esac
