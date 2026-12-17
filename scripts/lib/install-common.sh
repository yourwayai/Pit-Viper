#!/usr/bin/env bash
# Shared helpers for Pit-Viper installer scripts. Sourced by install-server.sh / install-agent.sh.
# All downloads are verified against the release checksums.txt before anything is installed.

log() { printf '==> %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    die "this script must be run as root (use sudo)"
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

detect_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo "amd64" ;;
    aarch64 | arm64) echo "arm64" ;;
    armv7l | armv7 | armhf) echo "armv7" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

download() {
  # download URL DEST
  local url="$1" dest="$2"
  case "$url" in
    https://*) ;;
    http://*)
      if [ "${PITVIPER_ALLOW_INSECURE_DOWNLOAD:-0}" != "1" ]; then
        die "refusing non-HTTPS download URL: $url (set PITVIPER_ALLOW_INSECURE_DOWNLOAD=1 only for local test mirrors)"
      fi
      ;;
    *) die "unsupported download URL scheme: $url" ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    die "curl or wget is required to download release artifacts"
  fi
}

verify_sha256() {
  # verify_sha256 FILE CHECKSUMS_FILE
  local file="$1" checksums="$2" base expected actual
  base="$(basename "$file")"
  expected="$(awk -v f="$base" '$2 == f || $2 == "*" f { print $1; exit }' "$checksums")"
  [ -n "$expected" ] || die "checksum entry for $base not found in checksums.txt"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    die "sha256sum or shasum is required to verify downloads"
  fi
  actual="$(printf '%s' "$actual" | tr 'A-F' 'a-f')"
  expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$expected" ]; then
    die "SHA-256 mismatch for $base: expected $expected, got $actual"
  fi
  log "SHA-256 verified for $base"
}

generate_hex() {
  # generate_hex BYTES -> lowercase hex string (no trailing newline)
  local bytes="${1:-32}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
    printf '\n'
  fi
}

install_binary_with_backup() {
  # install_binary_with_backup SRC DEST
  local src="$1" dest="$2"
  install -d -m 0755 "$(dirname "$dest")"
  if [ -f "$dest" ]; then
    cp -p "$dest" "${dest}.bak"
    log "backed up existing binary to ${dest}.bak"
  fi
  install -m 0755 "$src" "$dest"
}

rollback_binary() {
  # rollback_binary DEST
  local dest="$1"
  [ -f "${dest}.bak" ] || die "no rollback backup found at ${dest}.bak"
  install -m 0755 "${dest}.bak" "$dest"
  log "restored ${dest} from ${dest}.bak"
}

ensure_system_user() {
  # ensure_system_user USER
  local user="$1"
  if ! id -u "$user" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
    log "created system user ${user}"
  fi
}

write_env_file() {
  # write_env_file PATH OWNER GROUP MODE  (content on stdin)
  local path="$1" owner="$2" group="$3" mode="$4"
  local tmp="${path}.tmp.$$"
  (
    umask 077
    cat >"$tmp"
  )
  chown "${owner}:${group}" "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
  log "wrote ${path} (${mode}, ${owner}:${group})"
}

service_action() {
  # service_action ACTION UNIT  (no-op when PITVIPER_NO_SYSTEMD=1 or systemctl is absent)
  local action="$1" unit="$2"
  if [ "${PITVIPER_NO_SYSTEMD:-0}" = "1" ]; then
    log "PITVIPER_NO_SYSTEMD=1; skipping systemctl ${action} ${unit}"
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found; skipping systemctl ${action} ${unit}"
    return 0
  fi
  if [ "$action" = "daemon-reload" ]; then
    systemctl daemon-reload
  else
    systemctl "$action" "$unit"
  fi
}
