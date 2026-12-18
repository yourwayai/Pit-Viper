<div align="center">

# Pit-Viper

**Read-Only by Default. Built for 256 MB VPS & Modern Homelabs.**

**English** · [简体中文](README.zh-CN.md)

[![CI](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml/badge.svg)](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)
[![Agent: Read-Only by Default](https://img.shields.io/badge/Agent-Read--Only%20by%20Default-2ea44f.svg)](#non-goals--security-manifesto)
[![Build: Static](https://img.shields.io/badge/Build-CGO__ENABLED%3D0-informational.svg)](.goreleaser.yaml)

[Highlights](#key-highlights) · [Comparison](#positioning--boundaries) · [Agent Flavors](#agent-flavors) · [Architecture](#architecture-overview) · [Quick Start](#quick-start) · [Non-Goals](#non-goals--security-manifesto) · [Roadmap](#roadmap)

</div>

---

> **Project Status:** M0–M2 and the v0.2 deep-observability features (container/S.M.A.R.T. telemetry, probes, alerts, live stream, read-only API keys) are **implemented** and **`v0.1.0` has been released** ([Release notes](https://github.com/yourwayai/Pit-Viper/releases/tag/v0.1.0)): multi-arch binaries and container images, minimal-privilege install scripts, verified restore drill and 50-node smoke benchmark. Long-running 72h / 7-day soak runs are tracked in the M3 checklist.

**Pit-Viper** is an open-source, lightweight, self-hosted server and container monitoring platform written in pure Go (`CGO_ENABLED=0`) with embedded SQLite (WAL).

It combines deep host/container/disk observability, monthly VPS bandwidth cycle tracking, and a backend-sanitized public status page—while enforcing a **physical read-only boundary** on the agent to eliminate remote command execution and RMM/C2 abuse risks.

---

## Key Highlights

- **Read-Only by Default (Zero Control Plane):** No Web SSH, no arbitrary command execution, no file manager, no NAT traversal, no DDNS, and no remote unsigned self-updater. Downlink instructions from the server are hardcoded to three read-only types (`ping`, `set_stream`, `update_probes`) and enforced by [scripts/check-agent-readonly.sh](scripts/check-agent-readonly.sh) in CI.
- **Engineered for 256 MB Starter VPS:** Ships a dedicated `pit-viper-agent-lite` build (`-tags lite,netgo`) that reads Linux `/proc` directly with a reusable 8 KiB buffer, applies `GOMAXPROCS=1` / `GOGC=25` / `GOMEMLIMIT=10MiB`, avoids UPX compression, and targets **5–8 MB RSS** (~25 MB/month bandwidth at 30s intervals).
- **Hybrid Sampling (30s Archive + On-Demand 1s Live):** Agents sample every second locally and report 30-second windows containing both `avg` and `max` (capturing short spikes without high bandwidth/disk overhead). Opening a node detail view triggers an in-memory **1-second SSE live stream** (`ephemeral: true`) with zero extra database writes.
- **Container & Disk Observability (`pit-viper-agent`):** Queries Docker/Podman stats via read-only `one-shot=true` endpoints behind an isolated socket proxy, checks SATA/NVMe S.M.A.R.T. health without waking standby disks, and monitors ICMP/TCP/HTTP uptime plus SSL/TLS certificate expiration.
- **Reboot-Safe Monthly Traffic Cycles:** Tracks per-node billing reset days (1–28), unidirectional or bidirectional metering, and quota alerts—automatically correcting raw NIC counter resets after VPS reboots.
- **Private by Default + Backend-Sanitized Public Status Page:** Authentication is required out of the box. The optional public status page is opt-in per node and projected through a strict backend DTO whitelist (`PublicNodeView`)—physically stripping real IPs, hostnames, CPU models, OS/kernel versions, container names, and raw probe targets.
- **Single Binary, Single Port, Zero gRPC Friction:** One HTTP port (`:8080`) serves the embedded Web UI, Admin API, Public Status Page, and Agent ingest (WebSocket with automatic HTTPS POST fallback). Works cleanly behind Nginx, Caddy, or Cloudflare.

---

## Positioning & Boundaries

Pit-Viper bridges the gap between pure homelab monitors and traditional VPS probe panels:

| Dimension | Pit-Viper | Pure Homelab Monitors (e.g., Beszel) | Traditional VPS Probe Panels (e.g., Komari / Nezha V2) |
|---|---|---|---|
| **Agent Security Model** | Strict read-only by design (no exec/shell code) | Read-only collector | Includes Web SSH / command execution / O&M control plane |
| **Container & Disk Health** | Docker/Podman history + S.M.A.R.T. (`agent`) | Strong (Docker/Podman, S.M.A.R.T., ZFS, GPU) | Primarily host metrics & service probes |
| **Public Status Page** | Opt-in, backend DTO-sanitized | Private login only | Supported |
| **Monthly Traffic Billing** | Built-in billing cycles & reboot correction | Not built-in | Supported |
| **256 MB VPS Optimization** | Dedicated `agent-lite` (5–8 MB RSS target) + cgroup guardrails | General Go binary | General Go binary (community Rust agents available) |
| **Reverse Proxy Requirement** | Standard HTTP + WebSocket (with POST fallback) | Standard HTTP | HTTP + WebSocket (or HTTP/WS + gRPC for Nezha V2) |

---

## Agent Flavors

| Binary | Target Host | Build Tags | Target RSS | Binary Size Goal | Capabilities |
|---|---|---|---|---|---|
| **`pit-viper-agent-lite`** | 256 MB Starter VPS (Linux) | `-tags lite,netgo` | **5–8 MB** | ≤ 6 MiB (CI gate) | Direct `/proc` host metrics, 1s→30s aggregation, HTTPS POST / WS |
| **`pit-viper-agent`** | 512 MB+ VPS & Homelabs | Default (`!lite`) | 10–18 MB | 8–12 MB | Host metrics + isolated Docker/Podman stats + S.M.A.R.T. + ICMP/TCP/HTTP/TLS probes |

---

## Architecture Overview

```text
+-------------------------------------------------------+
|  Monitored Node (Outbound-Only, Zero Listening Ports) |
|                                                       |
|  [pit-viper-agent]          [pit-viper-agent-lite]    |
|  (512 MB+ VPS / Homelab)    (256 MB Starter VPS)      |
|  - 1s sample -> 30s avg/max - Direct /proc + 8KB buf  |
|  - Read-only Docker proxy   - Zero Docker/SMART deps  |
|  - Standby-safe S.M.A.R.T.  - Pure HTTPS POST / WS    |
+---------------------------+---------------------------+
                            |
                            | WSS /agent/ws  |  HTTPS POST /agent/report
                            | Auth: HMAC-SHA256 + 60s skew + 120s nonce
                            v
+-------------------------------------------------------+
|     Reverse Proxy: Nginx / Caddy / Cloudflare         |
+---------------------------+---------------------------+
                            |
                            v
+-------------------------------------------------------+
|  Central Server [pit-viper-server] (Single Port :8080)|
|                                                       |
|  ├── /healthz          Liveness probe                 |
|  ├── /agent/*          HMAC ingest & read-only cmds   |
|  ├── /api/v1/admin/*   Session+CSRF / RO API Key + SSE|
|  ├── /api/v1/public/*  DTO-sanitized public status    |
|  └── Storage Engine    Single-writer batch -> WAL     |
+-------------------------------------------------------+
```

- **Transport & Auth:** Agents open zero listening ports. Every `/agent/*` request is signed with `HMAC-SHA256` over `METHOD\nPATH\nNODE_ID\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))`, checked against a ±60s clock window and a 120s nonce replay cache.
- **Storage:** Pure Go SQLite in `WAL` mode (`STRICT, WITHOUT ROWID`) with a dedicated single-writer batching goroutine (`MaxOpenConns=1`) and tiered downsampling (`L0` 30s raw → `L1` 15m buckets → `L2` 1d archive). Startup checks refuse NFS/SMB network mounts, and online backups use `VACUUM INTO`.

---

## Configuration Reference

### Server (`pit-viper-server`)

| Variable | Default | Description |
|---|---|---|
| `PITVIPER_LISTEN` | `127.0.0.1:8080` | HTTP listen address. One port serves the Web UI, Admin API, Public Status Page and agent ingest. |
| `PITVIPER_DATA_DIR` | `./data` | Directory for `pit-viper.db` (+ WAL/SHM) and `.master_key`. Must be on a local disk; NFS/SMB/CIFS mounts are rejected at startup. |
| `PITVIPER_ADMIN_PASSWORD` | _(generated per start)_ | Admin login password. If unset, a random password is generated on each start and printed to the log. |
| `PITVIPER_MASTER_KEY` | _(generated to `data/.master_key`)_ | 64 hex-char AES-256-GCM key used to encrypt node secrets and alert-channel credentials. |

### Agent (`pit-viper-agent` / `pit-viper-agent-lite`)

| Variable | Default | Description |
|---|---|---|
| `PITVIPER_SERVER_URL` | _(required)_ | Base URL of the server, e.g. `https://monitor.example.com`. |
| `PITVIPER_NODE_ID` | _(required)_ | Node ID generated when creating the node in the admin UI. |
| `PITVIPER_AGENT_SECRET` | _(required)_ | Per-node HMAC secret (returned once at creation or secret rotation). |
| `PITVIPER_REPORT_INTERVAL_SEC` | `30` | Metric report interval in seconds (values below `5` are ignored). |
| `PITVIPER_CONTAINER_PROXY_URL` | _(disabled)_ | Standard agent only: read-only Docker/Podman socket proxy URL, e.g. `http://docker-socket-proxy:2375`. |
| `PITVIPER_SMART_DEVICES` | _(disabled)_ | Standard agent only: comma/space-separated devices for `smartctl -n standby`, e.g. `/dev/sda,/dev/nvme0`. Only `/dev/...` paths are accepted. |

If the three required agent variables are unset, the agent logs a warning and runs in local dry-run sampling mode without sending data.

---

## Read-Only API Keys & Live Stream

- Admins can create and revoke `Bearer pv_ro_*` API keys via the UI or `GET/POST /api/v1/admin/api-keys` and `DELETE /api/v1/admin/api-keys/{id}`. The plaintext token is returned **only once**; the server stores only its SHA-256 hash.
- Read-only endpoints (no write operations, no secret access):
  - `GET /api/v1/ro/nodes` — node list with latest metrics.
  - `GET /api/v1/ro/nodes/{id}/metrics?from=&to=&span=auto|l0|l1|l2` — history query; `auto` stitches 48h of L0 (30s), 30d of L1 (15m) and 365d of L2 (1d); maximum range is 365 days.
- **Live stream:** opening a node detail view opens `GET /api/v1/admin/nodes/{id}/stream` (admin session, SSE, 1s frames). The server sends a `set_stream` downlink command over the agent's authenticated `GET /agent/ws` channel, relays samples in memory with **zero extra database writes**, and stops automatically when the page closes or the TTL expires.

---

## Probes, Alerts & Backup

- **Network & certificate probes** (`/api/v1/admin/probes`): `icmp`, `tcp`, `http`, `https` per node, hard-capped at **32 probes per node**, minimum interval **15s**, timeout up to 30s (default 5s). HTTPS probes record certificate expiry days for alerting.
- **Alert rules** (`/api/v1/admin/alerts/rules`): metrics `offline`, `cpu`, `mem`, `disk`, `traffic_quota_pct`, `smart_unhealthy`, `tls_expire_days`, `probe_down`, with debounce `duration_sec` and `cooldown_sec`; recovery notifications are sent automatically.
- **Notification channels** (`/api/v1/admin/alerts/channels`): `webhook` and `telegram` only. Credentials are AES-256-GCM encrypted at rest, masked in API responses, and can be tested with `POST /api/v1/admin/alerts/channels/{id}/test`.
- **Online backup:** `POST /api/v1/admin/system/backup` (or the "Backup DB" button) runs `VACUUM INTO` into a temporary file, streams it as `pit-viper-backup-<UTC>.db`, and removes the temporary file afterwards.
- **Restore:** stop the server, keep a copy of the current `pit-viper.db`, replace it with the backup, remove stale `pit-viper.db-wal` / `pit-viper.db-shm`, verify with `sqlite3 pit-viper.db "PRAGMA integrity_check;"` (expects `ok`), then start the server and confirm nodes, metrics, probes and alerts in the UI.

---

## Security Boundaries & Hardening

- **Admin sessions:** `HttpOnly`, `SameSite=Lax` cookie, `Secure` automatically when served over HTTPS or `X-Forwarded-Proto: https`; mutating requests require the `X-CSRF-Token` header and a same-origin `Origin`/`Referer`.
- **Rate limits:** login and public status endpoints are rate-limited per client IP (10/min and 60/min defaults, returning `429` with `Retry-After`); the public status response is cached for 5s. `X-Forwarded-For` / `X-Real-IP` are only honored when the direct peer is loopback/private, and the right-most untrusted address is used.
- **Response headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, a strict `Content-Security-Policy`, plus `Strict-Transport-Security` on HTTPS requests.
- **Public status page:** opt-in per node, served only from the whitelisted `PublicNodeView` DTO (no IDs, IPs, hostnames, CPU model, OS/kernel, container names, raw probe targets or absolute traffic bytes).
- **Agent boundary:** CI static read-only scan, zero inbound ports, HMAC-SHA256 + 60s clock window + 120s nonce replay protection on every `/agent/*` call, and only three read-only downlink commands (`ping`, `set_stream`, `update_probes`).
- **Docker socket:** never bind-mount `/var/run/docker.sock` into the agent; use the bundled read-only socket proxy (`POST=0`, `EXEC=0`, `CONTAINERS=1`) on an `internal: true` network.

---

## Non-Goals & Security Manifesto

To keep the attack surface minimal and prevent Pit-Viper from ever being classified or abused as a Remote Monitoring & Management (RMM) / C2 tool, the following are **permanent Non-Goals** (PRs adding them will not be accepted):

- ❌ Web SSH / interactive PTY terminals
- ❌ Arbitrary remote command execution (`exec`) or cron task runners
- ❌ Remote file browsing, uploading, downloading, or editing
- ❌ Built-in NAT traversal, reverse proxying, or DDNS clients
- ❌ Remote unsigned binary self-updates triggered by the server
- ❌ Unsandboxed server-side plugins or arbitrary frontend script injection

---

## Quick Start

### 1. Deploy Central Server (`pit-viper-server`)

> **Storage Notice:** Always mount `pit_viper_data` on local disk. Do **not** place SQLite WAL files on NFS/SMB network mounts.

Using the official hardened Compose manifest ([deploy/docker/docker-compose.server.yml](deploy/docker/docker-compose.server.yml)):

```bash
# Create local secrets next to the manifest (deploy/docker/.env is git-ignored)
cat > deploy/docker/.env <<'EOF'
PITVIPER_ADMIN_PASSWORD=replace-with-a-long-random-password
PITVIPER_MASTER_KEY=replace-with-64-hex-chars-from-openssl-rand-hex-32
EOF

docker compose -f deploy/docker/docker-compose.server.yml up -d
```

- `PITVIPER_ADMIN_PASSWORD` is required for a stable login: if it is unset, the server generates a random password on every start and logs it once, so a container restart locks out the previous password.
- `PITVIPER_MASTER_KEY` (64 hex chars / 32 bytes) encrypts node secrets and alert-channel credentials. If omitted, the server creates `data/.master_key` (0600) on first start; back that file up or the encrypted secrets become unrecoverable.
- The container runs as non-root `65532:65532` on `gcr.io/distroless/static-debian13:nonroot` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and binds only `127.0.0.1:8080` for reverse-proxying via Nginx or Caddy. It also ships a built-in Compose `healthcheck` (`pit-viper-server -healthcheck`, which probes `GET /healthz`).
- Image tags are pinned via `PITVIPER_VERSION` (default `0.1.0`); set it in `deploy/docker/.env` when upgrading.

### 2. Deploy Lite Agent on a 256 MB Starter VPS (`systemd`)

For low-memory VPS instances, run the static binary directly under `systemd`—do not run a Docker daemon just for a monitoring agent.

```bash
# 1. Create an unprivileged system user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. Download the static binary and verify it against the release checksums
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/pit-viper-agent-lite_linux_amd64.tar.gz
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/checksums.txt
grep 'pit-viper-agent-lite_linux_amd64.tar.gz' checksums.txt | sha256sum -c -
tar -xzf pit-viper-agent-lite_linux_amd64.tar.gz
sudo install -m 0755 pit-viper-agent-lite /usr/local/bin/pit-viper-agent

# 3. Configure node credentials (generated in the Server Admin UI)
sudo install -d -m 0750 -o root -g pit-viper-agent /etc/pit-viper
sudo tee /etc/pit-viper/agent.env > /dev/null <<'EOF'
PITVIPER_SERVER_URL=https://monitor.example.com
PITVIPER_NODE_ID=node_xxxxxxxx
PITVIPER_AGENT_SECRET=replace_with_generated_secret
EOF
sudo chmod 0640 /etc/pit-viper/agent.env
sudo chown root:pit-viper-agent /etc/pit-viper/agent.env

# 4. Install and start the hardened systemd unit
sudo install -m 0644 deploy/systemd/pit-viper-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pit-viper-agent
```

The default unit ([deploy/systemd/pit-viper-agent.service](deploy/systemd/pit-viper-agent.service)) enforces `NoNewPrivileges=yes`, `ProtectSystem=strict`, zero capabilities, `GOMEMLIMIT=10MiB`, `MemoryHigh=12M`, `MemoryMax=20M`, and `OOMScoreAdjust=500` so the agent yields memory to primary workloads under pressure.

### 3. Deploy Standard Agent with Container Monitoring (`pit-viper-agent`)

> **Security Rule:** Never bind-mount `/var/run/docker.sock` directly into the monitoring agent. Always isolate it behind a read-only socket proxy (`POST=0`, `CONTAINERS=1`, `EXEC=0`) on an `internal: true` Docker network.

```bash
export PITVIPER_SERVER_URL=https://monitor.example.com
export PITVIPER_NODE_ID=node_xxxxxxxx
export PITVIPER_AGENT_SECRET=replace_with_generated_secret
docker compose -f deploy/docker/docker-compose.agent.yml up -d
```

Alternatively, put the same three variables in an env file and pass it with `--env-file` (the file contains credentials, so keep it `0600`):

```bash
cat > agent.env <<'EOF'
PITVIPER_SERVER_URL=https://monitor.example.com
PITVIPER_NODE_ID=node_xxxxxxxx
PITVIPER_AGENT_SECRET=replace_with_generated_secret
EOF
chmod 0600 agent.env
docker compose -f deploy/docker/docker-compose.agent.yml --env-file agent.env up -d
```

The standard agent image is pinned through `PITVIPER_VERSION` (default `0.1.0`) and the bundled socket proxy is pinned to `lscr.io/linuxserver/socket-proxy:3.4.9`; override `PITVIPER_VERSION` in the environment or an `.env` file when upgrading.

For optional S.M.A.R.T. disk health on bare-metal Linux hosts, apply the minimal-privilege drop-in ([deploy/systemd/pit-viper-agent-smart.conf](deploy/systemd/pit-viper-agent-smart.conf)) with explicit read-only `DeviceAllow=` entries instead of running as `root`.

### 4. Automated Install Scripts (install / rollback / uninstall)

Instead of the manual steps above you can run the hardened installers from a repository checkout. They create the dedicated system user, write `/etc/pit-viper/*.env` with `0640` permissions, install the hardened systemd unit, verify the release archive against `checksums.txt` **before** installing anything, and keep the previous binary as `*.bak` for rollback:

```bash
# Central server (generates admin password and master key on first install if not provided)
sudo bash scripts/install-server.sh

# Agent (standard flavor; use PITVIPER_AGENT_FLAVOR=lite for 256 MB VPS)
PITVIPER_SERVER_URL=https://monitor.example.com \
PITVIPER_NODE_ID=node_xxxxxxxx \
PITVIPER_AGENT_SECRET=replace_with_generated_secret \
sudo -E bash scripts/install-agent.sh

# Roll back to the previous binary, or uninstall (keeps data and config)
sudo bash scripts/install-server.sh rollback
sudo bash scripts/install-agent.sh uninstall
```

Supported overrides: `PITVIPER_VERSION` (default `0.1.0`), `PITVIPER_BASE_URL` (mirror), `PITVIPER_AGENT_FLAVOR` (`standard`/`lite`), `PITVIPER_LISTEN`, `PITVIPER_DATA_DIR`, `PITVIPER_ADMIN_PASSWORD`, `PITVIPER_MASTER_KEY`. Non-HTTPS download URLs are rejected unless `PITVIPER_ALLOW_INSECURE_DOWNLOAD=1` is explicitly set for a local test mirror.

---

## Development & Quality Gates

Requires **Go 1.26+** and **Node.js 22+**:

```bash
# Build placeholder web assets & all three static Go binaries (CGO_ENABLED=0)
make build

# Run unit tests with race detector (default build + lite-tagged agent packages)
make test

# Run only the lite-tagged agent/protocol tests
make test-lite

# Run the agent read-only boundary & DCE static scan
make check-readonly
```

Repository layout:

```text
├── cmd/server/              # Central server entrypoint
├── cmd/agent/               # Standard & lite (-tags lite,netgo) agent entrypoints
├── internal/protocol/       # Read-only wire envelopes, clamping & HMAC/nonce auth
├── internal/agent/          # Collectors (proc/docker/smart/probe), aggregator, transport
├── internal/server/         # API router, config/fs check, storage DDL, alert primitives
├── web/                     # Embedded frontend assets (embed.FS)
├── deploy/                  # Hardened Dockerfiles, Compose files, and systemd units
└── scripts/                 # CI read-only & DCE static verification scripts
```

---

## Roadmap

- **M0 (Foundation & Gates):** Monorepo layout, read-only protocol & HMAC/nonce auth, SQLite schema DDL, CI read-only/size gates, GoReleaser v2 config.
- **M1 (Core Loop & Lite Agent):** `pit-viper-agent-lite` Linux `/proc` parsers, WS/POST dual-stack transport, single-writer SQLite WAL engine, 1s SSE live stream, reboot-safe monthly traffic billing.
- **M2 (Deep Observability & Alerts):** Docker/Podman `one-shot` stats, standby-safe S.M.A.R.T., ICMP/TCP/HTTP/TLS probes, Webhook/Telegram alerts, sanitized public status UI.
- **M3 (`v0.1.0` Release):** Stress benchmarks (50–100 nodes), install scripts, and initial multi-arch binary/container release. **Released** — see the [v0.1.0 release notes](https://github.com/yourwayai/Pit-Viper/releases/tag/v0.1.0).

---

## Security & License

- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md) for private disclosure instructions.
- **License:** Released under the [MIT License](LICENSE).
