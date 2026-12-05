<div align="center">

# Pit-Viper

**Read-Only by Default. Built for 256 MB VPS & Modern Homelabs.**

**English** · [简体中文](README.zh-CN.md)

[![CI](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml/badge.svg)](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)
[![Agent: Read-Only by Default](https://img.shields.io/badge/Agent-Read--Only%20by%20Default-2ea44f.svg)](#non-goals--security-manifesto)
[![Build: Static](https://img.shields.io/badge/Build-CGO__ENABLED%3D0-informational.svg)](.goreleaser.yaml)

[Highlights](#key-highlights) · [Comparison](#positioning--boundaries) · [Agent Flavors](#agent-flavors) · [Architecture](#architecture-overview) · [Quick Start](#quick-start) · [Non-Goals](#non-goals--security-manifesto) · [Roadmap](#roadmap)

</div>

---

> **Project Status:** Pit-Viper is currently in **M0–M1 active development**. The monorepo skeleton, read-only wire protocol & HMAC/nonce authentication, `embed.FS` packaging, deployment manifests, and CI/CD security & size gates are in place; full collectors, SQLite WAL batch ingestion, and the Web UI are being built out toward `v0.1.0`.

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
docker compose -f deploy/docker/docker-compose.server.yml up -d
```

The container runs as non-root `65532:65532` on `gcr.io/distroless/static-debian13:nonroot` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and binds only `127.0.0.1:8080` for reverse-proxying via Nginx or Caddy.

### 2. Deploy Lite Agent on a 256 MB Starter VPS (`systemd`)

For low-memory VPS instances, run the static binary directly under `systemd`—do not run a Docker daemon just for a monitoring agent.

```bash
# 1. Create an unprivileged system user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. Download the static binary (verify SHA256 against checksums.txt once v0.1.0 is released)
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/pit-viper-agent-lite_linux_amd64.tar.gz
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

For optional S.M.A.R.T. disk health on bare-metal Linux hosts, apply the minimal-privilege drop-in ([deploy/systemd/pit-viper-agent-smart.conf](deploy/systemd/pit-viper-agent-smart.conf)) with explicit read-only `DeviceAllow=` entries instead of running as `root`.

---

## Development & Quality Gates

Requires **Go 1.24+** and **Node.js 22+**:

```bash
# Build placeholder web assets & all three static Go binaries (CGO_ENABLED=0)
make build

# Run unit tests with race detector
make test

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
- **M2 (Deep Observability & Alerts):** Docker/Podman `one-shot` stats, standby-safe S.M.A.R.T., ICMP/TCP/HTTP/TLS probes, Webhook/Telegram/Email alerts, sanitized public status UI.
- **M3 (`v0.1.0` Release):** Stress benchmarks (50–100 nodes), install scripts, and initial multi-arch binary/container release.

---

## Security & License

- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md) for private disclosure instructions.
- **License:** Released under the [MIT License](LICENSE).
