<div align="center">

# Pit-Viper

**Read-Only by Default. Built for 256 MB VPS & Modern Homelabs.**  
**纯只读默认 · 专为 256 MB 入门级 VPS 与现代自托管环境打造的轻量监控平台**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)
[![Security: Read-Only Agent](https://img.shields.io/badge/Agent-Read--Only%20by%20Default-2ea44f.svg)](#non-goals--security-manifesto)
[![Build: Static](https://img.shields.io/badge/Build-CGO__ENABLED%3D0-informational.svg)](.goreleaser.yaml)

[English](#english) · [简体中文](#简体中文)

</div>

---

<a id="english"></a>

## English

**Pit-Viper** is an open-source, lightweight, self-hosted server and container monitoring platform written in pure Go with embedded SQLite (WAL).

It combines deep host/container/disk observability, monthly VPS bandwidth cycle tracking, and a backend-sanitized public status page—while enforcing a **physical read-only boundary** on the agent to eliminate remote command execution and RMM/C2 abuse risks.

### Key Highlights

- **Read-Only by Default (Zero Control Plane):** The agent contains no Web SSH, no arbitrary command execution, no file manager, no NAT traversal, no DDNS, and no remote self-updater. Downlink commands from the server are hardcoded to three read-only types (`ping`, `set_stream`, `update_probes`), verified by CI static checks.
- **Engineered for 256 MB Starter VPS:** Ships a dedicated `pit-viper-agent-lite` build (`-tags lite,netgo`) that reads Linux `/proc` directly with a reusable 8 KB buffer, sets `GOMAXPROCS=1` / `GOGC=25` / `GOMEMLIMIT=10MiB`, avoids UPX compression, and targets **5–8 MB RSS** (~25 MB/month bandwidth at 30s intervals).
- **Hybrid Sampling (30s Archive + On-Demand 1s Live):** Agents sample every second locally and upload 30-second windows containing both `avg` and `max` (never missing short spikes). Opening a node's detail page automatically triggers an in-memory **1-second SSE live stream** with zero extra database writes.
- **Deep Host, Container & Disk Observability (`pit-viper-agent`):** Tracks Docker/Podman container history via read-only `one-shot=true` API calls (through an isolated socket proxy), checks SATA/NVMe S.M.A.R.T. health without waking standby drives, and monitors ICMP/TCP/HTTP uptime plus SSL/TLS certificate expiration.
- **Reboot-Safe Monthly Traffic Cycles:** Tracks per-node billing reset days (1–28), unidirectional or bidirectional metering, and quota alerts—automatically correcting counter resets after VPS reboots.
- **Private by Default + Sanitized Public Status Page:** Authentication is required out of the box. The optional public status page is opt-in per node and strictly projected through a backend read-only DTO whitelist—physically stripping real IPs, hostnames, CPU models, kernel versions, container names, and raw probe targets.
- **Single Binary, Single Port, Zero gRPC Friction:** One HTTP port (`:8080`) serves the embedded Web UI, Admin API, Public Status Page, and Agent ingest (WebSocket with automatic HTTPS POST fallback). Works cleanly behind Nginx, Caddy, or Cloudflare.

### Positioning & Boundaries

Pit-Viper is designed to sit in the gap between pure homelab monitors and traditional VPS probe panels:

| Dimension | Pit-Viper | Pure Homelab Monitors (e.g., Beszel) | Traditional VPS Probe & O&M Panels (e.g., Komari / Nezha V2) |
|---|---|---|---|
| **Agent Security Model** | Strict read-only by design (no exec/shell code) | Read-only collector | Includes Web SSH / command execution / O&M control plane |
| **Container & Disk Health** | Docker/Podman history + S.M.A.R.T. (standard agent) | Strong (Docker/Podman, S.M.A.R.T., ZFS, GPU) | Primarily host metrics & service probes |
| **Public Status Page** | Opt-in, backend DTO-sanitized | Private login only | Supported |
| **VPS Monthly Traffic Billing** | Built-in billing cycles & reboot correction | Not built-in | Supported |
| **256 MB VPS Optimization** | Dedicated `agent-lite` (5–8 MB RSS target) + cgroup guardrails | General Go binary | General Go binary (community Rust agents available) |
| **Reverse Proxy Requirement** | Standard HTTP + WebSocket (with HTTP POST fallback) | Standard HTTP | HTTP + WebSocket (or HTTP/WS + gRPC for Nezha V2) |

### Non-Goals & Security Manifesto

To keep the attack surface minimal and prevent Pit-Viper from ever being classified or abused as a Remote Monitoring & Management (RMM) / C2 tool, the following are **permanent Non-Goals** (PRs adding these will not be accepted):

- ❌ Web SSH / interactive PTY terminals
- ❌ Arbitrary remote command execution (`exec`) or cron task runners
- ❌ Remote file browsing, uploading, downloading, or editing
- ❌ Built-in NAT traversal, reverse proxying, or DDNS clients
- ❌ Remote unsigned binary self-updates triggered by the server
- ❌ Unsandboxed server-side plugins or arbitrary frontend script injection

### Architecture Overview

- **Transport:** Outbound-only from Agent to Server (agents open **zero listening ports**). Authenticated via `HMAC-SHA256` with a 60-second clock skew window and 120-second nonce replay protection.
- **Storage:** Pure Go SQLite (`modernc.org/sqlite`) in WAL mode with a dedicated single-writer batching goroutine (`MaxOpenConns=1`) and tiered downsampling (`L0` 30s raw → `L1` 15m buckets → `L2` 1d archive). Safe online backups via `VACUUM INTO`.

### Quick Start

#### 1. Deploy Server (`pit-viper-server`)

> **Storage Notice:** Always mount `pit_viper_data` on local disk. Do **not** place SQLite WAL files on NFS/SMB network mounts.

```yaml
# docker-compose.server.yml
services:
  pit-viper-server:
    image: ghcr.io/yourwayai/pit-viper-server:latest
    container_name: pit-viper-server
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    tmpfs:
      - /tmp:noexec,nosuid,size=64m
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      - PITVIPER_LISTEN=:8080
      - PITVIPER_DATA_DIR=/var/lib/pit-viper
    volumes:
      - pit_viper_data:/var/lib/pit-viper

volumes:
  pit_viper_data:
```

```bash
docker compose -f docker-compose.server.yml up -d
```

#### 2. Deploy Agent on a 256 MB Starter VPS (`pit-viper-agent-lite` via `systemd`)

For low-memory VPS instances, run the static binary directly under `systemd`—do not run Docker just for a monitoring agent.

```bash
# 1. Create an unprivileged system user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. Download the static binary (verify SHA256 against checksums.txt)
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

The default `systemd` unit enforces `NoNewPrivileges=yes`, `ProtectSystem=strict`, zero Linux capabilities, `GOMEMLIMIT=10MiB`, `MemoryHigh=12M`, `MemoryMax=20M`, and `OOMScoreAdjust=500` so the agent always yields memory to your primary workloads under extreme pressure.

#### 3. Deploy Standard Agent with Container Monitoring (`pit-viper-agent`)

> **Security Rule:** Never bind-mount `/var/run/docker.sock` directly into the monitoring agent. Always isolate it behind a read-only socket proxy (`POST=0`, `CONTAINERS=1`, `EXEC=0`) on an `internal: true` Docker network.

```bash
# Uses deploy/docker/docker-compose.agent.yml (socket-proxy + pit-viper-agent)
export PITVIPER_NODE_ID=node_xxxxxxxx
export PITVIPER_AGENT_SECRET=replace_with_generated_secret
docker compose -f deploy/docker/docker-compose.agent.yml up -d
```

For optional S.M.A.R.T. disk health on bare-metal Linux hosts, apply the minimal-privilege Drop-in unit (`deploy/systemd/pit-viper-agent-smart.conf`) instead of running as `root`.

### Security & License

- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
- **License:** Released under the [MIT License](LICENSE).

---

<a id="简体中文"></a>

## 简体中文

**Pit-Viper** 是一款开源、轻量、可自托管的服务器与容器观测平台，基于纯 Go 与嵌入式 SQLite（WAL 模式）构建。

项目聚焦于 **“纯只读默认 + 容器与硬件观测 + 脱敏公开状态页”**：在补齐 VPS 月流量账期统计与公开状态展示的同时，从源码与协议层物理切除远程运维控制面，彻底规避探针沦为高危权限入口或被滥用为 C2/RMM 工具的风险。

### 核心卖点

- **物理级只读默认（零高危控制面）：** 探针源码与协议中彻底移除 Web SSH、任意命令执行、远程文件管理、内网穿透、DDNS 与远程自更新。服务端下行至探针的指令硬编码限定为 3 种只读白名单类型（`ping`、`set_stream`、`update_probes`），并由 CI 静态门禁强制校验。
- **为 256 MB 免费 / 入门级 VPS 深度瘦身：** 提供独立编译的 `pit-viper-agent-lite`（`-tags lite,netgo`），直读 Linux `/proc` 并复用 8 KB 固定缓冲区，默认启用 `GOMAXPROCS=1`、`GOGC=25`、`GOMEMLIMIT=10MiB`，严禁使用 UPX 压缩（避免解压常驻匿名内存拉高 RSS），目标常驻内存 **5–8 MB**（默认 30 秒上报月耗流量约 25 MB）。
- **混合采样（30 秒归档 + 按需 1 秒实时流）：** 探针本地保持每秒采样，常态每 30 秒上报包含窗口均值（`avg`）与峰值（`max`）的聚合包，既省流又不丢短时毛刺；当管理员打开节点详情页时，自动触发 **1 秒级纯内存 SSE 实时推送**，零额外写盘，关闭页面自动回落。
- **深度容器与存储观测（`pit-viper-agent` 标准版）：** 通过隔离的只读 Socket Proxy 调用 Docker/Podman `one-shot=true` 接口采集容器历史趋势；低频异步读取 SATA/NVMe S.M.A.R.T. 健康状态且不唤醒休眠硬盘；内置 ICMP/TCP/HTTP 探测与 SSL/TLS 证书到期告警。
- **抗重启月流量账期统计：** 支持按节点配置月度重置日（1–28 日）、单向/双向计费规则与流量配额预警，自动矫正 VPS 重启导致的网卡原始计数器归零。
- **默认私有 + 后端强制脱敏公开页：** 面板默认全站需登录认证；公开状态页按节点显式开启，服务端通过独立只读 DTO 白名单强类型投影，从后端物理剥离真实 IP、主机名、CPU 型号、内核版本、容器名与原始探测 URL，杜绝仅前端隐藏。
- **单二进制、单端口、零反代门槛：** 仅需暴露单个 HTTP 端口（`:8080`）承载前端面板、管理 API、公开页与探针接入（WebSocket 主通道 + HTTPS POST 自动回退），Nginx、Caddy、Cloudflare 开箱即用，无需配置 gRPC。

### 与同类工具的定位边界

Pit-Viper 并非试图成为“大而全的运维面板”，而是精准切入现有两类优秀开源工具之间的空白交集：

| 对比维度 | Pit-Viper | 纯 Homelab 深度监控（如 Beszel） | 传统 VPS 探针与综合运维面板（如 Komari / 哪吒 V2） |
|---|---|---|---|
| **探针安全边界** | 物理级纯只读（无终端/命令执行代码） | 纯只读采集器 | 内置 Web SSH / 命令执行 / 运维控制面 |
| **容器与磁盘健康** | 原生 Docker/Podman 历史 + S.M.A.R.T.（标准版） | 强项（Docker/Podman、S.M.A.R.T.、ZFS、GPU） | 偏重主机指标与网站/网络探测 |
| **脱敏公开状态页** | 支持（默认关闭，后端强白名单脱敏） | 不支持（默认私有登录） | 支持 |
| **VPS 月流量账期** | 内置账期重置与重启归零矫正 | 未内置 | 支持 |
| **256 MB 极低配优化** | 独立 `agent-lite`（目标 5–8 MB RSS）+ cgroup 护栏 | 通用 Go 二进制 | 通用 Go 二进制（社区提供 Rust 替代探针） |
| **反向代理门槛** | 标准 HTTP + WebSocket（支持 POST 回退） | 标准 HTTP | HTTP + WebSocket（哪吒 V2 单域复用需支持 gRPC） |

### Non-Goals 安全宣言（永久不做清单）

为守住最小信任边界与可审计性，以下功能属于 Pit-Viper 的**永久不做清单**（不接受引入此类能力的 PR）：

- ❌ Web SSH / 交互式远程终端（PTY）
- ❌ 任意远程命令执行（`exec`）或远控定时任务调度
- ❌ 远程文件浏览、上传、下载与在线编辑
- ❌ 内置内网穿透（NAT）、流量转发或 DDNS 客户端
- ❌ 由服务端远程下发执行的无签名二进制自更新
- ❌ 无沙箱隔离的服务端插件系统或自定义前端脚本注入

### 架构与安全机制简述

- **纯出向通信（零入站暴露）：** 探针不监听任何本地端口，仅主动出向连接服务端；采用 `HMAC-SHA256` 请求签名 + 60 秒时钟偏差窗口 + 120 秒 Nonce 防重放校验。
- **嵌入式高可靠存储：** 采用纯 Go `modernc.org/sqlite` 开启 WAL 模式，配合单写协程有界队列批处理提交（`MaxOpenConns=1`）消除锁竞争；内置 `L0`（30s）→ `L1`（15m）→ `L2`（1d）分层降采样与 `VACUUM INTO` 安全热备份。

### 快速部署指引

#### 1. 部署中心服务端（`pit-viper-server`）

> **存储红线：** 请务必将持久化数据卷挂载在**本地磁盘**，严禁将 SQLite WAL 文件存放于 NFS/SMB 等网络文件系统中，以免造成数据库损坏。

```yaml
# docker-compose.server.yml
services:
  pit-viper-server:
    image: ghcr.io/yourwayai/pit-viper-server:latest
    container_name: pit-viper-server
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    tmpfs:
      - /tmp:noexec,nosuid,size=64m
    ports:
      # 仅监听本机回环地址，通过宿主机 Nginx / Caddy 配置 HTTPS 反代
      - "127.0.0.1:8080:8080"
    environment:
      - PITVIPER_LISTEN=:8080
      - PITVIPER_DATA_DIR=/var/lib/pit-viper
    volumes:
      - pit_viper_data:/var/lib/pit-viper

volumes:
  pit_viper_data:
```

```bash
docker compose -f docker-compose.server.yml up -d
```

#### 2. 在 256 MB 入门级 VPS 上部署极简探针（推荐 `systemd` 直跑）

在 256 MB 内存机型上请直接使用 `systemd` 运行单二进制 `pit-viper-agent-lite`，不要仅为运行监控探针额外部署 Docker 守护进程。

```bash
# 1. 创建无登录权限的独立系统用户
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. 下载静态二进制（建议对照 Release 中的 checksums.txt 校验 SHA256）
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/pit-viper-agent-lite_linux_amd64.tar.gz
tar -xzf pit-viper-agent-lite_linux_amd64.tar.gz
sudo install -m 0755 pit-viper-agent-lite /usr/local/bin/pit-viper-agent

# 3. 写入在服务端后台生成的节点凭据
sudo install -d -m 0750 -o root -g pit-viper-agent /etc/pit-viper
sudo tee /etc/pit-viper/agent.env > /dev/null <<'EOF'
PITVIPER_SERVER_URL=https://monitor.example.com
PITVIPER_NODE_ID=node_xxxxxxxx
PITVIPER_AGENT_SECRET=replace_with_generated_secret
EOF
sudo chmod 0640 /etc/pit-viper/agent.env
sudo chown root:pit-viper-agent /etc/pit-viper/agent.env

# 4. 安装并启动最小权限 systemd 服务
sudo install -m 0644 deploy/systemd/pit-viper-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pit-viper-agent
```

默认 `systemd` 单元已启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、零 Linux Capabilities，并配置了 `GOMEMLIMIT=10MiB`、`MemoryHigh=12M`、`MemoryMax=20M` 与 `OOMScoreAdjust=500`——极端内存吃紧时优先牺牲探针，绝不拖垮主业务。

#### 3. 在 512 MB+ 宿主机上部署标准探针（含 Docker 观测）

> **容器安全红线：** 严禁将 `/var/run/docker.sock` 直接挂载进监控探针容器。官方 Compose 清单已通过处于无外网 `internal: true` 网络中的只读代理（`POST=0`、`CONTAINERS=1`、`EXEC=0`）完成最小权限隔离。

```bash
# 使用 deploy/docker/docker-compose.agent.yml（只读 socket-proxy + pit-viper-agent）
export PITVIPER_NODE_ID=node_xxxxxxxx
export PITVIPER_AGENT_SECRET=replace_with_generated_secret
docker compose -f deploy/docker/docker-compose.agent.yml up -d
```

如需在裸机 Linux 上开启 S.M.A.R.T. 硬盘健康采集，请按需应用最小权限 Drop-in 覆盖文件（`deploy/systemd/pit-viper-agent-smart.conf`），通过显式块设备白名单与精准 Capabilities 授权，切勿直接以 `root` 运行探针。

### 安全响应与开源协议

- **漏洞披露：** 请参阅 [SECURITY.md](SECURITY.md) 通过私密渠道提交安全报告。
- **开源协议：** 本项目基于 [MIT License](LICENSE) 开源。