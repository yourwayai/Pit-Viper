<div align="center">

# Pit-Viper

**纯只读默认 · 专为 256 MB 入门级 VPS 与现代自托管环境打造的轻量监控平台**

[English](README.md) · **简体中文**

[![CI](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml/badge.svg)](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)
[![Agent: Read-Only by Default](https://img.shields.io/badge/Agent-Read--Only%20by%20Default-2ea44f.svg)](#non-goals-安全宣言永久不做清单)
[![Build: Static](https://img.shields.io/badge/Build-CGO__ENABLED%3D0-informational.svg)](.goreleaser.yaml)

[核心卖点](#核心卖点) · [定位边界](#与同类工具的定位边界) · [探针版本](#探针分级规格) · [架构简述](#架构与安全机制简述) · [快速部署](#快速部署指引) · [安全宣言](#non-goals-安全宣言永久不做清单) · [开发路线](#研发里程碑)

</div>

---

> **项目状态：** M0–M2 与 v0.2 深度观测功能（容器 / S.M.A.R.T. 遥测、探测、告警、实时流、只读 API Key）**已实现**，且 **`v0.1.0` 正式发布**（[Release notes](https://github.com/yourwayai/Pit-Viper/releases/tag/v0.1.0)）：多架构二进制与容器镜像、最小权限安装脚本、在线备份恢复演练与 50 节点冒烟压测均已验收；72h / 7 天长时间运行在 M3 清单中持续跟踪。

**Pit-Viper** 是一款开源、轻量、可自托管的服务器与容器观测平台，基于纯 Go（`CGO_ENABLED=0`）与嵌入式 SQLite（WAL 模式）构建。

项目聚焦于 **“纯只读默认 + 容器与硬件观测 + 脱敏公开状态页”**：在补齐 VPS 月流量账期统计与公开状态展示的同时，从源码与协议层物理切除远程运维控制面，彻底规避探针沦为高危权限入口或被滥用为 C2/RMM 工具的风险。

---

## 核心卖点

- **物理级只读默认（零高危控制面）：** 探针源码与协议中彻底移除 Web SSH、任意命令执行、远程文件管理、内网穿透、DDNS 与远程自更新。服务端下行至探针的指令硬编码限定为 3 种只读白名单类型（`ping`、`set_stream`、`update_probes`），并由 [scripts/check-agent-readonly.sh](scripts/check-agent-readonly.sh) 在 CI 中强制校验。
- **为 256 MB 免费 / 入门级 VPS 深度瘦身：** 提供独立编译的 `pit-viper-agent-lite`（`-tags lite,netgo`），直读 Linux `/proc` 并复用 8 KiB 固定缓冲区，默认启用 `GOMAXPROCS=1`、`GOGC=25`、`GOMEMLIMIT=10MiB`，严禁使用 UPX 压缩（避免解压常驻匿名内存拉高 RSS），目标常驻内存 **5–8 MB**（默认 30 秒上报月耗流量约 25 MB）。
- **混合采样（30 秒归档 + 按需 1 秒实时流）：** 探针本地保持每秒采样，常态每 30 秒上报包含窗口均值（`avg`）与峰值（`max`）的聚合包，既省流又不丢短时毛刺；当管理员打开节点详情页时，自动触发 **1 秒级纯内存 SSE 实时推送**（`ephemeral: true`），零额外写盘，关闭页面自动回落。
- **深度容器与存储观测（`pit-viper-agent` 标准版）：** 通过隔离的只读 Socket Proxy 调用 Docker/Podman `one-shot=true` 接口采集容器历史趋势；低频异步读取 SATA/NVMe S.M.A.R.T. 健康状态且不唤醒休眠硬盘；内置 ICMP/TCP/HTTP 探测与 SSL/TLS 证书到期告警。
- **抗重启月流量账期统计：** 支持按节点配置月度重置日（1–28 日）、单向/双向计费规则与流量配额预警，自动矫正 VPS 重启导致的网卡原始计数器归零。
- **默认私有 + 后端强制脱敏公开页：** 面板默认全站需登录认证；公开状态页按节点显式开启，服务端通过独立只读 DTO 白名单（`PublicNodeView`）强类型投影，从后端物理剥离真实 IP、主机名、CPU 型号、系统/内核版本、容器名与原始探测 URL，杜绝仅前端隐藏。
- **单二进制、单端口、零反代门槛：** 仅需暴露单个 HTTP 端口（`:8080`）承载前端面板、管理 API、公开页与探针接入（WebSocket 主通道 + HTTPS POST 自动回退），Nginx、Caddy、Cloudflare 开箱即用，无需配置 gRPC。

---

## 与同类工具的定位边界

Pit-Viper 并非试图成为“大而全的运维面板”，而是精准切入现有两类优秀开源工具之间的空白交集：

| 对比维度 | Pit-Viper | 纯 Homelab 深度监控（如 Beszel） | 传统 VPS 探针面板（如 Komari / 哪吒 V2） |
|---|---|---|---|
| **探针安全边界** | 物理级纯只读（无终端/命令执行代码） | 纯只读采集器 | 内置 Web SSH / 命令执行 / 运维控制面 |
| **容器与磁盘健康** | 原生 Docker/Podman 历史 + S.M.A.R.T.（标准版） | 强项（Docker/Podman、S.M.A.R.T.、ZFS、GPU） | 偏重主机指标与网站/网络探测 |
| **脱敏公开状态页** | 支持（默认关闭，后端强白名单脱敏） | 不支持（默认私有登录） | 支持 |
| **VPS 月流量账期** | 内置账期重置与重启归零矫正 | 未内置 | 支持 |
| **256 MB 极低配优化** | 独立 `agent-lite`（目标 5–8 MB RSS）+ cgroup 护栏 | 通用 Go 二进制 | 通用 Go 二进制（社区提供 Rust 替代探针） |
| **反向代理门槛** | 标准 HTTP + WebSocket（支持 POST 回退） | 标准 HTTP | HTTP + WebSocket（哪吒 V2 单域复用需支持 gRPC） |

---

## 探针分级规格

| 探针形态 | 适用机型 | 编译标签 | 常驻 RSS 目标 | 磁盘体积目标 | 采集能力 |
|---|---|---|---|---|---|
| **`pit-viper-agent-lite`** | 256 MB 入门级 Linux VPS | `-tags lite,netgo` | **5–8 MB** | ≤ 6 MiB（CI 门禁） | `/proc` 直读主机指标、1s→30s 聚合、HTTPS POST / WS |
| **`pit-viper-agent`** | 512 MB+ VPS / Homelab | 默认（`!lite`） | 10–18 MB | 8–12 MB | 主机指标 + 只读容器代理 + S.M.A.R.T. + ICMP/TCP/HTTP/TLS 探测 |

---

## 架构与安全机制简述

```text
+-------------------------------------------------------+
|  被控节点（无入站监听端口，纯主动出向 Outbound Only）     |
|                                                       |
|  [pit-viper-agent]          [pit-viper-agent-lite]    |
|  (512 MB+ VPS / Homelab)    (256 MB 入门级 VPS)       |
|  - 1s 采样 + 30s avg/max    - 直读 /proc + 8KB 复用缓冲|
|  - 隔离只读 Docker 代理      - 零 Docker/SMART 重依赖   |
|  - 防唤醒 S.M.A.R.T.        - 纯 HTTPS POST / WS 上报  |
+---------------------------+---------------------------+
                            |
                            | WSS /agent/ws  |  HTTPS POST /agent/report
                            | 鉴权：HMAC-SHA256 + 60s 时间窗 + 120s Nonce 防重放
                            v
+-------------------------------------------------------+
|      常规反向代理：Nginx / Caddy / Cloudflare          |
+---------------------------+---------------------------+
                            |
                            v
+-------------------------------------------------------+
|  中心服务端 [pit-viper-server]（单二进制，单一端口 :8080）|
|                                                       |
|  ├── /healthz          进程存活探针                   |
|  ├── /agent/*          HMAC 接入与只读下行指令        |
|  ├── /api/v1/admin/*   Session+CSRF / 只读 Key + SSE  |
|  ├── /api/v1/public/*  强类型 DTO 脱敏公开页          |
|  └── Storage Engine    单写协程批处理 -> SQLite WAL   |
+-------------------------------------------------------+
```

- **纯出向通信（零入站暴露）：** 探针不监听任何本地端口，仅主动出向连接服务端；所有 `/agent/*` 请求基于 `METHOD\nPATH\nNODE_ID\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))` 计算 `HMAC-SHA256` 签名，校验 60 秒时钟偏差窗口与 120 秒 Nonce 防重放。
- **嵌入式高可靠存储：** 采用纯 Go SQLite 开启 `WAL` 模式（`STRICT, WITHOUT ROWID`），配合单写协程有界队列批处理提交（`MaxOpenConns=1`）消除锁竞争；内置 `L0`（30s）→ `L1`（15m）→ `L2`（1d）分层降采样；启动自检拒绝 NFS/SMB 网络挂载卷，在线备份强制使用 `VACUUM INTO`。

---

## 配置参考

### 服务端（`pit-viper-server`）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `PITVIPER_LISTEN` | `127.0.0.1:8080` | HTTP 监听地址。单一端口同时承载 Web 面板、管理 API、公开状态页与探针接入。 |
| `PITVIPER_DATA_DIR` | `./data` | 存放 `pit-viper.db`（含 WAL/SHM）与 `.master_key` 的目录。必须位于本地磁盘，NFS/SMB/CIFS 挂载会在启动时被拒绝。 |
| `PITVIPER_ADMIN_PASSWORD` | _（每次启动随机生成）_ | 管理员登录密码。未设置时每次启动生成随机密码并打印到日志。 |
| `PITVIPER_MASTER_KEY` | _（生成至 `data/.master_key`）_ | 64 位十六进制 AES-256-GCM 主密钥，用于加密节点密钥与告警渠道凭据。 |

### 探针（`pit-viper-agent` / `pit-viper-agent-lite`）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `PITVIPER_SERVER_URL` | _（必填）_ | 服务端基础 URL，例如 `https://monitor.example.com`。 |
| `PITVIPER_NODE_ID` | _（必填）_ | 在管理端创建节点时生成的节点 ID。 |
| `PITVIPER_AGENT_SECRET` | _（必填）_ | 节点级 HMAC 密钥（创建或轮换密钥时仅返回一次）。 |
| `PITVIPER_REPORT_INTERVAL_SEC` | `30` | 指标上报间隔（秒），小于 `5` 的值会被忽略。 |
| `PITVIPER_CONTAINER_PROXY_URL` | _（默认关闭）_ | 仅标准版：只读 Docker/Podman socket proxy 地址，例如 `http://docker-socket-proxy:2375`。 |
| `PITVIPER_SMART_DEVICES` | _（默认关闭）_ | 仅标准版：传给 `smartctl -n standby` 的设备清单（逗号或空格分隔），例如 `/dev/sda,/dev/nvme0`。仅接受 `/dev/...` 路径。 |

三个必填探针变量未设置时，探针会打印警告并进入本地 dry-run 采样模式，不上报数据。

---

## 只读 API Key 与实时流

- 管理员可在面板或通过 `GET/POST /api/v1/admin/api-keys`、`DELETE /api/v1/admin/api-keys/{id}` 创建和撤销 `Bearer pv_ro_*` API Key。明文 token **仅在创建时返回一次**，服务端只保存其 SHA-256 哈希。
- 只读接口（无写操作、无法读取密钥）：
  - `GET /api/v1/ro/nodes` —— 节点列表及最新指标。
  - `GET /api/v1/ro/nodes/{id}/metrics?from=&to=&span=auto|l0|l1|l2` —— 历史查询；`auto` 自动拼接 48 小时 L0（30s）、30 天 L1（15m）与 365 天 L2（1d）；最大查询跨度为 365 天。
- **实时流：** 打开节点详情页会建立 `GET /api/v1/admin/nodes/{id}/stream`（管理员会话，SSE，1 秒帧）。服务端通过探针已鉴权的 `GET /agent/ws` 通道下发 `set_stream` 指令，在内存中转发采样，**零额外写盘**，页面关闭或 TTL 到期后自动停止。

---

## 探测、告警与备份

- **网络与证书探测**（`/api/v1/admin/probes`）：每个节点支持 `icmp`、`tcp`、`http`、`https`，硬上限 **32 条/节点**、最小间隔 **15s**、超时最高 30s（默认 5s）。HTTPS 探测会记录证书到期天数用于告警。
- **告警规则**（`/api/v1/admin/alerts/rules`）：支持 `offline`、`cpu`、`mem`、`disk`、`traffic_quota_pct`、`smart_unhealthy`、`tls_expire_days`、`probe_down`，支持持续时长 `duration_sec` 与冷却 `cooldown_sec`，恢复时自动发送恢复通知。
- **通知渠道**（`/api/v1/admin/alerts/channels`）：仅支持 `webhook` 与 `telegram`。凭据使用 AES-256-GCM 加密落盘、接口返回强制脱敏，可通过 `POST /api/v1/admin/alerts/channels/{id}/test` 测试。
- **在线备份：** `POST /api/v1/admin/system/backup`（或面板“Backup DB”按钮）通过 `VACUUM INTO` 生成临时文件，以 `pit-viper-backup-<UTC>.db` 流式下载，结束后立即删除临时文件。
- **恢复：** 停止服务端，备份当前 `pit-viper.db`，用备份文件替换它，删除残留的 `pit-viper.db-wal` / `pit-viper.db-shm`，执行 `sqlite3 pit-viper.db "PRAGMA integrity_check;"`（应返回 `ok`），再启动服务端并在面板核对节点、指标、探测与告警数据。

---

## 安全边界与加固

- **管理员会话：** Cookie 为 `HttpOnly`、`SameSite=Lax`，在 HTTPS 或 `X-Forwarded-Proto: https` 下自动加 `Secure`；写操作要求 `X-CSRF-Token` 请求头与同源 `Origin`/`Referer`。
- **限流：** 登录与公开状态接口按客户端 IP 限流（默认 10 次/分与 60 次/分，超限返回 `429` 与 `Retry-After`）；公开状态响应缓存 5 秒。仅当直连对端为回环/私网地址时才信任 `X-Forwarded-For` / `X-Real-IP`，并取最右侧不可信地址。
- **响应头：** `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`、严格 `Content-Security-Policy`，HTTPS 请求额外返回 `Strict-Transport-Security`。
- **公开状态页：** 按节点显式开启，仅通过白名单 DTO `PublicNodeView` 输出（不含 ID、IP、主机名、CPU 型号、系统/内核、容器名、原始探测目标与绝对流量字节数）。
- **探针边界：** CI 静态只读扫描、零入站端口、每次 `/agent/*` 请求均校验 HMAC-SHA256 + 60 秒时间窗 + 120 秒 Nonce 防重放，下行仅 3 种只读指令（`ping`、`set_stream`、`update_probes`）。
- **Docker Socket：** 严禁把 `/var/run/docker.sock` 直接挂进探针；使用官方清单内置的只读 socket proxy（`POST=0`、`EXEC=0`、`CONTAINERS=1`）并置于 `internal: true` 网络。

---

## Non-Goals 安全宣言（永久不做清单）

为守住最小信任边界与可审计性，以下功能属于 Pit-Viper 的**永久不做清单**（不接受引入此类能力的 PR）：

- ❌ Web SSH / 交互式远程终端（PTY）
- ❌ 任意远程命令执行（`exec`）或远控定时任务调度
- ❌ 远程文件浏览、上传、下载与在线编辑
- ❌ 内置内网穿透（NAT）、流量转发或 DDNS 客户端
- ❌ 由服务端远程下发执行的无签名二进制自更新
- ❌ 无沙箱隔离的服务端插件系统或自定义前端脚本注入

---

## 快速部署指引

### 1. 部署中心服务端（`pit-viper-server`）

> **存储红线：** 请务必将持久化数据卷挂载在**本地磁盘**，严禁将 SQLite WAL 文件存放于 NFS/SMB 等网络文件系统中，以免造成数据库损坏。

直接使用官方最小权限 Compose 清单（[deploy/docker/docker-compose.server.yml](deploy/docker/docker-compose.server.yml)）：

```bash
# 在清单同目录创建本地密钥文件（deploy/docker/.env 已被 git 忽略）
cat > deploy/docker/.env <<'EOF'
PITVIPER_ADMIN_PASSWORD=replace-with-a-long-random-password
PITVIPER_MASTER_KEY=replace-with-64-hex-chars-from-openssl-rand-hex-32
EOF

docker compose -f deploy/docker/docker-compose.server.yml up -d
```

- `PITVIPER_ADMIN_PASSWORD` 是稳定登录的必要条件：未设置时服务端会在**每次启动**生成新的随机密码并只打印一次到日志，容器重启后旧密码立即失效。
- `PITVIPER_MASTER_KEY`（64 位十六进制 / 32 字节）用于加密节点密钥与告警渠道凭据；未设置时首次启动会生成 `data/.master_key`（0600），请务必备份该文件，否则加密凭据不可恢复。
- 容器基于无 Shell 的 `gcr.io/distroless/static-debian13:nonroot`（UID `65532`）运行，默认开启 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`，并仅绑定本机 `127.0.0.1:8080` 供 Nginx / Caddy 配置 HTTPS 反代；内置 Compose `healthcheck`（`pit-viper-server -healthcheck`，探测 `GET /healthz`）。
- 镜像版本通过 `PITVIPER_VERSION` 固定（默认 `0.1.0`），升级时在 `deploy/docker/.env` 中修改。

### 2. 在 256 MB 入门级 VPS 上部署极简探针（推荐 `systemd` 直跑）

在 256 MB 内存机型上请直接使用 `systemd` 运行单二进制 `pit-viper-agent-lite`，不要仅为运行监控探针额外部署 Docker 守护进程。

```bash
# 1. 创建无登录权限的独立系统用户
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. 下载静态二进制并用发布页 checksums.txt 校验 SHA256
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/pit-viper-agent-lite_linux_amd64.tar.gz
curl -fsSLO https://github.com/yourwayai/Pit-Viper/releases/latest/download/checksums.txt
grep 'pit-viper-agent-lite_linux_amd64.tar.gz' checksums.txt | sha256sum -c -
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

默认服务单元（[deploy/systemd/pit-viper-agent.service](deploy/systemd/pit-viper-agent.service)）已启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、零 Linux Capabilities，并配置了 `GOMEMLIMIT=10MiB`、`MemoryHigh=12M`、`MemoryMax=20M` 与 `OOMScoreAdjust=500`——极端内存吃紧时优先牺牲探针，绝不拖垮主业务。

### 3. 在 512 MB+ 宿主机上部署标准探针（含 Docker 观测）

> **容器安全红线：** 严禁将 `/var/run/docker.sock` 直接挂载进监控探针容器。官方清单已通过处于无外网 `internal: true` 网络中的只读代理（`POST=0`、`CONTAINERS=1`、`EXEC=0`）完成最小权限隔离。

```bash
export PITVIPER_SERVER_URL=https://monitor.example.com
export PITVIPER_NODE_ID=node_xxxxxxxx
export PITVIPER_AGENT_SECRET=replace_with_generated_secret
docker compose -f deploy/docker/docker-compose.agent.yml up -d
```

也可以把这三个变量写进 env 文件，通过 `--env-file` 传入（文件含凭据，请保持 `0600` 权限）：

```bash
cat > agent.env <<'EOF'
PITVIPER_SERVER_URL=https://monitor.example.com
PITVIPER_NODE_ID=node_xxxxxxxx
PITVIPER_AGENT_SECRET=replace_with_generated_secret
EOF
chmod 0600 agent.env
docker compose -f deploy/docker/docker-compose.agent.yml --env-file agent.env up -d
```

标准探针镜像版本通过 `PITVIPER_VERSION` 固定（默认 `0.1.0`），内置 socket proxy 固定为 `lscr.io/linuxserver/socket-proxy:3.4.9`；升级时在环境变量或 `.env` 中覆盖 `PITVIPER_VERSION`。

如需在裸机 Linux 上开启 S.M.A.R.T. 硬盘健康采集，请按需应用最小权限 Drop-in 覆盖文件（[deploy/systemd/pit-viper-agent-smart.conf](deploy/systemd/pit-viper-agent-smart.conf)），通过显式块设备只读白名单（`DeviceAllow=`）与精准 Capabilities 授权，切勿直接以 `root` 运行探针。

### 4. 一键安装脚本（安装 / 回滚 / 卸载）

除上面的手动步骤外，也可以在仓库检出目录中直接运行加固后的安装脚本。脚本会创建专用系统用户、以 `0640` 权限写入 `/etc/pit-viper/*.env`、安装最小权限 systemd 单元，并在安装任何内容**之前**用 `checksums.txt` 校验发布包 SHA-256，同时保留旧二进制为 `*.bak` 以便回滚：

```bash
# 中心服务端（首次安装未提供密码/主密钥时会自动生成）
sudo bash scripts/install-server.sh

# 探针（标准版；256 MB 入门机可加 PITVIPER_AGENT_FLAVOR=lite）
PITVIPER_SERVER_URL=https://monitor.example.com \
PITVIPER_NODE_ID=node_xxxxxxxx \
PITVIPER_AGENT_SECRET=replace_with_generated_secret \
sudo -E bash scripts/install-agent.sh

# 回滚到上一个二进制，或卸载（保留数据与配置）
sudo bash scripts/install-server.sh rollback
sudo bash scripts/install-agent.sh uninstall
```

支持的覆盖变量：`PITVIPER_VERSION`（默认 `0.1.0`）、`PITVIPER_BASE_URL`（镜像源）、`PITVIPER_AGENT_FLAVOR`（`standard`/`lite`）、`PITVIPER_LISTEN`、`PITVIPER_DATA_DIR`、`PITVIPER_ADMIN_PASSWORD`、`PITVIPER_MASTER_KEY`。除本地测试镜像显式设置 `PITVIPER_ALLOW_INSECURE_DOWNLOAD=1` 外，脚本拒绝非 HTTPS 下载地址。

---

## 本地构建与质量门禁

环境要求：**Go 1.26+** 与 **Node.js 22+**：

```bash
# 构建前端占位资源并静态编译全套二进制（CGO_ENABLED=0）
make build

# 运行竞态检测单元测试（默认构建 + lite 标签探针包）
make test

# 仅运行 lite 标签的探针/协议测试
make test-lite

# 运行探针只读安全边界与 DCE 静态扫描
make check-readonly
```

仓库目录结构：

```text
├── cmd/server/              # 中心服务端入口
├── cmd/agent/               # 标准版与极简版（-tags lite,netgo）探针入口
├── internal/protocol/       # 纯只读协议、上限钳位与 HMAC/Nonce 鉴权
├── internal/agent/          # 采集器（proc/docker/smart/probe）、聚合器与传输层
├── internal/server/         # API 路由、环境与挂载安全检查、存储 DDL 与告警基座
├── web/                     # 前端静态资源与 embed.FS 内嵌
├── deploy/                  # 最小权限 Dockerfile、Compose 清单与 systemd 单元
└── scripts/                 # CI 只读边界与 DCE 静态检查脚本
```

---

## 研发里程碑

- **M0（工程基座与门禁）：** Monorepo 目录骨架、只读协议与 HMAC/Nonce 鉴权、SQLite 建表 DDL、CI 只读与体积门禁、GoReleaser v2 配置。
- **M1（核心闭环与极简探针）：** `pit-viper-agent-lite` Linux `/proc` 解析、WS/POST 双栈传输、单写协程 SQLite WAL 引擎、1s SSE 实时流、抗重启月流量账期统计。
- **M2（深度观测与告警）：** Docker/Podman `one-shot` 容器趋势、防唤醒 S.M.A.R.T.、ICMP/TCP/HTTP/TLS 探测、Webhook/Telegram 告警、脱敏公开状态页 UI。
- **M3（`v0.1.0` 开源首发）：** 50–100 节点压测基准报告、一键最小权限安装脚本、多架构二进制与容器镜像发布。**已发布** — 见 [v0.1.0 Release notes](https://github.com/yourwayai/Pit-Viper/releases/tag/v0.1.0)。

---

## 安全响应与开源协议

- **漏洞披露：** 请参阅 [SECURITY.md](SECURITY.md) 通过私密渠道提交安全报告。
- **开源协议：** 本项目基于 [MIT License](LICENSE) 开源。
