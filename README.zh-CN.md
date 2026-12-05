<div align="center">

# Pit-Viper

**纯只读默认 · 专为 256 MB 入门级 VPS 与现代自托管环境打造的轻量监控平台**

[English](README.md) · **简体中文**

[![CI](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml/badge.svg)](https://github.com/yourwayai/Pit-Viper/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)
[![Agent: Read-Only by Default](https://img.shields.io/badge/Agent-Read--Only%20by%20Default-2ea44f.svg)](#non-goals-安全宣言永久不做清单)
[![Build: Static](https://img.shields.io/badge/Build-CGO__ENABLED%3D0-informational.svg)](.goreleaser.yaml)

[核心卖点](#核心卖点) · [定位边界](#与同类工具的定位边界) · [探针版本](#探针分级规格) · [架构简述](#架构与安全机制简述) · [快速部署](#快速部署指引) · [安全宣言](#non-goals-安全宣言永久不做清单) · [开发路线](#研发里程碑)

</div>

---

> **项目状态：** Pit-Viper 目前处于 **M0–M1 积极开发阶段**。Monorepo 工程骨架、只读通信协议与 HMAC/Nonce 鉴权、`embed.FS` 打包、最小权限部署清单及 CI/CD 安全与体积门禁已就绪；全量系统采集器、SQLite WAL 批处理引擎与 Web 面板正在持续开发中（距离 `v0.1.0` 正式发布仍有迭代）。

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
docker compose -f deploy/docker/docker-compose.server.yml up -d
```

容器基于无 Shell 的 `gcr.io/distroless/static-debian13:nonroot`（UID `65532`）运行，默认开启 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`，并仅绑定本机 `127.0.0.1:8080` 供 Nginx / Caddy 配置 HTTPS 反代。

### 2. 在 256 MB 入门级 VPS 上部署极简探针（推荐 `systemd` 直跑）

在 256 MB 内存机型上请直接使用 `systemd` 运行单二进制 `pit-viper-agent-lite`，不要仅为运行监控探针额外部署 Docker 守护进程。

```bash
# 1. 创建无登录权限的独立系统用户
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pit-viper-agent

# 2. 下载静态二进制（v0.1.0 正式发布后建议对照 checksums.txt 校验 SHA256）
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

默认服务单元（[deploy/systemd/pit-viper-agent.service](deploy/systemd/pit-viper-agent.service)）已启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、零 Linux Capabilities，并配置了 `GOMEMLIMIT=10MiB`、`MemoryHigh=12M`、`MemoryMax=20M` 与 `OOMScoreAdjust=500`——极端内存吃紧时优先牺牲探针，绝不拖垮主业务。

### 3. 在 512 MB+ 宿主机上部署标准探针（含 Docker 观测）

> **容器安全红线：** 严禁将 `/var/run/docker.sock` 直接挂载进监控探针容器。官方清单已通过处于无外网 `internal: true` 网络中的只读代理（`POST=0`、`CONTAINERS=1`、`EXEC=0`）完成最小权限隔离。

```bash
export PITVIPER_SERVER_URL=https://monitor.example.com
export PITVIPER_NODE_ID=node_xxxxxxxx
export PITVIPER_AGENT_SECRET=replace_with_generated_secret
docker compose -f deploy/docker/docker-compose.agent.yml up -d
```

如需在裸机 Linux 上开启 S.M.A.R.T. 硬盘健康采集，请按需应用最小权限 Drop-in 覆盖文件（[deploy/systemd/pit-viper-agent-smart.conf](deploy/systemd/pit-viper-agent-smart.conf)），通过显式块设备只读白名单（`DeviceAllow=`）与精准 Capabilities 授权，切勿直接以 `root` 运行探针。

---

## 本地构建与质量门禁

环境要求：**Go 1.24+** 与 **Node.js 22+**：

```bash
# 构建前端占位资源并静态编译全套二进制（CGO_ENABLED=0）
make build

# 运行竞态检测单元测试
make test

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
- **M2（深度观测与告警）：** Docker/Podman `one-shot` 容器趋势、防唤醒 S.M.A.R.T.、ICMP/TCP/HTTP/TLS 探测、Webhook/Telegram/Email 告警、脱敏公开状态页 UI。
- **M3（`v0.1.0` 开源首发）：** 50–100 节点压测基准报告、一键最小权限安装脚本、多架构二进制与容器镜像发布。

---

## 安全响应与开源协议

- **漏洞披露：** 请参阅 [SECURITY.md](SECURITY.md) 通过私密渠道提交安全报告。
- **开源协议：** 本项目基于 [MIT License](LICENSE) 开源。
