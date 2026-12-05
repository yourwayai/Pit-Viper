# Pit-Viper 开源轻量服务器监控平台工程书（v1.0）

| 项目属性 | 规格说明 |
|---|---|
| **项目名称** | Pit-Viper |
| **产品定位** | 安全优先（纯只读默认）的轻量服务器与容器观测平台 + 脱敏公开状态页 |
| **开源协议** | MIT License |
| **核心技术栈** | Go（纯 Go，`CGO_ENABLED=0`）、SQLite（WAL 模式）、TypeScript / Vite（内嵌静态构建） |
| **核心形态** | `pit-viper-server`（中心端）、`pit-viper-agent`（标准探针）、`pit-viper-agent-lite`（256 MB 极简探针） |
| **设计目标** | 融合深度硬件/容器观测、低开销混合采样与脱敏状态页，物理隔绝远程控制面风险 |

---

## 一、 项目背景与核心设计原则

### 1.1 定位与差异化切入点
现有主流开源轻量监控方案在“观测深度、安全边界与公开展示”之间存在明显能力断层：纯只读硬件/容器监控方案缺少脱敏公开页与 VPS 月流量周期管理；而传统 VPS 探针虽提供秒级展示与公开页，但默认集成 Web 终端、命令执行、文件管理或内网穿透等高危控制面，大幅扩大信任边界并引发安全风控风险。

Pit-Viper 锚定上述空白交集，服务于个人开发者、多台低配 VPS（含 256 MB 免费入门机）运维者及 Homelab 自托管用户。

### 1.2 四项不可妥协的架构铁律
1. **物理级只读默认（Read-Only by Default）**：探针端在源码与协议层永久剔除 Shell 终端、任意命令执行、文件写入、内网穿透（NAT）、DDNS 与远程自更新代码，从根源消除被滥用为 C2/RMM 工具的风险。
2. **默认私有 + 后端强制脱敏**：面板默认全站要求认证；公开状态页默认关闭，开启后必须在后端通过独立只读 DTO 白名单剥离敏感资产信息，严禁依赖前端隐藏。
3. **单端口零反代门槛**：服务端仅监听单一 HTTP 端口承载 Web UI、管理 API、公开页与 Agent 通信（标准 WebSocket + HTTPS POST 回退），兼容 Nginx、Caddy、Cloudflare 等常规反向代理，无需配置 gRPC。
4. **分级轻量适配**：默认 30 秒聚合落盘 + 按需 1 秒实时流，兼顾低配机日常省流与排障丝滑度；针对 256 MB 内存 VPS 提供独立精简构建与运行时硬护栏。

---

## 二、 功能需求规格与范围边界

### 2.1 MVP（v0.1）必做功能清单

| 模块 | 功能项 | 关键工程要求 |
|---|---|---|
| **主机与硬件观测** | CPU（均值/峰值）、Load、内存与 Swap、磁盘空间与读写速率、网卡速率、系统温度 | Agent 本地 1 秒采样计算增量与峰值；支持非 Root 降级采集，缺失项静默隐藏 |
| **月流量账期统计** | 按节点配置账期重置日（1–28 日）、单向/双向计费模式、月流量配额与进度 | Agent 上报物理网卡原始累计字节；Server 统一做增量累加与节点重启计数器归零矫正 |
| **容器观测（标准版）** | Docker / Podman 容器状态及各容器 CPU、内存、网络历史趋势 | 仅以只读 API 查询（`GET /containers/{id}/stats?stream=false&one-shot=true`），本地计算 CPU 差值，严禁调用启停/Exec 接口 |
| **存储健康（标准版）** | SATA / NVMe S.M.A.R.T. 健康状态、温度、通电时长、磨损度 | 默认 10–30 分钟低频异步检测；查询前检查磁盘电源状态，禁止唤醒休眠（Standby）盘 |
| **网络与证书探测** | ICMP Ping、TCP 端口连通性、HTTP/HTTPS 可用性及 SSL/TLS 证书到期天数 | 单节点上限 32 条任务、最小间隔 15 秒，双端校验防资源耗尽 |
| **告警引擎** | 离线、CPU/内存/磁盘持续超阈值、月流量配额预警、S.M.A.R.T. 异常、TLS 证书到期 | 支持持续时长防抖与冷却静默窗口；MVP 内置 Webhook（JSON 模板）、Telegram、Email 三种渠道 |
| **脱敏公开状态页** | 独立只读公开路由，展示节点在线率、负载百分比、探测延迟与月流量使用比例 | 默认关闭；后端物理剥离真实 IP、主机名、CPU 型号、内核版本、容器名、磁盘序列号与原始探测 URL |
| **认证与数据备份** | 本地管理员认证（Cookie + CSRF）、只读 API Key、单文件 SQLite 安全备份 | 备份强制使用 SQLite Online Backup API 或 `VACUUM INTO`，严禁热拷贝 `.db` 文件 |

### 2.2 明确不做清单（Out of Scope）
* **永久不做（违背安全定位）**：Web SSH 终端、远程命令调度器、远程文件上传/下载/编辑、内网穿透（NAT）、DDNS、无签名远程自更新执行。
* **MVP 一期不做（延后评估）**：无沙箱服务端插件市场、复杂多租户 RBAC 权限体系、自定义前端脚本注入主题、Proxmox VE 虚拟化深度集成。

---

## 三、 系统架构与通信协议设计

### 3.1 总体逻辑架构

```text
+-------------------------------------------------------+
|  被控节点（无入站监听端口，纯主动出向 Outbound Only）     |
|                                                       |
|  [pit-viper-agent]          [pit-viper-agent-lite]    |
|  (512MB+ VPS / Homelab)     (256MB Starter VPS)       |
|  - 1s 主机采样 + 30s 聚合    - 直读 /proc + 8KB 复用缓冲 |
|  - 5s/15s Docker one-shot   - 零 Docker/SMART 重依赖   |
|  - 10m+ S.M.A.R.T. 异步      - 可选纯 HTTPS POST 上报   |
+---------------------------+---------------------------+
                            |
                            | WSS /agent/ws (主通道)
                            | HTTPS POST /agent/report (自动回退/极简模式)
                            | 鉴权：HMAC-SHA256 + 60s 时间窗 + Nonce 防重放
                            v
+-------------------------------------------------------+
|  常规反向代理：Nginx / Caddy / Cloudflare（仅需 HTTP/WS） |
+---------------------------+---------------------------+
                            |
                            v
+-------------------------------------------------------+
|  中心服务端 [pit-viper-server]（单二进制，单一端口 :8080）|
|                                                       |
|  ├── /agent/*          Agent 鉴权、接入与按需流控       |
|  ├── /api/v1/admin/*   私有管理 API + 按需 1s SSE 流   |
|  ├── /api/v1/public/*  强类型脱敏公开页 API + 内存缓存  |
|  ├── Alert Engine      阈值评估、防抖冷却与通知派发     |
|  └── Storage Engine    单写协程批处理 -> SQLite WAL    |
+-------------------------------------------------------+
```

### 3.2 混合采样与按需实时流机制
1. **常态聚合落盘（默认 30 秒）**：Agent 内部以 1 秒周期读取宿主机内核指标，在内存中聚合为 30 秒窗口统计包（同时携带均值 `avg` 与峰值 `max`）上报并落盘。单节点支持按需将落盘周期调整为 5 秒高精度模式（服务端自动将其原始明细保留窗口由 48 小时收紧至 6–12 小时）。
2. **按需 1 秒实时直通（零写盘）**：当管理员打开某节点详情页建立 SSE 订阅时，服务端下发 `set_stream` 指令（`interval_ms: 1000`、`ttl_sec: 60`）。Agent 推送标记为 `ephemeral: true` 的 1 秒实时帧，服务端仅在内存中扇出至前端而不写入数据库；前端关闭或 TTL 到期后自动回落至常态聚合。
3. **传输回退机制**：标准版优先通过 WebSocket 维持双向低延迟通道；遇防火墙或 CDN 拦截 WebSocket 时自动退化为定时 `HTTPS POST /agent/report` 上报，并在响应体中捎回只读控制指令。

### 3.3 协议级只读白名单与鉴权
* **请求签名**：所有上行握手与 POST 请求均携带 `X-PitViper-Node-ID`、`X-PitViper-Timestamp`、`X-PitViper-Nonce`、`X-PitViper-Signature` 请求头，采用 `HMAC-SHA256(secret, method + path + node_id + ts + nonce + sha256(body))` 校验，服务端维护 120 秒 TTL 的 Nonce 集合防重放。
* **下行指令白名单**：服务端至探针仅允许 3 种硬编码只读消息类型——`ping`（心跳）、`set_stream`（临时开关实时流，Agent 端硬钳位间隔大于等于 1000 ms、TTL 小于等于 120 s）、`update_probes`（更新探测白名单，Agent 端硬钳位数量小于等于 32、间隔大于等于 15 s）。任何未知消息类型直接丢弃并记录告警日志。

---

## 四、 存储引擎与数据生命周期设计

### 4.1 SQLite 并发与写入架构
* **零 CGO 嵌入**：采用纯 Go 驱动 `modernc.org/sqlite`，保持全平台静态交叉编译零外部依赖。
* **WAL 与读写池隔离**：开启 `PRAGMA journal_mode = WAL` 与 `PRAGMA synchronous = NORMAL`。写连接池硬性限制 `SetMaxOpenConns(1)`，所有 Agent 上报帧经有界内存通道汇聚至**单一写入协程**，按每 2–5 秒或满 100 条合并为单个事务批量提交，消除 `SQLITE_BUSY` 锁竞争；读连接池开放多连接服务 Web 与公开页查询。
* **存储红线**：服务端启动时校验数据目录文件系统类型，禁止将 SQLite WAL 文件放置于 NFS/SMB 等网络挂载卷，防止共享内存锁异常导致库文件损坏。

### 4.2 分层降采样与保留策略

采用 `STRICT, WITHOUT ROWID` 与 `(node_id, ts)` 复合主键压缩索引体积，后台滚动任务在单事务内严格遵循“先聚合成功、再清理旧明细”原则：

| 存储层级 | 核心表 | 时间粒度 | 默认保留周期 | 用途说明 |
|---|---|---|---|---|
| **L0 原始明细** | `metrics_raw` / `container_metrics_raw` / `probe_results_raw` | 30 秒（容器 15–30 秒） | 48 小时（5 秒档位自动缩至 6–12 小时） | 近期精细排障与尖峰溯源 |
| **L1 中期聚合** | `metrics_15m` | 15 分钟聚合桶 | 30 天 | 留存均值/峰值与桶内有效样本数（计算在线率） |
| **L2 长期归档** | `metrics_1d` | 1 天聚合桶 | 365 天 | 长期趋势、年度在线率与每日流量核对 |
| **状态与账期表** | `nodes` / `traffic_billing_cycles` / `disk_smart_status` / `public_status_config` | 最新快照 / 账期累计 | 持久化 | 节点元数据、抗重启月流量累计、硬盘健康最新状态与公开页配置 |

---

## 五、 256 MB 极低配 VPS 轻量化与性能指标

### 5.1 探针分级与资源设计目标

| 探针形态 | 适用机型 | 常驻 RSS 目标 | 磁盘体积目标 | 月监控流量（30s 默认） |
|---|---|---|---|---|
| **`pit-viper-agent-lite`（Go 精简版）** | **256 MB 免费 / 入门 VPS** | **5–8 MB**（占比约 2%–3%） | 4–6 MB | 约 25 MB |
| **`pit-viper-agent`（Go 标准版）** | 512 MB 及以上 VPS / Homelab | 10–18 MB | 8–12 MB | 约 25–40 MB（视容器数） |
| **`pit-viper-agent-rs`（二期可选 Rust 版）** | 64–128 MB NAT VPS / OpenWrt | 2–4 MB | 1.5–3 MB | 约 25 MB |

### 5.2 `pit-viper-agent-lite` 四层瘦身约束
1. **运行时内存收紧**：启动默认关闭内存剖析（`runtime.MemProfileRate = 0`），设置 `GOMAXPROCS=1`、`GOGC=25`、`GOMEMLIMIT=10MiB`（均允许环境变量覆盖），压低 Go 运行时多核缓存与 GC 峰值。
2. **采集热路径零重依赖**：通过 Build Tags（`-tags lite,netgo`）彻底剥离 `gopsutil`、Docker 与 S.M.A.R.T. 依赖；直接复用固定 8 KB `[]byte` 缓冲区读取 Linux `/proc/stat`、`/proc/meminfo`、`/proc/loadavg`、`/proc/diskstats`、`/proc/net/dev` 与 `syscall.Statfs`，并用 `bytes.Buffer` + `strconv.Append*` 序列化上报 JSON，避免热路径反射与临时堆分配。
3. **传输与压缩取舍**：极简模式关闭 `permessage-deflate` 长连接压缩字典，支持纯 30 秒周期 HTTPS POST 短连接上报；**严禁使用 UPX 压缩二进制**（避免解压常驻不可回收匿名内存反而拉高 RSS 及触发杀软误报）。
4. **宿主机部署硬护栏**：256 MB 机型强制采用 `systemd` 直跑单二进制（禁止叠加 Docker 守护进程），并在服务单元配置 cgroup v2 软硬限额（`MemoryHigh=12M`、`MemoryMax=20M`）及 `OOMScoreAdjust=500`，确保极端内存吃紧时优先牺牲探针保护主业务。

---

## 六、 安全架构与最小权限部署规范

### 6.1 代码与接口安全边界
* **CI 静态门禁**：在持续集成流水线中扫描 `internal/agent/...` 依赖树，阻断任何未经审批的 `os/exec` 或文件写入 API 引入；同时审计二进制符号表防止 `text/template` 或动态反射破坏死代码消除（DCE）。
* **凭据加密存储**：SQLite 中的 Agent HMAC 密钥与通知渠道 Token/SMTP 密码均经服务端主密钥 AES-GCM 加密后落盘。
* **公开页安全防线**：`/api/v1/public/status` 使用独立结构体 `PublicNodeView` 强类型映射，并叠加 5–10 秒内存缓存与基础限流，防止恶意高频刷接口拖垮 SQLite 读连接。

### 6.2 最小权限运行矩阵

| 部署形态 | 权限加固措施 |
|---|---|
| **`systemd` 裸机部署（默认）** | 独立非 Root 用户（`pit-viper-server` / `pit-viper-agent`）；启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateDevices=yes`、`CapabilityBoundingSet=`（零 Capabilities）、`SystemCallFilter=@system-service` |
| **`systemd` S.M.A.R.T. 增量授权** | 通过独立 Drop-in 文件按需开启 `DevicePolicy=closed` + 显式块设备只读白名单（`DeviceAllow=/dev/nvme0 r`），仅授予 `CAP_SYS_RAWIO` / `CAP_SYS_ADMIN` 与 `disk` 附属组，不以 Root 运行 |
| **Docker 部署（Server & Agent）** | 基础镜像采用 `gcr.io/distroless/static-debian13:nonroot`（无 Shell、UID `65532`）；强制 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、`pids_limit` 与内存限额 |
| **Docker 容器监控隔离** | **严禁向 Agent 直接挂载 `/var/run/docker.sock`**；必须经由处于无外网 `internal` 网络中的只读代理（`socket-proxy`，配置 `POST=0`、`CONTAINERS=1`、`EXEC=0`）转发只读指标请求 |

---

## 七、 仓库结构与工程交付规范

### 7.1 Monorepo 目录布局

```text
pit-viper/
├── cmd/
│   ├── server/main.go               # 中心服务端入口
│   └── agent/main.go                # 探针入口（通过 Build Tags 区分 standard / lite）
├── internal/
│   ├── protocol/                    # 共享纯只读协议、HMAC-SHA256 鉴权与上限校验
│   ├── agent/
│   │   ├── collector/               # host_linux_lite.go（直读/proc）、host_std.go、container.go、smart.go、probe.go
│   │   ├── aggregator/              # 1s 内存采样 + 30s 窗口均值/峰值聚合器
│   │   └── transport/               # WS 主通道 + HTTPS POST 回退
│   └── server/
│       ├── api/                     # admin（鉴权+SSE）、public（脱敏 DTO+缓存）、ingest（Agent 接入）
│       ├── storage/                 # SQLite WAL 单写批处理引擎、降采样与月流量账期计算
│       ├── alert/                   # 告警状态机与通知通道
│       └── config/                  # 配置解析与环境安全自检
├── web/                             # 前端单页应用（Vite + TypeScript + Tailwind + uPlot/ECharts）与 embed.go
├── deploy/
│   ├── docker/                      # Dockerfile.server / Dockerfile.agent / Docker Compose 清单
│   └── systemd/                     # service 单元文件与 S.M.A.R.T. Drop-in 模板
├── .github/workflows/               # CI（单测、只读安全静态扫描、二进制体积门禁）与 GoReleaser 发布
├── .goreleaser.yaml                 # GoReleaser v2 静态构建与 dockers_v2 多架构镜像发布
└── Makefile
```

### 7.2 构建与发布标准
* **交叉编译**：统一 `CGO_ENABLED=0`、`-trimpath`、`-ldflags="-s -w"`；使用 GoReleaser v2 自动产出 Linux/macOS/Windows/FreeBSD 多架构压缩包、SHA256 校验和文件，以及基于 `dockers_v2` 的 `linux/amd64`、`linux/arm64`、`linux/arm/v7` 多架构镜像。
* **质量门禁**：PR 合并前强制通过单元测试（覆盖 HMAC 防重放、重启流量归零矫正、降采样事务一致性、公开页 DTO 脱敏断言）、`golangci-lint` 与探针只读安全检查。

---

## 八、 研发里程碑与验收计划（M0–M3）

| 阶段 | 周期建议 | 核心交付物 | 验收标准（Exit Criteria） |
|---|---|---|---|
| **M0：工程基座与协议契约** | 第 1 周 | Monorepo 骨架、`internal/protocol`、SQLite 建表与单写批处理引擎、CI 安全门禁与 GoReleaser v2 流水线 | `go test -race` 全绿；单机模拟 100 节点并发上报写入无 `SQLITE_BUSY`；静态编译产出 `server` / `agent` / `agent-lite` |
| **M1：核心监控与极简探针闭环** | 第 2–3 周 | `pit-viper-agent-lite`（Linux `/proc` 零重依赖直读）、WS/POST 双栈传输、按需 1s SSE 实时流、月流量账期统计与基础后台面板 | 256 MB 内存测试 VPS 上 `agent-lite` 连续运行 72 小时，常驻 RSS 稳定在 8 MB 以内、CPU 低于 0.2%；模拟节点重启后月流量计数无回退错误 |
| **M2：深度观测、告警与脱敏公开页** | 第 4–5 周 | `pit-viper-agent` 标准版（Docker `one-shot` + S.M.A.R.T. 防唤醒 + ICMP/TCP/HTTP/TLS 探测）、告警引擎（Webhook/TG/Email）、脱敏公开状态页 | `systemd-analyze security` 暴露评级达标；公开页接口自动化审计确认零敏感字段泄漏；触发 S.M.A.R.T. 异常与 SSL 临期告警准确送达 |
| **M3：文档、实测与 v0.1 开源发布** | 第 6 周 | 极简中英双语部署文档、一键最小权限 `systemd` 安装脚本、Docker Compose 清单、压力与内存基准测试报告、`v0.1.0` Release | 50 节点压测 7 天库体积、内存与网络消耗符合设计目标；完成 GitHub 公开首发与 Security Policy（`SECURITY.md`）配置 |
| **二期演进（v0.2+ 储备）** | 视社区反馈 | 100% 协议兼容的 `pit-viper-agent-rs`（Rust 极简探针）、只读 MCP 接口（对接 AI 诊断巡检）、S3 自动加密备份、OAuth2/OIDC 登录 | 不破坏 v0.1 协议兼容性与纯只读安全红线 |

---

## 九、 风险矩阵与缓解策略

| 风险类别 | 具体风险描述 | 严重度 | 工程缓解措施 |
|---|---|---|---|
| **安全风控** | 虽无远程控制面，但网络探测能力可能被滥用为扫描器或触发误报 | 中 | 强制单节点探测数量与频率硬上限；仅允许已认证管理员配置白名单目标；公开仓库提供可复现构建与只读安全声明 |
| **存储稳定性** | 用户误将 SQLite 目录挂载在 NFS/CIFS 或直接热备份 `.db` 导致数据库损坏 | 高 | Server 启动时自动检测文件系统类型并拒绝不安全网络挂载；内置一键安全热备份接口（`VACUUM INTO`）与文档红线警示 |
| **硬件采集异常** | 廉价 VPS 虚拟化差异导致 `/proc` 字段缺失，或 S.M.A.R.T. 唤醒 NAS 休眠盘 | 中 | 采集器分指标独立容错，单指标失败降级为 `null` 不中断主循环；S.M.A.R.T. 强制检测电源模式跳过 Standby 磁盘 |
| **低配机 OOM** | 256 MB VPS 上短时内存抖动触发内核 OOM Killer 误杀业务进程 | 高 | `agent-lite` 启用 `GOMAXPROCS=1` + `GOMEMLIMIT=10MiB` + 复用缓冲；`systemd` 配置 `MemoryMax=20M` 与 `OOMScoreAdjust=500` 主动让路 |
| **维护精力过载** | 开源后社区高频提出 Web SSH、面板插件、花哨主题等需求导致项目偏离初心 | 中 | 在 `README.md` 与 `CONTRIBUTING.md` 首页明示 **Non-Goals（永久不做清单）**，坚决拒绝破坏纯只读架构的 PR |