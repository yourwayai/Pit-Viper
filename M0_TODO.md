# Pit-Viper 产品路线与 TODO

> **当前状态：** M0–M2 与 v0.2 深度观测功能已完成；下一优先级是原路线中的 M3（v0.1.0 首发收尾），不是继续扩展外部集成。v0.1 发布前保持 Agent 只读、API 最小权限、`agent-lite` ≤ 6 MiB。

---

## 已完成基线（M0-Init + P0 + 第一步核心闭环）

- [x] **仓库、门禁与合规基线**：`go.mod`、`LICENSE`、`SECURITY.md`、中英文 `README.md` / `README.zh-CN.md`、CI 只读扫描（`scripts/check-agent-readonly.sh`）、体积门禁（`agent-lite` 4.87 MiB ≤ 6 MiB，余量约 19%）与部署清单
- [x] **协议与 HMAC 基座**：`internal/protocol` 3 种下行只读白名单、上下限钳位、`HMAC-SHA256` 签名与 `120s` Nonce 防重放单测
- [x] **SQLite WAL 存储与加密引擎**：`internal/server/crypto`（AES-256-GCM）、`internal/server/config`（NFS/SMB 挂载拦截）、`internal/server/storage`（单写协程批处理、100 节点并发零 `SQLITE_BUSY`、L0→L1→L2 降采样、重启流量归零矫正、`VACUUM INTO` 热备份）
- [x] **`agent-lite` 真采集与零膨胀传输**：Linux `/proc`（分核 CPU + `user/sys/iowait/steal`、内存/Cache/Swap、Load 1/5/15、磁盘空间与 `/proc/diskstats` I/O、网卡速率、Uptime、`OS/Arch`）+ 无 `net/http`/反射传输（实测常驻 RSS ≈ 5 MB）
- [x] **核心管理端 & 脱敏公开页闭环**：管理员 Cookie + CSRF 认证、`POST /agent/report` 入库、节点管理、历史指标查询、`/api/v1/public/status` 脱敏投影、`btop` 风格四宫格详情台 + 进度条卡片 + Apple HIG 明暗自适应 UI，已在 `instabox2` 长期试跑验证

---

## Step 1.5 · 公网生产安全与自维护加固（已完成）

目标：封堵当前 MVP 暴露公网前的 5 个安全与长期运行短板，确保可放心长期挂在公网运行。

- [x] **1. 登录防爆破限流**：为 `POST /api/v1/admin/auth/login` 增加按客户端 IP 的滑动窗口/令牌桶限流（超限返回 `429 RATE_LIMITED` + `Retry-After`），并补齐单测
- [x] **2. 公开页缓存与限流**：为 `GET /api/v1/public/status` 增加 5 秒内存快照缓存与 IP 限流，避免高频刷新压垮 SQLite `readDB`（配置或节点公开状态变更时主动失效缓存）
- [x] **3. 安全响应头、同源校验与 `Secure` Cookie**：
  - [x] 添加全局安全响应头中间件（`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`、`Content-Security-Policy`）
  - [x] 写操作叠加 `Origin` / `Referer` 同源校验；当请求为 HTTPS 或反代头 `X-Forwarded-Proto: https` 时自动为 Session Cookie 添加 `Secure: true`
- [x] **4. 后台自维护定时任务（防库体积无限膨胀）**：
  - [x] 在 `cmd/server/main.go` 启动后台定时协程：定期执行 `Store.DownsampleAndPrune`（L0 30s 保留 48h → L1 15m 保留 30d → L2 1d 保留 365d）
  - [x] 增加过期 `sessions` 定期清理与过期 `NonceStore` 清理
- [x] **5. 节点密钥轮换（`rotate-secret`）**：
  - [x] 实现 `POST /api/v1/admin/nodes/{id}/rotate-secret`（生成新密钥立即覆盖旧密钥，并仅本次返回新 `agent_secret`）
  - [x] 在前端节点卡片或详情区增加“轮换密钥”按钮与新凭据弹窗

---

## Step 2 · 主动运维与可备份（v0.1 完整体，已完成）

目标：让监控从“被动打开网页看”升级为“异常主动通知 + 数据可随时安全备份”。

- [x] **告警引擎与通知渠道**：
  - [x] 实现告警状态机（持续时长防抖 + 冷却静默窗口 + 恢复通知），支持离线、CPU/内存/磁盘持续超阈值、月流量配额预警
  - [x] 先接入 **Webhook** 与 **Telegram Bot** 两条通知渠道（凭据经 AES-GCM 加密落盘，列表接口强制脱敏遮蔽）
- [x] **轻量网络与证书探测**：
  - [x] 支持 ICMP / TCP / HTTP 可用性探测与 SSL/TLS 证书到期天数告警（严格执行单节点 `≤ 32` 条、间隔 `≥ 15s` 硬上限）
- [x] **一键安全热备份导出**：
  - [x] 暴露 `POST /api/v1/admin/system/backup`（复用 `Store.BackupToTempFile` `VACUUM INTO` 流式下载并在结束后立即删除临时文件），前端顶部栏增加“Backup DB”按钮

---

## Step 3 · Homelab 深度观测与增强（v0.2）

目标：按需叠加高级能力，守住 `agent-lite` 体积与只读红线。

- [x] **标准版容器与磁盘观测（`pit-viper-agent`）**：通过隔离的只读 `socket-proxy`（`POST=0, EXEC=0`）采集 Docker/Podman `one-shot=true` 趋势；每 6 小时按显式设备清单运行 `smartctl -n standby`，避免唤醒休眠盘
- [x] **实时通道增强**：`GET /agent/ws` HMAC 长连接、详情页按需 1 秒 SSE 实时流（零写盘）与 `set_stream` / `update_probes` 白名单下行；Instabox2 实测 8 秒收 7 帧且实时期间 SQLite 行数不变
- [x] **只读 API Key 与跨平台发布验收**：管理员可创建/撤销 `Bearer pv_ro_*` key（只返回一次明文），提供只读节点/历史 API；`auto` 拼接 48h L0 + 30d L1 + 365d L2；Instabox2 安装 GoReleaser v2.20.6 实跑 `goreleaser build --snapshot --clean` 成功

---

## 下一里程碑 · M3 首发收尾（v0.1.0，未完成）

依据 `pit_viper_v1_0.md` 的 M3 计划。仓库已有 systemd/Compose 清单，CI、GoReleaser snapshot 和 Instabox2 冒烟已通过；仍缺正式发布前的文档校准、最小权限安装脚本、规定时长压测和 v0.1.0 Release。

### 1. 文档与可安装性

- [ ] **中英文文档校准**：更新 README 项目状态（目前仍写 M0–M1 开发中）、快速部署、环境变量、API Key、实时流、只读 socket proxy、备份/恢复和安全边界；确保示例对应当前路由与 Release 产物
- [ ] **一键最小权限 systemd 安装脚本**：分别支持 server 与 agent 安装、配置初始化、专用服务用户、文件权限和服务启停；升级前校验版本与 SHA-256，提供回滚/卸载步骤，不执行未校验下载内容
- [ ] **Docker Compose 干净环境验证**：验证 server/agent 启停、数据卷、健康检查和升级；标准 agent 的 socket proxy 保持只读（`POST=0, EXEC=0`）

### 2. 运行与恢复验收

- [ ] **低配 agent 72 小时试跑**：在 256 MiB Linux 环境记录 `agent-lite` RSS 与 CPU；对照原设计目标 RSS ≤ 8 MiB、CPU < 0.2%，验证重启后的月流量账期不回退
- [ ] **50 节点、连续 7 天压测**：按 `pit_viper_v1_0.md` 记录 server/agent CPU、RSS、流量和数据库体积；监控写队列与 SQLite 错误，验收无 `SQLITE_BUSY`，报告环境、配置、数据和结论
- [ ] **在线备份恢复演练**：用导出的数据库恢复到干净实例，核验 SQLite `integrity_check` 及节点、指标、探测和告警数据；记录步骤与恢复耗时
- [ ] **systemd 安全配置检查**：在目标 Linux 主机运行 `systemd-analyze security`，检查服务用户、设备权限、Capabilities、文件系统保护和内存限制；记录未达标项及理由

### 3. v0.1.0 发布

- [ ] **首发前门禁**：GitHub Actions 全绿；只读静态扫描、`agent-lite` 体积门禁、多平台 GoReleaser 构建、安装冒烟和恢复演练均通过
- [ ] **正式 Release**：确认 release workflow 的 tag 触发流程，发布 `v0.1.0` 多架构二进制、容器镜像和 SHA-256 checksums；核对 `SECURITY.md`、Release 页面和中英文安装文档

**M3 退出条件**：上述验收记录可复现，CI 全绿，`v0.1.0` Release 与文档状态一致。

---

## 后续储备 · v0.2+（非首发阻塞项，按社区反馈立项）

以下方向来自 `pit_viper_v1_0.md` 的二期储备。先完成 M3，再根据实际需求、维护成本和安全评审选择是否启动。

- [ ] **只读 MCP 接口**：复用 `pv_ro_*`；限定节点状态、历史指标、探测和告警查询工具；无写操作、密钥读取、任意 SQL 或任意 URL 请求
- [ ] **S3 兼容加密备份**：最小权限凭据、客户端加密、校验和、保留策略、失败重试及恢复演练
- [ ] **OAuth2/OIDC 管理员登录**：可选身份源，本地应急入口保留；验证 issuer/audience、签名、nonce/state、回调来源与会话撤销
- [ ] **Rust `agent-lite` 可行性试验**：先完成协议契约测试，再比较二进制体积、RSS、CPU、平台覆盖和维护成本，达标后再决定是否产品化

后续功能仍需遵守只读 Agent、API 最小权限和现有协议兼容约束。
