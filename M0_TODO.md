# Pit-Viper 精简三步实施路线（TODO List）

> 原则：**保持核心竞争力（纯只读 `agent-lite`、SQLite WAL 单写批处理、抗重启月流量账期、后端脱敏公开页），重排工程顺序——每一步结束都是一个可直接部署使用的产品。**

---

## 基线已完成（M0-Init + P0 存储/加密）

- [x] **仓库、门禁与合规基线**：`go.mod`、`LICENSE`、`SECURITY.md`、中英文 `README.md` / `README.zh-CN.md`、CI 只读扫描（`scripts/check-agent-readonly.sh`）、体积门禁（`agent-lite` 1.7 MB ≤ 6 MiB）与部署清单
- [x] **协议与 HMAC 基座**：`internal/protocol` 3 种下行只读白名单、上下限钳位、`HMAC-SHA256` 签名与 `120s` Nonce 防重放单测
- [x] **SQLite WAL 存储与加密引擎**：`internal/server/crypto`（AES-256-GCM）、`internal/server/config`（NFS/SMB 挂载拦截）、`internal/server/storage`（单写协程批处理、100 节点并发零 `SQLITE_BUSY`、L0→L1→L2 降采样、重启流量归零矫正、`VACUUM INTO` 热备份）

---

## 第一步 · 最小可用闭环（v0.1 核心，已完成）

目标：跑通 **`pit-viper-agent-lite` 真实 `/proc` 采集 → `POST /agent/report` → SQLite → 极简管理端 & 脱敏公开页 UI**，能直接在 `instabox2` / VPS 长期监控使用。

- [x] **1. `agent-lite` Linux `/proc` 真实采集与上报闭环**
  - [x] 使用固定 8 KiB 复用缓冲解析 `/proc/stat`（CPU% 增量）、`/proc/meminfo`（内存占用）、`/proc/loadavg`（1m 负载）、`syscall.Statfs("/")`（磁盘占用）与 `/proc/net/dev`（网卡累计 Rx/Tx，排除 `lo`），保持零 `os/exec`、零动态反射；并实现无 `net/http`、无反射序列化传输层（实测体积 4.6 MB / 常驻 RSS ~4.9 MB）
  - [x] 补齐 `/proc` 解析单元测试（跨平台可测）与 `cmd/agent/main.go` 1s 采样 → 30s 聚合 → `POST /agent/report` 定时上报循环
- [x] **2. 服务端核心接入、极简认证与核心接口（`internal/server/api` + `storage`）**
  - [x] **Agent 接入**：`POST /agent/report` 完成 HMAC-SHA256 鉴权（`401`）、Nonce 防重放（`409`）、1 MiB 限流（`413`）与入库（队列满返回 `503`）
  - [x] **极简管理员认证**：`PITVIPER_ADMIN_PASSWORD` 登录（`POST /api/v1/admin/auth/login`、`logout`、`me`），签发 `HttpOnly; SameSite=Lax` Session Cookie + CSRF 校验
  - [x] **核心管理接口**：`GET/POST/PATCH/DELETE /api/v1/admin/nodes`（生成并 AES-GCM 加密 `agent_secret`，创建时明文返回一次）、`GET /api/v1/admin/nodes/{id}/metrics`、`GET/PATCH /api/v1/admin/public-config`
  - [x] **脱敏公开页接口**：`GET /api/v1/public/status` 对接 SQLite 真实节点数据与强白名单 `PublicNodeView` 脱敏投影（关闭返回 `404`），并补齐端到端集成测试
- [x] **3. 极简内嵌 Web 面板（`web/` → `embed.FS`）**
  - [x] 节点总览（在线状态、CPU/内存/磁盘/负载、月流量账期进度条）
  - [x] 节点历史趋势图（SVG 折线图）与“新增节点”凭据弹窗
  - [x] 脱敏公开状态页视图与开关控制
- [x] **4. `instabox2` 端到端实机验证**
  - [x] `go test -race ./...` 全绿 + `scripts/check-agent-readonly.sh` 通过 + `pit-viper-agent-lite` 实机向 `pit-viper-server` 上报并验证界面/API 数据完整落盘

---

## 第二步 · 主动运维与可备份（v0.1 完整体）

目标：让工具在日常运维中真正“省心可用”。

- [ ] **告警引擎与通知**：离线、磁盘满、CPU/内存持续超阈值、月流量配额预警；先接入 Webhook 与 Telegram 两条通知渠道
- [ ] **轻量网络与证书探测**：ICMP / TCP / HTTP 可用性与 SSL/TLS 证书到期天数（沿用 `≤ 32` 条 / `≥ 15s` 硬上限）
- [ ] **一键热备份端点**：暴露 `POST /api/v1/admin/system/backup`（复用 P0 已完成的 `Store.BackupToTempFile` 流式下载）

---

## 第三步 · Homelab 深度观测与增强（v0.2）

目标：按需叠加高级能力，不拖慢主线迭代。

- [ ] **标准版容器与磁盘观测（`pit-viper-agent`）**：通过隔离的只读 `socket-proxy`（`POST=0, EXEC=0`）采集 Docker/Podman `one-shot=true` 趋势；低频防唤醒 S.M.A.R.T. 健康检测
- [ ] **实时通道增强**：`GET /agent/ws` 长连接主通道与详情页按需 1s SSE 实时流（零写盘）
- [ ] **只读 API Key 与多终端分发**：`Bearer pv_ro_*` 只读密钥管理、定期 L0→L1→L2 后台降采样调度、GoReleaser v2 全平台发布验证
