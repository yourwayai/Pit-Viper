# Pit-Viper M0 阶段 REST API 契约与仓库初始化验收检查表

## 一、 全局 API 约定与安全基线

### 1.1 路由命名空间与鉴权矩阵
`pit-viper-server` 通过单一 HTTP 端口（默认 `127.0.0.1:8080`）统一对外服务，所有路由按信任边界划分为 4 个独立前缀：

| 路由前缀 | 用途 | 鉴权方式 | 限流与安全策略 |
|---|---|---|---|
| `/healthz` | 容器/进程存活探针 | 无需鉴权 | 仅返回 `{"status":"ok"}`，不暴露版本号与依赖状态 |
| `/agent/*` | 探针数据上报与长连接 | HMAC-SHA256 签名头 + 60s 时间窗 + 120s Nonce 防重放 | 单请求体上限 1 MiB；未知下行指令类型编译期禁止 |
| `/api/v1/admin/*` | 私有管理端与实时流 | 管理员 Session Cookie（需 CSRF + 同源校验）或只读 API Key（`Bearer pv_ro_*`） | 写操作仅限管理员 Session；只读 API Key 仅放行指定 `GET` 路由 |
| `/api/v1/public/*` | 脱敏公开状态页 | 无需鉴权（默认关闭） | 关闭时统一返回 `404`；开启时启用 5–10s 内存缓存与 IP 限流 |

### 1.2 统一错误响应契约
除 `/agent/ws` 升级、SSE 事件流和备份二进制流外，其余端点统一使用 `application/json; charset=utf-8`，错误响应结构固定为：

```json
{
  "error": {
    "code": "INVALID_ARGUMENT",
    "message": "billing_reset_day must be between 1 and 28"
  }
}
```

| HTTP 状态码 | 统一错误码示例 | 触发场景 |
|---|---|---|
| `400` | `INVALID_ARGUMENT` | 参数校验失败、JSON 格式非法、超出探测上限 |
| `401` | `UNAUTHORIZED` / `SIGNATURE_INVALID` | 未登录、Session 过期、HMAC 签名或时间窗校验失败 |
| `403` | `FORBIDDEN` / `CSRF_MISMATCH` | 只读 API Key 调用写接口、CSRF Token 或同源校验失败 |
| `404` | `NOT_FOUND` | 资源不存在，或公开状态页处于关闭状态 |
| `409` | `CONFLICT` / `REPLAY_DETECTED` | 重复 Nonce 重放攻击、公开别名冲突 |
| `413` | `PAYLOAD_TOO_LARGE` | 请求体超过限制（Agent 上报上限 1 MiB，管理接口上限 256 KiB） |
| `429` | `RATE_LIMITED` | 登录暴力尝试、公开页或 Agent 高频异常请求 |
| `503` | `INGEST_OVERLOADED` | 单写协程有界队列满载触发背压保护 |

---

## 二、 Ingest 接入层契约（`/agent/*`）

所有 `/agent/*` 请求必须携带以下 4 个自定义请求头，签名原文为 `METHOD\nPATH\nNODE_ID\nTIMESTAMP\nNONCE\nHEX(SHA256(BODY))`（`GET` 空体时为 `e3b0c442...`）：

* `X-PitViper-Node-ID`：节点 ID
* `X-PitViper-Timestamp`：Unix 秒级时间戳（与服务端偏差不超过 60 秒）
* `X-PitViper-Nonce`：16–32 字节随机十六进制串（120 秒内不可复用）
* `X-PitViper-Signature`：`HMAC-SHA256(agent_secret, canonical_string)` 十六进制小写

| 方法与路径 | 说明 | 请求载荷 | 响应契约 |
|---|---|---|---|
| `GET /agent/ws` | WebSocket 长连接主通道 | HTTP Upgrade 握手阶段校验上述 4 个签名头；连接建立后双向收发 `Envelope` JSON 帧 | `101 Switching Protocols`；上行接受 `hello` / `metric_report` / `probe_result` / `pong`；下行仅允许 `ping` / `set_stream` / `update_probes` |
| `POST /agent/report` | HTTPS POST 回退通道与 `agent-lite` 极简上报通道 | 单条或批量 `Envelope` JSON（`hello` / `metric_report` / `probe_result`） | `200 OK`，返回 `FallbackReportResponse`（包含 `accepted: true` 及可选的只读 `commands` 数组）；队列满时返回 `503` 供探针退避重试 |

**`POST /agent/report` 响应示例**：

```json
{
  "accepted": true,
  "commands": [
    {
      "v": 1,
      "type": "update_probes",
      "ts": 1764932400,
      "payload": {
        "revision": 3,
        "probes": [
          {
            "id": "prb_01",
            "kind": "http",
            "target": "https://example.com",
            "interval_sec": 60,
            "timeout_ms": 5000
          }
        ]
      }
    }
  ]
}
```

---

## 三、 Admin 管理层契约（`/api/v1/admin/*`）

> **M0 落地边界**：M0 阶段需完成全部路由注册、鉴权与 CSRF 中间件、请求参数校验、核心存储表读写与契约单测；其中采集数据展示类接口在 M0 可先对接存储层查询与模拟写入压测，待 M1–M2 接入真实探针与告警发送器。

### 3.1 认证与 API Key 管理

| 方法与路径 | 权限 | 说明 | 关键输入 / 输出 |
|---|---|---|---|
| `POST /api/v1/admin/auth/login` | 公开（严格限流） | 管理员登录 | 入参 `username`、`password`；成功下发 `HttpOnly; SameSite=Lax` Session Cookie 及 `csrf_token` |
| `POST /api/v1/admin/auth/logout` | Session + CSRF | 销毁当前会话 | 返回 `204 No Content` |
| `GET /api/v1/admin/auth/me` | Session / RO Key | 获取当前主体身份与权限范围 | 返回 `subject_type`（`admin` / `api_key`）、`csrf_token`（仅 Session） |
| `GET /api/v1/admin/api-keys` | Session | 列出只读 API Key 元数据 | 仅返回 `id`、`name`、`prefix`、`last_used_ts`，不返回原文 |
| `POST /api/v1/admin/api-keys` | Session + CSRF | 创建只读 API Key | 返回 `201 Created`，**仅本次响应明文返回** `token`（`pv_ro_...`），库中仅存 SHA-256 哈希 |
| `DELETE /api/v1/admin/api-keys/{id}` | Session + CSRF | 吊销只读 API Key | 返回 `204 No Content` |

### 3.2 节点管理与密钥轮换

| 方法与路径 | 权限 | 说明 | 关键输入 / 输出 |
|---|---|---|---|
| `GET /api/v1/admin/nodes` | Session / RO Key | 获取全部节点列表与实时概要 | 返回节点元数据、在线状态、最新主机指标摘要、本账期流量百分比 |
| `POST /api/v1/admin/nodes` | Session + CSRF | 注册新节点并签发探针密钥 | 入参 `name`、可选账期与公开页配置；`201 Created` **仅本次明文返回** `agent_secret` 与安装命令模板 |
| `GET /api/v1/admin/nodes/{id}` | Session / RO Key | 获取单节点完整详情 | 包含主机硬件规格、最新 S.M.A.R.T. 摘要、账期配置与探针能力集 |
| `PATCH /api/v1/admin/nodes/{id}` | Session + CSRF | 更新节点名称、账期、上报周期或公开页白名单开关 | 支持字段：`name`、`report_interval_sec`（5/15/30/60）、`billing_reset_day`、`billing_mode`、`traffic_quota_bytes`、`public_enabled`、`public_alias`、`public_region`、`public_sort_order` |
| `POST /api/v1/admin/nodes/{id}/rotate-secret` | Session + CSRF | 轮换探针 HMAC 密钥 | 立即失效旧密钥并断开当前 Agent WS，**仅本次明文返回**新 `agent_secret` |
| `DELETE /api/v1/admin/nodes/{id}` | Session + CSRF | 删除节点并级联清理历史指标 | 返回 `204 No Content` |

### 3.3 指标查询与按需 1 秒实时流

| 方法与路径 | 权限 | 说明 | 关键参数与输出 |
|---|---|---|---|
| `GET /api/v1/admin/nodes/{id}/metrics` | Session / RO Key | 查询主机历史时序指标 | 查询参数：`from`、`to`（Unix 秒）、`resolution`（`auto` / `raw` / `15m` / `1d`）；`auto` 自动按跨度路由至 L0/L1/L2 表 |
| `GET /api/v1/admin/nodes/{id}/containers` | Session / RO Key | 查询容器列表与历史趋势 | 查询参数：`from`、`to`、`container_id`（可选）；仅后台可见 |
| `GET /api/v1/admin/nodes/{id}/smart` | Session / RO Key | 获取最新 S.M.A.R.T. 磁盘健康快照 | 返回各块设备健康状态、温度、通电时长、磨损度及 `standby_skipped` 标记 |
| `GET /api/v1/admin/nodes/{id}/traffic` | Session / RO Key | 查询月流量账期统计记录 | 返回当前账期及近 12 个账期的 `used_rx_bytes`、`used_tx_bytes` 与配额占比 |
| `GET /api/v1/admin/nodes/{id}/stream` | Session / RO Key | 按需 1 秒级实时指标 SSE 流 | `Content-Type: text/event-stream`；首订阅者接入时向 Agent 下发 `set_stream(enabled=true, interval_ms=1000, ttl_sec=60)`，每 30s 自动续期，连接全部断开后回落常态聚合 |

### 3.4 探测任务、告警与系统运维

| 方法与路径 | 权限 | 说明 | 关键输入 / 输出 |
|---|---|---|---|
| `GET /api/v1/admin/probes` | Session / RO Key | 列出探测任务 | 支持按 `node_id` 筛选 |
| `POST /api/v1/admin/probes` | Session + CSRF | 新增 ICMP/TCP/HTTP 探测 | 强校验单节点上限 32 条、最小间隔 15s；变更后自动递增 `revision` 下发对应 Agent |
| `PATCH /api/v1/admin/probes/{id}` | Session + CSRF | 修改探测任务 | 校验通过后同步下发最新 `update_probes` |
| `DELETE /api/v1/admin/probes/{id}` | Session + CSRF | 删除探测任务 | 返回 `204 No Content` 并同步下发 Agent |
| `GET /api/v1/admin/probes/{id}/results` | Session / RO Key | 查询探测延迟与证书到期历史 | 查询参数：`from`、`to` |
| `GET/POST/PATCH/DELETE /api/v1/admin/alerts/channels` | Session（GET 允许 RO Key） | 管理 Webhook / Telegram / Email 通知渠道 | 凭据 AES-GCM 加密落盘；`GET` 响应强制脱敏遮蔽密钥与密码字段 |
| `GET/POST/PATCH/DELETE /api/v1/admin/alerts/rules` | Session（GET 允许 RO Key） | 管理告警规则 | 支持 `offline`、`cpu`、`mem`、`disk`、`traffic_quota_pct`、`smart_unhealthy`、`tls_expire_days` |
| `GET /api/v1/admin/alerts/events` | Session / RO Key | 查询告警触发与恢复历史 | 支持按 `node_id`、`status`（`firing`/`resolved`）分页查询 |
| `GET /api/v1/admin/public-config` | Session / RO Key | 读取公开状态页全局配置 | 返回 `public_status_config` 单例配置 |
| `PATCH /api/v1/admin/public-config` | Session + CSRF | 开关与配置公开状态页 | 控制总开关 `enabled`、站点标题、公告、明暗主题与展示项开关 |
| `POST /api/v1/admin/system/backup` | Session + CSRF | 执行安全热备份并流式下载 | 服务端调用 `VACUUM INTO` 生成一致性临时快照文件，返回 `application/octet-stream` 下载流后立即删除临时文件 |

---

## 四、 Public 脱敏公开层契约（`/api/v1/public/*`）

### 4.1 端点列表

| 方法与路径 | 缓存与保护 | 说明 |
|---|---|---|
| `GET /api/v1/public/status` | 服务端 5–10s 内存缓存 + `Cache-Control: public, max-age=10` + IP 限流 | 返回站点基础信息及所有 `public_enabled=1` 节点的脱敏状态快照；总开关关闭时直接返回 `404` |
| `GET /api/v1/public/nodes/{alias}/history` | 服务端 30s 内存缓存 + IP 限流 | 查询参数 `range=24h` 或 `7d`；仅返回粗粒度在线状态、负载百分比与脱敏探测延迟曲线，无对应公开节点或总开关关闭返回 `404` |

### 4.2 强制脱敏字段边界（自动化测试断言基准）

| 类别 | 字段清单 |
|---|---|
| **白名单允许透出** | `alias`、`region`、`online`、`uptime_24h_pct`、可选 `cpu_pct` / `mem_pct` / `disk_pct` / `traffic_used_pct`、脱敏探测摘要（自定义展示名 `name`、`ok`、`latency_ms`） |
| **物理禁止出现（后端 DTO 剔除）** | 真实节点 `id`、公网/内网 IP、`hostname`、`os_name`、`arch`、`cpu_model`、`mem_total_bytes`、`disk_total_bytes`、容器列表与容器名、S.M.A.R.T. 设备路径与型号、原始探测目标 `target` URL/IP、账期绝对流量字节数 |

---

## 五、 M0 仓库初始化验收检查表

完成以下全部检查项即满足 Pit-Viper 工程书定义的 M0 阶段退出标准（Exit Criteria）：

### 5.1 仓库骨架与构建基础
- [ ] **初始化 Monorepo 目录结构与 `go.mod`（`github.com/yourwayai/Pit-Viper`）**：落位 `cmd/server`、`cmd/agent`、`internal/protocol`、`internal/agent`、`internal/server`、`web/embed.go` 及 `deploy/`。
- [ ] **配置前端占位构建与 `embed.FS` 内嵌打包**：执行 `Makefile` 构建命令可将 `web/dist` 正确打入 `pit-viper-server` 单二进制。
- [ ] **补齐开源合规文件**：提交 MIT `LICENSE`、`SECURITY.md` 及包含 Non-Goals 声明的初始 `README.md`。

### 5.2 协议与安全边界
- [ ] **落地 `internal/protocol` 消息结构与硬上限校验**：实现只读下行白名单（`ping` / `set_stream` / `update_probes`）与双端上限钳位单测。
- [ ] **实现 HMAC-SHA256 鉴权与 Nonce 防重放模块**：单测覆盖合法签名、超 60s 时钟偏移拒绝、120s 内重复 Nonce 返回 `409`。
- [ ] **配置 Agent 只读边界 CI 静态扫描脚本**：确认 `internal/agent`（不含隔离 `smartctl` 兜底文件）零引用 `os/exec` 与文件写入 API。

### 5.3 SQLite 存储与压测验收
- [ ] **实现 SQLite 完整建表与迁移脚本（含 auth 表）**：基于 `modernc.org/sqlite` 启用 `WAL`、`STRICT` 与 `WITHOUT ROWID`，补齐 `users`/`sessions`/`api_keys` 表。
- [ ] **实现数据目录文件系统启动自检**：检测到数据目录位于 NFS/SMB 网络挂载卷时拒绝启动并输出明确错误。
- [ ] **实现单写协程批处理引擎并通过 100 节点并发压测**：写池 `MaxOpenConns=1` + 有界队列批量事务提交；`go test -race` 下模拟 100 节点并发写入零 `SQLITE_BUSY`。
- [ ] **验证降采样事务一致性与月流量重启归零矫正**：单测验证 L0→L1→L2 先聚后删逻辑，及网卡原始计数器归零后账期流量不回退。

### 5.4 API 契约与中间件基座
- [ ] **完成三层路由与鉴权/CSRF/限流中间件注册**：验证 RO API Key 调写接口返回 `403`、缺失 CSRF Token 返回 `403`、公开页关闭返回 `404`。
- [ ] **编写 Public DTO 脱敏黄金测试（Golden Test）**：断言 `/api/v1/public/status` 序列化 JSON 中绝对不含 IP、`hostname`、`cpu_model`、`container_name` 与原始 `target`。
- [ ] **验证 `VACUUM INTO` 安全热备份端点**：在并发写入压测期间触发备份下载，验证导出的 SQLite 文件通过 `PRAGMA integrity_check`。

### 5.5 CI 门禁与 GoReleaser v2
- [ ] **跑通 GoReleaser v2 本地快照构建（三目标二进制）**：`goreleaser build --snapshot --clean` 产出 `CGO_ENABLED=0` 静态产物：`pit-viper-server`、`pit-viper-agent`、`pit-viper-agent-lite`。
- [ ] **启用 GitHub Actions 全量质量门禁**：PR 自动运行 `go test -race`、`golangci-lint`、只读静态检查及 `pit-viper-agent-lite` 二进制体积门禁检查。