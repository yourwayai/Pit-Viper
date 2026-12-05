# Pit-Viper CI/CD 质量门禁与自动发布配置指南

本文档汇总 Pit-Viper 仓库所需的 3 个核心自动化文件：只读安全静态扫描脚本、`ci.yml` 质量与体积门禁工作流，以及基于 GoReleaser v2 的 `release.yml` 自动发布工作流。

---

## 一、 探针只读边界静态扫描脚本（`scripts/check-agent-readonly.sh`）

该脚本从**传递依赖**与**源码调用**两个层面守住 Pit-Viper 的纯只读边界，同时拦截会破坏死代码消除（DCE）的依赖（如 `text/template`）：

```bash
#!/usr/bin/env bash
set -euo pipefail

# 允许在标准版中调用写死路径 smartctl 的唯一隔离白名单文件
SMART_FALLBACK_ALLOWLIST="internal/agent/collector/smart_fallback.go"

echo "==> [1/4] 检查 pit-viper-agent-lite 传递依赖（严禁 os/exec、text/template、plugin）"
LITE_DEPS="$(go list -tags lite,netgo -f '{{join .Deps "\n"}}' ./cmd/agent)"
for banned in "os/exec" "text/template" "html/template" "plugin"; do
  if printf '%s\n' "$LITE_DEPS" | grep -Fxq "$banned"; then
    echo "ERROR: lite 构建检测到禁止依赖: $banned"
    go list -tags lite,netgo -f '{{.ImportPath}} -> {{.Imports}}' ./cmd/agent ./internal/agent/... | grep "$banned" || true
    exit 1
  fi
done

echo "==> [2/4] 检查标准版 Agent 源码中的 os/exec 与底层执行调用"
while IFS= read -r -d '' file; do
  rel="${file#./}"
  if [[ "$rel" == "$SMART_FALLBACK_ALLOWLIST" ]]; then
    continue
  fi
  if grep -En '"os/exec"|syscall\.Exec\(|syscall\.ForkExec\(|unix\.Exec\(' "$file"; then
    echo "ERROR: 非白名单文件 $rel 中检测到命令执行引用"
    exit 1
  fi
done < <(find ./cmd/agent ./internal/agent -type f -name '*.go' ! -name '*_test.go' -print0)

echo "==> [3/4] 检查 Agent 源码中的文件系统写入与删除 API"
FORBIDDEN_WRITE_REGEX='os\.(WriteFile|Create|CreateTemp|OpenFile|Mkdir|MkdirAll|Remove|RemoveAll|Rename|Chmod|Chown|Symlink|Link)\(|ioutil\.WriteFile\('
if find ./cmd/agent ./internal/agent -type f -name '*.go' ! -name '*_test.go' -print0 \
  | xargs -0 -r grep -En "$FORBIDDEN_WRITE_REGEX"; then
  echo "ERROR: Agent 路径下禁止出现文件写入或修改调用"
  exit 1
fi

echo "==> [4/4] 检查 Agent 热路径动态反射调用（防止破坏 DCE 导致体积膨胀）"
if find ./cmd/agent ./internal/agent -type f -name '*.go' ! -name '*_test.go' -print0 \
  | xargs -0 -r grep -En 'MethodByName\(|reflect\.ValueOf\(' ; then
  echo "ERROR: Agent 路径下禁止使用动态反射 API"
  exit 1
fi

echo "OK: Agent 只读安全边界与依赖检查全部通过"
```

---

## 二、 PR 与主干质量门禁（`.github/workflows/ci.yml`）

拆分 `test`、`lint`、`agent-gates`（只读扫描 + `pit-viper-agent-lite` 二进制体积阈值检查）与 `goreleaser-check` 四个并行作业，提升 PR 反馈速度：

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

env:
  GO_VERSION: "1.24"
  NODE_VERSION: "22"
  # pit-viper-agent-lite linux/amd64 静态二进制体积上限（6 MiB）
  AGENT_LITE_MAX_BYTES: "6291456"

jobs:
  test:
    name: Test (Race + Embed Build)
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: ${{ env.GO_VERSION }}
          cache: true

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: ${{ env.NODE_VERSION }}
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Build Frontend Assets for embed.FS
        working-directory: web
        run: |
          npm ci
          npm run build

      - name: Run Unit & Integration Tests with Race Detector
        run: go test -race -count=1 -v ./...

      - name: Verify Static Server & Standard Agent Compilation
        run: |
          CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/pit-viper-server ./cmd/server
          CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/pit-viper-agent ./cmd/agent

  lint:
    name: Lint
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: ${{ env.GO_VERSION }}
          cache: true

      - name: Setup Node.js (Placeholder dist for embed check)
        uses: actions/setup-node@v4
        with:
          node-version: ${{ env.NODE_VERSION }}
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Build Frontend Assets
        working-directory: web
        run: |
          npm ci
          npm run build

      - name: Run golangci-lint
        uses: golangci/golangci-lint-action@v6
        with:
          version: latest

  agent-gates:
    name: Agent Read-Only & Size Gate
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: ${{ env.GO_VERSION }}
          cache: true

      - name: Check Agent Read-Only Security Boundary
        run: bash scripts/check-agent-readonly.sh

      - name: Build pit-viper-agent-lite & Enforce Size Budget
        run: |
          mkdir -p dist
          CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
            -tags lite,netgo \
            -trimpath \
            -ldflags="-s -w" \
            -o dist/pit-viper-agent-lite \
            ./cmd/agent

          SIZE_BYTES=$(stat -c%s dist/pit-viper-agent-lite)
          SIZE_MIB=$(awk "BEGIN {printf \"%.2f\", $SIZE_BYTES / 1048576}")
          MAX_MIB=$(awk "BEGIN {printf \"%.2f\", $AGENT_LITE_MAX_BYTES / 1048576}")

          echo "pit-viper-agent-lite size: ${SIZE_BYTES} bytes (${SIZE_MIB} MiB), limit: ${MAX_MIB} MiB"
          echo "### pit-viper-agent-lite 体积门禁" >> "$GITHUB_STEP_SUMMARY"
          echo "- 实测体积：**${SIZE_MIB} MiB**（\`${SIZE_BYTES}\` bytes）" >> "$GITHUB_STEP_SUMMARY"
          echo "- 允许上限：**${MAX_MIB} MiB**（\`${AGENT_LITE_MAX_BYTES}\` bytes）" >> "$GITHUB_STEP_SUMMARY"

          if [ "$SIZE_BYTES" -gt "$AGENT_LITE_MAX_BYTES" ]; then
            echo "::error::pit-viper-agent-lite (${SIZE_MIB} MiB) exceeded limit (${MAX_MIB} MiB)"
            exit 1
          fi

  goreleaser-check:
    name: GoReleaser v2 Config Check
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Validate .goreleaser.yaml
        uses: goreleaser/goreleaser-action@v6
        with:
          version: "~> v2"
          args: check
```

---

## 三、 Tag 触发自动发布流程（`.github/workflows/release.yml`）

发布前强制复跑 `verify` 前置门禁（竞态测试、只读扫描与 `agent-lite` 体积上限），全部通过后由 GoReleaser v2 自动构建静态压缩包、校验和文件并推送 GHCR 多架构镜像（`dockers_v2`）：

```yaml
name: Release

on:
  push:
    tags:
      - "v*.*.*"

permissions:
  contents: read

env:
  GO_VERSION: "1.24"
  NODE_VERSION: "22"
  AGENT_LITE_MAX_BYTES: "6291456"

jobs:
  verify:
    name: Pre-Release Security & Test Gates
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: ${{ env.GO_VERSION }}
          cache: true

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: ${{ env.NODE_VERSION }}
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Build Frontend Assets
        working-directory: web
        run: |
          npm ci
          npm run build

      - name: Run Read-Only Security Scan
        run: bash scripts/check-agent-readonly.sh

      - name: Run Tests with Race Detector
        run: go test -race -count=1 ./...

      - name: Enforce pit-viper-agent-lite Size Gate
        run: |
          CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
            -tags lite,netgo -trimpath -ldflags="-s -w" \
            -o /tmp/pit-viper-agent-lite ./cmd/agent
          SIZE_BYTES=$(stat -c%s /tmp/pit-viper-agent-lite)
          if [ "$SIZE_BYTES" -gt "$AGENT_LITE_MAX_BYTES" ]; then
            echo "::error::pit-viper-agent-lite size ${SIZE_BYTES} bytes exceeded limit ${AGENT_LITE_MAX_BYTES}"
            exit 1
          fi

  release:
    name: GoReleaser v2 Publish
    needs: verify
    runs-on: ubuntu-latest
    permissions:
      contents: write   # 创建 GitHub Release 与上传构建产物
      packages: write   # 推送多架构镜像至 GHCR
    steps:
      - name: Checkout (Full History for Changelog)
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: ${{ env.GO_VERSION }}
          cache: true

      - name: Setup Node.js (Required by GoReleaser before.hooks)
        uses: actions/setup-node@v4
        with:
          node-version: ${{ env.NODE_VERSION }}
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Set up QEMU
        uses: docker/setup-qemu-action@v3

      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: Login to GitHub Container Registry
        uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: Run GoReleaser v2
        uses: goreleaser/goreleaser-action@v6
        with:
          distribution: goreleaser
          version: "~> v2"
          args: release --clean
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITHUB_REPOSITORY_OWNER: ${{ github.repository_owner }}
```

---

## 四、 仓库接入核对要点

1. **脚本权限**：提交脚本前执行 `chmod +x scripts/check-agent-readonly.sh`，确保本地与 CI 均可直接运行。
2. **`.goreleaser.yaml` 命名对齐**：确保配置中的 `project_name`、二进制名与镜像路径统一为 `pit-viper`（`pit-viper-server`、`pit-viper-agent`、`pit-viper-agent-lite`），并在 `archives` 中为 `agent-lite` 添加压缩包条目。
3. **GoReleaser 体积门禁联动**：当前 `AGENT_LITE_MAX_BYTES` 设为 6 MiB（6,291,456 字节）；完成 M1 首版 `agent-lite` 后，建议按实测基准将阈值进一步收紧至实测值的 1.15 倍，及时捕获意外引入的重依赖。
4. **前端初始化占位**：在 M0 阶段未正式编写前端页面前，需在 `web/` 下放置最小 `package.json`（含 `build` 脚本生成占位 `dist/index.html`）与 `package-lock.json`，避免 `actions/setup-node` 缓存步骤与 `embed.FS` 编译报错。