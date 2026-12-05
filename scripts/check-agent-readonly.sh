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
