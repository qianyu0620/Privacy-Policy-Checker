#!/usr/bin/env bash
# macOS / Linux 一键启动。Windows 用 start.bat。
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
cd "$SCRIPT_DIR"

PORT="${PORT:-8765}"
URL="http://127.0.0.1:${PORT}"

# 若无自定义参数且服务已在运行，直接打开浏览器避免重复拉起占用 8766
if [ $# -eq 0 ] && command -v curl >/dev/null 2>&1; then
  HEALTH_JSON="$(curl -fsS --max-time 1 "${URL}/api/health" 2>/dev/null || true)"
  if echo "$HEALTH_JSON" | grep -q '"ok"[[:space:]]*:[[:space:]]*true' && echo "$HEALTH_JSON" | grep -q '"providers"'; then
    echo "工作台已在运行：${URL}"
    if command -v open >/dev/null 2>&1; then
      open "${URL}" >/dev/null 2>&1 || true
    elif command -v xdg-open >/dev/null 2>&1; then
      xdg-open "${URL}" >/dev/null 2>&1 || true
    fi
    exit 0
  fi
fi

# 探测具备 python-docx / openpyxl / lxml 的 Python 3.8+ 解释器
has_deps() {
  "$1" -c "import sys, docx, openpyxl, lxml; assert sys.version_info >= (3, 8)" >/dev/null 2>&1
}
is_py38() {
  "$1" -c "import sys; assert sys.version_info >= (3, 8)" >/dev/null 2>&1
}

CANDIDATES=()
[ -n "${PYTHON:-}" ] && CANDIDATES+=("$PYTHON")
for p in "$HOME"/.dsh/dsh-runtimes/*/dependencies/python/bin/python3; do
  [ -x "$p" ] && CANDIDATES+=("$p")
done
CANDIDATES+=("/opt/homebrew/bin/python3" "/usr/local/bin/python3")
command -v python3 >/dev/null 2>&1 && CANDIDATES+=("$(command -v python3)")
command -v python >/dev/null 2>&1 && CANDIDATES+=("$(command -v python)")

PY=""
FALLBACK=""
for cand in "${CANDIDATES[@]}"; do
  [ -x "$cand" ] || continue
  if has_deps "$cand"; then
    PY="$cand"
    break
  fi
  if [ -z "$FALLBACK" ] && is_py38 "$cand"; then
    FALLBACK="$cand"
  fi
done

if [ -z "$PY" ]; then
  PY="$FALLBACK"
fi

if [ -z "$PY" ]; then
  echo "没找到 Python 3.8+。请先安装：https://www.python.org/downloads/"
  exit 1
fi

HAS_PORT_ARG=0
for arg in "$@"; do
  case "$arg" in
    --port|--port=*|--check|--help|-h) HAS_PORT_ARG=1 ;;
  esac
done

echo "使用 Python：$PY"
if [ "$HAS_PORT_ARG" -eq 1 ]; then
  exec "$PY" launcher.py "$@"
else
  exec "$PY" launcher.py --port "$PORT" "$@"
fi
