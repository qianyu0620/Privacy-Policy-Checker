#!/usr/bin/env bash
# macOS / Linux 一键启动。Windows 用 start.bat。
set -e
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  PY=python
fi
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "没找到 Python。请先安装 Python 3.8+：https://www.python.org/downloads/"
  exit 1
fi
exec "$PY" launcher.py "$@"
