#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-8787}"
PY="${PYTHON:-python3}"

if ! "$PY" -c "import fastapi, uvicorn, docx, playwright" >/dev/null 2>&1; then
  echo "==> 创建虚拟环境并安装依赖（首次运行）"
  "$PY" -m venv .venv
  PY=".venv/bin/python"
  "$PY" -m pip install --upgrade pip >/dev/null
  "$PY" -m pip install -r requirements.txt
fi

if [ ! -f "web/dist/index.html" ]; then
  echo "==> 构建前端工作台"
  if command -v pnpm >/dev/null 2>&1; then
    (cd web && pnpm install && pnpm build)
  elif command -v npm >/dev/null 2>&1; then
    (cd web && npm install && npm run build)
  else
    echo "缺少 web/dist，请先安装 Node.js 18+ 再运行" >&2
    exit 1
  fi
fi

echo
echo "  谛听 Diting  →  http://127.0.0.1:${PORT}"
echo "  按 Ctrl+C 停止"
echo
exec "$PY" -m uvicorn server.main:app --host 127.0.0.1 --port "$PORT"
