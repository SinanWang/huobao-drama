#!/bin/sh
# 容器入口：先尝试从 R2 恢复 SQLite 与 workspace，缺失时从模板 copy-once 初始化，再启动后端
set -e

node /app/r2-bootstrap.mjs

if [ ! -e /app/data/workspace/.template-version ]; then
  mkdir -p /app/data/workspace
  cp -a /app/workspace-template/. /app/data/workspace/
  touch /app/data/workspace/.template-version
fi

cd /app/backend
exec node --import tsx src/index.ts
