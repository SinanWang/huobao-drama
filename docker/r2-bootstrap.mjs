#!/usr/bin/env node
/**
 * 容器启动前从 Worker R2 桥接端点恢复 Tier 1 数据（SQLite 主库 + workspace/ 模板与自定义技能）。
 * 未设置 R2_BRIDGE_URL 或 INTERNAL_SYNC_TOKEN 时直接退出 0，保持原生 Docker / 本地模式兼容。
 */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

const BRIDGE_URL = (process.env.R2_BRIDGE_URL || '').trim().replace(/\/+$/, '')
const SYNC_TOKEN = (process.env.INTERNAL_SYNC_TOKEN || '').trim()
const SQLITE_PATH = path.resolve(process.env.SQLITE_PATH || '/app/data/huobao.sqlite3')
const WORKSPACE_PATH = path.resolve(process.env.WORKSPACE_PATH || '/app/data/workspace')

const MAX_RETRIES = 3
const REQUEST_TIMEOUT_MS = 30_000
const WORKSPACE_CONCURRENCY = 8

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function fetchWithRetry(url, options = {}) {
  let lastError
  for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
    try {
      const resp = await fetch(url, {
        ...options,
        headers: {
          Authorization: `Bearer ${SYNC_TOKEN}`,
          ...(options.headers || {}),
        },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      })
      if (resp.status >= 500 && attempt < MAX_RETRIES) {
        await resp.body?.cancel().catch(() => {})
        await sleep(300 * (2 ** (attempt - 1)))
        continue
      }
      return resp
    } catch (err) {
      lastError = err
      if (attempt < MAX_RETRIES) {
        await sleep(300 * (2 ** (attempt - 1)))
        continue
      }
    }
  }
  throw lastError
}

function resolveSafeSubpath(rootDir, key, prefix) {
  if (!key.startsWith(prefix)) return null
  const rel = key.slice(prefix.length)
  if (!rel || rel.includes('\0') || rel.includes('\\')) return null
  const segments = rel.split('/')
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) return null
  const target = path.resolve(rootDir, ...segments)
  const resolvedRoot = path.resolve(rootDir)
  if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) return null
  return target
}

async function downloadToFileAtomic(key, destPath) {
  const encodedKey = key.split('/').map(encodeURIComponent).join('/')
  const resp = await fetchWithRetry(`${BRIDGE_URL}/_internal/r2/object/${encodedKey}`)
  if (resp.status === 404) {
    await resp.body?.cancel().catch(() => {})
    return false
  }
  if (!resp.ok || !resp.body) {
    const text = await resp.text().catch(() => '')
    throw new Error(`R2 GET ${key} failed (${resp.status}): ${text.slice(0, 200)}`)
  }
  await fsp.mkdir(path.dirname(destPath), { recursive: true })
  const tmpPath = `${destPath}.bootstrap-${process.pid}-${Date.now()}.tmp`
  try {
    const nodeStream = Readable.fromWeb(resp.body)
    await pipeline(nodeStream, fs.createWriteStream(tmpPath))
    await fsp.rename(tmpPath, destPath)
    return true
  } catch (err) {
    await fsp.rm(tmpPath, { force: true }).catch(() => {})
    throw err
  }
}

async function restoreSqlite() {
  const restored = await downloadToFileAtomic('db/huobao.sqlite3', SQLITE_PATH)
  if (restored) {
    // 清理可能残留的旧 WAL/SHM，确保完整快照干净打开
    await Promise.all([
      fsp.rm(`${SQLITE_PATH}-wal`, { force: true }),
      fsp.rm(`${SQLITE_PATH}-shm`, { force: true }),
    ])
    console.log(`[r2-bootstrap] Restored SQLite database to ${SQLITE_PATH}`)
  } else {
    console.log('[r2-bootstrap] No existing SQLite backup in R2, starting fresh')
  }
}

async function listPrefix(prefix) {
  const keys = []
  let cursor
  do {
    const params = new URLSearchParams({ prefix })
    if (cursor) params.set('cursor', cursor)
    const resp = await fetchWithRetry(`${BRIDGE_URL}/_internal/r2/list?${params.toString()}`)
    if (!resp.ok) {
      const text = await resp.text().catch(() => '')
      throw new Error(`R2 list ${prefix} failed (${resp.status}): ${text.slice(0, 200)}`)
    }
    const data = await resp.json()
    for (const obj of data.objects || []) {
      if (obj?.key) keys.push(obj.key)
    }
    cursor = data.truncated ? data.cursor : undefined
  } while (cursor)
  return keys
}

async function runPool(items, concurrency, fn) {
  let index = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (index < items.length) {
      const current = items[index++]
      await fn(current)
    }
  })
  await Promise.all(workers)
}

async function restoreWorkspace() {
  const keys = await listPrefix('workspace/')
  if (keys.length === 0) {
    console.log('[r2-bootstrap] No workspace files in R2, entrypoint will seed from template')
    return
  }

  let restoredCount = 0
  await runPool(keys, WORKSPACE_CONCURRENCY, async (key) => {
    const target = resolveSafeSubpath(WORKSPACE_PATH, key, 'workspace/')
    if (!target) {
      console.warn(`[r2-bootstrap] Skipping unsafe workspace key: ${key}`)
      return
    }
    const ok = await downloadToFileAtomic(key, target)
    if (ok) restoredCount++
  })

  await fsp.mkdir(WORKSPACE_PATH, { recursive: true })
  await fsp.writeFile(path.join(WORKSPACE_PATH, '.template-version'), 'restored-from-r2\n', 'utf-8')
  console.log(`[r2-bootstrap] Restored ${restoredCount} workspace file(s) to ${WORKSPACE_PATH}`)
}

async function main() {
  if (!BRIDGE_URL || !SYNC_TOKEN) {
    console.log('[r2-bootstrap] R2 bridge env not configured, skipping restore')
    return
  }
  await restoreSqlite()
  await restoreWorkspace()
}

main().catch((err) => {
  console.error('[r2-bootstrap] Fatal restore error:', err)
  process.exit(1)
})
