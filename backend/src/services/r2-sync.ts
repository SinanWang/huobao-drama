/**
 * Cloudflare R2 持久化增量同步与按需回填服务
 *
 * 仅在 R2_BRIDGE_URL 与 INTERNAL_SYNC_TOKEN 均配置时启用；
 * 本地开发与原生 Docker 部署未配置时所有操作均为安全 no-op。
 */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { dbPath, sqlite } from '../db/index.js'
import { STORAGE_ROOT } from '../utils/paths.js'

const BRIDGE_URL = (process.env.R2_BRIDGE_URL || '').trim().replace(/\/+$/, '')
const SYNC_TOKEN = (process.env.INTERNAL_SYNC_TOKEN || '').trim()
const WORKSPACE_ROOT = path.resolve(
  process.env.WORKSPACE_PATH || path.resolve(path.dirname(dbPath), '../backend/workspace'),
)

const SYNC_INTERVAL_MS = 10_000
const DEBOUNCE_MS = 500
const SINGLE_PUT_MAX_BYTES = 40 * 1024 * 1024
const MULTIPART_CHUNK_BYTES = 20 * 1024 * 1024
const HYDRATE_CONCURRENCY = 6
const REQUEST_TIMEOUT_MS = 60_000
const MAX_RETRIES = 3

export interface R2SyncSummary {
  enabled: boolean
  syncedWorkspace: number
  deletedWorkspace: number
  syncedStatic: number
  syncedDb: boolean
  durationMs: number
}

const syncedFiles = new Map<string, string>()
const knownWorkspaceKeys = new Set<string>()
const inFlightDownloads = new Map<string, Promise<boolean>>()

let initialWorkspaceListed = false
let lastDbSignature: string | null = null
let syncTimer: ReturnType<typeof setInterval> | null = null
let debounceTimer: ReturnType<typeof setTimeout> | null = null
let activeSyncPromise: Promise<R2SyncSummary> | null = null
let pendingForceSync = false
let stopping = false
let started = false

export function isR2SyncEnabled(): boolean {
  return Boolean(BRIDGE_URL && SYNC_TOKEN)
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function encodeR2KeyPath(key: string): string {
  return key.split('/').map(encodeURIComponent).join('/')
}

async function fetchBridge(urlPath: string, init: RequestInit = {}, timeoutMs = REQUEST_TIMEOUT_MS): Promise<Response> {
  let lastError: unknown
  for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
    try {
      const headers = new Headers(init.headers)
      headers.set('Authorization', `Bearer ${SYNC_TOKEN}`)
      const resp = await fetch(`${BRIDGE_URL}${urlPath}`, {
        ...init,
        headers,
        signal: AbortSignal.timeout(timeoutMs),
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

function shouldSkipFilename(name: string): boolean {
  return (
    name === '.template-version' ||
    name.endsWith('.tmp') ||
    name.endsWith('.part') ||
    name.includes('.bootstrap-')
  )
}

function guessContentType(key: string): string {
  const lower = key.toLowerCase()
  if (lower.endsWith('.png')) return 'image/png'
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg'
  if (lower.endsWith('.webp')) return 'image/webp'
  if (lower.endsWith('.gif')) return 'image/gif'
  if (lower.endsWith('.svg')) return 'image/svg+xml'
  if (lower.endsWith('.mp4')) return 'video/mp4'
  if (lower.endsWith('.webm')) return 'video/webm'
  if (lower.endsWith('.mov')) return 'video/quicktime'
  if (lower.endsWith('.m4v')) return 'video/x-m4v'
  if (lower.endsWith('.mp3')) return 'audio/mpeg'
  if (lower.endsWith('.wav')) return 'audio/wav'
  if (lower.endsWith('.m4a')) return 'audio/mp4'
  if (lower.endsWith('.aac')) return 'audio/aac'
  if (lower.endsWith('.md')) return 'text/markdown; charset=utf-8'
  if (lower.endsWith('.json')) return 'application/json; charset=utf-8'
  if (lower.endsWith('.sqlite3')) return 'application/vnd.sqlite3'
  return 'application/octet-stream'
}

interface LocalFileEntry {
  key: string
  absPath: string
  sig: string
  size: number
}

async function scanDirectory(
  rootDir: string,
  keyPrefix: string,
  skipTopDirs: Set<string> = new Set(),
): Promise<LocalFileEntry[]> {
  const out: LocalFileEntry[] = []
  const resolvedRoot = path.resolve(rootDir)

  async function walk(currentDir: string, relPrefix: string, isRootLevel: boolean): Promise<void> {
    let entries: fs.Dirent[]
    try {
      entries = await fsp.readdir(currentDir, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      if (isRootLevel && entry.isDirectory() && skipTopDirs.has(entry.name)) continue
      const fullPath = path.join(currentDir, entry.name)
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        await walk(fullPath, rel, false)
      } else if (entry.isFile()) {
        if (shouldSkipFilename(entry.name)) continue
        try {
          const st = await fsp.stat(fullPath)
          out.push({
            key: `${keyPrefix}${rel}`,
            absPath: fullPath,
            sig: `${st.size}:${Math.trunc(st.mtimeMs)}`,
            size: st.size,
          })
        } catch {
          // 文件在扫描过程中被删除或重命名，忽略本轮
        }
      }
    }
  }

  await walk(resolvedRoot, '', true)
  return out
}

async function listR2Prefix(prefix: string): Promise<Array<{ key: string; size: number }>> {
  const items: Array<{ key: string; size: number }> = []
  let cursor: string | undefined
  do {
    const params = new URLSearchParams({ prefix })
    if (cursor) params.set('cursor', cursor)
    const resp = await fetchBridge(`/_internal/r2/list?${params.toString()}`)
    if (!resp.ok) {
      const text = await resp.text().catch(() => '')
      throw new Error(`R2 list ${prefix} failed (${resp.status}): ${text.slice(0, 200)}`)
    }
    const data = await resp.json() as { objects?: Array<{ key: string; size: number }>; truncated?: boolean; cursor?: string }
    for (const obj of data.objects || []) {
      if (obj?.key) items.push({ key: obj.key, size: Number(obj.size || 0) })
    }
    cursor = data.truncated ? data.cursor : undefined
  } while (cursor)
  return items
}

async function uploadSingleFile(absPath: string, key: string, contentType: string): Promise<void> {
  const bytes = await fsp.readFile(absPath)
  const resp = await fetchBridge(`/_internal/r2/object/${encodeR2KeyPath(key)}`, {
    method: 'PUT',
    headers: { 'Content-Type': contentType },
    body: new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength),
  })
  if (!resp.ok) {
    const text = await resp.text().catch(() => '')
    throw new Error(`R2 PUT ${key} failed (${resp.status}): ${text.slice(0, 200)}`)
  }
  await resp.body?.cancel().catch(() => {})
}

async function uploadMultipartFile(absPath: string, key: string, size: number, contentType: string): Promise<void> {
  const createResp = await fetchBridge('/_internal/r2/multipart/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key, contentType }),
  })
  if (!createResp.ok) {
    const text = await createResp.text().catch(() => '')
    throw new Error(`R2 multipart create ${key} failed (${createResp.status}): ${text.slice(0, 200)}`)
  }
  const { uploadId } = await createResp.json() as { uploadId: string }

  const fh = await fsp.open(absPath, 'r')
  const parts: Array<{ partNumber: number; etag: string }> = []
  try {
    let offset = 0
    let partNumber = 1
    while (offset < size) {
      const toRead = Math.min(MULTIPART_CHUNK_BYTES, size - offset)
      const buf = Buffer.allocUnsafe(toRead)
      let filled = 0
      while (filled < toRead) {
        const { bytesRead } = await fh.read(buf, filled, toRead - filled, offset + filled)
        if (bytesRead === 0) break
        filled += bytesRead
      }
      if (filled === 0) break

      const chunkView = new Uint8Array(buf.buffer, buf.byteOffset, filled)
      const q = new URLSearchParams({
        key,
        uploadId,
        partNumber: String(partNumber),
      })
      const partResp = await fetchBridge(`/_internal/r2/multipart/part?${q.toString()}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: chunkView,
      }, 120_000)
      if (!partResp.ok) {
        const text = await partResp.text().catch(() => '')
        throw new Error(`R2 multipart part ${key}#${partNumber} failed (${partResp.status}): ${text.slice(0, 200)}`)
      }
      const partJson = await partResp.json() as { partNumber: number; etag: string }
      parts.push({ partNumber: partJson.partNumber, etag: partJson.etag })
      offset += filled
      partNumber++
    }

    const completeResp = await fetchBridge('/_internal/r2/multipart/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, uploadId, parts }),
    })
    if (!completeResp.ok) {
      const text = await completeResp.text().catch(() => '')
      throw new Error(`R2 multipart complete ${key} failed (${completeResp.status}): ${text.slice(0, 200)}`)
    }
    await completeResp.body?.cancel().catch(() => {})
  } catch (err) {
    await fetchBridge('/_internal/r2/multipart/abort', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, uploadId }),
    }).catch(() => {})
    throw err
  } finally {
    await fh.close().catch(() => {})
  }
}

async function uploadFileToR2(absPath: string, key: string, sizeHint?: number): Promise<void> {
  const st = sizeHint !== undefined ? { size: sizeHint } : await fsp.stat(absPath)
  const contentType = guessContentType(key)
  if (st.size <= SINGLE_PUT_MAX_BYTES) {
    await uploadSingleFile(absPath, key, contentType)
  } else {
    await uploadMultipartFile(absPath, key, st.size, contentType)
  }
}

async function deleteR2Object(key: string): Promise<void> {
  const resp = await fetchBridge(`/_internal/r2/object/${encodeR2KeyPath(key)}`, {
    method: 'DELETE',
  })
  if (!resp.ok && resp.status !== 404) {
    const text = await resp.text().catch(() => '')
    throw new Error(`R2 DELETE ${key} failed (${resp.status}): ${text.slice(0, 200)}`)
  }
  await resp.body?.cancel().catch(() => {})
}

async function getDbSignature(): Promise<string> {
  const parts = await Promise.all(
    ['', '-wal', '-shm'].map(async (suffix) => {
      try {
        const st = await fsp.stat(`${dbPath}${suffix}`)
        return `${suffix || 'main'}:${st.size}:${Math.trunc(st.mtimeMs)}`
      } catch {
        return `${suffix || 'main'}:missing`
      }
    }),
  )
  return parts.join('|')
}

async function syncDatabase(force: boolean): Promise<boolean> {
  const currentSig = await getDbSignature()
  if (!force && currentSig === lastDbSignature) return false

  const tmpBackupPath = path.join(os.tmpdir(), `huobao-backup-${process.pid}-${Date.now()}.sqlite3`)
  try {
    await sqlite.backup(tmpBackupPath)
    const st = await fsp.stat(tmpBackupPath)
    await uploadFileToR2(tmpBackupPath, 'db/huobao.sqlite3', st.size)
    lastDbSignature = currentSig
    return true
  } finally {
    await fsp.rm(tmpBackupPath, { force: true }).catch(() => {})
  }
}

async function ensureKnownWorkspaceKeys(): Promise<void> {
  if (initialWorkspaceListed) return
  const remoteObjects = await listR2Prefix('workspace/')
  for (const obj of remoteObjects) {
    knownWorkspaceKeys.add(obj.key)
  }
  initialWorkspaceListed = true
}

async function syncWorkspace(): Promise<{ uploaded: number; deleted: number }> {
  await ensureKnownWorkspaceKeys()
  const entries = await scanDirectory(WORKSPACE_ROOT, 'workspace/')
  const currentKeys = new Set<string>()
  let uploaded = 0
  let deleted = 0

  for (const entry of entries) {
    currentKeys.add(entry.key)
    if (syncedFiles.get(entry.key) === entry.sig) continue
    await uploadFileToR2(entry.absPath, entry.key, entry.size)
    syncedFiles.set(entry.key, entry.sig)
    knownWorkspaceKeys.add(entry.key)
    uploaded++
  }

  if (initialWorkspaceListed) {
    for (const remoteKey of Array.from(knownWorkspaceKeys)) {
      if (!currentKeys.has(remoteKey)) {
        await deleteR2Object(remoteKey)
        knownWorkspaceKeys.delete(remoteKey)
        syncedFiles.delete(remoteKey)
        deleted++
      }
    }
  }

  return { uploaded, deleted }
}

async function syncStaticFiles(): Promise<number> {
  const entries = await scanDirectory(STORAGE_ROOT, 'static/', new Set(['temp']))
  let uploaded = 0
  for (const entry of entries) {
    if (syncedFiles.get(entry.key) === entry.sig) continue
    await uploadFileToR2(entry.absPath, entry.key, entry.size)
    syncedFiles.set(entry.key, entry.sig)
    uploaded++
  }
  return uploaded
}

async function runSyncCycle(forceDb: boolean): Promise<R2SyncSummary> {
  const start = Date.now()
  if (!isR2SyncEnabled()) {
    return {
      enabled: false,
      syncedWorkspace: 0,
      deletedWorkspace: 0,
      syncedStatic: 0,
      syncedDb: false,
      durationMs: Date.now() - start,
    }
  }

  const wsResult = await syncWorkspace()
  const syncedStatic = await syncStaticFiles()
  const syncedDb = await syncDatabase(forceDb)

  const summary: R2SyncSummary = {
    enabled: true,
    syncedWorkspace: wsResult.uploaded,
    deletedWorkspace: wsResult.deleted,
    syncedStatic,
    syncedDb,
    durationMs: Date.now() - start,
  }
  if (summary.syncedWorkspace || summary.deletedWorkspace || summary.syncedStatic || summary.syncedDb) {
    console.log(
      `[r2-sync] Synced ws=+${summary.syncedWorkspace}/-${summary.deletedWorkspace}, static=+${summary.syncedStatic}, db=${summary.syncedDb} (${summary.durationMs}ms)`,
    )
  }
  return summary
}

function enqueueSync(forceDb: boolean): Promise<R2SyncSummary> {
  if (forceDb) pendingForceSync = true
  if (activeSyncPromise) {
    return activeSyncPromise.then(() => {
      if (pendingForceSync) return enqueueSync(false)
      if (activeSyncPromise) return activeSyncPromise
      return {
        enabled: isR2SyncEnabled(),
        syncedWorkspace: 0,
        deletedWorkspace: 0,
        syncedStatic: 0,
        syncedDb: false,
        durationMs: 0,
      }
    })
  }

  const runForce = pendingForceSync
  pendingForceSync = false
  const promise = runSyncCycle(runForce).finally(() => {
    if (activeSyncPromise === promise) {
      activeSyncPromise = null
    }
  })
  activeSyncPromise = promise
  return promise
}

function normalizeStaticKey(relativePath: string): { key: string; destPath: string } | null {
  const clean = String(relativePath || '').trim().replace(/^\/+/, '')
  const key = clean.startsWith('static/') ? clean : `static/${clean}`
  const rel = key.slice('static/'.length)
  if (!rel || rel.includes('\0') || rel.includes('\\')) return null
  const segments = rel.split('/')
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) return null
  const resolvedRoot = path.resolve(STORAGE_ROOT)
  const destPath = path.resolve(resolvedRoot, ...segments)
  if (destPath !== resolvedRoot && !destPath.startsWith(resolvedRoot + path.sep)) return null
  return { key, destPath }
}

/**
 * 若本地静态资源缺失且启用了 R2，按需从 R2 拉取并原子落盘（带并发去重）。
 */
export async function ensureLocalStaticFile(relativePath: string): Promise<boolean> {
  const resolved = normalizeStaticKey(relativePath)
  if (!resolved) return false

  try {
    const st = await fsp.stat(resolved.destPath)
    if (st.isFile()) return true
  } catch {
    // 本地不存在，继续检查 R2
  }

  if (!isR2SyncEnabled()) return false

  const existing = inFlightDownloads.get(resolved.key)
  if (existing) return existing

  const task = (async () => {
    try {
      const resp = await fetchBridge(`/_internal/r2/object/${encodeR2KeyPath(resolved.key)}`)
      if (resp.status === 404) {
        await resp.body?.cancel().catch(() => {})
        return false
      }
      if (!resp.ok || !resp.body) {
        const text = await resp.text().catch(() => '')
        throw new Error(`R2 GET ${resolved.key} failed (${resp.status}): ${text.slice(0, 200)}`)
      }
      await fsp.mkdir(path.dirname(resolved.destPath), { recursive: true })
      const tmpPath = `${resolved.destPath}.${process.pid}-${Date.now()}.tmp`
      try {
        await pipeline(Readable.fromWeb(resp.body as any), fs.createWriteStream(tmpPath))
        await fsp.rename(tmpPath, resolved.destPath)
      } catch (err) {
        await fsp.rm(tmpPath, { force: true }).catch(() => {})
        throw err
      }
      const st = await fsp.stat(resolved.destPath)
      syncedFiles.set(resolved.key, `${st.size}:${Math.trunc(st.mtimeMs)}`)
      return true
    } catch (err) {
      console.warn(`[r2-sync] Failed to restore ${resolved.key}:`, (err as Error).message)
      return false
    } finally {
      inFlightDownloads.delete(resolved.key)
    }
  })()

  inFlightDownloads.set(resolved.key, task)
  return task
}

async function hydrateStaticFromR2(): Promise<void> {
  try {
    const objects = await listR2Prefix('static/')
    const toFetch = objects.filter((obj) => !obj.key.startsWith('static/temp/'))
    if (toFetch.length === 0) return

    let index = 0
    let hydrated = 0
    const workers = Array.from({ length: Math.min(HYDRATE_CONCURRENCY, toFetch.length) }, async () => {
      while (index < toFetch.length && !stopping) {
        const obj = toFetch[index++]
        const resolved = normalizeStaticKey(obj.key)
        if (!resolved) continue
        try {
          const st = await fsp.stat(resolved.destPath)
          if (st.isFile()) {
            syncedFiles.set(obj.key, `${st.size}:${Math.trunc(st.mtimeMs)}`)
            continue
          }
        } catch {
          // 文件不存在，从 R2 下载
        }
        const ok = await ensureLocalStaticFile(obj.key)
        if (ok) hydrated++
      }
    })
    await Promise.all(workers)
    if (hydrated > 0) {
      console.log(`[r2-sync] Background hydrated ${hydrated} static file(s) from R2`)
    }
  } catch (err) {
    console.warn('[r2-sync] Background static hydration failed:', (err as Error).message)
  }
}

async function seedInitialSnapshotState(): Promise<void> {
  const [wsEntries, staticEntries] = await Promise.all([
    scanDirectory(WORKSPACE_ROOT, 'workspace/'),
    scanDirectory(STORAGE_ROOT, 'static/', new Set(['temp'])),
  ])
  for (const entry of wsEntries) {
    syncedFiles.set(entry.key, entry.sig)
  }
  for (const entry of staticEntries) {
    syncedFiles.set(entry.key, entry.sig)
  }

  try {
    await ensureKnownWorkspaceKeys()
    // 若 R2 中还没有 workspace 或数据库快照（首次启动），首次定时同步应立即把模板和初始库补上
    if (knownWorkspaceKeys.size === 0) {
      for (const entry of wsEntries) syncedFiles.delete(entry.key)
    }
  } catch (err) {
    console.warn('[r2-sync] Initial R2 workspace listing failed:', (err as Error).message)
  }
}

export function startR2Sync(): void {
  if (!isR2SyncEnabled() || started) return
  started = true

  void (async () => {
    await seedInitialSnapshotState()
    if (stopping) return
    void hydrateStaticFromR2()
    // 首次同步确保首启生成的初始数据库/模板立即落桶
    await enqueueSync(false).catch((err) => {
      console.warn('[r2-sync] Initial sync failed:', (err as Error).message)
    })
  })()

  syncTimer = setInterval(() => {
    if (stopping) return
    void enqueueSync(false).catch((err) => {
      console.warn('[r2-sync] Periodic sync failed:', (err as Error).message)
    })
  }, SYNC_INTERVAL_MS)
  syncTimer.unref?.()
}

export function triggerImmediateSync(): void {
  if (!isR2SyncEnabled() || stopping) return
  if (debounceTimer) clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => {
    debounceTimer = null
    void enqueueSync(true).catch((err) => {
      console.warn('[r2-sync] Immediate sync failed:', (err as Error).message)
    })
  }, DEBOUNCE_MS)
  debounceTimer.unref?.()
}

export async function syncNow(): Promise<R2SyncSummary> {
  if (!isR2SyncEnabled()) {
    return {
      enabled: false,
      syncedWorkspace: 0,
      deletedWorkspace: 0,
      syncedStatic: 0,
      syncedDb: false,
      durationMs: 0,
    }
  }
  if (debounceTimer) {
    clearTimeout(debounceTimer)
    debounceTimer = null
  }
  return enqueueSync(true)
}

export async function stopAndFlushR2Sync(): Promise<void> {
  stopping = true
  if (syncTimer) {
    clearInterval(syncTimer)
    syncTimer = null
  }
  if (debounceTimer) {
    clearTimeout(debounceTimer)
    debounceTimer = null
  }
  if (!isR2SyncEnabled()) return

  if (activeSyncPromise) {
    await activeSyncPromise.catch(() => {})
  }
  await enqueueSync(true)
}
