import 'dotenv/config'
import { serve } from '@hono/node-server'
import { serveStatic } from '@hono/node-server/serve-static'
import { Hono } from 'hono'
import { cors } from 'hono/cors'
import path from 'path'
import { fileURLToPath } from 'url'

import dramas from './routes/dramas.js'
import episodes from './routes/episodes.js'
import storyboards from './routes/storyboards.js'
import scenes from './routes/scenes.js'
import characters from './routes/characters.js'
import tasks from './routes/tasks.js'
import upload from './routes/upload.js'
import aiConfigs, { aiProviders } from './routes/aiConfigs.js'
import stylePresets from './routes/stylePresets.js'
import prompts from './routes/prompts.js'
import agent from './routes/agent.js'
import merge from './routes/merge.js'
import skills from './routes/skills.js'
import props from './routes/props.js'
import settings from './routes/settings.js'
import storage from './routes/storage.js'
import serverUpdate from './routes/serverUpdate.js'
import { requestLogger, errorHandler } from './middleware/logger.js'
import { resumeInterruptedTasks } from './services/generation.js'
import { startR2Sync, stopAndFlushR2Sync } from './services/r2-sync.js'
import { sqlite } from './db/index.js'
import { DATA_ROOT } from './utils/paths.js'
import {
  isLoopbackAddress,
  isLoopbackHostHeader,
  isLoopbackHostname,
  isLoopbackOrigin,
  verifyApiToken,
} from './utils/security.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const projectRoot = path.resolve(__dirname, '../..')

const app = new Hono()

// Middleware
app.use('*', cors({
  origin: ['http://localhost:3013', 'http://127.0.0.1:3013', 'http://localhost:5679', 'http://127.0.0.1:5679'],
  credentials: true,
}))
app.use('*', requestLogger)
app.use('*', errorHandler)

// API auth / loopback guard (always skip /api/v1/health & CORS preflight)
app.use('/api/v1/*', async (c, next) => {
  if (c.req.method === 'OPTIONS' || c.req.path === '/api/v1/health') {
    return next()
  }
  const expectedToken = (process.env.HUOBAO_API_TOKEN || '').trim()
  if (expectedToken) {
    const authHeader = (c.req.header('authorization') || '').trim()
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : ''
    const headerToken = (c.req.header('x-huobao-token') || '').trim()
    if (!verifyApiToken(bearer, expectedToken) && !verifyApiToken(headerToken, expectedToken)) {
      return c.json({ code: 401, message: '未授权访问' }, 401)
    }
    return next()
  }

  const hostOk = isLoopbackHostHeader(c.req.header('host'))
  const origin = c.req.header('origin')
  const originOk = !origin || isLoopbackOrigin(origin)
  const allowHostOnly = process.env.HUOBAO_ALLOW_LOCALHOST_HOST_ONLY === 'true'
  const remoteAddr = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming?.socket?.remoteAddress
  const peerOk = allowHostOnly || !remoteAddr || isLoopbackAddress(remoteAddr)
  if (!hostOk || !originOk || !peerOk) {
    return c.json({ code: 403, message: '仅允许本机回环访问，远程访问请配置 HUOBAO_API_TOKEN' }, 403)
  }
  return next()
})

// Health check（version 供部署巡检/更新检查核对当前运行版本）
app.get('/api/v1/health', (c) => c.json({
  status: 'ok',
  version: process.env.HUOBAO_VERSION || undefined,
  timestamp: new Date().toISOString(),
}))

// API routes
const api = new Hono()
api.route('/dramas', dramas)
api.route('/episodes', episodes)
api.route('/storyboards', storyboards)
api.route('/scenes', scenes)
api.route('/characters', characters)
api.route('/tasks', tasks)
api.route('/upload', upload)
api.route('/ai-configs', aiConfigs)
api.route('/ai-providers', aiProviders)
api.route('/style-presets', stylePresets)
api.route('/prompts', prompts)
api.route('/agent', agent)
api.route('/merge', merge)
api.route('/skills', skills)
api.route('/props', props)
api.route('/storage', storage)
api.route('/settings', settings)
api.route('/server-update', serverUpdate)

app.route('/api/v1', api)

// Serve static files (storage)
// 生成的图片/视频按 uuid 命名、内容不变，标记为 immutable 让浏览器长缓存
app.use('/static/*', async (c, next) => {
  await next()
  if (c.res.ok) {
    c.header('Cache-Control', 'public, max-age=31536000, immutable')
    c.header('X-Content-Type-Options', 'nosniff')
    c.header('Content-Security-Policy', "sandbox; default-src 'none'")
    if (/\.(?:html?|xhtml|svgz?|xml|m?js|swf)$/i.test(c.req.path)) {
      const safeName = path.basename(c.req.path).replace(/["\\]/g, '_') || 'download'
      c.header('Content-Disposition', `attachment; filename="${safeName}"`)
    }
  }
})
app.use('/static/*', serveStatic({ root: DATA_ROOT }))

// Serve frontend (production build) — 桌面版由主进程注入 FRONTEND_DIST（resources/frontend）
const distPath = process.env.FRONTEND_DIST || path.join(projectRoot, 'frontend', 'dist')
app.use('*', serveStatic({ root: distPath }))
app.get('*', serveStatic({ root: distPath, path: 'index.html' }))

const port = Number(process.env.PORT || 5679)
const hostname = process.env.HOST || '127.0.0.1'
const hasApiToken = Boolean((process.env.HUOBAO_API_TOKEN || '').trim())
if (
  !isLoopbackHostname(hostname) &&
  !hasApiToken &&
  process.env.HUOBAO_ALLOW_LOCALHOST_HOST_ONLY !== 'true' &&
  process.env.HUOBAO_ALLOW_INSECURE_NO_AUTH !== 'true'
) {
  console.error('[security] Refusing to bind non-loopback HOST without HUOBAO_API_TOKEN')
  process.exit(1)
}
console.log(`🚀 Huobao Drama TS server on http://${hostname}:${port}`)

await resumeInterruptedTasks()
startR2Sync()

const server = serve({ fetch: app.fetch, port, hostname })

let shuttingDown = false
async function gracefulShutdown(signal: string) {
  if (shuttingDown) return
  shuttingDown = true
  console.log(`[server] Received ${signal}, shutting down gracefully...`)
  await new Promise<void>((resolve) => {
    const forceTimer = setTimeout(() => {
      ;(server as { closeAllConnections?: () => void }).closeAllConnections?.()
      resolve()
    }, 3000)
    forceTimer.unref?.()
    server.close(() => {
      clearTimeout(forceTimer)
      resolve()
    })
    ;(server as { closeIdleConnections?: () => void }).closeIdleConnections?.()
  })
  try {
    await stopAndFlushR2Sync()
  } catch (err) {
    console.error('[server] R2 flush during shutdown failed:', err)
  }
  try {
    sqlite.close()
  } catch {}
  process.exit(0)
}

process.on('SIGTERM', () => { void gracefulShutdown('SIGTERM') })
process.on('SIGINT', () => { void gracefulShutdown('SIGINT') })
