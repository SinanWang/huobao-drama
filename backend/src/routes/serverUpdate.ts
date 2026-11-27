/**
 * 服务器 / Docker 部署的版本检查与更新路由（桌面版更新走 Electron 桥，不经此路由）
 */
import { Hono } from 'hono'
import { getServerUpdateState, checkServerUpdate, triggerWatchtowerUpdate } from '../services/server-update.js'
import { success, badRequest } from '../utils/response.js'
import { isLoopbackOrigin, verifyApiToken } from '../utils/security.js'

const app = new Hono()

// GET /state — 当前版本 + 更新模式 + 上次检查结果
app.get('/state', (c) => success(c, getServerUpdateState()))

// POST /check — 拉取发布清单比较版本
app.post('/check', async (c) => success(c, await checkServerUpdate()))

// POST /apply — 触发 Watchtower 拉新镜像并重建本容器（仅 watchtower 模式可用）
app.post('/apply', async (c) => {
  const origin = c.req.header('origin')
  if (origin && !isLoopbackOrigin(origin)) {
    const expectedToken = (process.env.HUOBAO_API_TOKEN || '').trim()
    const authHeader = (c.req.header('authorization') || '').trim()
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : ''
    const headerToken = (c.req.header('x-huobao-token') || '').trim()
    if (!expectedToken || (!verifyApiToken(bearer, expectedToken) && !verifyApiToken(headerToken, expectedToken))) {
      return c.json({ code: 403, message: '禁止从非本机来源触发更新' }, 403)
    }
  }
  try {
    await triggerWatchtowerUpdate()
    return success(c, { triggered: true })
  } catch (err) {
    return badRequest(c, (err as Error).message)
  }
})

export default app
