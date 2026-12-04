import { Container, getContainer } from '@cloudflare/containers'

export interface Env {
  HUOBAO_CONTAINER: DurableObjectNamespace<HuobaoContainer>
  HUOBAO_R2: R2Bucket
  PUBLIC_BASE_URL?: string
  R2_BRIDGE_URL?: string
  AUTH_PASSWORD?: string
  SESSION_SECRET?: string
  INTERNAL_SYNC_TOKEN?: string
  HUOBAO_API_TOKEN?: string
  SEEAPI_API_KEY?: string
  SEEAPI_API_BASE_URL?: string
}

export class HuobaoContainer extends Container<Env> {
  defaultPort = 5679
  sleepAfter = '30m'
  enableInternet = true
  envVars = {
    NODE_ENV: 'production',
    HOST: '0.0.0.0',
    PORT: '5679',
    PUBLIC_BASE_URL: this.env.PUBLIC_BASE_URL || 'https://video.sinan.win',
    R2_BRIDGE_URL: this.env.R2_BRIDGE_URL || 'https://video.sinan.win',
    INTERNAL_SYNC_TOKEN: this.env.INTERNAL_SYNC_TOKEN || '',
    HUOBAO_API_TOKEN: this.env.HUOBAO_API_TOKEN || this.env.INTERNAL_SYNC_TOKEN || '',
    SEEAPI_API_KEY: this.env.SEEAPI_API_KEY || '',
    SEEAPI_API_BASE_URL: this.env.SEEAPI_API_BASE_URL || '',
  }

  override onStart(): void {
    console.log('[HuobaoContainer] Container started')
  }

  override onStop(params: { exitCode: number; reason: 'exit' | 'runtime_signal' }): void {
    console.log(`[HuobaoContainer] Container stopped (exitCode=${params.exitCode}, reason=${params.reason})`)
  }

  override onError(error: unknown): unknown {
    console.error('[HuobaoContainer] Container error:', error)
    throw error
  }
}

const SESSION_COOKIE_NAME = 'hb_session'
const SESSION_TTL_SEC = 7 * 24 * 60 * 60
const ALLOWED_KEY_PREFIXES = ['db/', 'workspace/', 'static/'] as const
const encoder = new TextEncoder()

function noStoreHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra)
  headers.set('Cache-Control', 'no-store')
  return headers
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: HeadersInit): Response {
  const headers = noStoreHeaders(extraHeaders)
  headers.set('Content-Type', 'application/json; charset=utf-8')
  return new Response(JSON.stringify(data), { status, headers })
}

async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ])
  const ba = new Uint8Array(da)
  const bb = new Uint8Array(db)
  let diff = a.length ^ b.length
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i]
  }
  return diff === 0
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

async function signSessionPayload(payload: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(payload))
  return toBase64Url(new Uint8Array(sig))
}

async function createSessionToken(secret: string, nowSec = Math.floor(Date.now() / 1000)): Promise<string> {
  const expires = nowSec + SESSION_TTL_SEC
  const payload = `v1.${expires}`
  const sig = await signSessionPayload(payload, secret)
  return `${payload}.${sig}`
}

async function verifySessionToken(token: string, secret: string, nowSec = Math.floor(Date.now() / 1000)): Promise<boolean> {
  const parts = token.split('.')
  if (parts.length !== 3 || parts[0] !== 'v1') return false
  const expires = Number(parts[1])
  if (!Number.isSafeInteger(expires) || expires <= nowSec) return false
  const payload = `v1.${parts[1]}`
  const expectedSig = await signSessionPayload(payload, secret)
  return timingSafeEqualStr(parts[2], expectedSig)
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {}
  if (!cookieHeader) return out
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const name = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (name) {
      try {
        out[name] = decodeURIComponent(val)
      } catch {
        out[name] = val
      }
    }
  }
  return out
}

function decodeBasicAuthPassword(encoded: string): string | null {
  try {
    const bin = atob(encoded)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    const decoded = new TextDecoder('utf-8').decode(bytes)
    const idx = decoded.indexOf(':')
    if (idx < 0) return null
    return decoded.slice(idx + 1)
  } catch {
    return null
  }
}

async function isAuthenticated(request: Request, env: Env): Promise<boolean> {
  const password = env.AUTH_PASSWORD
  const secret = env.SESSION_SECRET
  if (!password || !secret) return false

  const cookies = parseCookies(request.headers.get('Cookie'))
  const sessionToken = cookies[SESSION_COOKIE_NAME]
  if (sessionToken && await verifySessionToken(sessionToken, secret)) {
    return true
  }

  const auth = request.headers.get('Authorization')
  if (!auth) return false
  if (/^Bearer\s+/i.test(auth)) {
    const token = auth.replace(/^Bearer\s+/i, '').trim()
    return token.length > 0 && await timingSafeEqualStr(token, password)
  }
  if (/^Basic\s+/i.test(auth)) {
    const encoded = auth.replace(/^Basic\s+/i, '').trim()
    const basicPass = decodeBasicAuthPassword(encoded)
    return basicPass !== null && await timingSafeEqualStr(basicPass, password)
  }
  return false
}

function sanitizeNextPath(raw: string | null | undefined): string {
  if (!raw) return '/'
  const trimmed = raw.trim()
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\') || /[\r\n\0]/.test(trimmed)) {
    return '/'
  }
  return trimmed
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function renderLoginHtml(nextPath: string, errorMsg?: string): string {
  const safeNext = escapeHtml(nextPath)
  const errHtml = errorMsg ? `<p class="err">${escapeHtml(errorMsg)}</p>` : ''
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>火宝短剧 · 访问验证</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: radial-gradient(circle at top, #182235 0%, #0b0f17 65%);
      color: #e6edf7; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      padding: 20px;
    }
    .card {
      width: 100%; max-width: 380px; background: rgba(18, 24, 38, 0.92);
      border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 16px;
      padding: 28px; box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }
    h1 { margin: 0 0 6px; font-size: 20px; font-weight: 600; }
    p.sub { margin: 0 0 20px; font-size: 13px; color: #94a3b8; }
    p.err {
      margin: 0 0 14px; padding: 10px 12px; border-radius: 10px;
      background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5; font-size: 13px;
    }
    label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 8px; }
    input[type="password"] {
      width: 100%; padding: 11px 13px; border-radius: 10px;
      border: 1px solid rgba(148, 163, 184, 0.28); background: #0b1120;
      color: #f8fafc; font-size: 14px; outline: none; margin-bottom: 16px;
    }
    input[type="password"]:focus { border-color: #38bdf8; }
    button {
      width: 100%; padding: 11px 16px; border: 0; border-radius: 10px;
      background: linear-gradient(135deg, #0ea5e9, #2563eb);
      color: #fff; font-size: 14px; font-weight: 600; cursor: pointer;
    }
    button:hover { filter: brightness(1.08); }
  </style>
</head>
<body>
  <main class="card">
    <h1>火宝短剧工作台</h1>
    <p class="sub">当前站点已开启全站访问保护，请输入访问密码继续。</p>
    ${errHtml}
    <form method="POST" action="/__auth/login">
      <input type="hidden" name="next" value="${safeNext}" />
      <label for="password">访问密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus placeholder="请输入访问密码" />
      <button type="submit">验证并进入</button>
    </form>
  </main>
</body>
</html>`
}

function renderLogoutHtml(): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>退出登录 · 火宝短剧</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #0b0f17; color: #e6edf7; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .card {
      width: 100%; max-width: 340px; background: #121826;
      border: 1px solid rgba(148, 163, 184, 0.2); border-radius: 14px; padding: 24px; text-align: center;
    }
    button {
      margin-top: 14px; width: 100%; padding: 10px 14px; border: 0; border-radius: 10px;
      background: #dc2626; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer;
    }
    a { display: inline-block; margin-top: 12px; color: #94a3b8; font-size: 13px; text-decoration: none; }
  </style>
</head>
<body>
  <main class="card">
    <h2>确认退出登录？</h2>
    <form method="POST" action="/__auth/logout">
      <button type="submit">确认退出</button>
    </form>
    <a href="/">返回工作台</a>
  </main>
</body>
</html>`
}

function sanitizeR2Key(raw: string, allowDirectoryPrefix = false): string | null {
  let decoded: string
  try {
    decoded = decodeURIComponent(raw)
  } catch {
    return null
  }
  if (!decoded || decoded.startsWith('/') || decoded.includes('\\') || decoded.includes('\0')) {
    return null
  }
  if (!ALLOWED_KEY_PREFIXES.some((prefix) => decoded.startsWith(prefix))) {
    return null
  }
  const segments = decoded.split('/')
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]
    if (seg === '.' || seg === '..') return null
    if (seg === '') {
      // 仅 list prefix 允许以单个斜杠结尾（例如 workspace/）
      if (!(allowDirectoryPrefix && i === segments.length - 1)) return null
    }
  }
  return decoded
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

async function getSizedBody(request: Request): Promise<ReadableStream | ArrayBuffer> {
  const cl = request.headers.get('Content-Length')
  if (cl === '0' || !request.body) return new ArrayBuffer(0)
  if (cl !== null && /^\d+$/.test(cl)) {
    return request.body
  }
  return await request.arrayBuffer()
}

async function handleInternalR2(request: Request, env: Env, url: URL): Promise<Response> {
  const expectedToken = env.INTERNAL_SYNC_TOKEN
  const auth = request.headers.get('Authorization') || ''
  const match = auth.match(/^Bearer\s+(.+)$/i)
  if (!expectedToken || !match || !await timingSafeEqualStr(match[1].trim(), expectedToken)) {
    return new Response('Not Found', { status: 404, headers: noStoreHeaders() })
  }

  const subPath = url.pathname.slice('/_internal/r2'.length)
  if (subPath === '/health' && request.method === 'GET') {
    return jsonResponse({ ok: true })
  }

  if (subPath === '/list' && request.method === 'GET') {
    const rawPrefix = url.searchParams.get('prefix') || ''
    const prefix = rawPrefix ? sanitizeR2Key(rawPrefix, true) : undefined
    if (rawPrefix && !prefix) {
      return jsonResponse({ error: 'Invalid prefix' }, 400)
    }
    const cursor = url.searchParams.get('cursor') || undefined
    const listed = await env.HUOBAO_R2.list({ prefix: prefix ?? undefined, cursor, limit: 1000 })
    return jsonResponse({
      objects: listed.objects.map((o) => ({
        key: o.key,
        size: o.size,
        uploaded: o.uploaded.toISOString(),
      })),
      truncated: listed.truncated,
      cursor: listed.truncated ? listed.cursor : undefined,
    })
  }

  if (subPath.startsWith('/object/')) {
    const key = sanitizeR2Key(subPath.slice('/object/'.length))
    if (!key) return jsonResponse({ error: 'Invalid key' }, 400)

    if (request.method === 'GET') {
      const obj = await env.HUOBAO_R2.get(key)
      if (!obj) return jsonResponse({ error: 'Not Found' }, 404)
      const headers = noStoreHeaders()
      headers.set('Content-Type', obj.httpMetadata?.contentType || guessContentType(key))
      headers.set('Content-Length', String(obj.size))
      if (obj.httpEtag) headers.set('ETag', obj.httpEtag)
      return new Response(obj.body, { status: 200, headers })
    }

    if (request.method === 'HEAD') {
      const obj = await env.HUOBAO_R2.head(key)
      if (!obj) return new Response(null, { status: 404, headers: noStoreHeaders() })
      const headers = noStoreHeaders()
      headers.set('Content-Type', obj.httpMetadata?.contentType || guessContentType(key))
      headers.set('Content-Length', String(obj.size))
      if (obj.httpEtag) headers.set('ETag', obj.httpEtag)
      return new Response(null, { status: 200, headers })
    }

    if (request.method === 'PUT') {
      const contentType = request.headers.get('Content-Type') || guessContentType(key)
      const body = await getSizedBody(request)
      const result = await env.HUOBAO_R2.put(key, body, {
        httpMetadata: { contentType },
      })
      return jsonResponse({ ok: true, key, size: result?.size ?? null, etag: result?.httpEtag ?? null })
    }

    if (request.method === 'DELETE') {
      await env.HUOBAO_R2.delete(key)
      return jsonResponse({ ok: true, key })
    }

    return jsonResponse({ error: 'Method Not Allowed' }, 405)
  }

  if (subPath === '/multipart/create' && request.method === 'POST') {
    const body = await request.json<{ key?: string; contentType?: string }>().catch(() => null)
    const key = body?.key ? sanitizeR2Key(body.key) : null
    if (!key) return jsonResponse({ error: 'Invalid key' }, 400)
    const mpu = await env.HUOBAO_R2.createMultipartUpload(key, {
      httpMetadata: { contentType: body?.contentType || guessContentType(key) },
    })
    return jsonResponse({ uploadId: mpu.uploadId, key: mpu.key })
  }

  if (subPath === '/multipart/part' && request.method === 'PUT') {
    const key = sanitizeR2Key(url.searchParams.get('key') || '')
    const uploadId = url.searchParams.get('uploadId') || ''
    const partNumber = Number(url.searchParams.get('partNumber'))
    if (!key || !uploadId || !Number.isSafeInteger(partNumber) || partNumber < 1 || !request.body) {
      return jsonResponse({ error: 'Invalid multipart upload part parameters' }, 400)
    }
    const mpu = env.HUOBAO_R2.resumeMultipartUpload(key, uploadId)
    const body = await getSizedBody(request)
    const uploadedPart = await mpu.uploadPart(partNumber, body)
    return jsonResponse({ partNumber: uploadedPart.partNumber, etag: uploadedPart.etag })
  }

  if (subPath === '/multipart/complete' && request.method === 'POST') {
    const body = await request.json<{ key?: string; uploadId?: string; parts?: R2UploadedPart[] }>().catch(() => null)
    const key = body?.key ? sanitizeR2Key(body.key) : null
    if (!key || !body?.uploadId || !Array.isArray(body.parts) || body.parts.length === 0) {
      return jsonResponse({ error: 'Invalid multipart complete parameters' }, 400)
    }
    const mpu = env.HUOBAO_R2.resumeMultipartUpload(key, body.uploadId)
    const obj = await mpu.complete(body.parts)
    return jsonResponse({ ok: true, key: obj.key, size: obj.size, etag: obj.httpEtag })
  }

  if (subPath === '/multipart/abort' && request.method === 'POST') {
    const body = await request.json<{ key?: string; uploadId?: string }>().catch(() => null)
    const key = body?.key ? sanitizeR2Key(body.key) : null
    if (!key || !body?.uploadId) {
      return jsonResponse({ error: 'Invalid multipart abort parameters' }, 400)
    }
    const mpu = env.HUOBAO_R2.resumeMultipartUpload(key, body.uploadId)
    await mpu.abort()
    return jsonResponse({ ok: true })
  }

  return jsonResponse({ error: 'Not Found' }, 404)
}

function parseByteRange(rangeHeader: string, totalSize: number): { start: number; end: number } | 'invalid' {
  if (totalSize <= 0) return 'invalid'
  const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim())
  if (!match) return 'invalid'
  const [, rawStart, rawEnd] = match
  if (!rawStart && !rawEnd) return 'invalid'

  if (!rawStart) {
    const suffixLength = Number(rawEnd)
    if (!Number.isSafeInteger(suffixLength) || suffixLength <= 0) return 'invalid'
    const start = Math.max(0, totalSize - suffixLength)
    return { start, end: totalSize - 1 }
  }

  const start = Number(rawStart)
  const end = rawEnd ? Math.min(Number(rawEnd), totalSize - 1) : totalSize - 1
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start > end || start >= totalSize) {
    return 'invalid'
  }
  return { start, end }
}

async function tryServeStaticFromR2(request: Request, env: Env, pathname: string): Promise<Response | null> {
  const key = sanitizeR2Key(pathname.replace(/^\/+/, ''))
  if (!key || !key.startsWith('static/')) return null

  const rangeHeader = request.headers.get('Range')
  const buildHeaders = (contentType: string, contentLength: number, etag?: string) => {
    const headers = new Headers()
    headers.set('Content-Type', contentType)
    headers.set('Content-Length', String(contentLength))
    headers.set('Accept-Ranges', 'bytes')
    headers.set('Cache-Control', 'private, max-age=31536000, immutable')
    headers.set('Vary', 'Cookie, Authorization')
    if (etag) headers.set('ETag', etag)
    return headers
  }

  if (request.method === 'HEAD' && !rangeHeader) {
    const head = await env.HUOBAO_R2.head(key)
    if (!head) return null
    const headers = buildHeaders(head.httpMetadata?.contentType || guessContentType(key), head.size, head.httpEtag)
    return new Response(null, { status: 200, headers })
  }

  if (rangeHeader) {
    const head = await env.HUOBAO_R2.head(key)
    if (!head) return null
    const parsed = parseByteRange(rangeHeader, head.size)
    if (parsed === 'invalid') {
      return new Response(null, {
        status: 416,
        headers: {
          'Content-Range': `bytes */${head.size}`,
          'Cache-Control': 'no-store',
        },
      })
    }
    const length = parsed.end - parsed.start + 1
    if (request.method === 'HEAD') {
      const headers = buildHeaders(head.httpMetadata?.contentType || guessContentType(key), length, head.httpEtag)
      headers.set('Content-Range', `bytes ${parsed.start}-${parsed.end}/${head.size}`)
      return new Response(null, { status: 206, headers })
    }
    const rangedObj = await env.HUOBAO_R2.get(key, {
      range: { offset: parsed.start, length },
    })
    if (!rangedObj) return null
    const headers = buildHeaders(
      rangedObj.httpMetadata?.contentType || guessContentType(key),
      length,
      rangedObj.httpEtag,
    )
    headers.set('Content-Range', `bytes ${parsed.start}-${parsed.end}/${head.size}`)
    return new Response(rangedObj.body, { status: 206, headers })
  }

  const obj = await env.HUOBAO_R2.get(key)
  if (!obj) return null
  const headers = buildHeaders(obj.httpMetadata?.contentType || guessContentType(key), obj.size, obj.httpEtag)
  return new Response(obj.body, { status: 200, headers })
}

async function handleAuthRoutes(request: Request, env: Env, url: URL): Promise<Response | null> {
  if (url.pathname === '/__auth/login') {
    if (request.method === 'GET' || request.method === 'HEAD') {
      const nextPath = sanitizeNextPath(url.searchParams.get('next'))
      if (await isAuthenticated(request, env)) {
        return new Response(null, {
          status: 302,
          headers: noStoreHeaders({ Location: nextPath }),
        })
      }
      const headers = noStoreHeaders({
        'Content-Type': 'text/html; charset=utf-8',
        'X-Frame-Options': 'DENY',
      })
      return new Response(request.method === 'HEAD' ? null : renderLoginHtml(nextPath), { status: 200, headers })
    }

    if (request.method === 'POST') {
      let submittedPassword = ''
      let rawNext = ''
      const ct = (request.headers.get('Content-Type') || '').toLowerCase()
      if (ct.includes('application/json')) {
        const body = await request.json<{ password?: unknown; next?: unknown }>().catch(() => null)
        submittedPassword = typeof body?.password === 'string' ? body.password : ''
        rawNext = typeof body?.next === 'string' ? body.next : ''
      } else {
        const form = await request.formData().catch(() => null)
        submittedPassword = String(form?.get('password') ?? '')
        rawNext = String(form?.get('next') ?? '')
      }
      const nextPath = sanitizeNextPath(rawNext || url.searchParams.get('next'))

      if (!env.AUTH_PASSWORD || !submittedPassword || !await timingSafeEqualStr(submittedPassword, env.AUTH_PASSWORD)) {
        const accept = request.headers.get('Accept') || ''
        if (accept.includes('application/json') && !accept.includes('text/html')) {
          return jsonResponse({ code: 401, message: '访问密码错误' }, 401)
        }
        return new Response(renderLoginHtml(nextPath, '密码错误，请重试。'), {
          status: 401,
          headers: noStoreHeaders({
            'Content-Type': 'text/html; charset=utf-8',
            'X-Frame-Options': 'DENY',
          }),
        })
      }

      const token = await createSessionToken(env.SESSION_SECRET!)
      const headers = noStoreHeaders({ Location: nextPath })
      headers.append(
        'Set-Cookie',
        `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_SEC}`,
      )
      return new Response(null, { status: 303, headers })
    }

    return new Response('Method Not Allowed', { status: 405, headers: noStoreHeaders() })
  }

  if (url.pathname === '/__auth/logout') {
    if (request.method === 'GET' || request.method === 'HEAD') {
      return new Response(request.method === 'HEAD' ? null : renderLogoutHtml(), {
        status: 200,
        headers: noStoreHeaders({
          'Content-Type': 'text/html; charset=utf-8',
          'X-Frame-Options': 'DENY',
        }),
      })
    }
    if (request.method === 'POST') {
      const headers = noStoreHeaders({ Location: '/__auth/login' })
      headers.append(
        'Set-Cookie',
        `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`,
      )
      return new Response(null, { status: 303, headers })
    }
    return new Response('Method Not Allowed', { status: 405, headers: noStoreHeaders() })
  }

  return null
}

function isHtmlNavigation(request: Request, pathname: string): boolean {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false
  if (pathname.startsWith('/api/') || pathname.startsWith('/static/')) return false
  const accept = request.headers.get('Accept') || ''
  return accept.includes('text/html') || accept.includes('application/xhtml+xml')
}

function sanitizeForwardedResponse(resp: Response): Response {
  if (resp.status === 101) return resp
  const cc = resp.headers.get('Cache-Control')
  const headers = new Headers(resp.headers)
  let changed = false
  if (cc && /\bpublic\b/i.test(cc)) {
    headers.set('Cache-Control', cc.replace(/\bpublic\b/gi, 'private'))
    changed = true
  }
  const existingVary = headers.get('Vary') || ''
  const varyParts = existingVary
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  for (const needed of ['Cookie', 'Authorization']) {
    if (!varyParts.some((v) => v.toLowerCase() === needed.toLowerCase())) {
      varyParts.push(needed)
      changed = true
    }
  }
  if (!changed) return resp
  headers.set('Vary', varyParts.join(', '))
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  })
}

export async function handleWorkerRequest(
  request: Request,
  env: Env,
  forwardToContainer: (req: Request) => Promise<Response> = (req) =>
    getContainer(env.HUOBAO_CONTAINER, 'singleton').fetch(req),
): Promise<Response> {
  const url = new URL(request.url)

  // 1. 容器内部 R2 桥接路由（必须在全站鉴权和容器代理之前由 Worker 无状态直接响应）
  if (url.pathname === '/_internal/r2' || url.pathname.startsWith('/_internal/r2/')) {
    return handleInternalR2(request, env, url)
  }

  // 2. Fail-Closed：未配置访问控制密钥时拒绝所有业务流量
  if (!env.AUTH_PASSWORD || !env.SESSION_SECRET) {
    return jsonResponse(
      { code: 503, message: 'Service Unavailable: AUTH_PASSWORD / SESSION_SECRET not configured' },
      503,
    )
  }

  // 3. 登录 / 登出路由
  const authResp = await handleAuthRoutes(request, env, url)
  if (authResp) return authResp

  // 4. 全站严格保护（含 /static/* 与 /api/*）
  if (!await isAuthenticated(request, env)) {
    if (isHtmlNavigation(request, url.pathname)) {
      const next = encodeURIComponent(url.pathname + url.search)
      return new Response(null, {
        status: 302,
        headers: noStoreHeaders({ Location: `/__auth/login?next=${next}` }),
      })
    }
    return jsonResponse({ code: 401, message: 'Unauthorized' }, 401)
  }

  // 5. 已鉴权的静态媒体优先从 R2 直出（支持 Range），未同步到的新建文件回落至容器
  if ((request.method === 'GET' || request.method === 'HEAD') && url.pathname.startsWith('/static/')) {
    const r2Response = await tryServeStaticFromR2(request, env, url.pathname)
    if (r2Response) return r2Response
  }

  // 6. 转发给全局唯一单例容器，并剥离 public 缓存头防止边缘缓存泄露私密内容
  const containerToken = (env.HUOBAO_API_TOKEN || env.INTERNAL_SYNC_TOKEN || '').trim()
  let containerRequest = request
  if (containerToken) {
    const forwardHeaders = new Headers(request.headers)
    forwardHeaders.set('X-Huobao-Token', containerToken)
    forwardHeaders.delete('Authorization')
    containerRequest = new Request(request, { headers: forwardHeaders })
  }
  return sanitizeForwardedResponse(await forwardToContainer(containerRequest))
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleWorkerRequest(request, env)
  },
}
