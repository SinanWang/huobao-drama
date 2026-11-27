import crypto from 'crypto'
import dns from 'dns/promises'
import net from 'net'

const SKILL_ID_SEGMENT = /^[a-z0-9-]+$/
const MAX_SKILL_SEGMENTS = 4
const MAX_SKILL_ID_LEN = 128

const ALLOWED_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif',
])

const IMAGE_MAX_BYTES = 20 * 1024 * 1024

export function validateSkillId(rawId: string): string | null {
  if (!rawId || typeof rawId !== 'string') return null
  let decoded: string
  try {
    decoded = decodeURIComponent(rawId)
  } catch {
    return null
  }
  if (!decoded || decoded.length > MAX_SKILL_ID_LEN) return null
  if (decoded.startsWith('/') || decoded.endsWith('/') || decoded.includes('\\') || decoded.includes('..') || decoded.includes('\0')) {
    return null
  }
  const segments = decoded.split('/')
  if (segments.length === 0 || segments.length > MAX_SKILL_SEGMENTS) return null
  for (const seg of segments) {
    if (!SKILL_ID_SEGMENT.test(seg)) return null
  }
  return segments.join('/')
}

export function maskApiKey(key?: string | null): { has_api_key: boolean; api_key_masked: string } {
  const val = (key || '').trim()
  if (!val) return { has_api_key: false, api_key_masked: '' }
  if (val.length <= 8) return { has_api_key: true, api_key_masked: '****' }
  return { has_api_key: true, api_key_masked: `${val.slice(0, 4)}****${val.slice(-4)}` }
}

export function verifyApiToken(provided: string | undefined, expected: string): boolean {
  if (!provided || !expected) return false
  const a = Buffer.from(provided, 'utf8')
  const b = Buffer.from(expected, 'utf8')
  if (a.length !== b.length) return false
  return crypto.timingSafeEqual(a, b)
}

export function isLoopbackHostname(host: string | undefined): boolean {
  const cleaned = (host || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
  return cleaned === '127.0.0.1' || cleaned === '::1' || cleaned === 'localhost'
}

export function isLoopbackHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false
  const raw = hostHeader.trim().toLowerCase()
  if (!raw || raw.includes('@') || raw.includes('/') || raw.includes('\\')) return false
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']')
    if (end === -1) return false
    const host = raw.slice(1, end)
    const rest = raw.slice(end + 1)
    if (rest && !/^:\d+$/.test(rest)) return false
    return host === '::1'
  }
  const idx = raw.lastIndexOf(':')
  const host = idx > -1 ? raw.slice(0, idx) : raw
  if (idx > -1 && !/^:\d+$/.test(raw.slice(idx))) return false
  return host === '127.0.0.1' || host === 'localhost'
}

export function isLoopbackOrigin(origin: string | undefined): boolean {
  if (!origin) return false
  try {
    const parsed = new URL(origin)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false
    return isLoopbackHostname(parsed.hostname)
  } catch {
    return false
  }
}

export function isLoopbackAddress(addr: string | undefined): boolean {
  if (!addr) return false
  let cleaned = addr.trim().toLowerCase()
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice('::ffff:'.length)
  }
  return cleaned === '127.0.0.1' || cleaned === '::1'
}

function parseIpv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    out.push(n)
  }
  return [out[0], out[1], out[2], out[3]]
}

function parseIpv6Hextets(raw: string): number[] | null {
  const address = raw.toLowerCase().split('%')[0]
  if (!address) return null
  let working = address
  const lastColon = working.lastIndexOf(':')
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4(working.slice(lastColon + 1))
    if (!v4) return null
    working = `${working.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`
  }
  const parts = working.split('::')
  if (parts.length > 2) return null
  const left = parts[0] ? parts[0].split(':') : []
  const right = parts.length === 2 && parts[1] ? parts[1].split(':') : []
  if (parts.length === 1 && left.length !== 8) return null
  const missing = 8 - (left.length + right.length)
  if (parts.length === 2 && missing < 1) return null
  const out: number[] = []
  const parseGroup = (g: string) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : null)
  for (const g of left) {
    const v = parseGroup(g)
    if (v === null) return null
    out.push(v)
  }
  if (parts.length === 2) {
    for (let i = 0; i < missing; i++) out.push(0)
  }
  for (const g of right) {
    const v = parseGroup(g)
    if (v === null) return null
    out.push(v)
  }
  return out.length === 8 ? out : null
}

function isMetadataOrLinkLocalIp(ip: string): boolean {
  const cleaned = ip.toLowerCase().replace(/^\[|\]$/g, '')
  const v4 = parseIpv4(cleaned)
  if (v4) {
    const [a, b] = v4
    return a === 0 || (a === 169 && b === 254)
  }
  const h = parseIpv6Hextets(cleaned)
  if (!h) return true
  const [h0, h1, h2, h3, h4, h5, h6, h7] = h
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && (h5 === 0 || h5 === 0xffff)) {
    return isMetadataOrLinkLocalIp(`${h6 >> 8}.${h6 & 0xff}.${h7 >> 8}.${h7 & 0xff}`)
  }
  if ((h0 & 0xffc0) === 0xfe80) return true
  if (h0 === 0xfd00 && h1 === 0x0ec2 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 0x0254) {
    return true
  }
  return false
}

export function isNonPublicIp(ip: string): boolean {
  const cleaned = ip.toLowerCase().replace(/^\[|\]$/g, '')
  const v4 = parseIpv4(cleaned)
  if (v4) {
    const [a, b, c] = v4
    if (a === 0 || a === 10 || a === 127) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 169 && b === 254) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true
    if (a === 192 && b === 88 && c === 99) return true
    if (a === 192 && b === 168) return true
    if (a === 198 && (b === 18 || b === 19)) return true
    if (a === 198 && b === 51 && c === 100) return true
    if (a === 203 && b === 0 && c === 113) return true
    if (a >= 224) return true
    return false
  }
  const h = parseIpv6Hextets(cleaned)
  if (!h) return true
  const [h0, h1, h2, h3, h4, h5, h6, h7] = h
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
    return isNonPublicIp(`${h6 >> 8}.${h6 & 0xff}.${h7 >> 8}.${h7 & 0xff}`)
  }
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) return true
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) return true
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true
  if (h0 === 0x2001 && h1 === 0) return true
  if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0) return true
  if (h0 === 0x2001 && h1 === 0x0db8) return true
  if (h0 === 0x2002) return true
  if ((h0 & 0xfe00) === 0xfc00) return true
  if ((h0 & 0xffc0) === 0xfe80) return true
  if ((h0 & 0xffc0) === 0xfec0) return true
  if ((h0 & 0xff00) === 0xff00) return true
  return false
}

export async function assertSafeOutboundUrl(rawUrl: string): Promise<URL> {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new Error('无效的 URL')
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('仅支持 http/https 协议')
  }
  if (parsed.username || parsed.password) {
    throw new Error('URL 不允许包含内嵌凭据')
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '')
  if (!hostname) throw new Error('缺少主机名')

  const allowPrivate = process.env.HUOBAO_ALLOW_PRIVATE_AI_ENDPOINTS === 'true'
  if (
    !allowPrivate &&
    (hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal') ||
      hostname.endsWith('.localdomain'))
  ) {
    throw new Error('禁止请求本机或内网域名')
  }

  if (net.isIP(hostname)) {
    const blocked = allowPrivate ? isMetadataOrLinkLocalIp(hostname) : isNonPublicIp(hostname)
    if (blocked) throw new Error('禁止访问内网或云元数据 IP 地址')
    return parsed
  }

  let records: Array<{ address: string }>
  try {
    records = await dns.lookup(hostname, { all: true })
  } catch {
    throw new Error(`无法解析目标主机: ${hostname}`)
  }
  if (!records.length) {
    throw new Error(`目标主机未解析出任何地址: ${hostname}`)
  }
  for (const rec of records) {
    const blocked = allowPrivate ? isMetadataOrLinkLocalIp(rec.address) : isNonPublicIp(rec.address)
    if (blocked) {
      throw new Error('目标主机解析到受限内网或云元数据地址')
    }
  }
  return parsed
}

function detectImageFamily(bytes: Uint8Array): { ext: '.png' | '.jpg' | '.webp' | '.gif'; family: 'png' | 'jpeg' | 'webp' | 'gif' } | null {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { ext: '.png', family: 'png' }
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { ext: '.jpg', family: 'jpeg' }
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return { ext: '.webp', family: 'webp' }
  }
  if (
    bytes.length >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return { ext: '.gif', family: 'gif' }
  }
  return null
}

export function validateImageUpload(
  filename: string,
  mime: string,
  bytes: Uint8Array,
): { ok: true; ext: '.png' | '.jpg' | '.webp' | '.gif' } | { ok: false; message: string } {
  if (!bytes || bytes.byteLength === 0) {
    return { ok: false, message: '图片内容不能为空' }
  }
  if (bytes.byteLength > IMAGE_MAX_BYTES) {
    return { ok: false, message: '图片大小不能超过 20MB' }
  }
  const dot = filename.lastIndexOf('.')
  const ext = dot >= 0 ? filename.slice(dot).toLowerCase() : ''
  const extFamily =
    ext === '.png'
      ? 'png'
      : ext === '.jpg' || ext === '.jpeg'
        ? 'jpeg'
        : ext === '.webp'
          ? 'webp'
          : ext === '.gif'
            ? 'gif'
            : null
  if (!extFamily) {
    return { ok: false, message: '仅支持 .png/.jpg/.jpeg/.webp/.gif 格式图片' }
  }
  const normMime = (mime || '').split(';')[0].trim().toLowerCase()
  if (normMime && normMime !== 'application/octet-stream' && !ALLOWED_IMAGE_MIMES.has(normMime)) {
    return { ok: false, message: '不支持的图片 MIME 类型' }
  }
  const detected = detectImageFamily(bytes)
  if (!detected || detected.family !== extFamily) {
    return { ok: false, message: '文件内容与图片格式不匹配' }
  }
  return { ok: true, ext: detected.ext }
}
