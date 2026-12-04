import fs from 'node:fs'
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { success, badRequest } from '../utils/response.js'
import { saveUploadedFile, generateImageThumb, getAbsolutePath } from '../utils/storage.js'
import { AUDIO_MAX_BYTES, AudioUploadError, saveAudioUpload } from '../utils/audio-upload.js'
import { validateImageUpload } from '../utils/security.js'
import {
  moderateImageWithSeeApi,
  moderateVideoWithSeeApi,
  moderationHttpError,
} from '../services/seeapi-moderation.js'

function removeSavedFile(relPath: string) {
  try {
    fs.unlinkSync(getAbsolutePath(relPath))
  } catch {
    /* ignore cleanup error */
  }
}

const IMAGE_MAX_BYTES = 20 * 1024 * 1024

const app = new Hono()

// POST /upload/image
app.post(
  '/image',
  bodyLimit({
    maxSize: IMAGE_MAX_BYTES + 64 * 1024,
    onError: (c) => badRequest(c, '图片大小不能超过 20MB'),
  }),
  async (c) => {
    const body = await c.req.parseBody()
    const file = body['file']

    if (!file || !(file instanceof File)) {
      return badRequest(c, '文件必填')
    }

    const buffer = await file.arrayBuffer()
    const validation = validateImageUpload(file.name, file.type, new Uint8Array(buffer))
    if (!validation.ok) {
      return badRequest(c, validation.message)
    }

    const bytes = new Uint8Array(buffer)
    const contentType = validation.ext === '.png' ? 'image/png' : validation.ext === '.jpg' ? 'image/jpeg' : undefined
    let path: string
    if (contentType && buffer.byteLength <= 12 * 1024 * 1024) {
      try {
        await moderateImageWithSeeApi(process.env, { bytes, contentType })
      } catch (error) {
        const httpErr = moderationHttpError(error, 'image')
        return c.json({ code: httpErr.status, message: httpErr.message, errorCode: httpErr.code }, httpErr.status)
      }
      path = await saveUploadedFile(buffer, 'uploads', `upload${validation.ext}`)
    } else {
      const publicBase = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '')
      if (!publicBase.startsWith('https://')) {
        return c.json({ code: 503, message: '图片安全审核服务需要公网 HTTPS 地址或 PNG/JPEG 文件。', errorCode: 'CONTENT_SAFETY_UNAVAILABLE' }, 503)
      }
      path = await saveUploadedFile(buffer, 'uploads', `upload${validation.ext}`)
      try {
        await moderateImageWithSeeApi(process.env, {
          imageUrl: `${publicBase}/${path}`,
          contentType: file.type || undefined,
        })
      } catch (error) {
        removeSavedFile(path)
        const httpErr = moderationHttpError(error, 'image')
        return c.json({ code: httpErr.status, message: httpErr.message, errorCode: httpErr.code }, httpErr.status)
      }
    }
    // 同步生成列表页缩略图，上传图与生图走同一套展示链路（失败不影响上传结果）
    await generateImageThumb(path)
    return success(c, { url: `/${path}`, path })
  },
)

const VIDEO_EXT = new Set(['.mp4', '.mov', '.webm', '.m4v'])
const VIDEO_MIME = new Set(['video/mp4', 'video/quicktime', 'video/webm', 'video/x-m4v'])
const VIDEO_MAX = 50 * 1024 * 1024 // 50MB

function extOf(name: string): string {
  const i = name.lastIndexOf('.')
  return i >= 0 ? name.slice(i).toLowerCase() : ''
}

async function saveMediaUpload(
  c: any,
  kind: 'video' | 'audio',
  allowedExt: Set<string>,
  allowedMime: Set<string>,
  maxBytes: number,
) {
  const body = await c.req.parseBody()
  const file = body['file']
  if (!file || !(file instanceof File)) {
    return badRequest(c, '文件必填')
  }
  const label = kind === 'video' ? '视频' : '音频'
  const ext = extOf(file.name)
  // MIME 可伪造，扩展名兜底；空 / octet-stream 视为未知类型，仅按扩展名校验
  const mimeKnown = file.type && file.type !== 'application/octet-stream'
  if (!allowedExt.has(ext) || (mimeKnown && !allowedMime.has(file.type))) {
    return badRequest(c, `仅支持 ${Array.from(allowedExt).join('/')} 格式的${label}文件`)
  }
  const buffer = await file.arrayBuffer()
  if (buffer.byteLength > maxBytes) {
    return badRequest(c, `${label}文件大小不能超过 ${Math.round(maxBytes / 1024 / 1024)}MB`)
  }
  if (kind === 'video') {
    const publicBase = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '')
    if (!publicBase.startsWith('https://')) {
      return c.json({ code: 503, message: '视频安全审核需要配置公网 HTTPS PUBLIC_BASE_URL。', errorCode: 'CONTENT_SAFETY_UNAVAILABLE' }, 503)
    }
    const path = await saveUploadedFile(buffer, 'uploads', file.name)
    try {
      await moderateVideoWithSeeApi(process.env, `${publicBase}/${path}`, { maxWaitMs: 60_000 })
    } catch (error) {
      removeSavedFile(path)
      const httpErr = moderationHttpError(error, 'video')
      return c.json({ code: httpErr.status, message: httpErr.message, errorCode: httpErr.code }, httpErr.status)
    }
    return success(c, { url: `/${path}`, path })
  }
  const path = await saveUploadedFile(buffer, 'uploads', file.name)
  return success(c, { url: `/${path}`, path })
}

// POST /upload/video — 参考视频上传（Seedance 多模态参考用）
app.post('/video', async (c) => saveMediaUpload(c, 'video', VIDEO_EXT, VIDEO_MIME, VIDEO_MAX))

// POST /upload/audio — 参考音频上传（Seedance 多模态参考用）
app.post('/audio', bodyLimit({ maxSize: AUDIO_MAX_BYTES + 64 * 1024,
  onError: c => badRequest(c, '音频文件大小不能超过 20MB'),
}), async (c) => {
  try {
    const body = await c.req.parseBody()
    return success(c, await saveAudioUpload(body.file))
  } catch (error) {
    if (error instanceof AudioUploadError) return badRequest(c, error.message)
    throw error
  }
})

export default app
