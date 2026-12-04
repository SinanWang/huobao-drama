import crypto from 'node:crypto'

export type SeeApiModerationModality = 'text' | 'image' | 'video'
export type SeeApiModerationErrorCode =
  | 'MODERATION_UNCONFIGURED'
  | 'MODERATION_UNAVAILABLE'
  | 'CONTENT_BLOCKED'

export interface SeeApiEnv {
  SEEAPI_API_KEY?: string
  SEEAPI_API_BASE_URL?: string
}

export class SeeApiModerationError extends Error {
  readonly code: SeeApiModerationErrorCode
  readonly modality: SeeApiModerationModality
  readonly categories: string[]
  readonly inferenceId?: string

  constructor(
    code: SeeApiModerationErrorCode,
    modality: SeeApiModerationModality,
    message: string,
    options?: { categories?: string[]; inferenceId?: string },
  ) {
    super(message)
    this.name = 'SeeApiModerationError'
    this.code = code
    this.modality = modality
    this.categories = options?.categories ?? []
    this.inferenceId = options?.inferenceId
  }
}

type InferenceTaskResponse = {
  id?: string
  status?: string
  result?: {
    type?: string
    data?: Record<string, unknown> | null
  } | null
  error?: {
    code?: string
    message?: string
  } | null
}

const DEFAULT_SEEAPI_BASE_URL = 'https://api.seeapi.com'
const TEXT_CHUNK_MAX_CHARS = 19_500
const BASE64_IMAGE_MAX_BYTES = 12 * 1024 * 1024
const TERMINAL_FAILURE_STATUSES = new Set(['failed', 'canceled', 'refunded', 'expired'])
const RECOVERABLE_V2_HTTP_STATUSES = new Set([400, 413, 415, 422])

function resolveBaseUrl(env: SeeApiEnv) {
  return (env.SEEAPI_API_BASE_URL?.trim() || DEFAULT_SEEAPI_BASE_URL).replace(/\/+$/, '')
}

function requireApiKey(env: SeeApiEnv, modality: SeeApiModerationModality) {
  const key = env.SEEAPI_API_KEY?.trim()
  if (!key) {
    throw new SeeApiModerationError(
      'MODERATION_UNCONFIGURED',
      modality,
      'Content safety screening is not configured.',
    )
  }
  return key
}

export function isSeeApiModerationConfigured(env: SeeApiEnv = process.env) {
  return Boolean(env.SEEAPI_API_KEY?.trim())
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function buildIdempotencyKey(prefix: string, seed?: string) {
  const raw = seed ? `${prefix}:${seed}` : `${prefix}:${crypto.randomUUID()}`
  return raw.slice(0, 255)
}

function bytesToDataUrl(bytes: Uint8Array | ArrayBuffer, contentType: string) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  return `data:${contentType};base64,${Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString('base64')}`
}

function parseRetryAfterMs(response: Response, fallbackMs: number) {
  const raw = response.headers.get('retry-after')
  if (!raw) return fallbackMs
  const seconds = Number(raw)
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.min(3_000, Math.max(300, Math.round(seconds * 1000)))
  }
  return fallbackMs
}

async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  modality: SeeApiModerationModality,
) {
  let response: Response
  try {
    response = await fetch(url, {
      ...init,
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (error) {
    throw new SeeApiModerationError(
      'MODERATION_UNAVAILABLE',
      modality,
      error instanceof Error ? error.message : 'SeeAPI moderation request failed.',
    )
  }
  const text = await response.text().catch(() => '')
  let body: InferenceTaskResponse | null = null
  if (text) {
    try {
      body = JSON.parse(text) as InferenceTaskResponse
    } catch {
      body = null
    }
  }
  return { response, body }
}

async function createInferenceTask(
  env: SeeApiEnv,
  modality: SeeApiModerationModality,
  payload: Record<string, unknown>,
  idempotencyKey: string,
  timeoutMs = 15_000,
) {
  const apiKey = requireApiKey(env, modality)
  const url = `${resolveBaseUrl(env)}/v1/inferences`
  return fetchJsonWithTimeout(
    url,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Idempotency-Key': idempotencyKey.slice(0, 255),
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'SeeAPI-Moderation-Client/1.0',
      },
      body: JSON.stringify(payload),
    },
    timeoutMs,
    modality,
  )
}

async function getInferenceTask(
  env: SeeApiEnv,
  modality: SeeApiModerationModality,
  inferenceId: string,
  timeoutMs = 10_000,
) {
  const apiKey = requireApiKey(env, modality)
  const url = `${resolveBaseUrl(env)}/v1/inferences/${encodeURIComponent(inferenceId)}`
  return fetchJsonWithTimeout(
    url,
    {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json',
        'User-Agent': 'SeeAPI-Moderation-Client/1.0',
      },
    },
    timeoutMs,
    modality,
  )
}

async function pollInferenceUntilSettled(
  env: SeeApiEnv,
  modality: SeeApiModerationModality,
  initial: InferenceTaskResponse,
  options: { maxWaitMs: number; pollIntervalMs: number; initialRetryAfterMs?: number },
): Promise<{ settled: boolean; task: InferenceTaskResponse }> {
  let current = initial
  const deadline = Date.now() + options.maxWaitMs
  let waitMs = options.initialRetryAfterMs ?? options.pollIntervalMs

  while (current.status === 'queued' || current.status === 'processing') {
    const remaining = deadline - Date.now()
    if (remaining <= 0) {
      return { settled: false, task: current }
    }
    await sleep(Math.min(waitMs, remaining))
    if (!current.id) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        modality,
        'SeeAPI inference task ID is missing.',
      )
    }
    const { response, body } = await getInferenceTask(
      env,
      modality,
      current.id,
      Math.min(10_000, Math.max(2_000, deadline - Date.now() + 1_000)),
    )
    if (!response.ok || !body) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        modality,
        `SeeAPI inference lookup failed with HTTP ${response.status}.`,
        { inferenceId: current.id },
      )
    }
    current = body
    waitMs = parseRetryAfterMs(response, options.pollIntervalMs)
  }
  return { settled: true, task: current }
}

function splitTextChunks(text: string) {
  if (text.length <= TEXT_CHUNK_MAX_CHARS) return [text]
  const chunks: string[] = []
  for (let i = 0; i < text.length; i += TEXT_CHUNK_MAX_CHARS) {
    chunks.push(text.slice(i, i + TEXT_CHUNK_MAX_CHARS))
  }
  return chunks
}

function extractFlaggedTextCategories(data: Record<string, unknown>) {
  const categories = data.categories
  if (!categories || typeof categories !== 'object' || Array.isArray(categories)) return []
  const flagged: string[] = []
  for (const [key, value] of Object.entries(categories as Record<string, unknown>)) {
    if (value && typeof value === 'object' && (value as { flagged?: unknown }).flagged === true) {
      flagged.push(key)
    }
  }
  return flagged
}

function extractImageCategories(data: Record<string, unknown>) {
  const categories = data.categories
  if (!categories || typeof categories !== 'object' || Array.isArray(categories)) return []
  const obj = categories as { nsfw?: unknown; special_care?: unknown }
  const nsfw = Array.isArray(obj.nsfw) ? obj.nsfw.filter((x): x is string => typeof x === 'string') : []
  const special = Array.isArray(obj.special_care)
    ? obj.special_care.filter((x): x is string => typeof x === 'string')
    : []
  return Array.from(new Set([...nsfw, ...special]))
}

export async function moderateTextWithSeeApi(
  env: SeeApiEnv,
  text: string,
  options?: { threshold?: number; idempotencyKey?: string; maxWaitMs?: number },
): Promise<{ allowed: true }> {
  const normalized = text.trim()
  if (!normalized) return { allowed: true }
  requireApiKey(env, 'text')

  const chunks = splitTextChunks(normalized)
  const threshold = options?.threshold ?? 0.3

  for (let i = 0; i < chunks.length; i += 1) {
    const idempotencyKey = buildIdempotencyKey(
      'txt',
      options?.idempotencyKey ? `${options.idempotencyKey}:${i}` : undefined,
    )
    const { response, body } = await createInferenceTask(
      env,
      'text',
      {
        model: 'text-nsfw-filter',
        endpoint: 'text-moderation',
        provider: 'seeapi',
        input: {
          text: chunks[i],
          threshold,
        },
      },
      idempotencyKey,
      15_000,
    )
    if (!response.ok || !body) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'text',
        body?.error?.message || `Text moderation failed with HTTP ${response.status}.`,
      )
    }
    let settledTask = body
    if (body.status === 'queued' || body.status === 'processing') {
      const polled = await pollInferenceUntilSettled(env, 'text', body, {
        maxWaitMs: options?.maxWaitMs ?? 15_000,
        pollIntervalMs: 800,
        initialRetryAfterMs: parseRetryAfterMs(response, 800),
      })
      if (!polled.settled) {
        throw new SeeApiModerationError(
          'MODERATION_UNAVAILABLE',
          'text',
          'Text moderation timed out before completion.',
          { inferenceId: polled.task.id },
        )
      }
      settledTask = polled.task
    }

    if (settledTask.status !== 'succeeded' || !settledTask.result?.data) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'text',
        settledTask.error?.message || `Text moderation ended in status ${settledTask.status || 'unknown'}.`,
        { inferenceId: settledTask.id },
      )
    }

    const data = settledTask.result.data
    if (data.flagged === true) {
      throw new SeeApiModerationError(
        'CONTENT_BLOCKED',
        'text',
        'This text does not meet our content safety guidelines.',
        { categories: extractFlaggedTextCategories(data), inferenceId: settledTask.id },
      )
    }
    if (data.flagged !== false) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'text',
        'Text moderation returned an invalid verdict.',
        { inferenceId: settledTask.id },
      )
    }
  }
  return { allowed: true }
}

export async function moderateImageWithSeeApi(
  env: SeeApiEnv,
  source: {
    imageUrl?: string
    bytes?: Uint8Array | ArrayBuffer
    contentType?: string
    idempotencyKey?: string
  },
  options?: { threshold?: number; maxWaitMs?: number },
): Promise<{ allowed: true; modelUsed: 'nsfw-filter-2' | 'nsfw-filter'; inferenceId?: string }> {
  requireApiKey(env, 'image')
  const normalizedType = source.contentType?.split(';')[0].trim().toLowerCase()
  const isV2StaticType = normalizedType === 'image/png' || normalizedType === 'image/jpeg'
  const byteSize = source.bytes ? source.bytes.byteLength : 0
  const canUseDataUrlForV2 = Boolean(
    source.bytes && isV2StaticType && byteSize > 0 && byteSize <= BASE64_IMAGE_MAX_BYTES,
  )
  const urlLooksWebp = Boolean(source.imageUrl && /\.webp(?:$|\?)/i.test(source.imageUrl))
  const shouldTryV2 =
    canUseDataUrlForV2 || (Boolean(source.imageUrl) && normalizedType !== 'image/webp' && !urlLooksWebp)

  const runImageModel = async (
    model: 'nsfw-filter-2' | 'nsfw-filter',
    imageInputUrl: string,
  ): Promise<{ recoverableV2Failure?: string; inferenceId?: string }> => {
    const idempotencyKey = buildIdempotencyKey(
      model === 'nsfw-filter-2' ? 'img2' : 'img1',
      source.idempotencyKey,
    )
    const input =
      model === 'nsfw-filter-2'
        ? {
            image_url: imageInputUrl,
            threshold: options?.threshold ?? 0.5,
            strict_special_care: true,
          }
        : {
            image_url: imageInputUrl,
            threshold_offset: 0.02,
            strict_special_care: true,
          }
    const { response, body } = await createInferenceTask(
      env,
      'image',
      {
        model,
        endpoint: 'image-moderation',
        provider: 'seeapi',
        input,
      },
      idempotencyKey,
      15_000,
    )

    if (!response.ok || !body) {
      if (model === 'nsfw-filter-2' && RECOVERABLE_V2_HTTP_STATUSES.has(response.status)) {
        return { recoverableV2Failure: body?.error?.message || `V2 rejected HTTP ${response.status}` }
      }
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'image',
        body?.error?.message || `Image moderation failed with HTTP ${response.status}.`,
      )
    }

    let settledTask = body
    if (body.status === 'queued' || body.status === 'processing') {
      const polled = await pollInferenceUntilSettled(env, 'image', body, {
        maxWaitMs: options?.maxWaitMs ?? 20_000,
        pollIntervalMs: 1_200,
        initialRetryAfterMs: parseRetryAfterMs(response, 1_200),
      })
      if (!polled.settled) {
        throw new SeeApiModerationError(
          'MODERATION_UNAVAILABLE',
          'image',
          'Image moderation timed out before completion.',
          { inferenceId: polled.task.id },
        )
      }
      settledTask = polled.task
    }

    if (TERMINAL_FAILURE_STATUSES.has(settledTask.status || '')) {
      if (model === 'nsfw-filter-2' && settledTask.status === 'failed') {
        return { recoverableV2Failure: settledTask.error?.message || 'V2 preprocessing failed.' }
      }
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'image',
        settledTask.error?.message || `Image moderation ended in status ${settledTask.status}.`,
        { inferenceId: settledTask.id },
      )
    }

    if (settledTask.status !== 'succeeded' || !settledTask.result?.data) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'image',
        settledTask.error?.message || 'Image moderation returned no verdict.',
        { inferenceId: settledTask.id },
      )
    }

    const data = settledTask.result.data
    if (data.flagged === true) {
      throw new SeeApiModerationError(
        'CONTENT_BLOCKED',
        'image',
        'This image does not meet our content safety guidelines.',
        { categories: extractImageCategories(data), inferenceId: settledTask.id },
      )
    }
    if (data.flagged !== false) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'image',
        'Image moderation returned an invalid verdict.',
        { inferenceId: settledTask.id },
      )
    }
    return { inferenceId: settledTask.id }
  }

  if (shouldTryV2) {
    const v2Input = canUseDataUrlForV2
      ? bytesToDataUrl(source.bytes!, normalizedType!)
      : source.imageUrl!
    const v2Result = await runImageModel('nsfw-filter-2', v2Input)
    if (!v2Result.recoverableV2Failure) {
      return { allowed: true, modelUsed: 'nsfw-filter-2', inferenceId: v2Result.inferenceId }
    }
    if (!source.imageUrl) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'image',
        v2Result.recoverableV2Failure,
      )
    }
  }

  if (!source.imageUrl) {
    throw new SeeApiModerationError(
      'MODERATION_UNAVAILABLE',
      'image',
      'Image moderation requires a valid PNG/JPEG image or accessible HTTPS URL.',
    )
  }

  const v1Result = await runImageModel('nsfw-filter', source.imageUrl)
  return { allowed: true, modelUsed: 'nsfw-filter', inferenceId: v1Result.inferenceId }
}

export async function moderateVideoWithSeeApi(
  env: SeeApiEnv,
  videoUrl: string,
  options?: {
    existingTaskId?: string
    idempotencyKey?: string
    maxWaitMs?: number
    numFrames?: number
  },
): Promise<{ status: 'allowed'; inferenceId?: string }> {
  requireApiKey(env, 'video')

  let task: InferenceTaskResponse
  let initialRetryAfterMs = 1_500

  if (options?.existingTaskId) {
    const { response, body } = await getInferenceTask(env, 'video', options.existingTaskId, 10_000)
    if (!response.ok || !body) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'video',
        body?.error?.message || `Video moderation lookup failed with HTTP ${response.status}.`,
        { inferenceId: options.existingTaskId },
      )
    }
    task = body
    initialRetryAfterMs = parseRetryAfterMs(response, 1_500)
  } else {
    const idempotencyKey = buildIdempotencyKey('vid', options?.idempotencyKey)
    const { response, body } = await createInferenceTask(
      env,
      'video',
      {
        model: 'video-nsfw-filter',
        endpoint: 'video-moderation',
        provider: 'seeapi',
        input: {
          video_url: videoUrl,
          num_frames: options?.numFrames ?? 8,
          threshold_offset: 0.02,
          strict_special_care: true,
          return_frames: 'none',
        },
      },
      idempotencyKey,
      15_000,
    )
    if (!response.ok || !body) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'video',
        body?.error?.message || `Video moderation failed with HTTP ${response.status}.`,
      )
    }
    task = body
    initialRetryAfterMs = parseRetryAfterMs(response, 1_500)
  }

  if (task.status === 'queued' || task.status === 'processing') {
    const polled = await pollInferenceUntilSettled(env, 'video', task, {
      maxWaitMs: options?.maxWaitMs ?? 60_000,
      pollIntervalMs: 1_500,
      initialRetryAfterMs,
    })
    if (!polled.settled) {
      throw new SeeApiModerationError(
        'MODERATION_UNAVAILABLE',
        'video',
        'Video moderation timed out before completion.',
        { inferenceId: polled.task.id },
      )
    }
    task = polled.task
  }

  if (task.status !== 'succeeded' || !task.result?.data) {
    throw new SeeApiModerationError(
      'MODERATION_UNAVAILABLE',
      'video',
      task.error?.message || `Video moderation ended in status ${task.status || 'unknown'}.`,
      { inferenceId: task.id },
    )
  }

  const data = task.result.data as {
    flagged?: unknown
    reason?: unknown
    message?: unknown
    output?: { sampling_complete?: unknown; nsfw_detected?: unknown } | null
  }
  if (data.flagged === true || data.reason === 'content_policy_blocked' || data.output?.nsfw_detected === true) {
    throw new SeeApiModerationError(
      'CONTENT_BLOCKED',
      'video',
      typeof data.message === 'string' && data.message
        ? data.message
        : 'This video does not meet our content safety guidelines.',
      { inferenceId: task.id },
    )
  }
  if (data.flagged !== false) {
    throw new SeeApiModerationError(
      'MODERATION_UNAVAILABLE',
      'video',
      'Video moderation returned an invalid verdict.',
      { inferenceId: task.id },
    )
  }
  if (data.output && data.output.sampling_complete === false) {
    throw new SeeApiModerationError(
      'MODERATION_UNAVAILABLE',
      'video',
      'Video frame sampling did not complete.',
      { inferenceId: task.id },
    )
  }
  return { status: 'allowed', inferenceId: task.id }
}

export function moderationHttpError(
  error: unknown,
  fallbackModality: SeeApiModerationModality = 'text',
): { message: string; status: 422 | 503; code: string } {
  if (error instanceof SeeApiModerationError && error.code === 'CONTENT_BLOCKED') {
    if (error.modality === 'image') {
      return {
        message: '图片内容未通过安全审核，请更换后再试。',
        status: 422,
        code: 'IMAGE_BLOCKED',
      }
    }
    if (error.modality === 'video') {
      return {
        message: '视频内容未通过安全审核，请更换后再试。',
        status: 422,
        code: 'VIDEO_BLOCKED',
      }
    }
    return {
      message: '文本内容未通过安全审核，请修改后再试。',
      status: 422,
      code: 'PROMPT_BLOCKED',
    }
  }
  const modality = error instanceof SeeApiModerationError ? error.modality : fallbackModality
  const label = modality === 'image' ? '图片' : modality === 'video' ? '视频' : '文本'
  return {
    message: `${label}安全审核服务暂时不可用，请稍后重试。`,
    status: 503,
    code: 'CONTENT_SAFETY_UNAVAILABLE',
  }
}
