import assert from 'node:assert/strict'
import test from 'node:test'
import {
  moderateImageWithSeeApi,
  moderateTextWithSeeApi,
  moderateVideoWithSeeApi,
  moderationHttpError,
  SeeApiModerationError,
} from './seeapi-moderation.js'

test('huobao-drama SeeAPI moderation fails closed (503) when SEEAPI_API_KEY is missing', async () => {
  await assert.rejects(
    () => moderateTextWithSeeApi({}, 'test prompt'),
    (error: unknown) => {
      assert.ok(error instanceof SeeApiModerationError)
      assert.equal(error.code, 'MODERATION_UNCONFIGURED')
      assert.deepEqual(moderationHttpError(error, 'text'), {
        message: '文本安全审核服务暂时不可用，请稍后重试。',
        status: 503,
        code: 'CONTENT_SAFETY_UNAVAILABLE',
      })
      return true
    },
  )
})

test('huobao-drama SeeAPI moderation allows safe text/image/video and blocks flagged outputs', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const payload = JSON.parse(String(init?.body || '{}')) as {
      model?: string
      input?: { text?: string; video_url?: string }
    }
    if (payload.model === 'text-nsfw-filter') {
      const flagged = payload.input?.text?.includes('nsfw')
      return new Response(
        JSON.stringify({
          id: 'txt_1',
          status: 'succeeded',
          result: { type: 'json', data: { flagged: Boolean(flagged) } },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (payload.model === 'nsfw-filter-2') {
      return new Response(
        JSON.stringify({
          id: 'img_1',
          status: 'succeeded',
          result: { type: 'json', data: { flagged: false } },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    const videoFlagged = payload.input?.video_url?.includes('bad.mp4')
    return new Response(
      JSON.stringify({
        id: 'vid_1',
        status: 'succeeded',
        result: {
          type: 'json',
          data: {
            flagged: Boolean(videoFlagged),
            output: { sampling_complete: true, nsfw_detected: Boolean(videoFlagged) },
          },
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )
  }) as typeof fetch

  try {
    assert.deepEqual(await moderateTextWithSeeApi({ SEEAPI_API_KEY: 'k' }, 'safe scene'), { allowed: true })
    await assert.rejects(
      () => moderateTextWithSeeApi({ SEEAPI_API_KEY: 'k' }, 'nsfw scene'),
      (err: unknown) => {
        assert.ok(err instanceof SeeApiModerationError)
        assert.equal(moderationHttpError(err, 'text').status, 422)
        return true
      },
    )
    const imgOk = await moderateImageWithSeeApi(
      { SEEAPI_API_KEY: 'k' },
      { bytes: new Uint8Array([0xff, 0xd8, 0xff]), contentType: 'image/jpeg' },
    )
    assert.equal(imgOk.allowed, true)

    const vidOk = await moderateVideoWithSeeApi({ SEEAPI_API_KEY: 'k' }, 'https://example.com/ok.mp4')
    assert.equal(vidOk.status, 'allowed')

    await assert.rejects(
      () => moderateVideoWithSeeApi({ SEEAPI_API_KEY: 'k' }, 'https://example.com/bad.mp4'),
      (err: unknown) => {
        assert.ok(err instanceof SeeApiModerationError)
        assert.equal(moderationHttpError(err, 'video').status, 422)
        return true
      },
    )
  } finally {
    globalThis.fetch = originalFetch
  }
})
