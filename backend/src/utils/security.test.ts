import assert from 'node:assert/strict'
import test from 'node:test'

import {
  assertSafeOutboundUrl,
  isLoopbackAddress,
  isLoopbackHostHeader,
  isLoopbackHostname,
  isLoopbackOrigin,
  maskApiKey,
  validateImageUpload,
  validateSkillId,
  verifyApiToken,
} from './security.js'

test('validateSkillId permits lowercase hierarchy and blocks traversal', () => {
  assert.equal(validateSkillId('storyboard'), 'storyboard')
  assert.equal(validateSkillId('video/shot-planner'), 'video/shot-planner')
  for (const bad of [
    '',
    '../secret',
    'a/../b',
    '%2e%2e/secret',
    '/leading',
    'trailing/',
    'win\\path',
    'UpperCase',
    'a/b/c/d/e',
  ]) {
    assert.equal(validateSkillId(bad), null, bad)
  }
})

test('maskApiKey and verifyApiToken redact secrets and use constant-time compare', () => {
  assert.deepEqual(maskApiKey(''), { has_api_key: false, api_key_masked: '' })
  assert.deepEqual(maskApiKey('short'), { has_api_key: true, api_key_masked: '****' })
  assert.deepEqual(maskApiKey('sk-1234567890abcd'), {
    has_api_key: true,
    api_key_masked: 'sk-1****abcd',
  })
  assert.equal(verifyApiToken('secret-token', 'secret-token'), true)
  assert.equal(verifyApiToken('secret-tokeN', 'secret-token'), false)
  assert.equal(verifyApiToken('short', 'secret-token'), false)
})

test('loopback helpers only match local loopback addresses and origins', () => {
  assert.equal(isLoopbackHostname('127.0.0.1'), true)
  assert.equal(isLoopbackHostname('localhost'), true)
  assert.equal(isLoopbackHostname('[::1]'), true)
  assert.equal(isLoopbackHostname('0.0.0.0'), false)

  assert.equal(isLoopbackHostHeader('localhost:5679'), true)
  assert.equal(isLoopbackHostHeader('127.0.0.1:5679'), true)
  assert.equal(isLoopbackHostHeader('[::1]:5679'), true)
  assert.equal(isLoopbackHostHeader('evil.example:5679'), false)

  assert.equal(isLoopbackOrigin('http://localhost:5679'), true)
  assert.equal(isLoopbackOrigin('https://127.0.0.1:3013'), true)
  assert.equal(isLoopbackOrigin('https://attacker.example'), false)

  assert.equal(isLoopbackAddress('127.0.0.1'), true)
  assert.equal(isLoopbackAddress('::ffff:127.0.0.1'), true)
  assert.equal(isLoopbackAddress('::1'), true)
  assert.equal(isLoopbackAddress('203.0.113.5'), false)
})

test('assertSafeOutboundUrl blocks loopback, metadata, private IPs, and bad schemes', async () => {
  for (const blocked of [
    'ftp://1.1.1.1/file',
    'https://user:pass@1.1.1.1/v1',
    'http://127.0.0.1:8080/v1',
    'http://localhost:11434/v1',
    'http://169.254.169.254/latest/meta-data',
    'http://[::1]:8080/v1',
    'http://[::ffff:127.0.0.1]/v1',
    'http://[fe80::1]/v1',
    'http://[fd00:ec2::254]/latest',
    'http://10.0.0.1/v1',
    'http://192.168.1.1/v1',
  ]) {
    await assert.rejects(() => assertSafeOutboundUrl(blocked), Error, blocked)
  }

  const ok = await assertSafeOutboundUrl('https://1.1.1.1/v1')
  assert.equal(ok.hostname, '1.1.1.1')
})

test('validateImageUpload enforces extension, MIME, and magic bytes', () => {
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00])
  const jpgBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00])

  assert.deepEqual(validateImageUpload('photo.png', 'image/png', pngBytes), { ok: true, ext: '.png' })
  assert.deepEqual(validateImageUpload('photo.jpeg', 'image/jpeg', jpgBytes), { ok: true, ext: '.jpg' })

  assert.equal(
    validateImageUpload('xss.html', 'text/html', new TextEncoder().encode('<script>')).ok,
    false,
  )
  assert.equal(
    validateImageUpload('fake.png', 'image/png', new TextEncoder().encode('<html></html>')).ok,
    false,
  )
  assert.equal(validateImageUpload('wrong.jpg', 'image/png', pngBytes).ok, false)
  assert.equal(validateImageUpload('icon.svg', 'image/svg+xml', new TextEncoder().encode('<svg/>')).ok, false)
})
