// Smoke test for the maskd Node-API addon.
//
// Run after `cargo build --release` plus the rename step:
//   node test/smoke.mjs
//
// It exercises the contract a host integration depends on: request masking with
// stable aliases, JSON splicing, streaming restoration of an alias split across
// chunks, per-entity actions, and counters.

import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import maskd from '../index.js'

const PHONE = '13800138000'
const SECRET = 'sk-proj-9x8y7z6w5v4u3t2s1r'

function chatRequest(text) {
  return Buffer.from(JSON.stringify({
    model: 'test-model',
    stream: true,
    messages: [
      { role: 'system', content: 'You are a helpful assistant.' },
      { role: 'user', content: text },
    ],
  }), 'utf8')
}

function aliasesIn(text) {
  return [...text.matchAll(/__MASKD_[A-Z_]+_[a-z0-9]+__/g)].map(match => match[0])
}

const dataDir = await mkdtemp(join(tmpdir(), 'maskd-napi-smoke-'))
const engine = maskd.MaskdEngine.open({ dataDir })
let failures = 0

function check(name, body) {
  try {
    body()
    console.log(`ok   ${name}`)
  } catch (error) {
    failures += 1
    console.error(`FAIL ${name}: ${error.message}`)
  }
}

try {
  check('classify', () => {
    assert.equal(maskd.classifyRequest('POST', '/v1/chat/completions'), 'openai_chat')
    assert.equal(maskd.classifyRequest('POST', '/open/api/v1/chat/completions'), 'openai_chat')
    assert.equal(maskd.classifyRequest('GET', '/v1/models'), null)
    assert.deepEqual(maskd.protocols().sort(), ['anthropic_messages', 'gemini_native', 'openai_chat', 'openai_responses'])
  })

  const masked = await engine.maskBody('openai_chat', chatRequest(`Call ${PHONE} with key ${SECRET}`), 'session-smoke')
  check('masks phone and secret', () => {
    const text = masked.body.toString('utf8')
    assert.ok(!text.includes(PHONE), 'phone must not survive')
    assert.ok(!text.includes(SECRET), 'secret must not survive')
    assert.ok(masked.spans >= 2, `expected at least 2 spans, got ${masked.spans}`)
    assert.ok(masked.categories.PHONE >= 1, `categories: ${JSON.stringify(masked.categories)}`)
    JSON.parse(text)
  })

  const alias = aliasesIn(masked.body.toString('utf8')).find(value => value.includes('PHONE'))
  check('alias present', () => assert.ok(alias, 'a phone alias exists'))

  const again = await engine.maskBody('openai_chat', chatRequest(`Call ${PHONE} with key ${SECRET}`), 'session-smoke')
  check('aliases stable per session', () => assert.equal(again.body.toString('utf8'), masked.body.toString('utf8')))

  const response = Buffer.from(JSON.stringify({
    id: 'chatcmpl-1',
    choices: [{ index: 0, message: { role: 'assistant', content: `Dialing ${alias} now` } }],
  }), 'utf8')
  const restored = engine.restoreBody(masked.restoreToken, 'openai_chat', response).toString('utf8')
  check('restores non-stream JSON', () => {
    assert.ok(restored.includes(PHONE), restored)
    assert.ok(!restored.includes('__MASKD_'), restored)
  })

  const second = await engine.maskBody('openai_chat', chatRequest(`Call ${PHONE}`), 'session-sse')
  const sseAlias = aliasesIn(second.body.toString('utf8')).find(value => value.includes('PHONE'))
  const event = `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: `dial ${sseAlias} today` } }] })}\n\n`
  const cut = event.indexOf(sseAlias) + Math.floor(sseAlias.length / 2)
  const restorer = engine.openRestorer(second.restoreToken, 'openai_chat', false)
  const parts = [restorer.push(Buffer.from(event.slice(0, cut), 'utf8')), restorer.push(Buffer.from(event.slice(cut), 'utf8')), restorer.finish()]
  restorer.dispose()
  check('restores SSE alias split across chunks', () => {
    const text = Buffer.concat(parts).toString('utf8')
    assert.ok(text.includes(PHONE), text)
    assert.ok(!text.includes('__MASKD_'), text)
  })

  await engine.updatePolicy(JSON.stringify({ entity_actions: { SECRET: 'block' } }))
  await assert.rejects(
    engine.maskBody('openai_chat', chatRequest(`key ${SECRET}`), 'session-block'),
    /blocked entity category SECRET/,
  )
  check('block policy throws', () => {})

  check('structure of stats', () => {
    const stats = engine.stats()
    assert.equal(stats.requestsMasked, 3)
    assert.ok(stats.spansMasked >= 4)
    assert.ok(stats.p95MaskUs >= 0)
    assert.ok(stats.categories.PHONE >= 2)
    assert.equal(stats.blocked, 1)
  })

  const spans = await engine.detect(`Call ${PHONE} or dev@acme-widgets.cn`, 'session-detect')
  check('detect categories', () => {
    const categories = spans.map(span => span.category)
    assert.ok(categories.includes('PHONE'), JSON.stringify(categories))
    assert.ok(categories.includes('EMAIL'), JSON.stringify(categories))
  })

  engine.close()
} finally {
  // SQLite may still hold the handles until GC; the OS temp directory reclaims it.
  await rm(dataDir, { recursive: true, force: true }).catch(() => {})
}

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`)
  process.exit(1)
}
console.log('\nall smoke checks passed')
