// Standalone check of the neural-detector surface added to the addon in this
// round. Run with the freshly built artefact:
//
//   node scripts/opf-check.mjs
//
// It must pass on every platform: Windows reports `unsupported_platform`, Unix
// reports `missing_model` until a model directory is supplied.

import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const addon = require('../crates/maskd-napi/target/release/maskd_napi.win32-x64.node')

/** Platforms the engine reports a usable shared-memory transport for. */
function maskdSupportsOpf() {
  return process.platform === 'win32' || process.platform === 'darwin' || process.platform === 'linux'
}

const check = (name, body) => {
  try {
    body()
    console.log(`ok   ${name}`)
  } catch (error) {
    console.error(`FAIL ${name}: ${error.message}`)
    process.exitCode = 1
  }
}

const dataDir = await mkdtemp(join(tmpdir(), 'maskd-opf-check-'))
try {
  check('platform support is reported', () => {
    assert.equal(typeof addon.opfSupportedPlatform(), 'boolean')
  })

  const defaults = JSON.parse(addon.defaultInferenceJson())
  check('defaults match maskd', () => {
    assert.equal(defaults.enabled, false)
    assert.equal(defaults.device, 'auto')
    assert.equal(defaults.gguf_filename, 'privacy-filter-q8.gguf')
    assert.equal(defaults.window_tokens, 4096)
  })

  const empty = JSON.parse(addon.inspectModel(dataDir, 'privacy-filter-q8.gguf'))
  check('readiness lists every missing file', () => {
    assert.deepEqual(empty.missing.sort(), [
      'config.json',
      'privacy-filter-q8.gguf',
      'tokenizer.json',
    ])
    assert.deepEqual(empty.optional_missing, ['viterbi_calibration.json'])
  })

  const modelDir = join(dataDir, 'model')
  await mkdir(modelDir, { recursive: true })
  await writeFile(join(modelDir, 'config.json'), '{}')
  await writeFile(join(modelDir, 'tokenizer.json'), '{}')
  const partial = JSON.parse(addon.inspectModel(modelDir, 'privacy-filter-q8.gguf'))
  check('present files shrink the missing list', () => {
    assert.deepEqual(partial.present.sort(), ['config.json', 'tokenizer.json'])
    assert.deepEqual(partial.missing, ['privacy-filter-q8.gguf'])
  })

  const engine = addon.MaskdEngine.open({
    dataDir,
    inferenceJson: JSON.stringify({
      enabled: true,
      model_dir: modelDir,
      worker_bin: join(dataDir, 'bin', 'opf-worker'),
    }),
  })

  const status = JSON.parse(engine.opfStatus())
  check('enabled engine explains why OPF is unavailable', () => {
    // Every supported target has a transport now, so an empty model directory is
    // the reason, not the platform.
    assert.equal(status.state, maskdSupportsOpf() ? 'missing_model' : 'unsupported_platform', JSON.stringify(status))
    assert.equal(status.device, 'auto')
    assert.equal(status.model, 'privacy-filter-q8.gguf')
    assert.equal(engine.opfSupported(), maskdSupportsOpf())
  })

  const stats = engine.stats()
  check('stats carry the neural-detector counters', () => {
    assert.equal(stats.opfEnabled, true)
    assert.equal(stats.opfState, status.state)
    assert.equal(stats.opfTokens, 0)
    assert.equal(stats.opfErrors, 0)
    assert.equal(stats.opfRespawns, 0)
  })

  await engine.configureInference(JSON.stringify({ enabled: false }))
  check('disabling rebuilds into rules-only', () => {
    const off = JSON.parse(engine.opfStatus())
    assert.equal(off.state, 'disabled')
    assert.equal(engine.stats().opfEnabled, false)
  })

  engine.close()
} finally {
  await rm(dataDir, { recursive: true, force: true }).catch(() => {})
}

if (process.exitCode) {
  console.error('\nopf checks failed')
} else {
  console.log('\nall opf checks passed')
}
