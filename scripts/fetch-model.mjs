// Download the neural-detector model files with resume support and record their
// sha256 digests. Used to pin the digests the plugin verifies, and to prepare a
// local model directory for the real-worker test.
//
//   node scripts/fetch-model.mjs [target-dir]

import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream, existsSync, statSync, truncateSync } from 'node:fs'
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'

const HF = 'https://huggingface.co'
const REVISIONS = {
  model: '7ffa9a043d54d1be65afb281eddf0ffbe629385b',
  gguf: '935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a',
}
const FILES = [
  {
    name: 'config.json',
    url: `${HF}/openai/privacy-filter/resolve/${REVISIONS.model}/config.json`,
  },
  {
    name: 'tokenizer.json',
    url: `${HF}/openai/privacy-filter/resolve/${REVISIONS.model}/tokenizer.json`,
  },
  {
    name: 'viterbi_calibration.json',
    url: `${HF}/openai/privacy-filter/resolve/${REVISIONS.model}/viterbi_calibration.json`,
  },
  {
    name: 'privacy-filter-q8.gguf',
    url: `${HF}/LocalAI-io/privacy-filter-GGUF/resolve/${REVISIONS.gguf}/privacy-filter-q8.gguf`,
  },
]

const target = process.argv[2]
  ?? join(process.env.DSH_HOME ?? join(homedir(), '.dsh'), 'maskd', 'models', 'privacy-filter')
await mkdir(target, { recursive: true })
console.log(`target: ${target}`)

const log = (message) => console.log(`[${new Date().toISOString().slice(11, 19)}] ${message}`)

/** One resumable, hash-verified download. */
async function download({ name, url }) {
  const dest = join(target, name)
  const part = `${dest}.part`
  let offset = existsSync(part) ? statSync(part).size : 0
  let hash = createHash('sha256')
  if (offset > 0) {
    // Resume: the digest must cover the bytes already on disk.
    for await (const chunk of createReadStream(part)) hash.update(chunk)
    log(`${name}: resuming at ${(offset / 1e6).toFixed(1)} MB`)
  }

  const headers = offset > 0 ? { range: `bytes=${offset}-` } : {}
  const response = await fetch(url, { headers, redirect: 'follow' })
  if (!response.ok && response.status !== 206) {
    throw new Error(`${name}: HTTP ${response.status}`)
  }
  if (offset > 0 && response.status !== 206) {
    log(`${name}: server ignored the range request, restarting`)
    truncateSync(part, 0)
    offset = 0
    hash = createHash('sha256')
  }

  const expected = Number(response.headers.get('content-length') ?? 0) + offset
  let written = offset
  let nextReport = offset + 64 * 1024 * 1024
  log(`${name}: ${(expected / 1e6).toFixed(1)} MB total`)

  const sink = createWriteStream(part, { flags: offset > 0 ? 'a' : 'w' })
  try {
    for await (const chunk of response.body) {
      if (!sink.write(chunk)) await new Promise((resolve) => sink.once('drain', resolve))
      hash.update(chunk)
      written += chunk.length
      if (written >= nextReport) {
        log(`${name}: ${(written / 1e6).toFixed(1)} / ${(expected / 1e6).toFixed(1)} MB`)
        nextReport += 64 * 1024 * 1024
      }
    }
  } finally {
    await new Promise((resolve, reject) => sink.end((error) => (error ? reject(error) : resolve())))
  }
  const sha256 = hash.digest('hex')
  await rename(part, dest)
  log(`${name}: done (${written} bytes, sha256 ${sha256})`)
  return { name, bytes: written, sha256, url }
}

const entries = []
for (const file of FILES) {
  entries.push(await download(file))
}

const manifestPath = join(target, 'manifest.json')
let previous = {}
try {
  previous = JSON.parse(await readFile(manifestPath, 'utf8'))
} catch {
  previous = {}
}
const manifest = {
  commit: REVISIONS,
  updatedAt: new Date().toISOString(),
  files: Object.fromEntries(entries.map((entry) => [entry.name, { bytes: entry.bytes, sha256: entry.sha256 }])),
  previousUpdatedAt: previous.updatedAt,
}
await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
console.log(JSON.stringify(manifest, null, 2))
