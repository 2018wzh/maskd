'use strict'

/**
 * Loader for the maskd in-process engine addon.
 *
 * The addon is a plain Node-API module, so one build works for every Node and
 * Electron runtime with N-API 6 or newer. Platform-specific filenames win over
 * the unqualified one, which lets a package ship several prebuilds side by side.
 */

const path = require('node:path')

const name = 'maskd_napi'
const platform = process.platform
const arch = process.arch

const candidates = [
  `${name}.${platform}-${arch}.node`,
  `${name}.${platform}-${arch}-musl.node`,
  `${name}.node`,
]

const tried = []
for (const candidate of candidates) {
  const file = path.join(__dirname, candidate)
  if (tried.includes(file)) continue
  tried.push(file)
  try {
    module.exports = require(file)
    module.exports.addonPath = file
    return
  } catch (error) {
    if (error && error.code !== 'MODULE_NOT_FOUND') throw error
  }
}

throw new Error(
  `maskd-native: no addon for ${platform}-${arch}; looked in:\n  ${tried.join('\n  ')}\n`
  + 'Build it with `cargo build --release` in crates/maskd-napi and copy the artifact here.',
)
