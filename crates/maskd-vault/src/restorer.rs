//! Single-pass O(N) streaming restorer with SIMD `memchr` prefix scanning,
//! minimal prefix hold-back, literal-escape anti-injection, and instant JSON string escaping.

use arrayvec::ArrayVec;
use maskd_core::{MaskdError, Result};
use memchr::memmem::Finder;
use std::collections::HashMap;
use std::sync::Arc;

/// Prefix anchor for default `__MASKD_{TYPE}_{ID}__` aliases.
/// For custom prefixes configured by policy, `StreamRestorer` adapts dynamically.
pub const DEFAULT_PREFIX: &[u8] = b"__MASKD_";
pub const DEFAULT_SUFFIX: &[u8] = b"__";
pub const MAX_ALIAS_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreChannelMode {
    PlainText,
    JsonStringContent,
}

/// Request-scoped authorized alias map (contains ONLY aliases permitted for this request).
#[derive(Clone, Debug)]
pub struct AuthorizedRestoreMap {
    prefix: Arc<[u8]>,
    suffix: Arc<[u8]>,
    entries: Arc<HashMap<String, String>>,
    max_output_bytes: usize,
}

impl AuthorizedRestoreMap {
    pub fn new(
        prefix: impl Into<Vec<u8>>,
        suffix: impl Into<Vec<u8>>,
        entries: HashMap<String, String>,
        max_output_bytes: usize,
    ) -> Self {
        let p: Vec<u8> = prefix.into();
        let s: Vec<u8> = suffix.into();
        Self {
            prefix: Arc::from(p),
            suffix: Arc::from(s),
            entries: Arc::new(entries),
            max_output_bytes,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, alias: &str) -> Option<&str> {
        self.entries.get(alias).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn restore_whole_str(&self, input: &str, mode: RestoreChannelMode) -> Result<String> {
        if self.entries.is_empty() || input.is_empty() {
            return Ok(input.to_string());
        }
        let mut r = StreamRestorer::new(self.clone(), mode);
        let mut out = r.push_bytes(input.as_bytes())?;
        let tail = r.finish()?;
        out.extend_from_slice(&tail);
        String::from_utf8(out).map_err(|e| MaskdError::Internal(format!("invalid utf8 after restore: {e}")))
    }

    /// Recursively restore all string leaves inside a parsed `serde_json::Value` (single-pass per leaf).
    pub fn restore_json_value(&self, val: &mut serde_json::Value) -> Result<()> {
        match val {
            serde_json::Value::String(s) => {
                if !self.entries.is_empty() && !s.is_empty() {
                    *s = self.restore_whole_str(s, RestoreChannelMode::PlainText)?;
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.restore_json_value(item)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (_, v) in map.iter_mut() {
                    self.restore_json_value(v)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Stateful per-channel streaming restorer.
/// Never runs a second pass over restored plaintext (non-recursive).
pub struct StreamRestorer {
    map: AuthorizedRestoreMap,
    mode: RestoreChannelMode,
    finder: Finder<'static>,
    holdback: ArrayVec<u8, MAX_ALIAS_BYTES>,
    emitted_bytes: usize,
    pub unknown_placeholders_seen: u64,
    pub restored_count: u64,
}

impl StreamRestorer {
    pub fn new(map: AuthorizedRestoreMap, mode: RestoreChannelMode) -> Self {
        let finder = Finder::new(&map.prefix).into_owned();
        Self {
            map,
            mode,
            finder,
            holdback: ArrayVec::new(),
            emitted_bytes: 0,
            unknown_placeholders_seen: 0,
            restored_count: 0,
        }
    }

    /// Feed an incoming byte chunk from an SSE delta or WS frame; returns immediately emittable bytes.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        if chunk.is_empty() {
            return Ok(Vec::new());
        }
        if self.map.entries.is_empty() {
            account_output(&mut self.emitted_bytes, self.map.max_output_bytes, chunk.len())?;
            return Ok(chunk.to_vec());
        }

        let mut out = Vec::with_capacity(chunk.len());
        let mut combined_buf: Vec<u8>;
        let data: &[u8] = if self.holdback.is_empty() {
            chunk
        } else {
            combined_buf = Vec::with_capacity(self.holdback.len() + chunk.len());
            combined_buf.extend_from_slice(&self.holdback);
            combined_buf.extend_from_slice(chunk);
            self.holdback.clear();
            &combined_buf
        };

        let prefix = Arc::clone(&self.map.prefix);
        let suffix = Arc::clone(&self.map.suffix);
        let entries = Arc::clone(&self.map.entries);
        let max_out = self.map.max_output_bytes;
        let mut pos = 0;

        while pos < data.len() {
            let rem = &data[pos..];
            let found_idx = self.finder.find(rem);

            match found_idx {
                None => {
                    let keep = longest_suffix_prefix_match(rem, &prefix);
                    let emit_end = rem.len() - keep;
                    if emit_end > 0 {
                        push_emitted(&mut self.emitted_bytes, max_out, &mut out, &rem[..emit_end])?;
                    }
                    if keep > 0 {
                        self.holdback
                            .try_extend_from_slice(&rem[emit_end..])
                            .map_err(|_| MaskdError::Internal("holdback overflow".into()))?;
                    }
                    break;
                }
                Some(idx) => {
                    if idx > 0 {
                        push_emitted(&mut self.emitted_bytes, max_out, &mut out, &rem[..idx])?;
                    }
                    let cand_start = pos + idx;
                    let after_prefix = &data[cand_start + prefix.len()..];

                    let search_lim = after_prefix.len().min(MAX_ALIAS_BYTES - prefix.len());
                    if let Some(suf_rel) = memchr::memmem::find(&after_prefix[..search_lim], &suffix) {
                        let cand_end = cand_start + prefix.len() + suf_rel + suffix.len();
                        let candidate = &data[cand_start..cand_end];
                        if is_valid_alias_body(&after_prefix[..suf_rel]) {
                            if let Ok(cand_str) = std::str::from_utf8(candidate) {
                                if let Some(original) = entries.get(cand_str) {
                                    push_restored_value(
                                        &mut self.emitted_bytes,
                                        max_out,
                                        self.mode,
                                        &mut out,
                                        original,
                                    )?;
                                    self.restored_count += 1;
                                    pos = cand_end;
                                    continue;
                                } else {
                                    self.unknown_placeholders_seen += 1;
                                }
                            }
                        }
                        push_emitted(&mut self.emitted_bytes, max_out, &mut out, &prefix)?;
                        pos = cand_start + prefix.len();
                    } else if data.len() - cand_start < MAX_ALIAS_BYTES {
                        self.holdback
                            .try_extend_from_slice(&data[cand_start..])
                            .map_err(|_| MaskdError::Internal("holdback overflow".into()))?;
                        break;
                    } else {
                        push_emitted(&mut self.emitted_bytes, max_out, &mut out, &prefix)?;
                        pos = cand_start + prefix.len();
                    }
                }
            }
        }

        Ok(out)
    }

    /// Flush any held-back bytes at stream/block completion.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        if self.holdback.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(self.holdback.len());
        let buf = self.holdback.clone();
        self.holdback.clear();
        push_emitted(
            &mut self.emitted_bytes,
            self.map.max_output_bytes,
            &mut out,
            &buf,
        )?;
        Ok(out)
    }
}

fn account_output(emitted_bytes: &mut usize, max_output_bytes: usize, add: usize) -> Result<()> {
    let next = emitted_bytes.saturating_add(add);
    if next > max_output_bytes {
        return Err(MaskdError::RewriteConflict(format!(
            "restored response exceeded max_restored_response_bytes ({})",
            max_output_bytes
        )));
    }
    *emitted_bytes = next;
    Ok(())
}

fn push_emitted(
    emitted_bytes: &mut usize,
    max_output_bytes: usize,
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<()> {
    account_output(emitted_bytes, max_output_bytes, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_restored_value(
    emitted_bytes: &mut usize,
    max_output_bytes: usize,
    mode: RestoreChannelMode,
    out: &mut Vec<u8>,
    original: &str,
) -> Result<()> {
    match mode {
        RestoreChannelMode::PlainText => {
            account_output(emitted_bytes, max_output_bytes, original.len())?;
            out.extend_from_slice(original.as_bytes());
        }
        RestoreChannelMode::JsonStringContent => {
            let escaped = escape_json_string_interior(original);
            account_output(emitted_bytes, max_output_bytes, escaped.len())?;
            out.extend_from_slice(escaped.as_bytes());
        }
    }
    Ok(())
}

/// Returns longest length `k < prefix.len()` where `haystack` ends with `prefix[..k]`.
#[inline]
fn longest_suffix_prefix_match(haystack: &[u8], prefix: &[u8]) -> usize {
    let max_k = haystack.len().min(prefix.len().saturating_sub(1));
    for k in (1..=max_k).rev() {
        if haystack.ends_with(&prefix[..k]) {
            return k;
        }
    }
    0
}

#[inline]
fn is_valid_alias_body(body: &[u8]) -> bool {
    !body.is_empty()
        && body
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Escape raw UTF-8 text so it is 100% valid inside a JSON `"..."` string literal.
pub fn escape_json_string_interior(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn streaming_json_string_escape_restores_private_key() {
        let mut entries = HashMap::new();
        entries.insert(
            "__MASKD_SECRET_a1b2c3d4e5__".to_string(),
            "-----BEGIN RSA PRIVATE KEY-----\n\"line1\"\\end\n-----END RSA PRIVATE KEY-----"
                .to_string(),
        );
        let map = AuthorizedRestoreMap::new(b"__MASKD_", b"__", entries, 1024 * 1024);

        let streamed_payload = br#"{"key":"__MASKD_SECRET_a1b2c3d4e5__"}"#;
        let mut restorer = StreamRestorer::new(map.clone(), RestoreChannelMode::JsonStringContent);
        let mut assembled = Vec::new();
        // Split every 3 bytes across prefix, suffix, etc.
        for chunk in streamed_payload.chunks(3) {
            assembled.extend_from_slice(&restorer.push_bytes(chunk).unwrap());
        }
        assembled.extend_from_slice(&restorer.finish().unwrap());
        let json_str = String::from_utf8(assembled).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(
            parsed["key"].as_str().unwrap(),
            "-----BEGIN RSA PRIVATE KEY-----\n\"line1\"\\end\n-----END RSA PRIVATE KEY-----"
        );
    }

    #[test]
    fn single_pass_non_recursive_prevents_double_restore() {
        let mut entries = HashMap::new();
        entries.insert(
            "__MASKD_LIT_1111111111__".to_string(),
            "__MASKD_SECRET_9999999999__".to_string(),
        );
        entries.insert(
            "__MASKD_SECRET_9999999999__".to_string(),
            "SHOULD_NOT_BE_EXPANDED".to_string(),
        );
        let map = AuthorizedRestoreMap::new(b"__MASKD_", b"__", entries, 1024 * 1024);
        let restored = map
            .restore_whole_str("User literal: __MASKD_LIT_1111111111__", RestoreChannelMode::PlainText)
            .unwrap();
        assert_eq!(restored, "User literal: __MASKD_SECRET_9999999999__");
    }

    proptest! {
        #[test]
        fn arbitrary_chunk_splits_match_whole_restore(
            chunk_sizes in prop::collection::vec(1usize..=7, 1..64),
            prefix_text in "[a-zA-Z0-9 中文🚀]{0,40}",
            secret_val in "[a-zA-Z0-9_\\-!@#\"\\\\\n]{1,40}",
            suffix_text in "[a-zA-Z0-9 中文]{0,40}",
        ) {
            let mut entries = HashMap::new();
            entries.insert("__MASKD_SECRET_deadbeef01__".to_string(), secret_val.clone());
            let map = AuthorizedRestoreMap::new(b"__MASKD_", b"__", entries, 1024 * 1024);
            let input = format!("{prefix_text}__MASKD_SECRET_deadbeef01__{suffix_text}");
            let whole = map.restore_whole_str(&input, RestoreChannelMode::PlainText).unwrap();

            let mut restorer = StreamRestorer::new(map, RestoreChannelMode::PlainText);
            let bytes = input.as_bytes();
            let mut pos = 0;
            let mut out = Vec::new();
            let mut idx = 0;
            while pos < bytes.len() {
                let step = chunk_sizes[idx % chunk_sizes.len()];
                let end = (pos + step).min(bytes.len());
                out.extend_from_slice(&restorer.push_bytes(&bytes[pos..end]).unwrap());
                pos = end;
                idx += 1;
            }
            out.extend_from_slice(&restorer.finish().unwrap());
            prop_assert_eq!(String::from_utf8(out).unwrap(), whole.clone());
            prop_assert_eq!(whole, format!("{prefix_text}{secret_val}{suffix_text}"));
        }
    }
}
