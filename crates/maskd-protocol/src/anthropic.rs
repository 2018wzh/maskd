//! Anthropic Messages protocol adapter (`POST /v1/messages` & `/v1/messages/count_tokens`)
//! preserving `cache_control`, supporting streaming `text_delta` / `input_json_delta` / `thinking_delta`,
//! and persisting dual representations of signed `thinking` blocks for zero-breakage replay.

use crate::splicer::{scan_json_document, JsonScanLimits};
use crate::sse::{format_sse_item, IncrementalSseParser, SseItem};
use crate::{DirectSpanTarget, ExtractedRequest, RewritePlan, SignedThinkingTarget};
use bytes::Bytes;
use maskd_core::{CoverageReport, CoverageStatus, MaskdError, Result, ScanUnit, ToolArgsRestoreMode};
use maskd_vault::{
    sha256_bytes, AuthorizedRestoreMap, RestoreCapability, RestoreChannelMode, StreamRestorer,
};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct SignedThinkingReplay {
    pub signature: String,
    pub upstream_masked_json: String,
    pub client_restored_json: String,
    pub client_fingerprint: [u8; 32],
}

pub struct AnthropicChatAdapter;

impl AnthropicChatAdapter {
    pub fn extract(raw: &Bytes, limits: &JsonScanLimits) -> Result<ExtractedRequest> {
        let doc = scan_json_document(raw, limits)?;
        let mut units = Vec::new();
        let mut direct = Vec::new();
        let mut signed_thinking_replays = Vec::new();
        let mut coverage = CoverageReport::default();
        let mut has_media = false;
        let mut has_redacted_thinking = false;
        let mut has_ext_ref = false;
        let mut metadata_user_id = None;

        let raw_str = std::str::from_utf8(raw).unwrap_or("");
        let is_stream = doc.top_level_bool("stream").unwrap_or(false);

        // Locate signed thinking blocks via typed JSON pass only when `"signature"` key appears
        if raw_str.contains("\"signature\"")
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw)
            && let Some(msgs) = val.get("messages").and_then(|m| m.as_array())
        {
            for msg in msgs {
                if let Some(blocks) = msg.get("content").and_then(|c| c.as_array()) {
                    for blk in blocks {
                        if blk.get("type").and_then(|t| t.as_str()) == Some("thinking")
                            && let Some(sig) = blk.get("signature").and_then(|s| s.as_str())
                        {
                            let fp = canonical_thinking_fingerprint(blk);
                            let Some((bs, be)) = find_signed_block_byte_range(raw_str, sig) else {
                                return Err(MaskdError::RewriteConflict(
                                    "unable to locate signed thinking block byte range; failing closed".into(),
                                ));
                            };
                            signed_thinking_replays.push(SignedThinkingTarget {
                                block_start: bs,
                                block_end: be,
                                signature: sig.to_string(),
                                client_fingerprint: fp,
                            });
                        }
                    }
                }
            }
        }

        // Track document/image `source.type`, `source.media_type`, and content-block `type`
        // so ONLY schema-valid `redacted_thinking` blocks skip `/data`, never `tool_use.input.data`.
        let mut source_types: HashMap<String, String> = HashMap::new();
        let mut media_types: HashMap<String, String> = HashMap::new();
        let mut content_block_types: HashMap<String, String> = HashMap::new();
        for loc in &doc.strings {
            if let Some(prefix) = loc.pointer.strip_suffix("/source/type") {
                source_types.insert(prefix.to_string(), loc.decoded.to_string());
            } else if let Some(prefix) = loc.pointer.strip_suffix("/source/media_type") {
                media_types.insert(prefix.to_string(), loc.decoded.to_string());
            } else if let Some(block_prefix) = loc.pointer.strip_suffix("/type")
                && is_message_content_block_pointer(block_prefix)
            {
                content_block_types.insert(block_prefix.to_string(), loc.decoded.to_string());
            }
        }

        for loc in doc.strings {
            let p = loc.pointer.as_str();
            let leaf = p.rsplit('/').next().unwrap_or("");
            if p == "/metadata/user_id" {
                metadata_user_id = Some(loc.decoded.to_string());
                continue;
            }
            if let Some(prefix) = p.strip_suffix("/source/data") {
                let stype = source_types.get(prefix).map(|s| s.as_str()).unwrap_or("");
                let mtype = media_types.get(prefix).map(|s| s.as_str()).unwrap_or("");
                let is_plain_text = stype == "text"
                    || mtype.starts_with("text/")
                    || mtype == "application/json";
                if !is_plain_text {
                    has_media = true;
                    coverage.media_bytes += loc.decoded.len() as u64;
                    continue;
                }
            }
            if p.ends_with("/source/url") || p.ends_with("/file_id") {
                has_ext_ref = true;
                coverage.external_reference_count += 1;
                continue;
            }
            // Exclude `data` ONLY when it is the direct `data` field of a schema-valid
            // `redacted_thinking` content block (`/messages/<i>/content/<j>/data`),
            // NEVER inside `tool_use.input` or arbitrary message sub-objects!
            if let Some(block_prefix) = p.strip_suffix("/data")
                && is_message_content_block_pointer(block_prefix)
                && content_block_types.get(block_prefix).map(String::as_str)
                    == Some("redacted_thinking")
            {
                has_redacted_thinking = true;
                coverage.opaque_bytes += loc.decoded.len() as u64;
                continue;
            }
            // Skip strings inside a signed thinking block (validated & swapped fail-closed via vault)
            if signed_thinking_replays
                .iter()
                .any(|t| loc.quote_start >= t.block_start && loc.quote_end <= t.block_end)
            {
                continue;
            }

            let in_tool_args = p.contains("/input/");
            let is_top_control = matches!(
                p,
                "/model"
                    | "/service_tier"
                    | "/tool_choice/type"
                    | "/tool_choice/name"
                    | "/thinking/type"
                    | "/output_format/type"
            );
            let is_struct_control = !in_tool_args
                && (matches!(
                    leaf,
                    "type"
                        | "role"
                        | "id"
                        | "tool_use_id"
                        | "signature"
                        | "media_type"
                        | "mime_type"
                        | "ttl"
                ) || ((p.starts_with("/tools/") || p.starts_with("/messages/")) && leaf == "name"));
            let is_schema_keyword = (p.starts_with("/tools/") || p.starts_with("/output_format/"))
                && (matches!(
                    leaf,
                    "type" | "format" | "$ref" | "$schema" | "additionalProperties"
                ) || p.contains("/required/"));

            if is_top_control || is_struct_control || is_schema_keyword {
                continue;
            }

            let uid = units.len();
            coverage.scanned_text_bytes += loc.decoded.len() as u64;
            units.push(ScanUnit {
                unit_id: uid,
                field_context: loc.pointer,
                text: loc.decoded.clone(),
            });
            direct.push(DirectSpanTarget {
                unit_id: uid,
                quote_start: loc.quote_start,
                quote_end: loc.quote_end,
                raw_decoded: loc.decoded,
            });
        }

        coverage.status = Some(if has_media || has_redacted_thinking || has_ext_ref {
            if has_media {
                coverage.coverage_reasons.push("media_passthrough".into());
            }
            if has_redacted_thinking {
                coverage
                    .coverage_reasons
                    .push("redacted_thinking_passthrough".into());
            }
            if has_ext_ref {
                coverage
                    .coverage_reasons
                    .push("external_file_reference".into());
            }
            CoverageStatus::Partial
        } else {
            CoverageStatus::Checked
        });

        Ok(ExtractedRequest {
            units,
            coverage,
            previous_response_id: None,
            metadata_user_id,
            prompt_cache_key: None,
            continuation_token: None,
            is_stream,
            plan: RewritePlan::MixedTargets {
                direct,
                nested_json: Vec::new(),
                signed_thinking_replays,
            },
        })
    }

    pub fn restore_non_stream(
        body: &[u8],
        map: &AuthorizedRestoreMap,
    ) -> Result<(Bytes, Vec<SignedThinkingReplay>)> {
        let mut replays = Vec::new();
        if map.is_empty() {
            return Ok((Bytes::copy_from_slice(body), replays));
        }
        let mut val: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| maskd_core::MaskdError::UpstreamError(format!("invalid anthropic json: {e}")))?;

        if let Some(arr) = val.get_mut("content").and_then(|c| c.as_array_mut()) {
            for blk in arr.iter_mut() {
                let btype = blk.get("type").and_then(|t| t.as_str()).unwrap_or("");
                match btype {
                    "text" => {
                        if let Some(t) = blk.get("text").and_then(|v| v.as_str()) {
                            let r = map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                            blk["text"] = serde_json::Value::String(r);
                        }
                    }
                    "tool_use" => {
                        if let Some(inp) = blk.get_mut("input") {
                            map.restore_json_value_with_cap(inp, RestoreCapability::ExecutableTool)?;
                        }
                    }
                    "thinking" => {
                        let upstream_masked_json = blk.to_string();
                        if let Some(sig) = blk.get("signature").and_then(|s| s.as_str()).map(str::to_string) {
                            if let Some(t) = blk.get("thinking").and_then(|v| v.as_str()) {
                                let r = map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                                blk["thinking"] = serde_json::Value::String(r);
                            }
                            let client_restored_json = blk.to_string();
                            let fp = canonical_thinking_fingerprint(blk);
                            replays.push(SignedThinkingReplay {
                                signature: sig,
                                upstream_masked_json,
                                client_restored_json,
                                client_fingerprint: fp,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        let bytes = serde_json::to_vec(&val)
            .map(Bytes::from)
            .map_err(|e| maskd_core::MaskdError::Internal(format!("re-encode anthropic json: {e}")))?;
        Ok((bytes, replays))
    }
}

/// Returns true iff `ptr` has exact shape `/messages/<digits>/content/<digits>`.
fn is_message_content_block_pointer(ptr: &str) -> bool {
    let mut parts = ptr.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(""), Some("messages"), Some(mi), Some("content"), Some(bi), None)
            if !mi.is_empty()
                && mi.bytes().all(|b| b.is_ascii_digit())
                && !bi.is_empty()
                && bi.bytes().all(|b| b.is_ascii_digit())
    )
}

/// Canonical typed fingerprint for a signed Anthropic `thinking` block:
/// tolerates object key reordering & equivalent JSON escaping while locking EVERY key/value
/// (so extra smuggled properties always invalidate the fingerprint).
pub fn canonical_thinking_fingerprint(blk: &serde_json::Value) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"anthropic_thinking_v2\0");
    encode_canonical_json(blk, &mut buf);
    sha256_bytes(&buf)
}

pub(crate) fn encode_canonical_json(val: &serde_json::Value, out: &mut Vec<u8>) {
    match val {
        serde_json::Value::Null => out.push(b'N'),
        serde_json::Value::Bool(b) => out.push(if *b { b'T' } else { b'F' }),
        serde_json::Value::Number(n) => {
            out.push(b'#');
            let s = n.to_string();
            out.extend_from_slice(&(s.len() as u64).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        serde_json::Value::String(s) => {
            out.push(b'S');
            out.extend_from_slice(&(s.len() as u64).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        serde_json::Value::Array(arr) => {
            out.push(b'[');
            out.extend_from_slice(&(arr.len() as u64).to_le_bytes());
            for item in arr {
                encode_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.extend_from_slice(&(keys.len() as u64).to_le_bytes());
            for k in keys {
                out.extend_from_slice(&(k.len() as u64).to_le_bytes());
                out.extend_from_slice(k.as_bytes());
                encode_canonical_json(&map[k], out);
            }
            out.push(b'}');
        }
    }
}

fn find_signed_block_byte_range(raw: &str, sig: &str) -> Option<(usize, usize)> {
    let sig_json = serde_json::to_string(sig).ok()?;
    let pos = raw.find(&sig_json)?;
    // Walk backward to matching '{' and forward to matching '}' respecting strings
    let bytes = raw.as_bytes();
    let mut depth = 0i32;
    let mut start = None;
    let mut i = pos;
    while i > 0 {
        i -= 1;
        if bytes[i] == b'}' {
            depth += 1;
        } else if bytes[i] == b'{' {
            if depth == 0 {
                start = Some(i);
                break;
            }
            depth -= 1;
        }
    }
    let bs = start?;
    let mut d = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (j, &b) in bytes[bs..].iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => d += 1,
            b'}' => {
                d -= 1;
                if d == 0 {
                    return Some((bs, bs + j + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Per-content-block Anthropic SSE restorer (collects signed thinking blocks for persistence
/// and buffers signature-bearing frames until `content_block_stop` so signatures are committed
/// BEFORE becoming visible to the client).
pub struct AnthropicSseRestorer {
    parser: IncrementalSseParser,
    map: AuthorizedRestoreMap,
    tool_mode: ToolArgsRestoreMode,
    max_channels: usize,
    max_buffer_bytes: usize,
    buffered_bytes: usize,
    text_restorers: HashMap<usize, StreamRestorer>,
    json_restorers: HashMap<usize, StreamRestorer>,
    json_buffers: HashMap<usize, String>,
    thinking_raw_acc: HashMap<usize, String>,
    thinking_restored_acc: HashMap<usize, String>,
    thinking_sig_acc: HashMap<usize, String>,
    thinking_restorers: HashMap<usize, StreamRestorer>,
    pending_sig_frames: HashMap<usize, Vec<Vec<u8>>>,
    pub completed_replays: Vec<SignedThinkingReplay>,
}

impl AnthropicSseRestorer {
    pub fn new(map: AuthorizedRestoreMap, tool_mode: ToolArgsRestoreMode) -> Self {
        Self::with_limits(map, tool_mode, 16 * 1024 * 1024, 256)
    }

    pub fn with_limits(
        map: AuthorizedRestoreMap,
        tool_mode: ToolArgsRestoreMode,
        max_event_bytes: usize,
        max_channels: usize,
    ) -> Self {
        Self {
            parser: IncrementalSseParser::with_max_bytes(max_event_bytes),
            map,
            tool_mode,
            max_channels: max_channels.max(1),
            max_buffer_bytes: max_event_bytes.max(1024),
            buffered_bytes: 0,
            text_restorers: HashMap::new(),
            json_restorers: HashMap::new(),
            json_buffers: HashMap::new(),
            thinking_raw_acc: HashMap::new(),
            thinking_restored_acc: HashMap::new(),
            thinking_sig_acc: HashMap::new(),
            thinking_restorers: HashMap::new(),
            pending_sig_frames: HashMap::new(),
            completed_replays: Vec::new(),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.parser.buffered_bytes().saturating_add(self.buffered_bytes)
    }

    fn ensure_channel_cap(&self, current_len: usize, has_key: bool) -> Result<()> {
        if !has_key && current_len >= self.max_channels {
            return Err(MaskdError::PayloadTooLarge(format!(
                "Anthropic SSE active channels exceeded max_stream_channels ({})",
                self.max_channels
            )));
        }
        Ok(())
    }

    fn add_buffered_bytes(&mut self, add: usize) -> Result<()> {
        let next = self.buffered_bytes.saturating_add(add);
        if next > self.max_buffer_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "Anthropic SSE buffered state exceeded limit ({})",
                self.max_buffer_bytes
            )));
        }
        self.buffered_bytes = next;
        Ok(())
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        let items = self.parser.push(chunk)?;
        self.process_items(items)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let items = self.parser.finish()?;
        let mut out = self.process_items(items)?;
        for (_, frames) in self.pending_sig_frames.drain() {
            for f in frames {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(f.len());
                out.extend_from_slice(&f);
            }
        }
        Ok(out)
    }

    fn process_items(&mut self, items: Vec<SseItem>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for item in items {
            match item {
                SseItem::Comment(_) => out.extend_from_slice(&format_sse_item(&item)),
                SseItem::Event {
                    event,
                    data,
                    id,
                    retry,
                } => {
                    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&data) else {
                        out.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event,
                            data,
                            id,
                            retry,
                        }));
                        continue;
                    };

                    let ev_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let mut defer_signature_event = false;

                    match ev_type {
                        "content_block_start" => {
                            if let Some(cb) = val.get_mut("content_block") {
                                match cb.get("type").and_then(|t| t.as_str()) {
                                    Some("text") => {
                                        self.ensure_channel_cap(
                                            self.text_restorers.len(),
                                            self.text_restorers.contains_key(&idx),
                                        )?;
                                        let mut restorer = StreamRestorer::new(
                                            self.map.clone(),
                                            RestoreChannelMode::PlainText,
                                        );
                                        if let Some(init_txt) = cb.get("text").and_then(|v| v.as_str())
                                            && !init_txt.is_empty()
                                        {
                                            let b = restorer.push_bytes(init_txt.as_bytes())?;
                                            cb["text"] = serde_json::Value::String(
                                                String::from_utf8_lossy(&b).into_owned(),
                                            );
                                        }
                                        self.text_restorers.insert(idx, restorer);
                                    }
                                    Some("tool_use") => {
                                        if self.tool_mode == ToolArgsRestoreMode::StreamingEscape {
                                            self.ensure_channel_cap(
                                                self.json_restorers.len(),
                                                self.json_restorers.contains_key(&idx),
                                            )?;
                                            self.json_restorers.insert(
                                                idx,
                                                StreamRestorer::new_with_capability(
                                                    self.map.clone(),
                                                    RestoreChannelMode::JsonStringContent,
                                                    RestoreCapability::ExecutableTool,
                                                ),
                                            );
                                        } else {
                                            self.ensure_channel_cap(
                                                self.json_buffers.len(),
                                                self.json_buffers.contains_key(&idx),
                                            )?;
                                            self.json_buffers.insert(idx, String::new());
                                        }
                                    }
                                    Some("thinking") => {
                                        self.ensure_channel_cap(
                                            self.thinking_restorers.len(),
                                            self.thinking_restorers.contains_key(&idx),
                                        )?;
                                        self.thinking_raw_acc.insert(idx, String::new());
                                        self.thinking_restored_acc.insert(idx, String::new());
                                        self.thinking_sig_acc.insert(idx, String::new());
                                        self.thinking_restorers.insert(
                                            idx,
                                            StreamRestorer::new(
                                                self.map.clone(),
                                                RestoreChannelMode::PlainText,
                                            ),
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "content_block_delta" => {
                            if let Some(delta) = val.get_mut("delta") {
                                match delta.get("type").and_then(|t| t.as_str()) {
                                    Some("text_delta") => {
                                        if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                            self.ensure_channel_cap(
                                                self.text_restorers.len(),
                                                self.text_restorers.contains_key(&idx),
                                            )?;
                                            let r = self.text_restorers.entry(idx).or_insert_with(|| {
                                                StreamRestorer::new(
                                                    self.map.clone(),
                                                    RestoreChannelMode::PlainText,
                                                )
                                            });
                                            let b = r.push_bytes(t.as_bytes())?;
                                            delta["text"] = serde_json::Value::String(
                                                String::from_utf8_lossy(&b).into_owned(),
                                            );
                                        }
                                    }
                                    Some("input_json_delta") => {
                                        if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                                            match self.tool_mode {
                                                ToolArgsRestoreMode::StreamingEscape => {
                                                    self.ensure_channel_cap(
                                                        self.json_restorers.len(),
                                                        self.json_restorers.contains_key(&idx),
                                                    )?;
                                                    let r = self.json_restorers.entry(idx).or_insert_with(|| {
                                                        StreamRestorer::new_with_capability(
                                                            self.map.clone(),
                                                            RestoreChannelMode::JsonStringContent,
                                                            RestoreCapability::ExecutableTool,
                                                        )
                                                    });
                                                    let b = r.push_bytes(pj.as_bytes())?;
                                                    delta["partial_json"] = serde_json::Value::String(
                                                        String::from_utf8_lossy(&b).into_owned(),
                                                    );
                                                }
                                                ToolArgsRestoreMode::BufferedValidate => {
                                                    self.ensure_channel_cap(
                                                        self.json_buffers.len(),
                                                        self.json_buffers.contains_key(&idx),
                                                    )?;
                                                    self.add_buffered_bytes(pj.len())?;
                                                    self.json_buffers
                                                        .entry(idx)
                                                        .or_default()
                                                        .push_str(pj);
                                                    delta["partial_json"] =
                                                        serde_json::Value::String(String::new());
                                                }
                                            }
                                        }
                                    }
                                    Some("thinking_delta") => {
                                        if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                            self.ensure_channel_cap(
                                                self.thinking_restorers.len(),
                                                self.thinking_restorers.contains_key(&idx),
                                            )?;
                                            self.add_buffered_bytes(t.len())?;
                                            self.thinking_raw_acc
                                                .entry(idx)
                                                .or_default()
                                                .push_str(t);
                                            let r = self
                                                .thinking_restorers
                                                .entry(idx)
                                                .or_insert_with(|| {
                                                    StreamRestorer::new(
                                                        self.map.clone(),
                                                        RestoreChannelMode::PlainText,
                                                    )
                                                });
                                            let b = r.push_bytes(t.as_bytes())?;
                                            let restored_chunk =
                                                String::from_utf8_lossy(&b).into_owned();
                                            self.add_buffered_bytes(restored_chunk.len())?;
                                            self.thinking_restored_acc
                                                .entry(idx)
                                                .or_default()
                                                .push_str(&restored_chunk);
                                            delta["thinking"] =
                                                serde_json::Value::String(restored_chunk);
                                        }
                                    }
                                    Some("signature_delta") => {
                                        if let Some(s) = delta.get("signature").and_then(|v| v.as_str()) {
                                            self.add_buffered_bytes(s.len())?;
                                            self.thinking_sig_acc
                                                .entry(idx)
                                                .or_default()
                                                .push_str(s);
                                            // Defer emitting signature_delta frames until `content_block_stop`
                                            // commits the completed signed block to the vault!
                                            defer_signature_event = true;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "content_block_stop" => {
                            if let Some(mut r) = self.text_restorers.remove(&idx) {
                                let tail = r.finish()?;
                                if !tail.is_empty() {
                                    let flush = serde_json::json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "text_delta",
                                            "text": String::from_utf8_lossy(&tail)
                                        }
                                    });
                                    out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                        event: Some("content_block_delta".into()),
                                        data: flush.to_string(),
                                        id: None,
                                        retry: None,
                                    }));
                                }
                            }
                            if let Some(mut r) = self.json_restorers.remove(&idx) {
                                let tail = r.finish()?;
                                if !tail.is_empty() {
                                    let flush = serde_json::json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "input_json_delta",
                                            "partial_json": String::from_utf8_lossy(&tail)
                                        }
                                    });
                                    out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                        event: Some("content_block_delta".into()),
                                        data: flush.to_string(),
                                        id: None,
                                        retry: None,
                                    }));
                                }
                            }
                            if let Some(buf) = self.json_buffers.remove(&idx) {
                                self.buffered_bytes = self.buffered_bytes.saturating_sub(buf.len());
                                let mut parsed: serde_json::Value = match serde_json::from_str(&buf) {
                                    Ok(v) => v,
                                    Err(_) => serde_json::Value::String(buf),
                                };
                                self.map.restore_json_value_with_cap(
                                    &mut parsed,
                                    RestoreCapability::ExecutableTool,
                                )?;
                                let flush = serde_json::json!({
                                    "type": "content_block_delta",
                                    "index": idx,
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": parsed.to_string()
                                    }
                                });
                                out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                    event: Some("content_block_delta".into()),
                                    data: flush.to_string(),
                                    id: None,
                                    retry: None,
                                }));
                            }
                            if let Some(mut r) = self.thinking_restorers.remove(&idx) {
                                let tail = r.finish()?;
                                if !tail.is_empty() {
                                    let tail_s = String::from_utf8_lossy(&tail).into_owned();
                                    self.thinking_restored_acc
                                        .entry(idx)
                                        .or_default()
                                        .push_str(&tail_s);
                                    let flush = serde_json::json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "thinking_delta",
                                            "thinking": tail_s
                                        }
                                    });
                                    out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                        event: Some("content_block_delta".into()),
                                        data: flush.to_string(),
                                        id: None,
                                        retry: None,
                                    }));
                                }
                                let raw_t = self.thinking_raw_acc.remove(&idx).unwrap_or_default();
                                let res_t = self.thinking_restored_acc.remove(&idx).unwrap_or_default();
                                let sig = self.thinking_sig_acc.remove(&idx).unwrap_or_default();
                                self.buffered_bytes = self
                                    .buffered_bytes
                                    .saturating_sub(raw_t.len() + res_t.len() + sig.len());
                                if !sig.is_empty() {
                                    let up_blk = serde_json::json!({
                                        "type": "thinking",
                                        "thinking": raw_t,
                                        "signature": sig
                                    });
                                    let cli_blk = serde_json::json!({
                                        "type": "thinking",
                                        "thinking": res_t,
                                        "signature": sig
                                    });
                                    let fp = canonical_thinking_fingerprint(&cli_blk);
                                    self.completed_replays.push(SignedThinkingReplay {
                                        signature: sig,
                                        upstream_masked_json: up_blk.to_string(),
                                        client_restored_json: cli_blk.to_string(),
                                        client_fingerprint: fp,
                                    });
                                }
                                // Release buffered signature_delta frames now that the completed replay
                                // is ready to be committed before `out` is transmitted to the client.
                                if let Some(frames) = self.pending_sig_frames.remove(&idx) {
                                    for f in frames {
                                        self.buffered_bytes = self.buffered_bytes.saturating_sub(f.len());
                                        out.extend_from_slice(&f);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }

                    let encoded = format_sse_item(&SseItem::Event {
                        event,
                        data: val.to_string(),
                        id,
                        retry,
                    });
                    if defer_signature_event {
                        self.add_buffered_bytes(encoded.len())?;
                        self.pending_sig_frames.entry(idx).or_default().push(encoded);
                    } else {
                        out.extend_from_slice(&encoded);
                    }
                }
            }
        }
        Ok(out)
    }
}
