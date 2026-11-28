//! Gemini Native protocol adapter:
//! Supports `:generateContent`, `:streamGenerateContent` (both `alt=sse` and JSON array stream),
//! and `:countTokens`, including `functionCall.args`, `functionResponse.response`,
//! dual-representation `thoughtSignature` signed parts, and `continuationToken` tracking.

use crate::anthropic::{encode_canonical_json, SignedThinkingReplay};
use crate::splicer::{scan_json_document, JsonScanLimits};
use crate::sse::{format_sse_item, IncrementalSseParser, SseItem};
use crate::{DirectSpanTarget, ExtractedRequest, RewritePlan, SignedThinkingTarget};
use bytes::Bytes;
use maskd_core::{CoverageReport, CoverageStatus, MaskdError, Result, ScanUnit};
use maskd_vault::{
    sha256_bytes, AuthorizedRestoreMap, RestoreCapability, RestoreChannelMode, StreamRestorer,
};
use std::collections::HashMap;

pub struct GeminiAdapter;

impl GeminiAdapter {
    pub fn extract(
        raw: &Bytes,
        limits: &JsonScanLimits,
        is_stream_endpoint: bool,
    ) -> Result<ExtractedRequest> {
        let doc = scan_json_document(raw, limits)?;
        let mut units = Vec::new();
        let mut direct = Vec::new();
        let mut signed_part_replays = Vec::new();
        let mut coverage = CoverageReport::default();
        let mut has_media = false;
        let mut has_ext_ref = false;
        let mut continuation_token = None;

        // Locate every `thoughtSignature` part via the structural string scan so
        // unicode-escaped keys/values and duplicate signatures are handled accurately,
        // and fail closed if a signed part cannot be safely bound to an exact byte range.
        let sig_locs: Vec<_> = doc
            .strings
            .iter()
            .filter(|loc| loc.pointer.ends_with("/thoughtSignature"))
            .collect();
        if !sig_locs.is_empty() {
            for loc in sig_locs {
                let (bs, be) = find_enclosing_object_range(raw, loc.quote_start).ok_or_else(|| {
                    MaskdError::RewriteConflict(format!(
                        "unable to locate signed thoughtSignature part byte range at {}",
                        loc.pointer
                    ))
                })?;
                let part_val: serde_json::Value =
                    serde_json::from_slice(&raw[bs..be]).map_err(|e| {
                        MaskdError::RewriteConflict(format!(
                            "invalid signed thoughtSignature part JSON at {}: {e}",
                            loc.pointer
                        ))
                    })?;
                let fp = canonical_gemini_signed_part_fingerprint(&part_val);
                signed_part_replays.push(SignedThinkingTarget {
                    block_start: bs,
                    block_end: be,
                    signature: loc.decoded.to_string(),
                    client_fingerprint: fp,
                });
            }
        }

        for loc in doc.strings {
            let p = loc.pointer.as_str();
            let leaf = p.rsplit('/').next().unwrap_or("");
            if p == "/continuationToken" {
                continuation_token = Some(loc.decoded.to_string());
                continue;
            }
            if p.ends_with("/fileData/fileUri") || p == "/cachedContent" {
                has_ext_ref = true;
                coverage.external_reference_count += 1;
                continue;
            }
            if p.ends_with("/inlineData/data") {
                has_media = true;
                coverage.media_bytes += loc.decoded.len() as u64;
                continue;
            }
            if signed_part_replays
                .iter()
                .any(|t| loc.quote_start >= t.block_start && loc.quote_end <= t.block_end)
            {
                continue;
            }

            let in_tool_payload = p.contains("/functionCall/args/")
                || p.contains("/functionResponse/response/");

            let is_top_control = matches!(
                p,
                "/model" | "/generationConfig/responseMimeType"
            ) || p.starts_with("/toolConfig/")
                || p.starts_with("/safetySettings/");

            let is_struct_control = !in_tool_payload
                && (matches!(leaf, "role" | "mimeType" | "thoughtSignature")
                    || p.ends_with("/functionCall/name")
                    || p.ends_with("/functionCall/id")
                    || p.ends_with("/functionResponse/name")
                    || p.ends_with("/functionResponse/id")
                    || (p.starts_with("/tools/") && leaf == "name"));

            let is_schema_keyword = !in_tool_payload
                && (p.contains("/parameters/") || p.contains("/responseSchema/"))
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

        coverage.status = Some(if has_media || has_ext_ref {
            if has_media {
                coverage.coverage_reasons.push("media_passthrough".into());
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
            metadata_user_id: None,
            prompt_cache_key: None,
            continuation_token,
            is_stream: is_stream_endpoint,
            plan: RewritePlan::MixedTargets {
                direct,
                nested_json: Vec::new(),
                signed_thinking_replays: signed_part_replays,
            },
        })
    }

    pub fn restore_non_stream(
        body: &[u8],
        map: &AuthorizedRestoreMap,
    ) -> Result<(Bytes, Option<String>, Vec<SignedThinkingReplay>)> {
        let mut val: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
            MaskdError::UpstreamError(format!("invalid gemini json response: {e}"))
        })?;
        let mut replays = Vec::new();
        let cont = val
            .get("continuationToken")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        if !map.is_empty() {
            restore_gemini_value_parts(&mut val, map, None, usize::MAX, &mut replays)?;
        } else {
            collect_unsigned_map_replays(&val, &mut replays);
        }

        let bytes = serde_json::to_vec(&val)
            .map(Bytes::from)
            .map_err(|e| MaskdError::Internal(format!("re-encode gemini json: {e}")))?;
        Ok((bytes, cont, replays))
    }
}

fn collect_unsigned_map_replays(val: &serde_json::Value, replays: &mut Vec<SignedThinkingReplay>) {
    if let Some(cands) = val.get("candidates").and_then(|c| c.as_array()) {
        for cand in cands {
            if let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array())
            {
                for part in parts {
                    if let Some(sig) = part.get("thoughtSignature").and_then(|s| s.as_str()) {
                        let s = part.to_string();
                        replays.push(SignedThinkingReplay {
                            signature: sig.to_string(),
                            upstream_masked_json: s.clone(),
                            client_restored_json: s,
                            client_fingerprint: canonical_gemini_signed_part_fingerprint(part),
                        });
                    }
                }
            }
        }
    }
}

fn restore_gemini_value_parts(
    val: &mut serde_json::Value,
    map: &AuthorizedRestoreMap,
    mut stream_restorers: Option<&mut HashMap<(usize, usize), StreamRestorer>>,
    max_channels: usize,
    replays: &mut Vec<SignedThinkingReplay>,
) -> Result<()> {
    if let Some(cands) = val.get_mut("candidates").and_then(|c| c.as_array_mut()) {
        for (default_ci, cand) in cands.iter_mut().enumerate() {
            let ci = cand
                .get("index")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(default_ci);
            if let Some(parts) = cand
                .get_mut("content")
                .and_then(|c| c.get_mut("parts"))
                .and_then(|p| p.as_array_mut())
            {
                for (pi, part) in parts.iter_mut().enumerate() {
                    let sig = part
                        .get("thoughtSignature")
                        .and_then(|s| s.as_str())
                        .map(str::to_string);
                    let upstream_masked_json = sig.as_ref().map(|_| part.to_string());

                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                        let restored = if sig.is_some() || stream_restorers.is_none() {
                            map.restore_whole_str(t, RestoreChannelMode::PlainText)?
                        } else if let Some(ref mut map_sr) = stream_restorers {
                            if !map_sr.contains_key(&(ci, pi)) && map_sr.len() >= max_channels {
                                return Err(MaskdError::PayloadTooLarge(format!(
                                    "gemini stream channel count exceeds limit {max_channels}"
                                )));
                            }
                            let sr = map_sr.entry((ci, pi)).or_insert_with(|| {
                                StreamRestorer::new(map.clone(), RestoreChannelMode::PlainText)
                            });
                            let b = sr.push_bytes(t.as_bytes())?;
                            String::from_utf8_lossy(&b).into_owned()
                        } else {
                            map.restore_whole_str(t, RestoreChannelMode::PlainText)?
                        };
                        part["text"] = serde_json::Value::String(restored);
                    }

                    if let Some(args) = part
                        .get_mut("functionCall")
                        .and_then(|fc| fc.get_mut("args"))
                    {
                        map.restore_json_value_with_cap(args, RestoreCapability::ExecutableTool)?;
                    }

                    if let (Some(sig), Some(up_json)) = (sig, upstream_masked_json) {
                        let client_restored_json = part.to_string();
                        let fp = canonical_gemini_signed_part_fingerprint(part);
                        replays.push(SignedThinkingReplay {
                            signature: sig,
                            upstream_masked_json: up_json,
                            client_restored_json,
                            client_fingerprint: fp,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Canonical typed fingerprint for a Gemini `thoughtSignature` part:
/// tolerates key reordering while locking ALL fields recursively.
pub fn canonical_gemini_signed_part_fingerprint(part: &serde_json::Value) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"gemini_signed_part_v2\0");
    encode_canonical_json(part, &mut buf);
    sha256_bytes(&buf)
}

/// Find the innermost JSON object `{...}` enclosing byte offset `pos`,
/// respecting JSON string literals and escapes.
fn find_enclosing_object_range(raw: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos >= raw.len() {
        return None;
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    let mut target_start: Option<usize> = None;

    for (i, &b) in raw.iter().enumerate() {
        if i == pos {
            target_start = stack.last().copied();
            target_start?;
        }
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
            b'{' => stack.push(i),
            b'}' => {
                if let Some(open) = stack.pop()
                    && Some(open) == target_start
                {
                    return Some((open, i + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// SSE restorer for Gemini `:streamGenerateContent?alt=sse`.
pub struct GeminiSseRestorer {
    parser: IncrementalSseParser,
    map: AuthorizedRestoreMap,
    max_channels: usize,
    text_restorers: HashMap<(usize, usize), StreamRestorer>,
    pub observed_continuation_token: Option<String>,
    pending_continuation_token: Option<String>,
    pub completed_replays: Vec<SignedThinkingReplay>,
}

impl GeminiSseRestorer {
    pub fn new(map: AuthorizedRestoreMap) -> Self {
        Self::with_limits(map, 1024 * 1024, 256)
    }

    pub fn with_limits(
        map: AuthorizedRestoreMap,
        max_event_bytes: usize,
        max_channels: usize,
    ) -> Self {
        Self {
            parser: IncrementalSseParser::with_max_bytes(max_event_bytes),
            map,
            max_channels: max_channels.max(1),
            text_restorers: HashMap::new(),
            observed_continuation_token: None,
            pending_continuation_token: None,
            completed_replays: Vec::new(),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.parser.buffered_bytes() + self.text_restorers.len().saturating_mul(256)
    }

    pub fn take_uncommitted_continuation_token(&mut self) -> Option<String> {
        self.pending_continuation_token.take()
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        let items = self.parser.push(chunk)?;
        self.process_items(items)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let items = self.parser.finish()?;
        let mut out = self.process_items(items)?;
        for ((ci, _pi), r) in &mut self.text_restorers {
            let tail = r.finish()?;
            if !tail.is_empty() {
                let flush = serde_json::json!({
                    "candidates": [{
                        "index": *ci,
                        "content": {
                            "role": "model",
                            "parts": [{"text": String::from_utf8_lossy(&tail)}]
                        }
                    }]
                });
                out.extend_from_slice(&format_sse_item(&SseItem::Event {
                    event: None,
                    data: flush.to_string(),
                    id: None,
                    retry: None,
                }));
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
                    if data.trim() == "[DONE]" {
                        out.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event,
                            data,
                            id,
                            retry,
                        }));
                        continue;
                    }
                    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&data) else {
                        out.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event,
                            data,
                            id,
                            retry,
                        }));
                        continue;
                    };
                    if let Some(ct) = val.get("continuationToken").and_then(|v| v.as_str())
                        && self.observed_continuation_token.as_deref() != Some(ct)
                    {
                        self.observed_continuation_token = Some(ct.to_string());
                        self.pending_continuation_token = Some(ct.to_string());
                    }
                    if !self.map.is_empty() {
                        restore_gemini_value_parts(
                            &mut val,
                            &self.map,
                            Some(&mut self.text_restorers),
                            self.max_channels,
                            &mut self.completed_replays,
                        )?;
                    } else {
                        collect_unsigned_map_replays(&val, &mut self.completed_replays);
                    }
                    out.extend_from_slice(&format_sse_item(&SseItem::Event {
                        event,
                        data: val.to_string(),
                        id,
                        retry,
                    }));
                }
            }
        }
        Ok(out)
    }
}

/// Streaming JSON array restorer for Gemini `:streamGenerateContent` (without `alt=sse`).
pub struct GeminiJsonArrayRestorer {
    buf: Vec<u8>,
    max_buffer_bytes: usize,
    max_depth: usize,
    max_channels: usize,
    scan_pos: usize,
    in_array: bool,
    emitted_open: bool,
    emitted_any: bool,
    emitted_close: bool,
    obj_depth: usize,
    obj_start: Option<usize>,
    in_str: bool,
    esc: bool,
    map: AuthorizedRestoreMap,
    text_restorers: HashMap<(usize, usize), StreamRestorer>,
    pub observed_continuation_token: Option<String>,
    pending_continuation_token: Option<String>,
    pub completed_replays: Vec<SignedThinkingReplay>,
}

impl GeminiJsonArrayRestorer {
    pub fn new(map: AuthorizedRestoreMap) -> Self {
        Self::with_limits(map, 1024 * 1024, 64, 256)
    }

    pub fn with_limits(
        map: AuthorizedRestoreMap,
        max_buffer_bytes: usize,
        max_depth: usize,
        max_channels: usize,
    ) -> Self {
        Self {
            buf: Vec::new(),
            max_buffer_bytes: max_buffer_bytes.max(1024),
            max_depth: max_depth.max(8),
            max_channels: max_channels.max(1),
            scan_pos: 0,
            in_array: false,
            emitted_open: false,
            emitted_any: false,
            emitted_close: false,
            obj_depth: 0,
            obj_start: None,
            in_str: false,
            esc: false,
            map,
            text_restorers: HashMap::new(),
            observed_continuation_token: None,
            pending_continuation_token: None,
            completed_replays: Vec::new(),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len() + self.text_restorers.len().saturating_mul(256)
    }

    pub fn take_uncommitted_continuation_token(&mut self) -> Option<String> {
        self.pending_continuation_token.take()
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_buffer_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "gemini json array stream buffer exceeds limit {} bytes",
                self.max_buffer_bytes
            )));
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut consumed_until = 0usize;

        while self.scan_pos < self.buf.len() {
            let b = self.buf[self.scan_pos];
            if self.obj_depth > 0 {
                if self.in_str {
                    if self.esc {
                        self.esc = false;
                    } else if b == b'\\' {
                        self.esc = true;
                    } else if b == b'"' {
                        self.in_str = false;
                    }
                } else {
                    match b {
                        b'"' => self.in_str = true,
                        b'{' => {
                            self.obj_depth += 1;
                            if self.obj_depth > self.max_depth {
                                return Err(MaskdError::PayloadTooLarge(format!(
                                    "gemini json array stream depth exceeds limit {}",
                                    self.max_depth
                                )));
                            }
                        }
                        b'}' => {
                            self.obj_depth -= 1;
                            if self.obj_depth == 0
                                && let Some(start) = self.obj_start.take()
                            {
                                let end = self.scan_pos + 1;
                                let val: serde_json::Value =
                                    serde_json::from_slice(&self.buf[start..end]).map_err(|e| {
                                        MaskdError::UpstreamError(format!(
                                            "invalid gemini json stream element: {e}"
                                        ))
                                    })?;
                                self.emit_value(val, &mut out)?;
                                consumed_until = end;
                            }
                        }
                        _ => {}
                    }
                }
                self.scan_pos += 1;
                continue;
            }

            if !self.in_array {
                if b == b'[' {
                    self.in_array = true;
                    if !self.emitted_open {
                        out.push(b'[');
                        self.emitted_open = true;
                    }
                }
                self.scan_pos += 1;
                consumed_until = self.scan_pos;
                continue;
            }

            match b {
                b'{' => {
                    self.obj_depth = 1;
                    self.obj_start = Some(self.scan_pos);
                }
                b']' => {
                    self.flush_tails_into_array(&mut out)?;
                    if !self.emitted_close {
                        out.push(b']');
                        self.emitted_close = true;
                    }
                    consumed_until = self.scan_pos + 1;
                }
                _ => {
                    consumed_until = self.scan_pos + 1;
                }
            }
            self.scan_pos += 1;
        }

        if self.obj_start.is_none() && consumed_until > 0 {
            self.buf.drain(..consumed_until);
            self.scan_pos = 0;
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if !self.emitted_open {
            out.push(b'[');
            self.emitted_open = true;
        }
        self.flush_tails_into_array(&mut out)?;
        if !self.emitted_close {
            out.push(b']');
            self.emitted_close = true;
        }
        Ok(out)
    }

    fn emit_value(&mut self, mut val: serde_json::Value, out: &mut Vec<u8>) -> Result<()> {
        if let Some(ct) = val.get("continuationToken").and_then(|v| v.as_str())
            && self.observed_continuation_token.as_deref() != Some(ct)
        {
            self.observed_continuation_token = Some(ct.to_string());
            self.pending_continuation_token = Some(ct.to_string());
        }
        if !self.map.is_empty() {
            restore_gemini_value_parts(
                &mut val,
                &self.map,
                Some(&mut self.text_restorers),
                self.max_channels,
                &mut self.completed_replays,
            )?;
        } else {
            collect_unsigned_map_replays(&val, &mut self.completed_replays);
        }
        if !self.emitted_open {
            out.push(b'[');
            self.emitted_open = true;
        }
        if self.emitted_any {
            out.push(b',');
        }
        self.emitted_any = true;
        out.extend_from_slice(val.to_string().as_bytes());
        Ok(())
    }

    fn flush_tails_into_array(&mut self, out: &mut Vec<u8>) -> Result<()> {
        for ((ci, _pi), r) in &mut self.text_restorers {
            let tail = r.finish()?;
            if !tail.is_empty() {
                let flush = serde_json::json!({
                    "candidates": [{
                        "index": *ci,
                        "content": {
                            "role": "model",
                            "parts": [{"text": String::from_utf8_lossy(&tail)}]
                        }
                    }]
                });
                if self.emitted_any {
                    out.push(b',');
                }
                self.emitted_any = true;
                out.extend_from_slice(flush.to_string().as_bytes());
            }
        }
        Ok(())
    }
}
