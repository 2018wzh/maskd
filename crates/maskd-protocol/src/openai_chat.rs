//! OpenAI Chat Completions protocol adapter (`POST /v1/chat/completions`, JSON + SSE).

use crate::splicer::{
    extract_nested_json_units, scan_json_document, JsonScanLimits,
};
use crate::sse::{format_sse_item, IncrementalSseParser, SseItem};
use crate::{DirectSpanTarget, ExtractedRequest, NestedJsonTarget, RewritePlan};
use bytes::Bytes;
use maskd_core::{
    CoverageReport, CoverageStatus, MaskdError, Result, ScanUnit, ToolArgsRestoreMode,
};
use maskd_vault::{AuthorizedRestoreMap, RestoreCapability, RestoreChannelMode, StreamRestorer};
use std::collections::HashMap;

pub struct OpenAiChatAdapter;

impl OpenAiChatAdapter {
    pub fn extract(raw: &Bytes, limits: &JsonScanLimits) -> Result<ExtractedRequest> {
        let doc = scan_json_document(raw, limits)?;
        let mut units = Vec::new();
        let mut direct = Vec::new();
        let mut nested_json = Vec::new();
        let mut coverage = CoverageReport::default();
        let mut has_media = false;
        let mut has_ext_ref = false;
        let mut prompt_cache_key = None;
        let mut metadata_user_id = None;

        let is_stream = doc.top_level_bool("stream").unwrap_or(false);

        for loc in doc.strings {
            let p = loc.pointer.as_str();
            let leaf = p.rsplit('/').next().unwrap_or("");
            if p == "/prompt_cache_key" {
                prompt_cache_key = Some(loc.decoded.to_string());
                continue;
            }
            if p == "/user" || p == "/metadata/user_id" {
                metadata_user_id = Some(loc.decoded.to_string());
                continue;
            }
            // Multimedia passthrough -> mark Partial
            if p.contains("/image_url/")
                || p.ends_with("/image_url")
                || p.contains("/input_audio/")
                || p.ends_with("/file_data")
            {
                has_media = true;
                coverage.media_bytes += loc.decoded.len() as u64;
                continue;
            }
            if p.ends_with("/file_id") || p.ends_with("/file_url") {
                has_ext_ref = true;
                coverage.external_reference_count += 1;
                continue;
            }
            // Tool call arguments inside message history -> nested JSON
            if p.starts_with("/messages/")
                && (p.ends_with("/arguments") || p.ends_with("/function_call/arguments"))
            {
                let start_uid = units.len();
                if extract_nested_json_units(&loc.decoded, p, &mut units).is_ok() {
                    let end_uid = units.len();
                    if end_uid > start_uid {
                        nested_json.push(NestedJsonTarget {
                            quote_start: loc.quote_start,
                            quote_end: loc.quote_end,
                            raw_inner_json: loc.decoded,
                            start_unit_id: start_uid,
                            end_unit_id: end_uid,
                        });
                        continue;
                    }
                }
                // Fallback: non-JSON arguments string scanned as plain text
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
                continue;
            }

            let is_top_control = matches!(
                p,
                "/model"
                    | "/object"
                    | "/service_tier"
                    | "/reasoning_effort"
                    | "/tool_choice"
                    | "/tool_choice/type"
                    | "/tool_choice/name"
                    | "/tool_choice/function/name"
                    | "/response_format/type"
                    | "/response_format/json_schema/name"
                    | "/prediction/type"
                    | "/audio/voice"
                    | "/audio/format"
            ) || p.starts_with("/modalities/");

            let is_msg_control = matches!(
                leaf,
                "type"
                    | "role"
                    | "id"
                    | "tool_call_id"
                    | "call_id"
                    | "status"
                    | "finish_reason"
                    | "detail"
                    | "format"
                    | "encoding"
                    | "mime_type"
                    | "media_type"
            ) || p.ends_with("/function/name")
                || ((p.starts_with("/tools/") || p.starts_with("/messages/")) && leaf == "name");

            let is_schema_keyword = (p.starts_with("/tools/") || p.starts_with("/response_format/"))
                && (matches!(
                    leaf,
                    "type" | "format" | "$ref" | "$schema" | "additionalProperties"
                ) || p.contains("/required/"));

            if is_top_control || is_msg_control || is_schema_keyword {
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
            metadata_user_id,
            prompt_cache_key,
            continuation_token: None,
            is_stream,
            plan: RewritePlan::MixedTargets {
                direct,
                nested_json,
                signed_thinking_replays: Vec::new(),
            },
        })
    }

    pub fn restore_non_stream(body: &[u8], map: &AuthorizedRestoreMap) -> Result<Bytes> {
        if map.is_empty() {
            return Ok(Bytes::copy_from_slice(body));
        }
        let mut val: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| maskd_core::MaskdError::UpstreamError(format!("invalid upstream chat json: {e}")))?;
        if let Some(choices) = val.get_mut("choices").and_then(|c| c.as_array_mut()) {
            for ch in choices {
                if let Some(msg) = ch.get_mut("message") {
                    for key in ["content", "reasoning_content", "reasoning", "refusal"] {
                        if let Some(c) = msg.get(key).and_then(|v| v.as_str()).map(str::to_string) {
                            let r = map.restore_whole_str(&c, RestoreChannelMode::PlainText)?;
                            msg[key] = serde_json::Value::String(r);
                        }
                    }
                    if let Some(args) = msg
                        .get("function_call")
                        .and_then(|f| f.get("arguments"))
                        .and_then(|a| a.as_str())
                    {
                        let restored_args = restore_tool_args_json(args, map)?;
                        msg["function_call"]["arguments"] = serde_json::Value::String(restored_args);
                    }
                    if let Some(tcs) = msg.get_mut("tool_calls").and_then(|v| v.as_array_mut()) {
                        for tc in tcs {
                            if let Some(args) = tc
                                .get("function")
                                .and_then(|f| f.get("arguments"))
                                .and_then(|a| a.as_str())
                            {
                                let restored_args =
                                    restore_tool_args_json(args, map)?;
                                tc["function"]["arguments"] = serde_json::Value::String(restored_args);
                            }
                        }
                    }
                }
            }
        }
        serde_json::to_vec(&val)
            .map(Bytes::from)
            .map_err(|e| maskd_core::MaskdError::Internal(format!("re-encode chat json: {e}")))
    }
}

fn restore_tool_args_json(raw_args: &str, map: &AuthorizedRestoreMap) -> Result<String> {
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(raw_args) {
        map.restore_json_value_with_cap(&mut parsed, RestoreCapability::ExecutableTool)?;
        serde_json::to_string(&parsed)
            .map_err(|e| maskd_core::MaskdError::Internal(format!("encode tool args: {e}")))
    } else {
        map.restore_whole_str_with_cap(
            raw_args,
            RestoreChannelMode::JsonStringContent,
            RestoreCapability::ExecutableTool,
        )
    }
}

/// Per-choice & per-tool_call SSE incremental restorer for Chat Completions.
pub struct OpenAiChatSseRestorer {
    parser: IncrementalSseParser,
    map: AuthorizedRestoreMap,
    tool_mode: ToolArgsRestoreMode,
    max_channels: usize,
    max_buffer_bytes: usize,
    content_restorers: HashMap<usize, StreamRestorer>,
    reasoning_restorers: HashMap<(usize, &'static str), StreamRestorer>,
    tool_stream_restorers: HashMap<(usize, usize), StreamRestorer>,
    tool_buffers: HashMap<(usize, usize), String>,
    buffered_events: Vec<serde_json::Value>,
}

impl OpenAiChatSseRestorer {
    pub fn new(map: AuthorizedRestoreMap, tool_mode: ToolArgsRestoreMode) -> Self {
        Self::with_limits(map, tool_mode, 1024 * 1024, 256)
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
            content_restorers: HashMap::new(),
            reasoning_restorers: HashMap::new(),
            tool_stream_restorers: HashMap::new(),
            tool_buffers: HashMap::new(),
            buffered_events: Vec::new(),
        }
    }

    fn total_channels(&self) -> usize {
        self.content_restorers.len()
            + self.reasoning_restorers.len()
            + self.tool_stream_restorers.len()
            + self.tool_buffers.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        let tool_buf: usize = self.tool_buffers.values().map(String::len).sum();
        self.parser.buffered_bytes() + tool_buf + self.total_channels().saturating_mul(256)
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        let items = self.parser.push(chunk)?;
        self.process_items(items)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let items = self.parser.finish()?;
        let mut out = self.process_items(items)?;
        // Drain any trailing holdbacks before stream end
        let mut flushed_text = String::new();
        for r in self.content_restorers.values_mut() {
            let tail = r.finish()?;
            if !tail.is_empty() {
                flushed_text.push_str(&String::from_utf8_lossy(&tail));
            }
        }
        if !flushed_text.is_empty() {
            let ev = serde_json::json!({
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": flushed_text}}]
            });
            out.extend_from_slice(&format_sse_item(&SseItem::Event {
                event: None,
                data: ev.to_string(),
                id: None,
                retry: None,
            }));
        }
        for ((ci, field), r) in &mut self.reasoning_restorers {
            let tail = r.finish()?;
            if !tail.is_empty() {
                let mut delta = serde_json::Map::new();
                delta.insert(
                    (*field).to_string(),
                    serde_json::Value::String(String::from_utf8_lossy(&tail).into_owned()),
                );
                let ev = serde_json::json!({
                    "object": "chat.completion.chunk",
                    "choices": [{"index": *ci, "delta": serde_json::Value::Object(delta)}]
                });
                out.extend_from_slice(&format_sse_item(&SseItem::Event {
                    event: None,
                    data: ev.to_string(),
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
                SseItem::Comment(_) => {
                    out.extend_from_slice(&format_sse_item(&item));
                }
                SseItem::Event {
                    event,
                    data,
                    id,
                    retry,
                } => {
                    if data.trim() == "[DONE]" || self.map.is_empty() {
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

                    if let Some(choices) = val.get_mut("choices").and_then(|c| c.as_array_mut()) {
                        for ch in choices.iter_mut() {
                            let c_idx = ch.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                            let finish_reason = ch.get("finish_reason").and_then(|v| v.as_str()).map(str::to_string);

                            if let Some(delta) = ch.get_mut("delta") {
                                if let Some(txt) = delta.get("content").and_then(|v| v.as_str()) {
                                    if !self.content_restorers.contains_key(&c_idx)
                                        && self.total_channels() >= self.max_channels
                                    {
                                        return Err(MaskdError::PayloadTooLarge(format!(
                                            "chat stream channel count exceeds limit {}",
                                            self.max_channels
                                        )));
                                    }
                                    let restorer = self.content_restorers.entry(c_idx).or_insert_with(|| {
                                        StreamRestorer::new(self.map.clone(), RestoreChannelMode::PlainText)
                                    });
                                    let mut bytes = restorer.push_bytes(txt.as_bytes())?;
                                    if finish_reason.is_some() {
                                        bytes.extend_from_slice(&restorer.finish()?);
                                    }
                                    delta["content"] = serde_json::Value::String(
                                        String::from_utf8_lossy(&bytes).into_owned(),
                                    );
                                }
                                for field in ["reasoning_content", "reasoning"] {
                                    if let Some(rtxt) = delta.get(field).and_then(|v| v.as_str()) {
                                        if !self.reasoning_restorers.contains_key(&(c_idx, field))
                                            && self.total_channels() >= self.max_channels
                                        {
                                            return Err(MaskdError::PayloadTooLarge(format!(
                                                "chat stream channel count exceeds limit {}",
                                                self.max_channels
                                            )));
                                        }
                                        let restorer = self
                                            .reasoning_restorers
                                            .entry((c_idx, field))
                                            .or_insert_with(|| {
                                                StreamRestorer::new(
                                                    self.map.clone(),
                                                    RestoreChannelMode::PlainText,
                                                )
                                            });
                                        let mut bytes = restorer.push_bytes(rtxt.as_bytes())?;
                                        if finish_reason.is_some() {
                                            bytes.extend_from_slice(&restorer.finish()?);
                                        }
                                        delta[field] = serde_json::Value::String(
                                            String::from_utf8_lossy(&bytes).into_owned(),
                                        );
                                    }
                                }
                                if let Some(tcs) = delta.get_mut("tool_calls").and_then(|v| v.as_array_mut()) {
                                    for tc in tcs.iter_mut() {
                                        let tc_idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                                        if let Some(args) = tc.get("function").and_then(|f| f.get("arguments")).and_then(|a| a.as_str()) {
                                            match self.tool_mode {
                                                ToolArgsRestoreMode::StreamingEscape => {
                                                    if !self.tool_stream_restorers.contains_key(&(c_idx, tc_idx))
                                                        && self.total_channels() >= self.max_channels
                                                    {
                                                        return Err(MaskdError::PayloadTooLarge(format!(
                                                            "chat stream channel count exceeds limit {}",
                                                            self.max_channels
                                                        )));
                                                    }
                                                    let r = self
                                                        .tool_stream_restorers
                                                        .entry((c_idx, tc_idx))
                                                        .or_insert_with(|| {
                                                            StreamRestorer::new_with_capability(
                                                                self.map.clone(),
                                                                RestoreChannelMode::JsonStringContent,
                                                                RestoreCapability::ExecutableTool,
                                                            )
                                                        });
                                                    let mut b = r.push_bytes(args.as_bytes())?;
                                                    if finish_reason.is_some() {
                                                        b.extend_from_slice(&r.finish()?);
                                                    }
                                                    tc["function"]["arguments"] = serde_json::Value::String(
                                                        String::from_utf8_lossy(&b).into_owned(),
                                                    );
                                                }
                                                ToolArgsRestoreMode::BufferedValidate => {
                                                    if !self.tool_buffers.contains_key(&(c_idx, tc_idx))
                                                        && self.total_channels() >= self.max_channels
                                                    {
                                                        return Err(MaskdError::PayloadTooLarge(format!(
                                                            "chat stream channel count exceeds limit {}",
                                                            self.max_channels
                                                        )));
                                                    }
                                                    let cur_bytes: usize =
                                                        self.tool_buffers.values().map(String::len).sum();
                                                    if cur_bytes.saturating_add(args.len())
                                                        > self.max_buffer_bytes
                                                    {
                                                        return Err(MaskdError::PayloadTooLarge(format!(
                                                            "chat stream tool args buffer exceeds limit {} bytes",
                                                            self.max_buffer_bytes
                                                        )));
                                                    }
                                                    self.tool_buffers
                                                        .entry((c_idx, tc_idx))
                                                        .or_default()
                                                        .push_str(args);
                                                    tc["function"]["arguments"] = serde_json::Value::String(String::new());
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Drain held-back content, reasoning & buffered tools on finish_reason
                            if finish_reason.is_some() {
                                if let Some(r) = self.content_restorers.get_mut(&c_idx) {
                                    let tail = r.finish()?;
                                    if !tail.is_empty() {
                                        let existing = ch["delta"]["content"].as_str().unwrap_or("");
                                        ch["delta"]["content"] = serde_json::Value::String(format!(
                                            "{existing}{}",
                                            String::from_utf8_lossy(&tail)
                                        ));
                                    }
                                }
                                for field in ["reasoning_content", "reasoning"] {
                                    if let Some(r) = self.reasoning_restorers.get_mut(&(c_idx, field)) {
                                        let tail = r.finish()?;
                                        if !tail.is_empty() {
                                            let existing = ch["delta"][field].as_str().unwrap_or("");
                                            ch["delta"][field] = serde_json::Value::String(format!(
                                                "{existing}{}",
                                                String::from_utf8_lossy(&tail)
                                            ));
                                        }
                                    }
                                }
                                if self.tool_mode == ToolArgsRestoreMode::BufferedValidate {
                                    let keys: Vec<(usize, usize)> = self
                                        .tool_buffers
                                        .keys()
                                        .copied()
                                        .filter(|(ci, _)| *ci == c_idx)
                                        .collect();
                                    for (ci, ti) in keys {
                                        if let Some(raw_args) = self.tool_buffers.remove(&(ci, ti)) {
                                            let restored = restore_tool_args_json(&raw_args, &self.map)?;
                                            let flush_ev = serde_json::json!({
                                                "object": "chat.completion.chunk",
                                                "choices": [{
                                                    "index": ci,
                                                    "delta": {
                                                        "tool_calls": [{
                                                            "index": ti,
                                                            "function": {"arguments": restored}
                                                        }]
                                                    }
                                                }]
                                            });
                                            out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                                event: None,
                                                data: flush_ev.to_string(),
                                                id: None,
                                                retry: None,
                                            }));
                                        }
                                    }
                                } else {
                                    let keys: Vec<(usize, usize)> = self
                                        .tool_stream_restorers
                                        .keys()
                                        .copied()
                                        .filter(|(ci, _)| *ci == c_idx)
                                        .collect();
                                    for (ci, ti) in keys {
                                        if let Some(mut r) = self.tool_stream_restorers.remove(&(ci, ti)) {
                                            let tail = r.finish()?;
                                            if !tail.is_empty() {
                                                let flush_ev = serde_json::json!({
                                                    "object": "chat.completion.chunk",
                                                    "choices": [{
                                                        "index": ci,
                                                        "delta": {
                                                            "tool_calls": [{
                                                                "index": ti,
                                                                "function": {"arguments": String::from_utf8_lossy(&tail)}
                                                            }]
                                                        }
                                                    }]
                                                });
                                                out.extend_from_slice(&format_sse_item(&SseItem::Event {
                                                    event: None,
                                                    data: flush_ev.to_string(),
                                                    id: None,
                                                    retry: None,
                                                }));
                                            }
                                        }
                                    }
                                }
                            }
                        }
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
        let _ = &self.buffered_events;
        Ok(out)
    }
}
