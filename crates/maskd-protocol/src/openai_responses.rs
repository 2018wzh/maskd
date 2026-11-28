//! OpenAI Responses HTTP/SSE protocol adapter (`POST /v1/responses` & `/v1/responses/compact`).

use crate::splicer::{extract_nested_json_units, scan_json_document, JsonScanLimits};
use crate::sse::{format_sse_item, IncrementalSseParser, SseItem};
use crate::{DirectSpanTarget, ExtractedRequest, NestedJsonTarget, RewritePlan};
use bytes::Bytes;
use maskd_core::{CoverageReport, CoverageStatus, MaskdError, Result, ScanUnit, ToolArgsRestoreMode};
use maskd_vault::{AuthorizedRestoreMap, RestoreCapability, RestoreChannelMode, StreamRestorer};
use std::collections::HashMap;

pub struct OpenAiResponsesAdapter;

impl OpenAiResponsesAdapter {
    pub fn extract(raw: &Bytes, limits: &JsonScanLimits) -> Result<ExtractedRequest> {
        let doc = scan_json_document(raw, limits)?;
        // Reject unsupported background generation lifecycle in v1 (structural check prevents whitespace bypass)
        if doc.top_level_bool("background") == Some(true)
            || doc.bool_at("/response/background") == Some(true)
        {
            return Err(MaskdError::BadRequest {
                code: "maskd_unsupported_mode",
                message: "background:true generation mode is not supported".into(),
                field_location: Some("/background".into()),
            });
        }

        let is_stream = doc.top_level_bool("stream").unwrap_or(false)
            || doc.bool_at("/response/stream").unwrap_or(false);
        let mut units = Vec::new();
        let mut direct = Vec::new();
        let mut nested_json = Vec::new();
        let mut coverage = CoverageReport::default();
        let mut has_media = false;
        let mut has_opaque = false;
        let mut has_ext_ref = false;
        let mut previous_response_id = None;
        let mut prompt_cache_key = None;
        let mut metadata_user_id = None;

        for loc in doc.strings {
            let p = loc.pointer.as_str();
            let rel_p = p.strip_prefix("/response").unwrap_or(p);
            let leaf = rel_p.rsplit('/').next().unwrap_or("");
            if rel_p == "/previous_response_id" {
                previous_response_id = Some(loc.decoded.to_string());
                continue;
            }
            if rel_p == "/prompt_cache_key" {
                prompt_cache_key = Some(loc.decoded.to_string());
                continue;
            }
            if rel_p == "/user" || rel_p == "/metadata/user_id" {
                metadata_user_id = Some(loc.decoded.to_string());
                continue;
            }
            if rel_p == "/client_metadata/session_id" || rel_p == "/client_metadata/thread_id" {
                if metadata_user_id.is_none() {
                    metadata_user_id = Some(loc.decoded.to_string());
                }
                continue;
            }
            if matches!(
                rel_p,
                "/client_metadata/turn_id"
                    | "/client_metadata/root_turn_id"
                    | "/client_metadata/x-codex-window-id"
                    | "/client_metadata/x-codex-installation-id"
            ) {
                continue;
            }
            if rel_p.ends_with("/encrypted_content") || rel_p.ends_with("/signature") {
                has_opaque = true;
                coverage.opaque_bytes += loc.decoded.len() as u64;
                continue;
            }
            if rel_p.ends_with("/image_url")
                || rel_p.contains("/image_url/")
                || rel_p.ends_with("/file_data")
                || rel_p.contains("/input_audio/")
            {
                has_media = true;
                coverage.media_bytes += loc.decoded.len() as u64;
                continue;
            }
            if rel_p.ends_with("/file_id") || rel_p.ends_with("/file_url") {
                has_ext_ref = true;
                coverage.external_reference_count += 1;
                continue;
            }

            if (rel_p.starts_with("/input/")
                && (rel_p.ends_with("/arguments")
                    || rel_p.ends_with("/output")
                    || rel_p.ends_with("/input")))
                && loc.decoded.trim_start().starts_with('{')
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
            }

            let is_top_control = matches!(
                rel_p,
                "/model"
                    | "/type"
                    | "/stream_id"
                    | "/service_tier"
                    | "/truncation"
                    | "/tool_choice"
                    | "/tool_choice/type"
                    | "/tool_choice/name"
                    | "/reasoning/effort"
                    | "/reasoning/summary"
                    | "/text/format/type"
                    | "/text/format/name"
            ) || rel_p.starts_with("/include/");

            let is_struct_control = matches!(
                leaf,
                "type"
                    | "role"
                    | "id"
                    | "call_id"
                    | "item_id"
                    | "response_id"
                    | "status"
                    | "detail"
                    | "format"
                    | "encoding"
                    | "mime_type"
                    | "media_type"
                    | "effort"
                    | "summary"
            ) || ((rel_p.starts_with("/tools/") || rel_p.starts_with("/input/"))
                && leaf == "name");

            let is_schema_keyword = (rel_p.starts_with("/tools/")
                || rel_p.starts_with("/text/format/"))
                && (matches!(
                    leaf,
                    "type" | "format" | "$ref" | "$schema" | "additionalProperties"
                ) || rel_p.contains("/required/"));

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

        coverage.status = Some(if has_media || has_opaque || has_ext_ref {
            if has_media {
                coverage.coverage_reasons.push("media_passthrough".into());
            }
            if has_opaque {
                coverage
                    .coverage_reasons
                    .push("encrypted_reasoning_passthrough".into());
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
            previous_response_id,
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

    /// Restore non-streaming Responses JSON and extract `(response_id, restored_bytes)`.
    pub fn restore_non_stream(
        body: &[u8],
        map: &AuthorizedRestoreMap,
    ) -> Result<(Bytes, Option<String>)> {
        let mut val: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
            maskd_core::MaskdError::UpstreamError(format!("invalid responses json: {e}"))
        })?;
        let resp_id = val.get("id").and_then(|v| v.as_str()).map(str::to_string);
        if !map.is_empty() {
            restore_response_object(&mut val, map)?;
        }
        let bytes = serde_json::to_vec(&val)
            .map(Bytes::from)
            .map_err(|e| MaskdError::Internal(format!("re-encode responses json: {e}")))?;
        Ok((bytes, resp_id))
    }
}

pub fn restore_response_object(
    val: &mut serde_json::Value,
    map: &AuthorizedRestoreMap,
) -> Result<()> {
    if let Some(arr) = val.get_mut("output").and_then(|o| o.as_array_mut()) {
        for item in arr.iter_mut() {
            let itype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match itype {
                "message" => {
                    if let Some(parts) = item.get_mut("content").and_then(|c| c.as_array_mut()) {
                        for p in parts.iter_mut() {
                            for key in ["text", "refusal"] {
                                if let Some(t) = p.get(key).and_then(|v| v.as_str()) {
                                    let r = map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                                    p[key] = serde_json::Value::String(r);
                                }
                            }
                        }
                    }
                }
                "function_call" => {
                    if let Some(args) = item.get("arguments").and_then(|v| v.as_str()) {
                        let r = restore_json_or_content_with_cap(
                            args,
                            map,
                            RestoreCapability::ExecutableTool,
                        )?;
                        item["arguments"] = serde_json::Value::String(r);
                    }
                }
                "custom_tool_call" => {
                    if let Some(inp) = item.get("input").and_then(|v| v.as_str()) {
                        let r = if inp.trim_start().starts_with('{') {
                            if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(inp) {
                                map.restore_json_value_with_cap(
                                    &mut parsed,
                                    RestoreCapability::ExecutableTool,
                                )?;
                                parsed.to_string()
                            } else {
                                map.restore_whole_str_with_cap(
                                    inp,
                                    RestoreChannelMode::PlainText,
                                    RestoreCapability::ExecutableTool,
                                )?
                            }
                        } else {
                            map.restore_whole_str_with_cap(
                                inp,
                                RestoreChannelMode::PlainText,
                                RestoreCapability::ExecutableTool,
                            )?
                        };
                        item["input"] = serde_json::Value::String(r);
                    }
                }
                "local_shell_call" | "shell_call" => {
                    if let Some(action) = item.get_mut("action") {
                        for arr_key in ["command", "commands"] {
                            if let Some(cmds) = action.get_mut(arr_key).and_then(|c| c.as_array_mut()) {
                                for cmd in cmds.iter_mut() {
                                    if let Some(s) = cmd.as_str() {
                                        let r = map.restore_whole_str_with_cap(
                                            s,
                                            RestoreChannelMode::PlainText,
                                            RestoreCapability::ExecutableShell,
                                        )?;
                                        *cmd = serde_json::Value::String(r);
                                    }
                                }
                            }
                        }
                        if let Some(wd) = action.get("working_directory").and_then(|v| v.as_str()) {
                            let r = map.restore_whole_str_with_cap(
                                wd,
                                RestoreChannelMode::PlainText,
                                RestoreCapability::ExecutableShell,
                            )?;
                            action["working_directory"] = serde_json::Value::String(r);
                        }
                    }
                }
                _ => {
                    // Preserve `encrypted_content` and opaque items untouched; restore plain summary/content text
                    for arr_key in ["summary", "content"] {
                        if let Some(arr) = item.get_mut(arr_key).and_then(|s| s.as_array_mut()) {
                            for entry in arr {
                                if let Some(t) = entry.get("text").and_then(|v| v.as_str()) {
                                    let r = map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                                    entry["text"] = serde_json::Value::String(r);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(ot) = val.get("output_text").and_then(|v| v.as_str()) {
        let r = map.restore_whole_str(ot, RestoreChannelMode::PlainText)?;
        val["output_text"] = serde_json::Value::String(r);
    }
    Ok(())
}

fn restore_json_or_content_with_cap(
    raw: &str,
    map: &AuthorizedRestoreMap,
    cap: RestoreCapability,
) -> Result<String> {
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(raw) {
        map.restore_json_value_with_cap(&mut parsed, cap)?;
        Ok(parsed.to_string())
    } else {
        map.restore_whole_str_with_cap(raw, RestoreChannelMode::JsonStringContent, cap)
    }
}

/// Stateful per-item SSE restorer for OpenAI Responses API.
pub struct OpenAiResponsesSseRestorer {
    parser: IncrementalSseParser,
    map: AuthorizedRestoreMap,
    tool_mode: ToolArgsRestoreMode,
    max_channels: usize,
    max_buffer_bytes: usize,
    text_restorers: HashMap<(String, usize), StreamRestorer>,
    args_restorers: HashMap<String, StreamRestorer>,
    args_buffers: HashMap<String, String>,
    custom_input_restorers: HashMap<String, StreamRestorer>,
    aux_restorers: HashMap<(&'static str, String, usize), StreamRestorer>,
    pub observed_response_id: Option<String>,
    pending_response_id: Option<String>,
}

impl OpenAiResponsesSseRestorer {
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
            text_restorers: HashMap::new(),
            args_restorers: HashMap::new(),
            args_buffers: HashMap::new(),
            custom_input_restorers: HashMap::new(),
            aux_restorers: HashMap::new(),
            observed_response_id: None,
            pending_response_id: None,
        }
    }

    fn total_channels(&self) -> usize {
        self.text_restorers.len()
            + self.args_restorers.len()
            + self.args_buffers.len()
            + self.custom_input_restorers.len()
            + self.aux_restorers.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        let args_buf: usize = self.args_buffers.values().map(String::len).sum();
        self.parser.buffered_bytes() + args_buf + self.total_channels().saturating_mul(256)
    }

    pub fn take_uncommitted_response_id(&mut self) -> Option<String> {
        self.pending_response_id.take()
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        let items = self.parser.push(chunk)?;
        self.process_items(items)
    }

    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let items = self.parser.finish()?;
        self.process_items(items)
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

                    let mut pre_flush = Vec::new();
                    self.restore_single_event_value(&mut val, &mut pre_flush)?;
                    out.extend_from_slice(&pre_flush);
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

    fn restore_aux_delta(
        &mut self,
        kind: &'static str,
        item_id: String,
        idx: usize,
        delta: &str,
    ) -> Result<String> {
        let key = (kind, item_id, idx);
        if !self.aux_restorers.contains_key(&key) && self.total_channels() >= self.max_channels {
            return Err(MaskdError::PayloadTooLarge(format!(
                "responses stream channel count exceeds limit {}",
                self.max_channels
            )));
        }
        let r = self
            .aux_restorers
            .entry(key)
            .or_insert_with(|| StreamRestorer::new(self.map.clone(), RestoreChannelMode::PlainText));
        let b = r.push_bytes(delta.as_bytes())?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn flush_aux_done(
        &mut self,
        kind: &'static str,
        delta_ev_type: &str,
        idx_field: &str,
        val: &mut serde_json::Value,
        text_field: &str,
        extra_flush_sse: &mut Vec<u8>,
    ) -> Result<()> {
        let item_id = val
            .get("item_id")
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_string();
        let idx = val.get(idx_field).and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        if let Some(mut r) = self.aux_restorers.remove(&(kind, item_id.clone(), idx)) {
            let tail = r.finish()?;
            if !tail.is_empty() {
                let mut flush = serde_json::json!({
                    "type": delta_ev_type,
                    "item_id": item_id,
                    "delta": String::from_utf8_lossy(&tail)
                });
                flush[idx_field] = serde_json::json!(idx);
                extra_flush_sse.extend_from_slice(&format_sse_item(&SseItem::Event {
                    event: Some(delta_ev_type.into()),
                    data: flush.to_string(),
                    id: None,
                    retry: None,
                }));
            }
        }
        if let Some(t) = val.get(text_field).and_then(|v| v.as_str()) {
            let r = self.map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
            val[text_field] = serde_json::Value::String(r);
        }
        Ok(())
    }

    /// Also reusable by WebSocket adapter for Responses server events.
    pub fn restore_single_event_value(
        &mut self,
        val: &mut serde_json::Value,
        extra_flush_sse: &mut Vec<u8>,
    ) -> Result<()> {
        let ev_type = val
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if let Some(rid) = val
            .get("response")
            .and_then(|r| r.get("id"))
            .and_then(|v| v.as_str())
            && self.observed_response_id.as_deref() != Some(rid)
        {
            self.observed_response_id = Some(rid.to_string());
            self.pending_response_id = Some(rid.to_string());
        }

        if self.map.is_empty() {
            return Ok(());
        }

        match ev_type.as_str() {
            "response.output_text.delta" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let c_idx = val.get("content_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    let key = (item_id, c_idx);
                    if !self.text_restorers.contains_key(&key)
                        && self.total_channels() >= self.max_channels
                    {
                        return Err(MaskdError::PayloadTooLarge(format!(
                            "responses stream channel count exceeds limit {}",
                            self.max_channels
                        )));
                    }
                    let r = self
                        .text_restorers
                        .entry(key)
                        .or_insert_with(|| {
                            StreamRestorer::new(self.map.clone(), RestoreChannelMode::PlainText)
                        });
                    let b = r.push_bytes(d.as_bytes())?;
                    val["delta"] =
                        serde_json::Value::String(String::from_utf8_lossy(&b).into_owned());
                }
            }
            "response.output_text.done" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let c_idx = val.get("content_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(mut r) = self.text_restorers.remove(&(item_id.clone(), c_idx)) {
                    let tail = r.finish()?;
                    if !tail.is_empty() {
                        let flush = serde_json::json!({
                            "type": "response.output_text.delta",
                            "item_id": item_id,
                            "content_index": c_idx,
                            "delta": String::from_utf8_lossy(&tail)
                        });
                        extra_flush_sse.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event: Some("response.output_text.delta".into()),
                            data: flush.to_string(),
                            id: None,
                            retry: None,
                        }));
                    }
                }
                if let Some(t) = val.get("text").and_then(|v| v.as_str()) {
                    let r = self.map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                    val["text"] = serde_json::Value::String(r);
                }
            }
            "response.reasoning_summary_text.delta" => {
                let item_id = val.get("item_id").and_then(|v| v.as_str()).unwrap_or("default").to_string();
                let idx = val.get("summary_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()).map(str::to_string) {
                    val["delta"] = serde_json::Value::String(self.restore_aux_delta("rs", item_id, idx, &d)?);
                }
            }
            "response.reasoning_summary_text.done" => {
                self.flush_aux_done(
                    "rs",
                    "response.reasoning_summary_text.delta",
                    "summary_index",
                    val,
                    "text",
                    extra_flush_sse,
                )?;
            }
            "response.reasoning_text.delta" => {
                let item_id = val.get("item_id").and_then(|v| v.as_str()).unwrap_or("default").to_string();
                let idx = val.get("content_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()).map(str::to_string) {
                    val["delta"] = serde_json::Value::String(self.restore_aux_delta("rt", item_id, idx, &d)?);
                }
            }
            "response.reasoning_text.done" => {
                self.flush_aux_done(
                    "rt",
                    "response.reasoning_text.delta",
                    "content_index",
                    val,
                    "text",
                    extra_flush_sse,
                )?;
            }
            "response.refusal.delta" => {
                let item_id = val.get("item_id").and_then(|v| v.as_str()).unwrap_or("default").to_string();
                let idx = val.get("content_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()).map(str::to_string) {
                    val["delta"] = serde_json::Value::String(self.restore_aux_delta("ref", item_id, idx, &d)?);
                }
            }
            "response.refusal.done" => {
                self.flush_aux_done(
                    "ref",
                    "response.refusal.delta",
                    "content_index",
                    val,
                    "refusal",
                    extra_flush_sse,
                )?;
            }
            "response.function_call_arguments.delta" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("fc0")
                    .to_string();
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    match self.tool_mode {
                        ToolArgsRestoreMode::StreamingEscape => {
                            if !self.args_restorers.contains_key(&item_id)
                                && self.total_channels() >= self.max_channels
                            {
                                return Err(MaskdError::PayloadTooLarge(format!(
                                    "responses stream channel count exceeds limit {}",
                                    self.max_channels
                                )));
                            }
                            let r = self.args_restorers.entry(item_id).or_insert_with(|| {
                                StreamRestorer::new_with_capability(
                                    self.map.clone(),
                                    RestoreChannelMode::JsonStringContent,
                                    RestoreCapability::ExecutableTool,
                                )
                            });
                            let b = r.push_bytes(d.as_bytes())?;
                            val["delta"] = serde_json::Value::String(
                                String::from_utf8_lossy(&b).into_owned(),
                            );
                        }
                        ToolArgsRestoreMode::BufferedValidate => {
                            if !self.args_buffers.contains_key(&item_id)
                                && self.total_channels() >= self.max_channels
                            {
                                return Err(MaskdError::PayloadTooLarge(format!(
                                    "responses stream channel count exceeds limit {}",
                                    self.max_channels
                                )));
                            }
                            let cur_bytes: usize =
                                self.args_buffers.values().map(String::len).sum();
                            if cur_bytes.saturating_add(d.len()) > self.max_buffer_bytes {
                                return Err(MaskdError::PayloadTooLarge(format!(
                                    "responses stream args buffer exceeds limit {} bytes",
                                    self.max_buffer_bytes
                                )));
                            }
                            self.args_buffers.entry(item_id).or_default().push_str(d);
                            val["delta"] = serde_json::Value::String(String::new());
                        }
                    }
                }
            }
            "response.function_call_arguments.done" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("fc0")
                    .to_string();
                if let Some(mut r) = self.args_restorers.remove(&item_id) {
                    let tail = r.finish()?;
                    if !tail.is_empty() {
                        let flush = serde_json::json!({
                            "type": "response.function_call_arguments.delta",
                            "item_id": item_id,
                            "delta": String::from_utf8_lossy(&tail)
                        });
                        extra_flush_sse.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event: Some("response.function_call_arguments.delta".into()),
                            data: flush.to_string(),
                            id: None,
                            retry: None,
                        }));
                    }
                }
                if let Some(buf) = self.args_buffers.remove(&item_id) {
                    let restored_buf = restore_json_or_content_with_cap(
                        &buf,
                        &self.map,
                        RestoreCapability::ExecutableTool,
                    )?;
                    let flush = serde_json::json!({
                        "type": "response.function_call_arguments.delta",
                        "item_id": item_id,
                        "delta": restored_buf
                    });
                    extra_flush_sse.extend_from_slice(&format_sse_item(&SseItem::Event {
                        event: Some("response.function_call_arguments.delta".into()),
                        data: flush.to_string(),
                        id: None,
                        retry: None,
                    }));
                    val["arguments"] = serde_json::Value::String(restored_buf);
                } else if let Some(args) = val.get("arguments").and_then(|v| v.as_str()) {
                    let r = restore_json_or_content_with_cap(
                        args,
                        &self.map,
                        RestoreCapability::ExecutableTool,
                    )?;
                    val["arguments"] = serde_json::Value::String(r);
                }
            }
            "response.custom_tool_call_input.delta" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ctc0")
                    .to_string();
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    if !self.custom_input_restorers.contains_key(&item_id)
                        && self.total_channels() >= self.max_channels
                    {
                        return Err(MaskdError::PayloadTooLarge(format!(
                            "responses stream channel count exceeds limit {}",
                            self.max_channels
                        )));
                    }
                    let r = self
                        .custom_input_restorers
                        .entry(item_id)
                        .or_insert_with(|| {
                            StreamRestorer::new_with_capability(
                                self.map.clone(),
                                RestoreChannelMode::PlainText,
                                RestoreCapability::ExecutableTool,
                            )
                        });
                    let b = r.push_bytes(d.as_bytes())?;
                    val["delta"] =
                        serde_json::Value::String(String::from_utf8_lossy(&b).into_owned());
                }
            }
            "response.custom_tool_call_input.done" => {
                let item_id = val
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ctc0")
                    .to_string();
                if let Some(mut r) = self.custom_input_restorers.remove(&item_id) {
                    let tail = r.finish()?;
                    if !tail.is_empty() {
                        let flush = serde_json::json!({
                            "type": "response.custom_tool_call_input.delta",
                            "item_id": item_id,
                            "delta": String::from_utf8_lossy(&tail)
                        });
                        extra_flush_sse.extend_from_slice(&format_sse_item(&SseItem::Event {
                            event: Some("response.custom_tool_call_input.delta".into()),
                            data: flush.to_string(),
                            id: None,
                            retry: None,
                        }));
                    }
                }
                if let Some(inp) = val.get("input").and_then(|v| v.as_str()) {
                    let r = self.map.restore_whole_str_with_cap(
                        inp,
                        RestoreChannelMode::PlainText,
                        RestoreCapability::ExecutableTool,
                    )?;
                    val["input"] = serde_json::Value::String(r);
                }
            }
            "response.content_part.done" => {
                if let Some(part) = val.get_mut("part") {
                    for key in ["text", "refusal"] {
                        if let Some(t) = part.get(key).and_then(|v| v.as_str()) {
                            let r = self.map.restore_whole_str(t, RestoreChannelMode::PlainText)?;
                            part[key] = serde_json::Value::String(r);
                        }
                    }
                }
            }
            "response.completed" | "response.incomplete" | "response.created" => {
                if let Some(resp) = val.get_mut("response") {
                    restore_response_object(resp, &self.map)?;
                }
            }
            "response.output_item.done" | "response.output_item.added" => {
                if let Some(item) = val.get_mut("item") {
                    let mut tmp = serde_json::json!({ "output": [item.clone()] });
                    restore_response_object(&mut tmp, &self.map)?;
                    if let Some(restored) = tmp.get("output").and_then(|a| a.get(0)) {
                        *item = restored.clone();
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}
