//! OpenAI Responses WebSocket mode (`GET /v1/responses` Upgrade) state machine:
//! - Per-`stream_id` and `response_id` multiplexed channel management
//! - Full scan + commit barrier on `response.create`, `generate:false` warmup, and `response.steer`
//! - Locked Mid-Turn Steering contract (`previous_response_id` targeting, `accepted` staging,
//!   successor `response.created` commit, `incomplete/steered` parent retention).

use crate::openai_responses::{OpenAiResponsesAdapter, OpenAiResponsesSseRestorer};
use crate::splicer::JsonScanLimits;
use crate::{apply_rewrite_plan, ExtractedRequest};
use bytes::Bytes;
use maskd_core::{MaskdError, Result, ToolArgsRestoreMode};
use maskd_vault::{AuthorizedRestoreMap, RestoreChannelMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WsPingPongControl {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WsCancelControl {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream_id: Option<String>,
}

fn validate_ws_identifier(val: &str, field: &'static str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(MaskdError::BadRequest {
            code: "maskd_invalid_ws_control_event",
            message: format!("invalid identifier in WS control field '{field}'"),
            field_location: Some(format!("/{field}")),
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum WsClientEvent {
    /// `response.create` (including `generate: false` warmup)
    ResponseCreate {
        stream_id: String,
        extracted: ExtractedRequest,
        raw_bytes: Bytes,
    },
    /// `response.steer` targeting an in-flight `previous_response_id`
    ResponseSteer {
        target_response_id: String,
        extracted: ExtractedRequest,
        raw_bytes: Bytes,
    },
    /// Harmless control event (e.g. ping / cancel) allowed without text payload
    ControlPassthrough(Bytes),
}

#[derive(Debug, Clone)]
pub enum WsSessionAction {
    ForwardMasked(Bytes),
}

struct PendingSteer {
    target_response_id: String,
    restore_map: AuthorizedRestoreMap,
    authorized_entry_ids: Vec<Uuid>,
    accepted: bool,
}

/// Manages per-connection multiplexing, active response restore maps, and steering state.
pub struct ResponsesWsMux {
    tool_mode: ToolArgsRestoreMode,
    max_event_bytes: usize,
    max_channels: usize,
    /// Active restorers keyed by `stream_id` (or `response_id`)
    stream_restorers: HashMap<String, OpenAiResponsesSseRestorer>,
    stream_entries: HashMap<String, (AuthorizedRestoreMap, Vec<Uuid>)>,
    response_to_stream: HashMap<String, String>,
    /// Maps `response_id -> (AuthorizedRestoreMap, authorized_entry_ids)` for lineage & steering
    response_lineages: HashMap<String, (AuthorizedRestoreMap, Vec<Uuid>)>,
    pending_steers: Vec<PendingSteer>,
}

/// `(restored_frame_json, optional_new_lineage_id_and_parent)`.
pub type WsUpstreamProcessResult = (String, Option<(String, Option<String>)>);

impl ResponsesWsMux {
    pub fn new(tool_mode: ToolArgsRestoreMode) -> Self {
        Self::with_limits(tool_mode, 1024 * 1024, 256)
    }

    pub fn with_limits(
        tool_mode: ToolArgsRestoreMode,
        max_event_bytes: usize,
        max_channels: usize,
    ) -> Self {
        Self {
            tool_mode,
            max_event_bytes: max_event_bytes.max(1024),
            max_channels: max_channels.max(1),
            stream_restorers: HashMap::new(),
            stream_entries: HashMap::new(),
            response_to_stream: HashMap::new(),
            response_lineages: HashMap::new(),
            pending_steers: Vec::new(),
        }
    }

    /// Classify and extract a client->upstream WebSocket JSON text frame.
    /// Rejects unknown payload-bearing event types and strips/rejects unknown fields
    /// on control events (fail-closed, never blind-tunnel).
    pub fn parse_client_frame(raw_text: &str, limits: &JsonScanLimits) -> Result<WsClientEvent> {
        let val: serde_json::Value = serde_json::from_str(raw_text).map_err(|e| MaskdError::BadRequest {
            code: "maskd_invalid_json",
            message: format!("invalid WS frame JSON: {e}"),
            field_location: None,
        })?;
        let ev_type = val
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MaskdError::BadRequest {
                code: "maskd_invalid_ws_event",
                message: "WS event missing 'type'".into(),
                field_location: Some("/type".into()),
            })?;

        let raw_bytes = Bytes::copy_from_slice(raw_text.as_bytes());
        match ev_type {
            "response.create" => {
                let stream_id = val
                    .get("stream_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                validate_ws_identifier(&stream_id, "stream_id")?;
                let extracted = OpenAiResponsesAdapter::extract(&raw_bytes, limits)?;
                Ok(WsClientEvent::ResponseCreate {
                    stream_id,
                    extracted,
                    raw_bytes,
                })
            }
            "response.steer" => {
                let target_response_id = val
                    .get("previous_response_id")
                    .or_else(|| val.get("response_id"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| MaskdError::BadRequest {
                        code: "maskd_invalid_ws_steer",
                        message: "response.steer requires previous_response_id".into(),
                        field_location: Some("/previous_response_id".into()),
                    })?
                    .to_string();
                let mut extracted = OpenAiResponsesAdapter::extract(&raw_bytes, limits)?;
                extracted.previous_response_id = Some(target_response_id.clone());
                Ok(WsClientEvent::ResponseSteer {
                    target_response_id,
                    extracted,
                    raw_bytes,
                })
            }
            "ping" | "pong" => {
                let ctrl: WsPingPongControl = serde_json::from_str(raw_text).map_err(|e| {
                    MaskdError::BadRequest {
                        code: "maskd_invalid_ws_control_event",
                        message: format!("WS {ev_type} control frame contains disallowed fields: {e}"),
                        field_location: None,
                    }
                })?;
                if let Some(eid) = &ctrl.event_id {
                    validate_ws_identifier(eid, "event_id")?;
                }
                let canonical = serde_json::to_vec(&ctrl)
                    .map(Bytes::from)
                    .map_err(|e| MaskdError::Internal(format!("serialize ws control: {e}")))?;
                Ok(WsClientEvent::ControlPassthrough(canonical))
            }
            "response.cancel" => {
                let ctrl: WsCancelControl = serde_json::from_str(raw_text).map_err(|e| {
                    MaskdError::BadRequest {
                        code: "maskd_invalid_ws_control_event",
                        message: format!("WS response.cancel frame contains disallowed fields: {e}"),
                        field_location: None,
                    }
                })?;
                if let Some(eid) = &ctrl.event_id {
                    validate_ws_identifier(eid, "event_id")?;
                }
                if let Some(rid) = &ctrl.response_id {
                    validate_ws_identifier(rid, "response_id")?;
                }
                if let Some(sid) = &ctrl.stream_id {
                    validate_ws_identifier(sid, "stream_id")?;
                }
                let canonical = serde_json::to_vec(&ctrl)
                    .map(Bytes::from)
                    .map_err(|e| MaskdError::Internal(format!("serialize ws cancel: {e}")))?;
                Ok(WsClientEvent::ControlPassthrough(canonical))
            }
            other => Err(MaskdError::BadRequest {
                code: "maskd_unsupported_ws_event",
                message: format!("unsupported WS event type '{other}'"),
                field_location: Some("/type".into()),
            }),
        }
    }

    pub fn has_active_stream(&self, stream_id: &str) -> bool {
        self.stream_restorers.contains_key(stream_id) || self.stream_entries.contains_key(stream_id)
    }

    pub fn resolve_stream_id(
        &self,
        stream_id: Option<&str>,
        response_id: Option<&str>,
    ) -> Option<String> {
        if let Some(sid) = stream_id {
            return Some(sid.to_string());
        }
        if let Some(rid) = response_id
            && let Some(sid) = self.response_to_stream.get(rid)
        {
            return Some(sid.clone());
        }
        None
    }

    pub fn finish_stream(&mut self, stream_id: &str) {
        self.stream_restorers.remove(stream_id);
        self.stream_entries.remove(stream_id);
        self.response_to_stream.retain(|_, sid| sid != stream_id);
    }

    /// Register a newly masked `response.create` stream before sending upstream.
    /// Rejects duplicate active `stream_id` to prevent concurrent stream hijacking.
    pub fn register_create(
        &mut self,
        stream_id: &str,
        restore_map: AuthorizedRestoreMap,
        authorized_entry_ids: Vec<Uuid>,
    ) -> Result<()> {
        if self.has_active_stream(stream_id) {
            return Err(MaskdError::BadRequest {
                code: "maskd_duplicate_stream_id",
                message: format!("stream_id '{stream_id}' already has an active stream"),
                field_location: Some("/stream_id".into()),
            });
        }
        self.stream_entries
            .insert(stream_id.to_string(), (restore_map.clone(), authorized_entry_ids));
        self.stream_restorers.insert(
            stream_id.to_string(),
            OpenAiResponsesSseRestorer::with_limits(
                restore_map,
                self.tool_mode,
                self.max_event_bytes,
                self.max_channels,
            ),
        );
        Ok(())
    }

    /// Register a masked `response.steer` targeting `target_response_id`.
    pub fn register_steer(
        &mut self,
        target_response_id: String,
        restore_map: AuthorizedRestoreMap,
        authorized_entry_ids: Vec<Uuid>,
    ) {
        self.pending_steers.push(PendingSteer {
            target_response_id,
            restore_map,
            authorized_entry_ids,
            accepted: false,
        });
    }

    pub fn inherited_entries_for(&self, response_id: &str) -> Vec<Uuid> {
        self.response_lineages
            .get(response_id)
            .map(|(_, ids)| ids.clone())
            .unwrap_or_default()
    }

    /// Process an upstream->client WS JSON frame: enforces steering lifecycle & restores content.
    pub fn process_upstream_frame(&mut self, raw_text: &str) -> Result<WsUpstreamProcessResult> {
        let mut val: serde_json::Value = serde_json::from_str(raw_text).map_err(|e| {
            MaskdError::UpstreamError(format!("invalid upstream WS frame JSON: {e}"))
        })?;
        let ev_type = val
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let stream_id = val
            .get("stream_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let resp_id = val
            .get("response")
            .and_then(|r| r.get("id"))
            .or_else(|| val.get("response_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        // Steering lifecycle transitions
        if ev_type == "response.steer.accepted" {
            if let Some(target_id) = val
                .get("previous_response_id")
                .or_else(|| val.get("target_response_id"))
                .and_then(|v| v.as_str())
                && let Some(ps) = self
                    .pending_steers
                    .iter_mut()
                    .find(|p| p.target_response_id == target_id && !p.accepted)
                {
                    ps.accepted = true;
                }
        } else if ev_type == "response.steer.rejected" || ev_type == "error" {
            // Restore any aliases inside error/required_input echo using latest active map
            if let Some(ps) = self.pending_steers.last() {
                ps.restore_map.restore_json_value(&mut val)?;
            } else if let Some(sid) = &stream_id
                && let Some(rest) = self.stream_restorers.get(sid) {
                    let _ = rest;
                }
            if ev_type == "response.steer.rejected" && !self.pending_steers.is_empty() {
                self.pending_steers.pop();
            }
            return Ok((val.to_string(), None));
        }

        let mut new_lineage_to_commit: Option<(String, Option<String>)> = None;

        if ev_type == "response.created"
            && let Some(rid) = &resp_id {
                let parent_id = val
                    .get("response")
                    .and_then(|r| r.get("previous_response_id"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                // Commit point for an accepted steer!
                if let Some(pos) = self.pending_steers.iter().position(|p| {
                    p.accepted
                        && (parent_id.as_deref() == Some(p.target_response_id.as_str())
                            || parent_id.is_none())
                }) {
                    let ps = self.pending_steers.remove(pos);
                    let sid = stream_id.clone().unwrap_or_else(|| rid.clone());
                    self.response_to_stream.insert(rid.clone(), sid.clone());
                    self.response_lineages
                        .insert(rid.clone(), (ps.restore_map.clone(), ps.authorized_entry_ids));
                    self.stream_restorers.insert(
                        sid,
                        OpenAiResponsesSseRestorer::with_limits(
                            ps.restore_map,
                            self.tool_mode,
                            self.max_event_bytes,
                            self.max_channels,
                        ),
                    );
                    new_lineage_to_commit = Some((rid.clone(), parent_id));
                } else {
                    let sid = stream_id.clone().unwrap_or_else(|| "default".to_string());
                    self.response_to_stream.insert(rid.clone(), sid.clone());
                    if let Some((rmap, eids)) = self.stream_entries.get(&sid).cloned() {
                        self.response_lineages.insert(rid.clone(), (rmap, eids));
                    }
                    new_lineage_to_commit = Some((rid.clone(), parent_id));
                }
            }

        // Lookup restorer for this event
        let key = stream_id
            .clone()
            .or_else(|| {
                resp_id
                    .as_ref()
                    .and_then(|r| self.response_to_stream.get(r).cloned())
            })
            .unwrap_or_else(|| "default".to_string());

        if let Some(restorer) = self.stream_restorers.get_mut(&key) {
            let mut scratch = Vec::new();
            restorer.restore_single_event_value(&mut val, &mut scratch)?;
        }

        if let Some(req_in) = val.get_mut("required_input") {
            if let Some(rid) = &resp_id {
                if let Some((map, _)) = self.response_lineages.get(rid) {
                    map.restore_json_value(req_in)?;
                }
            } else if let Some(ps) = self.pending_steers.last() {
                ps.restore_map.restore_json_value(req_in)?;
            }
        }

        // Preserve parent lineage if source response ends as incomplete/steered
        if ev_type == "response.incomplete"
            && let Some(rid) = &resp_id
                && let Some(msg) = val.get("response").and_then(|r| r.get("incomplete_details")).and_then(|d| d.get("reason")).and_then(|s| s.as_str())
                    && msg == "steered" {
                        // Keep lineage intact for successor steer
                        let _ = rid;
                    }

        let _ = RestoreChannelMode::PlainText;
        let _ = apply_rewrite_plan;
        Ok((val.to_string(), new_lineage_to_commit))
    }
}
