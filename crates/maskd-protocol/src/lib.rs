//! Protocol adapters for OpenAI Chat Completions, OpenAI Responses (HTTP/SSE + WebSocket),
//! and Anthropic Messages, built on zero-copy Byte-Span JSON splicing.

pub mod anthropic;
pub mod gemini;
pub mod openai_chat;
pub mod openai_responses;
pub mod openai_responses_ws;
pub mod splicer;
pub mod sse;

pub use anthropic::{
    AnthropicChatAdapter, AnthropicSseRestorer, SignedThinkingReplay,
    canonical_thinking_fingerprint,
};
pub use gemini::{
    GeminiAdapter, GeminiJsonArrayRestorer, GeminiSseRestorer,
    canonical_gemini_signed_part_fingerprint,
};
pub use openai_chat::{OpenAiChatAdapter, OpenAiChatSseRestorer};
pub use openai_responses::{OpenAiResponsesAdapter, OpenAiResponsesSseRestorer};
pub use openai_responses_ws::{ResponsesWsMux, WsSessionAction};
pub use splicer::{
    extract_nested_json_units, flatten_chunks, rewrite_nested_json_string, scan_json_document,
    scan_json_strings, splice_json_bytes, JsonScanLimits, LocatedString, ScannedJson,
    SpanReplacement,
};
pub use sse::{format_sse_item, IncrementalSseParser, SseItem};

use bytes::Bytes;
use maskd_core::{CoverageReport, Result, ScanUnit};
use maskd_vault::{AuthorizedRestoreMap, MaskedUnitEdit};
use smallvec::SmallVec;

/// Extracted request text segments and structural metadata prior to detection.
#[derive(Debug, Clone)]
pub struct ExtractedRequest {
    pub units: Vec<ScanUnit>,
    pub coverage: CoverageReport,
    pub previous_response_id: Option<String>,
    pub metadata_user_id: Option<String>,
    pub prompt_cache_key: Option<String>,
    pub continuation_token: Option<String>,
    pub is_stream: bool,
    pub plan: RewritePlan,
}

/// Internal opaque mapping between extracted `ScanUnit`s and original JSON byte spans.
#[derive(Debug, Clone)]
pub enum RewritePlan {
    DirectSpans(Vec<DirectSpanTarget>),
    /// For nested JSON strings (e.g. `arguments`), holds outer quote span + unit range `[start_uid..end_uid)`.
    MixedTargets {
        direct: Vec<DirectSpanTarget>,
        nested_json: Vec<NestedJsonTarget>,
        signed_thinking_replays: Vec<SignedThinkingTarget>,
    },
}

#[derive(Debug, Clone)]
pub struct DirectSpanTarget {
    pub unit_id: usize,
    pub quote_start: usize,
    pub quote_end: usize,
    pub raw_decoded: std::sync::Arc<str>,
}

#[derive(Debug, Clone)]
pub struct NestedJsonTarget {
    pub quote_start: usize,
    pub quote_end: usize,
    pub raw_inner_json: std::sync::Arc<str>,
    pub start_unit_id: usize,
    pub end_unit_id: usize,
}

#[derive(Debug, Clone)]
pub struct SignedThinkingTarget {
    pub block_start: usize,
    pub block_end: usize,
    pub signature: String,
    pub client_fingerprint: [u8; 32],
}

/// Apply masked edits zero-copy onto the original `Bytes` request payload.
pub fn apply_rewrite_plan(
    raw: &Bytes,
    plan: &RewritePlan,
    edits: &[MaskedUnitEdit],
    resolved_thinking_blocks: &[(usize, usize, String)],
) -> Result<SmallVec<[Bytes; 16]>> {
    let mut span_reps: Vec<SpanReplacement> = Vec::new();
    match plan {
        RewritePlan::DirectSpans(targets) => {
            for t in targets {
                if let Some(ed) = edits.iter().find(|e| e.unit_id == t.unit_id) {
                    if !ed.replacements.is_empty() {
                        span_reps.push(SpanReplacement {
                            quote_start: t.quote_start,
                            quote_end: t.quote_end,
                            new_decoded_value: maskd_vault::apply_edits_to_str(
                                &t.raw_decoded,
                                &ed.replacements,
                            ),
                        });
                    }
                }
            }
        }
        RewritePlan::MixedTargets {
            direct,
            nested_json,
            ..
        } => {
            for t in direct {
                if let Some(ed) = edits.iter().find(|e| e.unit_id == t.unit_id) {
                    if !ed.replacements.is_empty() {
                        span_reps.push(SpanReplacement {
                            quote_start: t.quote_start,
                            quote_end: t.quote_end,
                            new_decoded_value: maskd_vault::apply_edits_to_str(
                                &t.raw_decoded,
                                &ed.replacements,
                            ),
                        });
                    }
                }
            }
            for nt in nested_json {
                let mut pairs: Vec<(usize, &[maskd_vault::TextReplacement])> = Vec::new();
                for uid in nt.start_unit_id..nt.end_unit_id {
                    if let Some(ed) = edits.iter().find(|e| e.unit_id == uid) {
                        pairs.push((uid, ed.replacements.as_slice()));
                    }
                }
                let mut base = nt.start_unit_id;
                if let Some(rewritten_inner) =
                    rewrite_nested_json_string(&nt.raw_inner_json, &pairs, &mut base)?
                {
                    span_reps.push(SpanReplacement {
                        quote_start: nt.quote_start,
                        quote_end: nt.quote_end,
                        new_decoded_value: rewritten_inner,
                    });
                }
            }
        }
    }

    // Splice raw signed thinking blocks (exact upstream masked JSON object replacement)
    if resolved_thinking_blocks.is_empty() {
        Ok(splice_json_bytes(raw, span_reps))
    } else {
        // Combine string-span replacements & full object-block replacements on sorted non-overlapping byte spans
        #[derive(Clone)]
        enum RawPiece {
            JsonString(SpanReplacement),
            RawObject(usize, usize, String),
        }
        let mut all: Vec<RawPiece> = span_reps
            .into_iter()
            .filter(|sr| {
                !resolved_thinking_blocks
                    .iter()
                    .any(|(bs, be, _)| sr.quote_start >= *bs && sr.quote_end <= *be)
            })
            .map(RawPiece::JsonString)
            .collect();
        for (bs, be, raw_obj) in resolved_thinking_blocks {
            all.push(RawPiece::RawObject(*bs, *be, raw_obj.clone()));
        }
        all.sort_by_key(|p| match p {
            RawPiece::JsonString(s) => s.quote_start,
            RawPiece::RawObject(s, _, _) => *s,
        });

        let mut chunks: SmallVec<[Bytes; 16]> = SmallVec::with_capacity(all.len() * 2 + 1);
        let mut cursor = 0usize;
        for p in all {
            match p {
                RawPiece::JsonString(sr) => {
                    if sr.quote_start > cursor {
                        chunks.push(raw.slice(cursor..sr.quote_start));
                    }
                    let esc = maskd_vault::escape_json_string_interior(&sr.new_decoded_value);
                    chunks.push(Bytes::from(format!("\"{esc}\"")));
                    cursor = sr.quote_end;
                }
                RawPiece::RawObject(bs, be, obj_json) => {
                    if bs > cursor {
                        chunks.push(raw.slice(cursor..bs));
                    }
                    chunks.push(Bytes::from(obj_json));
                    cursor = be;
                }
            }
        }
        if cursor < raw.len() {
            chunks.push(raw.slice(cursor..raw.len()));
        }
        Ok(chunks)
    }
}

/// Helper to restore non-streaming JSON response bodies according to protocol fields.
pub fn restore_json_field_paths(
    val: &mut serde_json::Value,
    map: &AuthorizedRestoreMap,
    mode: maskd_core::ToolArgsRestoreMode,
) -> Result<()> {
    let _ = mode;
    map.restore_json_value(val)
}
