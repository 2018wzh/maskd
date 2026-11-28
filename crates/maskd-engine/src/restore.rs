//! Protocol-dispatched streaming restoration for hosts that parse no wire
//! format themselves.
//!
//! Every variant wraps the restorer maskd already ships for that protocol, so
//! an in-process host inherits the same placeholder holdback, tool-argument
//! streaming, and anti-injection escaping as the reverse proxy.

use maskd_core::{ProtocolKind, Result, ToolArgsRestoreMode};
use maskd_protocol::{
    AnthropicSseRestorer, GeminiJsonArrayRestorer, GeminiSseRestorer, OpenAiChatSseRestorer,
    OpenAiResponsesSseRestorer,
};
use maskd_vault::AuthorizedRestoreMap;

/// One stateful response-stream restorer bound to a single request's aliases.
pub enum EngineRestorer {
    Chat(OpenAiChatSseRestorer),
    Responses(OpenAiResponsesSseRestorer),
    Anthropic(AnthropicSseRestorer),
    GeminiSse(GeminiSseRestorer),
    GeminiArray(GeminiJsonArrayRestorer),
}

impl EngineRestorer {
    /// Build the restorer for one protocol family and response shape.
    pub fn new(
        protocol: ProtocolKind,
        is_gemini_array: bool,
        map: AuthorizedRestoreMap,
        tool_mode: ToolArgsRestoreMode,
        max_sse_event_bytes: usize,
        max_stream_channels: usize,
        max_json_depth: usize,
    ) -> Self {
        match (protocol, is_gemini_array) {
            (ProtocolKind::OpenAiChat, _) => Self::Chat(OpenAiChatSseRestorer::with_limits(
                map,
                tool_mode,
                max_sse_event_bytes,
                max_stream_channels,
            )),
            (ProtocolKind::OpenAiResponses, _) => Self::Responses(
                OpenAiResponsesSseRestorer::with_limits(
                    map,
                    tool_mode,
                    max_sse_event_bytes,
                    max_stream_channels,
                ),
            ),
            (ProtocolKind::GeminiNative, true) => Self::GeminiArray(
                GeminiJsonArrayRestorer::with_limits(
                    map,
                    max_sse_event_bytes,
                    max_json_depth,
                    max_stream_channels,
                ),
            ),
            (ProtocolKind::GeminiNative, false) => Self::GeminiSse(
                GeminiSseRestorer::with_limits(map, max_sse_event_bytes, max_stream_channels),
            ),
            _ => Self::Anthropic(AnthropicSseRestorer::with_limits(
                map,
                tool_mode,
                max_sse_event_bytes,
                max_stream_channels,
            )),
        }
    }

    /// Feed one upstream byte chunk; returns the bytes safe to emit now.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Chat(r) => r.push_chunk(chunk),
            Self::Responses(r) => r.push_chunk(chunk),
            Self::Anthropic(r) => r.push_chunk(chunk),
            Self::GeminiSse(r) => r.push_chunk(chunk),
            Self::GeminiArray(r) => r.push_chunk(chunk),
        }
    }

    /// Flush buffered holdback at end of stream.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Chat(r) => r.finish(),
            Self::Responses(r) => r.finish(),
            Self::Anthropic(r) => r.finish(),
            Self::GeminiSse(r) => r.finish(),
            Self::GeminiArray(r) => r.finish(),
        }
    }

    /// Bytes currently held back waiting for a placeholder to complete.
    pub fn buffered_bytes(&self) -> usize {
        match self {
            Self::Chat(r) => r.buffered_bytes(),
            Self::Responses(r) => r.buffered_bytes(),
            Self::Anthropic(r) => r.buffered_bytes(),
            Self::GeminiSse(r) => r.buffered_bytes(),
            Self::GeminiArray(r) => r.buffered_bytes(),
        }
    }
}
