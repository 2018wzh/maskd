//! Protocol classification for hosts that intercept HTTP requests instead of
//! running maskd's reverse proxy.
//!
//! The proxy classifies by method + downstream path after route resolution.
//! An in-process host sees the raw provider URL, so classification takes the
//! request path (and, for OpenAI shims, the already-prefixed form).

use maskd_core::ProtocolKind;

/// Classify one outbound provider request by method and path.
///
/// Accepts both the canonical `/v1/...` paths and the prefix-less spellings a
/// base URL such as `https://host/open/api/v1` produces, because the host
/// resolves the base URL itself and only knows the trailing segment.
pub fn classify_request(method: &str, path: &str) -> Option<ProtocolKind> {
    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let path = path.split('?').next().unwrap_or(path);
    let trimmed = path.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        return Some(ProtocolKind::OpenAiChat);
    }
    if trimmed.ends_with("/responses") || trimmed.ends_with("/responses/compact") {
        return Some(ProtocolKind::OpenAiResponses);
    }
    if trimmed.ends_with("/messages") || trimmed.ends_with("/messages/count_tokens") {
        return Some(ProtocolKind::AnthropicMessages);
    }
    if trimmed.contains(":generateContent")
        || trimmed.contains(":streamGenerateContent")
        || trimmed.contains(":countTokens")
    {
        return Some(ProtocolKind::GeminiNative);
    }
    None
}

/// Whether a Gemini streaming response arrives as a JSON array rather than SSE.
pub fn is_gemini_json_array_stream(path: &str) -> bool {
    path.contains(":streamGenerateContent") && !path.contains("alt=sse")
}

/// Wire name used by SDK bridges and configuration surfaces.
pub fn protocol_name(protocol: ProtocolKind) -> &'static str {
    protocol.as_str()
}

/// Parse the wire name back into a protocol, accepting `-` for `_`.
pub fn parse_protocol(name: &str) -> Option<ProtocolKind> {
    match name.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "openai_chat" | "openai_completions" => Some(ProtocolKind::OpenAiChat),
        "openai_responses" => Some(ProtocolKind::OpenAiResponses),
        "openai_responses_ws" => Some(ProtocolKind::OpenAiResponsesWs),
        "anthropic_messages" | "anthropic" => Some(ProtocolKind::AnthropicMessages),
        "gemini_native" | "gemini" => Some(ProtocolKind::GeminiNative),
        "utility" => Some(ProtocolKind::Utility),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_canonical_and_prefixed_paths() {
        assert_eq!(
            classify_request("POST", "/v1/chat/completions"),
            Some(ProtocolKind::OpenAiChat)
        );
        assert_eq!(
            classify_request("POST", "/chat/completions"),
            Some(ProtocolKind::OpenAiChat)
        );
        assert_eq!(
            classify_request("POST", "/v1/messages"),
            Some(ProtocolKind::AnthropicMessages)
        );
        assert_eq!(
            classify_request("POST", "/v1beta/models/gemini-2.0:streamGenerateContent?alt=sse"),
            Some(ProtocolKind::GeminiNative)
        );
        assert_eq!(classify_request("GET", "/v1/chat/completions"), None);
        assert_eq!(classify_request("POST", "/v1/models"), None);
    }

    #[test]
    fn protocol_names_round_trip() {
        for protocol in [
            ProtocolKind::OpenAiChat,
            ProtocolKind::OpenAiResponses,
            ProtocolKind::AnthropicMessages,
            ProtocolKind::GeminiNative,
        ] {
            assert_eq!(parse_protocol(protocol_name(protocol)), Some(protocol));
        }
    }
}
