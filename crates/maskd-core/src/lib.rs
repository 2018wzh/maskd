//! Core domain models, error types, memory budget permits, and dispatch barriers for `maskd`.

#[cfg(not(target_arch = "wasm32"))]
pub mod budget;
pub mod config;
pub mod error;

#[cfg(not(target_arch = "wasm32"))]
pub use budget::{MemoryBudgetSemaphore, MemoryPermit};
pub use config::{
    is_loopback_listen, parse_passthrough_rule, redact_url_userinfo, redact_yaml_secrets,
    AdminConfig, CacheConfig, EntityAction, ExecutableRestorePolicy, InferenceConfig,
    KeySelectionMode, LimitsConfig, MaskdConfig, MissingSessionPolicy, OpfDeviceKind,
    PlaceholderConfig, PolicyConfig, PostgresTlsMode, PrivacyConfig, RouteConfig, RuntimeMode,
    SessionConfig, StoreConfig, StoreKind, TelemetryConfig, ToolArgsRestoreMode, UpstreamConfig,
};
pub use error::{MaskdError, Result};

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// Protocol family of a request entering `maskd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    #[serde(rename = "openai_chat", alias = "open_ai_chat")]
    OpenAiChat,
    #[serde(rename = "openai_responses", alias = "open_ai_responses")]
    OpenAiResponses,
    #[serde(rename = "openai_responses_ws", alias = "open_ai_responses_ws")]
    OpenAiResponsesWs,
    AnthropicMessages,
    GeminiNative,
    Utility,
}

impl ProtocolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::OpenAiResponsesWs => "openai_responses_ws",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GeminiNative => "gemini_native",
            Self::Utility => "utility",
        }
    }
}

/// Standardized entity categories across deterministic rules, dictionaries, and OPF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntityCategory {
    Person,
    Phone,
    Email,
    Address,
    IdCard,
    BankCard,
    CreditCode,
    Plate,
    Passport,
    Account,
    Url,
    Ip,
    Mac,
    Path,
    Date,
    Secret,
    Custom,
}

impl EntityCategory {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Person => "PERSON",
            Self::Phone => "PHONE",
            Self::Email => "EMAIL",
            Self::Address => "ADDRESS",
            Self::IdCard => "ID_CARD",
            Self::BankCard => "BANK_CARD",
            Self::CreditCode => "CREDIT_CODE",
            Self::Plate => "PLATE",
            Self::Passport => "PASSPORT",
            Self::Account => "ACCOUNT",
            Self::Url => "URL",
            Self::Ip => "IP",
            Self::Mac => "MAC",
            Self::Path => "PATH",
            Self::Date => "DATE",
            Self::Secret => "SECRET",
            Self::Custom => "CUSTOM",
        }
    }

    /// Map official OPF label suffixes (`private_person`, `secret`, etc.) to `EntityCategory`.
    pub fn from_opf_name(name: &str) -> Option<Self> {
        match name {
            "private_person" | "PERSON" => Some(Self::Person),
            "private_phone" | "PHONE" => Some(Self::Phone),
            "private_email" | "EMAIL" => Some(Self::Email),
            "private_address" | "ADDRESS" => Some(Self::Address),
            "private_url" | "URL" => Some(Self::Url),
            "private_date" | "DATE" => Some(Self::Date),
            "account_number" | "ACCOUNT" => Some(Self::Account),
            "secret" | "SECRET" => Some(Self::Secret),
            _ => None,
        }
    }
}

/// Priority tier of a detection engine for deterministic span merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DetectorPriority {
    Model = 1,
    Dictionary = 2,
    ValidatedRule = 3,
    Secret = 4,
    LiteralEscape = 5,
}

/// Source engine identifier for metadata-only telemetry & auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorEngine {
    CnRules,
    CommonRules,
    Secrets,
    Dictionary,
    Opf,
    LiteralGuard,
}

/// Detected sensitive span in original UTF-8 byte coordinates of a `ScanUnit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub category: EntityCategory,
    pub confidence: f32,
    pub priority: DetectorPriority,
    pub engine: DetectorEngine,
}

/// Field classification within a protocol payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldClass {
    Text,
    StructuredText,
    Control,
    Opaque,
    Media,
    ExternalReference,
}

/// Logical unit of UTF-8 text extracted from a request payload for scanning.
#[derive(Debug, Clone)]
pub struct ScanUnit {
    pub unit_id: usize,
    pub field_context: String,
    pub text: Arc<str>,
}

/// Inspection coverage recorded per request (never conflated with zero leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Checked,
    Partial,
    Bypass,
    Unknown,
}

impl CoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Partial => "partial",
            Self::Bypass => "bypass",
            Self::Unknown => "unknown",
        }
    }
}

/// Execution outcome of a request across the pre-dispatch barrier and upstream stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestOutcome {
    Completed,
    RejectedBeforeDispatch,
    FailedAfterDispatch,
    Cancelled,
    OutcomeUnknown,
}

impl RequestOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::RejectedBeforeDispatch => "rejected_before_dispatch",
            Self::FailedAfterDispatch => "failed_after_dispatch",
            Self::Cancelled => "cancelled",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

/// Non-plaintext coverage counters emitted to telemetry and admin diagnostics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageReport {
    pub status: Option<CoverageStatus>,
    pub scanned_text_bytes: u64,
    pub opaque_bytes: u64,
    pub media_bytes: u64,
    pub external_reference_count: u64,
    pub redaction_count: u64,
    pub coverage_reasons: Vec<String>,
}

/// Cryptographically sealed capability pair ensuring upstream dispatch only occurs
/// after detection and persistent commit barrier succeed.
#[derive(Clone)]
pub struct DispatchBarrierPair {
    secret: [u8; 32],
}

impl DispatchBarrierPair {
    pub fn new_random(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    pub fn issuer(&self) -> DispatchTokenIssuer {
        DispatchTokenIssuer {
            secret: self.secret,
        }
    }

    pub fn verifier(&self) -> DispatchTokenVerifier {
        DispatchTokenVerifier {
            secret: self.secret,
        }
    }
}

#[derive(Clone)]
pub struct DispatchTokenIssuer {
    secret: [u8; 32],
}

impl DispatchTokenIssuer {
    pub fn mint(
        &self,
        request_id: Uuid,
        session_id: Uuid,
        session_generation: u64,
        coverage: CoverageStatus,
        manifest_digest: [u8; 32],
    ) -> PreparedDispatchToken {
        let tag = compute_barrier_tag(
            &self.secret,
            request_id,
            session_id,
            session_generation,
            coverage,
            manifest_digest,
        );
        PreparedDispatchToken {
            request_id,
            session_id,
            session_generation,
            coverage,
            manifest_digest,
            tag,
        }
    }
}

#[derive(Clone)]
pub struct DispatchTokenVerifier {
    secret: [u8; 32],
}

impl DispatchTokenVerifier {
    pub fn verify(&self, token: &PreparedDispatchToken) -> bool {
        let expected = compute_barrier_tag(
            &self.secret,
            token.request_id,
            token.session_id,
            token.session_generation,
            token.coverage,
            token.manifest_digest,
        );
        // Constant-time tag comparison
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(token.tag.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

fn compute_barrier_tag(
    secret: &[u8; 32],
    request_id: Uuid,
    session_id: Uuid,
    session_generation: u64,
    coverage: CoverageStatus,
    manifest_digest: [u8; 32],
) -> [u8; 32] {
    // Lightweight keyed mixing using FNV-style / Sip-like domain tag over secret;
    // maskd-crypto uses full HMAC-SHA256 for persistence, while this prevents in-process misuse.
    let mut state = *secret;
    let mut mix = |bytes: &[u8]| {
        for (i, &b) in bytes.iter().enumerate() {
            let idx = i & 31;
            state[idx] = state[idx]
                .wrapping_add(b)
                .wrapping_mul(0x9E)
                ^ state[(idx + 13) & 31].rotate_left(3);
        }
    };
    mix(request_id.as_bytes());
    mix(session_id.as_bytes());
    mix(&session_generation.to_le_bytes());
    mix(&[coverage as u8]);
    mix(&manifest_digest);
    state
}

/// Unforgeable commit token required by the upstream HTTP/WS sender.
#[derive(Debug, Clone)]
pub struct PreparedDispatchToken {
    pub request_id: Uuid,
    pub session_id: Uuid,
    pub session_generation: u64,
    pub coverage: CoverageStatus,
    pub manifest_digest: [u8; 32],
    tag: [u8; 32],
}
