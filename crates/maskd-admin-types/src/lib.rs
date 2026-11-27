//! Pure-Rust DTOs shared identically between `maskd-admin-api` (x86_64) and `maskd-admin-ui` (WASM32).

use maskd_core::{CoverageReport, EntityCategory, RequestOutcome, Span};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminOverviewDto {
    pub total_requests: u64,
    pub protected_requests: u64,
    pub bypass_requests: u64,
    pub error_requests: u64,
    pub total_redactions: u64,
    pub total_scanned_bytes: u64,
    pub total_opf_tokens: u64,
    pub p50_latency_us: u64,
    pub p95_latency_us: u64,
    pub p99_latency_us: u64,
    pub req_budget_used: u64,
    pub req_budget_cap: u64,
    pub resp_budget_used: u64,
    pub resp_budget_cap: u64,
    pub config_revision: i64,
    pub opf_enabled: bool,
    pub opf_healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySelectorDto {
    pub id: Uuid,
    pub key_id: String,
    pub subject_id: String,
    pub label: String,
    pub enabled: bool,
    pub policy_name: String,
    pub daily_token_quota: Option<u64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateKeySelectorReq {
    pub raw_api_key: String,
    pub subject_id: String,
    pub label: String,
    pub policy_name: String,
    pub daily_token_quota: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleKeySelectorReq {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyPublishReq {
    pub expected_revision: Option<i64>,
    pub yaml_body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRevisionDto {
    pub revision: i64,
    pub yaml_body: String,
    pub sha256_hex: String,
    pub published_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummaryDto {
    pub session_id: Uuid,
    pub subject_id: String,
    pub upstream_id: String,
    pub generation: i64,
    pub idle_expires_at: String,
    pub abs_expires_at: String,
    pub revoked: bool,
    pub last_active_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStatusDto {
    pub opf_enabled: bool,
    pub healthy: bool,
    pub normal_workers: usize,
    pub bulk_workers: usize,
    pub device: String,
    pub model_file: String,
    pub req_budget_used: u64,
    pub req_budget_cap: u64,
    pub req_budget_peak: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestDiagDto {
    pub request_id: Uuid,
    pub protocol: String,
    pub outcome: RequestOutcome,
    pub coverage: CoverageReport,
    pub opf_tokens: u64,
    pub forward_tokens: u64,
    pub total_latency_us: u64,
    pub detect_latency_us: u64,
    pub store_latency_us: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub event_id: Uuid,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub revision: Option<i64>,
    pub outcome: String,
    pub metadata_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DictionaryUpdateReq {
    pub terms: Vec<DictionaryTermDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DictionaryTermDto {
    pub term: String,
    pub category: EntityCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRunReq {
    pub text: String,
    pub session_id: String,
    pub policy_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRunResp {
    pub spans: Vec<Span>,
    pub masked_text: String,
    pub restored_text: String,
    pub detect_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResp {
    pub username: String,
    pub role: String,
    pub csrf_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenancePurgeResp {
    pub purged_rows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKekReq {
    pub new_key_id: String,
    pub new_secret_hex_or_passphrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKekResp {
    pub active_key_id: String,
}
