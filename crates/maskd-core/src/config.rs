//! Unified validated configuration schema for `maskd local` and `maskd serve`.

use crate::error::{MaskdError, Result};
use crate::{EntityCategory, ProtocolKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    Local,
    Serve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySelectionMode {
    All,
    KeyAllowlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingSessionPolicy {
    LocalSticky,
    KeySticky,
    CreateIsolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToolArgsRestoreMode {
    #[default]
    StreamingEscape,
    BufferedValidate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EntityAction {
    #[default]
    Pseudonymize,
    Redact,
    Hash,
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpfDeviceKind {
    Cpu,
    Cuda,
    Auto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskdConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_mode")]
    pub mode: RuntimeMode,
    #[serde(default = "default_proxy_listen")]
    pub listen: String,
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default = "default_passthrough_paths")]
    pub passthrough_paths: Vec<String>,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    #[serde(default)]
    pub session: SessionConfig,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub inference: InferenceConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub policies: HashMap<String, PolicyConfig>,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

impl Default for MaskdConfig {
    fn default() -> Self {
        let mut policies = HashMap::new();
        policies.insert("default".to_string(), PolicyConfig::default());
        Self {
            schema_version: default_schema_version(),
            mode: RuntimeMode::Local,
            listen: default_proxy_listen(),
            data_dir: None,
            tls_cert_file: None,
            tls_key_file: None,
            admin: AdminConfig::default(),
            upstream: UpstreamConfig::default(),
            routes: vec![
                RouteConfig {
                    name: "anthropic".into(),
                    prefix: "/".into(),
                    upstream: None,
                    protocol: Some(ProtocolKind::AnthropicMessages),
                    policy: "default".into(),
                },
                RouteConfig {
                    name: "openai-chat".into(),
                    prefix: "/".into(),
                    upstream: None,
                    protocol: Some(ProtocolKind::OpenAiChat),
                    policy: "default".into(),
                },
                RouteConfig {
                    name: "openai-responses".into(),
                    prefix: "/".into(),
                    upstream: None,
                    protocol: Some(ProtocolKind::OpenAiResponses),
                    policy: "default".into(),
                },
                RouteConfig {
                    name: "gemini".into(),
                    prefix: "/".into(),
                    upstream: None,
                    protocol: Some(ProtocolKind::GeminiNative),
                    policy: "default".into(),
                },
            ],
            passthrough_paths: default_passthrough_paths(),
            privacy: PrivacyConfig::default(),
            session: SessionConfig::default(),
            store: StoreConfig::default(),
            inference: InferenceConfig::default(),
            limits: LimitsConfig::default(),
            cache: CacheConfig::default(),
            policies,
            telemetry: TelemetryConfig::default(),
        }
    }
}

impl MaskdConfig {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: format!("unsupported schema_version {}", self.schema_version),
                field_location: Some("schema_version".into()),
            });
        }
        if self.limits.max_scan_tokens == 0 || self.limits.max_body_bytes == 0 {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: "limits must be strictly positive".into(),
                field_location: Some("limits".into()),
            });
        }
        if self.limits.request_memory_budget_bytes < self.limits.max_body_bytes {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: "request_memory_budget_bytes must be >= max_body_bytes".into(),
                field_location: Some("limits.request_memory_budget_bytes".into()),
            });
        }
        if self.inference.enabled && self.inference.window_tokens <= 2 * self.inference.context_tokens_per_side {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: "window_tokens must exceed 2 * context_tokens_per_side".into(),
                field_location: Some("inference.window_tokens".into()),
            });
        }
        if self.tls_cert_file.is_some() != self.tls_key_file.is_some() {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: "tls_cert_file and tls_key_file must both be set together".into(),
                field_location: Some("tls_cert_file".into()),
            });
        }
        for name in self.upstream.resolve.keys() {
            let valid = name.len() <= 253
                && name.parse::<IpAddr>().is_err()
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                });
            if !valid {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_config",
                    message: format!("invalid DNS hostname in upstream.resolve: {name}"),
                    field_location: Some("upstream.resolve".into()),
                });
            }
        }
        if !self.policies.contains_key("default") {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: "policies.default must exist".into(),
                field_location: Some("policies.default".into()),
            });
        }
        let mut seen_routes = std::collections::HashSet::new();
        for r in &self.routes {
            if !r.prefix.starts_with('/') {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_config",
                    message: format!("route '{}' prefix '{}' must start with '/'", r.name, r.prefix),
                    field_location: Some("routes".into()),
                });
            }
            let norm_prefix = if r.prefix == "/" {
                "/".to_string()
            } else {
                r.prefix.trim_end_matches('/').to_string()
            };
            if !seen_routes.insert((norm_prefix.clone(), r.protocol)) {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_config",
                    message: format!(
                        "duplicate route for prefix '{}' and protocol {:?}",
                        norm_prefix, r.protocol
                    ),
                    field_location: Some("routes".into()),
                });
            }
            if !self.policies.contains_key(&r.policy) {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_config",
                    message: format!("route '{}' references unknown policy '{}'", r.name, r.policy),
                    field_location: Some("routes".into()),
                });
            }
        }
        Ok(())
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let mut cfg: Self = serde_yaml::from_str(raw).map_err(|e| MaskdError::BadRequest {
            code: "maskd_invalid_config",
            message: format!("YAML parse error: {e}"),
            field_location: None,
        })?;
        if let Some(dir) = &cfg.data_dir {
            if cfg.store.sqlite_core_path == default_sqlite_core_path() {
                cfg.store.sqlite_core_path = dir.join("core.db");
            }
            if cfg.store.sqlite_stats_path == default_sqlite_stats_path() {
                cfg.store.sqlite_stats_path = dir.join("stats.db");
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminConfig {
    #[serde(default = "default_admin_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub bootstrap_secret_env: Option<String>,
    #[serde(default)]
    pub cookie_secure: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            listen: default_admin_listen(),
            enabled: true,
            bootstrap_secret_env: Some("MASKD_ADMIN_BOOTSTRAP".into()),
            cookie_secure: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    #[serde(default = "default_upstream_id")]
    pub id: String,
    #[serde(default = "default_upstream_url")]
    pub base_url: String,
    /// Override the dial IP for a URL hostname while retaining its HTTP and TLS identity.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub resolve: HashMap<String, IpAddr>,
    #[serde(default = "default_request_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub follow_redirects: bool,
    /// Forward the resolved client address to the upstream.
    #[serde(default)]
    pub forward_client_ip: bool,
    /// CIDRs allowed to supply or extend X-Forwarded-For.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            id: default_upstream_id(),
            base_url: default_upstream_url(),
            resolve: HashMap::new(),
            timeout_ms: default_request_timeout_ms(),
            follow_redirects: false,
            forward_client_ip: false,
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub name: String,
    pub prefix: String,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub protocol: Option<ProtocolKind>,
    #[serde(default = "default_policy_name")]
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    #[serde(default = "default_key_selection")]
    pub selection: KeySelectionMode,
    #[serde(default = "default_session_header")]
    pub session_header: String,
    #[serde(default = "default_missing_session")]
    pub missing_session: MissingSessionPolicy,
    #[serde(default)]
    pub signed_header_secret_env: Option<String>,
    #[serde(default)]
    pub tool_args_restore_mode: ToolArgsRestoreMode,
    #[serde(default)]
    pub placeholder: PlaceholderConfig,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            selection: KeySelectionMode::All,
            session_header: default_session_header(),
            missing_session: MissingSessionPolicy::LocalSticky,
            signed_header_secret_env: None,
            tool_args_restore_mode: ToolArgsRestoreMode::StreamingEscape,
            placeholder: PlaceholderConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaceholderConfig {
    #[serde(default = "default_placeholder_prefix")]
    pub prefix: String,
    #[serde(default = "default_placeholder_suffix")]
    pub suffix: String,
    #[serde(default = "default_id_len")]
    pub id_len: usize,
    #[serde(default)]
    pub inject_system_hint: bool,
}

impl Default for PlaceholderConfig {
    fn default() -> Self {
        Self {
            prefix: default_placeholder_prefix(),
            suffix: default_placeholder_suffix(),
            id_len: default_id_len(),
            inject_system_hint: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    #[serde(default = "default_idle_ttl_secs")]
    pub idle_ttl_secs: u64,
    #[serde(default = "default_abs_ttl_secs")]
    pub absolute_ttl_secs: u64,
    #[serde(default)]
    pub master_key_env: Option<String>,
    #[serde(default)]
    pub master_key_file: Option<PathBuf>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle_ttl_secs: default_idle_ttl_secs(),
            absolute_ttl_secs: default_abs_ttl_secs(),
            master_key_env: Some("MASKD_MASTER_KEY".into()),
            master_key_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreConfig {
    #[serde(default = "default_store_kind")]
    pub kind: StoreKind,
    #[serde(default = "default_sqlite_core_path")]
    pub sqlite_core_path: PathBuf,
    #[serde(default = "default_sqlite_stats_path")]
    pub sqlite_stats_path: PathBuf,
    #[serde(default)]
    pub postgres_url: Option<String>,
    #[serde(default = "default_pg_pool_size")]
    pub postgres_max_pool_size: usize,
    #[serde(default = "default_group_commit_ms")]
    pub sqlite_group_commit_ms: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            kind: StoreKind::Sqlite,
            sqlite_core_path: default_sqlite_core_path(),
            sqlite_stats_path: default_sqlite_stats_path(),
            postgres_url: None,
            postgres_max_pool_size: default_pg_pool_size(),
            sqlite_group_commit_ms: default_group_commit_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_worker_bin")]
    pub worker_bin: PathBuf,
    #[serde(default = "default_model_dir")]
    pub model_dir: PathBuf,
    #[serde(default = "default_gguf_filename")]
    pub gguf_filename: String,
    #[serde(default = "default_opf_device")]
    pub device: OpfDeviceKind,
    #[serde(default = "default_normal_workers")]
    pub normal_workers: usize,
    #[serde(default = "default_bulk_workers")]
    pub bulk_workers: usize,
    #[serde(default = "default_bulk_threshold")]
    pub bulk_threshold_tokens: usize,
    #[serde(default = "default_threads_per_worker")]
    pub threads_per_worker: usize,
    #[serde(default = "default_window_tokens")]
    pub window_tokens: usize,
    #[serde(default = "default_context_per_side")]
    pub context_tokens_per_side: usize,
    #[serde(default = "default_queue_deadline_ms")]
    pub queue_deadline_ms: u64,
}

impl Default for InferenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            worker_bin: default_worker_bin(),
            model_dir: default_model_dir(),
            gguf_filename: default_gguf_filename(),
            device: OpfDeviceKind::Auto,
            normal_workers: default_normal_workers(),
            bulk_workers: default_bulk_workers(),
            bulk_threshold_tokens: default_bulk_threshold(),
            threads_per_worker: default_threads_per_worker(),
            window_tokens: default_window_tokens(),
            context_tokens_per_side: default_context_per_side(),
            queue_deadline_ms: default_queue_deadline_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    #[serde(default = "default_max_scan_tokens")]
    pub max_scan_tokens: usize,
    #[serde(default = "default_max_decoded_bytes")]
    pub max_decoded_text_bytes: usize,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: u64,
    #[serde(default = "default_json_depth")]
    pub max_json_depth: usize,
    #[serde(default = "default_json_nodes")]
    pub max_json_nodes: usize,
    #[serde(default = "default_active_streams")]
    pub max_active_response_streams: usize,
    #[serde(default = "default_req_budget")]
    pub request_memory_budget_bytes: u64,
    #[serde(default = "default_resp_budget")]
    pub response_memory_budget_bytes: u64,
    #[serde(default = "default_max_restored_resp")]
    pub max_restored_response_bytes: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_scan_tokens: default_max_scan_tokens(),
            max_decoded_text_bytes: default_max_decoded_bytes(),
            max_body_bytes: default_max_body_bytes(),
            max_json_depth: default_json_depth(),
            max_json_nodes: default_json_nodes(),
            max_active_response_streams: default_active_streams(),
            request_memory_budget_bytes: default_req_budget(),
            response_memory_budget_bytes: default_resp_budget(),
            max_restored_response_bytes: default_max_restored_resp(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_unit_cache_bytes")]
    pub unit_cache_bytes: u64,
    #[serde(default = "default_window_cache_bytes")]
    pub window_cache_bytes: u64,
    #[serde(default = "default_vault_cache_bytes")]
    pub vault_cache_bytes: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            unit_cache_bytes: default_unit_cache_bytes(),
            window_cache_bytes: default_window_cache_bytes(),
            vault_cache_bytes: default_vault_cache_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_true")]
    pub enable_cn_rules: bool,
    #[serde(default = "default_true")]
    pub enable_common_rules: bool,
    #[serde(default = "default_true")]
    pub enable_secrets: bool,
    #[serde(default = "default_true")]
    pub enable_dict: bool,
    #[serde(default)]
    pub enable_opf: bool,
    #[serde(default = "default_detect_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub min_scores: HashMap<EntityCategory, f32>,
    #[serde(default)]
    pub entity_actions: HashMap<EntityCategory, EntityAction>,
    #[serde(default = "default_allowlist")]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub dictionary_terms: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        let mut min_scores = HashMap::new();
        min_scores.insert(EntityCategory::Person, 0.65);
        min_scores.insert(EntityCategory::Address, 0.60);
        min_scores.insert(EntityCategory::Date, 0.85);
        Self {
            enable_cn_rules: true,
            enable_common_rules: true,
            enable_secrets: true,
            enable_dict: true,
            enable_opf: false,
            timeout_ms: default_detect_timeout_ms(),
            min_scores,
            entity_actions: HashMap::new(),
            allowlist: default_allowlist(),
            dictionary_terms: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default = "default_true")]
    pub prometheus_enabled: bool,
    #[serde(default = "default_retention_days")]
    pub stats_retention_days: u32,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            prometheus_enabled: true,
            stats_retention_days: default_retention_days(),
        }
    }
}

fn default_schema_version() -> u32 { 1 }
fn default_mode() -> RuntimeMode { RuntimeMode::Local }
fn default_proxy_listen() -> String { "127.0.0.1:8787".into() }
fn default_admin_listen() -> String { "127.0.0.1:8788".into() }
fn default_upstream_id() -> String { "default-upstream".into() }
fn default_upstream_url() -> String { "https://api.openai.com".into() }
fn default_request_timeout_ms() -> u64 { 1_800_000 }
fn default_policy_name() -> String { "default".into() }
fn default_passthrough_paths() -> Vec<String> {
    vec![
        "/v1/models".into(),
        "/v1/models/*".into(),
        "/v1beta/models".into(),
        "/v1beta/models/*".into(),
    ]
}
fn default_key_selection() -> KeySelectionMode { KeySelectionMode::All }
fn default_session_header() -> String { "X-Maskd-Session".into() }
fn default_missing_session() -> MissingSessionPolicy { MissingSessionPolicy::LocalSticky }
fn default_placeholder_prefix() -> String { "__MASKD_".into() }
fn default_placeholder_suffix() -> String { "__".into() }
fn default_id_len() -> usize { 10 }
fn default_idle_ttl_secs() -> u64 { 24 * 3600 }
fn default_abs_ttl_secs() -> u64 { 7 * 24 * 3600 }
fn default_store_kind() -> StoreKind { StoreKind::Sqlite }
fn default_sqlite_core_path() -> PathBuf { PathBuf::from("./data/core.db") }
fn default_sqlite_stats_path() -> PathBuf { PathBuf::from("./data/stats.db") }
fn default_pg_pool_size() -> usize { 32 }
fn default_group_commit_ms() -> u64 { 1 }
fn default_worker_bin() -> PathBuf { PathBuf::from("./worker/opf-worker/build/opf-worker") }
fn default_model_dir() -> PathBuf { PathBuf::from("./models/privacy-filter") }
fn default_gguf_filename() -> String { "privacy-filter-q8.gguf".into() }
fn default_opf_device() -> OpfDeviceKind { OpfDeviceKind::Auto }
fn default_normal_workers() -> usize { 2 }
fn default_bulk_workers() -> usize { 1 }
fn default_bulk_threshold() -> usize { 32_768 }
fn default_threads_per_worker() -> usize { 8 }
fn default_window_tokens() -> usize { 4096 }
fn default_context_per_side() -> usize { 1024 }
fn default_queue_deadline_ms() -> u64 { 2000 }
fn default_max_scan_tokens() -> usize { 2_097_152 }
fn default_max_decoded_bytes() -> usize { 64 * 1024 * 1024 }
fn default_max_body_bytes() -> u64 { 256 * 1024 * 1024 }
fn default_json_depth() -> usize { 64 }
fn default_json_nodes() -> usize { 200_000 }
fn default_active_streams() -> usize { 100 }
fn default_req_budget() -> u64 { 2 * 1024 * 1024 * 1024 }
fn default_resp_budget() -> u64 { 256 * 1024 * 1024 }
fn default_max_restored_resp() -> usize { 128 * 1024 * 1024 }
fn default_unit_cache_bytes() -> u64 { 256 * 1024 * 1024 }
fn default_window_cache_bytes() -> u64 { 256 * 1024 * 1024 }
fn default_vault_cache_bytes() -> u64 { 128 * 1024 * 1024 }
fn default_detect_timeout_ms() -> u64 { 10_000 }
fn default_allowlist() -> Vec<String> { vec!["example.com".into(), "localhost".into()] }
fn default_retention_days() -> u32 { 14 }
fn default_true() -> bool { true }
