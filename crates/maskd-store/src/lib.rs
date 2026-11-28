//! Persistent ACID storage abstraction (`SQLite` WAL Group Commit & `PostgreSQL` UNNEST pipelining)
//! covering all 12 core, vault, lineage, control-plane, and telemetry tables.

pub mod postgres;
pub mod schema;
pub mod sqlite;

pub use postgres::PostgresStore;
pub use sqlite::SqliteStore;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use maskd_core::{CoverageReport, MaskdError, RequestOutcome, Result, StoreConfig, StoreKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySelectorRecord {
    pub id: Uuid,
    pub key_id: String,
    pub key_hmac: [u8; 32],
    pub subject_id: String,
    pub label: String,
    pub enabled: bool,
    pub policy_name: String,
    pub daily_token_quota: Option<u64>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: Uuid,
    pub subject_id: String,
    pub upstream_id: String,
    pub session_hash: [u8; 32],
    pub generation: i64,
    pub wrapped_dek_key_id: String,
    pub wrapped_dek_nonce: [u8; 12],
    pub wrapped_dek_ct: Vec<u8>,
    pub idle_expires_at: DateTime<Utc>,
    pub abs_expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewVaultEntry {
    pub entry_id: Uuid,
    pub session_id: Uuid,
    pub orig_hmac: [u8; 32],
    pub alias: String,
    pub entity_type: String,
    pub is_literal_escape: bool,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntryRecord {
    pub entry_id: Uuid,
    pub session_id: Uuid,
    pub orig_hmac: [u8; 32],
    pub alias: String,
    pub entity_type: String,
    pub is_literal_escape: bool,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestCommitInput {
    pub request_id: Uuid,
    pub session_id: Uuid,
    pub session_generation: i64,
    pub subject_id: String,
    pub protocol: String,
    pub config_revision: i64,
    pub manifest_digest: [u8; 32],
    pub scanned_text_bytes: u64,
    pub opaque_bytes: u64,
    pub media_bytes: u64,
    pub external_ref_count: u64,
    pub coverage_status: String,
    pub new_entries: Vec<NewVaultEntry>,
    pub authorized_existing_entry_ids: Vec<Uuid>,
    #[serde(default = "default_renew_idle_ttl")]
    pub renew_idle_ttl_secs: u64,
}

fn default_renew_idle_ttl() -> u64 {
    24 * 3600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDekUpdate {
    pub session_id: Uuid,
    pub wrapped_dek_key_id: String,
    pub wrapped_dek_nonce: [u8; 12],
    pub wrapped_dek_ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestCommitOutput {
    /// Winning canonical vault entries (may differ from proposed entry_id/alias if a concurrent
    /// transaction committed the same `(session_id, orig_hmac)` first).
    pub committed_entries: Vec<VaultEntryRecord>,
    /// All entry IDs authorized for restoration on this request.
    pub authorized_entry_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamObjectRecord {
    pub object_id: String,
    pub object_kind: String, // "response_id" | "anthropic_thinking_sig" | "ws_steer"
    pub subject_id: String,
    pub session_id: Uuid,
    pub session_generation: i64,
    pub upstream_id: String,
    pub parent_object_id: Option<String>,
    pub fingerprint: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub inherited_entry_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRevisionRecord {
    pub revision: i64,
    pub yaml_body: String,
    pub sha256_hex: String,
    pub published_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub event_id: Uuid,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub revision: Option<i64>,
    pub outcome: String,
    pub metadata_json: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestStatRecord {
    pub request_id: Uuid,
    pub protocol: String,
    pub outcome: RequestOutcome,
    pub coverage: CoverageReport,
    pub opf_tokens: u64,
    pub forward_tokens: u64,
    pub total_latency_us: u64,
    pub detect_latency_us: u64,
    pub store_latency_us: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OverviewStats {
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub username: String,
    pub role: String, // "viewer" | "operator" | "admin"
    pub password_hash: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSessionRecord {
    pub token_hash: [u8; 32],
    pub username: String,
    pub role: String,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

/// Zero-overhead enum dispatch store supporting both SQLite (`local`) and PostgreSQL (`serve`).
#[derive(Clone)]
pub struct MaskdStore {
    backend: StoreBackend,
    selector_cache: Arc<DashMap<[u8; 32], KeySelectorRecord>>,
}

#[derive(Clone)]
enum StoreBackend {
    Sqlite(SqliteStore),
    Postgres(PostgresStore),
}

impl MaskdStore {
    pub async fn open(config: &StoreConfig) -> Result<Self> {
        let backend = match config.kind {
            StoreKind::Sqlite => {
                let s = SqliteStore::open(
                    &config.sqlite_core_path,
                    &config.sqlite_stats_path,
                    config.sqlite_group_commit_ms,
                )?;
                StoreBackend::Sqlite(s)
            }
            StoreKind::Postgres => {
                let url = config.resolve_postgres_url().ok_or_else(|| {
                    MaskdError::BadRequest {
                        code: "maskd_invalid_config",
                        message: "postgres_url or postgres_url_env required when store.kind == postgres".into(),
                        field_location: Some("store.postgres_url".into()),
                    }
                })?;
                let pg = PostgresStore::connect_with_tls(
                    &url,
                    config.postgres_max_pool_size,
                    config.postgres_tls_mode,
                    config.postgres_ca_cert_file.as_deref(),
                )
                .await?;
                StoreBackend::Postgres(pg)
            }
        };
        let store = Self {
            backend,
            selector_cache: Arc::new(DashMap::new()),
        };
        store.reload_selector_cache().await?;
        Ok(store)
    }

    pub async fn ping(&self) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.ping().await,
            StoreBackend::Postgres(p) => p.ping().await,
        }
    }

    pub async fn reload_selector_cache(&self) -> Result<()> {
        let all = self.list_key_selectors().await?;
        self.selector_cache.clear();
        for rec in all {
            self.selector_cache.insert(rec.key_hmac, rec);
        }
        Ok(())
    }

    /// Lock-free L1 lookup for hot-path API key bypass / allowlist check.
    pub fn lookup_selector_cached(&self, hmac_candidates: &[[u8; 32]]) -> Option<KeySelectorRecord> {
        for cand in hmac_candidates {
            if let Some(entry) = self.selector_cache.get(cand)
                && entry.enabled {
                    return Some(entry.value().clone());
                }
        }
        None
    }

    pub async fn upsert_key_selector(&self, rec: KeySelectorRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.upsert_key_selector(rec.clone()).await?,
            StoreBackend::Postgres(p) => p.upsert_key_selector(rec.clone()).await?,
        }
        self.selector_cache.insert(rec.key_hmac, rec);
        Ok(())
    }

    pub async fn set_key_selector_enabled(&self, id: Uuid, enabled: bool) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.set_key_selector_enabled(id, enabled).await?,
            StoreBackend::Postgres(p) => p.set_key_selector_enabled(id, enabled).await?,
        }
        self.reload_selector_cache().await
    }

    pub async fn delete_key_selector(&self, id: Uuid) -> Result<bool> {
        let deleted = match &self.backend {
            StoreBackend::Sqlite(s) => s.delete_key_selector(id).await?,
            StoreBackend::Postgres(p) => p.delete_key_selector(id).await?,
        };
        if deleted {
            self.reload_selector_cache().await?;
        }
        Ok(deleted)
    }

    pub async fn list_key_selectors(&self) -> Result<Vec<KeySelectorRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.list_key_selectors().await,
            StoreBackend::Postgres(p) => p.list_key_selectors().await,
        }
    }

    pub async fn get_or_create_session(&self, candidate: SessionRecord) -> Result<SessionRecord> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_or_create_session(candidate).await,
            StoreBackend::Postgres(p) => p.get_or_create_session(candidate).await,
        }
    }

    pub async fn get_session_by_id(&self, session_id: Uuid) -> Result<Option<SessionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_session_by_id(session_id).await,
            StoreBackend::Postgres(p) => p.get_session_by_id(session_id).await,
        }
    }

    pub async fn list_sessions(&self, limit: usize, offset: usize) -> Result<Vec<SessionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.list_sessions(limit, offset).await,
            StoreBackend::Postgres(p) => p.list_sessions(limit, offset).await,
        }
    }

    pub async fn revoke_session(&self, session_id: Uuid) -> Result<i64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.revoke_session(session_id).await,
            StoreBackend::Postgres(p) => p.revoke_session(session_id).await,
        }
    }

    pub async fn validate_and_renew_session(
        &self,
        session_id: Uuid,
        expected_generation: i64,
        idle_ttl_secs: u64,
    ) -> Result<DateTime<Utc>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => {
                s.validate_and_renew_session(session_id, expected_generation, idle_ttl_secs)
                    .await
            }
            StoreBackend::Postgres(p) => {
                p.validate_and_renew_session(session_id, expected_generation, idle_ttl_secs)
                    .await
            }
        }
    }

    pub async fn list_active_sessions_for_rewrap(
        &self,
        exclude_key_id: &str,
    ) -> Result<Vec<SessionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.list_active_sessions_for_rewrap(exclude_key_id).await,
            StoreBackend::Postgres(p) => p.list_active_sessions_for_rewrap(exclude_key_id).await,
        }
    }

    pub async fn rewrap_session_deks(&self, updates: Vec<SessionDekUpdate>) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.rewrap_session_deks(updates).await,
            StoreBackend::Postgres(p) => p.rewrap_session_deks(updates).await,
        }
    }

    pub async fn count_sessions_by_kek(&self, key_id: &str) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.count_sessions_by_kek(key_id).await,
            StoreBackend::Postgres(p) => p.count_sessions_by_kek(key_id).await,
        }
    }

    pub async fn load_session_entries(&self, session_id: Uuid) -> Result<Vec<VaultEntryRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.load_session_entries(session_id).await,
            StoreBackend::Postgres(p) => p.load_session_entries(session_id).await,
        }
    }

    pub async fn commit_request_and_entries(
        &self,
        input: RequestCommitInput,
    ) -> Result<RequestCommitOutput> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.commit_request_and_entries(input).await,
            StoreBackend::Postgres(p) => p.commit_request_and_entries(input).await,
        }
    }

    pub async fn update_request_outcome(
        &self,
        request_id: Uuid,
        outcome: RequestOutcome,
        coverage_status: &str,
    ) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => {
                s.update_request_outcome(request_id, outcome, coverage_status)
                    .await
            }
            StoreBackend::Postgres(p) => {
                p.update_request_outcome(request_id, outcome, coverage_status)
                    .await
            }
        }
    }

    pub async fn commit_upstream_object(&self, obj: UpstreamObjectRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.commit_upstream_object(obj).await,
            StoreBackend::Postgres(p) => p.commit_upstream_object(obj).await,
        }
    }

    pub async fn get_upstream_object(
        &self,
        object_kind: &str,
        object_id: &str,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<UpstreamObjectRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => {
                s.get_upstream_object(object_kind, object_id, subject_id, upstream_id)
                    .await
            }
            StoreBackend::Postgres(p) => {
                p.get_upstream_object(object_kind, object_id, subject_id, upstream_id)
                    .await
            }
        }
    }

    pub async fn publish_config_revision(
        &self,
        expected_revision: Option<i64>,
        yaml_body: &str,
        sha256_hex: &str,
        actor: &str,
    ) -> Result<ConfigRevisionRecord> {
        match &self.backend {
            StoreBackend::Sqlite(s) => {
                s.publish_config_revision(expected_revision, yaml_body, sha256_hex, actor)
                    .await
            }
            StoreBackend::Postgres(p) => {
                p.publish_config_revision(expected_revision, yaml_body, sha256_hex, actor)
                    .await
            }
        }
    }

    pub async fn latest_config_revision(&self) -> Result<Option<ConfigRevisionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.latest_config_revision().await,
            StoreBackend::Postgres(p) => p.latest_config_revision().await,
        }
    }

    pub async fn list_config_revisions(&self, limit: usize) -> Result<Vec<ConfigRevisionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.list_config_revisions(limit).await,
            StoreBackend::Postgres(p) => p.list_config_revisions(limit).await,
        }
    }

    pub async fn record_audit(&self, event: AuditEventRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.record_audit(event).await,
            StoreBackend::Postgres(p) => p.record_audit(event).await,
        }
    }

    pub async fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEventRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.list_audit_events(limit).await,
            StoreBackend::Postgres(p) => p.list_audit_events(limit).await,
        }
    }

    pub async fn record_request_stat(&self, stat: RequestStatRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.record_request_stat(stat).await,
            StoreBackend::Postgres(p) => p.record_request_stat(stat).await,
        }
    }

    pub async fn overview_stats(&self) -> Result<OverviewStats> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.overview_stats().await,
            StoreBackend::Postgres(p) => p.overview_stats().await,
        }
    }

    pub async fn recent_request_diags(&self, limit: usize) -> Result<Vec<RequestStatRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.recent_request_diags(limit).await,
            StoreBackend::Postgres(p) => p.recent_request_diags(limit).await,
        }
    }

    pub async fn create_admin_session(&self, sess: AdminSessionRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.create_admin_session(sess).await,
            StoreBackend::Postgres(p) => p.create_admin_session(sess).await,
        }
    }

    pub async fn get_admin_session(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<AdminSessionRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_admin_session(token_hash).await,
            StoreBackend::Postgres(p) => p.get_admin_session(token_hash).await,
        }
    }

    pub async fn revoke_admin_session(&self, token_hash: &[u8; 32]) -> Result<bool> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.revoke_admin_session(token_hash).await,
            StoreBackend::Postgres(p) => p.revoke_admin_session(token_hash).await,
        }
    }

    pub async fn revoke_admin_sessions_for_user(&self, username: &str) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.revoke_admin_sessions_for_user(username).await,
            StoreBackend::Postgres(p) => p.revoke_admin_sessions_for_user(username).await,
        }
    }

    pub async fn upsert_admin_user(&self, user: AdminUserRecord) -> Result<()> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.upsert_admin_user(user).await,
            StoreBackend::Postgres(p) => p.upsert_admin_user(user).await,
        }
    }

    pub async fn get_admin_user(&self, username: &str) -> Result<Option<AdminUserRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_admin_user(username).await,
            StoreBackend::Postgres(p) => p.get_admin_user(username).await,
        }
    }

    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.purge_expired_sessions().await,
            StoreBackend::Postgres(p) => p.purge_expired_sessions().await,
        }
    }

    pub async fn recover_incomplete_requests(&self) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.recover_incomplete_requests().await,
            StoreBackend::Postgres(p) => p.recover_incomplete_requests().await,
        }
    }

    pub async fn run_maintenance_purge(&self, stats_retention_days: u32) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.run_maintenance_purge(stats_retention_days).await,
            StoreBackend::Postgres(p) => p.run_maintenance_purge(stats_retention_days).await,
        }
    }

    pub async fn get_request_diag(&self, request_id: Uuid) -> Result<Option<RequestStatRecord>> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_request_diag(request_id).await,
            StoreBackend::Postgres(p) => p.get_request_diag(request_id).await,
        }
    }

    pub async fn get_daily_quota_usage(&self, subject_id: &str, day_key: i32) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.get_daily_quota_usage(subject_id, day_key).await,
            StoreBackend::Postgres(p) => p.get_daily_quota_usage(subject_id, day_key).await,
        }
    }

    pub async fn add_daily_quota_usage(
        &self,
        subject_id: &str,
        day_key: i32,
        delta: u64,
    ) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.add_daily_quota_usage(subject_id, day_key, delta).await,
            StoreBackend::Postgres(p) => p.add_daily_quota_usage(subject_id, day_key, delta).await,
        }
    }

    /// Atomically reserve `amount` tokens against `limit` for `(subject_id, day_key)`.
    /// Fails closed with `Overloaded(maskd_daily_quota_exceeded)` if `used + amount > limit`.
    pub async fn reserve_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        amount: u64,
        limit: u64,
    ) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.reserve_daily_quota(subject_id, day_key, amount, limit).await,
            StoreBackend::Postgres(p) => p.reserve_daily_quota(subject_id, day_key, amount, limit).await,
        }
    }

    /// Atomically reconcile a previously reserved quota amount with actual consumed tokens.
    pub async fn reconcile_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        reserved: u64,
        actual: u64,
    ) -> Result<u64> {
        match &self.backend {
            StoreBackend::Sqlite(s) => s.reconcile_daily_quota(subject_id, day_key, reserved, actual).await,
            StoreBackend::Postgres(p) => p.reconcile_daily_quota(subject_id, day_key, reserved, actual).await,
        }
    }
}
