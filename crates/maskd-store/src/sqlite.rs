//! SQLite WAL Group Commit storage engine (`core.db` with `synchronous=FULL` + isolated `stats.db`).

use crate::schema::{SQLITE_CORE_DDL, SQLITE_STATS_DDL};
use crate::{
    AdminSessionRecord, AdminUserRecord, AuditEventRecord, ConfigRevisionRecord,
    KeySelectorRecord, OverviewStats, RequestCommitInput, RequestCommitOutput, RequestStatRecord,
    SessionDekUpdate, SessionRecord, UpstreamObjectRecord, VaultEntryRecord,
};
use chrono::{DateTime, Utc};
use maskd_core::{CoverageReport, CoverageStatus, MaskdError, RequestOutcome, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use uuid::Uuid;

enum WriteJob {
    UpsertSelector(KeySelectorRecord, oneshot::Sender<Result<()>>),
    SetSelectorEnabled(Uuid, bool, oneshot::Sender<Result<()>>),
    DeleteSelector(Uuid, oneshot::Sender<Result<bool>>),
    GetOrCreateSession(SessionRecord, oneshot::Sender<Result<SessionRecord>>),
    RevokeSession(Uuid, oneshot::Sender<Result<i64>>),
    ValidateAndRenewSession(Uuid, i64, u64, oneshot::Sender<Result<DateTime<Utc>>>),
    RewrapSessionDeks(Vec<SessionDekUpdate>, oneshot::Sender<Result<u64>>),
    CommitRequest(RequestCommitInput, oneshot::Sender<Result<RequestCommitOutput>>),
    UpdateOutcome(Uuid, RequestOutcome, String, oneshot::Sender<Result<()>>),
    CommitUpstreamObject(UpstreamObjectRecord, oneshot::Sender<Result<()>>),
    PublishConfig(
        Option<i64>,
        String,
        String,
        String,
        oneshot::Sender<Result<ConfigRevisionRecord>>,
    ),
    RecordAudit(AuditEventRecord, oneshot::Sender<Result<()>>),
    CreateAdminSession(AdminSessionRecord, oneshot::Sender<Result<()>>),
    RevokeAdminSession([u8; 32], oneshot::Sender<Result<bool>>),
    RevokeAdminSessionsForUser(String, oneshot::Sender<Result<u64>>),
    UpsertAdminUser(AdminUserRecord, oneshot::Sender<Result<()>>),
    PurgeExpired(oneshot::Sender<Result<u64>>),
    RecoverIncomplete(oneshot::Sender<Result<u64>>),
    RunMaintenancePurge(oneshot::Sender<Result<u64>>),
    AddDailyQuota(String, i32, u64, oneshot::Sender<Result<u64>>),
    ReserveDailyQuota(String, i32, u64, u64, oneshot::Sender<Result<u64>>),
    ReconcileDailyQuota(String, i32, u64, u64, oneshot::Sender<Result<u64>>),
}

enum StatsJob {
    Record(RequestStatRecord),
    PurgeBefore(String),
}

#[derive(Clone)]
pub struct SqliteStore {
    write_tx: mpsc::Sender<WriteJob>,
    stats_tx: mpsc::Sender<StatsJob>,
    read_conn: Arc<Mutex<Connection>>,
    stats_read_conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(
        core_path: &Path,
        stats_path: &Path,
        group_commit_ms: u64,
    ) -> Result<Self> {
        if let Some(parent) = core_path.parent()
            && !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    MaskdError::ServiceUnavailable {
                        code: "maskd_store_unavailable",
                        message: format!("failed creating sqlite dir: {e}"),
                    }
                })?;
            }
        if let Some(parent) = stats_path.parent()
            && !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    MaskdError::ServiceUnavailable {
                        code: "maskd_store_unavailable",
                        message: format!("failed creating stats sqlite dir: {e}"),
                    }
                })?;
            }

        let core_w = open_core_conn(core_path, false)?;
        core_w.execute_batch(SQLITE_CORE_DDL).map_err(map_sql_err)?;
        let core_r = open_core_conn(core_path, true)?;

        let stats_w = open_stats_conn(stats_path, false)?;
        stats_w.execute_batch(SQLITE_STATS_DDL).map_err(map_sql_err)?;
        let stats_r = open_stats_conn(stats_path, true)?;

        let (write_tx, write_rx) = mpsc::channel::<WriteJob>();
        let window = Duration::from_millis(group_commit_ms.min(5));
        std::thread::Builder::new()
            .name("maskd-sqlite-core-writer".into())
            .spawn(move || run_core_group_commit_loop(core_w, write_rx, window))
            .map_err(|e| MaskdError::Internal(format!("spawn sqlite writer failed: {e}")))?;

        let (stats_tx, stats_rx) = mpsc::channel::<StatsJob>();
        std::thread::Builder::new()
            .name("maskd-sqlite-stats-writer".into())
            .spawn(move || run_stats_writer_loop(stats_w, stats_rx))
            .map_err(|e| MaskdError::Internal(format!("spawn stats writer failed: {e}")))?;

        Ok(Self {
            write_tx,
            stats_tx,
            read_conn: Arc::new(Mutex::new(core_r)),
            stats_read_conn: Arc::new(Mutex::new(stats_r)),
        })
    }

    pub async fn ping(&self) -> Result<()> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let v: i32 = conn
                .query_row("SELECT 1", [], |r| r.get(0))
                .map_err(map_sql_err)?;
            if v == 1 {
                Ok(())
            } else {
                Err(store_unavail("ping returned unexpected value"))
            }
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    async fn send_write<T>(
        &self,
        make_job: impl FnOnce(oneshot::Sender<Result<T>>) -> WriteJob,
    ) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.write_tx
            .send(make_job(tx))
            .map_err(|_| store_unavail("sqlite writer thread exited"))?;
        rx.await
            .map_err(|_| store_unavail("sqlite writer dropped response"))?
    }

    pub async fn upsert_key_selector(&self, rec: KeySelectorRecord) -> Result<()> {
        self.send_write(|tx| WriteJob::UpsertSelector(rec, tx)).await
    }

    pub async fn set_key_selector_enabled(&self, id: Uuid, enabled: bool) -> Result<()> {
        self.send_write(|tx| WriteJob::SetSelectorEnabled(id, enabled, tx))
            .await
    }

    pub async fn delete_key_selector(&self, id: Uuid) -> Result<bool> {
        self.send_write(|tx| WriteJob::DeleteSelector(id, tx)).await
    }

    pub async fn list_key_selectors(&self) -> Result<Vec<KeySelectorRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT id, key_id, key_hmac, subject_id, label, enabled, policy_name, daily_token_quota, created_at FROM key_selectors")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map([], |row| {
                    let id_s: String = row.get(0)?;
                    let hmac_b: Vec<u8> = row.get(2)?;
                    let created_s: String = row.get(8)?;
                    Ok((id_s, row.get::<_, String>(1)?, hmac_b, row.get::<_, String>(3)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)? != 0, row.get::<_, String>(6)?, row.get::<_, Option<i64>>(7)?, created_s))
                })
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                let (id_s, key_id, hmac_b, subject_id, label, enabled, policy_name, quota, created_s) = r.map_err(map_sql_err)?;
                out.push(KeySelectorRecord {
                    id: Uuid::parse_str(&id_s).map_err(|e| map_err_str(&e.to_string()))?,
                    key_id,
                    key_hmac: slice_to_32(&hmac_b)?,
                    subject_id,
                    label,
                    enabled,
                    policy_name,
                    daily_token_quota: quota.map(|q| q as u64),
                    created_at: parse_dt(&created_s)?,
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn get_or_create_session(&self, candidate: SessionRecord) -> Result<SessionRecord> {
        self.send_write(|tx| WriteJob::GetOrCreateSession(candidate, tx))
            .await
    }

    pub async fn get_session_by_id(&self, session_id: Uuid) -> Result<Option<SessionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            query_session_by_id(&conn, session_id)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn list_sessions(&self, limit: usize, offset: usize) -> Result<Vec<SessionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at FROM sessions ORDER BY last_active_at DESC LIMIT ?1 OFFSET ?2")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![limit as i64, offset as i64], row_to_session)
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(map_sql_err)??);
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn revoke_session(&self, session_id: Uuid) -> Result<i64> {
        self.send_write(|tx| WriteJob::RevokeSession(session_id, tx))
            .await
    }

    pub async fn validate_and_renew_session(
        &self,
        session_id: Uuid,
        expected_generation: i64,
        idle_ttl_secs: u64,
    ) -> Result<DateTime<Utc>> {
        self.send_write(|tx| {
            WriteJob::ValidateAndRenewSession(session_id, expected_generation, idle_ttl_secs, tx)
        })
        .await
    }

    pub async fn list_active_sessions_for_rewrap(
        &self,
        exclude_key_id: &str,
    ) -> Result<Vec<SessionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        let excl = exclude_key_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at FROM sessions WHERE revoked = 0 AND wrapped_dek_key_id != ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![excl], row_to_session)
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(map_sql_err)??);
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn rewrap_session_deks(&self, updates: Vec<SessionDekUpdate>) -> Result<u64> {
        self.send_write(|tx| WriteJob::RewrapSessionDeks(updates, tx))
            .await
    }

    pub async fn count_sessions_by_kek(&self, key_id: &str) -> Result<u64> {
        let rc = Arc::clone(&self.read_conn);
        let kid = key_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sessions WHERE revoked = 0 AND wrapped_dek_key_id = ?1",
                    params![kid],
                    |r| r.get(0),
                )
                .map_err(map_sql_err)?;
            Ok(cnt.max(0) as u64)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn load_session_entries(&self, session_id: Uuid) -> Result<Vec<VaultEntryRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext FROM vault_entries WHERE session_id = ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![session_id.to_string()], row_to_vault_entry)
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(map_sql_err)??);
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn commit_request_and_entries(
        &self,
        input: RequestCommitInput,
    ) -> Result<RequestCommitOutput> {
        self.send_write(|tx| WriteJob::CommitRequest(input, tx))
            .await
    }

    pub async fn update_request_outcome(
        &self,
        request_id: Uuid,
        outcome: RequestOutcome,
        coverage_status: &str,
    ) -> Result<()> {
        let cov = coverage_status.to_string();
        self.send_write(|tx| WriteJob::UpdateOutcome(request_id, outcome, cov, tx))
            .await
    }

    pub async fn commit_upstream_object(&self, obj: UpstreamObjectRecord) -> Result<()> {
        self.send_write(|tx| WriteJob::CommitUpstreamObject(obj, tx))
            .await
    }

    pub async fn get_upstream_object(
        &self,
        object_kind: &str,
        object_id: &str,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<UpstreamObjectRecord>> {
        let rc = Arc::clone(&self.read_conn);
        let okind = object_kind.to_string();
        let oid = object_id.to_string();
        let sid = subject_id.to_string();
        let uid = upstream_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let row = conn
                .query_row(
                    "SELECT object_id, object_kind, subject_id, session_id, session_generation, upstream_id, parent_object_id, fingerprint, nonce, ciphertext, expires_at FROM upstream_objects WHERE object_kind = ?1 AND object_id = ?2 AND subject_id = ?3 AND upstream_id = ?4",
                    params![okind, oid, sid, uid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, Vec<u8>>(7)?,
                            r.get::<_, Vec<u8>>(8)?,
                            r.get::<_, Vec<u8>>(9)?,
                            r.get::<_, String>(10)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            let Some((object_id, object_kind, subject_id, sess_s, session_generation, upstream_id, parent_object_id, fp, nonce, ct, exp_s)) = row else {
                return Ok(None);
            };
            let mut stmt = conn
                .prepare("SELECT entry_id FROM object_entries WHERE object_kind = ?1 AND object_id = ?2 AND subject_id = ?3 AND upstream_id = ?4")
                .map_err(map_sql_err)?;
            let e_rows = stmt
                .query_map(params![object_kind, object_id, subject_id, upstream_id], |r| r.get::<_, String>(0))
                .map_err(map_sql_err)?;
            let mut inherited_entry_ids = Vec::new();
            for er in e_rows {
                let s = er.map_err(map_sql_err)?;
                inherited_entry_ids.push(Uuid::parse_str(&s).map_err(|e| map_err_str(&e.to_string()))?);
            }
            Ok(Some(UpstreamObjectRecord {
                object_id,
                object_kind,
                subject_id,
                session_id: Uuid::parse_str(&sess_s).map_err(|e| map_err_str(&e.to_string()))?,
                session_generation,
                upstream_id,
                parent_object_id,
                fingerprint: slice_to_32(&fp)?,
                nonce: slice_to_12(&nonce)?,
                ciphertext: ct,
                expires_at: parse_dt(&exp_s)?,
                inherited_entry_ids,
            }))
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn publish_config_revision(
        &self,
        expected_revision: Option<i64>,
        yaml_body: &str,
        sha256_hex: &str,
        actor: &str,
    ) -> Result<ConfigRevisionRecord> {
        let yb = yaml_body.to_string();
        let sh = sha256_hex.to_string();
        let ac = actor.to_string();
        self.send_write(|tx| WriteJob::PublishConfig(expected_revision, yb, sh, ac, tx))
            .await
    }

    pub async fn latest_config_revision(&self) -> Result<Option<ConfigRevisionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let row = conn
                .query_row(
                    "SELECT revision, yaml_body, sha256_hex, published_by, created_at FROM config_revisions ORDER BY revision DESC LIMIT 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            match row {
                Some((revision, yaml_body, sha256_hex, published_by, cs)) => Ok(Some(ConfigRevisionRecord {
                    revision,
                    yaml_body,
                    sha256_hex,
                    published_by,
                    created_at: parse_dt(&cs)?,
                })),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn list_config_revisions(&self, limit: usize) -> Result<Vec<ConfigRevisionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT revision, yaml_body, sha256_hex, published_by, created_at FROM config_revisions ORDER BY revision DESC LIMIT ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![limit as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                let (revision, yaml_body, sha256_hex, published_by, cs) = r.map_err(map_sql_err)?;
                out.push(ConfigRevisionRecord {
                    revision,
                    yaml_body,
                    sha256_hex,
                    published_by,
                    created_at: parse_dt(&cs)?,
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn record_audit(&self, event: AuditEventRecord) -> Result<()> {
        self.send_write(|tx| WriteJob::RecordAudit(event, tx)).await
    }

    pub async fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEventRecord>> {
        let rc = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT event_id, actor, action, target_id, revision, outcome, metadata_json, created_at FROM audit_events ORDER BY created_at DESC LIMIT ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![limit as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                let (eid, actor, action, target_id, revision, outcome, metadata_json, cs) = r.map_err(map_sql_err)?;
                out.push(AuditEventRecord {
                    event_id: Uuid::parse_str(&eid).map_err(|e| map_err_str(&e.to_string()))?,
                    actor,
                    action,
                    target_id,
                    revision,
                    outcome,
                    metadata_json,
                    created_at: parse_dt(&cs)?,
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn record_request_stat(&self, stat: RequestStatRecord) -> Result<()> {
        // Non-blocking best-effort stats enqueue: never blocks core request path
        let _ = self.stats_tx.send(StatsJob::Record(stat));
        Ok(())
    }

    pub async fn overview_stats(&self) -> Result<OverviewStats> {
        let rc = Arc::clone(&self.stats_read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("stats lock poisoned"))?;
            let mut out = conn
                .query_row(
                    "SELECT COUNT(*),
                            SUM(CASE WHEN coverage_status != 'bypass' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN coverage_status = 'bypass' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN outcome != 'completed' THEN 1 ELSE 0 END),
                            COALESCE(SUM(redaction_count), 0),
                            COALESCE(SUM(scanned_text_bytes), 0),
                            COALESCE(SUM(opf_tokens), 0)
                     FROM request_stats",
                    [],
                    |r| {
                        Ok(OverviewStats {
                            total_requests: r.get::<_, i64>(0)? as u64,
                            protected_requests: r.get::<_, Option<i64>>(1)?.unwrap_or(0) as u64,
                            bypass_requests: r.get::<_, Option<i64>>(2)?.unwrap_or(0) as u64,
                            error_requests: r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                            total_redactions: r.get::<_, i64>(4)? as u64,
                            total_scanned_bytes: r.get::<_, i64>(5)? as u64,
                            total_opf_tokens: r.get::<_, i64>(6)? as u64,
                            ..Default::default()
                        })
                    },
                )
                .map_err(map_sql_err)?;

            let mut stmt = conn
                .prepare("SELECT total_latency_us FROM request_stats ORDER BY created_at DESC LIMIT 1000")
                .map_err(map_sql_err)?;
            let mut lats: Vec<u64> = stmt
                .query_map([], |r| r.get::<_, i64>(0).map(|v| v.max(0) as u64))
                .map_err(map_sql_err)?
                .filter_map(|v| v.ok())
                .collect();
            if !lats.is_empty() {
                lats.sort_unstable();
                let n = lats.len();
                out.p50_latency_us = lats[(n - 1) * 50 / 100];
                out.p95_latency_us = lats[(n - 1) * 95 / 100];
                out.p99_latency_us = lats[(n - 1) * 99 / 100];
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn recent_request_diags(&self, limit: usize) -> Result<Vec<RequestStatRecord>> {
        let rc = Arc::clone(&self.stats_read_conn);
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("stats lock poisoned"))?;
            let mut stmt = conn
                .prepare("SELECT request_id, protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at FROM request_stats ORDER BY created_at DESC LIMIT ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![limit as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)? as u64,
                        r.get::<_, i64>(5)? as u64,
                        r.get::<_, i64>(6)? as u64,
                        r.get::<_, i64>(7)? as u64,
                        r.get::<_, i64>(8)? as u64,
                        r.get::<_, i64>(9)? as u64,
                        r.get::<_, i64>(10)? as u64,
                        r.get::<_, i64>(11)? as u64,
                        r.get::<_, i64>(12)? as u64,
                        r.get::<_, i64>(13)? as u64,
                        r.get::<_, String>(14)?,
                    ))
                })
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                let (rid, protocol, outcome_s, cov_s, scanned, opaque, media, ext_ref, redactions, opf_tok, fwd_tok, tot_us, det_us, st_us, cs) = r.map_err(map_sql_err)?;
                out.push(RequestStatRecord {
                    request_id: Uuid::parse_str(&rid).map_err(|e| map_err_str(&e.to_string()))?,
                    protocol,
                    outcome: parse_outcome(&outcome_s),
                    coverage: CoverageReport {
                        status: Some(parse_coverage(&cov_s)),
                        scanned_text_bytes: scanned,
                        opaque_bytes: opaque,
                        media_bytes: media,
                        external_reference_count: ext_ref,
                        redaction_count: redactions,
                        coverage_reasons: Vec::new(),
                    },
                    opf_tokens: opf_tok,
                    forward_tokens: fwd_tok,
                    total_latency_us: tot_us,
                    detect_latency_us: det_us,
                    store_latency_us: st_us,
                    created_at: parse_dt(&cs)?,
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn create_admin_session(&self, sess: AdminSessionRecord) -> Result<()> {
        self.send_write(|tx| WriteJob::CreateAdminSession(sess, tx))
            .await
    }

    pub async fn revoke_admin_session(&self, token_hash: &[u8; 32]) -> Result<bool> {
        let th = *token_hash;
        self.send_write(move |tx| WriteJob::RevokeAdminSession(th, tx))
            .await
    }

    pub async fn revoke_admin_sessions_for_user(&self, username: &str) -> Result<u64> {
        let u = username.to_string();
        self.send_write(move |tx| WriteJob::RevokeAdminSessionsForUser(u, tx))
            .await
    }

    pub async fn get_admin_session(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<AdminSessionRecord>> {
        let rc = Arc::clone(&self.read_conn);
        let th = token_hash.to_vec();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let row = conn
                .query_row(
                    "SELECT token_hash, username, role, csrf_token, expires_at, revoked FROM admin_sessions WHERE token_hash = ?1",
                    params![th],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)? != 0,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            match row {
                Some((th, username, role, csrf_token, exp_s, revoked)) => Ok(Some(AdminSessionRecord {
                    token_hash: slice_to_32(&th)?,
                    username,
                    role,
                    csrf_token,
                    expires_at: parse_dt(&exp_s)?,
                    revoked,
                })),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn upsert_admin_user(&self, user: AdminUserRecord) -> Result<()> {
        self.send_write(|tx| WriteJob::UpsertAdminUser(user, tx))
            .await
    }

    pub async fn get_admin_user(&self, username: &str) -> Result<Option<AdminUserRecord>> {
        let rc = Arc::clone(&self.read_conn);
        let u = username.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let row = conn
                .query_row(
                    "SELECT username, role, password_hash, enabled FROM admin_users WHERE username = ?1",
                    params![u],
                    |r| {
                        Ok(AdminUserRecord {
                            username: r.get(0)?,
                            role: r.get(1)?,
                            password_hash: r.get(2)?,
                            enabled: r.get::<_, i64>(3)? != 0,
                        })
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            Ok(row)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        self.send_write(WriteJob::PurgeExpired).await
    }

    pub async fn recover_incomplete_requests(&self) -> Result<u64> {
        self.send_write(WriteJob::RecoverIncomplete).await
    }

    pub async fn run_maintenance_purge(&self, stats_retention_days: u32) -> Result<u64> {
        let core_purged = self
            .send_write(WriteJob::RunMaintenancePurge)
            .await?;
        let cutoff = (Utc::now() - chrono::Duration::days(stats_retention_days as i64)).to_rfc3339();
        let _ = self.stats_tx.send(StatsJob::PurgeBefore(cutoff));
        Ok(core_purged)
    }

    pub async fn get_request_diag(&self, request_id: Uuid) -> Result<Option<RequestStatRecord>> {
        let rc_stats = Arc::clone(&self.stats_read_conn);
        let rc_core = Arc::clone(&self.read_conn);
        tokio::task::spawn_blocking(move || {
            let rid_s = request_id.to_string();
            {
                let conn = rc_stats.lock().map_err(|_| store_unavail("stats lock poisoned"))?;
                let row = conn
                    .query_row(
                        "SELECT protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at
                         FROM request_stats WHERE request_id = ?1",
                        params![rid_s],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, i64>(3)? as u64,
                                r.get::<_, i64>(4)? as u64,
                                r.get::<_, i64>(5)? as u64,
                                r.get::<_, i64>(6)? as u64,
                                r.get::<_, i64>(7)? as u64,
                                r.get::<_, i64>(8)? as u64,
                                r.get::<_, i64>(9)? as u64,
                                r.get::<_, i64>(10)? as u64,
                                r.get::<_, i64>(11)? as u64,
                                r.get::<_, i64>(12)? as u64,
                                r.get::<_, String>(13)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(map_sql_err)?;
                if let Some((protocol, outcome_s, cov_s, scanned, opaque, media, ext_ref, redactions, opf_tok, fwd_tok, tot_us, det_us, st_us, cs)) = row {
                    return Ok(Some(RequestStatRecord {
                        request_id,
                        protocol,
                        outcome: parse_outcome(&outcome_s),
                        coverage: CoverageReport {
                            status: Some(parse_coverage(&cov_s)),
                            scanned_text_bytes: scanned,
                            opaque_bytes: opaque,
                            media_bytes: media,
                            external_reference_count: ext_ref,
                            redaction_count: redactions,
                            coverage_reasons: Vec::new(),
                        },
                        opf_tokens: opf_tok,
                        forward_tokens: fwd_tok,
                        total_latency_us: tot_us,
                        detect_latency_us: det_us,
                        store_latency_us: st_us,
                        created_at: parse_dt(&cs)?,
                    }));
                }
            }

            let conn = rc_core.lock().map_err(|_| store_unavail("core lock poisoned"))?;
            let row = conn
                .query_row(
                    "SELECT protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, created_at
                     FROM requests WHERE request_id = ?1",
                    params![rid_s],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)? as u64,
                            r.get::<_, i64>(4)? as u64,
                            r.get::<_, i64>(5)? as u64,
                            r.get::<_, i64>(6)? as u64,
                            r.get::<_, String>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            match row {
                Some((protocol, outcome_s, cov_s, scanned, opaque, media, ext_ref, cs)) => {
                    Ok(Some(RequestStatRecord {
                        request_id,
                        protocol,
                        outcome: parse_outcome(&outcome_s),
                        coverage: CoverageReport {
                            status: Some(parse_coverage(&cov_s)),
                            scanned_text_bytes: scanned,
                            opaque_bytes: opaque,
                            media_bytes: media,
                            external_reference_count: ext_ref,
                            redaction_count: 0,
                            coverage_reasons: Vec::new(),
                        },
                        opf_tokens: 0,
                        forward_tokens: 0,
                        total_latency_us: 0,
                        detect_latency_us: 0,
                        store_latency_us: 0,
                        created_at: parse_dt(&cs)?,
                    }))
                }
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn get_daily_quota_usage(&self, subject_id: &str, day_key: i32) -> Result<u64> {
        let rc = Arc::clone(&self.read_conn);
        let sub = subject_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = rc.lock().map_err(|_| store_unavail("lock poisoned"))?;
            let val: Option<i64> = conn
                .query_row(
                    "SELECT tokens_used FROM daily_quotas WHERE subject_id = ?1 AND day_key = ?2",
                    params![sub, day_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sql_err)?;
            Ok(val.unwrap_or(0).max(0) as u64)
        })
        .await
        .map_err(|e| store_unavail(&e.to_string()))?
    }

    pub async fn add_daily_quota_usage(
        &self,
        subject_id: &str,
        day_key: i32,
        delta: u64,
    ) -> Result<u64> {
        let sub = subject_id.to_string();
        self.send_write(move |tx| WriteJob::AddDailyQuota(sub, day_key, delta, tx))
            .await
    }

    pub async fn reserve_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        amount: u64,
        limit: u64,
    ) -> Result<u64> {
        let sub = subject_id.to_string();
        self.send_write(move |tx| WriteJob::ReserveDailyQuota(sub, day_key, amount, limit, tx))
            .await
    }

    pub async fn reconcile_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        reserved: u64,
        actual: u64,
    ) -> Result<u64> {
        let sub = subject_id.to_string();
        self.send_write(move |tx| WriteJob::ReconcileDailyQuota(sub, day_key, reserved, actual, tx))
            .await
    }

    /// Perform consistent online SQLite backup using `sqlite3_backup` API.
    pub fn backup_core_to_file(core_path: &Path, dst_path: &Path) -> Result<()> {
        let src = open_core_conn(core_path, true)?;
        let mut dst = Connection::open(dst_path).map_err(map_sql_err)?;
        let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(map_sql_err)?;
        backup
            .run_to_completion(256, Duration::from_millis(5), None)
            .map_err(map_sql_err)?;
        Ok(())
    }
}

fn open_core_conn(path: &Path, read_only: bool) -> Result<Connection> {
    let conn = Connection::open(path).map_err(map_sql_err)?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(map_sql_err)?;
    if read_only {
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA journal_mode = WAL;")
            .map_err(map_sql_err)?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(map_sql_err)?;
    }
    Ok(conn)
}

fn open_stats_conn(path: &Path, read_only: bool) -> Result<Connection> {
    let conn = Connection::open(path).map_err(map_sql_err)?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(map_sql_err)?;
    if read_only {
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA journal_mode = WAL;")
            .map_err(map_sql_err)?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(map_sql_err)?;
    }
    Ok(conn)
}

/// Dedicated core SQLite writer with micro-batch Group Commit (`BEGIN IMMEDIATE ... COMMIT`).
fn run_core_group_commit_loop(
    mut conn: Connection,
    rx: mpsc::Receiver<WriteJob>,
    batch_window: Duration,
) {
    while let Ok(first) = rx.recv() {
        let mut batch = Vec::with_capacity(32);
        batch.push(first);
        if !batch_window.is_zero() {
            let deadline = Instant::now() + batch_window;
            while batch.len() < 64 {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    break;
                }
                match rx.recv_timeout(remain) {
                    Ok(job) => batch.push(job),
                    Err(_) => break,
                }
            }
        } else {
            while batch.len() < 64 {
                match rx.try_recv() {
                    Ok(job) => batch.push(job),
                    Err(_) => break,
                }
            }
        }

        // Execute entire batch under one IMMEDIATE transaction -> single fsync!
        if batch.len() == 1 {
            exec_single_job(&mut conn, batch.pop().unwrap());
            continue;
        }

        let fallback_jobs: Option<Vec<WriteJob>> = match conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        {
            Ok(tx) => {
                let mut results = Vec::with_capacity(batch.len());
                let mut jobs = Vec::with_capacity(batch.len());
                let mut all_ok = true;
                for job in batch {
                    let res = apply_job_in_tx(&tx, &job);
                    if res.is_err() {
                        all_ok = false;
                    }
                    results.push(res);
                    jobs.push(job);
                }
                if all_ok {
                    if let Err(e) = tx.commit() {
                        let msg = format!("sqlite group commit failed: {e}");
                        for job in jobs {
                            reply_err(job, store_unavail(&msg));
                        }
                    } else {
                        for (job, res) in jobs.into_iter().zip(results) {
                            deliver_result(job, res);
                        }
                    }
                    None
                } else {
                    let _ = tx.rollback();
                    Some(jobs)
                }
            }
            Err(e) => {
                let msg = format!("sqlite begin tx failed: {e}");
                for job in batch {
                    reply_err(job, store_unavail(&msg));
                }
                None
            }
        };
        if let Some(jobs) = fallback_jobs {
            for job in jobs {
                exec_single_job(&mut conn, job);
            }
        }
    }
}

enum JobOutcome {
    Unit,
    Bool(bool),
    Session(SessionRecord),
    DateTime(DateTime<Utc>),
    I64(i64),
    U64(u64),
    Commit(RequestCommitOutput),
    ConfigRev(ConfigRevisionRecord),
}

fn exec_single_job(conn: &mut Connection, job: WriteJob) {
    let res = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(tx) => match apply_job_in_tx(&tx, &job) {
            Ok(out) => match tx.commit() {
                Ok(()) => Ok(out),
                Err(e) => Err(map_sql_err(e)),
            },
            Err(e) => Err(e),
        },
        Err(e) => Err(map_sql_err(e)),
    };
    deliver_result(job, res);
}

fn apply_job_in_tx(tx: &rusqlite::Transaction<'_>, job: &WriteJob) -> Result<JobOutcome> {
    match job {
        WriteJob::UpsertSelector(rec, _) => {
            tx.execute(
                "INSERT INTO key_selectors (id, key_id, key_hmac, subject_id, label, enabled, policy_name, daily_token_quota, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(key_hmac) DO UPDATE SET enabled=excluded.enabled, policy_name=excluded.policy_name, label=excluded.label, daily_token_quota=excluded.daily_token_quota",
                params![
                    rec.id.to_string(),
                    rec.key_id,
                    rec.key_hmac.as_slice(),
                    rec.subject_id,
                    rec.label,
                    if rec.enabled { 1i64 } else { 0i64 },
                    rec.policy_name,
                    rec.daily_token_quota.map(|v| v as i64),
                    rec.created_at.to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::Unit)
        }
        WriteJob::SetSelectorEnabled(id, enabled, _) => {
            tx.execute(
                "UPDATE key_selectors SET enabled = ?2 WHERE id = ?1",
                params![id.to_string(), if *enabled { 1i64 } else { 0i64 }],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::Unit)
        }
        WriteJob::DeleteSelector(id, _) => {
            let n = tx
                .execute(
                    "DELETE FROM key_selectors WHERE id = ?1",
                    params![id.to_string()],
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::Bool(n > 0))
        }
        WriteJob::GetOrCreateSession(cand, _) => {
            tx.execute(
                "INSERT INTO sessions (session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(subject_id, upstream_id, session_hash) DO NOTHING",
                params![
                    cand.session_id.to_string(),
                    cand.subject_id,
                    cand.upstream_id,
                    cand.session_hash.as_slice(),
                    cand.generation,
                    cand.wrapped_dek_key_id,
                    cand.wrapped_dek_nonce.as_slice(),
                    cand.wrapped_dek_ct,
                    cand.idle_expires_at.to_rfc3339(),
                    cand.abs_expires_at.to_rfc3339(),
                    if cand.revoked { 1i64 } else { 0i64 },
                    cand.created_at.to_rfc3339(),
                    cand.last_active_at.to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;

            let mut existing = tx
                .query_row(
                    "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
                     FROM sessions WHERE subject_id = ?1 AND upstream_id = ?2 AND session_hash = ?3",
                    params![cand.subject_id, cand.upstream_id, cand.session_hash.as_slice()],
                    row_to_session,
                )
                .map_err(map_sql_err)??;

            if existing.revoked {
                return Err(MaskdError::Unauthorized("session has been revoked".into()));
            }
            let now = Utc::now();
            if now > existing.idle_expires_at || now > existing.abs_expires_at {
                return Err(MaskdError::Unauthorized("session has expired".into()));
            }
            // Sliding idle TTL renewal
            tx.execute(
                "UPDATE sessions SET last_active_at = ?2, idle_expires_at = ?3 WHERE session_id = ?1",
                params![
                    existing.session_id.to_string(),
                    now.to_rfc3339(),
                    cand.idle_expires_at.min(existing.abs_expires_at).to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;
            existing.last_active_at = now;
            Ok(JobOutcome::Session(existing))
        }
        WriteJob::RevokeSession(sid, _) => {
            tx.execute(
                "UPDATE sessions SET revoked = 1, generation = generation + 1 WHERE session_id = ?1",
                params![sid.to_string()],
            )
            .map_err(map_sql_err)?;
            let generation: i64 = tx
                .query_row(
                    "SELECT generation FROM sessions WHERE session_id = ?1",
                    params![sid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sql_err)?
                .unwrap_or(0);
            tx.execute("DELETE FROM vault_entries WHERE session_id = ?1", params![sid.to_string()])
                .map_err(map_sql_err)?;
            Ok(JobOutcome::I64(generation))
        }
        WriteJob::ValidateAndRenewSession(sid, expected_gen, idle_ttl_secs, _) => {
            let row = tx
                .query_row(
                    "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = ?1",
                    params![sid.to_string()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)? != 0,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            let Some((generation, revoked, idle_s, abs_s)) = row else {
                return Err(MaskdError::Unauthorized("session missing".into()));
            };
            let now = Utc::now();
            let idle_exp = parse_dt(&idle_s)?;
            let abs_exp = parse_dt(&abs_s)?;
            if revoked || generation != *expected_gen || now > idle_exp || now > abs_exp {
                return Err(MaskdError::Unauthorized(
                    "session revoked, expired, or generation mismatch".into(),
                ));
            }
            let new_idle = (now + chrono::Duration::seconds(*idle_ttl_secs as i64)).min(abs_exp);
            tx.execute(
                "UPDATE sessions SET last_active_at = ?2, idle_expires_at = ?3 WHERE session_id = ?1",
                params![sid.to_string(), now.to_rfc3339(), new_idle.to_rfc3339()],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::DateTime(new_idle))
        }
        WriteJob::RewrapSessionDeks(updates, _) => {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE sessions SET wrapped_dek_key_id = ?2, wrapped_dek_nonce = ?3, wrapped_dek_ct = ?4 WHERE session_id = ?1 AND revoked = 0",
                )
                .map_err(map_sql_err)?;
            let mut count = 0u64;
            for upd in updates {
                let n = stmt
                    .execute(params![
                        upd.session_id.to_string(),
                        upd.wrapped_dek_key_id,
                        upd.wrapped_dek_nonce.as_slice(),
                        upd.wrapped_dek_ct,
                    ])
                    .map_err(map_sql_err)?;
                count += n as u64;
            }
            Ok(JobOutcome::U64(count))
        }
        WriteJob::CommitRequest(inp, _) => {
            // Atomically verify session validity, generation fence, AND idle/absolute expiry
            let row = tx
                .query_row(
                    "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = ?1",
                    params![inp.session_id.to_string()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)? != 0,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            let now = Utc::now();
            match row {
                Some((generation, revoked, idle_s, abs_s)) => {
                    let idle_exp = parse_dt(&idle_s)?;
                    let abs_exp = parse_dt(&abs_s)?;
                    if revoked
                        || generation != inp.session_generation
                        || now > idle_exp
                        || now > abs_exp
                    {
                        return Err(MaskdError::Unauthorized(
                            "session revoked, expired, or generation mismatch before dispatch"
                                .into(),
                        ));
                    }
                    let new_idle =
                        (now + chrono::Duration::seconds(inp.renew_idle_ttl_secs as i64)).min(abs_exp);
                    tx.execute(
                        "UPDATE sessions SET last_active_at = ?2, idle_expires_at = ?3 WHERE session_id = ?1",
                        params![
                            inp.session_id.to_string(),
                            now.to_rfc3339(),
                            new_idle.to_rfc3339()
                        ],
                    )
                    .map_err(map_sql_err)?;
                }
                None => {
                    return Err(MaskdError::Unauthorized(
                        "session missing before dispatch".into(),
                    ))
                }
            }

            let mut committed_entries = Vec::with_capacity(inp.new_entries.len());
            let mut authorized_entry_ids = inp.authorized_existing_entry_ids.clone();

            {
                let mut ins = tx
                    .prepare_cached(
                        "INSERT INTO vault_entries (entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(session_id, orig_hmac) DO NOTHING",
                    )
                    .map_err(map_sql_err)?;
                let mut sel = tx
                    .prepare_cached(
                        "SELECT entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext
                         FROM vault_entries WHERE session_id = ?1 AND orig_hmac = ?2",
                    )
                    .map_err(map_sql_err)?;

                let now_s = Utc::now().to_rfc3339();
                for ne in &inp.new_entries {
                    ins.execute(params![
                        ne.entry_id.to_string(),
                        ne.session_id.to_string(),
                        ne.orig_hmac.as_slice(),
                        ne.alias,
                        ne.entity_type,
                        if ne.is_literal_escape { 1i64 } else { 0i64 },
                        ne.nonce.as_slice(),
                        ne.ciphertext,
                        now_s,
                    ])
                    .map_err(|e| {
                        if e.to_string().contains("vault_entries.session_id, vault_entries.alias") {
                            MaskdError::RewriteConflict("alias collision".into())
                        } else {
                            map_sql_err(e)
                        }
                    })?;

                    let winning = sel
                        .query_row(
                            params![ne.session_id.to_string(), ne.orig_hmac.as_slice()],
                            row_to_vault_entry,
                        )
                        .map_err(map_sql_err)??;
                    authorized_entry_ids.push(winning.entry_id);
                    committed_entries.push(winning);
                }
            }

            tx.execute(
                "INSERT INTO requests (request_id, session_id, session_generation, subject_id, protocol, config_revision, manifest_digest, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, coverage_status, outcome, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'prepared', ?13)",
                params![
                    inp.request_id.to_string(),
                    inp.session_id.to_string(),
                    inp.session_generation,
                    inp.subject_id,
                    inp.protocol,
                    inp.config_revision,
                    inp.manifest_digest.as_slice(),
                    inp.scanned_text_bytes as i64,
                    inp.opaque_bytes as i64,
                    inp.media_bytes as i64,
                    inp.external_ref_count as i64,
                    inp.coverage_status,
                    Utc::now().to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;

            {
                let mut re_ins = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO request_entries (request_id, entry_id) VALUES (?1, ?2)",
                    )
                    .map_err(map_sql_err)?;
                let rid = inp.request_id.to_string();
                for eid in &authorized_entry_ids {
                    re_ins
                        .execute(params![rid, eid.to_string()])
                        .map_err(map_sql_err)?;
                }
            }

            Ok(JobOutcome::Commit(RequestCommitOutput {
                committed_entries,
                authorized_entry_ids,
            }))
        }
        WriteJob::UpdateOutcome(rid, outcome, cov, _) => {
            tx.execute(
                "UPDATE requests SET outcome = ?2, coverage_status = ?3 WHERE request_id = ?1",
                params![rid.to_string(), outcome.as_str(), cov],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::Unit)
        }
        WriteJob::CommitUpstreamObject(obj, _) => {
            // Verify owning session is active and matches generation fence
            let now = Utc::now();
            let sess_row = tx
                .query_row(
                    "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = ?1",
                    params![obj.session_id.to_string()],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)? != 0,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql_err)?;
            match sess_row {
                Some((gen_v, rev, idle_s, abs_s))
                    if !rev
                        && gen_v == obj.session_generation
                        && now <= parse_dt(&idle_s)?
                        && now <= parse_dt(&abs_s)? => {}
                _ => {
                    return Err(MaskdError::Unauthorized(
                        "owning session revoked, expired, or generation mismatch".into(),
                    ));
                }
            }

            // Reject object ID collisions owned by a different session or generation
            let existing_owner = tx
                .query_row(
                    "SELECT session_id, session_generation FROM upstream_objects WHERE object_kind = ?1 AND object_id = ?2 AND subject_id = ?3 AND upstream_id = ?4",
                    params![obj.object_kind, obj.object_id, obj.subject_id, obj.upstream_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()
                .map_err(map_sql_err)?;
            if let Some((ex_sid, ex_gen)) = existing_owner {
                if ex_sid != obj.session_id.to_string() || ex_gen != obj.session_generation {
                    return Err(MaskdError::RewriteConflict(
                        "upstream object ID collision with different session ownership".into(),
                    ));
                }
                tx.execute(
                    "UPDATE upstream_objects SET parent_object_id = ?5, fingerprint = ?6, nonce = ?7, ciphertext = ?8, expires_at = ?9 WHERE object_kind = ?1 AND object_id = ?2 AND subject_id = ?3 AND upstream_id = ?4",
                    params![
                        obj.object_kind,
                        obj.object_id,
                        obj.subject_id,
                        obj.upstream_id,
                        obj.parent_object_id,
                        obj.fingerprint.as_slice(),
                        obj.nonce.as_slice(),
                        obj.ciphertext,
                        obj.expires_at.to_rfc3339(),
                    ],
                )
                .map_err(map_sql_err)?;
            } else {
                tx.execute(
                    "INSERT INTO upstream_objects (object_id, object_kind, subject_id, session_id, session_generation, upstream_id, parent_object_id, fingerprint, nonce, ciphertext, expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        obj.object_id,
                        obj.object_kind,
                        obj.subject_id,
                        obj.session_id.to_string(),
                        obj.session_generation,
                        obj.upstream_id,
                        obj.parent_object_id,
                        obj.fingerprint.as_slice(),
                        obj.nonce.as_slice(),
                        obj.ciphertext,
                        obj.expires_at.to_rfc3339(),
                        now.to_rfc3339(),
                    ],
                )
                .map_err(map_sql_err)?;
            }

            // Replace (never accumulate) authorization rows for this object
            tx.execute(
                "DELETE FROM object_entries WHERE object_kind = ?1 AND object_id = ?2 AND subject_id = ?3 AND upstream_id = ?4",
                params![obj.object_kind, obj.object_id, obj.subject_id, obj.upstream_id],
            )
            .map_err(map_sql_err)?;

            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO object_entries (object_kind, object_id, subject_id, upstream_id, entry_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(map_sql_err)?;
            for eid in &obj.inherited_entry_ids {
                stmt.execute(params![
                    obj.object_kind,
                    obj.object_id,
                    obj.subject_id,
                    obj.upstream_id,
                    eid.to_string()
                ])
                .map_err(map_sql_err)?;
            }
            Ok(JobOutcome::Unit)
        }
        WriteJob::PublishConfig(expected, yaml_body, sha, actor, _) => {
            let latest: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(revision), 0) FROM config_revisions",
                    [],
                    |r| r.get(0),
                )
                .map_err(map_sql_err)?;
            if let Some(exp) = expected
                && *exp != latest {
                    return Err(MaskdError::RewriteConflict(format!(
                        "config revision conflict: expected {exp}, current {latest}"
                    )));
                }
            let now = Utc::now();
            tx.execute(
                "INSERT INTO config_revisions (yaml_body, sha256_hex, published_by, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![yaml_body, sha, actor, now.to_rfc3339()],
            )
            .map_err(map_sql_err)?;
            let rev = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO audit_events (event_id, actor, action, target_id, revision, outcome, metadata_json, created_at) VALUES (?1, ?2, 'config_publish', 'global_config', ?3, 'ok', ?4, ?5)",
                params![
                    Uuid::new_v4().to_string(),
                    actor,
                    rev,
                    format!("{{\"sha256\":\"{sha}\"}}"),
                    now.to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::ConfigRev(ConfigRevisionRecord {
                revision: rev,
                yaml_body: yaml_body.clone(),
                sha256_hex: sha.clone(),
                published_by: actor.clone(),
                created_at: now,
            }))
        }
        WriteJob::RecordAudit(ev, _) => {
            tx.execute(
                "INSERT INTO audit_events (event_id, actor, action, target_id, revision, outcome, metadata_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    ev.event_id.to_string(),
                    ev.actor,
                    ev.action,
                    ev.target_id,
                    ev.revision,
                    ev.outcome,
                    ev.metadata_json,
                    ev.created_at.to_rfc3339()
                ],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::Unit)
        }
        WriteJob::CreateAdminSession(s, _) => {
            tx.execute(
                "INSERT INTO admin_sessions (token_hash, username, role, csrf_token, expires_at, revoked) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    s.token_hash.as_slice(),
                    s.username,
                    s.role,
                    s.csrf_token,
                    s.expires_at.to_rfc3339(),
                    if s.revoked { 1i64 } else { 0i64 }
                ],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::Unit)
        }
        WriteJob::RevokeAdminSession(th, _) => {
            let n = tx
                .execute(
                    "UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0",
                    params![th.as_slice()],
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::Bool(n > 0))
        }
        WriteJob::RevokeAdminSessionsForUser(username, _) => {
            let n = tx
                .execute(
                    "UPDATE admin_sessions SET revoked = 1 WHERE username = ?1 AND revoked = 0",
                    params![username],
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(n as u64))
        }
        WriteJob::UpsertAdminUser(u, _) => {
            let prev = tx
                .query_row(
                    "SELECT role, password_hash, enabled FROM admin_users WHERE username = ?1",
                    params![u.username],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? != 0)),
                )
                .optional()
                .map_err(map_sql_err)?;
            tx.execute(
                "INSERT INTO admin_users (username, role, password_hash, enabled) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(username) DO UPDATE SET role=excluded.role, password_hash=excluded.password_hash, enabled=excluded.enabled",
                params![
                    u.username,
                    u.role,
                    u.password_hash,
                    if u.enabled { 1i64 } else { 0i64 }
                ],
            )
            .map_err(map_sql_err)?;
            if let Some((prev_role, prev_pw, prev_enabled)) = prev
                && (prev_role != u.role || prev_pw != u.password_hash || prev_enabled != u.enabled)
            {
                tx.execute(
                    "UPDATE admin_sessions SET revoked = 1 WHERE username = ?1 AND revoked = 0",
                    params![u.username],
                )
                .map_err(map_sql_err)?;
            }
            Ok(JobOutcome::Unit)
        }
        WriteJob::PurgeExpired(_) => {
            let now_s = Utc::now().to_rfc3339();
            let count = tx
                .execute(
                    "DELETE FROM sessions WHERE (idle_expires_at < ?1 OR abs_expires_at < ?1 OR revoked = 1)
                     AND session_id NOT IN (SELECT session_id FROM request_leases)",
                    params![now_s],
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(count as u64))
        }
        WriteJob::RecoverIncomplete(_) => {
            let count = tx
                .execute(
                    "UPDATE requests SET outcome = 'outcome_unknown' WHERE outcome = 'prepared'",
                    [],
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(count as u64))
        }
        WriteJob::RunMaintenancePurge(_) => {
            let now_s = Utc::now().to_rfc3339();
            let mut total = 0u64;
            total += tx
                .execute(
                    "DELETE FROM sessions WHERE (idle_expires_at < ?1 OR abs_expires_at < ?1 OR revoked = 1)
                     AND session_id NOT IN (SELECT session_id FROM request_leases)",
                    params![now_s],
                )
                .map_err(map_sql_err)? as u64;
            total += tx
                .execute(
                    "DELETE FROM upstream_objects WHERE expires_at < ?1",
                    params![now_s],
                )
                .map_err(map_sql_err)? as u64;
            total += tx
                .execute(
                    "DELETE FROM object_entries WHERE NOT EXISTS (
                        SELECT 1 FROM upstream_objects u
                        WHERE u.object_kind = object_entries.object_kind
                          AND u.object_id = object_entries.object_id
                          AND u.subject_id = object_entries.subject_id
                          AND u.upstream_id = object_entries.upstream_id
                    )",
                    [],
                )
                .map_err(map_sql_err)? as u64;
            total += tx
                .execute(
                    "DELETE FROM admin_sessions WHERE expires_at < ?1 OR revoked = 1",
                    params![now_s],
                )
                .map_err(map_sql_err)? as u64;
            Ok(JobOutcome::U64(total))
        }
        WriteJob::AddDailyQuota(sub, day_key, delta, _) => {
            let total: i64 = tx
                .query_row(
                    "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES (?1, ?2, ?3)
                     ON CONFLICT(subject_id, day_key) DO UPDATE SET tokens_used = tokens_used + excluded.tokens_used
                     RETURNING tokens_used",
                    params![sub, *day_key, *delta as i64],
                    |r| r.get(0),
                )
                .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(total.max(0) as u64))
        }
        WriteJob::ReserveDailyQuota(sub, day_key, amount, limit, _) => {
            let cur: i64 = tx
                .query_row(
                    "SELECT tokens_used FROM daily_quotas WHERE subject_id = ?1 AND day_key = ?2",
                    params![sub, *day_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sql_err)?
                .unwrap_or(0)
                .max(0);
            let next = (cur as u64).saturating_add(*amount);
            if next > *limit {
                return Err(MaskdError::Overloaded {
                    code: "maskd_daily_quota_exceeded",
                    message: format!("daily token quota ({limit}) exceeded for subject"),
                    retry_after_secs: 60,
                });
            }
            tx.execute(
                "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES (?1, ?2, ?3)
                 ON CONFLICT(subject_id, day_key) DO UPDATE SET tokens_used = ?3",
                params![sub, *day_key, next as i64],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(next))
        }
        WriteJob::ReconcileDailyQuota(sub, day_key, reserved, actual, _) => {
            let cur: i64 = tx
                .query_row(
                    "SELECT tokens_used FROM daily_quotas WHERE subject_id = ?1 AND day_key = ?2",
                    params![sub, *day_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sql_err)?
                .unwrap_or(0)
                .max(0);
            let adjusted = if *actual >= *reserved {
                (cur as u64).saturating_add(*actual - *reserved)
            } else {
                (cur as u64).saturating_sub(*reserved - *actual)
            };
            tx.execute(
                "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES (?1, ?2, ?3)
                 ON CONFLICT(subject_id, day_key) DO UPDATE SET tokens_used = ?3",
                params![sub, *day_key, adjusted as i64],
            )
            .map_err(map_sql_err)?;
            Ok(JobOutcome::U64(adjusted))
        }
    }
}

fn deliver_result(job: WriteJob, res: Result<JobOutcome>) {
    match (job, res) {
        (WriteJob::UpsertSelector(_, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::UpsertSelector(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::SetSelectorEnabled(_, _, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::SetSelectorEnabled(_, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::DeleteSelector(_, tx), Ok(JobOutcome::Bool(b))) => { let _ = tx.send(Ok(b)); }
        (WriteJob::DeleteSelector(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::GetOrCreateSession(_, tx), Ok(JobOutcome::Session(s))) => { let _ = tx.send(Ok(s)); }
        (WriteJob::GetOrCreateSession(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RevokeSession(_, tx), Ok(JobOutcome::I64(g))) => { let _ = tx.send(Ok(g)); }
        (WriteJob::RevokeSession(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::ValidateAndRenewSession(_, _, _, tx), Ok(JobOutcome::DateTime(dt))) => { let _ = tx.send(Ok(dt)); }
        (WriteJob::ValidateAndRenewSession(_, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RewrapSessionDeks(_, tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::RewrapSessionDeks(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::CommitRequest(_, tx), Ok(JobOutcome::Commit(c))) => { let _ = tx.send(Ok(c)); }
        (WriteJob::CommitRequest(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::UpdateOutcome(_, _, _, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::UpdateOutcome(_, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::CommitUpstreamObject(_, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::CommitUpstreamObject(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::PublishConfig(_, _, _, _, tx), Ok(JobOutcome::ConfigRev(c))) => { let _ = tx.send(Ok(c)); }
        (WriteJob::PublishConfig(_, _, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RecordAudit(_, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::RecordAudit(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::CreateAdminSession(_, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::CreateAdminSession(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RevokeAdminSession(_, tx), Ok(JobOutcome::Bool(b))) => { let _ = tx.send(Ok(b)); }
        (WriteJob::RevokeAdminSession(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RevokeAdminSessionsForUser(_, tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::RevokeAdminSessionsForUser(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::UpsertAdminUser(_, tx), Ok(JobOutcome::Unit)) => { let _ = tx.send(Ok(())); }
        (WriteJob::UpsertAdminUser(_, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::PurgeExpired(tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::PurgeExpired(tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RecoverIncomplete(tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::RecoverIncomplete(tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::RunMaintenancePurge(tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::RunMaintenancePurge(tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::AddDailyQuota(_, _, _, tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::AddDailyQuota(_, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::ReserveDailyQuota(_, _, _, _, tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::ReserveDailyQuota(_, _, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        (WriteJob::ReconcileDailyQuota(_, _, _, _, tx), Ok(JobOutcome::U64(n))) => { let _ = tx.send(Ok(n)); }
        (WriteJob::ReconcileDailyQuota(_, _, _, _, tx), Err(e)) => { let _ = tx.send(Err(e)); }
        _ => {}
    }
}

fn reply_err(job: WriteJob, err: MaskdError) {
    deliver_result(job, Err(err));
}

fn run_stats_writer_loop(mut conn: Connection, rx: mpsc::Receiver<StatsJob>) {
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while batch.len() < 128 {
            match rx.try_recv() {
                Ok(s) => batch.push(s),
                Err(_) => break,
            }
        }
        if let Ok(tx) = conn.transaction() {
            if let Ok(mut stmt) = tx.prepare_cached(
                "INSERT OR REPLACE INTO request_stats (request_id, protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            ) {
                for job in batch {
                    match job {
                        StatsJob::Record(s) => {
                            let _ = stmt.execute(params![
                                s.request_id.to_string(),
                                s.protocol,
                                s.outcome.as_str(),
                                s.coverage.status.unwrap_or(CoverageStatus::Unknown).as_str(),
                                s.coverage.scanned_text_bytes as i64,
                                s.coverage.opaque_bytes as i64,
                                s.coverage.media_bytes as i64,
                                s.coverage.external_reference_count as i64,
                                s.coverage.redaction_count as i64,
                                s.opf_tokens as i64,
                                s.forward_tokens as i64,
                                s.total_latency_us as i64,
                                s.detect_latency_us as i64,
                                s.store_latency_us as i64,
                                s.created_at.to_rfc3339(),
                            ]);
                        }
                        StatsJob::PurgeBefore(cutoff) => {
                            let _ = tx.execute(
                                "DELETE FROM request_stats WHERE created_at < ?1",
                                params![cutoff],
                            );
                        }
                    }
                }
            }
            let _ = tx.commit();
        }
    }
}

fn query_session_by_id(conn: &Connection, session_id: Uuid) -> Result<Option<SessionRecord>> {
    let row = conn
        .query_row(
            "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
             FROM sessions WHERE session_id = ?1",
            params![session_id.to_string()],
            row_to_session,
        )
        .optional()
        .map_err(map_sql_err)?;
    match row {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

fn row_to_session(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SessionRecord>> {
    let sid_s: String = r.get(0)?;
    let subject_id: String = r.get(1)?;
    let upstream_id: String = r.get(2)?;
    let hash_b: Vec<u8> = r.get(3)?;
    let generation: i64 = r.get(4)?;
    let key_id: String = r.get(5)?;
    let nonce_b: Vec<u8> = r.get(6)?;
    let ct: Vec<u8> = r.get(7)?;
    let idle_s: String = r.get(8)?;
    let abs_s: String = r.get(9)?;
    let revoked: bool = r.get::<_, i64>(10)? != 0;
    let created_s: String = r.get(11)?;
    let last_s: String = r.get(12)?;

    Ok((|| {
        Ok(SessionRecord {
            session_id: Uuid::parse_str(&sid_s).map_err(|e| map_err_str(&e.to_string()))?,
            subject_id,
            upstream_id,
            session_hash: slice_to_32(&hash_b)?,
            generation,
            wrapped_dek_key_id: key_id,
            wrapped_dek_nonce: slice_to_12(&nonce_b)?,
            wrapped_dek_ct: ct,
            idle_expires_at: parse_dt(&idle_s)?,
            abs_expires_at: parse_dt(&abs_s)?,
            revoked,
            created_at: parse_dt(&created_s)?,
            last_active_at: parse_dt(&last_s)?,
        })
    })())
}

fn row_to_vault_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<VaultEntryRecord>> {
    let eid_s: String = r.get(0)?;
    let sid_s: String = r.get(1)?;
    let hmac_b: Vec<u8> = r.get(2)?;
    let alias: String = r.get(3)?;
    let entity_type: String = r.get(4)?;
    let is_lit: bool = r.get::<_, i64>(5)? != 0;
    let nonce_b: Vec<u8> = r.get(6)?;
    let ciphertext: Vec<u8> = r.get(7)?;

    Ok((|| {
        Ok(VaultEntryRecord {
            entry_id: Uuid::parse_str(&eid_s).map_err(|e| map_err_str(&e.to_string()))?,
            session_id: Uuid::parse_str(&sid_s).map_err(|e| map_err_str(&e.to_string()))?,
            orig_hmac: slice_to_32(&hmac_b)?,
            alias,
            entity_type,
            is_literal_escape: is_lit,
            nonce: slice_to_12(&nonce_b)?,
            ciphertext,
        })
    })())
}

fn slice_to_32(b: &[u8]) -> Result<[u8; 32]> {
    if b.len() != 32 {
        return Err(MaskdError::Internal("invalid 32-byte blob".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

fn slice_to_12(b: &[u8]) -> Result<[u8; 12]> {
    if b.len() != 12 {
        return Err(MaskdError::Internal("invalid 12-byte blob".into()));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(b);
    Ok(out)
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| map_err_str(&e.to_string()))
}

pub fn parse_outcome(s: &str) -> RequestOutcome {
    match s {
        "completed" => RequestOutcome::Completed,
        "rejected_before_dispatch" => RequestOutcome::RejectedBeforeDispatch,
        "failed_after_dispatch" => RequestOutcome::FailedAfterDispatch,
        "cancelled" => RequestOutcome::Cancelled,
        _ => RequestOutcome::OutcomeUnknown,
    }
}

pub fn parse_coverage(s: &str) -> CoverageStatus {
    match s {
        "checked" => CoverageStatus::Checked,
        "partial" => CoverageStatus::Partial,
        "bypass" => CoverageStatus::Bypass,
        _ => CoverageStatus::Unknown,
    }
}

fn store_unavail(msg: &str) -> MaskdError {
    MaskdError::ServiceUnavailable {
        code: "maskd_store_unavailable",
        message: msg.to_string(),
    }
}

fn map_sql_err(err: rusqlite::Error) -> MaskdError {
    store_unavail(&err.to_string())
}

fn map_err_str(msg: &str) -> MaskdError {
    MaskdError::Internal(msg.to_string())
}
