//! Isolated Admin REST API, Argon2id + HttpOnly Cookie + CSRF session auth,
//! bounded-label Prometheus `/metrics`, and `rust-embed` WASM static UI server.

use axum::{
    body::Body,
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use maskd_admin_types::*;
use maskd_core::{
    CoverageReport, CoverageStatus, MaskdConfig, PolicyConfig, RequestOutcome, Result, RuntimeMode,
    ScanUnit, StoreKind,
};
use maskd_crypto::{hash_admin_password, verify_admin_password};
use maskd_detect_dict::DictionaryEntry;
use maskd_proxy::ProxyState;
use maskd_store::{
    AdminSessionRecord, AdminUserRecord, AuditEventRecord, KeySelectorRecord, RequestStatRecord,
};
use maskd_vault::{apply_edits_to_str, sha256_bytes, AuthorizedRestoreMap, RestoreChannelMode};
use prometheus_client::encoding::text::encode;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
use uuid::Uuid;

#[derive(RustEmbed)]
#[folder = "dist/"]
struct AdminAssets;

#[derive(Clone)]
pub struct AdminState {
    pub proxy: ProxyState,
}

impl AdminState {
    pub fn new(proxy: ProxyState) -> Self {
        Self { proxy }
    }
}

pub fn build_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/admin/v1/login", post(login))
        .route("/admin/v1/logout", post(logout))
        .route("/admin/v1/me", get(me))
        .route("/admin/v1/auth/password", post(change_password))
        .route("/admin/v1/demo/seed", post(seed_demo_data_handler))
        .route("/admin/v1/overview", get(overview))
        .route(
            "/admin/v1/key-selectors",
            get(list_keys).post(create_key),
        )
        .route("/admin/v1/key-selectors/{id}", patch(toggle_key))
        .route("/admin/v1/config/validate", post(validate_config))
        .route("/admin/v1/config/publish", post(publish_config))
        .route("/admin/v1/config/revisions", get(list_revisions))
        .route("/admin/v1/dictionary", post(update_dictionary))
        .route("/admin/v1/sessions", get(list_sessions))
        .route("/admin/v1/sessions/{id}", delete(revoke_session))
        .route("/admin/v1/workers", get(workers_status))
        .route("/admin/v1/requests", get(recent_requests))
        .route("/admin/v1/requests/{id}", get(single_request_diag))
        .route("/admin/v1/audit", get(list_audit))
        .route("/admin/v1/sandbox", post(run_sandbox))
        .route("/admin/v1/maintenance/purge", post(maintenance_purge))
        .route("/admin/v1/maintenance/rotate-kek", post(maintenance_rotate_kek))
        .fallback(serve_embedded_ui)
        .with_state(state)
}

pub async fn ensure_bootstrap_admin(state: &AdminState, default_password: Option<&str>) -> Result<()> {
    if state.proxy.store.get_admin_user("admin").await?.is_some() {
        return Ok(());
    }
    let pw = default_password
        .map(str::to_string)
        .or_else(|| {
            state
                .proxy
                .config
                .load()
                .admin
                .bootstrap_secret_env
                .as_ref()
                .and_then(|e| std::env::var(e).ok())
        })
        .unwrap_or_else(|| "maskd-admin".to_string());

    let hash = hash_admin_password(&pw)?;
    state
        .proxy
        .store
        .upsert_admin_user(AdminUserRecord {
            username: "admin".into(),
            role: "admin".into(),
            password_hash: hash,
            enabled: true,
        })
        .await
}

#[allow(clippy::result_large_err)]
async fn require_auth(
    st: &AdminState,
    headers: &HeaderMap,
    method: &Method,
    min_role: &str,
) -> std::result::Result<AdminSessionRecord, Response> {
    st.proxy.metrics.admin_requests_total.inc();
    let cookie_tok = extract_cookie_token(headers);
    let used_cookie = cookie_tok.is_some();
    let token = cookie_tok
        .or_else(|| extract_bearer(headers))
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing admin session").into_response())?;
    let hash = sha256_bytes(token.as_bytes());
    let sess = st
        .proxy
        .store
        .get_admin_session(&hash)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;

    if sess.revoked || chrono::Utc::now() > sess.expires_at {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    if matches!(*method, Method::POST | Method::PATCH | Method::DELETE) {
        if used_cookie
            && let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
                && let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
                    let origin_host = origin
                        .strip_prefix("https://")
                        .or_else(|| origin.strip_prefix("http://"))
                        .and_then(|s| s.split('/').next())
                        .unwrap_or("");
                    if !origin_host.eq_ignore_ascii_case(host.trim()) {
                        return Err((StatusCode::FORBIDDEN, "origin mismatch").into_response());
                    }
                }
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if csrf != sess.csrf_token {
            return Err((StatusCode::FORBIDDEN, "invalid csrf token").into_response());
        }
    }
    if !role_allows(&sess.role, min_role) {
        return Err((StatusCode::FORBIDDEN, "insufficient role").into_response());
    }
    Ok(sess)
}

fn role_allows(actual: &str, required: &str) -> bool {
    let rank = |r: &str| match r {
        "admin" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
    };
    rank(actual) >= rank(required)
}

fn extract_cookie_token(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("maskd_admin_sid=") {
            return Some(v.to_string());
        }
    }
    None
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(|s| s.trim().to_string())
}

async fn login(State(st): State<AdminState>, Json(req): Json<LoginReq>) -> Response {
    let user = match st.proxy.store.get_admin_user(&req.username).await {
        Ok(Some(u)) if u.enabled => u,
        _ => return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response(),
    };
    if !verify_admin_password(&req.password, &user.password_hash) {
        return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
    }

    let mut raw_tok = [0u8; 32];
    let mut csrf_raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw_tok);
    rand::rngs::OsRng.fill_bytes(&mut csrf_raw);
    let token_hex = hex::encode(raw_tok);
    let csrf_token = hex::encode(csrf_raw);

    let expires_at = chrono::Utc::now() + chrono::Duration::hours(12);
    let sess = AdminSessionRecord {
        token_hash: sha256_bytes(token_hex.as_bytes()),
        username: user.username.clone(),
        role: user.role.clone(),
        csrf_token: csrf_token.clone(),
        expires_at,
        revoked: false,
    };
    if st.proxy.store.create_admin_session(sess).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    let secure_attr = if st.proxy.config.load().admin.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "maskd_admin_sid={token_hex}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{secure_attr}"
    );
    let mut resp = (
        StatusCode::OK,
        Json(LoginResp {
            username: user.username,
            role: user.role,
            csrf_token,
            session_token: Some(token_hex),
            expires_at: expires_at.to_rfc3339(),
        }),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn logout(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    let _ = require_auth(&st, &headers, &method, "viewer").await;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let secure_attr = if st.proxy.config.load().admin.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cleared = format!(
        "maskd_admin_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
    );
    if let Ok(hv) = HeaderValue::from_str(&cleared) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn me(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    match require_auth(&st, &headers, &method, "viewer").await {
        Ok(sess) => Json(LoginResp {
            username: sess.username,
            role: sess.role,
            csrf_token: sess.csrf_token,
            session_token: None,
            expires_at: sess.expires_at.to_rfc3339(),
        })
        .into_response(),
        Err(r) => r,
    }
}

async fn change_password(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "viewer").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if req.new_password.trim().len() < 8 {
        return (StatusCode::BAD_REQUEST, "new password must be at least 8 characters")
            .into_response();
    }
    let user = match st.proxy.store.get_admin_user(&sess.username).await {
        Ok(Some(u)) if u.enabled => u,
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if !verify_admin_password(&req.current_password, &user.password_hash) {
        return (StatusCode::UNAUTHORIZED, "current password incorrect").into_response();
    }
    let Ok(new_hash) = hash_admin_password(&req.new_password) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if st
        .proxy
        .store
        .upsert_admin_user(AdminUserRecord {
            username: user.username.clone(),
            role: user.role,
            password_hash: new_hash,
            enabled: true,
        })
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username.clone(),
            action: "admin_password_change".into(),
            target_id: sess.username,
            revision: None,
            outcome: "ok".into(),
            metadata_json: "{}".into(),
            created_at: chrono::Utc::now(),
        })
        .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn seed_demo_data_handler(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "admin").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match seed_demo_dataset(&st, &sess.username).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Populate realistic multi-protocol telemetry, API key selectors, encrypted sessions,
/// and audit events so the Admin Console visualizations can be previewed immediately.
pub async fn seed_demo_dataset(st: &AdminState, actor: &str) -> Result<DemoSeedResp> {
    let now = chrono::Utc::now();

    // 1. Seed API key selectors (idempotent via stable demo keys -> HMAC fingerprints)
    let demo_keys = [
        ("sk-demo-prod-claude-001", "team-platform", "Claude Code · 研发主干", "default", Some(2_000_000)),
        ("sk-demo-prod-codex-002", "team-backend", "Codex CLI · 后端组", "default", Some(1_500_000)),
        ("sk-demo-prod-gemini-003", "team-ai-lab", "Gemini Native · 算法组", "default", Some(3_000_000)),
        ("sk-demo-staging-004", "team-qa", "QA 沙盒验证 (停用)", "default", Some(200_000)),
    ];
    let mut keys_seeded = 0usize;
    for (idx, (raw_key, subject, label, policy, quota)) in demo_keys.iter().enumerate() {
        let (kid, hmac) = st.proxy.vault.active_selector_fingerprint(raw_key)?;
        let rec = KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: hmac,
            subject_id: (*subject).into(),
            label: (*label).into(),
            enabled: idx < 3,
            policy_name: (*policy).into(),
            daily_token_quota: *quota,
            created_at: now - chrono::Duration::hours((4 - idx) as i64 * 6),
        };
        st.proxy.store.upsert_key_selector(rec).await?;
        keys_seeded += 1;
    }

    // 2. Seed encrypted sessions (active + 1 revoked)
    let demo_sessions = [
        ("team-platform", "local-upstream", "claude-workspace-alpha", false),
        ("team-backend", "local-upstream", "codex-pr-review-842", false),
        ("team-ai-lab", "local-upstream", "gemini-rag-pipeline", false),
        ("team-platform", "local-upstream", "opencode-refactor-09", false),
        ("team-qa", "local-upstream", "legacy-audit-session", true),
    ];
    let mut sessions_seeded = 0usize;
    for (subject, upstream, ext_tok, revoke) in demo_sessions {
        let opened = st
            .proxy
            .vault
            .open_session(subject, upstream, ext_tok, 86_400, 604_800)
            .await?;
        if revoke {
            let _ = st.proxy.store.revoke_session(opened.session_id).await;
        }
        sessions_seeded += 1;
    }

    // 3. Seed 32 multi-protocol request diagnostics spanning the last 40 minutes
    type DemoProfile = (&'static str, RequestOutcome, CoverageStatus, u64, u64, u64, u64, u64);
    let proto_profiles: &[DemoProfile] = &[
        ("anthropic_messages", RequestOutcome::Completed, CoverageStatus::Checked, 4, 18_420, 1_120, 42_300, 3_420),
        ("openai_responses", RequestOutcome::Completed, CoverageStatus::Checked, 6, 24_100, 1_640, 51_800, 4_180),
        ("openai_chat", RequestOutcome::Completed, CoverageStatus::Checked, 2, 6_840, 480, 18_900, 1_650),
        ("gemini_native", RequestOutcome::Completed, CoverageStatus::Checked, 5, 19_200, 1_310, 47_200, 3_890),
        ("anthropic_messages", RequestOutcome::Completed, CoverageStatus::Partial, 3, 14_900, 960, 38_400, 3_110),
        ("openai_chat", RequestOutcome::Completed, CoverageStatus::Bypass, 0, 2_100, 0, 4_200, 180),
        ("openai_responses_ws", RequestOutcome::Completed, CoverageStatus::Checked, 7, 31_600, 2_210, 63_500, 5_120),
        ("utility", RequestOutcome::Completed, CoverageStatus::Checked, 3, 4_300, 320, 8_400, 1_240),
        ("openai_chat", RequestOutcome::RejectedBeforeDispatch, CoverageStatus::Unknown, 1, 3_200, 210, 6_100, 2_450),
        ("anthropic_messages", RequestOutcome::Completed, CoverageStatus::Checked, 8, 41_200, 2_890, 74_900, 6_340),
    ];
    let mut requests_seeded = 0usize;
    for i in 0..32usize {
        let p = proto_profiles[i % proto_profiles.len()];
        let jitter_lat = ((i as u64 * 1_733) % 14_500) + 1_200;
        let jitter_det = ((i as u64 * 419) % 2_100) + 250;
        let total_us = p.6 + jitter_lat;
        let detect_us = (p.7 + jitter_det).min(total_us.saturating_sub(500));
        let store_us = 480 + ((i as u64 * 173) % 920);
        let redactions = p.3 + if p.3 > 0 { (i % 3) as u64 } else { 0 };
        let scanned_bytes = p.4 + (i as u64 * 512);
        let opf_tokens = p.5 + if p.5 > 0 { (i as u64 * 47) % 380 } else { 0 };
        let forward_tokens = (opf_tokens * 65) / 100;

        let stat = RequestStatRecord {
            request_id: Uuid::new_v4(),
            protocol: p.0.into(),
            outcome: p.1,
            coverage: CoverageReport {
                status: Some(p.2),
                scanned_text_bytes: scanned_bytes,
                opaque_bytes: if p.2 == CoverageStatus::Partial { 2_048 } else { 0 },
                media_bytes: 0,
                external_reference_count: 0,
                redaction_count: redactions,
                coverage_reasons: Vec::new(),
            },
            opf_tokens,
            forward_tokens,
            total_latency_us: total_us,
            detect_latency_us: detect_us,
            store_latency_us: store_us,
            created_at: now - chrono::Duration::seconds(((32 - i) as i64) * 75),
        };
        st.proxy.store.record_request_stat(stat).await?;
        st.proxy.metrics.redactions_total.inc_by(redactions);
        st.proxy.metrics.opf_tokens_total.inc_by(opf_tokens);
        st.proxy.metrics.opf_forward_tokens_total.inc_by(forward_tokens);
        if opf_tokens > forward_tokens {
            st.proxy.metrics.opf_cache_hits_total.inc();
        }
        requests_seeded += 1;
    }

    // 4. Seed audit events
    let demo_audits = [
        ("key_selector_create", "team-platform", "ok", "{\"label\":\"Claude Code · 研发主干\"}"),
        ("key_selector_create", "team-backend", "ok", "{\"label\":\"Codex CLI · 后端组\"}"),
        ("config_publish", "rev-1", "ok", "{\"routes\":\"new-api-shared-root\"}"),
        ("dictionary_update", "default", "ok", "{\"terms\":12}"),
        ("session_revoke", "legacy-audit-session", "ok", "{\"reason\":\"expired-qa\"}"),
        ("demo_seed", "preview", "ok", "{\"requests\":32}"),
    ];
    let mut audits_seeded = 0usize;
    for (idx, (action, target, outcome, meta)) in demo_audits.iter().enumerate() {
        st.proxy
            .store
            .record_audit(AuditEventRecord {
                event_id: Uuid::new_v4(),
                actor: actor.into(),
                action: (*action).into(),
                target_id: (*target).into(),
                revision: Some(1),
                outcome: (*outcome).into(),
                metadata_json: (*meta).into(),
                created_at: now - chrono::Duration::minutes(((demo_audits.len() - idx) as i64) * 7),
            })
            .await?;
        audits_seeded += 1;
    }

    Ok(DemoSeedResp {
        requests_seeded,
        keys_seeded,
        sessions_seeded,
        audits_seeded,
    })
}

async fn overview(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let stats = st.proxy.store.overview_stats().await.unwrap_or_default();
    let cfg = st.proxy.config.load();
    let opf_healthy = (!cfg.inference.enabled || st.proxy.pipeline.is_healthy().await)
        && st.proxy.opf_healthy_override.load(Ordering::Relaxed);

    let max_active_streams = cfg.limits.max_active_response_streams.max(1);
    let active_streams = max_active_streams.saturating_sub(st.proxy.active_streams.available_permits());
    let uptime_secs = (chrono::Utc::now() - st.proxy.started_at).num_seconds().max(0) as u64;
    let runtime_mode = match cfg.mode {
        RuntimeMode::Local => "local",
        RuntimeMode::Serve => "serve",
    }
    .to_string();
    let store_kind = match cfg.store.kind {
        StoreKind::Sqlite => "sqlite",
        StoreKind::Postgres => "postgres",
    }
    .to_string();

    let active_sessions = st
        .proxy
        .store
        .list_sessions(200, 0)
        .await
        .map(|list| list.into_iter().filter(|s| !s.revoked).count())
        .unwrap_or(0);
    let active_key_selectors = st
        .proxy
        .store
        .list_key_selectors()
        .await
        .map(|list| list.into_iter().filter(|k| k.enabled).count())
        .unwrap_or(0);

    let recent = st.proxy.store.recent_request_diags(200).await.unwrap_or_default();
    let mut proto_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut coverage_breakdown = CoverageBreakdownDto::default();
    for r in &recent {
        let entry = proto_map.entry(r.protocol.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += r.total_latency_us;
        entry.2 += r.coverage.redaction_count;
        if r.outcome == RequestOutcome::RejectedBeforeDispatch {
            coverage_breakdown.blocked += 1;
        } else {
            match r.coverage.status {
                Some(CoverageStatus::Checked) => coverage_breakdown.checked += 1,
                Some(CoverageStatus::Partial) => coverage_breakdown.partial += 1,
                Some(CoverageStatus::Bypass) => coverage_breakdown.bypass += 1,
                Some(CoverageStatus::Unknown) | None => coverage_breakdown.blocked += 1,
            }
        }
    }
    let mut protocol_breakdown: Vec<ProtocolBreakdownDto> = proto_map
        .into_iter()
        .map(|(protocol, (count, lat_sum, redactions))| ProtocolBreakdownDto {
            protocol,
            count,
            avg_latency_us: lat_sum.checked_div(count).unwrap_or(0),
            redactions,
        })
        .collect();
    protocol_breakdown.sort_by_key(|b| std::cmp::Reverse(b.count));

    Json(AdminOverviewDto {
        total_requests: stats.total_requests,
        protected_requests: stats.protected_requests,
        bypass_requests: stats.bypass_requests,
        error_requests: stats.error_requests,
        total_redactions: stats.total_redactions,
        total_scanned_bytes: stats.total_scanned_bytes,
        total_opf_tokens: stats.total_opf_tokens,
        p50_latency_us: stats.p50_latency_us,
        p95_latency_us: stats.p95_latency_us,
        p99_latency_us: stats.p99_latency_us,
        req_budget_used: st.proxy.req_budget.used_bytes(),
        req_budget_cap: st.proxy.req_budget.capacity_bytes(),
        resp_budget_used: st.proxy.resp_budget.used_bytes(),
        resp_budget_cap: st.proxy.resp_budget.capacity_bytes(),
        config_revision: st.proxy.config_revision.load(Ordering::Relaxed),
        opf_enabled: cfg.inference.enabled,
        opf_healthy,
        uptime_secs,
        runtime_mode,
        store_kind,
        active_streams,
        max_active_streams,
        in_flight_requests: st.proxy.in_flight_requests.load(Ordering::Relaxed),
        active_sessions,
        active_key_selectors,
        routes_count: cfg.routes.len(),
        worker_respawns: st.proxy.pipeline.respawn_count(),
        opf_cache_hits: st.proxy.metrics.opf_cache_hits_total.get(),
        opf_forward_tokens: st.proxy.metrics.opf_forward_tokens_total.get(),
        server_time: chrono::Utc::now().to_rfc3339(),
        protocol_breakdown,
        coverage_breakdown,
    })
    .into_response()
}

async fn list_keys(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    match st.proxy.store.list_key_selectors().await {
        Ok(list) => Json(
            list.into_iter()
                .map(|k| KeySelectorDto {
                    id: k.id,
                    key_id: k.key_id,
                    subject_id: k.subject_id,
                    label: k.label,
                    enabled: k.enabled,
                    policy_name: k.policy_name,
                    daily_token_quota: k.daily_token_quota,
                    created_at: k.created_at.to_rfc3339(),
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn create_key(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateKeySelectorReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "operator").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok((kid, hmac)) = st.proxy.vault.active_selector_fingerprint(&req.raw_api_key) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let id = Uuid::new_v4();
    let rec = KeySelectorRecord {
        id,
        key_id: kid,
        key_hmac: hmac,
        subject_id: req.subject_id.clone(),
        label: req.label,
        enabled: true,
        policy_name: req.policy_name,
        daily_token_quota: req.daily_token_quota,
        created_at: chrono::Utc::now(),
    };
    if st.proxy.store.upsert_key_selector(rec).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username,
            action: "key_selector_create".into(),
            target_id: id.to_string(),
            revision: None,
            outcome: "ok".into(),
            metadata_json: format!("{{\"subject\":\"{}\"}}", req.subject_id),
            created_at: chrono::Utc::now(),
        })
        .await;
    StatusCode::CREATED.into_response()
}

async fn toggle_key(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<Uuid>,
    Json(req): Json<ToggleKeySelectorReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "operator").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if st.proxy.store.set_key_selector_enabled(id, req.enabled).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username,
            action: if req.enabled { "key_enable" } else { "key_disable" }.into(),
            target_id: id.to_string(),
            revision: None,
            outcome: "ok".into(),
            metadata_json: "{}".into(),
            created_at: chrono::Utc::now(),
        })
        .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn validate_config(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<PolicyPublishReq>,
) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    match MaskdConfig::from_yaml_str(&req.yaml_body) {
        Ok(_) => (StatusCode::OK, "valid").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

async fn publish_config(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<PolicyPublishReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "admin").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let parsed = match MaskdConfig::from_yaml_str(&req.yaml_body) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let prepared = match st.proxy.prepare_config(parsed) {
        Ok(config) => config,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let sha = hex::encode(sha256_bytes(req.yaml_body.as_bytes()));
    let rev = match st
        .proxy
        .store
        .publish_config_revision(req.expected_revision, &req.yaml_body, &sha, &sess.username)
        .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::CONFLICT, e.to_string()).into_response(),
    };
    st.proxy.config.store(prepared);
    st.proxy.config_revision.store(rev.revision, Ordering::Release);
    Json(ConfigRevisionDto {
        revision: rev.revision,
        yaml_body: rev.yaml_body,
        sha256_hex: rev.sha256_hex,
        published_by: rev.published_by,
        created_at: rev.created_at.to_rfc3339(),
    })
    .into_response()
}

async fn list_revisions(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let list = st.proxy.store.list_config_revisions(25).await.unwrap_or_default();
    Json(
        list.into_iter()
            .map(|r| ConfigRevisionDto {
                revision: r.revision,
                yaml_body: r.yaml_body,
                sha256_hex: r.sha256_hex,
                published_by: r.published_by,
                created_at: r.created_at.to_rfc3339(),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn update_dictionary(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<DictionaryUpdateReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "operator").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let entries: Vec<DictionaryEntry> = req
        .terms
        .iter()
        .map(|t| DictionaryEntry {
            term: t.term.clone(),
            category: t.category,
        })
        .collect();
    st.proxy.pipeline.dict().reload(&entries);
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username,
            action: "dictionary_reload".into(),
            target_id: "default_dict".into(),
            revision: None,
            outcome: "ok".into(),
            metadata_json: format!("{{\"count\":{}}}", entries.len()),
            created_at: chrono::Utc::now(),
        })
        .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn list_sessions(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let list = st.proxy.store.list_sessions(100, 0).await.unwrap_or_default();
    Json(
        list.into_iter()
            .map(|s| SessionSummaryDto {
                session_id: s.session_id,
                subject_id: s.subject_id,
                upstream_id: s.upstream_id,
                generation: s.generation,
                idle_expires_at: s.idle_expires_at.to_rfc3339(),
                abs_expires_at: s.abs_expires_at.to_rfc3339(),
                revoked: s.revoked,
                last_active_at: s.last_active_at.to_rfc3339(),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn revoke_session(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<Uuid>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "operator").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if st.proxy.store.revoke_session(id).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username,
            action: "session_revoke".into(),
            target_id: id.to_string(),
            revision: None,
            outcome: "ok".into(),
            metadata_json: "{}".into(),
            created_at: chrono::Utc::now(),
        })
        .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn workers_status(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let cfg = st.proxy.config.load();
    let healthy = (!cfg.inference.enabled || st.proxy.pipeline.is_healthy().await)
        && st.proxy.opf_healthy_override.load(Ordering::Relaxed);
    Json(WorkerStatusDto {
        opf_enabled: cfg.inference.enabled,
        healthy,
        normal_workers: cfg.inference.normal_workers,
        bulk_workers: cfg.inference.bulk_workers,
        device: format!("{:?}", cfg.inference.device),
        model_file: cfg.inference.gguf_filename.clone(),
        req_budget_used: st.proxy.req_budget.used_bytes(),
        req_budget_cap: st.proxy.req_budget.capacity_bytes(),
        req_budget_peak: st.proxy.req_budget.peak_bytes(),
    })
    .into_response()
}

#[derive(Deserialize)]
struct LimitQ {
    #[serde(default = "default_lim")]
    limit: usize,
}
fn default_lim() -> usize {
    50
}

async fn recent_requests(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<LimitQ>,
) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let list = st
        .proxy
        .store
        .recent_request_diags(q.limit.min(200))
        .await
        .unwrap_or_default();
    Json(
        list.into_iter()
            .map(|r| RequestDiagDto {
                request_id: r.request_id,
                protocol: r.protocol,
                outcome: r.outcome,
                coverage: r.coverage,
                opf_tokens: r.opf_tokens,
                forward_tokens: r.forward_tokens,
                total_latency_us: r.total_latency_us,
                detect_latency_us: r.detect_latency_us,
                store_latency_us: r.store_latency_us,
                created_at: r.created_at.to_rfc3339(),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn list_audit(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<LimitQ>,
) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let list = st
        .proxy
        .store
        .list_audit_events(q.limit.min(200))
        .await
        .unwrap_or_default();
    Json(
        list.into_iter()
            .map(|e| AuditEventDto {
                event_id: e.event_id,
                actor: e.actor,
                action: e.action,
                target_id: e.target_id,
                revision: e.revision,
                outcome: e.outcome,
                metadata_json: e.metadata_json,
                created_at: e.created_at.to_rfc3339(),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn run_sandbox(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<SandboxRunReq>,
) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "operator").await {
        return r;
    }
    let cfg = st.proxy.config.load();
    let policy = cfg
        .policies
        .get(&req.policy_name)
        .cloned()
        .unwrap_or_else(PolicyConfig::default);
    let unit = ScanUnit {
        unit_id: 0,
        field_context: "admin.sandbox".into(),
        text: Arc::from(req.text.clone()),
    };
    let t0 = Instant::now();
    let deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
    let Ok(det) = st
        .proxy
        .pipeline
        .detect_all("admin-sandbox", &[unit], &policy, deadline)
        .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let detect_us = t0.elapsed().as_micros() as u64;
    let spans = det.spans_per_unit.into_iter().next().unwrap_or_default();

    let mut edits = Vec::new();
    let mut map = HashMap::new();
    for (i, sp) in spans.iter().enumerate() {
        let orig = &req.text[sp.start..sp.end];
        let alias = format!("__MASKD_{}_sbx{:04x}__", sp.category.as_tag(), i);
        map.insert(alias.clone(), orig.to_string());
        edits.push(maskd_vault::TextReplacement {
            start: sp.start,
            end: sp.end,
            alias,
        });
    }
    let masked_text = apply_edits_to_str(&req.text, &edits);
    let rmap = AuthorizedRestoreMap::new(
        cfg.privacy.placeholder.prefix.as_bytes().to_vec(),
        cfg.privacy.placeholder.suffix.as_bytes().to_vec(),
        map,
        16 * 1024 * 1024,
    );
    let restored_text = rmap
        .restore_whole_str(&masked_text, RestoreChannelMode::PlainText)
        .unwrap_or_default();

    Json(SandboxRunResp {
        spans,
        masked_text,
        restored_text,
        detect_us,
    })
    .into_response()
}

async fn single_request_diag(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<Uuid>,
) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    match st.proxy.store.get_request_diag(id).await {
        Ok(Some(r)) => Json(RequestDiagDto {
            request_id: r.request_id,
            protocol: r.protocol,
            outcome: r.outcome,
            coverage: r.coverage,
            opf_tokens: r.opf_tokens,
            forward_tokens: r.forward_tokens,
            total_latency_us: r.total_latency_us,
            detect_latency_us: r.detect_latency_us,
            store_latency_us: r.store_latency_us,
            created_at: r.created_at.to_rfc3339(),
        })
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn maintenance_purge(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "admin").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let days = st.proxy.config.load().telemetry.stats_retention_days;
    match st.proxy.store.run_maintenance_purge(days).await {
        Ok(purged_rows) => {
            let _ = st
                .proxy
                .store
                .record_audit(AuditEventRecord {
                    event_id: Uuid::new_v4(),
                    actor: sess.username,
                    action: "maintenance_purge".into(),
                    target_id: "ttl_purge".into(),
                    revision: None,
                    outcome: "ok".into(),
                    metadata_json: format!("{{\"purged_rows\":{purged_rows}}}"),
                    created_at: chrono::Utc::now(),
                })
                .await;
            Json(MaintenancePurgeResp { purged_rows }).into_response()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn maintenance_rotate_kek(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<RotateKekReq>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "admin").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let raw_secret = {
        let mut s = [0u8; 32];
        if req.new_secret_hex_or_passphrase.len() == 64 {
            if let Ok(b) = hex::decode(&req.new_secret_hex_or_passphrase) {
                if b.len() == 32 {
                    s.copy_from_slice(&b);
                } else {
                    s = sha256_bytes(req.new_secret_hex_or_passphrase.as_bytes());
                }
            } else {
                s = sha256_bytes(req.new_secret_hex_or_passphrase.as_bytes());
            }
        } else {
            s = sha256_bytes(req.new_secret_hex_or_passphrase.as_bytes());
        }
        s
    };
    if st
        .proxy
        .vault
        .rotate_kek(req.new_key_id.clone(), raw_secret)
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let _ = st
        .proxy
        .store
        .record_audit(AuditEventRecord {
            event_id: Uuid::new_v4(),
            actor: sess.username,
            action: "kek_rotate".into(),
            target_id: req.new_key_id.clone(),
            revision: None,
            outcome: "ok".into(),
            metadata_json: "{}".into(),
            created_at: chrono::Utc::now(),
        })
        .await;
    Json(RotateKekResp {
        active_key_id: req.new_key_id,
    })
    .into_response()
}

async fn prometheus_metrics(State(st): State<AdminState>) -> Response {
    let cap = st.proxy.config.load().limits.max_active_response_streams as i64;
    let avail = st.proxy.active_streams.available_permits() as i64;
    st.proxy.metrics.active_streams.set(cap - avail);
    st.proxy
        .metrics
        .worker_respawns
        .set(st.proxy.pipeline.respawn_count() as i64);
    st.proxy
        .metrics
        .request_budget_used_bytes
        .set(st.proxy.req_budget.used_bytes() as i64);
    st.proxy
        .metrics
        .response_budget_used_bytes
        .set(st.proxy.resp_budget.used_bytes() as i64);

    let mut buf = String::new();
    let _ = encode(&mut buf, &st.proxy.metrics.registry);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        buf,
    )
        .into_response()
}

async fn serve_embedded_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() || !raw_path.contains('.') {
        "index.html"
    } else if let Some(rest) = raw_path.strip_prefix("assets/") {
        rest
    } else {
        raw_path
    };

    match AdminAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime.as_ref())
                .body(Body::from(content.data.into_owned()))
                .unwrap()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
