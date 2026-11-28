//! Isolated Admin REST API, Argon2id + HttpOnly Cookie + CSRF session auth,
//! bounded-label Prometheus `/metrics`, and `rust-embed` WASM static UI server.

use axum::{
    body::Body,
    extract::{ConnectInfo, Extension, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use maskd_admin_types::*;
use maskd_core::{
    redact_yaml_secrets, CoverageStatus, MaskdConfig, MaskdError, PolicyConfig, RequestOutcome,
    Result, RuntimeMode, ScanUnit, StoreKind,
};
use maskd_crypto::{hash_admin_password, verify_admin_password};
use maskd_detect_dict::DictionaryEntry;
use maskd_proxy::ProxyState;
use maskd_store::{
    AdminSessionRecord, AdminUserRecord, AuditEventRecord, KeySelectorRecord,
};
use maskd_vault::{apply_edits_to_str, sha256_bytes, AuthorizedRestoreMap, RestoreChannelMode};
use prometheus_client::encoding::text::encode;
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tokio::time::{Duration, Instant};
use uuid::Uuid;

#[derive(RustEmbed)]
#[folder = "dist/"]
struct AdminAssets;

const MAX_LOGIN_GUARD_KEYS: usize = 4096;

/// Bounded per-IP rate limiter, per-account exponential backoff, and concurrency semaphore
/// protecting Argon2id admin password verification against CPU exhaustion and brute-force attacks.
struct AdminLoginGuard {
    verify_sem: Arc<Semaphore>,
    ip_window: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    account_failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl AdminLoginGuard {
    fn new(max_concurrent: usize) -> Self {
        Self {
            verify_sem: Arc::new(Semaphore::new(max_concurrent.max(1))),
            ip_window: Mutex::new(HashMap::new()),
            account_failures: Mutex::new(HashMap::new()),
        }
    }

    fn check_and_record_ip(&self, ip: IpAddr, max_per_min: u32) -> std::result::Result<(), u64> {
        let limit = max_per_min.max(1) as usize;
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut map = self.ip_window.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_LOGIN_GUARD_KEYS && !map.contains_key(&ip) {
            map.retain(|_, q| q.back().is_some_and(|&t| now.duration_since(t) < window));
            if map.len() >= MAX_LOGIN_GUARD_KEYS {
                return Err(15);
            }
        }
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= limit {
            let retry = q
                .front()
                .map(|&t| window.saturating_sub(now.duration_since(t)).as_secs().max(1))
                .unwrap_or(10);
            return Err(retry);
        }
        q.push_back(now);
        Ok(())
    }

    fn check_account_backoff(&self, username: &str) -> std::result::Result<(), u64> {
        let now = Instant::now();
        let map = self.account_failures.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&(fails, last)) = map.get(username)
            && fails >= 3
        {
            let delay_secs = 1u64 << (fails - 3).min(6);
            let delay = Duration::from_secs(delay_secs.min(60));
            let elapsed = now.duration_since(last);
            if elapsed < delay {
                return Err((delay - elapsed).as_secs().max(1));
            }
        }
        Ok(())
    }

    fn record_account_failure(&self, username: &str) {
        let now = Instant::now();
        let mut map = self.account_failures.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_LOGIN_GUARD_KEYS && !map.contains_key(username) {
            map.retain(|_, &mut (_, t)| now.duration_since(t) < Duration::from_secs(300));
            if map.len() >= MAX_LOGIN_GUARD_KEYS {
                return;
            }
        }
        let entry = map.entry(username.to_string()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
    }

    fn clear_account_failures(&self, username: &str) {
        let mut map = self.account_failures.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(username);
    }
}

#[derive(Clone)]
pub struct AdminState {
    pub proxy: ProxyState,
    login_guard: Arc<AdminLoginGuard>,
}

impl AdminState {
    pub fn new(proxy: ProxyState) -> Self {
        let max_concurrent = proxy.config.load().admin.login_max_concurrent.max(1);
        Self {
            proxy,
            login_guard: Arc::new(AdminLoginGuard::new(max_concurrent)),
        }
    }
}

pub fn build_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/admin/v1/login", post(login))
        .route("/admin/v1/logout", post(logout))
        .route("/admin/v1/me", get(me))
        .route("/admin/v1/auth/password", post(change_password))
        .route("/admin/v1/overview", get(overview))
        .route(
            "/admin/v1/key-selectors",
            get(list_keys).post(create_key),
        )
        .route("/admin/v1/key-selectors/{id}", patch(toggle_key).delete(delete_key))
        .route("/admin/v1/config/validate", post(validate_config))
        .route("/admin/v1/config/publish", post(publish_config))
        .route("/admin/v1/config/revisions", get(list_revisions))
        .route("/admin/v1/dictionary", get(get_dictionary).post(update_dictionary))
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
        .layer(middleware::from_fn(strip_untrusted_desktop_header))
        .with_state(state)
}

async fn strip_untrusted_desktop_header(mut req: Request, next: Next) -> Response {
    if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>()
        && !peer.ip().is_loopback()
    {
        req.headers_mut().remove("x-maskd-client");
    }
    next.run(req).await
}

fn is_loopback_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_str, _)) = rest.split_once(']') else {
            return false;
        };
        return ip_str.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    let host = trimmed.split(':').next().unwrap_or("");
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_listen(listen: &str) -> bool {
    if let Ok(addr) = listen.trim().parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    is_loopback_host(listen)
}

fn is_local_desktop_direct(st: &AdminState, headers: &HeaderMap) -> bool {
    let cfg = st.proxy.config.load();
    if cfg.mode != RuntimeMode::Local || !is_loopback_listen(&cfg.admin.listen) {
        return false;
    }
    if headers
        .get("x-maskd-client")
        .and_then(|v| v.to_str().ok())
        != Some("desktop")
    {
        return false;
    }
    // Reject any browser-originated request headers to prevent cross-site abuse.
    if headers.get(header::ORIGIN).is_some()
        || headers.get("sec-fetch-mode").is_some()
        || headers.get("sec-fetch-site").is_some()
        || headers.get(header::COOKIE).is_some()
    {
        return false;
    }
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok())
        && !is_loopback_host(host)
    {
        return false;
    }
    true
}

fn validate_serve_bootstrap_password(pw: &str) -> Result<()> {
    let trimmed = pw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || matches!(
            lower.as_str(),
            "maskd-admin" | "admin" | "password" | "changeme" | "maskd-change-me" | "12345678"
        )
    {
        return Err(MaskdError::Internal(
            "serve mode refuses missing or default admin bootstrap password".into(),
        ));
    }
    if trimmed.len() < 16 {
        return Err(MaskdError::Internal(
            "serve mode requires admin bootstrap password of at least 16 characters".into(),
        ));
    }
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = trimmed.bytes().any(|b| !b.is_ascii_alphanumeric());
    let classes = (has_lower as u8) + (has_upper as u8) + (has_digit as u8) + (has_symbol as u8);
    let mut unique = trimmed.as_bytes().to_vec();
    unique.sort_unstable();
    unique.dedup();
    if classes < 3 && !(trimmed.len() >= 24 && unique.len() >= 10) {
        return Err(MaskdError::Internal(
            "serve mode requires high-entropy admin bootstrap password (>=16 chars with >=3 character classes, or >=24 chars random token)".into(),
        ));
    }
    Ok(())
}

pub async fn ensure_bootstrap_admin(state: &AdminState, default_password: Option<&str>) -> Result<()> {
    if state.proxy.store.get_admin_user("admin").await?.is_some() {
        return Ok(());
    }
    let cfg = state.proxy.config.load();
    let env_pw = cfg
        .admin
        .bootstrap_secret_env
        .as_ref()
        .and_then(|e| std::env::var(e).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let provided = default_password
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(env_pw);

    let pw = match cfg.mode {
        RuntimeMode::Serve => {
            let p = provided.ok_or_else(|| {
                MaskdError::Internal(
                    "MASKD_ADMIN_BOOTSTRAP (or configured admin.bootstrap_secret_env) is required in serve mode"
                        .into(),
                )
            })?;
            validate_serve_bootstrap_password(&p)?;
            p
        }
        RuntimeMode::Local => match provided {
            Some(p) => {
                if p.eq_ignore_ascii_case("maskd-admin") {
                    return Err(MaskdError::Internal(
                        "weak default 'maskd-admin' password is not permitted".into(),
                    ));
                }
                p
            }
            None => {
                let mut raw = [0u8; 24];
                rand::rngs::OsRng.fill_bytes(&mut raw);
                let generated = hex::encode(raw);
                tracing::info!(
                    "Generated random local admin bootstrap password (desktop loopback uses native direct auth)"
                );
                generated
            }
        },
    };

    let hash = tokio::task::spawn_blocking(move || hash_admin_password(&pw))
        .await
        .map_err(|e| MaskdError::Internal(format!("argon2 join error: {e}")))??;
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
    let bearer_tok = extract_bearer(headers);
    if cookie_tok.is_none() && bearer_tok.is_none() && is_local_desktop_direct(st, headers) {
        return Ok(AdminSessionRecord {
            token_hash: [0u8; 32],
            username: "desktop-local".into(),
            role: "admin".into(),
            csrf_token: String::new(),
            expires_at: chrono::Utc::now() + chrono::Duration::days(3650),
            revoked: false,
        });
    }
    let token = cookie_tok
        .or(bearer_tok)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing admin session").into_response())?;
    let hash = sha256_bytes(token.as_bytes());
    let mut sess = st
        .proxy
        .store
        .get_admin_session(&hash)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;

    if sess.revoked || chrono::Utc::now() > sess.expires_at {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    // Live user check: disabled users or changed roles immediately invalidate active sessions.
    let user = st
        .proxy
        .store
        .get_admin_user(&sess.username)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    if !user.enabled || user.role != sess.role {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    sess.role = user.role;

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
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = v.split_once(|c: char| c.is_ascii_whitespace())?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn rate_limited_response(retry_after_secs: u64, msg: &'static str) -> Response {
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, msg).into_response();
    if let Ok(hv) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    resp
}

async fn login(
    State(st): State<AdminState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<LoginReq>,
) -> Response {
    st.proxy.metrics.admin_login_attempts_total.inc();
    let ip = peer
        .map(|Extension(ConnectInfo(addr))| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let max_per_min = st.proxy.config.load().admin.login_rate_limit_per_min;

    if let Err(retry) = st.login_guard.check_and_record_ip(ip, max_per_min) {
        st.proxy.metrics.admin_login_rate_limited_total.inc();
        return rate_limited_response(retry, "too many login attempts");
    }
    if let Err(retry) = st.login_guard.check_account_backoff(&req.username) {
        st.proxy.metrics.admin_login_rate_limited_total.inc();
        return rate_limited_response(retry, "account temporarily throttled");
    }

    let _verify_permit = match st.login_guard.verify_sem.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            st.proxy.metrics.admin_login_rate_limited_total.inc();
            return rate_limited_response(1, "login verifier busy");
        }
    };

    let user = match st.proxy.store.get_admin_user(&req.username).await {
        Ok(Some(u)) if u.enabled => u,
        Ok(_) => {
            st.login_guard.record_account_failure(&req.username);
            st.proxy.metrics.admin_login_failures_total.inc();
            return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
        }
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    let pw = req.password.clone();
    let stored_hash = user.password_hash.clone();
    let verified = match tokio::task::spawn_blocking(move || verify_admin_password(&pw, &stored_hash)).await {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !verified {
        st.login_guard.record_account_failure(&req.username);
        st.proxy.metrics.admin_login_failures_total.inc();
        return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
    }
    st.login_guard.clear_account_failures(&req.username);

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
    let sess = match require_auth(&st, &headers, &method, "viewer").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if sess.username != "desktop-local"
        && st
            .proxy
            .store
            .revoke_admin_session(&sess.token_hash)
            .await
            .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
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
    if sess.username == "desktop-local" {
        return (
            StatusCode::BAD_REQUEST,
            "local desktop direct session does not use password auth",
        )
            .into_response();
    }
    if st.proxy.config.load().mode == RuntimeMode::Serve {
        if let Err(e) = validate_serve_bootstrap_password(&req.new_password) {
            return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
        }
    } else if req.new_password.trim().len() < 12 {
        return (StatusCode::BAD_REQUEST, "new password must be at least 12 characters")
            .into_response();
    }
    let _verify_permit = match st.login_guard.verify_sem.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return rate_limited_response(1, "password verifier busy"),
    };
    let user = match st.proxy.store.get_admin_user(&sess.username).await {
        Ok(Some(u)) if u.enabled => u,
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let cur_pw = req.current_password.clone();
    let stored_hash = user.password_hash.clone();
    let ok = match tokio::task::spawn_blocking(move || verify_admin_password(&cur_pw, &stored_hash)).await {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !ok {
        return (StatusCode::UNAUTHORIZED, "current password incorrect").into_response();
    }
    let new_pw = req.new_password.clone();
    let new_hash = match tokio::task::spawn_blocking(move || hash_admin_password(&new_pw)).await {
        Ok(Ok(h)) => h,
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    // upsert_admin_user atomically updates the password hash AND revokes all active sessions for this user.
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
                    subject_id: k.subject_id,
                    label: k.label,
                    enabled: k.enabled,
                    policy_name: k.policy_name,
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
        daily_token_quota: None,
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

async fn delete_key(
    State(st): State<AdminState>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<Uuid>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method, "operator").await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match st.proxy.store.delete_key_selector(id).await {
        Ok(true) => {
            let _ = st
                .proxy
                .store
                .record_audit(AuditEventRecord {
                    event_id: Uuid::new_v4(),
                    actor: sess.username,
                    action: "key_delete".into(),
                    target_id: id.to_string(),
                    revision: None,
                    outcome: "ok".into(),
                    metadata_json: "{}".into(),
                    created_at: chrono::Utc::now(),
                })
                .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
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
    // Always strip embedded URL userinfo/passwords before persisting config revisions.
    let redacted_yaml = redact_yaml_secrets(&req.yaml_body);
    let sha = hex::encode(sha256_bytes(redacted_yaml.as_bytes()));
    let rev = match st
        .proxy
        .store
        .publish_config_revision(req.expected_revision, &redacted_yaml, &sha, &sess.username)
        .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::CONFLICT, e.to_string()).into_response(),
    };
    st.proxy.config.store(prepared);
    st.proxy.config_revision.store(rev.revision, Ordering::Release);
    Json(ConfigRevisionDto {
        revision: rev.revision,
        yaml_body: redact_yaml_secrets(&rev.yaml_body),
        sha256_hex: rev.sha256_hex,
        published_by: rev.published_by,
        created_at: rev.created_at.to_rfc3339(),
    })
    .into_response()
}

async fn list_revisions(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "admin").await {
        return r;
    }
    let list = st.proxy.store.list_config_revisions(25).await.unwrap_or_default();
    Json(
        list.into_iter()
            .map(|r| ConfigRevisionDto {
                revision: r.revision,
                yaml_body: redact_yaml_secrets(&r.yaml_body),
                sha256_hex: r.sha256_hex,
                published_by: r.published_by,
                created_at: r.created_at.to_rfc3339(),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn get_dictionary(State(st): State<AdminState>, headers: HeaderMap, method: Method) -> Response {
    if let Err(r) = require_auth(&st, &headers, &method, "viewer").await {
        return r;
    }
    let terms = st
        .proxy
        .pipeline
        .dict()
        .entries()
        .into_iter()
        .map(|e| DictionaryTermDto {
            term: e.term,
            category: e.category,
        })
        .collect();
    Json(DictionaryUpdateReq { terms }).into_response()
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
    let rewrapped = match st
        .proxy
        .vault
        .rotate_kek(req.new_key_id.clone(), raw_secret)
        .await
    {
        Ok(n) => n,
        Err(MaskdError::BadRequest { message, .. }) => {
            return (StatusCode::BAD_REQUEST, message).into_response();
        }
        Err(e) => {
            return (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response();
        }
    };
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
            metadata_json: format!("{{\"rewrapped_sessions\":{rewrapped}}}"),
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
