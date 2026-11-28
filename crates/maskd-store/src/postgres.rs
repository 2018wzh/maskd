//! Production PostgreSQL storage engine (`deadpool-postgres` + single-RTT `UNNEST` pipelining).

use crate::schema::POSTGRES_DDL;
use crate::sqlite::{parse_coverage, parse_outcome};
use crate::{
    AdminSessionRecord, AdminUserRecord, AuditEventRecord, ConfigRevisionRecord,
    KeySelectorRecord, OverviewStats, RequestCommitInput, RequestCommitOutput, RequestStatRecord,
    SessionDekUpdate, SessionRecord, UpstreamObjectRecord, VaultEntryRecord,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
use maskd_core::{CoverageReport, MaskdError, PostgresTlsMode, RequestOutcome, Result};
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::NoTls;
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
}

#[derive(Clone)]
struct RustlsMakeTlsConnect {
    config: Arc<rustls::ClientConfig>,
}

struct RustlsTlsConnect {
    config: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
}

struct RustlsTlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RustlsTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<S> TlsConnect<S> for RustlsTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsTlsStream<S>;
    type Error = std::io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        let connector = tokio_rustls::TlsConnector::from(self.config);
        let server_name = self.server_name;
        Box::pin(async move {
            let tls = connector.connect(server_name, stream).await?;
            Ok(RustlsTlsStream(tls))
        })
    }
}

impl<S> MakeTlsConnect<S> for RustlsMakeTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsTlsStream<S>;
    type TlsConnect = RustlsTlsConnect;
    type Error = std::io::Error;

    fn make_tls_connect(
        &mut self,
        domain: &str,
    ) -> std::result::Result<Self::TlsConnect, Self::Error> {
        let server_name = rustls::pki_types::ServerName::try_from(domain.to_string())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        Ok(RustlsTlsConnect {
            config: Arc::clone(&self.config),
            server_name,
        })
    }
}

#[derive(Debug)]
struct CaOnlyServerVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for CaOnlyServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName))
            | Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Validate PostgreSQL URL host & TLS mode policy; rejects non-loopback URLs when TLS is disabled.
pub fn validate_postgres_tls_policy(url: &str, tls_mode: PostgresTlsMode) -> Result<PostgresTlsMode> {
    let url_sslmode = extract_url_query_param(url, "sslmode").map(|v| v.to_ascii_lowercase());
    let effective = match url_sslmode.as_deref() {
        Some("disable") => {
            if tls_mode != PostgresTlsMode::Disable {
                return Err(MaskdError::BadRequest {
                    code: "maskd_insecure_postgres_tls",
                    message: "postgres_url sslmode=disable conflicts with required TLS mode".into(),
                    field_location: Some("store.postgres_url".into()),
                });
            }
            PostgresTlsMode::Disable
        }
        Some("verify-full") => PostgresTlsMode::VerifyFull,
        Some("verify-ca") => {
            if tls_mode == PostgresTlsMode::VerifyFull {
                PostgresTlsMode::VerifyFull
            } else {
                PostgresTlsMode::VerifyCa
            }
        }
        _ => tls_mode,
    };

    if effective == PostgresTlsMode::Disable && !is_loopback_postgres_url(url) {
        return Err(MaskdError::BadRequest {
            code: "maskd_insecure_postgres_tls",
            message: "PostgreSQL TLS cannot be disabled for non-loopback database hosts".into(),
            field_location: Some("store.postgres_tls_mode".into()),
        });
    }
    Ok(effective)
}

fn is_loopback_postgres_url(url: &str) -> bool {
    let trimmed = url.trim();
    if let Some(after_scheme) = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
    {
        let authority = after_scheme.split(['/', '?']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        if host_port.is_empty() {
            return false;
        }
        // Multiple comma-separated hosts must ALL be loopback
        return host_port.split(',').all(is_loopback_host_port);
    }
    // Keyword/value connection string (`host=127.0.0.1 ...`)
    let mut found_host = false;
    for token in trimmed.split_whitespace() {
        if let Some(h) = token.strip_prefix("host=") {
            found_host = true;
            if !h.split(',').all(is_loopback_host_port) {
                return false;
            }
        }
    }
    found_host
}

fn is_loopback_host_port(hp: &str) -> bool {
    let s = hp.trim();
    if s.is_empty() {
        return false;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_str, _)) = rest.split_once(']') else {
            return false;
        };
        return ip_str.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    let host = s.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn extract_url_query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = url.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case(key)
        {
            return Some(v);
        }
    }
    None
}

fn build_postgres_rustls_config(
    tls_mode: PostgresTlsMode,
    ca_cert_file: Option<&Path>,
) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = ca_cert_file {
        let pem = std::fs::read_to_string(ca_path).map_err(|e| {
            MaskdError::ServiceUnavailable {
                code: "maskd_store_unavailable",
                message: format!("failed reading postgres_ca_cert_file {}: {e}", ca_path.display()),
            }
        })?;
        let certs = decode_pem_certificates(&pem)?;
        if certs.is_empty() {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: format!("no CERTIFICATE blocks found in {}", ca_path.display()),
                field_location: Some("store.postgres_ca_cert_file".into()),
            });
        }
        for cert in certs {
            roots.add(cert).map_err(|e| MaskdError::BadRequest {
                code: "maskd_invalid_config",
                message: format!("invalid CA certificate in {}: {e}", ca_path.display()),
                field_location: Some("store.postgres_ca_cert_file".into()),
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }

    let roots = Arc::new(roots);
    let cfg = match tls_mode {
        PostgresTlsMode::VerifyFull => rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        PostgresTlsMode::VerifyCa => {
            let webpki = rustls::client::WebPkiServerVerifier::builder(roots)
                .build()
                .map_err(|e| pg_unavail(&format!("building rustls verifier failed: {e}")))?;
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CaOnlyServerVerifier { inner: webpki }))
                .with_no_client_auth()
        }
        PostgresTlsMode::Disable => unreachable!("TLS config not built when disabled"),
    };
    Ok(Arc::new(cfg))
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_cert {
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| MaskdError::BadRequest {
                    code: "maskd_invalid_config",
                    message: format!("invalid PEM base64 in CA cert: {e}"),
                    field_location: Some("store.postgres_ca_cert_file".into()),
                })?;
            out.push(rustls::pki_types::CertificateDer::from(der));
            in_cert = false;
            b64.clear();
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    Ok(out)
}

impl PostgresStore {
    pub async fn connect(url: &str, max_pool_size: usize) -> Result<Self> {
        let mode = if is_loopback_postgres_url(url)
            && extract_url_query_param(url, "sslmode")
                .is_some_and(|v| v.eq_ignore_ascii_case("disable"))
        {
            PostgresTlsMode::Disable
        } else {
            PostgresTlsMode::VerifyFull
        };
        Self::connect_with_tls(url, max_pool_size, mode, None).await
    }

    pub async fn connect_with_tls(
        url: &str,
        max_pool_size: usize,
        tls_mode: PostgresTlsMode,
        ca_cert_file: Option<&Path>,
    ) -> Result<Self> {
        let effective_mode = validate_postgres_tls_policy(url, tls_mode)?;

        let mut cfg = Config::new();
        cfg.url = Some(url.to_string());
        cfg.manager = Some(ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        });
        let pool_cfg = deadpool_postgres::PoolConfig {
            max_size: max_pool_size.max(4),
            ..Default::default()
        };
        cfg.pool = Some(pool_cfg);

        let pool = match effective_mode {
            PostgresTlsMode::Disable => cfg
                .create_pool(Some(Runtime::Tokio1), NoTls)
                .map_err(|e| pg_unavail(&e.to_string()))?,
            PostgresTlsMode::VerifyFull | PostgresTlsMode::VerifyCa => {
                cfg.ssl_mode = Some(deadpool_postgres::SslMode::Require);
                let rustls_cfg = build_postgres_rustls_config(effective_mode, ca_cert_file)?;
                let make_tls = RustlsMakeTlsConnect { config: rustls_cfg };
                cfg.create_pool(Some(Runtime::Tokio1), make_tls)
                    .map_err(|e| pg_unavail(&e.to_string()))?
            }
        };

        let client = pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        client
            .batch_execute(POSTGRES_DDL)
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;

        Ok(Self { pool })
    }

    pub async fn ping(&self) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        client
            .query_one("SELECT 1", &[])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn upsert_key_selector(&self, rec: KeySelectorRecord) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let hmac_slice: &[u8] = &rec.key_hmac;
        let quota = rec.daily_token_quota.map(|v| v as i64);
        client
            .execute(
                "INSERT INTO key_selectors (id, key_id, key_hmac, subject_id, label, enabled, policy_name, daily_token_quota, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT(key_hmac) DO UPDATE SET enabled=EXCLUDED.enabled, policy_name=EXCLUDED.policy_name, label=EXCLUDED.label, daily_token_quota=EXCLUDED.daily_token_quota",
                &[
                    &rec.id,
                    &rec.key_id,
                    &hmac_slice,
                    &rec.subject_id,
                    &rec.label,
                    &rec.enabled,
                    &rec.policy_name,
                    &quota,
                    &rec.created_at,
                ],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn set_key_selector_enabled(&self, id: Uuid, enabled: bool) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        client
            .execute(
                "UPDATE key_selectors SET enabled = $2 WHERE id = $1",
                &[&id, &enabled],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn delete_key_selector(&self, id: Uuid) -> Result<bool> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let n = client
            .execute("DELETE FROM key_selectors WHERE id = $1", &[&id])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(n > 0)
    }

    pub async fn list_key_selectors(&self) -> Result<Vec<KeySelectorRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT id, key_id, key_hmac, subject_id, label, enabled, policy_name, daily_token_quota, created_at FROM key_selectors",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let hmac_b: Vec<u8> = r.get(2);
            let quota: Option<i64> = r.get(7);
            out.push(KeySelectorRecord {
                id: r.get(0),
                key_id: r.get(1),
                key_hmac: to_32(&hmac_b)?,
                subject_id: r.get(3),
                label: r.get(4),
                enabled: r.get(5),
                policy_name: r.get(6),
                daily_token_quota: quota.map(|v| v as u64),
                created_at: r.get(8),
            });
        }
        Ok(out)
    }

    pub async fn get_or_create_session(&self, cand: SessionRecord) -> Result<SessionRecord> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let hash_s: &[u8] = &cand.session_hash;
        let nonce_s: &[u8] = &cand.wrapped_dek_nonce;
        tx.execute(
            "INSERT INTO sessions (session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT(subject_id, upstream_id, session_hash) DO NOTHING",
            &[
                &cand.session_id,
                &cand.subject_id,
                &cand.upstream_id,
                &hash_s,
                &cand.generation,
                &cand.wrapped_dek_key_id,
                &nonce_s,
                &cand.wrapped_dek_ct,
                &cand.idle_expires_at,
                &cand.abs_expires_at,
                &cand.revoked,
                &cand.created_at,
                &cand.last_active_at,
            ],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;

        let r = tx
            .query_one(
                "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
                 FROM sessions WHERE subject_id = $1 AND upstream_id = $2 AND session_hash = $3",
                &[&cand.subject_id, &cand.upstream_id, &hash_s],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;

        let mut sess = row_to_session(&r)?;
        if sess.revoked {
            return Err(MaskdError::Unauthorized("session revoked".into()));
        }
        let now = Utc::now();
        if now > sess.idle_expires_at || now > sess.abs_expires_at {
            return Err(MaskdError::Unauthorized("session expired".into()));
        }
        let new_idle = cand.idle_expires_at.min(sess.abs_expires_at);
        tx.execute(
            "UPDATE sessions SET last_active_at = $2, idle_expires_at = $3 WHERE session_id = $1",
            &[&sess.session_id, &now, &new_idle],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        sess.last_active_at = now;
        Ok(sess)
    }

    pub async fn get_session_by_id(&self, session_id: Uuid) -> Result<Option<SessionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
                 FROM sessions WHERE session_id = $1",
                &[&session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        match row {
            Some(r) => Ok(Some(row_to_session(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn list_sessions(&self, limit: usize, offset: usize) -> Result<Vec<SessionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
                 FROM sessions ORDER BY last_active_at DESC LIMIT $1 OFFSET $2",
                &[&(limit as i64), &(offset as i64)],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        rows.iter().map(row_to_session).collect()
    }

    pub async fn revoke_session(&self, session_id: Uuid) -> Result<i64> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = tx
            .query_opt(
                "UPDATE sessions SET revoked = TRUE, generation = generation + 1 WHERE session_id = $1 RETURNING generation",
                &[&session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.execute("DELETE FROM vault_entries WHERE session_id = $1", &[&session_id])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.map(|r| r.get::<_, i64>(0)).unwrap_or(0))
    }

    pub async fn validate_and_renew_session(
        &self,
        session_id: Uuid,
        expected_generation: i64,
        idle_ttl_secs: u64,
    ) -> Result<DateTime<Utc>> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let sess_row = tx
            .query_opt(
                "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = $1 FOR UPDATE",
                &[&session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let Some(r) = sess_row else {
            return Err(MaskdError::Unauthorized("session missing".into()));
        };
        let generation: i64 = r.get(0);
        let rev: bool = r.get(1);
        let idle_exp: DateTime<Utc> = r.get(2);
        let abs_exp: DateTime<Utc> = r.get(3);
        let now = Utc::now();
        if rev || generation != expected_generation || now > idle_exp || now > abs_exp {
            return Err(MaskdError::Unauthorized(
                "session revoked, expired, or generation mismatch".into(),
            ));
        }
        let new_idle = (now + chrono::Duration::seconds(idle_ttl_secs as i64)).min(abs_exp);
        tx.execute(
            "UPDATE sessions SET last_active_at = $2, idle_expires_at = $3 WHERE session_id = $1",
            &[&session_id, &now, &new_idle],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(new_idle)
    }

    pub async fn list_active_sessions_for_rewrap(
        &self,
        exclude_key_id: &str,
    ) -> Result<Vec<SessionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT session_id, subject_id, upstream_id, session_hash, generation, wrapped_dek_key_id, wrapped_dek_nonce, wrapped_dek_ct, idle_expires_at, abs_expires_at, revoked, created_at, last_active_at
                 FROM sessions WHERE revoked = FALSE AND wrapped_dek_key_id != $1",
                &[&exclude_key_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        rows.iter().map(row_to_session).collect()
    }

    pub async fn rewrap_session_deks(&self, updates: Vec<SessionDekUpdate>) -> Result<u64> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let mut count = 0u64;
        for upd in &updates {
            let nonce_s: &[u8] = &upd.wrapped_dek_nonce;
            let n = tx
                .execute(
                    "UPDATE sessions SET wrapped_dek_key_id = $2, wrapped_dek_nonce = $3, wrapped_dek_ct = $4 WHERE session_id = $1 AND revoked = FALSE",
                    &[&upd.session_id, &upd.wrapped_dek_key_id, &nonce_s, &upd.wrapped_dek_ct],
                )
                .await
                .map_err(|e| pg_unavail(&e.to_string()))?;
            count += n;
        }
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(count)
    }

    pub async fn count_sessions_by_kek(&self, key_id: &str) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_one(
                "SELECT COUNT(*)::bigint FROM sessions WHERE revoked = FALSE AND wrapped_dek_key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.get::<_, i64>(0).max(0) as u64)
    }

    pub async fn load_session_entries(&self, session_id: Uuid) -> Result<Vec<VaultEntryRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext FROM vault_entries WHERE session_id = $1",
                &[&session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        rows.iter().map(row_to_vault_entry).collect()
    }

    /// Single-RTT bulk ACID commit using PostgreSQL `UNNEST` arrays + `synchronous_commit = on`.
    pub async fn commit_request_and_entries(
        &self,
        inp: RequestCommitInput,
    ) -> Result<RequestCommitOutput> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;

        let sess_row = tx
            .query_opt(
                "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = $1 FOR UPDATE",
                &[&inp.session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;

        let now = Utc::now();
        match sess_row {
            Some(r) => {
                let generation: i64 = r.get(0);
                let rev: bool = r.get(1);
                let idle_exp: DateTime<Utc> = r.get(2);
                let abs_exp: DateTime<Utc> = r.get(3);
                if rev || generation != inp.session_generation || now > idle_exp || now > abs_exp {
                    return Err(MaskdError::Unauthorized(
                        "session revoked, expired, or generation mismatch".into(),
                    ));
                }
                let new_idle =
                    (now + chrono::Duration::seconds(inp.renew_idle_ttl_secs as i64)).min(abs_exp);
                tx.execute(
                    "UPDATE sessions SET last_active_at = $2, idle_expires_at = $3 WHERE session_id = $1",
                    &[&inp.session_id, &now, &new_idle],
                )
                .await
                .map_err(|e| pg_unavail(&e.to_string()))?;
            }
            None => {
                return Err(MaskdError::Unauthorized("session missing".into()));
            }
        }

        let mut committed_entries = Vec::with_capacity(inp.new_entries.len());
        let mut authorized_entry_ids = inp.authorized_existing_entry_ids.clone();

        if !inp.new_entries.is_empty() {
            let n = inp.new_entries.len();
            let mut eids = Vec::with_capacity(n);
            let mut sids = Vec::with_capacity(n);
            let mut hmacs: Vec<Vec<u8>> = Vec::with_capacity(n);
            let mut aliases = Vec::with_capacity(n);
            let mut types = Vec::with_capacity(n);
            let mut lits = Vec::with_capacity(n);
            let mut nonces: Vec<Vec<u8>> = Vec::with_capacity(n);
            let mut cts: Vec<Vec<u8>> = Vec::with_capacity(n);

            for ne in &inp.new_entries {
                eids.push(ne.entry_id);
                sids.push(ne.session_id);
                hmacs.push(ne.orig_hmac.to_vec());
                aliases.push(ne.alias.clone());
                types.push(ne.entity_type.clone());
                lits.push(ne.is_literal_escape);
                nonces.push(ne.nonce.to_vec());
                cts.push(ne.ciphertext.clone());
            }

            tx.execute(
                "INSERT INTO vault_entries (entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext)
                 SELECT * FROM UNNEST($1::uuid[], $2::uuid[], $3::bytea[], $4::text[], $5::text[], $6::bool[], $7::bytea[], $8::bytea[])
                 ON CONFLICT(session_id, orig_hmac) DO NOTHING",
                &[&eids, &sids, &hmacs, &aliases, &types, &lits, &nonces, &cts],
            )
            .await
            .map_err(|e| {
                if e.to_string().contains("vault_entries_session_id_alias_key") {
                    MaskdError::RewriteConflict("alias collision".into())
                } else {
                    pg_unavail(&e.to_string())
                }
            })?;

            // Re-fetch winning canonical entries for all orig_hmacs in one query
            let rows = tx
                .query(
                    "SELECT entry_id, session_id, orig_hmac, alias, entity_type, is_literal_escape, nonce, ciphertext
                     FROM vault_entries WHERE session_id = $1 AND orig_hmac = ANY($2::bytea[])",
                    &[&inp.session_id, &hmacs],
                )
                .await
                .map_err(|e| pg_unavail(&e.to_string()))?;

            for r in &rows {
                let rec = row_to_vault_entry(r)?;
                authorized_entry_ids.push(rec.entry_id);
                committed_entries.push(rec);
            }
        }

        let manifest_s: &[u8] = &inp.manifest_digest;
        tx.execute(
            "INSERT INTO requests (request_id, session_id, session_generation, subject_id, protocol, config_revision, manifest_digest, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, coverage_status, outcome)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'prepared')",
            &[
                &inp.request_id,
                &inp.session_id,
                &inp.session_generation,
                &inp.subject_id,
                &inp.protocol,
                &inp.config_revision,
                &manifest_s,
                &(inp.scanned_text_bytes as i64),
                &(inp.opaque_bytes as i64),
                &(inp.media_bytes as i64),
                &(inp.external_ref_count as i64),
                &inp.coverage_status,
            ],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;

        if !authorized_entry_ids.is_empty() {
            let rids = vec![inp.request_id; authorized_entry_ids.len()];
            tx.execute(
                "INSERT INTO request_entries (request_id, entry_id)
                 SELECT * FROM UNNEST($1::uuid[], $2::uuid[]) ON CONFLICT DO NOTHING",
                &[&rids, &authorized_entry_ids],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        }

        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(RequestCommitOutput {
            committed_entries,
            authorized_entry_ids,
        })
    }

    pub async fn update_request_outcome(
        &self,
        request_id: Uuid,
        outcome: RequestOutcome,
        coverage_status: &str,
    ) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        client
            .execute(
                "UPDATE requests SET outcome = $2, coverage_status = $3 WHERE request_id = $1",
                &[&request_id, &outcome.as_str(), &coverage_status],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn commit_upstream_object(&self, obj: UpstreamObjectRecord) -> Result<()> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;

        let now = Utc::now();
        let sess_row = tx
            .query_opt(
                "SELECT generation, revoked, idle_expires_at, abs_expires_at FROM sessions WHERE session_id = $1",
                &[&obj.session_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        match sess_row {
            Some(r) => {
                let gen_v: i64 = r.get(0);
                let rev: bool = r.get(1);
                let idle_exp: DateTime<Utc> = r.get(2);
                let abs_exp: DateTime<Utc> = r.get(3);
                if rev || gen_v != obj.session_generation || now > idle_exp || now > abs_exp {
                    return Err(MaskdError::Unauthorized(
                        "owning session revoked, expired, or generation mismatch".into(),
                    ));
                }
            }
            None => {
                return Err(MaskdError::Unauthorized("owning session missing".into()));
            }
        }

        let existing_owner = tx
            .query_opt(
                "SELECT session_id, session_generation FROM upstream_objects WHERE object_kind = $1 AND object_id = $2 AND subject_id = $3 AND upstream_id = $4 FOR UPDATE",
                &[&obj.object_kind, &obj.object_id, &obj.subject_id, &obj.upstream_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;

        let fp_s: &[u8] = &obj.fingerprint;
        let nonce_s: &[u8] = &obj.nonce;
        if let Some(ex) = existing_owner {
            let ex_sid: Uuid = ex.get(0);
            let ex_gen: i64 = ex.get(1);
            if ex_sid != obj.session_id || ex_gen != obj.session_generation {
                return Err(MaskdError::RewriteConflict(
                    "upstream object ID collision with different session ownership".into(),
                ));
            }
            tx.execute(
                "UPDATE upstream_objects SET parent_object_id = $5, fingerprint = $6, nonce = $7, ciphertext = $8, expires_at = $9
                 WHERE object_kind = $1 AND object_id = $2 AND subject_id = $3 AND upstream_id = $4",
                &[
                    &obj.object_kind,
                    &obj.object_id,
                    &obj.subject_id,
                    &obj.upstream_id,
                    &obj.parent_object_id,
                    &fp_s,
                    &nonce_s,
                    &obj.ciphertext,
                    &obj.expires_at,
                ],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        } else {
            tx.execute(
                "INSERT INTO upstream_objects (object_id, object_kind, subject_id, session_id, session_generation, upstream_id, parent_object_id, fingerprint, nonce, ciphertext, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &obj.object_id,
                    &obj.object_kind,
                    &obj.subject_id,
                    &obj.session_id,
                    &obj.session_generation,
                    &obj.upstream_id,
                    &obj.parent_object_id,
                    &fp_s,
                    &nonce_s,
                    &obj.ciphertext,
                    &obj.expires_at,
                ],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        }

        // Replace (never accumulate) authorization rows
        tx.execute(
            "DELETE FROM object_entries WHERE object_kind = $1 AND object_id = $2 AND subject_id = $3 AND upstream_id = $4",
            &[&obj.object_kind, &obj.object_id, &obj.subject_id, &obj.upstream_id],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;

        if !obj.inherited_entry_ids.is_empty() {
            let n = obj.inherited_entry_ids.len();
            let okinds = vec![obj.object_kind; n];
            let oids = vec![obj.object_id; n];
            let sids = vec![obj.subject_id; n];
            let uids = vec![obj.upstream_id; n];
            tx.execute(
                "INSERT INTO object_entries (object_kind, object_id, subject_id, upstream_id, entry_id)
                 SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::uuid[]) ON CONFLICT DO NOTHING",
                &[&okinds, &oids, &sids, &uids, &obj.inherited_entry_ids],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        }
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn get_upstream_object(
        &self,
        object_kind: &str,
        object_id: &str,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<UpstreamObjectRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let r = client
            .query_opt(
                "SELECT object_id, object_kind, subject_id, session_id, session_generation, upstream_id, parent_object_id, fingerprint, nonce, ciphertext, expires_at
                 FROM upstream_objects WHERE object_kind = $1 AND object_id = $2 AND subject_id = $3 AND upstream_id = $4",
                &[&object_kind, &object_id, &subject_id, &upstream_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let Some(r) = r else { return Ok(None); };
        let e_rows = client
            .query(
                "SELECT entry_id FROM object_entries WHERE object_kind = $1 AND object_id = $2 AND subject_id = $3 AND upstream_id = $4",
                &[&object_kind, &object_id, &subject_id, &upstream_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let fp: Vec<u8> = r.get(7);
        let nonce: Vec<u8> = r.get(8);
        Ok(Some(UpstreamObjectRecord {
            object_id: r.get(0),
            object_kind: r.get(1),
            subject_id: r.get(2),
            session_id: r.get(3),
            session_generation: r.get(4),
            upstream_id: r.get(5),
            parent_object_id: r.get(6),
            fingerprint: to_32(&fp)?,
            nonce: to_12(&nonce)?,
            ciphertext: r.get(9),
            expires_at: r.get(10),
            inherited_entry_ids: e_rows.into_iter().map(|er| er.get(0)).collect(),
        }))
    }

    pub async fn publish_config_revision(
        &self,
        expected_revision: Option<i64>,
        yaml_body: &str,
        sha256_hex: &str,
        actor: &str,
    ) -> Result<ConfigRevisionRecord> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let latest_row = tx
            .query_one("SELECT COALESCE(MAX(revision), 0) FROM config_revisions", &[])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let latest: i64 = latest_row.get(0);
        if let Some(exp) = expected_revision
            && exp != latest {
                return Err(MaskdError::RewriteConflict(format!(
                    "config revision conflict: expected {exp}, current {latest}"
                )));
            }
        let rev_row = tx
            .query_one(
                "INSERT INTO config_revisions (yaml_body, sha256_hex, published_by) VALUES ($1, $2, $3) RETURNING revision, created_at",
                &[&yaml_body, &sha256_hex, &actor],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let revision: i64 = rev_row.get(0);
        let created_at: DateTime<Utc> = rev_row.get(1);
        let meta = format!("{{\"sha256\":\"{sha256_hex}\"}}");
        tx.execute(
            "INSERT INTO audit_events (event_id, actor, action, target_id, revision, outcome, metadata_json) VALUES ($1, $2, 'config_publish', 'global_config', $3, 'ok', $4)",
            &[&Uuid::new_v4(), &actor, &revision, &meta],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(ConfigRevisionRecord {
            revision,
            yaml_body: yaml_body.to_string(),
            sha256_hex: sha256_hex.to_string(),
            published_by: actor.to_string(),
            created_at,
        })
    }

    pub async fn latest_config_revision(&self) -> Result<Option<ConfigRevisionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT revision, yaml_body, sha256_hex, published_by, created_at FROM config_revisions ORDER BY revision DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.map(|r| ConfigRevisionRecord {
            revision: r.get(0),
            yaml_body: r.get(1),
            sha256_hex: r.get(2),
            published_by: r.get(3),
            created_at: r.get(4),
        }))
    }

    pub async fn list_config_revisions(&self, limit: usize) -> Result<Vec<ConfigRevisionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT revision, yaml_body, sha256_hex, published_by, created_at FROM config_revisions ORDER BY revision DESC LIMIT $1",
                &[&(limit as i64)],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| ConfigRevisionRecord {
                revision: r.get(0),
                yaml_body: r.get(1),
                sha256_hex: r.get(2),
                published_by: r.get(3),
                created_at: r.get(4),
            })
            .collect())
    }

    pub async fn record_audit(&self, ev: AuditEventRecord) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        client
            .execute(
                "INSERT INTO audit_events (event_id, actor, action, target_id, revision, outcome, metadata_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &ev.event_id,
                    &ev.actor,
                    &ev.action,
                    &ev.target_id,
                    &ev.revision,
                    &ev.outcome,
                    &ev.metadata_json,
                    &ev.created_at,
                ],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEventRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT event_id, actor, action, target_id, revision, outcome, metadata_json, created_at FROM audit_events ORDER BY created_at DESC LIMIT $1",
                &[&(limit as i64)],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| AuditEventRecord {
                event_id: r.get(0),
                actor: r.get(1),
                action: r.get(2),
                target_id: r.get(3),
                revision: r.get(4),
                outcome: r.get(5),
                metadata_json: r.get(6),
                created_at: r.get(7),
            })
            .collect())
    }

    pub async fn record_request_stat(&self, s: RequestStatRecord) -> Result<()> {
        let client = match self.pool.get().await {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        let _ = client
            .execute(
                "INSERT INTO request_stats (request_id, protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                 ON CONFLICT (request_id) DO NOTHING",
                &[
                    &s.request_id,
                    &s.protocol,
                    &s.outcome.as_str(),
                    &s.coverage.status.unwrap_or(maskd_core::CoverageStatus::Unknown).as_str(),
                    &(s.coverage.scanned_text_bytes as i64),
                    &(s.coverage.opaque_bytes as i64),
                    &(s.coverage.media_bytes as i64),
                    &(s.coverage.external_reference_count as i64),
                    &(s.coverage.redaction_count as i64),
                    &(s.opf_tokens as i64),
                    &(s.forward_tokens as i64),
                    &(s.total_latency_us as i64),
                    &(s.detect_latency_us as i64),
                    &(s.store_latency_us as i64),
                    &s.created_at,
                ],
            )
            .await;
        Ok(())
    }

    pub async fn overview_stats(&self) -> Result<OverviewStats> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let r = client
            .query_one(
                "SELECT COUNT(*)::bigint,
                        COALESCE(SUM(CASE WHEN coverage_status != 'bypass' THEN 1 ELSE 0 END), 0)::bigint,
                        COALESCE(SUM(CASE WHEN coverage_status = 'bypass' THEN 1 ELSE 0 END), 0)::bigint,
                        COALESCE(SUM(CASE WHEN outcome != 'completed' THEN 1 ELSE 0 END), 0)::bigint,
                        COALESCE(SUM(redaction_count), 0)::bigint,
                        COALESCE(SUM(scanned_text_bytes), 0)::bigint,
                        COALESCE(SUM(opf_tokens), 0)::bigint
                 FROM request_stats",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let mut out = OverviewStats {
            total_requests: r.get::<_, i64>(0) as u64,
            protected_requests: r.get::<_, i64>(1) as u64,
            bypass_requests: r.get::<_, i64>(2) as u64,
            error_requests: r.get::<_, i64>(3) as u64,
            total_redactions: r.get::<_, i64>(4) as u64,
            total_scanned_bytes: r.get::<_, i64>(5) as u64,
            total_opf_tokens: r.get::<_, i64>(6) as u64,
            ..Default::default()
        };
        let p_row = client
            .query_one(
                "SELECT COALESCE(percentile_disc(0.50) WITHIN GROUP (ORDER BY total_latency_us), 0)::bigint,
                        COALESCE(percentile_disc(0.95) WITHIN GROUP (ORDER BY total_latency_us), 0)::bigint,
                        COALESCE(percentile_disc(0.99) WITHIN GROUP (ORDER BY total_latency_us), 0)::bigint
                 FROM (SELECT total_latency_us FROM request_stats ORDER BY created_at DESC LIMIT 1000) sub",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        out.p50_latency_us = p_row.get::<_, i64>(0) as u64;
        out.p95_latency_us = p_row.get::<_, i64>(1) as u64;
        out.p99_latency_us = p_row.get::<_, i64>(2) as u64;
        Ok(out)
    }

    pub async fn recent_request_diags(&self, limit: usize) -> Result<Vec<RequestStatRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let rows = client
            .query(
                "SELECT request_id, protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at
                 FROM request_stats ORDER BY created_at DESC LIMIT $1",
                &[&(limit as i64)],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let outcome_s: String = r.get(2);
                let cov_s: String = r.get(3);
                RequestStatRecord {
                    request_id: r.get(0),
                    protocol: r.get(1),
                    outcome: parse_outcome(&outcome_s),
                    coverage: CoverageReport {
                        status: Some(parse_coverage(&cov_s)),
                        scanned_text_bytes: r.get::<_, i64>(4) as u64,
                        opaque_bytes: r.get::<_, i64>(5) as u64,
                        media_bytes: r.get::<_, i64>(6) as u64,
                        external_reference_count: r.get::<_, i64>(7) as u64,
                        redaction_count: r.get::<_, i64>(8) as u64,
                        coverage_reasons: Vec::new(),
                    },
                    opf_tokens: r.get::<_, i64>(9) as u64,
                    forward_tokens: r.get::<_, i64>(10) as u64,
                    total_latency_us: r.get::<_, i64>(11) as u64,
                    detect_latency_us: r.get::<_, i64>(12) as u64,
                    store_latency_us: r.get::<_, i64>(13) as u64,
                    created_at: r.get(14),
                }
            })
            .collect())
    }

    pub async fn create_admin_session(&self, s: AdminSessionRecord) -> Result<()> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let th_s: &[u8] = &s.token_hash;
        client
            .execute(
                "INSERT INTO admin_sessions (token_hash, username, role, csrf_token, expires_at, revoked) VALUES ($1, $2, $3, $4, $5, $6)",
                &[&th_s, &s.username, &s.role, &s.csrf_token, &s.expires_at, &s.revoked],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn get_admin_session(&self, token_hash: &[u8; 32]) -> Result<Option<AdminSessionRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let th_s: &[u8] = token_hash;
        let row = client
            .query_opt(
                "SELECT token_hash, username, role, csrf_token, expires_at, revoked FROM admin_sessions WHERE token_hash = $1",
                &[&th_s],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        match row {
            Some(r) => {
                let th: Vec<u8> = r.get(0);
                Ok(Some(AdminSessionRecord {
                    token_hash: to_32(&th)?,
                    username: r.get(1),
                    role: r.get(2),
                    csrf_token: r.get(3),
                    expires_at: r.get(4),
                    revoked: r.get(5),
                }))
            }
            None => Ok(None),
        }
    }

    pub async fn revoke_admin_session(&self, token_hash: &[u8; 32]) -> Result<bool> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let th_s: &[u8] = token_hash;
        let n = client
            .execute(
                "UPDATE admin_sessions SET revoked = TRUE WHERE token_hash = $1 AND revoked = FALSE",
                &[&th_s],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(n > 0)
    }

    pub async fn revoke_admin_sessions_for_user(&self, username: &str) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let n = client
            .execute(
                "UPDATE admin_sessions SET revoked = TRUE WHERE username = $1 AND revoked = FALSE",
                &[&username],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(n)
    }

    pub async fn upsert_admin_user(&self, u: AdminUserRecord) -> Result<()> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let prev = tx
            .query_opt(
                "SELECT role, password_hash, enabled FROM admin_users WHERE username = $1 FOR UPDATE",
                &[&u.username],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.execute(
            "INSERT INTO admin_users (username, role, password_hash, enabled) VALUES ($1, $2, $3, $4)
             ON CONFLICT(username) DO UPDATE SET role=EXCLUDED.role, password_hash=EXCLUDED.password_hash, enabled=EXCLUDED.enabled",
            &[&u.username, &u.role, &u.password_hash, &u.enabled],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        if let Some(row) = prev {
            let prev_role: String = row.get(0);
            let prev_pw: String = row.get(1);
            let prev_enabled: bool = row.get(2);
            if prev_role != u.role || prev_pw != u.password_hash || prev_enabled != u.enabled {
                tx.execute(
                    "UPDATE admin_sessions SET revoked = TRUE WHERE username = $1 AND revoked = FALSE",
                    &[&u.username],
                )
                .await
                .map_err(|e| pg_unavail(&e.to_string()))?;
            }
        }
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(())
    }

    pub async fn get_admin_user(&self, username: &str) -> Result<Option<AdminUserRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT username, role, password_hash, enabled FROM admin_users WHERE username = $1",
                &[&username],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.map(|r| AdminUserRecord {
            username: r.get(0),
            role: r.get(1),
            password_hash: r.get(2),
            enabled: r.get(3),
        }))
    }

    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let n = client
            .execute(
                "DELETE FROM sessions WHERE (idle_expires_at < NOW() OR abs_expires_at < NOW() OR revoked = TRUE)
                 AND session_id NOT IN (SELECT session_id FROM request_leases)",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(n)
    }

    pub async fn recover_incomplete_requests(&self) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let n = client
            .execute(
                "UPDATE requests SET outcome = 'outcome_unknown' WHERE outcome = 'prepared'",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(n)
    }

    pub async fn run_maintenance_purge(&self, stats_retention_days: u32) -> Result<u64> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let mut total = 0u64;
        total += tx
            .execute(
                "DELETE FROM sessions WHERE (idle_expires_at < NOW() OR abs_expires_at < NOW() OR revoked = TRUE)
                 AND session_id NOT IN (SELECT session_id FROM request_leases)",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        total += tx
            .execute("DELETE FROM upstream_objects WHERE expires_at < NOW()", &[])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        total += tx
            .execute(
                "DELETE FROM object_entries o WHERE NOT EXISTS (
                    SELECT 1 FROM upstream_objects u
                    WHERE u.object_kind = o.object_kind AND u.object_id = o.object_id AND u.subject_id = o.subject_id AND u.upstream_id = o.upstream_id
                )",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        total += tx
            .execute(
                "DELETE FROM admin_sessions WHERE expires_at < NOW() OR revoked = TRUE",
                &[],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let cutoff = Utc::now() - chrono::Duration::days(stats_retention_days as i64);
        total += tx
            .execute("DELETE FROM request_stats WHERE created_at < $1", &[&cutoff])
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(total)
    }

    pub async fn get_request_diag(&self, request_id: Uuid) -> Result<Option<RequestStatRecord>> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        if let Some(r) = client
            .query_opt(
                "SELECT protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, redaction_count, opf_tokens, forward_tokens, total_latency_us, detect_latency_us, store_latency_us, created_at
                 FROM request_stats WHERE request_id = $1",
                &[&request_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?
        {
            let outcome_s: String = r.get(1);
            let cov_s: String = r.get(2);
            return Ok(Some(RequestStatRecord {
                request_id,
                protocol: r.get(0),
                outcome: parse_outcome(&outcome_s),
                coverage: CoverageReport {
                    status: Some(parse_coverage(&cov_s)),
                    scanned_text_bytes: r.get::<_, i64>(3) as u64,
                    opaque_bytes: r.get::<_, i64>(4) as u64,
                    media_bytes: r.get::<_, i64>(5) as u64,
                    external_reference_count: r.get::<_, i64>(6) as u64,
                    redaction_count: r.get::<_, i64>(7) as u64,
                    coverage_reasons: Vec::new(),
                },
                opf_tokens: r.get::<_, i64>(8) as u64,
                forward_tokens: r.get::<_, i64>(9) as u64,
                total_latency_us: r.get::<_, i64>(10) as u64,
                detect_latency_us: r.get::<_, i64>(11) as u64,
                store_latency_us: r.get::<_, i64>(12) as u64,
                created_at: r.get(13),
            }));
        }

        if let Some(r) = client
            .query_opt(
                "SELECT protocol, outcome, coverage_status, scanned_text_bytes, opaque_bytes, media_bytes, external_ref_count, created_at
                 FROM requests WHERE request_id = $1",
                &[&request_id],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?
        {
            let outcome_s: String = r.get(1);
            let cov_s: String = r.get(2);
            return Ok(Some(RequestStatRecord {
                request_id,
                protocol: r.get(0),
                outcome: parse_outcome(&outcome_s),
                coverage: CoverageReport {
                    status: Some(parse_coverage(&cov_s)),
                    scanned_text_bytes: r.get::<_, i64>(3) as u64,
                    opaque_bytes: r.get::<_, i64>(4) as u64,
                    media_bytes: r.get::<_, i64>(5) as u64,
                    external_reference_count: r.get::<_, i64>(6) as u64,
                    redaction_count: 0,
                    coverage_reasons: Vec::new(),
                },
                opf_tokens: 0,
                forward_tokens: 0,
                total_latency_us: 0,
                detect_latency_us: 0,
                store_latency_us: 0,
                created_at: r.get(7),
            }));
        }

        Ok(None)
    }

    pub async fn get_daily_quota_usage(&self, subject_id: &str, day_key: i32) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT tokens_used FROM daily_quotas WHERE subject_id = $1 AND day_key = $2",
                &[&subject_id, &day_key],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.map(|r| r.get::<_, i64>(0).max(0) as u64).unwrap_or(0))
    }

    pub async fn add_daily_quota_usage(
        &self,
        subject_id: &str,
        day_key: i32,
        delta: u64,
    ) -> Result<u64> {
        let client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let row = client
            .query_one(
                "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES ($1, $2, $3)
                 ON CONFLICT(subject_id, day_key) DO UPDATE SET tokens_used = daily_quotas.tokens_used + EXCLUDED.tokens_used
                 RETURNING tokens_used",
                &[&subject_id, &day_key, &(delta as i64)],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(row.get::<_, i64>(0).max(0) as u64)
    }

    pub async fn reserve_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        amount: u64,
        limit: u64,
    ) -> Result<u64> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        tx.execute(
            "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES ($1, $2, 0) ON CONFLICT(subject_id, day_key) DO NOTHING",
            &[&subject_id, &day_key],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        let row = tx
            .query_one(
                "SELECT tokens_used FROM daily_quotas WHERE subject_id = $1 AND day_key = $2 FOR UPDATE",
                &[&subject_id, &day_key],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let cur = row.get::<_, i64>(0).max(0) as u64;
        let next = cur.saturating_add(amount);
        if next > limit {
            return Err(MaskdError::Overloaded {
                code: "maskd_daily_quota_exceeded",
                message: format!("daily token quota ({limit}) exceeded for subject"),
                retry_after_secs: 60,
            });
        }
        tx.execute(
            "UPDATE daily_quotas SET tokens_used = $3 WHERE subject_id = $1 AND day_key = $2",
            &[&subject_id, &day_key, &(next as i64)],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(next)
    }

    pub async fn reconcile_daily_quota(
        &self,
        subject_id: &str,
        day_key: i32,
        reserved: u64,
        actual: u64,
    ) -> Result<u64> {
        let mut client = self.pool.get().await.map_err(|e| pg_unavail(&e.to_string()))?;
        let tx = client.transaction().await.map_err(|e| pg_unavail(&e.to_string()))?;
        tx.execute(
            "INSERT INTO daily_quotas (subject_id, day_key, tokens_used) VALUES ($1, $2, 0) ON CONFLICT(subject_id, day_key) DO NOTHING",
            &[&subject_id, &day_key],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        let row = tx
            .query_one(
                "SELECT tokens_used FROM daily_quotas WHERE subject_id = $1 AND day_key = $2 FOR UPDATE",
                &[&subject_id, &day_key],
            )
            .await
            .map_err(|e| pg_unavail(&e.to_string()))?;
        let cur = row.get::<_, i64>(0).max(0) as u64;
        let adjusted = if actual >= reserved {
            cur.saturating_add(actual - reserved)
        } else {
            cur.saturating_sub(reserved - actual)
        };
        tx.execute(
            "UPDATE daily_quotas SET tokens_used = $3 WHERE subject_id = $1 AND day_key = $2",
            &[&subject_id, &day_key, &(adjusted as i64)],
        )
        .await
        .map_err(|e| pg_unavail(&e.to_string()))?;
        tx.commit().await.map_err(|e| pg_unavail(&e.to_string()))?;
        Ok(adjusted)
    }
}

fn row_to_session(r: &tokio_postgres::Row) -> Result<SessionRecord> {
    let sh: Vec<u8> = r.get(3);
    let nonce: Vec<u8> = r.get(6);
    Ok(SessionRecord {
        session_id: r.get(0),
        subject_id: r.get(1),
        upstream_id: r.get(2),
        session_hash: to_32(&sh)?,
        generation: r.get(4),
        wrapped_dek_key_id: r.get(5),
        wrapped_dek_nonce: to_12(&nonce)?,
        wrapped_dek_ct: r.get(7),
        idle_expires_at: r.get(8),
        abs_expires_at: r.get(9),
        revoked: r.get(10),
        created_at: r.get(11),
        last_active_at: r.get(12),
    })
}

fn row_to_vault_entry(r: &tokio_postgres::Row) -> Result<VaultEntryRecord> {
    let oh: Vec<u8> = r.get(2);
    let nonce: Vec<u8> = r.get(6);
    Ok(VaultEntryRecord {
        entry_id: r.get(0),
        session_id: r.get(1),
        orig_hmac: to_32(&oh)?,
        alias: r.get(3),
        entity_type: r.get(4),
        is_literal_escape: r.get(5),
        nonce: to_12(&nonce)?,
        ciphertext: r.get(7),
    })
}

fn to_32(b: &[u8]) -> Result<[u8; 32]> {
    if b.len() != 32 {
        return Err(MaskdError::Internal("invalid 32-byte pg bytea".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

fn to_12(b: &[u8]) -> Result<[u8; 12]> {
    if b.len() != 12 {
        return Err(MaskdError::Internal("invalid 12-byte pg bytea".into()));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(b);
    Ok(out)
}

fn pg_unavail(msg: &str) -> MaskdError {
    MaskdError::ServiceUnavailable {
        code: "maskd_store_unavailable",
        message: msg.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_tls_policy_rejects_non_loopback_disabled() {
        assert!(validate_postgres_tls_policy(
            "postgres://maskd:pw@db.internal:5432/maskd",
            PostgresTlsMode::Disable
        )
        .is_err());
        assert!(validate_postgres_tls_policy(
            "postgres://maskd:pw@db.internal:5432/maskd?sslmode=disable",
            PostgresTlsMode::VerifyFull
        )
        .is_err());
        assert_eq!(
            validate_postgres_tls_policy(
                "postgres://maskd:pw@127.0.0.1:5432/maskd?sslmode=disable",
                PostgresTlsMode::Disable
            )
            .unwrap(),
            PostgresTlsMode::Disable
        );
        assert_eq!(
            validate_postgres_tls_policy(
                "postgres://maskd:pw@db.internal:5432/maskd",
                PostgresTlsMode::VerifyFull
            )
            .unwrap(),
            PostgresTlsMode::VerifyFull
        );
    }
}
