//! Multi-tier API key authentication extraction, signed header verification,
//! and session selector resolution (preserving Prompt Cache on Claude Code / Codex CLI).

use axum::http::HeaderMap;
use maskd_core::{
    KeySelectionMode, MaskdConfig, MaskdError, MissingSessionPolicy, ProtocolKind, Result,
};
use maskd_crypto::{constant_time_eq, hmac_sha256};
use maskd_protocol::ExtractedRequest;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::{sha256_bytes, SessionHandle, VaultService};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub enum AuthDecision {
    Bypass {
        api_key_header: Option<String>,
    },
    Protected {
        subject_id: String,
        policy_name: String,
        selector: Option<KeySelectorRecord>,
    },
}

fn validate_credential_token(tok: &str, field: &'static str) -> Result<()> {
    if tok.is_empty()
        || tok.chars().any(|c| c.is_ascii_whitespace())
        || tok.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(MaskdError::BadRequest {
            code: "maskd_conflicting_auth",
            message: format!("malformed credential in {field}"),
            field_location: Some(field.into()),
        });
    }
    Ok(())
}

/// Strict percent-decoding for query parameter names/values (rejects invalid `%` escapes and control bytes).
fn percent_decode_strict(raw: &str, field: &'static str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MaskdError::BadRequest {
                    code: "maskd_conflicting_auth",
                    message: format!("truncated percent-encoding in {field}"),
                    field_location: Some(field.into()),
                });
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    let b = ((h << 4) | l) as u8;
                    if b < 0x20 || b == 0x7F {
                        return Err(MaskdError::BadRequest {
                            code: "maskd_conflicting_auth",
                            message: format!("control byte in {field}"),
                            field_location: Some(field.into()),
                        });
                    }
                    out.push(b);
                    i += 3;
                }
                _ => {
                    return Err(MaskdError::BadRequest {
                        code: "maskd_conflicting_auth",
                        message: format!("invalid percent-encoding in {field}"),
                        field_location: Some(field.into()),
                    });
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MaskdError::BadRequest {
        code: "maskd_conflicting_auth",
        message: format!("invalid UTF-8 in {field}"),
        field_location: Some(field.into()),
    })
}

fn percent_encode_query_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for b in val.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Extract a Bearer token using RFC 7235 case-insensitive auth scheme parsing.
fn parse_bearer_header(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((scheme, rest)) = trimmed.split_once(|c: char| c.is_ascii_whitespace()) else {
        if trimmed.eq_ignore_ascii_case("bearer") {
            return Err(MaskdError::BadRequest {
                code: "maskd_conflicting_auth",
                message: "empty Bearer token in Authorization header".into(),
                field_location: Some("header:authorization".into()),
            });
        }
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let token = rest.trim();
    validate_credential_token(token, "header:authorization")?;
    Ok(Some(token.to_string()))
}

fn extract_single_auth_header(headers: &HeaderMap, name: &'static str) -> Result<Option<String>> {
    let all: Vec<_> = headers.get_all(name).iter().collect();
    if all.len() > 1 {
        return Err(MaskdError::BadRequest {
            code: "maskd_conflicting_auth",
            message: format!("duplicate {name} headers"),
            field_location: Some(format!("header:{name}")),
        });
    }
    if let Some(val) = all.first() {
        let s = val.to_str().map_err(|_| MaskdError::BadRequest {
            code: "maskd_conflicting_auth",
            message: format!("non-UTF8 {name} header"),
            field_location: Some(format!("header:{name}")),
        })?;
        return Ok(Some(s.to_string()));
    }
    Ok(None)
}

/// Extract upstream API credentials from `Authorization: Bearer ...` (case-insensitive scheme),
/// `x-api-key`, `x-goog-api-key`, or `?key=...` query parameter (strictly percent-decoded & deduplicated).
/// Rejects duplicate occurrences of the same auth header or `?key=` parameter with `400`.
pub fn extract_api_keys(headers: &HeaderMap, query: &str) -> Result<smallvec::SmallVec<[String; 2]>> {
    let auth_hdr = extract_single_auth_header(headers, "authorization")?;
    let x_api_hdr = extract_single_auth_header(headers, "x-api-key")?;
    let x_goog_hdr = extract_single_auth_header(headers, "x-goog-api-key")?;

    let bearer = match auth_hdr.as_deref() {
        Some(s) => parse_bearer_header(s)?,
        None => None,
    };
    let x_key = match x_api_hdr.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => {
            validate_credential_token(s, "header:x-api-key")?;
            Some(s.to_string())
        }
        _ => None,
    };
    let x_goog = match x_goog_hdr.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => {
            validate_credential_token(s, "header:x-goog-api-key")?;
            Some(s.to_string())
        }
        _ => None,
    };

    let mut keys = smallvec::SmallVec::new();
    for cand in [x_key, x_goog, bearer].into_iter().flatten() {
        if !keys.iter().any(|k| k == &cand) {
            keys.push(cand);
        }
    }

    let q_trimmed = query.trim_start_matches('?');
    let mut query_key_seen = false;
    for pair in q_trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (pair, None),
        };
        // Only strict-decode the key name if it could be `key` (literal or percent-encoded)
        let is_key_param = if k_raw == "key" {
            true
        } else if k_raw.contains('%') {
            percent_decode_strict(k_raw, "query:key")? == "key"
        } else {
            false
        };
        if is_key_param {
            if query_key_seen {
                return Err(MaskdError::BadRequest {
                    code: "maskd_conflicting_auth",
                    message: "duplicate key query parameters".into(),
                    field_location: Some("query:key".into()),
                });
            }
            query_key_seen = true;
            let decoded = percent_decode_strict(v_raw.unwrap_or(""), "query:key")?;
            let v = decoded.trim();
            validate_credential_token(v, "query:key")?;
            if !keys.iter().any(|k| k == v) {
                keys.push(v.to_string());
            }
        }
    }
    Ok(keys)
}

/// Canonicalize validated auth headers and `?key=` query parameter before forwarding upstream
/// so upstream receives the exact credential representation inspected by `maskd`.
pub fn canonicalize_auth_for_upstream(
    headers: &mut reqwest::header::HeaderMap,
    query: &str,
) -> Result<String> {
    if let Some(auth_val) = headers.get(reqwest::header::AUTHORIZATION)
        && let Ok(s) = auth_val.to_str()
        && let Some(token) = parse_bearer_header(s)?
        && let Ok(hv) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
    {
        headers.insert(reqwest::header::AUTHORIZATION, hv);
    }
    for name in ["x-api-key", "x-goog-api-key"] {
        if let Some(val) = headers.get(name)
            && let Ok(s) = val.to_str()
        {
            let trimmed = s.trim();
            if !trimmed.is_empty()
                && let Ok(hv) = reqwest::header::HeaderValue::from_str(trimmed)
            {
                headers.insert(name, hv);
            }
        }
    }

    if query.is_empty() {
        return Ok(String::new());
    }
    let q_trimmed = query.trim_start_matches('?');
    let mut rebuilt = Vec::new();
    for pair in q_trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (pair, None),
        };
        let is_key_param = if k_raw == "key" {
            true
        } else if k_raw.contains('%') {
            percent_decode_strict(k_raw, "query:key")? == "key"
        } else {
            false
        };
        if is_key_param {
            let decoded = percent_decode_strict(v_raw.unwrap_or(""), "query:key")?;
            rebuilt.push(format!("key={}", percent_encode_query_value(decoded.trim())));
        } else {
            rebuilt.push(pair.to_string());
        }
    }
    if rebuilt.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("?{}", rebuilt.join("&")))
    }
}

/// Convenience helper returning the primary API key if present.
pub fn extract_raw_api_key(headers: &HeaderMap) -> Result<Option<String>> {
    Ok(extract_api_keys(headers, "")?.into_iter().next())
}

/// Decide whether incoming request enters fast zero-copy bypass or protected pipeline.
pub fn decide_auth(
    cfg: &MaskdConfig,
    headers: &HeaderMap,
    query: &str,
    store: &MaskdStore,
    vault: &VaultService,
    route_policy: &str,
) -> Result<AuthDecision> {
    let keys = extract_api_keys(headers, query)?;

    match cfg.privacy.selection {
        KeySelectionMode::All => {
            let subject_id = if keys.is_empty() {
                "local-default".to_string()
            } else {
                let joined = keys.join("\0");
                format!("key_{}", &hex::encode(sha256_bytes(joined.as_bytes()))[..16])
            };
            Ok(AuthDecision::Protected {
                subject_id,
                policy_name: route_policy.to_string(),
                selector: None,
            })
        }
        KeySelectionMode::KeyAllowlist => {
            for key in &keys {
                let fps = vault.selector_fingerprints(key)?;
                if let Some(sel) = store.lookup_selector_cached(&fps) {
                    return Ok(AuthDecision::Protected {
                        subject_id: sel.subject_id.clone(),
                        policy_name: sel.policy_name.clone(),
                        selector: Some(sel),
                    });
                }
            }
            Ok(AuthDecision::Bypass {
                api_key_header: keys.into_iter().next(),
            })
        }
    }
}

#[derive(Clone)]
pub struct ResolvedSession {
    pub handle: SessionHandle,
    pub inherited_entry_ids: Vec<Uuid>,
    pub returned_session_header: Option<String>,
    pub foreign_continuation: bool,
}

/// Multi-tier session resolution:
/// 1. Signed `X-Maskd-*` headers (±300s HMAC anti-replay)
/// 2. Explicit `X-Maskd-Session` / `X-Privacy-Session` (<=128 ASCII chars, no control chars)
/// 3. Protocol lineage (`previous_response_id`, Anthropic `metadata.user_id`, OpenAI `prompt_cache_key`)
/// 4. Configured fallback (`local_sticky` / `key_sticky` / `create_isolated`)
pub async fn resolve_session(
    cfg: &MaskdConfig,
    headers: &HeaderMap,
    subject_id: &str,
    upstream_id: &str,
    extracted: Option<&ExtractedRequest>,
    protocol: ProtocolKind,
    vault: &VaultService,
) -> Result<ResolvedSession> {
    let mut effective_subject = subject_id.to_string();
    let mut explicit_selector: Option<String> = None;

    // 1. Check signed tenant/session headers if secret env is configured
    if let Some(secret_env) = &cfg.privacy.signed_header_secret_env
        && let (Some(t), Some(p), Some(s), Some(ts), Some(sig)) = (
            hdr_str(headers, "x-maskd-tenant"),
            hdr_str(headers, "x-maskd-policy"),
            hdr_str(headers, "x-maskd-session"),
            hdr_str(headers, "x-maskd-timestamp"),
            hdr_str(headers, "x-maskd-signature"),
        )
            && let Ok(secret) = std::env::var(secret_env) {
                verify_signed_headers(&secret, t, p, s, ts, sig)?;
                effective_subject = t.to_string();
                explicit_selector = Some(validate_session_token(s)?);
            }

    // 2. Explicit session header (`X-Maskd-Session` or `X-Privacy-Session`)
    if explicit_selector.is_none()
        && let Some(raw_s) = hdr_str(headers, &cfg.privacy.session_header)
            .or_else(|| hdr_str(headers, "x-privacy-session"))
            .or_else(|| hdr_str(headers, "x-maskd-session"))
        {
            explicit_selector = Some(validate_session_token(raw_s)?);
        }

    // 3. Protocol native clues & `previous_response_id` / Gemini `continuationToken` lineage lookup
    let mut inherited_entry_ids = Vec::new();
    let mut foreign_continuation = false;
    let mut inherited_handle: Option<SessionHandle> = None;
    if let Some(ext) = extracted {
        if let Some(prev_rid) = &ext.previous_response_id
            && let Some((lineage_sid, entries)) = vault
                .lookup_response_lineage(prev_rid, &effective_subject, upstream_id)
                .await?
            {
                inherited_entry_ids = entries;
                if explicit_selector.is_none() && inherited_handle.is_none() {
                    inherited_handle = vault
                        .open_session_by_id(lineage_sid, &effective_subject, upstream_id)
                        .await?;
                }
            }
        if let Some(ctok) = &ext.continuation_token {
            if let Some((lineage_sid, entries)) = vault
                .lookup_continuation_token(ctok, &effective_subject, upstream_id)
                .await?
            {
                for eid in entries {
                    if !inherited_entry_ids.contains(&eid) {
                        inherited_entry_ids.push(eid);
                    }
                }
                if explicit_selector.is_none() && inherited_handle.is_none() {
                    inherited_handle = vault
                        .open_session_by_id(lineage_sid, &effective_subject, upstream_id)
                        .await?;
                }
            } else {
                foreign_continuation = true;
            }
        }
        if explicit_selector.is_none() && inherited_handle.is_none() {
            if let Some(pc_key) = &ext.prompt_cache_key {
                explicit_selector = Some(format!("prompt_cache:{pc_key}"));
            } else if let Some(meta_uid) = &ext.metadata_user_id {
                explicit_selector = Some(format!("meta_user:{meta_uid}"));
            }
        }
    }

    // 4. Coding-agent native session headers (`session_id`, `session-id`, `thread-id`)
    if explicit_selector.is_none() && inherited_handle.is_none()
        && let Some(agent_sess) = hdr_str(headers, "session_id")
            .or_else(|| hdr_str(headers, "session-id"))
            .or_else(|| hdr_str(headers, "thread-id"))
        {
            explicit_selector = Some(format!("agent_sess:{}", validate_session_token(agent_sess)?));
        }

    // 5. Inherited handle or mode fallback
    if explicit_selector.is_none()
        && let Some(handle) = inherited_handle {
            return Ok(ResolvedSession {
                handle,
                inherited_entry_ids,
                returned_session_header: None,
                foreign_continuation,
            });
        }
    let (selector_str, returned_header) = match explicit_selector {
        Some(sel) => (sel.clone(), Some(sel)),
        None => match cfg.privacy.missing_session {
            MissingSessionPolicy::LocalSticky => (
                format!("local-sticky:{}:{}", effective_subject, protocol.as_str()),
                None,
            ),
            MissingSessionPolicy::KeySticky => (
                format!("key-sticky:{}", effective_subject),
                None,
            ),
            MissingSessionPolicy::CreateIsolated => {
                let id = format!("ephem-{}", Uuid::new_v4().simple());
                (id.clone(), Some(id))
            }
        },
    };

    let handle = vault
        .open_session(
            &effective_subject,
            upstream_id,
            &selector_str,
            cfg.session.idle_ttl_secs,
            cfg.session.absolute_ttl_secs,
        )
        .await?;

    Ok(ResolvedSession {
        handle,
        inherited_entry_ids,
        returned_session_header: returned_header,
        foreign_continuation,
    })
}

pub fn try_verify_signed_headers(cfg: &MaskdConfig, headers: &HeaderMap) -> Result<Option<(String, String, String)>> {
    if let Some(secret_env) = &cfg.privacy.signed_header_secret_env
        && let (Some(t), Some(p), Some(s), Some(ts), Some(sig)) = (
            hdr_str(headers, "x-maskd-tenant"),
            hdr_str(headers, "x-maskd-policy"),
            hdr_str(headers, "x-maskd-session"),
            hdr_str(headers, "x-maskd-timestamp"),
            hdr_str(headers, "x-maskd-signature"),
        )
            && let Ok(secret) = std::env::var(secret_env) {
                verify_signed_headers(&secret, t, p, s, ts, sig)?;
                return Ok(Some((
                    t.to_string(),
                    p.to_string(),
                    validate_session_token(s)?,
                )));
            }
    Ok(None)
}

pub fn validate_external_session_token(s: &str) -> Result<String> {
    validate_session_token(s)
}

fn hdr_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name.to_ascii_lowercase().as_str())
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn validate_session_token(s: &str) -> Result<String> {
    if s.is_empty() || s.len() > 128 || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(MaskdError::BadRequest {
            code: "maskd_invalid_session_header",
            message: "session identifier must be 1..=128 printable bytes".into(),
            field_location: Some("header:session".into()),
        });
    }
    Ok(s.to_string())
}

fn verify_signed_headers(
    secret: &str,
    tenant: &str,
    policy: &str,
    session: &str,
    ts_str: &str,
    sig_hex: &str,
) -> Result<()> {
    let ts: i64 = ts_str.parse().map_err(|_| MaskdError::Unauthorized("invalid signature timestamp".into()))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if (now - ts).abs() > 300 {
        return Err(MaskdError::Unauthorized("signed header timestamp outside ±300s window".into()));
    }
    let key = sha256_bytes(secret.as_bytes());
    let msg = format!("{tenant}|{policy}|{session}|{ts_str}");
    let expected = hmac_sha256(&key, msg.as_bytes());
    let provided = hex::decode(sig_hex).map_err(|_| MaskdError::Unauthorized("malformed signature hex".into()))?;
    if !constant_time_eq(&expected, &provided) {
        return Err(MaskdError::Unauthorized("invalid signed tenant header signature".into()));
    }
    Ok(())
}

/// Remove internal `X-Maskd-*`, `X-Privacy-Session`, hop-by-hop, and stale length/encoding
/// headers before forwarding masked upstream requests.
pub fn strip_internal_headers(
    headers: &mut reqwest::header::HeaderMap,
    force_identity_encoding: bool,
) {
    let mut conn_listed: Vec<String> = Vec::new();
    for val in headers.get_all(reqwest::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    conn_listed.push(t);
                }
            }
        }
    }

    let to_remove: Vec<reqwest::header::HeaderName> = headers
        .keys()
        .filter(|k| {
            let s = k.as_str();
            s.starts_with("x-maskd-")
                || s == "x-privacy-session"
                || s == "host"
                || s == "content-length"
                || s == "content-encoding"
                || s == "accept-encoding"
                || s == "x-codex-turn-metadata"
                || is_hop_by_hop_header(s)
                || conn_listed.iter().any(|c| c == s)
        })
        .cloned()
        .collect();
    for k in to_remove {
        headers.remove(k);
    }
    if force_identity_encoding {
        headers.insert(
            reqwest::header::ACCEPT_ENCODING,
            reqwest::header::HeaderValue::from_static("identity"),
        );
    }
}

/// Sanitize headers on zero-copy bypass forwarding (preserves `content-length` and `content-encoding`).
pub fn strip_bypass_headers(headers: &mut reqwest::header::HeaderMap) {
    let mut conn_listed: Vec<String> = Vec::new();
    for val in headers.get_all(reqwest::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    conn_listed.push(t);
                }
            }
        }
    }

    let to_remove: Vec<reqwest::header::HeaderName> = headers
        .keys()
        .filter(|k| {
            let s = k.as_str();
            s == "host"
                || is_hop_by_hop_header(s)
                || conn_listed.iter().any(|c| c == s)
        })
        .cloned()
        .collect();
    for k in to_remove {
        headers.remove(k);
    }
}

fn is_hop_by_hop_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
