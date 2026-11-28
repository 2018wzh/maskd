//! High-performance Axum/Hyper reverse proxy implementing:
//! - Key-allowlist zero-copy `bypass` streaming
//! - Bounded `MemoryBudgetSemaphore` & `max_active_response_streams` RAII guards
//! - Mandatory Pre-Dispatch `PreparedDispatchToken` verification
//! - OpenAI Chat, OpenAI Responses (HTTP/SSE + WebSocket), Anthropic Messages, and `/v1/{detect,mask,unmask}`

mod client_ip;
pub mod metrics;
pub mod session_resolver;
mod upstream;
pub use upstream::ProxyConfig;

use arc_swap::ArcSwap;
use axum::{
    body::Body,
    extract::{
        ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade},
        FromRequestParts, Request, State,
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::{Bytes, BytesMut};
use chrono::Datelike;
use dashmap::DashMap;
use flate2::write::{GzDecoder, ZlibDecoder};
use futures_util::{SinkExt, StreamExt};
use maskd_core::{
    CoverageReport, CoverageStatus, DispatchTokenVerifier, KeySelectionMode, MaskdConfig,
    MaskdError, ProtocolKind, RequestOutcome, Result, RuntimeMode, ScanUnit,
};
use maskd_detect_opf::DetectionPipeline;
use maskd_protocol::{
    anthropic::{AnthropicChatAdapter, AnthropicSseRestorer},
    apply_rewrite_plan, flatten_chunks,
    gemini::{GeminiAdapter, GeminiJsonArrayRestorer, GeminiSseRestorer},
    openai_chat::{OpenAiChatAdapter, OpenAiChatSseRestorer},
    openai_responses::{OpenAiResponsesAdapter, OpenAiResponsesSseRestorer},
    openai_responses_ws::{ResponsesWsMux, WsClientEvent},
    splicer::JsonScanLimits,
    RewritePlan,
};
use maskd_store::{MaskdStore, RequestStatRecord};
use maskd_vault::{
    apply_edits_to_str, AuthorizedRestoreMap, RestoreChannelMode, VaultService,
};
use metrics::{ProxyMetrics, RequestMetricLabels};
use serde::{Deserialize, Serialize};
use session_resolver::{
    canonicalize_auth_for_upstream, decide_auth, extract_api_keys, resolve_session,
    strip_bypass_headers, strip_internal_headers, try_verify_signed_headers,
    validate_external_session_token, AuthDecision,
};
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

#[derive(Clone)]
pub struct ProxyState {
    pub config: Arc<ArcSwap<ProxyConfig>>,
    pub config_revision: Arc<AtomicI64>,
    pub store: MaskdStore,
    pub vault: Arc<VaultService>,
    pub pipeline: Arc<DetectionPipeline>,
    pub dispatch_verifier: DispatchTokenVerifier,
    pub req_budget: maskd_core::MemoryBudgetSemaphore,
    pub resp_budget: maskd_core::MemoryBudgetSemaphore,
    pub active_streams: Arc<Semaphore>,
    pub in_flight_requests: Arc<AtomicU64>,
    pub opf_healthy_override: Arc<std::sync::atomic::AtomicBool>,
    pub metrics: ProxyMetrics,
    pub daily_usage: Arc<DashMap<(String, i32), Arc<AtomicU64>>>,
    pub started_at: chrono::DateTime<chrono::Utc>,
}

impl ProxyState {
    pub fn new(
        cfg: MaskdConfig,
        store: MaskdStore,
        vault: Arc<VaultService>,
        pipeline: Arc<DetectionPipeline>,
        dispatch_verifier: DispatchTokenVerifier,
    ) -> Result<Self> {
        let req_budget =
            maskd_core::MemoryBudgetSemaphore::new(cfg.limits.request_memory_budget_bytes);
        let resp_budget =
            maskd_core::MemoryBudgetSemaphore::new(cfg.limits.response_memory_budget_bytes);
        let active_streams = Arc::new(Semaphore::new(cfg.limits.max_active_response_streams.max(1)));

        Ok(Self {
            config: Arc::new(ArcSwap::from_pointee(ProxyConfig::new(cfg, None)?)),
            config_revision: Arc::new(AtomicI64::new(1)),
            store,
            vault,
            pipeline,
            dispatch_verifier,
            req_budget,
            resp_budget,
            active_streams,
            in_flight_requests: Arc::new(AtomicU64::new(0)),
            opf_healthy_override: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            metrics: ProxyMetrics::new(),
            daily_usage: Arc::new(DashMap::new()),
            started_at: chrono::Utc::now(),
        })
    }

    pub fn prepare_config(&self, cfg: MaskdConfig) -> Result<Arc<ProxyConfig>> {
        Ok(Arc::new(ProxyConfig::new(cfg, Some(&self.config.load()))?))
    }
}

pub fn build_proxy_router(state: ProxyState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/detect", post(handle_utility_detect))
        .route("/v1/mask", post(handle_utility_mask))
        .route("/v1/unmask", post(handle_utility_unmask))
        .fallback(handle_proxy_request)
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"})))
}

async fn readyz(State(st): State<ProxyState>) -> impl IntoResponse {
    if let Err(e) = st.store.ping().await {
        return error_response(e, "readyz", None);
    }
    let cfg = st.config.load();
    let opf_required = cfg.policies.values().any(|p| p.enable_opf);
    if opf_required
        && (!st.pipeline.has_opf()
            || !st.pipeline.is_healthy().await
            || !st.opf_healthy_override.load(Ordering::Relaxed))
    {
        return error_response(
            MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "OPF inference worker not ready".into(),
            },
            "readyz",
            None,
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ready",
            "config_revision": st.config_revision.load(Ordering::Relaxed)
        })),
    )
        .into_response()
}

async fn handle_proxy_request(
    State(st): State<ProxyState>,
    req: Request,
) -> Response {
    let start_instant = Instant::now();
    let request_id = Uuid::new_v4();
    let cfg = st.config.load_full();
    let method = req.method().clone();
    let uri_path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let is_ws_upgrade = req
        .headers()
        .get(axum::http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    // 0. Local telemetry no-op sink for coding agents (e.g. Claude Code /api/event_logging/batch)
    if method == Method::POST
        && (uri_path == "/api/event_logging/batch"
            || uri_path.ends_with("/api/event_logging/batch"))
    {
        return (
            StatusCode::OK,
            [("x-maskd-coverage", "local_noop")],
            Json(serde_json::json!({"status": "ok"})),
        )
            .into_response();
    }

    // 1. Resolve route & upstream target (New API style: multi-endpoint coexistence on shared prefix)
    let (upstream_base, downstream_path, route_protocol, route_policy_name) =
        match resolve_route(&cfg, &method, &uri_path, is_ws_upgrade) {
            Some(resolved) => resolved,
            None => {
                let canon = canonicalize_downstream_path(&uri_path);
                if is_passthrough_path(&method, &cfg.passthrough_paths, &uri_path, &canon) {
                    (
                        cfg.upstream.base_url.clone(),
                        canon,
                        None,
                        "default".to_string(),
                    )
                } else {
                    return error_response(
                        MaskdError::ForbiddenRoute(format!("unsupported route: {uri_path}")),
                        "route",
                        Some(request_id.to_string()),
                    );
                }
            }
        };

    // 2. Auth & allowlist bypass decision BEFORE reading body!
    let decision = match decide_auth(&cfg, req.headers(), &query, &st.store, &st.vault, &route_policy_name) {
        Ok(d) => d,
        Err(e) => return error_response(e, "auth", Some(request_id.to_string())),
    };

    let matched_passthrough =
        is_passthrough_path(&method, &cfg.passthrough_paths, &uri_path, &downstream_path);
    if matched_passthrough && has_non_empty_request_body(req.headers(), req.body()) {
        return error_response(
            MaskdError::BadRequest {
                code: "maskd_passthrough_body_forbidden",
                message: "passthrough metadata routes must not carry a request body".into(),
                field_location: None,
            },
            "passthrough",
            Some(request_id.to_string()),
        );
    }

    if matches!(decision, AuthDecision::Bypass { .. }) || matched_passthrough {
        return execute_zero_copy_bypass(
            &st,
            &cfg,
            req,
            &upstream_base,
            &downstream_path,
            &query,
            matched_passthrough,
            request_id,
            start_instant,
        )
        .await;
    }

    let (subject_id, policy_name, daily_quota) = match decision {
        AuthDecision::Protected {
            subject_id,
            policy_name,
            selector,
        } => (
            subject_id,
            policy_name,
            selector.and_then(|s| s.daily_token_quota),
        ),
        AuthDecision::Bypass { .. } => unreachable!(),
    };

    // Fast pre-body quota check (fails closed on store errors; atomic reservation follows extraction).
    if let Some(quota) = daily_quota
        && let Err(e) = check_daily_quota_fast(&st, &subject_id, quota).await
    {
        return error_response(e, "quota", Some(request_id.to_string()));
    }

    // 3. Determine protocol (Responses WebSocket vs HTTP APIs)
    if is_ws_upgrade {
        if downstream_path == "/v1/responses" || route_protocol == Some(ProtocolKind::OpenAiResponsesWs) {
            let (mut parts, _body) = req.into_parts();
            let ws_upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &st).await {
                Ok(u) => u,
                Err(rej) => return rej.into_response(),
            };
            let ip = client_ip::resolve(&parts, &cfg.upstream);
            client_ip::set_headers(&mut parts.headers, ip);
            return handle_responses_ws(
                st,
                cfg,
                ws_upgrade,
                parts.headers,
                upstream_base,
                downstream_path,
                query,
                subject_id,
                policy_name,
                daily_quota,
                request_id,
            )
            .await;
        }
        return error_response(
            MaskdError::ForbiddenRoute("WebSocket upgrade only supported on /v1/responses".into()),
            "route",
            Some(request_id.to_string()),
        );
    }

    let protocol = match classify_http_protocol(&method, &downstream_path, route_protocol) {
        Some(p) => p,
        None => {
            return error_response(
                MaskdError::ForbiddenRoute(format!("unsupported endpoint {method} {downstream_path}")),
                "route",
                Some(request_id.to_string()),
            );
        }
    };

    // 4. Acquire active stream slot
    let stream_permit = match st.active_streams.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                MaskdError::Overloaded {
                    code: "maskd_active_streams_exhausted",
                    message: "active response stream budget reached".into(),
                    retry_after_secs: 1,
                },
                "admission",
                Some(request_id.to_string()),
            );
        }
    };

    // 5. Read request body under bounded MemoryBudgetSemaphore (+ streaming decompression if gzip/deflate)
    let (parts, body) = req.into_parts();
    let max_body = cfg.limits.max_body_bytes;
    let queue_deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);

    let (raw_body, mut req_permit) =
        match read_bounded_body(&parts.headers, body, max_body, &st.req_budget, queue_deadline).await
        {
            Ok(b) => b,
            Err(e) => return error_response(e, "receive", Some(request_id.to_string())),
        };

    let json_limits = JsonScanLimits {
        max_depth: cfg.limits.max_json_depth,
        max_nodes: cfg.limits.max_json_nodes,
    };

    // 6. Protocol extraction
    let extracted = match protocol {
        ProtocolKind::OpenAiChat => OpenAiChatAdapter::extract(&raw_body, &json_limits),
        ProtocolKind::OpenAiResponses => OpenAiResponsesAdapter::extract(&raw_body, &json_limits),
        ProtocolKind::AnthropicMessages => AnthropicChatAdapter::extract(&raw_body, &json_limits),
        ProtocolKind::GeminiNative => GeminiAdapter::extract(
            &raw_body,
            &json_limits,
            downstream_path.contains(":streamGenerateContent"),
        ),
        _ => Err(MaskdError::ForbiddenRoute("unsupported protocol".into())),
    };
    let extracted = match extracted {
        Ok(ex) => ex,
        Err(e) => return error_response(e, "extract", Some(request_id.to_string())),
    };

    // 6.5 Atomic durable daily quota reservation BEFORE running detection or upstream dispatch
    let quota_reservation = if let Some(quota) = daily_quota {
        let est = (extracted.coverage.scanned_text_bytes / 4).max(1);
        match reserve_daily_quota(&st, &subject_id, quota, est).await {
            Ok(res) => Some(res),
            Err(e) => return error_response(e, "quota", Some(request_id.to_string())),
        }
    } else {
        None
    };

    // 7. Resolve session & lineage
    let mut resolved_sess = match resolve_session(
        &cfg,
        &parts.headers,
        &subject_id,
        &cfg.upstream.id,
        Some(&extracted),
        protocol,
        &st.vault,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return error_response(e, "session", Some(request_id.to_string())),
    };

    let policy = cfg
        .policies
        .get(&policy_name)
        .or_else(|| cfg.policies.get("default"))
        .cloned()
        .unwrap_or_default();

    // 8. Run modular detection pipeline (6 crates) with per-window scaled timeout, decoded/span caps & budget accounting
    let detect_t0 = Instant::now();
    let detect_queue_deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
    let detect_timeout = effective_detect_timeout(policy.timeout_ms, extracted.coverage.scanned_text_bytes);
    let iso_domain = format!("{}:{}", resolved_sess.handle.subject_id, resolved_sess.handle.session_id);
    let detect_fut = st.pipeline.detect_all_with_budget(
        &iso_domain,
        &extracted.units,
        &policy,
        detect_queue_deadline,
        Some(&mut req_permit),
    );
    let detect_out = match tokio::time::timeout(detect_timeout, detect_fut).await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return error_response(e, "detect", Some(request_id.to_string())),
        Err(_) => {
            return error_response(
                MaskdError::ServiceUnavailable {
                    code: "maskd_detect_timeout",
                    message: format!(
                        "detection exceeded per-window progress timeout ({}ms/window)",
                        policy.timeout_ms
                    ),
                },
                "detect",
                Some(request_id.to_string()),
            );
        }
    };
    let detect_us = detect_t0.elapsed().as_micros() as u64;

    if let Some((day, reserved)) = quota_reservation {
        let actual = if detect_out.opf_tokens > 0 {
            detect_out.opf_tokens
        } else {
            (extracted.coverage.scanned_text_bytes / 4).max(1)
        };
        if let Err(e) = reconcile_daily_quota(&st, &subject_id, day, reserved, actual).await {
            return error_response(e, "quota", Some(request_id.to_string()));
        }
    }

    // 8.5 Foreign Gemini continuationToken must fail-closed if sensitive content was detected
    let mut final_coverage = extracted.coverage.clone();
    if resolved_sess.foreign_continuation {
        if detect_out.spans_per_unit.iter().any(|s| !s.is_empty()) {
            return error_response(
                MaskdError::BadRequest {
                    code: "continuation_rewrite_conflict",
                    message: "foreign continuationToken cannot be safely rewritten when sensitive content is detected".into(),
                    field_location: Some("/continuationToken".into()),
                },
                "continuation",
                Some(request_id.to_string()),
            );
        }
        final_coverage.status = Some(CoverageStatus::Partial);
        if !final_coverage
            .coverage_reasons
            .iter()
            .any(|r| r == "foreign_continuation_token")
        {
            final_coverage
                .coverage_reasons
                .push("foreign_continuation_token".into());
        }
    }

    // 9. Resolve Anthropic signed `thinking` & Gemini `thoughtSignature` replays if present.
    // Fail closed on any unrecognized or fingerprint-mismatched signed block so uninspected
    // plaintext cannot be smuggled inside forged `thinking` / `thoughtSignature` fields.
    let mut resolved_thinking = Vec::new();
    if let RewritePlan::MixedTargets {
        signed_thinking_replays,
        ..
    } = &extracted.plan
    {
        for st_target in signed_thinking_replays {
            let resolve_res = match protocol {
                ProtocolKind::GeminiNative => {
                    st.vault
                        .resolve_gemini_signed_part(
                            &st_target.signature,
                            &st_target.client_fingerprint,
                            &resolved_sess.handle,
                        )
                        .await
                }
                _ => {
                    st.vault
                        .resolve_signed_thinking_block(
                            &st_target.signature,
                            &st_target.client_fingerprint,
                            &resolved_sess.handle,
                        )
                        .await
                }
            };
            match resolve_res {
                Ok(Some((upstream_json, block_entry_ids))) => {
                    resolved_thinking.push((st_target.block_start, st_target.block_end, upstream_json));
                    for eid in block_entry_ids {
                        if !resolved_sess.inherited_entry_ids.contains(&eid) {
                            resolved_sess.inherited_entry_ids.push(eid);
                        }
                    }
                }
                Ok(None) => {
                    let kind = if protocol == ProtocolKind::GeminiNative {
                        "Gemini thoughtSignature part"
                    } else {
                        "Anthropic signed thinking block"
                    };
                    return error_response(
                        MaskdError::RewriteConflict(format!(
                            "unrecognized or modified {kind} failed vault replay verification"
                        )),
                        "thinking_replay",
                        Some(request_id.to_string()),
                    );
                }
                Err(e) => return error_response(e, "thinking_replay", Some(request_id.to_string())),
            }
        }
    }

    // 10. Pre-Dispatch ACID Commit Barrier -> obtain unforgeable PreparedDispatchToken
    let store_t0 = Instant::now();
    let cfg_rev = st.config_revision.load(Ordering::Relaxed);
    let bundle = match st
        .vault
        .mask_and_commit_with_actions(
            request_id,
            &resolved_sess.handle,
            protocol,
            cfg_rev,
            &extracted.units,
            detect_out.spans_per_unit,
            resolved_sess.inherited_entry_ids,
            final_coverage,
            &policy.entity_actions,
        )
        .await
    {
        Ok(b) => b,
        Err(e) => return error_response(e, "vault_commit", Some(request_id.to_string())),
    };
    let store_us = store_t0.elapsed().as_micros() as u64;

    // 11. Zero-copy byte-span JSON splice
    let spliced_chunks = match apply_rewrite_plan(&raw_body, &extracted.plan, &bundle.edits, &resolved_thinking) {
        Ok(c) => c,
        Err(e) => return error_response(e, "rewrite", Some(request_id.to_string())),
    };
    let masked_body = flatten_chunks(&spliced_chunks);
    drop(req_permit);

    // 12. Verify PreparedDispatchToken before upstream transmission
    if !st.dispatch_verifier.verify(&bundle.dispatch_token) {
        return error_response(
            MaskdError::Internal("dispatch barrier token verification failed".into()),
            "barrier",
            Some(request_id.to_string()),
        );
    }

    let mut up_headers = convert_headers(&parts.headers);
    let canonical_query = match canonicalize_auth_for_upstream(&mut up_headers, &query) {
        Ok(q) => q,
        Err(e) => return error_response(e, "auth", Some(request_id.to_string())),
    };
    let upstream_url = join_upstream_url(&upstream_base, &downstream_path, &canonical_query);
    strip_internal_headers(&mut up_headers, extracted.is_stream);
    client_ip::set_headers(&mut up_headers, client_ip::resolve(&parts, &cfg.upstream));

    let up_resp = match cfg
        .http_client
        .request(parts.method.clone(), &upstream_url)
        .headers(up_headers)
        .body(masked_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = st
                .store
                .update_request_outcome(
                    request_id,
                    RequestOutcome::FailedAfterDispatch,
                    bundle.coverage.status.unwrap_or(CoverageStatus::Unknown).as_str(),
                )
                .await;
            return error_response(
                MaskdError::UpstreamError(format!("upstream connect/send failed: {e}")),
                "upstream",
                Some(request_id.to_string()),
            );
        }
    };

    let up_status = StatusCode::from_u16(up_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let up_resp_headers = up_resp.headers().clone();
    let resp_ct_lower = up_resp_headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_sse = resp_ct_lower.contains("text/event-stream")
        || (extracted.is_stream
            && (protocol != ProtocolKind::GeminiNative || query.contains("alt=sse")));
    let is_gemini_array_stream =
        protocol == ProtocolKind::GeminiNative && extracted.is_stream && !is_sse;

    let cov_str = bundle
        .coverage
        .status
        .unwrap_or(CoverageStatus::Checked)
        .as_str()
        .to_string();

    let resp_deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);

    if (is_sse || is_gemini_array_stream) && up_status.is_success() {
        let stream_resp_permit = match st
            .resp_budget
            .acquire_until(8192u64.min(cfg.limits.response_memory_budget_bytes.max(1)), resp_deadline)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                let _ = st
                    .store
                    .update_request_outcome(request_id, RequestOutcome::FailedAfterDispatch, &cov_str)
                    .await;
                return error_response(e, "resp_budget", Some(request_id.to_string()));
            }
        };
        return stream_and_restore_sse(
            st,
            up_resp,
            up_status,
            up_resp_headers,
            protocol,
            is_gemini_array_stream,
            bundle,
            extracted.previous_response_id,
            cfg.privacy.tool_args_restore_mode,
            cfg.session.idle_ttl_secs,
            cfg.limits.max_sse_event_bytes,
            cfg.limits.max_stream_channels,
            cfg.limits.max_json_depth,
            resolved_sess.returned_session_header,
            stream_permit,
            stream_resp_permit,
            start_instant,
            detect_us,
            store_us,
            detect_out.opf_tokens,
            detect_out.forward_tokens,
            detect_out.cache_hits,
        )
        .await;
    }

    // Non-streaming JSON response (or upstream error body — still bounded & restored!)
    let (up_bytes, mut resp_permit) = match read_bounded_upstream_response(
        up_resp,
        cfg.limits.max_restored_response_bytes as u64,
        &st.resp_budget,
        resp_deadline,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            let _ = st
                .store
                .update_request_outcome(request_id, RequestOutcome::FailedAfterDispatch, &cov_str)
                .await;
            return error_response(e, "upstream_read", Some(request_id.to_string()));
        }
    };

    if up_status.is_success()
        && let Err(e) = maskd_protocol::splicer::scan_json_document(&up_bytes, &json_limits)
    {
        let _ = st
            .store
            .update_request_outcome(request_id, RequestOutcome::FailedAfterDispatch, &cov_str)
            .await;
        return error_response(e, "upstream_json_validate", Some(request_id.to_string()));
    }

    let restored_bytes = if !up_status.is_success() {
        let txt = String::from_utf8_lossy(&up_bytes);
        let restored = bundle
            .restore_map
            .restore_whole_str(&txt, RestoreChannelMode::PlainText)
            .unwrap_or_else(|_| txt.into_owned());
        Bytes::from(restored)
    } else {
        match protocol {
            ProtocolKind::OpenAiChat => {
                match OpenAiChatAdapter::restore_non_stream(&up_bytes, &bundle.restore_map) {
                    Ok(b) => b,
                    Err(e) => return error_response(e, "restore", Some(request_id.to_string())),
                }
            }
            ProtocolKind::OpenAiResponses => {
                match OpenAiResponsesAdapter::restore_non_stream(&up_bytes, &bundle.restore_map) {
                    Ok((b, maybe_rid)) => {
                        if let Some(rid) = maybe_rid
                            && let Err(e) = st
                                .vault
                                .commit_response_lineage(
                                    &rid,
                                    extracted.previous_response_id.as_deref(),
                                    &bundle.session,
                                    bundle.authorized_entry_ids.clone(),
                                    cfg.session.idle_ttl_secs,
                                )
                                .await
                            {
                                return error_response(e, "lineage_commit", Some(request_id.to_string()));
                            }
                        b
                    }
                    Err(e) => return error_response(e, "restore", Some(request_id.to_string())),
                }
            }
            ProtocolKind::AnthropicMessages => {
                match AnthropicChatAdapter::restore_non_stream(&up_bytes, &bundle.restore_map) {
                    Ok((b, replays)) => {
                        for rep in replays {
                            if let Err(e) = st
                                .vault
                                .commit_signed_thinking_block(
                                    &rep.signature,
                                    &rep.upstream_masked_json,
                                    &rep.client_restored_json,
                                    rep.client_fingerprint,
                                    &bundle.session,
                                    bundle.authorized_entry_ids.clone(),
                                    cfg.session.idle_ttl_secs,
                                )
                                .await
                            {
                                return error_response(e, "thinking_commit", Some(request_id.to_string()));
                            }
                        }
                        b
                    }
                    Err(e) => return error_response(e, "restore", Some(request_id.to_string())),
                }
            }
            ProtocolKind::GeminiNative => {
                match GeminiAdapter::restore_non_stream(&up_bytes, &bundle.restore_map) {
                    Ok((b, maybe_cont, replays)) => {
                        if let Some(ctok) = maybe_cont
                            && let Err(e) = st
                                .vault
                                .commit_continuation_token(
                                    &ctok,
                                    &bundle.session,
                                    bundle.authorized_entry_ids.clone(),
                                    cfg.session.idle_ttl_secs,
                                )
                                .await
                            {
                                return error_response(e, "continuation_commit", Some(request_id.to_string()));
                            }
                        for rep in replays {
                            if let Err(e) = st
                                .vault
                                .commit_gemini_signed_part(
                                    &rep.signature,
                                    &rep.upstream_masked_json,
                                    &rep.client_restored_json,
                                    rep.client_fingerprint,
                                    &bundle.session,
                                    bundle.authorized_entry_ids.clone(),
                                    cfg.session.idle_ttl_secs,
                                )
                                .await
                            {
                                return error_response(e, "thought_sig_commit", Some(request_id.to_string()));
                            }
                        }
                        b
                    }
                    Err(e) => return error_response(e, "restore", Some(request_id.to_string())),
                }
            }
            _ => up_bytes,
        }
    };

    if (restored_bytes.len() as u64) > resp_permit.reserved_bytes()
        && let Err(e) = resp_permit.try_grow(restored_bytes.len() as u64 - resp_permit.reserved_bytes())
    {
        return error_response(e, "resp_budget", Some(request_id.to_string()));
    }
    drop(resp_permit);

    drop(stream_permit);
    record_proxy_metrics(
        &st,
        protocol,
        bundle.coverage.status.unwrap_or(CoverageStatus::Checked),
        RequestOutcome::Completed,
        bundle.coverage.redaction_count,
        detect_out.opf_tokens,
        detect_out.forward_tokens,
        detect_out.cache_hits,
        detect_us,
        store_us,
    );
    let _ = st
        .store
        .update_request_outcome(request_id, RequestOutcome::Completed, &cov_str)
        .await;
    let _ = st
        .store
        .record_request_stat(RequestStatRecord {
            request_id,
            protocol: protocol.as_str().to_string(),
            outcome: RequestOutcome::Completed,
            coverage: bundle.coverage,
            opf_tokens: detect_out.opf_tokens,
            forward_tokens: detect_out.forward_tokens,
            total_latency_us: start_instant.elapsed().as_micros() as u64,
            detect_latency_us: detect_us,
            store_latency_us: store_us,
            created_at: chrono::Utc::now(),
        })
        .await;

    let mut resp = Response::builder().status(up_status);
    for (k, v) in up_resp_headers.iter() {
        let name = k.as_str();
        if name != "content-length" && name != "transfer-encoding" && name != "content-encoding"
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) {
                resp = resp.header(hn, hv);
            }
    }
    resp = resp.header("x-maskd-coverage", cov_str);
    resp = resp.header("x-maskd-request-id", request_id.to_string());
    if let Some(sh) = resolved_sess.returned_session_header
        && let Ok(hv) = HeaderValue::from_str(&sh) {
            resp = resp.header("x-maskd-session", hv);
        }
    resp.body(Body::from(restored_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

enum ProtoRestorer {
    Chat(OpenAiChatSseRestorer),
    Responses(OpenAiResponsesSseRestorer),
    Anthropic(AnthropicSseRestorer),
    GeminiSse(GeminiSseRestorer),
    GeminiArray(GeminiJsonArrayRestorer),
}

impl ProtoRestorer {
    fn buffered_bytes(&self) -> usize {
        match self {
            Self::Chat(r) => r.buffered_bytes(),
            Self::Responses(r) => r.buffered_bytes(),
            Self::Anthropic(r) => r.buffered_bytes(),
            Self::GeminiSse(r) => r.buffered_bytes(),
            Self::GeminiArray(r) => r.buffered_bytes(),
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Chat(r) => r.push_chunk(chunk),
            Self::Responses(r) => r.push_chunk(chunk),
            Self::Anthropic(r) => r.push_chunk(chunk),
            Self::GeminiSse(r) => r.push_chunk(chunk),
            Self::GeminiArray(r) => r.push_chunk(chunk),
        }
    }

    fn finish(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Chat(r) => r.finish(),
            Self::Responses(r) => r.finish(),
            Self::Anthropic(r) => r.finish(),
            Self::GeminiSse(r) => r.finish(),
            Self::GeminiArray(r) => r.finish(),
        }
    }
}

/// Persist any newly produced lineage IDs, continuation tokens, or signed thinking blocks
/// BEFORE the corresponding client-visible bytes are emitted to the downstream stream.
async fn commit_pending_stream_state(
    st: &ProxyState,
    restorer: &mut ProtoRestorer,
    bundle: &maskd_vault::MaskedRequestBundle,
    previous_response_id: Option<&str>,
    session_ttl_secs: u64,
) -> Result<()> {
    match restorer {
        ProtoRestorer::Responses(r) => {
            if let Some(rid) = r.take_uncommitted_response_id() {
                st.vault
                    .commit_response_lineage(
                        &rid,
                        previous_response_id,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
        }
        ProtoRestorer::Anthropic(r) => {
            for rep in r.completed_replays.drain(..) {
                st.vault
                    .commit_signed_thinking_block(
                        &rep.signature,
                        &rep.upstream_masked_json,
                        &rep.client_restored_json,
                        rep.client_fingerprint,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
        }
        ProtoRestorer::GeminiSse(r) => {
            if let Some(ctok) = r.take_uncommitted_continuation_token() {
                st.vault
                    .commit_continuation_token(
                        &ctok,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
            for rep in r.completed_replays.drain(..) {
                st.vault
                    .commit_gemini_signed_part(
                        &rep.signature,
                        &rep.upstream_masked_json,
                        &rep.client_restored_json,
                        rep.client_fingerprint,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
        }
        ProtoRestorer::GeminiArray(r) => {
            if let Some(ctok) = r.take_uncommitted_continuation_token() {
                st.vault
                    .commit_continuation_token(
                        &ctok,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
            for rep in r.completed_replays.drain(..) {
                st.vault
                    .commit_gemini_signed_part(
                        &rep.signature,
                        &rep.upstream_masked_json,
                        &rep.client_restored_json,
                        rep.client_fingerprint,
                        &bundle.session,
                        bundle.authorized_entry_ids.clone(),
                        session_ttl_secs,
                    )
                    .await?;
            }
        }
        ProtoRestorer::Chat(_) => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stream_and_restore_sse(
    st: ProxyState,
    up_resp: reqwest::Response,
    up_status: StatusCode,
    up_resp_headers: reqwest::header::HeaderMap,
    protocol: ProtocolKind,
    is_gemini_array: bool,
    bundle: maskd_vault::MaskedRequestBundle,
    previous_response_id: Option<String>,
    tool_mode: maskd_core::ToolArgsRestoreMode,
    session_ttl_secs: u64,
    max_sse_event_bytes: usize,
    max_stream_channels: usize,
    max_json_depth: usize,
    returned_session_header: Option<String>,
    stream_permit: OwnedSemaphorePermit,
    mut resp_permit: maskd_core::MemoryPermit,
    start_instant: Instant,
    detect_us: u64,
    store_us: u64,
    opf_tokens: u64,
    forward_tokens: u64,
    cache_hits: u64,
) -> Response {
    let request_id = bundle.request_id;
    let cov_str = bundle
        .coverage
        .status
        .unwrap_or(CoverageStatus::Checked)
        .as_str()
        .to_string();
    let cov_str_hdr = cov_str.clone();

    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(32);
    let mut byte_stream = up_resp.bytes_stream();

    tokio::spawn(async move {
        let _permit_guard = stream_permit; // Held until stream terminates/drops!
        let mut restorer = match (protocol, is_gemini_array) {
            (ProtocolKind::OpenAiChat, _) => ProtoRestorer::Chat(
                OpenAiChatSseRestorer::with_limits(
                    bundle.restore_map.clone(),
                    tool_mode,
                    max_sse_event_bytes,
                    max_stream_channels,
                ),
            ),
            (ProtocolKind::OpenAiResponses, _) => ProtoRestorer::Responses(
                OpenAiResponsesSseRestorer::with_limits(
                    bundle.restore_map.clone(),
                    tool_mode,
                    max_sse_event_bytes,
                    max_stream_channels,
                ),
            ),
            (ProtocolKind::GeminiNative, true) => ProtoRestorer::GeminiArray(
                GeminiJsonArrayRestorer::with_limits(
                    bundle.restore_map.clone(),
                    max_sse_event_bytes,
                    max_json_depth,
                    max_stream_channels,
                ),
            ),
            (ProtocolKind::GeminiNative, false) => ProtoRestorer::GeminiSse(
                GeminiSseRestorer::with_limits(
                    bundle.restore_map.clone(),
                    max_sse_event_bytes,
                    max_stream_channels,
                ),
            ),
            _ => ProtoRestorer::Anthropic(AnthropicSseRestorer::with_limits(
                bundle.restore_map.clone(),
                tool_mode,
                max_sse_event_bytes,
                max_stream_channels,
            )),
        };

        let mut outcome = RequestOutcome::Completed;
        while let Some(chunk_res) = byte_stream.next().await {
            match chunk_res {
                Ok(chunk) => {
                    let needed = chunk.len().saturating_add(restorer.buffered_bytes()) as u64;
                    if needed > resp_permit.reserved_bytes()
                        && let Err(e) = resp_permit.try_grow(needed - resp_permit.reserved_bytes())
                    {
                        outcome = RequestOutcome::FailedAfterDispatch;
                        if !is_gemini_array {
                            let err_sse = format!("event: error\ndata: {{\"error\":\"{}\"}}\n\n", e.machine_code());
                            let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                        }
                        break;
                    }
                    match restorer.push_chunk(&chunk) {
                        Ok(out_bytes) => {
                            let post_needed =
                                out_bytes.len().saturating_add(restorer.buffered_bytes()) as u64;
                            if post_needed > resp_permit.reserved_bytes()
                                && let Err(e) =
                                    resp_permit.try_grow(post_needed - resp_permit.reserved_bytes())
                            {
                                outcome = RequestOutcome::FailedAfterDispatch;
                                if !is_gemini_array {
                                    let err_sse = format!(
                                        "event: error\ndata: {{\"error\":\"{}\"}}\n\n",
                                        e.machine_code()
                                    );
                                    let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                                }
                                break;
                            }
                            // Persist newly observed lineage/continuation/signed-block state
                            // BEFORE sending the client-visible bytes that reveal them!
                            if let Err(e) = commit_pending_stream_state(
                                &st,
                                &mut restorer,
                                &bundle,
                                previous_response_id.as_deref(),
                                session_ttl_secs,
                            )
                            .await
                            {
                                outcome = RequestOutcome::FailedAfterDispatch;
                                if !is_gemini_array {
                                    let err_sse = format!(
                                        "event: error\ndata: {{\"error\":\"{}\"}}\n\n",
                                        e.machine_code()
                                    );
                                    let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                                }
                                break;
                            }
                            if !out_bytes.is_empty() && tx.send(Ok(Bytes::from(out_bytes))).await.is_err()
                            {
                                outcome = RequestOutcome::Cancelled;
                                break;
                            }
                        }
                        Err(e) => {
                            outcome = RequestOutcome::FailedAfterDispatch;
                            if !is_gemini_array {
                                let err_sse = format!("event: error\ndata: {{\"error\":\"{}\"}}\n\n", e.machine_code());
                                let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                            }
                            break;
                        }
                    }
                }
                Err(_) => {
                    outcome = RequestOutcome::FailedAfterDispatch;
                    break;
                }
            }
        }

        if outcome == RequestOutcome::Completed {
            match restorer.finish() {
                Ok(tail) => {
                    if let Err(e) = commit_pending_stream_state(
                        &st,
                        &mut restorer,
                        &bundle,
                        previous_response_id.as_deref(),
                        session_ttl_secs,
                    )
                    .await
                    {
                        outcome = RequestOutcome::FailedAfterDispatch;
                        if !is_gemini_array {
                            let err_sse = format!(
                                "event: error\ndata: {{\"error\":\"{}\"}}\n\n",
                                e.machine_code()
                            );
                            let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                        }
                    } else if !tail.is_empty() {
                        let _ = tx.send(Ok(Bytes::from(tail))).await;
                    }
                }
                Err(e) => {
                    outcome = RequestOutcome::FailedAfterDispatch;
                    if !is_gemini_array {
                        let err_sse = format!(
                            "event: error\ndata: {{\"error\":\"{}\"}}\n\n",
                            e.machine_code()
                        );
                        let _ = tx.send(Ok(Bytes::from(err_sse))).await;
                    }
                }
            }
        }

        drop(resp_permit);

        record_proxy_metrics(
            &st,
            protocol,
            bundle.coverage.status.unwrap_or(CoverageStatus::Checked),
            outcome,
            bundle.coverage.redaction_count,
            opf_tokens,
            forward_tokens,
            cache_hits,
            detect_us,
            store_us,
        );
        let _ = st
            .store
            .update_request_outcome(request_id, outcome, &cov_str)
            .await;
        let _ = st
            .store
            .record_request_stat(RequestStatRecord {
                request_id,
                protocol: protocol.as_str().to_string(),
                outcome,
                coverage: bundle.coverage,
                opf_tokens,
                forward_tokens,
                total_latency_us: start_instant.elapsed().as_micros() as u64,
                detect_latency_us: detect_us,
                store_latency_us: store_us,
                created_at: chrono::Utc::now(),
            })
            .await;
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = Response::builder().status(up_status);
    for (k, v) in up_resp_headers.iter() {
        let name = k.as_str();
        if name != "content-length" && name != "transfer-encoding" && name != "content-encoding"
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) {
                resp = resp.header(hn, hv);
            }
    }
    let ct = if is_gemini_array {
        "application/json; charset=utf-8"
    } else {
        "text/event-stream; charset=utf-8"
    };
    resp = resp
        .header("content-type", ct)
        .header("cache-control", "no-cache")
        .header("x-maskd-coverage", cov_str_hdr)
        .header("x-maskd-request-id", request_id.to_string());
    if let Some(sh) = returned_session_header
        && let Ok(hv) = HeaderValue::from_str(&sh) {
            resp = resp.header("x-maskd-session", hv);
        }
    resp.body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Zero-copy streaming pass-through for unselected API keys (`key_allowlist` bypass) & passthrough paths.
#[allow(clippy::too_many_arguments)]
async fn execute_zero_copy_bypass(
    st: &ProxyState,
    cfg: &ProxyConfig,
    req: Request,
    upstream_base: &str,
    downstream_path: &str,
    query: &str,
    is_passthrough: bool,
    request_id: Uuid,
    start_instant: Instant,
) -> Response {
    let (parts, body) = req.into_parts();
    let mut up_headers = convert_headers(&parts.headers);
    let canonical_query = match canonicalize_auth_for_upstream(&mut up_headers, query) {
        Ok(q) => q,
        Err(e) => return error_response(e, "auth", Some(request_id.to_string())),
    };
    let upstream_url = join_upstream_url(upstream_base, downstream_path, &canonical_query);
    strip_bypass_headers(&mut up_headers);
    client_ip::set_headers(&mut up_headers, client_ip::resolve(&parts, &cfg.upstream));

    let req_body = if is_passthrough {
        reqwest::Body::from(Bytes::new())
    } else {
        reqwest::Body::wrap_stream(body.into_data_stream())
    };
    let up_resp = match cfg
        .http_client
        .request(parts.method, &upstream_url)
        .headers(up_headers)
        .body(req_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            st.metrics
                .requests_total
                .get_or_create(&RequestMetricLabels {
                    protocol: "bypass",
                    coverage: "bypass",
                    outcome: "failed_after_dispatch",
                })
                .inc();
            return error_response(
                MaskdError::UpstreamError(format!("bypass upstream failed: {e}")),
                "bypass",
                Some(request_id.to_string()),
            )
        }
    };

    let status = StatusCode::from_u16(up_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = up_resp.headers().clone();

    st.metrics
        .requests_total
        .get_or_create(&RequestMetricLabels {
            protocol: "bypass",
            coverage: "bypass",
            outcome: "completed",
        })
        .inc();

    let _ = st
        .store
        .record_request_stat(RequestStatRecord {
            request_id,
            protocol: "bypass".into(),
            outcome: RequestOutcome::Completed,
            coverage: CoverageReport {
                status: Some(CoverageStatus::Bypass),
                ..Default::default()
            },
            opf_tokens: 0,
            forward_tokens: 0,
            total_latency_us: start_instant.elapsed().as_micros() as u64,
            detect_latency_us: 0,
            store_latency_us: 0,
            created_at: chrono::Utc::now(),
        })
        .await;

    let mut resp = Response::builder().status(status);
    for (k, v) in headers.iter() {
        let name = k.as_str();
        if !matches!(name, "transfer-encoding" | "connection")
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) {
                resp = resp.header(hn, hv);
            }
    }
    resp = resp.header("x-maskd-coverage", "bypass");
    resp.body(Body::from_stream(up_resp.bytes_stream()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// WebSocket upgrade handler for OpenAI Responses WS mode (`GET /v1/responses`).
#[allow(clippy::too_many_arguments)]
async fn handle_responses_ws(
    st: ProxyState,
    cfg: Arc<ProxyConfig>,
    ws_upgrade: WebSocketUpgrade,
    headers: HeaderMap,
    upstream_base: String,
    downstream_path: String,
    query: String,
    subject_id: String,
    policy_name: String,
    daily_quota: Option<u64>,
    request_id: Uuid,
) -> Response {
    let mut canon_hdrs = convert_headers(&headers);
    let canonical_query = match canonicalize_auth_for_upstream(&mut canon_hdrs, &query) {
        Ok(q) => q,
        Err(e) => return error_response(e, "auth", Some(request_id.to_string())),
    };
    let ws_url = if upstream_base.starts_with("https://") {
        upstream_base.replacen("https://", "wss://", 1)
    } else if upstream_base.starts_with("http://") {
        upstream_base.replacen("http://", "ws://", 1)
    } else {
        upstream_base
    };
    let full_ws_url = join_upstream_url(&ws_url, &downstream_path, &canonical_query);

    let resolved = match resolve_session(
        &cfg,
        &headers,
        &subject_id,
        &cfg.upstream.id,
        None,
        ProtocolKind::OpenAiResponsesWs,
        &st.vault,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return error_response(e, "ws_session", Some(request_id.to_string())),
    };

    ws_upgrade.on_upgrade(move |client_ws| async move {
        if let Err(e) = run_ws_bridge(
            st,
            cfg,
            client_ws,
            full_ws_url,
            canon_hdrs,
            resolved.handle,
            policy_name,
            daily_quota,
        )
        .await
        {
            tracing::warn!(error = %e, "responses WS bridge ended with error");
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_bridge(
    st: ProxyState,
    cfg: Arc<ProxyConfig>,
    client_ws: WebSocket,
    full_ws_url: String,
    headers: reqwest::header::HeaderMap,
    session: maskd_vault::SessionHandle,
    policy_name: String,
    daily_quota: Option<u64>,
) -> Result<()> {
    let mut req_builder = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(&full_ws_url)
        .map_err(|e| MaskdError::UpstreamError(format!("invalid ws url: {e}")))?;
    for hdr_name in [
        "authorization",
        "x-api-key",
        "openai-beta",
        "openai-organization",
        "openai-project",
        "user-agent",
        "originator",
        "session_id",
        "session-id",
        "thread-id",
        "x-client-request-id",
        "x-codex-beta-features",
        "x-codex-window-id",
    ].into_iter().chain(client_ip::FORWARDING_HEADERS) {
        if let Some(val) = headers.get(hdr_name)
            && let (Ok(hn), Ok(hv)) = (
                tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(hdr_name.as_bytes()),
                tokio_tungstenite::tungstenite::http::HeaderValue::from_bytes(val.as_bytes()),
            ) {
                req_builder.headers_mut().insert(hn, hv);
            }
    }
    let up_ws = cfg.connect_websocket(req_builder)
        .await
        .map_err(|e| MaskdError::UpstreamError(format!("upstream ws connect failed: {e}")))?;

    let (mut cli_sink, mut cli_stream) = client_ws.split();
    let (mut up_sink, mut up_stream) = up_ws.split();

    let policy = cfg
        .policies
        .get(&policy_name)
        .or_else(|| cfg.policies.get("default"))
        .cloned()
        .unwrap_or_default();
    let json_limits = JsonScanLimits {
        max_depth: cfg.limits.max_json_depth,
        max_nodes: cfg.limits.max_json_nodes,
    };

    let mux = Arc::new(tokio::sync::Mutex::new(ResponsesWsMux::with_limits(
        cfg.privacy.tool_args_restore_mode,
        cfg.limits.max_sse_event_bytes,
        cfg.limits.max_stream_channels,
    )));
    let ws_permits: Arc<tokio::sync::Mutex<HashMap<String, OwnedSemaphorePermit>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let (to_client_tx, mut to_client_rx) = tokio::sync::mpsc::channel::<AxumWsMsg>(64);

    // Serialized writer task to downstream client
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = to_client_rx.recv().await {
            if cli_sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    // Upstream -> Client reader task
    let mux_up = Arc::clone(&mux);
    let permits_up = Arc::clone(&ws_permits);
    let st_up = st.clone();
    let sess_up = session.clone();
    let tx_up = to_client_tx.clone();
    let ttl_secs = cfg.session.idle_ttl_secs;
    let max_up_frame_bytes = cfg.limits.max_restored_response_bytes as u64;
    let up_queue_ms = cfg.inference.queue_deadline_ms;
    let up_json_limits = json_limits.clone();
    let upstream_reader = tokio::spawn(async move {
        while let Some(msg_res) = up_stream.next().await {
            match msg_res {
                Ok(TungMsg::Text(txt)) => {
                    if (txt.len() as u64) > max_up_frame_bytes {
                        let err_json = serde_json::json!({
                            "type": "error",
                            "error": {"code": "maskd_payload_too_large", "message": "upstream WS frame exceeds max_restored_response_bytes"}
                        });
                        let _ = tx_up.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                        break;
                    }
                    let up_deadline = Instant::now() + Duration::from_millis(up_queue_ms);
                    let _up_frame_permit = match st_up
                        .resp_budget
                        .acquire_until((txt.len() as u64).max(1), up_deadline)
                        .await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            let err_json = serde_json::json!({
                                "type": "error",
                                "error": {"code": e.machine_code(), "message": e.to_string()}
                            });
                            let _ = tx_up.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                            break;
                        }
                    };
                    if let Err(e) =
                        maskd_protocol::splicer::scan_json_document(txt.as_bytes(), &up_json_limits)
                    {
                        let err_json = serde_json::json!({
                            "type": "error",
                            "error": {"code": e.machine_code(), "message": e.to_string()}
                        });
                        let _ = tx_up.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                        break;
                    }
                    let processed = {
                        let mut m = mux_up.lock().await;
                        m.process_upstream_frame(&txt)
                    };
                    match processed {
                        Ok((restored_txt, maybe_lineage)) => {
                            if let Some((rid, parent)) = maybe_lineage {
                                let entries = {
                                    let m = mux_up.lock().await;
                                    m.inherited_entries_for(&rid)
                                };
                                if let Err(e) = st_up
                                    .vault
                                    .commit_response_lineage(
                                        &rid,
                                        parent.as_deref(),
                                        &sess_up,
                                        entries,
                                        ttl_secs,
                                    )
                                    .await
                                {
                                    let err_json = serde_json::json!({
                                        "type": "error",
                                        "error": {"code": e.machine_code(), "message": format!("failed persisting WS response lineage: {e}")}
                                    });
                                    let _ = tx_up.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                    break;
                                }
                            }
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&restored_txt) {
                                let ev = v.get("type").and_then(|s| s.as_str()).unwrap_or("");
                                let is_steered = ev == "response.incomplete"
                                    && v.get("response")
                                        .and_then(|r| r.get("incomplete_details"))
                                        .and_then(|d| d.get("reason"))
                                        .and_then(|s| s.as_str())
                                        == Some("steered");
                                if matches!(ev, "response.completed" | "response.failed" | "error")
                                    || (ev == "response.incomplete" && !is_steered)
                                {
                                    let raw_sid = v.get("stream_id").and_then(|s| s.as_str());
                                    let raw_rid = v
                                        .get("response")
                                        .and_then(|r| r.get("id"))
                                        .or_else(|| v.get("response_id"))
                                        .and_then(|s| s.as_str());
                                    let resolved_sid = {
                                        let mut m = mux_up.lock().await;
                                        let sid = m.resolve_stream_id(raw_sid, raw_rid);
                                        if let Some(ref s) = sid {
                                            m.finish_stream(s);
                                        }
                                        sid
                                    };
                                    if let Some(sid) = resolved_sid {
                                        let mut guard = permits_up.lock().await;
                                        guard.remove(&sid);
                                    }
                                }
                            }
                            if tx_up.send(AxumWsMsg::Text(restored_txt.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let err_json = serde_json::json!({
                                "type": "error",
                                "error": {"code": e.machine_code(), "message": e.to_string()}
                            });
                            let _ = tx_up.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                            break;
                        }
                    }
                }
                Ok(TungMsg::Close(_)) => {
                    let _ = tx_up.send(AxumWsMsg::Close(None)).await;
                    break;
                }
                Ok(TungMsg::Ping(p)) => {
                    let _ = tx_up.send(AxumWsMsg::Ping(p)).await;
                }
                Err(_) => break,
                _ => {}
            }
        }
    });

    // Client -> Upstream reader loop (executes session revalidation + full scan + quota + commit barrier per logical message)
    while let Some(msg_res) = cli_stream.next().await {
        match msg_res {
            Ok(AxumWsMsg::Text(txt)) => {
                // Re-validate session revocation, generation, idle/absolute expiry on EVERY turn!
                if let Err(e) = st
                    .vault
                    .validate_and_renew_session(&session, cfg.session.idle_ttl_secs)
                    .await
                {
                    let err_json = serde_json::json!({
                        "type": "error",
                        "error": {"code": e.machine_code(), "message": e.to_string()}
                    });
                    let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                    let _ = to_client_tx.send(AxumWsMsg::Close(None)).await;
                    let _ = up_sink.send(TungMsg::Close(None)).await;
                    break;
                }
                if (txt.len() as u64) > cfg.limits.max_body_bytes {
                    let err_json = serde_json::json!({
                        "type": "error",
                        "error": {"code": "maskd_payload_too_large", "message": "WS frame exceeds max_body_bytes"}
                    });
                    let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                    continue;
                }
                let deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
                let mut frame_budget = match st.req_budget.acquire_until((txt.len() as u64).max(1), deadline).await {
                    Ok(p) => p,
                    Err(e) => {
                        let err_json = serde_json::json!({
                            "type": "error",
                            "error": {"code": e.machine_code(), "message": e.to_string()}
                        });
                        let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                        continue;
                    }
                };
                let ev = match ResponsesWsMux::parse_client_frame(&txt, &json_limits) {
                    Ok(e) => e,
                    Err(e) => {
                        let err_json = serde_json::json!({
                            "type": "error",
                            "error": {"code": e.machine_code(), "message": e.to_string()}
                        });
                        let _ = to_client_tx
                            .send(AxumWsMsg::Text(err_json.to_string().into()))
                            .await;
                        continue;
                    }
                };
                match ev {
                    WsClientEvent::ControlPassthrough(raw) => {
                        let s = String::from_utf8_lossy(&raw).into_owned();
                        if up_sink.send(TungMsg::Text(s.into())).await.is_err() {
                            break;
                        }
                    }
                    WsClientEvent::ResponseCreate {
                        stream_id,
                        extracted,
                        raw_bytes,
                    } => {
                        let turn_t0 = Instant::now();
                        // Reject duplicate active stream_id BEFORE allocating permit or clobbering state
                        let duplicate = {
                            let m = mux.lock().await;
                            m.has_active_stream(&stream_id)
                        } || ws_permits.lock().await.contains_key(&stream_id);
                        if duplicate {
                            let err_json = serde_json::json!({
                                "type": "error",
                                "error": {
                                    "code": "maskd_duplicate_stream_id",
                                    "message": format!("stream_id '{stream_id}' already has an active stream")
                                }
                            });
                            let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                            continue;
                        }
                        let quota_res = if let Some(quota) = daily_quota {
                            let est = (extracted.coverage.scanned_text_bytes / 4).max(1);
                            match reserve_daily_quota(&st, &session.subject_id, quota, est).await {
                                Ok(r) => Some(r),
                                Err(e) => {
                                    let err_json = serde_json::json!({
                                        "type": "error",
                                        "error": {"code": e.machine_code(), "message": e.to_string()}
                                    });
                                    let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let stream_permit = match st.active_streams.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": "maskd_active_streams_exhausted", "message": "active WS stream limit reached"}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                        };
                        let det_t0 = Instant::now();
                        let detect_timeout = effective_detect_timeout(
                            policy.timeout_ms,
                            extracted.coverage.scanned_text_bytes,
                        );
                        let iso = format!("{}:{}", session.subject_id, session.session_id);
                        let det = match tokio::time::timeout(
                            detect_timeout,
                            st.pipeline.detect_all_with_budget(
                                &iso,
                                &extracted.units,
                                &policy,
                                deadline,
                                Some(&mut frame_budget),
                            ),
                        )
                        .await
                        {
                            Ok(Ok(d)) => d,
                            Ok(Err(e)) => {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": e.machine_code(), "message": e.to_string()}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                            Err(_) => {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": "maskd_detect_timeout", "message": "WS detection exceeded policy timeout"}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                        };
                        let det_us = det_t0.elapsed().as_micros() as u64;
                        if let Some((day, reserved)) = quota_res {
                            let actual = if det.opf_tokens > 0 {
                                det.opf_tokens
                            } else {
                                (extracted.coverage.scanned_text_bytes / 4).max(1)
                            };
                            if let Err(e) = reconcile_daily_quota(
                                &st,
                                &session.subject_id,
                                day,
                                reserved,
                                actual,
                            )
                            .await
                            {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": e.machine_code(), "message": e.to_string()}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                        }
                        let mut inherited = Vec::new();
                        if let Some(prev) = &extracted.previous_response_id {
                            inherited = {
                                let m = mux.lock().await;
                                m.inherited_entries_for(prev)
                            };
                            if inherited.is_empty()
                                && let Some((_, ids)) = st
                                    .vault
                                    .lookup_response_lineage(prev, &session.subject_id, &session.upstream_id)
                                    .await?
                                {
                                    inherited = ids;
                                }
                        }
                        let req_id = Uuid::new_v4();
                        let st_t0 = Instant::now();
                        let bundle = st
                            .vault
                            .mask_and_commit_with_actions(
                                req_id,
                                &session,
                                ProtocolKind::OpenAiResponsesWs,
                                st.config_revision.load(Ordering::Relaxed),
                                &extracted.units,
                                det.spans_per_unit,
                                inherited,
                                extracted.coverage,
                                &policy.entity_actions,
                            )
                            .await?;
                        let st_us = st_t0.elapsed().as_micros() as u64;
                        if !st.dispatch_verifier.verify(&bundle.dispatch_token) {
                            return Err(MaskdError::Internal("WS dispatch barrier verification failed".into()));
                        }
                        {
                            let mut m = mux.lock().await;
                            if let Err(e) = m.register_create(
                                &stream_id,
                                bundle.restore_map,
                                bundle.authorized_entry_ids,
                            ) {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": e.machine_code(), "message": e.to_string()}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                        }
                        {
                            let mut guard = ws_permits.lock().await;
                            guard.insert(stream_id.clone(), stream_permit);
                        }
                        let spliced = apply_rewrite_plan(&raw_bytes, &extracted.plan, &bundle.edits, &[])?;
                        let masked = flatten_chunks(&spliced);
                        let masked_str = String::from_utf8_lossy(&masked).into_owned();
                        let cov_s = bundle.coverage.status.unwrap_or(CoverageStatus::Checked);
                        let _ = st.store.update_request_outcome(req_id, RequestOutcome::Completed, cov_s.as_str()).await;
                        let _ = st.store.record_request_stat(RequestStatRecord {
                            request_id: req_id,
                            protocol: ProtocolKind::OpenAiResponsesWs.as_str().to_string(),
                            outcome: RequestOutcome::Completed,
                            coverage: bundle.coverage.clone(),
                            opf_tokens: det.opf_tokens,
                            forward_tokens: det.forward_tokens,
                            total_latency_us: turn_t0.elapsed().as_micros() as u64,
                            detect_latency_us: det_us,
                            store_latency_us: st_us,
                            created_at: chrono::Utc::now(),
                        }).await;
                        record_proxy_metrics(
                            &st,
                            ProtocolKind::OpenAiResponsesWs,
                            cov_s,
                            RequestOutcome::Completed,
                            bundle.coverage.redaction_count,
                            det.opf_tokens,
                            det.forward_tokens,
                            det.cache_hits,
                            det_us,
                            st_us,
                        );
                        if up_sink.send(TungMsg::Text(masked_str.into())).await.is_err() {
                            break;
                        }
                    }
                    WsClientEvent::ResponseSteer {
                        target_response_id,
                        extracted,
                        raw_bytes,
                    } => {
                        let turn_t0 = Instant::now();
                        let quota_res = if let Some(quota) = daily_quota {
                            let est = (extracted.coverage.scanned_text_bytes / 4).max(1);
                            match reserve_daily_quota(&st, &session.subject_id, quota, est).await {
                                Ok(r) => Some(r),
                                Err(e) => {
                                    let err_json = serde_json::json!({
                                        "type": "error",
                                        "error": {"code": e.machine_code(), "message": e.to_string()}
                                    });
                                    let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let det_t0 = Instant::now();
                        let detect_timeout = effective_detect_timeout(
                            policy.timeout_ms,
                            extracted.coverage.scanned_text_bytes,
                        );
                        let iso = format!("{}:{}", session.subject_id, session.session_id);
                        let det = tokio::time::timeout(
                            detect_timeout,
                            st.pipeline.detect_all_with_budget(
                                &iso,
                                &extracted.units,
                                &policy,
                                deadline,
                                Some(&mut frame_budget),
                            ),
                        )
                        .await
                        .map_err(|_| MaskdError::ServiceUnavailable {
                            code: "maskd_detect_timeout",
                            message: "WS steer detection exceeded policy timeout".into(),
                        })??;
                        let det_us = det_t0.elapsed().as_micros() as u64;
                        if let Some((day, reserved)) = quota_res {
                            let actual = if det.opf_tokens > 0 {
                                det.opf_tokens
                            } else {
                                (extracted.coverage.scanned_text_bytes / 4).max(1)
                            };
                            if let Err(e) = reconcile_daily_quota(
                                &st,
                                &session.subject_id,
                                day,
                                reserved,
                                actual,
                            )
                            .await
                            {
                                let err_json = serde_json::json!({
                                    "type": "error",
                                    "error": {"code": e.machine_code(), "message": e.to_string()}
                                });
                                let _ = to_client_tx.send(AxumWsMsg::Text(err_json.to_string().into())).await;
                                continue;
                            }
                        }
                        let inherited = {
                            let m = mux.lock().await;
                            m.inherited_entries_for(&target_response_id)
                        };
                        let req_id = Uuid::new_v4();
                        let st_t0 = Instant::now();
                        let bundle = st
                            .vault
                            .mask_and_commit_with_actions(
                                req_id,
                                &session,
                                ProtocolKind::OpenAiResponsesWs,
                                st.config_revision.load(Ordering::Relaxed),
                                &extracted.units,
                                det.spans_per_unit,
                                inherited,
                                extracted.coverage,
                                &policy.entity_actions,
                            )
                            .await?;
                        let st_us = st_t0.elapsed().as_micros() as u64;
                        if !st.dispatch_verifier.verify(&bundle.dispatch_token) {
                            return Err(MaskdError::Internal("WS steer dispatch barrier failed".into()));
                        }
                        {
                            let mut m = mux.lock().await;
                            m.register_steer(
                                target_response_id,
                                bundle.restore_map,
                                bundle.authorized_entry_ids,
                            );
                        }
                        let spliced = apply_rewrite_plan(&raw_bytes, &extracted.plan, &bundle.edits, &[])?;
                        let masked = flatten_chunks(&spliced);
                        let masked_str = String::from_utf8_lossy(&masked).into_owned();
                        let cov_s = bundle.coverage.status.unwrap_or(CoverageStatus::Checked);
                        let _ = st.store.update_request_outcome(req_id, RequestOutcome::Completed, cov_s.as_str()).await;
                        let _ = st.store.record_request_stat(RequestStatRecord {
                            request_id: req_id,
                            protocol: ProtocolKind::OpenAiResponsesWs.as_str().to_string(),
                            outcome: RequestOutcome::Completed,
                            coverage: bundle.coverage.clone(),
                            opf_tokens: det.opf_tokens,
                            forward_tokens: det.forward_tokens,
                            total_latency_us: turn_t0.elapsed().as_micros() as u64,
                            detect_latency_us: det_us,
                            store_latency_us: st_us,
                            created_at: chrono::Utc::now(),
                        }).await;
                        record_proxy_metrics(
                            &st,
                            ProtocolKind::OpenAiResponsesWs,
                            cov_s,
                            RequestOutcome::Completed,
                            bundle.coverage.redaction_count,
                            det.opf_tokens,
                            det.forward_tokens,
                            det.cache_hits,
                            det_us,
                            st_us,
                        );
                        if up_sink.send(TungMsg::Text(masked_str.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(AxumWsMsg::Close(_)) | Err(_) => {
                let _ = up_sink.send(TungMsg::Close(None)).await;
                break;
            }
            _ => {}
        }
    }

    upstream_reader.abort();
    drop(to_client_tx);
    let _ = tokio::time::timeout(Duration::from_millis(500), writer_handle).await;
    Ok(())
}

// ---------- Standalone Utility APIs (/v1/detect, /v1/mask, /v1/unmask) ----------

#[derive(Deserialize)]
struct DetectReq {
    text: String,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Serialize)]
struct DetectResp {
    spans: Vec<maskd_core::Span>,
    opf_tokens: u64,
}

async fn check_daily_quota_fast(st: &ProxyState, subject_id: &str, quota: u64) -> Result<()> {
    let day = current_utc_day_key();
    let used = st.store.get_daily_quota_usage(subject_id, day).await?;
    let day_key = (subject_id.to_string(), day);
    st.daily_usage
        .entry(day_key)
        .or_insert_with(|| Arc::new(AtomicU64::new(used)))
        .store(used, Ordering::Relaxed);
    if used >= quota {
        return Err(MaskdError::Overloaded {
            code: "maskd_daily_quota_exceeded",
            message: format!("daily token quota ({quota}) exceeded for subject"),
            retry_after_secs: 60,
        });
    }
    Ok(())
}

async fn reserve_daily_quota(
    st: &ProxyState,
    subject_id: &str,
    quota: u64,
    estimated_tokens: u64,
) -> Result<(i32, u64)> {
    let day = current_utc_day_key();
    let amount = estimated_tokens.max(1);
    let new_total = st
        .store
        .reserve_daily_quota(subject_id, day, amount, quota)
        .await?;
    let day_key = (subject_id.to_string(), day);
    st.daily_usage
        .entry(day_key)
        .or_insert_with(|| Arc::new(AtomicU64::new(new_total)))
        .store(new_total, Ordering::Relaxed);
    Ok((day, amount))
}

async fn reconcile_daily_quota(
    st: &ProxyState,
    subject_id: &str,
    day: i32,
    reserved: u64,
    actual: u64,
) -> Result<()> {
    let actual = actual.max(1);
    if actual == reserved {
        return Ok(());
    }
    let new_total = st
        .store
        .reconcile_daily_quota(subject_id, day, reserved, actual)
        .await?;
    let day_key = (subject_id.to_string(), day);
    st.daily_usage
        .entry(day_key)
        .or_insert_with(|| Arc::new(AtomicU64::new(new_total)))
        .store(new_total, Ordering::Relaxed);
    Ok(())
}

struct UtilityAuthContext<T> {
    subject_id: String,
    policy_name: String,
    authenticated_session: Option<String>,
    policy_locked: bool,
    daily_quota: Option<u64>,
    req_permit: maskd_core::MemoryPermit,
    payload: T,
}

fn resolve_utility_policy<'a>(
    ctx_policy: &'a str,
    policy_locked: bool,
    requested: Option<&'a str>,
) -> Result<&'a str> {
    if let Some(req_pol) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if policy_locked && req_pol != ctx_policy {
            return Err(MaskdError::Forbidden(
                "request body cannot override authenticated policy".into(),
            ));
        }
        return Ok(req_pol);
    }
    Ok(ctx_policy)
}

fn resolve_utility_session(
    authenticated_session: Option<&str>,
    requested: Option<&str>,
) -> Result<String> {
    if let Some(bound) = authenticated_session {
        if let Some(req_sess) = requested.map(str::trim).filter(|s| !s.is_empty())
            && req_sess != bound
        {
            return Err(MaskdError::Forbidden(
                "request body cannot override authenticated session_id".into(),
            ));
        }
        return Ok(bound.to_string());
    }
    let raw = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("utility-default");
    validate_external_session_token(raw)
}

async fn authorize_and_read_utility<T: serde::de::DeserializeOwned>(
    st: &ProxyState,
    req: Request,
) -> Result<UtilityAuthContext<T>> {
    let cfg = st.config.load();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let (parts, body) = req.into_parts();

    let (subject_id, policy_name, authenticated_session, policy_locked, daily_quota) =
        if let Some((tenant, policy, sess)) = try_verify_signed_headers(&cfg, &parts.headers)? {
            (tenant, policy, Some(sess), true, None)
        } else if cfg.mode == RuntimeMode::Serve {
            // In `serve` mode, ALWAYS require verified signed headers or an enabled KeySelectorRecord
            // regardless of `privacy.selection` (`all` or `key_allowlist`).
            let keys = extract_api_keys(&parts.headers, &query)?;
            let mut matched = None;
            for key in &keys {
                let fps = st.vault.selector_fingerprints(key)?;
                if let Some(sel) = st.store.lookup_selector_cached(&fps) {
                    matched = Some(sel);
                    break;
                }
            }
            let Some(sel) = matched else {
                return Err(MaskdError::Unauthorized(
                    "utility API in serve mode requires an authorized API key selector or signed tenant headers"
                        .into(),
                ));
            };
            (
                sel.subject_id,
                sel.policy_name,
                None,
                true,
                sel.daily_token_quota,
            )
        } else {
            match decide_auth(&cfg, &parts.headers, &query, &st.store, &st.vault, "default")? {
                AuthDecision::Protected {
                    subject_id,
                    policy_name,
                    selector,
                } => {
                    let locked = selector.is_some();
                    (
                        subject_id,
                        policy_name,
                        None,
                        locked,
                        selector.and_then(|s| s.daily_token_quota),
                    )
                }
                AuthDecision::Bypass { .. } => {
                    if cfg.privacy.selection == KeySelectionMode::KeyAllowlist {
                        return Err(MaskdError::Unauthorized(
                            "utility API requires an authorized API key or signed tenant headers"
                                .into(),
                        ));
                    }
                    (
                        "local-default".to_string(),
                        "default".to_string(),
                        None,
                        false,
                        None,
                    )
                }
            }
        };

    if let Some(q) = daily_quota {
        check_daily_quota_fast(st, &subject_id, q).await?;
    }

    let deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
    let (raw_body, req_permit) = read_bounded_body(
        &parts.headers,
        body,
        cfg.limits.max_body_bytes,
        &st.req_budget,
        deadline,
    )
    .await?;

    let payload: T = serde_json::from_slice(&raw_body).map_err(|e| MaskdError::BadRequest {
        code: "maskd_invalid_json",
        message: format!("invalid JSON request body: {e}"),
        field_location: None,
    })?;

    Ok(UtilityAuthContext {
        subject_id,
        policy_name,
        authenticated_session,
        policy_locked,
        daily_quota,
        req_permit,
        payload,
    })
}

async fn handle_utility_detect(State(st): State<ProxyState>, req: Request) -> Response {
    let mut ctx: UtilityAuthContext<DetectReq> = match authorize_and_read_utility(&st, req).await {
        Ok(c) => c,
        Err(e) => return error_response(e, "utility_detect", None),
    };
    let policy_key = match resolve_utility_policy(
        &ctx.policy_name,
        ctx.policy_locked,
        ctx.payload.policy.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return error_response(e, "utility_detect", None),
    };
    let cfg = st.config.load();
    let policy = cfg
        .policies
        .get(policy_key)
        .or_else(|| cfg.policies.get("default"))
        .cloned()
        .unwrap_or_default();
    let text_len = ctx.payload.text.len() as u64;
    let quota_res = if let Some(quota) = ctx.daily_quota {
        let est = (text_len / 4).max(1);
        match reserve_daily_quota(&st, &ctx.subject_id, quota, est).await {
            Ok(r) => Some(r),
            Err(e) => return error_response(e, "utility_detect", None),
        }
    } else {
        None
    };
    let unit = ScanUnit {
        unit_id: 0,
        field_context: "utility.detect".into(),
        text: Arc::from(ctx.payload.text),
    };
    let deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
    let timeout = effective_detect_timeout(policy.timeout_ms, text_len);
    let iso = format!("{}:utility-detect", ctx.subject_id);
    let out = match tokio::time::timeout(
        timeout,
        st.pipeline.detect_all_with_budget(
            &iso,
            &[unit],
            &policy,
            deadline,
            Some(&mut ctx.req_permit),
        ),
    )
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return error_response(e, "utility_detect", None),
        Err(_) => {
            return error_response(
                MaskdError::ServiceUnavailable {
                    code: "maskd_detect_timeout",
                    message: "utility detect exceeded policy timeout".into(),
                },
                "utility_detect",
                None,
            );
        }
    };
    if let Some((day, reserved)) = quota_res {
        let actual = if out.opf_tokens > 0 {
            out.opf_tokens
        } else {
            (text_len / 4).max(1)
        };
        if let Err(e) = reconcile_daily_quota(&st, &ctx.subject_id, day, reserved, actual).await {
            return error_response(e, "utility_detect", None);
        }
    }
    (
        StatusCode::OK,
        Json(DetectResp {
            spans: out.spans_per_unit.into_iter().next().unwrap_or_default(),
            opf_tokens: out.opf_tokens,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct MaskReq {
    text: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Serialize)]
struct MaskResp {
    masked_text: String,
    session_id: String,
    request_id: Uuid,
    redaction_count: u64,
}

async fn handle_utility_mask(State(st): State<ProxyState>, req: Request) -> Response {
    let mut ctx: UtilityAuthContext<MaskReq> = match authorize_and_read_utility(&st, req).await {
        Ok(c) => c,
        Err(e) => return error_response(e, "utility_mask", None),
    };
    let sess_token = match resolve_utility_session(
        ctx.authenticated_session.as_deref(),
        ctx.payload.session_id.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => return error_response(e, "utility_mask", None),
    };
    let policy_key = match resolve_utility_policy(
        &ctx.policy_name,
        ctx.policy_locked,
        ctx.payload.policy.as_deref(),
    ) {
        Ok(p) => p,
        Err(e) => return error_response(e, "utility_mask", None),
    };
    let cfg = st.config.load();
    let policy = cfg
        .policies
        .get(policy_key)
        .or_else(|| cfg.policies.get("default"))
        .cloned()
        .unwrap_or_default();
    let text_len = ctx.payload.text.len() as u64;
    let quota_res = if let Some(quota) = ctx.daily_quota {
        let est = (text_len / 4).max(1);
        match reserve_daily_quota(&st, &ctx.subject_id, quota, est).await {
            Ok(r) => Some(r),
            Err(e) => return error_response(e, "utility_mask", None),
        }
    } else {
        None
    };
    let sess = match st
        .vault
        .open_session(
            &ctx.subject_id,
            "utility",
            &sess_token,
            cfg.session.idle_ttl_secs,
            cfg.session.absolute_ttl_secs,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return error_response(e, "utility_mask", None),
    };
    let unit = ScanUnit {
        unit_id: 0,
        field_context: "utility.mask".into(),
        text: Arc::from(ctx.payload.text.clone()),
    };
    let deadline = Instant::now() + Duration::from_millis(cfg.inference.queue_deadline_ms);
    let timeout = effective_detect_timeout(policy.timeout_ms, text_len);
    let iso = format!("{}:{}", ctx.subject_id, sess_token);
    let det = match tokio::time::timeout(
        timeout,
        st.pipeline.detect_all_with_budget(
            &iso,
            std::slice::from_ref(&unit),
            &policy,
            deadline,
            Some(&mut ctx.req_permit),
        ),
    )
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return error_response(e, "utility_mask", None),
        Err(_) => {
            return error_response(
                MaskdError::ServiceUnavailable {
                    code: "maskd_detect_timeout",
                    message: "utility mask exceeded policy timeout".into(),
                },
                "utility_mask",
                None,
            );
        }
    };
    if let Some((day, reserved)) = quota_res {
        let actual = if det.opf_tokens > 0 {
            det.opf_tokens
        } else {
            (text_len / 4).max(1)
        };
        if let Err(e) = reconcile_daily_quota(&st, &ctx.subject_id, day, reserved, actual).await {
            return error_response(e, "utility_mask", None);
        }
    }
    let req_id = Uuid::new_v4();
    let bundle = match st
        .vault
        .mask_and_commit_with_actions(
            req_id,
            &sess,
            ProtocolKind::Utility,
            st.config_revision.load(Ordering::Relaxed),
            &[unit],
            det.spans_per_unit,
            vec![],
            CoverageReport {
                status: Some(CoverageStatus::Checked),
                scanned_text_bytes: text_len,
                ..Default::default()
            },
            &policy.entity_actions,
        )
        .await
    {
        Ok(b) => b,
        Err(e) => return error_response(e, "utility_mask", None),
    };
    let masked_text = apply_edits_to_str(&ctx.payload.text, &bundle.edits[0].replacements);
    (
        StatusCode::OK,
        Json(MaskResp {
            masked_text,
            session_id: sess_token,
            request_id: req_id,
            redaction_count: bundle.coverage.redaction_count,
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct UnmaskReq {
    text: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Serialize)]
struct UnmaskResp {
    restored_text: String,
}

async fn handle_utility_unmask(State(st): State<ProxyState>, req: Request) -> Response {
    let ctx: UtilityAuthContext<UnmaskReq> = match authorize_and_read_utility(&st, req).await {
        Ok(c) => c,
        Err(e) => return error_response(e, "utility_unmask", None),
    };
    let sess_token = match resolve_utility_session(
        ctx.authenticated_session.as_deref(),
        ctx.payload.session_id.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => return error_response(e, "utility_unmask", None),
    };
    let cfg = st.config.load();
    let sess = match st
        .vault
        .open_session(
            &ctx.subject_id,
            "utility",
            &sess_token,
            cfg.session.idle_ttl_secs,
            cfg.session.absolute_ttl_secs,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return error_response(e, "utility_unmask", None),
    };
    let entries = match st.store.load_session_entries(sess.session_id).await {
        Ok(e) => e,
        Err(e) => return error_response(e, "utility_unmask", None),
    };
    let mut map = std::collections::HashMap::with_capacity(entries.len());
    for rec in entries {
        if let Ok(pt) = sess.key_material.decrypt_record(
            &sess.subject_id,
            "vault_entry",
            &rec.entry_id.to_string(),
            &rec.nonce,
            &rec.ciphertext,
        )
            && let Ok(s) = String::from_utf8(pt.to_vec()) {
                map.insert(rec.alias, s);
            }
    }
    let rmap = AuthorizedRestoreMap::new(
        cfg.privacy.placeholder.prefix.as_bytes().to_vec(),
        cfg.privacy.placeholder.suffix.as_bytes().to_vec(),
        map,
        cfg.limits.max_restored_response_bytes,
    );
    match rmap.restore_whole_str(&ctx.payload.text, RestoreChannelMode::PlainText) {
        Ok(restored_text) => (StatusCode::OK, Json(UnmaskResp { restored_text })).into_response(),
        Err(e) => error_response(e, "utility_unmask", None),
    }
}

// ---------- Helpers ----------

fn match_route_prefix(prefix: &str, path: &str) -> Option<(usize, String)> {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        // Root prefix "/" matches every path without stripping the leading '/'
        if path.starts_with('/') {
            return Some((0, path.to_string()));
        }
        return None;
    }
    if path == trimmed {
        return Some((trimmed.len(), "/".to_string()));
    }
    if let Some(rest) = path.strip_prefix(trimmed)
        && rest.starts_with('/') {
            return Some((trimmed.len(), rest.to_string()));
        }
    None
}

fn route_matches_protocol(route_proto: Option<ProtocolKind>, detected: ProtocolKind) -> Option<u8> {
    match (route_proto, detected) {
        (Some(rp), dp) if rp == dp => Some(3),
        // Allow an `openai_responses` route to serve both HTTP/SSE and WebSocket `/v1/responses`
        (Some(ProtocolKind::OpenAiResponses), ProtocolKind::OpenAiResponsesWs) => Some(2),
        (None, _) => Some(1),
        _ => None,
    }
}

fn route_matches_passthrough(route_proto: Option<ProtocolKind>, downstream_path: &str) -> Option<u8> {
    if downstream_path.starts_with("/v1beta/") {
        match route_proto {
            Some(ProtocolKind::GeminiNative) => Some(3),
            None => Some(2),
            _ => None,
        }
    } else if downstream_path.starts_with("/v1/models") {
        match route_proto {
            None => Some(3),
            Some(ProtocolKind::OpenAiChat) => Some(2),
            Some(ProtocolKind::OpenAiResponses) => Some(1),
            _ => None,
        }
    } else {
        match route_proto {
            None => Some(2),
            _ => None,
        }
    }
}

fn resolve_route(
    cfg: &MaskdConfig,
    method: &Method,
    path: &str,
    is_ws_upgrade: bool,
) -> Option<(String, String, Option<ProtocolKind>, String)> {
    // Collect all prefix matches and group by descending prefix specificity.
    let mut matches: Vec<(usize, &maskd_core::RouteConfig, String)> = Vec::new();
    for r in &cfg.routes {
        if let Some((spec, stripped)) = match_route_prefix(&r.prefix, path) {
            matches.push((spec, r, canonicalize_downstream_path(&stripped)));
        }
    }
    matches.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut idx = 0;
    while idx < matches.len() {
        let spec = matches[idx].0;
        let group_start = idx;
        while idx < matches.len() && matches[idx].0 == spec {
            idx += 1;
        }
        let group = &matches[group_start..idx];
        let downstream_path = &group[0].2;

        // 1. Endpoint-driven protocol classification (New API multi-endpoint coexistence)
        let detected = if is_ws_upgrade {
            if downstream_path == "/v1/responses" {
                Some(ProtocolKind::OpenAiResponsesWs)
            } else {
                None
            }
        } else {
            classify_http_protocol(method, downstream_path, None)
        };

        if let Some(proto) = detected {
            let mut best: Option<(u8, &maskd_core::RouteConfig)> = None;
            for (_, r, _) in group {
                if let Some(rank) = route_matches_protocol(r.protocol, proto)
                    && best.map(|(br, _)| rank > br).unwrap_or(true) {
                        best = Some((rank, *r));
                    }
            }
            if let Some((_, r)) = best {
                let upstream = r
                    .upstream
                    .clone()
                    .unwrap_or_else(|| cfg.upstream.base_url.clone());
                return Some((upstream, downstream_path.clone(), r.protocol, r.policy.clone()));
            }
        }

        // 2. Explicit custom WebSocket route (e.g. prefix `/ws` with `protocol: openai_responses_ws`)
        if is_ws_upgrade && spec > 0
            && let Some((_, r, _)) = group
                .iter()
                .find(|(_, r, _)| r.protocol == Some(ProtocolKind::OpenAiResponsesWs))
            {
                let upstream = r
                    .upstream
                    .clone()
                    .unwrap_or_else(|| cfg.upstream.base_url.clone());
                return Some((upstream, downstream_path.clone(), r.protocol, r.policy.clone()));
            }

        // 3. Guarded passthrough routes (e.g. GET /v1/models, GET /v1beta/models)
        if is_passthrough_path(method, &cfg.passthrough_paths, path, downstream_path) {
            let mut best: Option<(u8, &maskd_core::RouteConfig)> = None;
            for (_, r, _) in group {
                if let Some(rank) = route_matches_passthrough(r.protocol, downstream_path)
                    && best.map(|(br, _)| rank > br).unwrap_or(true) {
                        best = Some((rank, *r));
                    }
            }
            if let Some((_, r)) = best {
                let upstream = r
                    .upstream
                    .clone()
                    .unwrap_or_else(|| cfg.upstream.base_url.clone());
                return Some((upstream, downstream_path.clone(), r.protocol, r.policy.clone()));
            }
        }
    }

    // Direct root paths (/v1/... and /v1beta/...) fallback to default upstream when not matched above
    let canon = canonicalize_downstream_path(path);
    if path.starts_with("/v1/")
        || path.starts_with("/v1beta/")
        || classify_http_protocol(method, &canon, None).is_some()
        || (is_ws_upgrade && canon == "/v1/responses")
    {
        return Some((
            cfg.upstream.base_url.clone(),
            canon,
            None,
            "default".to_string(),
        ));
    }
    None
}

fn classify_http_protocol(
    method: &Method,
    path: &str,
    _route_proto: Option<ProtocolKind>,
) -> Option<ProtocolKind> {
    if *method != Method::POST {
        return None;
    }
    if path == "/v1/chat/completions" {
        return Some(ProtocolKind::OpenAiChat);
    }
    if path == "/v1/responses" || path == "/v1/responses/compact" {
        return Some(ProtocolKind::OpenAiResponses);
    }
    if path == "/v1/messages" || path == "/v1/messages/count_tokens" {
        return Some(ProtocolKind::AnthropicMessages);
    }
    if path.contains(":generateContent")
        || path.contains(":streamGenerateContent")
        || path.contains(":countTokens")
    {
        return Some(ProtocolKind::GeminiNative);
    }
    None
}

fn canonicalize_downstream_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/models/") {
        if rest.contains(":generateContent")
            || rest.contains(":streamGenerateContent")
            || rest.contains(":countTokens")
        {
            return format!("/v1beta/models/{rest}");
        }
        return format!("/v1/models/{rest}");
    }
    match path {
        "/chat/completions" => "/v1/chat/completions".to_string(),
        "/responses" => "/v1/responses".to_string(),
        "/responses/compact" => "/v1/responses/compact".to_string(),
        "/messages" => "/v1/messages".to_string(),
        "/messages/count_tokens" => "/v1/messages/count_tokens".to_string(),
        "/models" => "/v1/models".to_string(),
        other => other.to_string(),
    }
}

fn has_non_empty_request_body(headers: &HeaderMap, body: &Body) -> bool {
    use axum::body::HttpBody;
    if headers.contains_key(axum::http::header::TRANSFER_ENCODING) {
        return true;
    }
    if let Some(cl) = headers.get(axum::http::header::CONTENT_LENGTH) {
        match cl.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
            Some(0) => {}
            _ => return true,
        }
    }
    body.size_hint().lower() > 0
}

fn is_passthrough_path(
    method: &Method,
    paths: &[String],
    uri_path: &str,
    downstream_path: &str,
) -> bool {
    // Only bodyless metadata reads (GET/HEAD) are eligible for passthrough.
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    // Reject path traversal and inference / counting / Gemini RPC paths.
    if uri_path.contains("..")
        || downstream_path.contains("..")
        || uri_path.contains(':')
        || downstream_path.contains(':')
        || classify_http_protocol(method, downstream_path, None).is_some()
    {
        return false;
    }
    paths.iter().any(|rule| {
        let Some((allow_get, allow_head, rule_path)) = maskd_core::parse_passthrough_rule(rule)
        else {
            return false;
        };
        if (*method == Method::GET && !allow_get) || (*method == Method::HEAD && !allow_head) {
            return false;
        }
        if let Some(prefix) = rule_path.strip_suffix("/*") {
            uri_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
                || downstream_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        } else {
            rule_path == uri_path || rule_path == downstream_path
        }
    })
}

async fn read_bounded_upstream_response(
    up_resp: reqwest::Response,
    max_bytes: u64,
    sem: &maskd_core::MemoryBudgetSemaphore,
    deadline: Instant,
) -> Result<(Bytes, maskd_core::MemoryPermit)> {
    let mut permit = sem
        .acquire_until(4096u64.min(max_bytes.max(1)), deadline)
        .await?;
    let mut stream = up_resp.bytes_stream();
    let mut buf = BytesMut::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| MaskdError::UpstreamError(format!("upstream body read failed: {e}")))?;
        let new_len = (buf.len() + chunk.len()) as u64;
        if new_len > max_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "upstream response exceeds max_restored_response_bytes {max_bytes}"
            )));
        }
        if new_len > permit.reserved_bytes() {
            let need = new_len - permit.reserved_bytes();
            permit.try_grow(need)?;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((buf.freeze(), permit))
}

fn join_upstream_url(base: &str, downstream_path: &str, query: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    let rel = if trimmed.ends_with("/v1") && downstream_path.starts_with("/v1/") {
        downstream_path.strip_prefix("/v1").unwrap_or(downstream_path)
    } else if trimmed.ends_with("/v1") && downstream_path == "/v1" {
        ""
    } else if trimmed.ends_with("/v1beta") && downstream_path.starts_with("/v1beta/") {
        downstream_path
            .strip_prefix("/v1beta")
            .unwrap_or(downstream_path)
    } else if trimmed.ends_with("/v1beta") && downstream_path == "/v1beta" {
        ""
    } else {
        downstream_path
    };
    format!("{trimmed}{rel}{query}")
}

fn effective_detect_timeout(policy_timeout_ms: u64, scanned_bytes: u64) -> Duration {
    let est_windows = (scanned_bytes / 6144).saturating_add(1).max(1);
    Duration::from_millis(policy_timeout_ms.max(50).saturating_mul(est_windows))
}

fn current_utc_day_key() -> i32 {
    let now = chrono::Utc::now();
    now.year() * 400 + now.ordinal() as i32
}

#[allow(clippy::too_many_arguments)]
fn record_proxy_metrics(
    st: &ProxyState,
    protocol: ProtocolKind,
    coverage: CoverageStatus,
    outcome: RequestOutcome,
    redaction_count: u64,
    opf_tokens: u64,
    forward_tokens: u64,
    cache_hits: u64,
    detect_us: u64,
    store_us: u64,
) {
    st.metrics
        .requests_total
        .get_or_create(&RequestMetricLabels {
            protocol: protocol.as_str(),
            coverage: coverage.as_str(),
            outcome: outcome.as_str(),
        })
        .inc();
    st.metrics.redactions_total.inc_by(redaction_count);
    st.metrics.opf_tokens_total.inc_by(opf_tokens);
    st.metrics.opf_forward_tokens_total.inc_by(forward_tokens);
    st.metrics.opf_cache_hits_total.inc_by(cache_hits);
    st.metrics.detect_latency_us_total.inc_by(detect_us);
    st.metrics.store_latency_us_total.inc_by(store_us);
}

enum CompressionEncoding {
    Identity,
    Gzip,
    Deflate,
    Zstd,
    Brotli,
}

fn parse_content_encoding(headers: &HeaderMap) -> Result<CompressionEncoding> {
    let Some(raw) = headers.get(axum::http::header::CONTENT_ENCODING) else {
        return Ok(CompressionEncoding::Identity);
    };
    let s = raw
        .to_str()
        .map_err(|_| MaskdError::BadRequest {
            code: "maskd_unsupported_content_encoding",
            message: "non-ASCII Content-Encoding header".into(),
            field_location: Some("header:content-encoding".into()),
        })?
        .trim()
        .to_ascii_lowercase();
    match s.as_str() {
        "" | "identity" => Ok(CompressionEncoding::Identity),
        "gzip" | "x-gzip" => Ok(CompressionEncoding::Gzip),
        "deflate" => Ok(CompressionEncoding::Deflate),
        "zstd" => Ok(CompressionEncoding::Zstd),
        "br" => Ok(CompressionEncoding::Brotli),
        other => Err(MaskdError::BadRequest {
            code: "maskd_unsupported_content_encoding",
            message: format!("unsupported request Content-Encoding '{other}'"),
            field_location: Some("header:content-encoding".into()),
        }),
    }
}

struct BoundedBodyWriter {
    buf: BytesMut,
    permit: maskd_core::MemoryPermit,
    max_bytes: u64,
    err: Option<MaskdError>,
}

impl Write for BoundedBodyWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let new_len = (self.buf.len() + data.len()) as u64;
        if new_len > self.max_bytes {
            self.err = Some(MaskdError::PayloadTooLarge(format!(
                "decompressed request body exceeds max_body_bytes {}",
                self.max_bytes
            )));
            return Err(std::io::Error::other("max_body_bytes exceeded"));
        }
        if new_len > self.permit.reserved_bytes() {
            let need = new_len - self.permit.reserved_bytes();
            if let Err(e) = self.permit.try_grow(need) {
                self.err = Some(e);
                return Err(std::io::Error::other("request memory budget exhausted"));
            }
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn pump_compressed_chunks<W: Write>(
    stream: &mut axum::body::BodyDataStream,
    writer: &mut W,
    max_bytes: u64,
    take_err: impl Fn(&mut W) -> Option<MaskdError>,
) -> Result<()> {
    let mut compressed_bytes = 0u64;
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| MaskdError::BadRequest {
            code: "maskd_body_read_error",
            message: format!("failed reading compressed request body: {e}"),
            field_location: None,
        })?;
        compressed_bytes = compressed_bytes.saturating_add(chunk.len() as u64);
        if compressed_bytes > max_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "compressed request body exceeds max_body_bytes {max_bytes}"
            )));
        }
        if let Err(io_err) = writer.write_all(&chunk) {
            if let Some(e) = take_err(writer) {
                return Err(e);
            }
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_compressed_body",
                message: format!("invalid compressed request stream: {io_err}"),
                field_location: None,
            });
        }
    }
    Ok(())
}

async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    max_bytes: u64,
    sem: &maskd_core::MemoryBudgetSemaphore,
    deadline: Instant,
) -> Result<(Bytes, maskd_core::MemoryPermit)> {
    let enc = parse_content_encoding(headers)?;
    let mut stream = body.into_data_stream();
    let permit = sem.acquire_until(4096.min(max_bytes), deadline).await?;

    match enc {
        CompressionEncoding::Identity => {
            let mut permit = permit;
            let mut buf = BytesMut::new();
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|e| MaskdError::BadRequest {
                    code: "maskd_body_read_error",
                    message: format!("failed reading request body: {e}"),
                    field_location: None,
                })?;
                let new_len = (buf.len() + chunk.len()) as u64;
                if new_len > max_bytes {
                    return Err(MaskdError::PayloadTooLarge(format!(
                        "request body exceeds max_body_bytes {max_bytes}"
                    )));
                }
                if new_len > permit.reserved_bytes() {
                    let need = new_len - permit.reserved_bytes();
                    permit.try_grow(need)?;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok((buf.freeze(), permit))
        }
        CompressionEncoding::Gzip => {
            let mut writer = GzDecoder::new(BoundedBodyWriter {
                buf: BytesMut::new(),
                permit,
                max_bytes,
                err: None,
            });
            pump_compressed_chunks(&mut stream, &mut writer, max_bytes, |w| w.get_mut().err.take())
                .await?;
            match writer.finish() {
                Ok(inner) => Ok((inner.buf.freeze(), inner.permit)),
                Err(io_err) => Err(MaskdError::BadRequest {
                    code: "maskd_invalid_compressed_body",
                    message: format!("corrupt gzip trailer: {io_err}"),
                    field_location: None,
                }),
            }
        }
        CompressionEncoding::Deflate => {
            let mut writer = ZlibDecoder::new(BoundedBodyWriter {
                buf: BytesMut::new(),
                permit,
                max_bytes,
                err: None,
            });
            pump_compressed_chunks(&mut stream, &mut writer, max_bytes, |w| w.get_mut().err.take())
                .await?;
            match writer.finish() {
                Ok(inner) => Ok((inner.buf.freeze(), inner.permit)),
                Err(io_err) => Err(MaskdError::BadRequest {
                    code: "maskd_invalid_compressed_body",
                    message: format!("corrupt deflate trailer: {io_err}"),
                    field_location: None,
                }),
            }
        }
        CompressionEncoding::Zstd => {
            let mut writer = zstd::stream::write::Decoder::new(BoundedBodyWriter {
                buf: BytesMut::new(),
                permit,
                max_bytes,
                err: None,
            })
            .map_err(|e| MaskdError::Internal(format!("init zstd decoder: {e}")))?;
            pump_compressed_chunks(&mut stream, &mut writer, max_bytes, |w| w.get_mut().err.take())
                .await?;
            if let Err(io_err) = writer.flush() {
                if let Some(e) = writer.get_mut().err.take() {
                    return Err(e);
                }
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_compressed_body",
                    message: format!("corrupt zstd frame: {io_err}"),
                    field_location: None,
                });
            }
            let inner = writer.into_inner();
            Ok((inner.buf.freeze(), inner.permit))
        }
        CompressionEncoding::Brotli => {
            let mut writer = brotli::DecompressorWriter::new(
                BoundedBodyWriter {
                    buf: BytesMut::new(),
                    permit,
                    max_bytes,
                    err: None,
                },
                4096,
            );
            pump_compressed_chunks(&mut stream, &mut writer, max_bytes, |w| w.get_mut().err.take())
                .await?;
            match writer.into_inner() {
                Ok(inner) => Ok((inner.buf.freeze(), inner.permit)),
                Err(mut w) => {
                    if let Some(e) = w.err.take() {
                        Err(e)
                    } else {
                        Err(MaskdError::BadRequest {
                            code: "maskd_invalid_compressed_body",
                            message: "corrupt brotli stream".into(),
                            field_location: None,
                        })
                    }
                }
            }
        }
    }
}

fn convert_headers(src: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in src.iter() {
        if let (Ok(rk), Ok(rv)) = (
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.append(rk, rv);
        }
    }
    out
}

pub fn error_response(err: MaskdError, stage: &str, request_id: Option<String>) -> Response {
    let status = StatusCode::from_u16(err.http_status_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = err.to_error_body(stage, request_id);
    let mut resp = (status, Json(body)).into_response();
    if let Some(secs) = err.retry_after()
        && let Ok(hv) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert("retry-after", hv);
        }
    resp
}
