use axum::{
    body::Body,
    extract::ws::{Message as WsMsg, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::{SinkExt, StreamExt};
use maskd_core::{
    DispatchBarrierPair, EntityAction, EntityCategory, KeySelectionMode, MaskdConfig,
    PolicyConfig, RequestOutcome, RouteConfig, ScanUnit, StoreConfig, StoreKind,
};
use maskd_crypto::MasterKeyring;
use maskd_detect_core::{AsyncDetectorBackend, OpfBatchOutput};
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_proxy::ProxyState;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::VaultService;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

async fn spawn_prod_mock_upstream() -> SocketAddr {
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .route("/v1/responses", post(mock_responses).get(mock_ws))
        .route("/v1/messages", post(mock_anthropic))
        .route("/v1/models", get(|| async { Json(serde_json::json!({"object":"list","data":[{"id":"mock-1"}]})) }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn mock_chat(headers: HeaderMap, Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let txt = body["messages"][0]["content"].as_str().unwrap_or("");
    assert!(!txt.contains("13800138000"));
    assert!(!txt.contains("sk-proj-GzipSecret999999"));

    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let want_gzip = headers
        .get("x-test-gzip-resp")
        .and_then(|v| v.to_str().ok())
        == Some("1");

    if !stream {
        let json_bytes = serde_json::to_vec(&serde_json::json!({
            "id": "chat-gz",
            "choices": [{"index":0,"message":{"role":"assistant","content": format!("Reply: {txt}")}}]
        }))
        .unwrap();
        if want_gzip {
            return axum::response::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("content-encoding", "gzip")
                .body(Body::from(gzip_compress(&json_bytes)))
                .unwrap();
        }
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from(json_bytes))
            .unwrap();
    }

    let sse = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices":[{"index":0,"delta":{"content": txt}}]})
    );
    let payload = if want_gzip {
        gzip_compress(sse.as_bytes())
    } else {
        sse.into_bytes()
    };
    let mut builder = axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream");
    if want_gzip {
        builder = builder.header("content-encoding", "gzip");
    }
    builder.body(Body::from(payload)).unwrap()
}

async fn mock_responses(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let inp = body["input"].as_str().unwrap_or("");
    assert!(!inp.contains("13800138000"));
    Json(serde_json::json!({
        "id": "resp_canon_1",
        "output": [{"type":"message","content":[{"type":"output_text","text": inp}]}]
    }))
}

async fn mock_anthropic(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let msg0 = &body["messages"][0];
    if let Some(arr) = msg0.get("content").and_then(|c| c.as_array()) {
        // Turn 2: replaying signed thinking block
        let th_blk = &arr[0];
        let th_txt = th_blk["thinking"].as_str().unwrap_or("");
        assert!(!th_txt.contains("sk-proj-ThinkingSecret999988887777"));
        let alias = th_txt
            .split_whitespace()
            .find(|w| w.starts_with("__MASKD_"))
            .unwrap_or("missing")
            .to_string();
        return Json(serde_json::json!({
            "id": "msg_2",
            "content": [{"type":"text","text": format!("Thinking had {alias}")}]
        }));
    }

    // Turn 1: extract masked alias from user prompt and embed inside signed `thinking` block!
    let u_txt = msg0["content"].as_str().unwrap_or("");
    assert!(!u_txt.contains("sk-proj-ThinkingSecret999988887777"));
    let alias = u_txt
        .split_whitespace()
        .find(|w| w.starts_with("__MASKD_"))
        .unwrap_or("missing")
        .to_string();
    Json(serde_json::json!({
        "id": "msg_1",
        "content": [
            {
                "type": "thinking",
                "thinking": format!("Internal draft with {alias}"),
                "signature": "sig-think-only-v1"
            },
            {
                "type": "text",
                "text": "OK noted."
            }
        ]
    }))
}

async fn mock_ws(headers: HeaderMap, ws: WebSocketUpgrade) -> impl IntoResponse {
    let beta = headers
        .get("openai-beta")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let xkey = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    ws.on_upgrade(move |mut sock| async move {
        assert_eq!(beta, "responses=v1");
        assert_eq!(xkey, "sk-ws-1");
        while let Some(Ok(WsMsg::Text(txt))) = sock.next().await {
            let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
            let ev = v["type"].as_str().unwrap_or("");
            if ev == "response.create" {
                let hold = v["input"].as_str().unwrap_or("").contains("HOLD_STREAM");
                let created = serde_json::json!({
                    "type": "response.created",
                    "stream_id": v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("default"),
                    "response": {"id": if hold { "resp_hold" } else { "resp_fast" }}
                });
                let _ = sock.send(WsMsg::Text(created.to_string().into())).await;
                if !hold {
                    let done = serde_json::json!({
                        "type": "response.completed",
                        "stream_id": v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("default"),
                        "response": {"id": "resp_fast", "output": []}
                    });
                    let _ = sock.send(WsMsg::Text(done.to_string().into())).await;
                }
            } else if ev == "response.cancel" {
                let done = serde_json::json!({
                    "type": "response.completed",
                    "stream_id": "s1",
                    "response": {"id": "resp_hold", "output": []}
                });
                let _ = sock.send(WsMsg::Text(done.to_string().into())).await;
            }
        }
    })
}

async fn spawn_proxy_with(cfg: MaskdConfig, opf: Option<Arc<dyn AsyncDetectorBackend>>) -> (SocketAddr, ProxyState) {
    let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let mut cfg = cfg;
    cfg.store = StoreConfig {
        kind: StoreKind::Sqlite,
        sqlite_core_path: dir.path().join("core.db"),
        sqlite_stats_path: dir.path().join("stats.db"),
        postgres_url: None,
        postgres_max_pool_size: 4,
        sqlite_group_commit_ms: 0,
        ..Default::default()
    };
    let store = MaskdStore::open(&cfg.store).await.unwrap();
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "prod-readiness-master-key");
    let barrier = DispatchBarrierPair::new_random([0x33u8; 32]);
    let vault = Arc::new(
        VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        )
        .with_max_restore_bytes(cfg.limits.max_restored_response_bytes),
    );
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(DetectionPipeline::new(dict, opf));
    let state = ProxyState::new(cfg, store, vault, pipeline, barrier.verifier()).unwrap();
    let app = maskd_proxy::build_proxy_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, state)
}

#[tokio::test]
async fn gzip_request_and_gzip_upstream_sse_plus_zip_bomb_413() {
    let up = spawn_prod_mock_upstream().await;
    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up}");
    cfg.limits.max_body_bytes = 64 * 1024;
    let (proxy, _) = spawn_proxy_with(cfg, None).await;

    let client = reqwest::Client::new();

    // 1. Gzip request + gzip upstream JSON response
    let raw_req = serde_json::to_vec(&serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role":"user","content":"Call 13800138000 with sk-proj-GzipSecret999999"}]
    }))
    .unwrap();
    let gz_req = gzip_compress(&raw_req);

    let r1 = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .header("x-test-gzip-resp", "1")
        .header("x-maskd-session", "sess-gz-1")
        .body(gz_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let body1: serde_json::Value = r1.json().await.unwrap();
    assert_eq!(
        body1["choices"][0]["message"]["content"].as_str().unwrap(),
        "Reply: Call 13800138000 with sk-proj-GzipSecret999999"
    );

    // 2. Gzip upstream SSE stream
    let raw_sse_req = serde_json::to_vec(&serde_json::json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [{"role":"user","content":"Stream 13800138000 ok"}]
    }))
    .unwrap();
    let r2 = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .header("x-test-gzip-resp", "1")
        .header("x-maskd-session", "sess-gz-1")
        .body(gzip_compress(&raw_sse_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let txt2 = r2.text().await.unwrap();
    assert!(txt2.contains("Stream 13800138000 ok"), "got: {txt2}");

    // 3. Zip bomb (>64 KiB decompressed from <1 KiB compressed) -> 413 PayloadTooLarge
    let huge_zeros = vec![b'a'; 512 * 1024];
    let gz_bomb = gzip_compress(&huge_zeros);
    assert!(gz_bomb.len() < 8 * 1024);
    let r3 = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gz_bomb)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 413);
}

#[tokio::test]
async fn sdk_route_canonicalization_v1_dedup_passthrough_and_thinking_entry_inheritance() {
    let up = spawn_prod_mock_upstream().await;
    let mut cfg = MaskdConfig::default();
    // Upstream configured WITH trailing /v1 -> maskd must avoid /v1/v1 duplication!
    cfg.upstream.base_url = format!("http://{up}/v1");
    // Also attach explicit sub-prefixes alongside the default New API root routes
    cfg.routes.push(RouteConfig {
        name: "openai-sub".into(),
        prefix: "/openai".into(),
        upstream: None,
        protocol: None,
        policy: "default".into(),
    });
    cfg.routes.push(RouteConfig {
        name: "anthropic-sub".into(),
        prefix: "/anthropic".into(),
        upstream: None,
        protocol: Some(maskd_core::ProtocolKind::AnthropicMessages),
        policy: "default".into(),
    });
    let (proxy, _) = spawn_proxy_with(cfg, None).await;
    let client = reqwest::Client::new();

    // Omitted `/v1` on prefixed OpenAI route
    let c_resp = client
        .post(format!("http://{proxy}/openai/chat/completions"))
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"Phone 13800138000"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(c_resp.status(), 200);
    let cj: serde_json::Value = c_resp.json().await.unwrap();
    assert_eq!(
        cj["choices"][0]["message"]["content"].as_str().unwrap(),
        "Reply: Phone 13800138000"
    );

    let r_resp = client
        .post(format!("http://{proxy}/openai/responses"))
        .json(&serde_json::json!({
            "model": "gpt-4.1",
            "input": "Reach me at 13800138000"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_resp.status(), 200);
    let rj: serde_json::Value = r_resp.json().await.unwrap();
    assert_eq!(
        rj["output"][0]["content"][0]["text"].as_str().unwrap(),
        "Reach me at 13800138000"
    );

    // Sub-route passthrough `/openai/v1/models` and `/openai/models`
    let m1 = client
        .get(format!("http://{proxy}/openai/v1/models"))
        .send()
        .await
        .unwrap();
    assert_eq!(m1.status(), 200);
    assert_eq!(m1.headers().get("x-maskd-coverage").unwrap(), "bypass");

    let m2 = client
        .get(format!("http://{proxy}/openai/models"))
        .send()
        .await
        .unwrap();
    assert_eq!(m2.status(), 200);
    assert_eq!(m2.headers().get("x-maskd-coverage").unwrap(), "bypass");

    // Anthropic Turn 1: register secret ONLY in signed `thinking` block via Turn 1 prompt,
    // wait: Turn 1's response restores existing vault aliases OR if Turn 1 prompt contained the secret
    // only in `system`? No — in our test: Turn 1 masks `sk-thinking-only-999988887777` in Turn 1 user text
    // inside session `sess-think-inherit`, receives restored thinking block in Turn 1, then Turn 2 omits
    // the user text AND sends ONLY the signed thinking block -> verifies Turn 2 STILL has authorization!
    let t1 = client
        .post(format!("http://{proxy}/anthropic/v1/messages"))
        .header("x-maskd-session", "sess-think-inherit")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "messages": [{"role":"user","content":"Analyze sk-proj-ThinkingSecret999988887777"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t1.status(), 200);
    let t1_json: serde_json::Value = t1.json().await.unwrap();
    let restored_thinking = t1_json["content"][0].clone();
    assert_eq!(
        restored_thinking["thinking"].as_str().unwrap(),
        "Internal draft with sk-proj-ThinkingSecret999988887777"
    );

    // Turn 2: client passes ONLY `restored_thinking` + plain question (no secret in Turn 2 text!)
    let t2 = client
        .post(format!("http://{proxy}/anthropic/v1/messages"))
        .header("x-maskd-session", "sess-think-inherit")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                {"role":"assistant","content":[restored_thinking]},
                {"role":"user","content":"What did you write in thinking?"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t2.status(), 200);
    let t2_json: serde_json::Value = t2.json().await.unwrap();
    assert_eq!(
        t2_json["content"][0]["text"].as_str().unwrap(),
        "Thinking had sk-proj-ThinkingSecret999988887777"
    );
}

struct SlowBackend;
impl AsyncDetectorBackend for SlowBackend {
    fn name(&self) -> &'static str {
        "slow_mock"
    }
    fn detect_units<'a>(
        &'a self,
        _isolation_domain: &'a str,
        units: &'a [ScanUnit],
        _policy: &'a PolicyConfig,
        _queue_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = maskd_core::Result<OpfBatchOutput>> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            Ok(OpfBatchOutput {
                spans_per_unit: vec![Vec::new(); units.len()],
                ..Default::default()
            })
        })
    }
}

#[tokio::test]
async fn entity_actions_daily_quota_timeout_and_crash_recovery() {
    let up = spawn_prod_mock_upstream().await;
    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up}");
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;

    let mut pol_strict = PolicyConfig::default();
    pol_strict.entity_actions.insert(EntityCategory::Secret, EntityAction::Block);
    pol_strict.entity_actions.insert(EntityCategory::Phone, EntityAction::Redact);
    pol_strict.entity_actions.insert(EntityCategory::Email, EntityAction::Hash);
    cfg.policies.insert("strict".into(), pol_strict);

    let pol_quota = PolicyConfig {
        timeout_ms: 60,
        ..Default::default()
    };
    cfg.policies.insert("slow_pol".into(), pol_quota);

    let (proxy, st) = spawn_proxy_with(cfg, Some(Arc::new(SlowBackend))).await;
    let client = reqwest::Client::new();

    // Register key 1 with "strict" policy & daily quota = 26 (Turn 1 billed=9, Turn 2 billed=17 -> total 26 == 26)
    let (k1, h1) = st.vault.active_selector_fingerprint("sk-strict-quota").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: k1,
            key_hmac: h1,
            subject_id: "sub-strict".into(),
            label: "strict".into(),
            enabled: true,
            policy_name: "strict".into(),
            daily_token_quota: Some(26),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    // 1. EntityAction::Block on Secret -> 422 without raw secret in response body
    let blk = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-strict-quota")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"my key sk-proj-MustBlockSecret123456"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blk.status(), 422);
    let blk_txt = blk.text().await.unwrap();
    assert!(!blk_txt.contains("sk-proj-MustBlockSecret123456"));

    // 2. EntityAction::Redact (Phone) + EntityAction::Hash (Email) (consumes >5 quota units)
    let act = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-strict-quota")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"Call 13800138000 or mail alice@corp.example today for long enough bytes"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(act.status(), 200);
    let aj: serde_json::Value = act.json().await.unwrap();
    let reply = aj["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(reply.contains("[REDACTED_PHONE]"), "got: {reply}");
    assert!(reply.contains("[EMAIL_#"), "got: {reply}");

    // 3. Daily quota exhausted -> 429 + Retry-After
    let q_err = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-strict-quota")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"another request"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(q_err.status(), 429);
    assert_eq!(q_err.headers().get("retry-after").unwrap(), "60");

    // 4. OPF timeout enforcement -> 503 maskd_detect_timeout
    let (k2, h2) = st.vault.active_selector_fingerprint("sk-slow").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: k2,
            key_hmac: h2,
            subject_id: "sub-slow".into(),
            label: "slow".into(),
            enabled: true,
            policy_name: "slow_pol".into(),
            daily_token_quota: None,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let mut cfg_slow = (**st.config.load()).clone();
    cfg_slow.policies.get_mut("slow_pol").unwrap().enable_opf = true;
    st.config.store(st.prepare_config(cfg_slow).unwrap());

    let t_err = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-slow")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"slow opf"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(t_err.status(), 503);
    assert!(t_err.text().await.unwrap().contains("maskd_detect_timeout"));

    // 5. Crash recovery: stale `'prepared'` rows in `requests` -> `'outcome_unknown'`
    let stale_req_id = Uuid::new_v4();
    let sess = st
        .vault
        .open_session("sub-c", "up", "crash-sess", 3600, 7200)
        .await
        .unwrap();
    st.store
        .commit_request_and_entries(maskd_store::RequestCommitInput {
            request_id: stale_req_id,
            session_id: sess.session_id,
            session_generation: sess.generation,
            subject_id: "sub-c".into(),
            protocol: "openai_chat".into(),
            config_revision: 1,
            manifest_digest: [1u8; 32],
            scanned_text_bytes: 10,
            opaque_bytes: 0,
            media_bytes: 0,
            external_ref_count: 0,
            coverage_status: "checked".into(),
            new_entries: vec![],
            authorized_existing_entry_ids: vec![],
            renew_idle_ttl_secs: 3600,
        })
        .await
        .unwrap();
    let rec_n = st.store.recover_incomplete_requests().await.unwrap();
    assert!(rec_n >= 1);
    let diag = st.store.get_request_diag(stale_req_id).await.unwrap().unwrap();
    assert_eq!(diag.outcome, RequestOutcome::OutcomeUnknown);

    // 6. Prometheus metrics registry check
    let mut prom = String::new();
    prometheus_client::encoding::text::encode(&mut prom, &st.metrics.registry).unwrap();
    assert!(prom.contains("maskd_requests_total"));
    assert!(prom.contains("maskd_redactions_total"));
}

#[tokio::test]
async fn ws_headers_forwarding_and_stream_permit_lifecycle() {
    let up = spawn_prod_mock_upstream().await;
    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up}");
    cfg.limits.max_active_response_streams = 1;
    cfg.routes.push(RouteConfig {
        name: "ws".into(),
        prefix: "/ws".into(),
        upstream: None,
        protocol: Some(maskd_core::ProtocolKind::OpenAiResponsesWs),
        policy: "default".into(),
    });
    let (proxy, _) = spawn_proxy_with(cfg, None).await;

    let mut req1 = format!("ws://{proxy}/v1/responses")
        .into_client_request()
        .unwrap();
    req1.headers_mut().insert("x-api-key", "sk-ws-1".parse().unwrap());
    req1.headers_mut().insert("openai-beta", "responses=v1".parse().unwrap());
    let (mut ws1, _) = tokio_tungstenite::connect_async(req1).await.unwrap();

    // Send response.create with HOLD_STREAM so active permit stays occupied
    let hold_ev = serde_json::json!({
        "type": "response.create",
        "stream_id": "s1",
        "input": "HOLD_STREAM secret 13800138000"
    });
    ws1.send(TungMsg::Text(hold_ev.to_string().into())).await.unwrap();
    let f1 = ws1.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(f1.contains("response.created"));

    // Connect 2nd WS and attempt response.create -> rejected due to max_active_response_streams = 1
    let mut req2 = format!("ws://{proxy}/v1/responses")
        .into_client_request()
        .unwrap();
    req2.headers_mut().insert("x-api-key", "sk-ws-1".parse().unwrap());
    req2.headers_mut().insert("openai-beta", "responses=v1".parse().unwrap());
    let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();

    let fast_ev = serde_json::json!({
        "type": "response.create",
        "stream_id": "s2",
        "input": "hello"
    });
    ws2.send(TungMsg::Text(fast_ev.to_string().into())).await.unwrap();
    let rej = ws2.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(rej.contains("maskd_active_streams_exhausted"), "got: {rej}");

    // Complete WS1 stream via cancel -> releases permit -> WS2 now succeeds!
    ws1.send(TungMsg::Text(r#"{"type":"response.cancel"}"#.into())).await.unwrap();
    let done1 = ws1.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(done1.contains("response.completed"));
    tokio::time::sleep(Duration::from_millis(30)).await;

    ws2.send(TungMsg::Text(fast_ev.to_string().into())).await.unwrap();
    let ok2 = ws2.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(ok2.contains("response.created"), "got: {ok2}");
}

struct MultiWindowMockBackend;
impl AsyncDetectorBackend for MultiWindowMockBackend {
    fn name(&self) -> &'static str {
        "multi_window_mock"
    }
    fn detect_units<'a>(
        &'a self,
        _isolation_domain: &'a str,
        units: &'a [ScanUnit],
        _policy: &'a PolicyConfig,
        _queue_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = maskd_core::Result<OpfBatchOutput>> + Send + 'a>> {
        Box::pin(async move {
            // Simulates steady multi-window progress (~200ms across >=7 windows)
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(OpfBatchOutput {
                spans_per_unit: vec![Vec::new(); units.len()],
                ..Default::default()
            })
        })
    }
}

#[tokio::test]
async fn multi_window_long_context_scales_timeout_without_25k_wall() {
    let up = spawn_prod_mock_upstream().await;
    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up}");
    let pol = PolicyConfig {
        enable_opf: true,
        timeout_ms: 100, // 100ms per-window budget (< 200ms flat, but >=7 windows = 700ms+)
        ..Default::default()
    };
    cfg.policies.insert("default".into(), pol);

    let (proxy, _) = spawn_proxy_with(cfg, Some(Arc::new(MultiWindowMockBackend))).await;
    let client = reqwest::Client::new();

    // 40 KiB long-context prompt -> est_windows = (40960 / 6144) + 1 = 7 windows (700ms ceiling)
    let mut big_text = "Confidential phone 13800138000 ".to_string();
    while big_text.len() < 40 * 1024 {
        big_text.push_str("long context code log analysis text segment ");
    }

    let resp = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content": big_text}]
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let txt = resp.text().await.unwrap();
    assert_eq!(status, 200, "unexpected status {status}: {txt}");
    let body: serde_json::Value = serde_json::from_str(&txt).unwrap();
    let content = body["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(content.contains("13800138000"));
}

#[tokio::test]
async fn new_api_style_shared_prefix_coexisting_endpoints_dispatch_independently() {
    // Spawn 3 distinct mock upstreams (OpenAI, Anthropic, Gemini) sharing the single root prefix `/`.
    let openai_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|Json(body): Json<serde_json::Value>| async move {
                let txt = body["messages"][0]["content"].as_str().unwrap_or("");
                assert!(!txt.contains("13800138000"));
                Json(serde_json::json!({
                    "id": "chat-shared",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": format!("openai:{txt}")}}]
                }))
            }),
        )
        .route(
            "/v1/responses",
            post(|Json(body): Json<serde_json::Value>| async move {
                let txt = body["input"].as_str().unwrap_or("");
                assert!(!txt.contains("13800138000"));
                Json(serde_json::json!({
                    "id": "resp-shared",
                    "output": [{"type": "message", "content": [{"type": "output_text", "text": format!("responses:{txt}")}]}]
                }))
            }),
        )
        .route(
            "/v1/models",
            get(|| async { Json(serde_json::json!({"object": "list", "source": "openai", "data": []})) }),
        );
    let openai_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let openai_addr = openai_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(openai_listener, openai_app).await.unwrap(); });

    let anthropic_app = Router::new().route(
        "/v1/messages",
        post(|Json(body): Json<serde_json::Value>| async move {
            let txt = body["messages"][0]["content"].as_str().unwrap_or("");
            assert!(!txt.contains("13800138000"));
            Json(serde_json::json!({
                "id": "msg-shared",
                "type": "message",
                "content": [{"type": "text", "text": format!("anthropic:{txt}")}]
            }))
        }),
    );
    let anthropic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anthropic_addr = anthropic_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(anthropic_listener, anthropic_app).await.unwrap(); });

    let gemini_app = Router::new()
        .route(
            "/v1beta/models/{model_action}",
            post(|Json(body): Json<serde_json::Value>| async move {
                let txt = body["contents"][0]["parts"][0]["text"].as_str().unwrap_or("");
                assert!(!txt.contains("13800138000"));
                Json(serde_json::json!({
                    "candidates": [{"content": {"role": "model", "parts": [{"text": format!("gemini-v1beta:{txt}")}]}}]
                }))
            }),
        )
        .route(
            "/v1/models/{model_action}",
            post(|Json(body): Json<serde_json::Value>| async move {
                let txt = body["contents"][0]["parts"][0]["text"].as_str().unwrap_or("");
                assert!(!txt.contains("13800138000"));
                Json(serde_json::json!({
                    "candidates": [{"content": {"role": "model", "parts": [{"text": format!("gemini-v1:{txt}")}]}}]
                }))
            }),
        )
        .route(
            "/v1beta/models",
            get(|| async { Json(serde_json::json!({"source": "gemini", "models": []})) }),
        );
    let gemini_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gemini_addr = gemini_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(gemini_listener, gemini_app).await.unwrap(); });

    let cfg = MaskdConfig {
        routes: vec![
            RouteConfig {
                name: "anthropic".into(),
                prefix: "/".into(),
                upstream: Some(format!("http://{anthropic_addr}")),
                protocol: Some(maskd_core::ProtocolKind::AnthropicMessages),
                policy: "default".into(),
            },
            RouteConfig {
                name: "openai-chat".into(),
                prefix: "/".into(),
                upstream: Some(format!("http://{openai_addr}")),
                protocol: Some(maskd_core::ProtocolKind::OpenAiChat),
                policy: "default".into(),
            },
            RouteConfig {
                name: "openai-responses".into(),
                prefix: "/".into(),
                upstream: Some(format!("http://{openai_addr}")),
                protocol: Some(maskd_core::ProtocolKind::OpenAiResponses),
                policy: "default".into(),
            },
            RouteConfig {
                name: "gemini".into(),
                prefix: "/".into(),
                upstream: Some(format!("http://{gemini_addr}")),
                protocol: Some(maskd_core::ProtocolKind::GeminiNative),
                policy: "default".into(),
            },
        ],
        ..Default::default()
    };
    cfg.validate().unwrap();

    let (proxy, _) = spawn_proxy_with(cfg, None).await;
    let client = reqwest::Client::new();

    // 1. OpenAI Chat on shared root `/`
    let chat: serde_json::Value = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .json(&serde_json::json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "Call 13800138000"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chat["choices"][0]["message"]["content"], "openai:Call 13800138000");

    // 2. OpenAI Responses on shared root `/`
    let resp: serde_json::Value = client
        .post(format!("http://{proxy}/v1/responses"))
        .json(&serde_json::json!({"model": "gpt-5", "input": "Call 13800138000"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["output"][0]["content"][0]["text"], "responses:Call 13800138000");

    // 3. Anthropic Messages on shared root `/`
    let ant: serde_json::Value = client
        .post(format!("http://{proxy}/v1/messages"))
        .json(&serde_json::json!({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "Call 13800138000"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ant["content"][0]["text"], "anthropic:Call 13800138000");

    // 4. Gemini Native (/v1beta/models/... AND /v1/models/...) on shared root `/`
    let gem_beta: serde_json::Value = client
        .post(format!("http://{proxy}/v1beta/models/gemini-2.5-pro:generateContent"))
        .json(&serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "Call 13800138000"}]}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gem_beta["candidates"][0]["content"]["parts"][0]["text"], "gemini-v1beta:Call 13800138000");

    let gem_v1: serde_json::Value = client
        .post(format!("http://{proxy}/v1/models/gemini-2.5-pro:generateContent"))
        .json(&serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "Call 13800138000"}]}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gem_v1["candidates"][0]["content"]["parts"][0]["text"], "gemini-v1:Call 13800138000");

    // 5. Passthrough models lists route to respective upstream families
    let m_openai: serde_json::Value = client
        .get(format!("http://{proxy}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_openai["source"], "openai");

    let m_gemini: serde_json::Value = client
        .get(format!("http://{proxy}/v1beta/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_gemini["source"], "gemini");

    // 6. Unknown route on shared `/` still fails closed with 403
    let unknown = client
        .post(format!("http://{proxy}/v1/not-an-llm-endpoint"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 403);
}
