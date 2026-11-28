use axum::{
    body::Body,
    extract::ws::{Message as WsMsg, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use maskd_core::{
    DispatchBarrierPair, KeySelectionMode, MaskdConfig, RouteConfig, StoreConfig, StoreKind,
};
use maskd_crypto::MasterKeyring;
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::VaultService;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

async fn spawn_mock_upstream() -> SocketAddr {
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_chat))
        .route("/v1/responses", post(mock_openai_responses).get(mock_openai_ws))
        .route("/v1/messages", post(mock_anthropic_messages))
        .route("/v1/messages/count_tokens", post(mock_anthropic_count))
        .route("/v1/models", get(|| async { Json(serde_json::json!({"data":[]})) }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn mock_openai_chat(headers: HeaderMap, Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    assert!(headers["host"].to_str().unwrap().starts_with("mock-upstream.invalid:"));
    let (ip, forwarded) = if headers.contains_key("x-expect-bypass") {
        ("198.51.100.61", "for=198.51.100.61")
    } else {
        ("2001:db8::61", "for=\"[2001:db8::61]\"")
    };
    assert_eq!(headers["x-forwarded-for"], ip);
    assert_eq!(headers["x-real-ip"], ip);
    assert_eq!(headers["forwarded"], forwarded);
    assert!(!headers.contains_key("cf-connecting-ip"));
    // Assert internal maskd headers stripped!
    assert!(headers.get("x-maskd-session").is_none());
    assert!(headers.get("x-privacy-session").is_none());

    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let user_text = body["messages"][0]["content"].as_str().unwrap_or("");
    // Upstream must NEVER see raw secret!
    if headers.get("x-expect-bypass").is_none() {
        assert!(!user_text.contains("sk-ant-real999999999999"));
        assert!(!user_text.contains("13800138000"));
    }

    if !stream {
        return Json(serde_json::json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": format!("Echo: {user_text}")
                }
            }]
        }))
        .into_response();
    }

    // Stream SSE chunks splitting placeholders right in the middle + tool_calls with escaped JSON!
    let msg_parts: Vec<String> = user_text
        .as_bytes()
        .chunks(5)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();

    // Find alias in user_text if present to echo inside tool_call arguments
    let alias = user_text
        .split_whitespace()
        .find(|w| w.starts_with("__MASKD_"))
        .unwrap_or("none")
        .to_string();

    let mut sse_chunks = Vec::new();
    for p in msg_parts {
        let ev = serde_json::json!({
            "id": "c1",
            "choices": [{"index": 0, "delta": {"content": p}}]
        });
        sse_chunks.push(format!("data: {ev}\n\n"));
    }
    let half = alias.len() / 2;
    let arg1 = format!("{{\"token\":\"{}", &alias[..half]);
    let arg2 = format!("{}\"}}", &alias[half..]);
    let tc1 = serde_json::json!({
        "id": "c1",
        "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"name": "save_cfg", "arguments": arg1}}]}}]
    });
    let tc2 = serde_json::json!({
        "id": "c1",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arg2}}]}}]
    });
    sse_chunks.push(format!("data: {tc1}\n\n"));
    sse_chunks.push(format!("data: {tc2}\n\n"));
    sse_chunks.push("data: [DONE]\n\n".to_string());

    let raw_stream = sse_chunks.join("");
    let stream_iter = raw_stream
        .into_bytes()
        .chunks(3)
        .map(|c| Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(c)))
        .collect::<Vec<_>>();

    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures_util::stream::iter(stream_iter)))
        .unwrap()
}

async fn mock_openai_responses(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let input_txt = body["input"].as_str().unwrap_or("");
    assert!(!input_txt.contains("13800138000"));
    let prev = body.get("previous_response_id").and_then(|v| v.as_str());
    let resp_id = if prev.is_some() { "resp_turn2" } else { "resp_turn1" };
    Json(serde_json::json!({
        "id": resp_id,
        "object": "response",
        "output": [{
            "type": "message",
            "content": [{"type": "output_text", "text": format!("RespEcho({resp_id}): {input_txt}")}]
        }]
    }))
}

async fn mock_openai_ws(headers: HeaderMap, ws: WebSocketUpgrade) -> impl IntoResponse {
    assert!(headers["host"].to_str().unwrap().starts_with("mock-upstream.invalid:"));
    assert_eq!(headers["x-forwarded-for"], "198.51.100.62");
    assert_eq!(headers["x-real-ip"], "198.51.100.62");
    assert_eq!(headers["forwarded"], "for=198.51.100.62");
    ws.on_upgrade(|mut sock| async move {
        let mut last_alias = String::new();
        while let Some(Ok(WsMsg::Text(txt))) = sock.next().await {
            let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
            let ev_type = v["type"].as_str().unwrap_or("");
            if ev_type == "response.create" {
                let inp = v["input"].as_str().unwrap_or("");
                assert!(!inp.contains("sk-proj-wssecret1234567890"));
                if let Some(a) = inp.split_whitespace().find(|w| w.starts_with("__MASKD_")) {
                    last_alias = a.to_string();
                }
                let created = serde_json::json!({
                    "type": "response.created",
                    "stream_id": v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("default"),
                    "response": {"id": "ws_resp_1"}
                });
                let _ = sock.send(WsMsg::Text(created.to_string().into())).await;
                let delta = serde_json::json!({
                    "type": "response.output_text.delta",
                    "stream_id": v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("default"),
                    "item_id": "item_1",
                    "content_index": 0,
                    "delta": format!("WS working on {last_alias}")
                });
                let _ = sock.send(WsMsg::Text(delta.to_string().into())).await;
            } else if ev_type == "response.steer" {
                let target = v["previous_response_id"].as_str().unwrap();
                let steer_inp = v["input"].as_str().unwrap_or("");
                assert!(!steer_inp.contains("13911112222"));
                let acc = serde_json::json!({
                    "type": "response.steer.accepted",
                    "previous_response_id": target
                });
                let _ = sock.send(WsMsg::Text(acc.to_string().into())).await;
                let inc = serde_json::json!({
                    "type": "response.incomplete",
                    "response": {"id": target, "incomplete_details": {"reason": "steered"}}
                });
                let _ = sock.send(WsMsg::Text(inc.to_string().into())).await;
                let created2 = serde_json::json!({
                    "type": "response.created",
                    "response": {"id": "ws_resp_2", "previous_response_id": target}
                });
                let _ = sock.send(WsMsg::Text(created2.to_string().into())).await;
                let done2 = serde_json::json!({
                    "type": "response.completed",
                    "response": {
                        "id": "ws_resp_2",
                        "output": [{"type":"message","content":[{"type":"output_text","text": format!("Steered: {steer_inp} prev={last_alias}")}]}]
                    }
                });
                let _ = sock.send(WsMsg::Text(done2.to_string().into())).await;
            }
        }
    })
}

async fn mock_anthropic_messages(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    // Verify cache_control preserved on system block
    if let Some(sys) = body.get("system").and_then(|s| s.as_array()) {
        assert_eq!(sys[0]["cache_control"]["type"].as_str(), Some("ephemeral"));
    }
    let msgs = body["messages"].as_array().unwrap();
    // If client replayed a thinking block, verify upstream receives the MASKED thinking text matching signature!
    for m in msgs {
        if let Some(arr) = m["content"].as_array() {
            for blk in arr {
                if blk["type"].as_str() == Some("thinking") && blk["signature"].as_str() == Some("sig-valid-1") {
                    let th = blk["thinking"].as_str().unwrap();
                    assert!(!th.contains("13800138000"), "upstream received unmasked thinking text!");
                }
            }
        }
    }

    let first_txt = msgs[0]["content"].as_str().unwrap_or("");
    assert!(!first_txt.contains("13800138000"));
    Json(serde_json::json!({
        "id": "msg_1",
        "type": "message",
        "content": [
            {"type": "thinking", "thinking": format!("Thought about {first_txt}"), "signature": "sig-valid-1"},
            {"type": "text", "text": format!("Reply: {first_txt}")}
        ]
    }))
}

async fn mock_anthropic_count(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let txt = body["messages"][0]["content"].as_str().unwrap_or("");
    assert!(!txt.contains("13800138000"));
    Json(serde_json::json!({"input_tokens": 42}))
}

async fn spawn_maskd_proxy(upstream: SocketAddr, selection: KeySelectionMode) -> (SocketAddr, maskd_proxy::ProxyState) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://mock-upstream.invalid:{}", upstream.port());
    cfg.upstream.resolve.insert("mock-upstream.invalid".into(), upstream.ip());
    cfg.upstream.forward_client_ip = true;
    cfg.upstream.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap(), "192.0.2.0/24".parse().unwrap()];
    cfg.privacy.selection = selection;
    cfg.routes = vec![RouteConfig {
        name: "root".into(),
        prefix: "/gw".into(),
        upstream: None,
        protocol: None,
        policy: "default".into(),
    }];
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
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "e2e-test-master-key");
    let barrier = DispatchBarrierPair::new_random([0x55u8; 32]);
    let vault = Arc::new(
        VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        )
        .with_executable_restore_policy(
            maskd_core::ExecutableRestorePolicy::AllowAll,
            vec![],
            true,
            64,
        ),
    );
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(DetectionPipeline::new(dict, None));
    let state = maskd_proxy::ProxyState::new(cfg, store, vault, pipeline, barrier.verifier()).unwrap();

    let app = maskd_proxy::build_proxy_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _dir = dir;
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    (addr, state)
}

#[tokio::test]
async fn e2e_openai_chat_sse_tool_json_escaping_and_allowlist_bypass() {
    let up = spawn_mock_upstream().await;
    let (proxy, st) = spawn_maskd_proxy(up, KeySelectionMode::KeyAllowlist).await;

    // Register one protected API key
    let (kid, khmac) = st.vault.active_selector_fingerprint("sk-protected-1").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: khmac,
            subject_id: "tenant-alpha".into(),
            label: "alpha".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: None,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. Unselected key takes zero-copy bypass fast path
    let bypass_resp = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-unlisted-bypass")
        .header("x-expect-bypass", "1")
        .header("x-forwarded-for", "203.0.113.99, 198.51.100.61")
        .header("x-forwarded-for", "192.0.2.5")
        .header("cf-connecting-ip", "203.0.113.99")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "raw 13800138000"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bypass_resp.status(), 200);
    assert_eq!(bypass_resp.headers().get("x-maskd-coverage").unwrap(), "bypass");

    // 2. Protected key masks & streams SSE restoring split placeholders + JSON-escaped tool_call secret!
    let secret_with_quotes = "sk-ant-real999999999999";
    let sse_resp = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer sk-protected-1")
        .header("x-maskd-session", "chat-sse-1")
        .header("x-forwarded-for", "[2001:db8::61]:1234, 192.0.2.5")
        .header("x-real-ip", "203.0.113.99")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": format!("phone 13800138000 key {secret_with_quotes}")}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let body = sse_resp.text().await.unwrap();
    assert!(body.contains("13800138000"), "SSE did not restore phone: {body}");
    assert!(body.contains(secret_with_quotes), "SSE tool_calls did not restore secret: {body}");
    assert!(!body.contains("__MASKD_"), "Leftover alias in SSE output: {body}");

    // 3. Unknown path -> fail-closed 403
    let bad = client
        .post(format!("http://{proxy}/unknown/path"))
        .header("authorization", "Bearer sk-protected-1")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 403);
}

#[tokio::test]
async fn e2e_responses_http_ws_steering_and_anthropic_thinking_replay() {
    let up = spawn_mock_upstream().await;
    let (proxy, _) = spawn_maskd_proxy(up, KeySelectionMode::All).await;
    let client = reqwest::Client::new();

    // 1. OpenAI Responses HTTP turn 1 + turn 2 lineage inheritance + background:true 400
    let bg_err = client
        .post(format!("http://{proxy}/v1/responses"))
        .json(&serde_json::json!({"model": "gpt-5", "background": true, "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bg_err.status(), 400);

    let r1: serde_json::Value = client
        .post(format!("http://{proxy}/v1/responses"))
        .header("x-maskd-session", "resp-s1")
        .json(&serde_json::json!({"model": "gpt-5", "input": "Call 13800138000"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["id"], "resp_turn1");
    assert!(r1["output"][0]["content"][0]["text"].as_str().unwrap().contains("13800138000"));

    // Turn 2 with previous_response_id
    let r2: serde_json::Value = client
        .post(format!("http://{proxy}/v1/responses"))
        .header("x-maskd-session", "resp-s1")
        .json(&serde_json::json!({"model": "gpt-5", "previous_response_id": "resp_turn1", "input": "Repeat"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["id"], "resp_turn2");

    // 2. OpenAI Responses WebSocket create + mid-turn steering
    let mut request = format!("ws://{proxy}/v1/responses").into_client_request().unwrap();
    request.headers_mut().insert(
        "x-forwarded-for",
        "203.0.113.99, 198.51.100.62, 192.0.2.5".parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .unwrap();
    ws.send(TungMsg::Text(
        serde_json::json!({
            "type": "response.create",
            "stream_id": "s1",
            "input": "Use sk-proj-wssecret1234567890"
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let f1 = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(f1.contains("ws_resp_1"));
    let f2 = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(f2.contains("sk-proj-wssecret1234567890"), "WS failed restore: {f2}");

    ws.send(TungMsg::Text(
        serde_json::json!({
            "type": "response.steer",
            "previous_response_id": "ws_resp_1",
            "input": "Also call 13911112222"
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let mut saw_steered_completed = false;
    for _ in 0..4 {
        let msg = ws.next().await.unwrap().unwrap().into_text().unwrap();
        if msg.contains("response.completed") {
            assert!(msg.contains("13911112222"));
            assert!(msg.contains("sk-proj-wssecret1234567890"), "Steered completion did not inherit parent alias: {msg}");
            saw_steered_completed = true;
            break;
        }
    }
    assert!(saw_steered_completed);

    // 3. Anthropic Messages + thinking signature replay + count_tokens
    let a1: serde_json::Value = client
        .post(format!("http://{proxy}/v1/messages"))
        .header("x-api-key", "ant-key-1")
        .header("x-maskd-session", "ant-s1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "system": [{"type": "text", "text": "System", "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": "My phone 13800138000"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let restored_thinking = a1["content"][0]["thinking"].as_str().unwrap();
    assert!(restored_thinking.contains("13800138000"));

    // Replay client-restored thinking block back -> proxy must swap back masked upstream version for signature validity!
    let a2_resp = client
        .post(format!("http://{proxy}/v1/messages"))
        .header("x-api-key", "ant-key-1")
        .header("x-maskd-session", "ant-s1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                {"role": "user", "content": "My phone 13800138000"},
                {"role": "assistant", "content": a1["content"]},
                {"role": "user", "content": "Thanks"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(a2_resp.status(), 200);

    // Count tokens
    let ct: serde_json::Value = client
        .post(format!("http://{proxy}/v1/messages/count_tokens"))
        .header("x-api-key", "ant-key-1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "messages": [{"role": "user", "content": "My phone 13800138000"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ct["input_tokens"], 42);
}
