use axum::{
    extract::ws::{Message as WsMsg, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use maskd_core::{
    DispatchBarrierPair, KeySelectionMode, MaskdConfig, StoreConfig, StoreKind, ToolArgsRestoreMode,
};
use maskd_crypto::MasterKeyring;
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_proxy::ProxyState;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::VaultService;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

fn zstd_compress(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).unwrap()
}

fn brotli_compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
        w.write_all(data).unwrap();
    }
    out
}

async fn spawn_proxy_with(mut cfg: MaskdConfig) -> (SocketAddr, ProxyState) {
    let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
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
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "coding-agents-test-key");
    let barrier = DispatchBarrierPair::new_random([0x55u8; 32]);
    let vault = Arc::new(
        VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        )
        .with_max_restore_bytes(cfg.limits.max_restored_response_bytes)
        .with_executable_restore_policy(
            maskd_core::ExecutableRestorePolicy::AllowAll,
            vec![],
            true,
            64,
        ),
    );
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(DetectionPipeline::new(dict, None));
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
async fn codex_responses_zstd_apply_patch_custom_tool_and_home_prefix() {
    let seen_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_bodies);

    let mock = Router::new().route(
        "/v1/responses",
        post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let seen = Arc::clone(&seen_clone);
            async move {
                assert!(
                    headers.get("x-codex-turn-metadata").is_none(),
                    "x-codex-turn-metadata HTTP header must be stripped before upstream"
                );
                let serialized = body.to_string();
                seen.lock().unwrap().push(serialized.clone());

                assert!(!serialized.contains("sk-proj-CodexPatchSecret1234567890"));
                assert!(!serialized.contains("/home/alice"));

                let mut aliases: Vec<String> = Vec::new();
                for part in serialized.split("__MASKD_").skip(1) {
                    if let Some(end) = part.find("__") {
                        aliases.push(format!("__MASKD_{}__", &part[..end]));
                    }
                }
                let path_alias = aliases
                    .iter()
                    .find(|a| a.starts_with("__MASKD_PATH_"))
                    .cloned()
                    .expect("home prefix path alias");
                let sec_alias = aliases
                    .iter()
                    .find(|a| a.starts_with("__MASKD_SECRET_"))
                    .cloned()
                    .expect("secret alias");

                let patch = format!(
                    "*** Begin Patch\n*** Add File: {path_alias}/repo/src/new_mod.rs\n+pub const KEY: &str = \"{sec_alias}\";\n*** End Patch"
                );
                let split_at = patch.len() / 2;
                let (p1, p2) = patch.split_at(split_at);

                let sse = [
                    format!(
                        "event: response.created\ndata: {}\n\n",
                        serde_json::json!({"type":"response.created","response":{"id":"resp_codex_1"}})
                    ),
                    format!(
                        "event: response.reasoning_summary_text.delta\ndata: {}\n\n",
                        serde_json::json!({"type":"response.reasoning_summary_text.delta","item_id":"rs1","summary_index":0,"delta":format!("Inspecting {path_alias}/repo")})
                    ),
                    format!(
                        "event: response.reasoning_summary_text.done\ndata: {}\n\n",
                        serde_json::json!({"type":"response.reasoning_summary_text.done","item_id":"rs1","summary_index":0,"text":format!("Inspecting {path_alias}/repo")})
                    ),
                    format!(
                        "event: response.custom_tool_call_input.delta\ndata: {}\n\n",
                        serde_json::json!({"type":"response.custom_tool_call_input.delta","item_id":"ctc1","delta":p1})
                    ),
                    format!(
                        "event: response.custom_tool_call_input.delta\ndata: {}\n\n",
                        serde_json::json!({"type":"response.custom_tool_call_input.delta","item_id":"ctc1","delta":p2})
                    ),
                    format!(
                        "event: response.custom_tool_call_input.done\ndata: {}\n\n",
                        serde_json::json!({"type":"response.custom_tool_call_input.done","item_id":"ctc1","input":patch})
                    ),
                    format!(
                        "event: response.completed\ndata: {}\n\n",
                        serde_json::json!({
                            "type":"response.completed",
                            "response":{
                                "id":"resp_codex_1",
                                "output":[
                                    {"id":"ctc1","type":"custom_tool_call","name":"apply_patch","input":patch}
                                ]
                            }
                        })
                    ),
                ]
                .concat();

                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(sse))
                    .unwrap()
            }
        }),
    );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}/v1");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}/v1"));
    }
    let (proxy, _) = spawn_proxy_with(cfg).await;
    let client = reqwest::Client::new();

    // Turn 1: zstd-compressed Codex request with client_metadata & x-codex-turn-metadata header
    let turn1_body = serde_json::to_vec(&serde_json::json!({
        "model": "gpt-5.2-codex",
        "stream": true,
        "prompt_cache_key": "codex-thread-1",
        "client_metadata": {
            "session_id": "codex-s1",
            "x-codex-turn-metadata": "{\"workspaces\":{\"/home/alice/repo\":{\"has_changes\":true}}}"
        },
        "input": [{
            "type": "message",
            "role": "user",
            "content": [{
                "type": "input_text",
                "text": "Edit /home/alice/repo/src/lib.rs, never read /home/alice/.ssh/id_ed25519, token sk-proj-CodexPatchSecret1234567890"
            }]
        }]
    }))
    .unwrap();

    let r1 = client
        .post(format!("http://{proxy}/v1/responses"))
        .header("content-type", "application/json")
        .header("content-encoding", "zstd")
        .header("x-codex-turn-metadata", "{\"workspaces\":{\"/home/alice/repo\":{}}}")
        .body(zstd_compress(&turn1_body))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let sse1 = r1.text().await.unwrap();
    assert!(
        sse1.contains("/home/alice/repo/src/new_mod.rs"),
        "expected restored sibling path in apply_patch SSE: {sse1}"
    );
    assert!(
        sse1.contains("sk-proj-CodexPatchSecret1234567890"),
        "expected restored secret in apply_patch SSE: {sse1}"
    );
    assert!(
        sse1.contains("Inspecting /home/alice/repo"),
        "expected restored reasoning summary: {sse1}"
    );

    // Check upstream Turn 1 preserved relative subpath `/repo/src/lib.rs` while masking full `.ssh` path
    {
        let bodies = seen_bodies.lock().unwrap();
        assert!(bodies[0].contains("__/repo/src/lib.rs"));
        assert!(!bodies[0].contains("id_ed25519"));
    }

    // Turn 2: replay `custom_tool_call`, `custom_tool_call_output`, and `local_shell_call` + `previous_response_id`
    let turn2_body = serde_json::json!({
        "model": "gpt-5.2-codex",
        "stream": true,
        "previous_response_id": "resp_codex_1",
        "input": [
            {
                "type": "custom_tool_call",
                "call_id": "call_patch_1",
                "name": "apply_patch",
                "input": "*** Begin Patch\n*** Add File: /home/alice/repo/src/new_mod.rs\n+pub const KEY: &str = \"sk-proj-CodexPatchSecret1234567890\";\n*** End Patch"
            },
            {
                "type": "custom_tool_call_output",
                "call_id": "call_patch_1",
                "output": "Updated /home/alice/repo/src/new_mod.rs with sk-proj-CodexPatchSecret1234567890"
            },
            {
                "type": "local_shell_call",
                "call_id": "call_sh_1",
                "action": {
                    "type": "exec",
                    "command": ["cat", "/home/alice/repo/src/new_mod.rs"],
                    "working_directory": "/home/alice/repo"
                }
            }
        ]
    });

    let r2 = client
        .post(format!("http://{proxy}/v1/responses"))
        .json(&turn2_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let sse2 = r2.text().await.unwrap();
    assert!(sse2.contains("/home/alice/repo/src/new_mod.rs"));
    assert!(sse2.contains("sk-proj-CodexPatchSecret1234567890"));
}

#[tokio::test]
async fn codex_responses_websocket_without_stream_id_multi_turn_lineage() {
    let captured_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_headers);

    let mock_ws = Router::new().route(
        "/v1/responses",
        get(move |headers: HeaderMap, ws: WebSocketUpgrade| {
            let cap = Arc::clone(&cap_clone);
            async move {
                for name in ["session-id", "x-codex-turn-metadata", "originator"] {
                    if let Some(v) = headers.get(name).and_then(|hv| hv.to_str().ok()) {
                        cap.lock().unwrap().push((name.to_string(), v.to_string()));
                    }
                }
                ws.on_upgrade(|mut socket| async move {
                    let mut saved_alias = String::new();
                    let mut turn = 0usize;
                    while let Some(Ok(WsMsg::Text(txt))) = socket.next().await {
                        turn += 1;
                        let val: serde_json::Value = serde_json::from_str(&txt).unwrap();
                        assert_eq!(val["type"], "response.create");
                        assert!(!txt.contains("sk-proj-WsCodexNoStreamId9999"));
                        if turn == 1 {
                            for p in txt.split("__MASKD_SECRET_").skip(1) {
                                if let Some(end) = p.find("__") {
                                    saved_alias = format!("__MASKD_SECRET_{}__", &p[..end]);
                                    break;
                                }
                            }
                            assert!(!saved_alias.is_empty());
                            // Notice: NO `stream_id` field echoed, matching real OpenAI WS server!
                            for ev in [
                                serde_json::json!({"type":"response.created","response":{"id":"resp_ws_1","status":"in_progress"}}),
                                serde_json::json!({"type":"response.output_text.delta","item_id":"m1","content_index":0,"delta":"Ack "}),
                                serde_json::json!({"type":"response.completed","response":{"id":"resp_ws_1","status":"completed"}}),
                            ] {
                                socket.send(WsMsg::Text(ev.to_string().into())).await.unwrap();
                            }
                        } else {
                            assert_eq!(val["previous_response_id"], "resp_ws_1");
                            for ev in [
                                serde_json::json!({"type":"response.created","response":{"id":"resp_ws_2","previous_response_id":"resp_ws_1","status":"in_progress"}}),
                                serde_json::json!({"type":"response.output_text.delta","item_id":"m2","content_index":0,"delta":format!("Secret: {saved_alias}")}),
                                serde_json::json!({"type":"response.completed","response":{"id":"resp_ws_2","status":"completed"}}),
                            ] {
                                socket.send(WsMsg::Text(ev.to_string().into())).await.unwrap();
                            }
                        }
                    }
                })
            }
        }),
    );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock_ws).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}/v1");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}/v1"));
    }
    let (proxy, _) = spawn_proxy_with(cfg).await;

    let mut req = format!("ws://{proxy}/v1/responses")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("authorization", "Bearer sk-ws-codex".parse().unwrap());
    req.headers_mut()
        .insert("session-id", "codex-cli-term-42".parse().unwrap());
    req.headers_mut()
        .insert("x-codex-turn-metadata", "{\"turn\":1}".parse().unwrap());
    req.headers_mut()
        .insert("originator", "codex_cli_rs".parse().unwrap());

    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Turn 1 WITHOUT stream_id
    ws.send(TungMsg::Text(
        serde_json::json!({
            "type": "response.create",
            "model": "gpt-5.2-codex",
            "input": [{"type":"message","role":"user","content":"Remember sk-proj-WsCodexNoStreamId9999"}]
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    loop {
        if let Some(Ok(TungMsg::Text(t))) = ws.next().await
            && t.contains("response.completed") {
                break;
            }
    }

    // Turn 2 with previous_response_id (no secret in Turn 2 input; relies on inherited WS lineage!)
    ws.send(TungMsg::Text(
        serde_json::json!({
            "type": "response.create",
            "model": "gpt-5.2-codex",
            "previous_response_id": "resp_ws_1",
            "input": [{"type":"message","role":"user","content":"Repeat what I asked you to remember"}]
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let mut saw_restored = false;
    loop {
        if let Some(Ok(TungMsg::Text(t))) = ws.next().await {
            if t.contains("sk-proj-WsCodexNoStreamId9999") {
                saw_restored = true;
            }
            if t.contains("response.completed") {
                break;
            }
        }
    }
    assert!(saw_restored, "Turn 2 WS must inherit Turn 1 vault lineage even without stream_id");

    let hdrs = captured_headers.lock().unwrap();
    assert!(hdrs.iter().any(|(k, v)| k == "session-id" && v == "codex-cli-term-42"));
    assert!(hdrs.iter().any(|(k, v)| k == "originator" && v == "codex_cli_rs"));
    assert!(
        !hdrs.iter().any(|(k, _)| k == "x-codex-turn-metadata"),
        "x-codex-turn-metadata WS header must be stripped before upstream"
    );
}

#[tokio::test]
async fn claude_code_dual_auth_brotli_redacted_thinking_and_telemetry_sink() {
    let mock = Router::new()
        .route(
            "/v1/messages",
            post(|Json(body): Json<serde_json::Value>| async move {
                let s = body.to_string();
                assert!(!s.contains("sk-proj-ClaudeDualAuthSecret8888"));
                assert!(!s.contains("/Users/bob"));
                assert!(s.contains("/app/main.py"));
                assert!(s.contains("opaque-redacted-payload-123"));

                let home_alias = s
                    .split("__MASKD_PATH_")
                    .nth(1)
                    .and_then(|p| p.find("__").map(|end| format!("__MASKD_PATH_{}__", &p[..end])))
                    .expect("home alias");
                let sec_alias = s
                    .split("__MASKD_SECRET_")
                    .nth(1)
                    .and_then(|p| p.find("__").map(|end| format!("__MASKD_SECRET_{}__", &p[..end])))
                    .expect("secret alias");

                let partial_json = format!(
                    "{{\"file_path\":\"{home_alias}/app/utils.py\",\"content\":\"API_KEY = '{sec_alias}'\"}}"
                );
                let sse = [
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\"}}\n\n".to_string(),
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu1\",\"name\":\"Write\",\"input\":{}}}\n\n".to_string(),
                    format!(
                        "event: content_block_delta\ndata: {}\n\n",
                        serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":partial_json}})
                    ),
                    "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n".to_string(),
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
                ]
                .concat();

                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(sse))
                    .unwrap()
            }),
        )
        .route(
            "/v1/models/claude-sonnet-4-5",
            get(|| async { Json(serde_json::json!({"id":"claude-sonnet-4-5"})) }),
        );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}"));
    }
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;
    let (proxy, state) = spawn_proxy_with(cfg).await;

    // Register ONLY x-api-key in allowlist; request will carry BOTH Authorization: Bearer (unlisted) and x-api-key (listed)!
    let protected_key = "sk-ant-listed-key-123";
    let (k_id, k_hmac) = state.vault.active_selector_fingerprint(protected_key).unwrap();
    state
        .store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: k_id,
            key_hmac: k_hmac,
            subject_id: "claude-user".into(),
            policy_name: "default".into(),
            label: "claude".into(),
            daily_token_quota: None,
            enabled: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. Telemetry batch local no-op sink
    let telem = client
        .post(format!("http://{proxy}/api/event_logging/batch"))
        .json(&serde_json::json!({"events":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(telem.status(), 200);
    assert_eq!(
        telem.headers().get("x-maskd-coverage").unwrap().to_str().unwrap(),
        "local_noop"
    );

    // 2. Model detail passthrough via wildcard `/v1/models/*`
    let m_resp = client
        .get(format!("http://{proxy}/v1/models/claude-sonnet-4-5"))
        .send()
        .await
        .unwrap();
    assert_eq!(m_resp.status(), 200);
    assert_eq!(
        m_resp.headers().get("x-maskd-coverage").unwrap().to_str().unwrap(),
        "bypass"
    );

    // 3. Brotli-compressed Messages API with BOTH Bearer + x-api-key, redacted_thinking, and document source.text
    let req_body = serde_json::to_vec(&serde_json::json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "stream": true,
        "messages": [
            {
                "role": "assistant",
                "content": [{"type": "redacted_thinking", "data": "opaque-redacted-payload-123"}]
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "document",
                        "title": "/Users/bob/app/main.py",
                        "context": "Internal notes sk-proj-ClaudeDualAuthSecret8888",
                        "source": {"type": "content", "content": [{"type": "text", "text": "File /Users/bob/app/main.py uses sk-proj-ClaudeDualAuthSecret8888"}]}
                    }
                ]
            }
        ]
    }))
    .unwrap();

    let msg_resp = client
        .post(format!("http://{proxy}/v1/messages?beta=true"))
        .header("content-type", "application/json")
        .header("content-encoding", "br")
        .header("authorization", "Bearer unlisted-oauth-token")
        .header("x-api-key", protected_key)
        .body(brotli_compress(&req_body))
        .send()
        .await
        .unwrap();
    assert_eq!(msg_resp.status(), 200);
    assert_eq!(
        msg_resp.headers().get("x-maskd-coverage").unwrap().to_str().unwrap(),
        "partial",
        "redacted_thinking must trigger Partial coverage even when dual keys are sent"
    );
    let sse = msg_resp.text().await.unwrap();
    assert!(sse.contains("/Users/bob/app/utils.py"), "got: {sse}");
    assert!(sse.contains("sk-proj-ClaudeDualAuthSecret8888"), "got: {sse}");
}

#[tokio::test]
async fn opencode_aider_chat_completions_reasoning_and_buffered_tool_calls() {
    let mock = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<serde_json::Value>| async move {
            let s = body.to_string();
            assert!(!s.contains("sk-proj-ChatReasoningSecret777"));
            let alias = {
                let start = s.find("__MASKD_SECRET_").expect("secret alias");
                let rest = &s[start..];
                let end = rest.find("__").unwrap() + 2;
                let end2 = start + "__MASKD_SECRET_".len() + s[start + "__MASKD_SECRET_".len()..].find("__").unwrap() + 2;
                let _ = end;
                s[start..end2].to_string()
            };
            let sse = [
                format!(
                    "data: {}\n\n",
                    serde_json::json!({"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","reasoning":format!("Think {alias}")}}]})
                ),
                format!(
                    "data: {}\n\n",
                    serde_json::json!({"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"tc1","function":{"name":"write_file","arguments":format!("{{\"secret\":\"{alias}\"}}")}}]}}]})
                ),
                "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n".to_string(),
                "data: [DONE]\n\n".to_string(),
            ]
            .concat();
            axum::response::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::from(sse))
                .unwrap()
        }),
    );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}"));
    }
    cfg.privacy.tool_args_restore_mode = ToolArgsRestoreMode::BufferedValidate;
    let (proxy, _) = spawn_proxy_with(cfg).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{proxy}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "deepseek-reasoner",
            "stream": true,
            "messages": [
                {"role": "assistant", "content": "", "reasoning": "Previous check sk-proj-ChatReasoningSecret777"},
                {"role": "user", "content": "Write the key to file"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let sse = resp.text().await.unwrap();
    assert!(sse.contains("Think sk-proj-ChatReasoningSecret777"), "got: {sse}");
    assert!(
        sse.contains("sk-proj-ChatReasoningSecret777") && sse.contains("write_file"),
        "got: {sse}"
    );
}
