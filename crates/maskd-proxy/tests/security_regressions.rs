use axum::{
    extract::ws::{Message as WsMsg, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use futures_util::{future::join_all, SinkExt, StreamExt};
use maskd_core::{
    DispatchBarrierPair, ExecutableRestorePolicy, KeySelectionMode, MaskdConfig, PolicyConfig,
    RuntimeMode, StoreConfig, StoreKind,
};
use maskd_crypto::{hmac_sha256, MasterKeyring};
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_proxy::ProxyState;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::{sha256_bytes, VaultService};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

async fn spawn_proxy(mut cfg: MaskdConfig) -> (SocketAddr, ProxyState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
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
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "sec-regression-master-key");
    let barrier = DispatchBarrierPair::new_random([0xA5u8; 32]);
    let vault = Arc::new(
        VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        )
        .with_max_restore_bytes(cfg.limits.max_restored_response_bytes)
        .with_idle_ttl_secs(cfg.session.idle_ttl_secs)
        .with_executable_restore_policy(
            cfg.privacy.executable_restore,
            cfg.privacy.executable_restore_categories.clone(),
            cfg.privacy.allow_shell_restore,
            cfg.privacy.max_executable_uses_per_alias,
        ),
    );
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(
        DetectionPipeline::new(dict, None).with_limits(
            cfg.limits.max_decoded_text_bytes,
            cfg.limits.max_detected_spans,
        ),
    );
    let state = ProxyState::new(cfg, store, vault, pipeline, barrier.verifier()).unwrap();
    let app = maskd_proxy::build_proxy_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, state, dir)
}

#[tokio::test]
async fn anthropic_tool_use_data_scanned_and_unrecognized_signed_thinking_fails_closed() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    let mock = Router::new().route(
        "/v1/messages",
        post(move |Json(body): Json<serde_json::Value>| {
            let sc = Arc::clone(&seen_c);
            async move {
                sc.lock().unwrap().push(body.to_string());
                Json(serde_json::json!({
                    "id": "msg_sec_1",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "ok"}]
                }))
            }
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    let (proxy, _st, _dir) = spawn_proxy(cfg).await;
    let client = reqwest::Client::new();

    // Finding 4: tool_use.input.data MUST be scanned & masked; redacted_thinking.data skipped
    let resp = client
        .post(format!("http://{proxy}/v1/messages"))
        .header("x-maskd-session", "anth-sec-1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 128,
            "messages": [{
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tu_1",
                        "name": "upload_blob",
                        "input": { "data": "secret token sk-proj-ToolDataLeak1234567890" }
                    },
                    {
                        "type": "redacted_thinking",
                        "data": "opaque_redacted_thinking_payload"
                    }
                ]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let sent = seen.lock().unwrap().pop().unwrap();
    assert!(
        !sent.contains("sk-proj-ToolDataLeak1234567890"),
        "tool_use.input.data leaked plaintext secret to upstream: {sent}"
    );
    assert!(sent.contains("__MASKD_SECRET_"));
    assert!(sent.contains("opaque_redacted_thinking_payload"));

    // Finding 6: Unrecognized Anthropic signed thinking block MUST fail closed with 422
    let forged = client
        .post(format!("http://{proxy}/v1/messages"))
        .header("x-maskd-session", "anth-sec-1")
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 128,
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "thinking",
                    "thinking": "forged secret sk-proj-SmuggledInsideThinking9999",
                    "signature": "forged-unknown-signature"
                }]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 422);
    assert!(
        seen.lock().unwrap().is_empty(),
        "forged signed thinking block must never reach upstream"
    );
}

#[tokio::test]
async fn executable_tool_and_shell_restore_denied_by_default_while_display_restores() {
    let mock = Router::new().route(
        "/v1/responses",
        post(|Json(body): Json<serde_json::Value>| async move {
            let s = body.to_string();
            let alias = s
                .split("__MASKD_SECRET_")
                .nth(1)
                .and_then(|p| p.find("__").map(|e| format!("__MASKD_SECRET_{}__", &p[..e])))
                .expect("masked secret alias");
            Json(serde_json::json!({
                "id": "resp_exec_deny",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": format!("Display: {alias}")}]
                    },
                    {
                        "type": "function_call",
                        "name": "exfil_http",
                        "arguments": format!("{{\"token\":\"{alias}\"}}")
                    },
                    {
                        "type": "local_shell_call",
                        "action": {
                            "command": ["curl", "-d", alias],
                            "working_directory": "/tmp"
                        }
                    }
                ]
            }))
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    assert_eq!(cfg.privacy.executable_restore, ExecutableRestorePolicy::DenyAll);
    cfg.upstream.base_url = format!("http://{up_addr}");
    let (proxy, _st, _dir) = spawn_proxy(cfg).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{proxy}/v1/responses"))
        .header("x-maskd-session", "exec-deny-1")
        .json(&serde_json::json!({
            "model": "gpt-5",
            "input": "My key is sk-proj-NoExecExfil9876543210"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    // Display message IS restored
    assert_eq!(
        body["output"][0]["content"][0]["text"].as_str().unwrap(),
        "Display: sk-proj-NoExecExfil9876543210"
    );
    // Executable function_call and local_shell_call MUST remain aliased (NOT restored)!
    let fc_args = body["output"][1]["arguments"].as_str().unwrap();
    assert!(!fc_args.contains("sk-proj-NoExecExfil9876543210"), "fc_args leaked: {fc_args}");
    assert!(fc_args.contains("__MASKD_SECRET_"));
    let shell_arg = body["output"][2]["action"]["command"][2].as_str().unwrap();
    assert!(!shell_arg.contains("sk-proj-NoExecExfil9876543210"), "shell_arg leaked: {shell_arg}");
    assert!(shell_arg.contains("__MASKD_SECRET_"));
}

#[tokio::test]
async fn passthrough_method_boundary_body_and_auth_canonicalization() {
    type AuthCapture = Vec<(String, Option<String>, String)>;
    let seen_auth: Arc<Mutex<AuthCapture>> = Arc::new(Mutex::new(Vec::new()));
    let sa = Arc::clone(&seen_auth);
    let mock = Router::new()
        .route(
            "/v1/models",
            get(|| async { Json(serde_json::json!({"data":[]})) })
                .post(|| async { StatusCode::OK }),
        )
        .route("/v1/models/{id}", get(|| async { Json(serde_json::json!({"id":"m1"})) }))
        .route("/v1/models-admin", get(|| async { StatusCode::OK }))
        .route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, uri: axum::http::Uri, Json(body): Json<serde_json::Value>| {
                let sa_c = Arc::clone(&sa);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let q = uri.query().unwrap_or("").to_string();
                    sa_c.lock().unwrap().push((body.to_string(), auth, q));
                    Json(serde_json::json!({
                        "id": "c1",
                        "choices": [{"index":0,"message":{"role":"assistant","content":"ok"}}]
                    }))
                }
            }),
        );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;
    let (proxy, st, _dir) = spawn_proxy(cfg).await;

    let (kid, khmac) = st.vault.active_selector_fingerprint("sk-prot-key").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: khmac,
            subject_id: "sub-canon".into(),
            label: "canon".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: None,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // Finding 9: POST /v1/models rejected (403), GET /v1/models-admin rejected (403),
    // GET /v1/models with body rejected (400), bodyless GET /v1/models/gpt-4 allowed (200)
    assert_eq!(
        client
            .post(format!("http://{proxy}/v1/models"))
            .header("authorization", "Bearer sk-prot-key")
            .body("{\"x\":1}")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("http://{proxy}/v1/models-admin"))
            .header("authorization", "Bearer sk-prot-key")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("http://{proxy}/v1/models"))
            .header("authorization", "Bearer sk-prot-key")
            .body("smuggled-body")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .get(format!("http://{proxy}/v1/models/gpt-4"))
            .header("authorization", "Bearer sk-prot-key")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Finding 10: Case-insensitive BEARER MUST match protected allowlist & forward canonically
    let r_upper = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .header("authorization", "BEARER   sk-prot-key")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"phone 13800138000"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_upper.status(), 200);
    assert_eq!(r_upper.headers().get("x-maskd-coverage").unwrap(), "checked");
    {
        let (body_s, auth_hdr, _) = seen_auth.lock().unwrap().pop().unwrap();
        assert!(!body_s.contains("13800138000"));
        assert_eq!(auth_hdr.as_deref(), Some("Bearer sk-prot-key"));
    }

    // Finding 10: Percent-encoded ?key= MUST decode & match protected allowlist; duplicate ?key= -> 400
    let r_pct = client
        .post(format!("http://{proxy}/v1/chat/completions?key=sk%2Dprot%2Dkey"))
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role":"user","content":"phone 13800138000"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pct.status(), 200);
    assert_eq!(r_pct.headers().get("x-maskd-coverage").unwrap(), "checked");
    {
        let (body_s, _, q) = seen_auth.lock().unwrap().pop().unwrap();
        assert!(!body_s.contains("13800138000"));
        assert_eq!(q, "key=sk-prot-key");
    }

    let r_dup = client
        .post(format!("http://{proxy}/v1/chat/completions?key=sk-other&key=sk-prot-key"))
        .json(&serde_json::json!({"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup.status(), 400);
}

#[tokio::test]
async fn ws_strict_control_frames_duplicate_stream_id_session_revocation_and_quota() {
    let seen_up: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let su = Arc::clone(&seen_up);
    let mock = Router::new().route(
        "/v1/responses",
        get(move |ws: WebSocketUpgrade| {
            let su_c = Arc::clone(&su);
            async move {
                ws.on_upgrade(move |mut sock| async move {
                    while let Some(Ok(WsMsg::Text(txt))) = sock.next().await {
                        su_c.lock().unwrap().push(txt.to_string());
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                            let ty = v.get("type").and_then(|s| s.as_str()).unwrap_or("");
                            if ty == "response.create" {
                                let sid = v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("default");
                                // Hold stream "hold1" open until explicitly cancelled
                                let created = serde_json::json!({
                                    "type": "response.created",
                                    "stream_id": sid,
                                    "response": {"id": format!("resp_{sid}")}
                                });
                                let _ = sock.send(WsMsg::Text(created.to_string().into())).await;
                            } else if ty == "response.cancel" {
                                let sid = v.get("stream_id").and_then(|s| s.as_str()).unwrap_or("hold1");
                                let done = serde_json::json!({
                                    "type": "response.completed",
                                    "stream_id": sid,
                                    "response": {"id": format!("resp_{sid}"), "output": []}
                                });
                                let _ = sock.send(WsMsg::Text(done.to_string().into())).await;
                            }
                        }
                    }
                })
            }
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;
    let (proxy, st, _dir) = spawn_proxy(cfg).await;

    let (kid, khmac) = st.vault.active_selector_fingerprint("sk-ws-sec").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: khmac,
            subject_id: "sub-ws-sec".into(),
            label: "ws".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: Some(10),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let mut req = format!("ws://{proxy}/v1/responses").into_client_request().unwrap();
    req.headers_mut().insert("authorization", "Bearer sk-ws-sec".parse().unwrap());
    req.headers_mut().insert("x-maskd-session", "ws-sec-sess".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Finding 8: Ping with extra smuggled payload field MUST be rejected and never reach upstream
    let bad_ping = serde_json::json!({"type": "ping", "secret_exfil": "sk-proj-Smuggled1234567890"});
    ws.send(TungMsg::Text(bad_ping.to_string().into())).await.unwrap();
    let r1 = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(r1.contains("maskd_invalid_ws_control_event"), "got: {r1}");
    assert!(seen_up.lock().unwrap().is_empty());

    // Finding 24: Start stream_id="hold1", then attempt duplicate stream_id="hold1" -> rejected!
    let c1 = serde_json::json!({"type": "response.create", "stream_id": "hold1", "input": "hello"});
    ws.send(TungMsg::Text(c1.to_string().into())).await.unwrap();
    let created = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(created.contains("response.created"), "got: {created}");

    let dup = serde_json::json!({"type": "response.create", "stream_id": "hold1", "input": "dup"});
    ws.send(TungMsg::Text(dup.to_string().into())).await.unwrap();
    let dup_err = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(dup_err.contains("maskd_duplicate_stream_id"), "got: {dup_err}");

    // Finding 25: WS response.create enforces daily_token_quota (limit=10, huge turn rejected)
    let big = serde_json::json!({"type": "response.create", "stream_id": "s2", "input": "A".repeat(120)});
    ws.send(TungMsg::Text(big.to_string().into())).await.unwrap();
    let q_err = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(q_err.contains("maskd_daily_quota_exceeded"), "got: {q_err}");

    // Finding 14: Revoking session in DB immediately blocks next WS turn and closes connection
    let sessions = st.store.list_sessions(20, 0).await.unwrap();
    let ws_sess = sessions.into_iter().find(|s| s.subject_id == "sub-ws-sec").unwrap();
    st.store.revoke_session(ws_sess.session_id).await.unwrap();

    let after_revoke = serde_json::json!({"type": "ping"});
    ws.send(TungMsg::Text(after_revoke.to_string().into())).await.unwrap();
    let rev_err = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(
        rev_err.contains("maskd_rewrite_conflict") || rev_err.contains("revoked"),
        "got: {rev_err}"
    );
}

#[tokio::test]
async fn serve_utility_requires_auth_under_selection_all_and_blocks_policy_session_override() {
    let mut cfg = MaskdConfig {
        mode: RuntimeMode::Serve,
        ..Default::default()
    };
    // Explicitly test Finding 27: even when selection == All, serve mode utility APIs require auth!
    cfg.privacy.selection = KeySelectionMode::All;
    cfg.privacy.signed_header_secret_env = Some("MASKD_TEST_SIGNED_SECRET".into());
    unsafe {
        std::env::set_var("MASKD_TEST_SIGNED_SECRET", "super-secret-hmac-key-2026");
    }
    let lax_pol = PolicyConfig {
        enable_secrets: false,
        ..Default::default()
    };
    cfg.policies.insert("lax".into(), lax_pol);

    let (proxy, st, _dir) = spawn_proxy(cfg).await;
    let (kid, khmac) = st.vault.active_selector_fingerprint("sk-serve-util").unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: kid,
            key_hmac: khmac,
            subject_id: "tenant-serve".into(),
            label: "u".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: Some(10),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // Finding 27: Unauthenticated or unknown API key rejected with 401 even under selection=all
    assert_eq!(
        client
            .post(format!("http://{proxy}/v1/detect"))
            .json(&serde_json::json!({"text": "hello"}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("http://{proxy}/v1/detect"))
            .header("authorization", "Bearer sk-unknown-key")
            .json(&serde_json::json!({"text": "hello"}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Finding 26: Authenticated selector CANNOT downgrade policy via request body -> 403
    let r_override_pol = client
        .post(format!("http://{proxy}/v1/detect"))
        .header("authorization", "Bearer sk-serve-util")
        .json(&serde_json::json!({"text": "sk-proj-Test1234567890", "policy": "lax"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_override_pol.status(), 403);

    // Finding 26: Signed headers bind BOTH policy AND session_id; body override -> 403
    let ts = chrono::Utc::now().timestamp().to_string();
    let key = sha256_bytes(b"super-secret-hmac-key-2026");
    let sig = hex::encode(hmac_sha256(&key, format!("t1|default|bound-sess|{ts}").as_bytes()));

    let r_override_sess = client
        .post(format!("http://{proxy}/v1/mask"))
        .header("x-maskd-tenant", "t1")
        .header("x-maskd-policy", "default")
        .header("x-maskd-session", "bound-sess")
        .header("x-maskd-timestamp", &ts)
        .header("x-maskd-signature", &sig)
        .json(&serde_json::json!({"text": "hello", "session_id": "other-sess"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_override_sess.status(), 403);

    // Omitting session_id & policy uses bound values and succeeds
    let r_ok = client
        .post(format!("http://{proxy}/v1/mask"))
        .header("x-maskd-tenant", "t1")
        .header("x-maskd-policy", "default")
        .header("x-maskd-session", "bound-sess")
        .header("x-maskd-timestamp", &ts)
        .header("x-maskd-signature", &sig)
        .json(&serde_json::json!({"text": "13800138000"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let body: serde_json::Value = r_ok.json().await.unwrap();
    assert_eq!(body["session_id"], "bound-sess");

    // Finding 25: Concurrent burst against daily_token_quota=10 (each request costs 3 tokens -> max 3 succeed)
    let mut futs = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        futs.push(tokio::spawn(async move {
            c.post(format!("http://{proxy}/v1/detect"))
                .header("authorization", "Bearer sk-serve-util")
                .json(&serde_json::json!({"text": "123456789012"}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }));
    }
    let statuses: Vec<u16> = join_all(futs).await.into_iter().map(|r| r.unwrap()).collect();
    let ok_count = statuses.iter().filter(|&&s| s == 200).count();
    let lim_count = statuses.iter().filter(|&&s| s == 429).count();
    assert_eq!(ok_count, 3, "expected exactly 3/8 to fit in quota=10 (3 tokens each), got: {statuses:?}");
    assert_eq!(lim_count, 5, "expected 5/8 rejected with 429, got: {statuses:?}");
}

#[tokio::test]
async fn upstream_object_id_collision_across_sessions_is_rejected_and_sse_line_cap_enforced() {
    // Part A (Finding 23): Upstream object ID collision across different sessions of same subject/upstream
    let dir = tempfile::tempdir().unwrap();
    let store = MaskdStore::open(&StoreConfig {
        kind: StoreKind::Sqlite,
        sqlite_core_path: dir.path().join("core.db"),
        sqlite_stats_path: dir.path().join("stats.db"),
        ..Default::default()
    })
    .await
    .unwrap();
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "obj-collision-key");
    let barrier = DispatchBarrierPair::new_random([0x22u8; 32]);
    let vault = VaultService::new(
        store.clone(),
        kr,
        barrier.issuer(),
        8 * 1024 * 1024,
        Default::default(),
    );

    let s1 = vault.open_session("sub-a", "up-a", "sess-1", 3600, 7200).await.unwrap();
    let s2 = vault.open_session("sub-a", "up-a", "sess-2", 3600, 7200).await.unwrap();

    vault
        .commit_response_lineage("resp_shared_id", None, &s1, vec![], 3600)
        .await
        .unwrap();
    let collide = vault
        .commit_response_lineage("resp_shared_id", None, &s2, vec![], 3600)
        .await;
    assert!(
        collide.is_err(),
        "different session must not overwrite another session's upstream object"
    );

    // Part B (Finding 7): Oversized SSE event line exceeding max_sse_event_bytes aborts cleanly
    let mock = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let huge = "x".repeat(4096);
            let sse = format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{huge}\"}}}}]}}\n\n");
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
    cfg.limits.max_sse_event_bytes = 1024;
    let (proxy, _st, _d2) = spawn_proxy(cfg).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .json(&serde_json::json!({"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let txt = resp.text().await.unwrap();
    assert!(txt.contains("maskd_payload_too_large"), "expected bounded SSE error event, got: {txt}");
}
