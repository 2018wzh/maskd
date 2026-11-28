use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, Uri},
    routing::post,
    Json, Router,
};
use futures_util::future::join_all;
use maskd_core::{
    DispatchBarrierPair, KeySelectionMode, MaskdConfig, PolicyConfig, RuntimeMode, StoreConfig,
    StoreKind,
};
use maskd_crypto::MasterKeyring;
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_proxy::ProxyState;
use maskd_store::{KeySelectorRecord, MaskdStore};
use maskd_vault::VaultService;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

async fn spawn_proxy_at_dir(
    mut cfg: MaskdConfig,
    dir_path: &Path,
) -> (SocketAddr, ProxyState) {
    cfg.store = StoreConfig {
        kind: StoreKind::Sqlite,
        sqlite_core_path: dir_path.join("core.db"),
        sqlite_stats_path: dir_path.join("stats.db"),
        postgres_url: None,
        postgres_max_pool_size: 4,
        sqlite_group_commit_ms: 0,
        ..Default::default()
    };
    let store = MaskdStore::open(&cfg.store).await.unwrap();
    let kr = MasterKeyring::from_passphrase_or_hex(
        Uuid::from_u128(0xDEAD_BEEF_CAFE_0001),
        "prod-hardening-master-key",
    );
    let barrier = DispatchBarrierPair::new_random([0x77u8; 32]);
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

async fn spawn_proxy_with(cfg: MaskdConfig) -> (SocketAddr, ProxyState) {
    let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    spawn_proxy_at_dir(cfg, dir.path()).await
}

#[tokio::test]
async fn utility_endpoints_require_auth_isolate_subjects_bound_body_and_persist_quotas() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = MaskdConfig {
        mode: RuntimeMode::Serve,
        ..Default::default()
    };
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;
    cfg.limits.max_body_bytes = 4096;
    cfg.limits.request_memory_budget_bytes = 8192;

    let (proxy1, st1) = spawn_proxy_at_dir(cfg.clone(), dir.path()).await;

    let key1 = "sk-util-tenant-1";
    let (k1_id, k1_hmac) = st1.vault.active_selector_fingerprint(key1).unwrap();
    st1.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: k1_id,
            key_hmac: k1_hmac,
            subject_id: "sub-util-1".into(),
            label: "u1".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: Some(39),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let key2 = "sk-util-tenant-2";
    let (k2_id, k2_hmac) = st1.vault.active_selector_fingerprint(key2).unwrap();
    st1.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: k2_id,
            key_hmac: k2_hmac,
            subject_id: "sub-util-2".into(),
            label: "u2".into(),
            enabled: true,
            policy_name: "default".into(),
            daily_token_quota: None,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. Unauthenticated callers must be rejected with 401 in serve/allowlist mode
    for ep in ["/v1/detect", "/v1/mask", "/v1/unmask"] {
        let r = client
            .post(format!("http://{proxy1}{ep}"))
            .json(&serde_json::json!({"text": "hello"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "expected 401 on {ep}");
    }

    // 2. Oversized body (>4096 bytes) rejected with 413 Payload Too Large
    let oversized = "x".repeat(5000);
    let r_big = client
        .post(format!("http://{proxy1}/v1/detect"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({"text": oversized}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status(), 413);

    // 3. Mask under key1 + session "shared-sess"
    let r_mask = client
        .post(format!("http://{proxy1}/v1/mask"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({
            "text": "My key is sk-proj-UtilIsolation99990000",
            "session_id": "shared-sess"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mask.status(), 200);
    let m_json: serde_json::Value = r_mask.json().await.unwrap();
    let masked = m_json["masked_text"].as_str().unwrap();
    assert!(!masked.contains("sk-proj-UtilIsolation99990000"));
    assert!(masked.contains("__MASKD_SECRET_"));

    // 4. key2 with the SAME session_id cannot unmask key1's secret
    let r_unmask_other = client
        .post(format!("http://{proxy1}/v1/unmask"))
        .header("authorization", format!("Bearer {key2}"))
        .json(&serde_json::json!({
            "text": masked,
            "session_id": "shared-sess"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unmask_other.status(), 200);
    let other_json: serde_json::Value = r_unmask_other.json().await.unwrap();
    assert_eq!(other_json["restored_text"].as_str().unwrap(), masked);

    // 5. key1 restores cleanly
    let r_unmask_ok = client
        .post(format!("http://{proxy1}/v1/unmask"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({
            "text": masked,
            "session_id": "shared-sess"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unmask_ok.status(), 200);
    let ok_json: serde_json::Value = r_unmask_ok.json().await.unwrap();
    assert_eq!(
        ok_json["restored_text"].as_str().unwrap(),
        "My key is sk-proj-UtilIsolation99990000"
    );

    // 6. Exhaust key1 daily_token_quota (20 tokens), then restart ProxyState on SAME SQLite DB -> still 429!
    let r_more = client
        .post(format!("http://{proxy1}/v1/detect"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({"text": "A".repeat(120)}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_more.status(), 200);

    let r_exceeded = client
        .post(format!("http://{proxy1}/v1/detect"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({"text": "next"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_exceeded.status(), 429);

    drop(st1);
    let (proxy2, _st2) = spawn_proxy_at_dir(cfg, dir.path()).await;
    let r_after_restart = client
        .post(format!("http://{proxy2}/v1/detect"))
        .header("authorization", format!("Bearer {key1}"))
        .json(&serde_json::json!({"text": "after restart"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_after_restart.status(),
        429,
        "daily quota must persist in DB across restarts"
    );
}

#[tokio::test]
async fn structural_booleans_and_scan_all_strings_coverage() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);

    let mock = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |Json(body): Json<serde_json::Value>| {
                let sc = Arc::clone(&seen_c);
                async move {
                    let s = body.to_string();
                    sc.lock().unwrap().push(s.clone());
                    assert!(!s.contains("sk-proj-ExtFieldSecret111"));
                    assert!(!s.contains("sk-proj-SchemaDescSecret222"));
                    let ext_val = body["x_custom_ext"].as_str().unwrap_or("");
                    let ext_alias = ext_val
                        .split("__MASKD_SECRET_")
                        .nth(1)
                        .and_then(|p| p.find("__").map(|e| format!("__MASKD_SECRET_{}__", &p[..e])))
                        .unwrap();
                    Json(serde_json::json!({
                        "id": "chat_scan_all",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": format!("Ack {ext_alias}")}}]
                    }))
                }
            }),
        )
        .route(
            "/v1/messages",
            post(|Json(body): Json<serde_json::Value>| async move {
                let s = body.to_string();
                // Text document `source.data` AND tool input `name`/`id` must all be masked!
                assert!(!s.contains("13800138000"));
                assert!(!s.contains("sk-proj-ToolNameSecret333"));
                // Base64 PDF `source.data` remains untouched!
                assert!(s.contains("JVBERi0xLjQK"));
                Json(serde_json::json!({
                    "id": "msg_1",
                    "content": [{"type": "text", "text": "ok"}]
                }))
            }),
        )
        .route(
            "/v1/responses",
            post(|| async { Json(serde_json::json!({"id":"r1","output":[]})) }),
        );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}"));
    }
    let (proxy, _) = spawn_proxy_with(cfg).await;
    let client = reqwest::Client::new();

    // 1. Responses `"background" : true` (with whitespace!) must be rejected fail-closed with 400
    let bg_resp = client
        .post(format!("http://{proxy}/v1/responses"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-4.1","background" : true,"input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bg_resp.status(), 400);

    // 2. Chat `"stream": true` inside a string value stays non-stream JSON, AND scans unknown fields & schema descriptions
    let chat_resp = client
        .post(format!("http://{proxy}/v1/chat/completions"))
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "x_custom_ext": "Ext secret sk-proj-ExtFieldSecret111",
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "out",
                    "schema": {
                        "type": "object",
                        "description": "Includes sk-proj-SchemaDescSecret222"
                    }
                }
            },
            "messages": [{"role": "user", "content": "Literal string {\"stream\": true}"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), 200);
    let chat_json: serde_json::Value = chat_resp.json().await.unwrap();
    assert!(chat_json["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("sk-proj-ExtFieldSecret111"));

    // 3. Anthropic plain-text document `source.data` + base64 PDF + `tool_use.input.{name,id}`
    let ant_resp = client
        .post(format!("http://{proxy}/v1/messages"))
        .json(&serde_json::json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 128,
            "messages": [
                {
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "Write",
                        "input": {
                            "name": "sk-proj-ToolNameSecret333",
                            "id": "13800138000"
                        }
                    }]
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "document",
                            "source": {
                                "type": "text",
                                "media_type": "text/plain",
                                "data": "Doc phone 13800138000"
                            }
                        },
                        {
                            "type": "document",
                            "source": {
                                "type": "base64",
                                "media_type": "application/pdf",
                                "data": "JVBERi0xLjQK"
                            }
                        }
                    ]
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ant_resp.status(), 200);
    assert_eq!(
        ant_resp
            .headers()
            .get("x-maskd-coverage")
            .unwrap()
            .to_str()
            .unwrap(),
        "partial"
    );
}

#[tokio::test]
async fn gemini_native_generate_sse_array_count_tokens_thought_sig_and_continuation() {
    let seen_upstream: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen_upstream);

    let mock_gemini = Router::new()
        .route(
            "/v1beta/models/{model_op}",
            post(move |uri: Uri, headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                let sc = Arc::clone(&seen_c);
                async move {
                    let s = body.to_string();
                    sc.lock().unwrap().push(format!("{}|{}|{}", uri, headers.contains_key("x-goog-api-key"), s));

                    let path_q = uri.to_string();
                    if path_q.contains(":countTokens") {
                        assert!(!s.contains("sk-proj-GeminiCountTokenSecret111"));
                        return axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::json!({"totalTokens": 42}).to_string()))
                            .unwrap();
                    }

                    assert!(!s.contains("sk-proj-GeminiMainSecret222"));
                    assert!(!s.contains("13900139000"));
                    let sec_alias = s
                        .split("__MASKD_SECRET_")
                        .nth(1)
                        .and_then(|p| p.find("__").map(|e| format!("__MASKD_SECRET_{}__", &p[..e])))
                        .unwrap_or_else(|| "NONE".into());
                    let phone_alias = s
                        .split("__MASKD_PHONE_")
                        .nth(1)
                        .and_then(|p| p.find("__").map(|e| format!("__MASKD_PHONE_{}__", &p[..e])))
                        .unwrap_or_else(|| "NONE".into());

                    if path_q.contains(":streamGenerateContent") && path_q.contains("alt=sse") {
                        let chunk_txt = format!("SSE restored {sec_alias} and {phone_alias}");
                        let mid = chunk_txt.len() / 2;
                        let (a, b) = chunk_txt.split_at(mid);
                        let sse = format!(
                            "data: {}\n\ndata: {}\n\n",
                            serde_json::json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":a}]}}]}),
                            serde_json::json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":b}]}}],"continuationToken":"cont-sse-1"})
                        );
                        return axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(sse))
                            .unwrap();
                    }

                    if path_q.contains(":streamGenerateContent") {
                        // JSON array stream (no alt=sse) split into chunked pieces!
                        let msg = format!("Array restored {sec_alias} tool={phone_alias}");
                        let c1 = serde_json::json!({
                            "candidates":[{"index":0,"content":{"role":"model","parts":[{"text": &msg[..msg.len()/2]}]}}]
                        });
                        let c2 = serde_json::json!({
                            "candidates":[{"index":0,"content":{"role":"model","parts":[{"text": &msg[msg.len()/2..]},{"functionCall":{"name":"dial","args":{"num":phone_alias}}}]}}]
                        });
                        let json_arr = format!("[\n{c1},\n{c2}\n]");
                        return axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(json_arr))
                            .unwrap();
                    }

                    // Non-stream `:generateContent` returning thoughtSignature + functionCall + continuationToken
                    let resp = serde_json::json!({
                        "continuationToken": "cont-local-1",
                        "candidates": [{
                            "index": 0,
                            "content": {
                                "role": "model",
                                "parts": [
                                    {
                                        "thought": true,
                                        "text": format!("Thinking on {sec_alias}"),
                                        "thoughtSignature": "gem-sig-xyz-999"
                                    },
                                    {
                                        "functionCall": {
                                            "name": "save_note",
                                            "args": { "name": sec_alias, "phone": phone_alias }
                                        }
                                    }
                                ]
                            }
                        }]
                    });
                    axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(resp.to_string()))
                        .unwrap()
                }
            }),
        );

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up_listener, mock_gemini).await.unwrap() });

    let mut cfg = MaskdConfig::default();
    cfg.upstream.base_url = format!("http://{up_addr}");
    for r in &mut cfg.routes {
        r.upstream = Some(format!("http://{up_addr}"));
    }
    cfg.privacy.selection = KeySelectionMode::KeyAllowlist;
    let (proxy, st) = spawn_proxy_with(cfg).await;

    let gkey = "AIzaSyGeminiAllowlistedKey";
    let (gk_id, gk_hmac) = st.vault.active_selector_fingerprint(gkey).unwrap();
    st.store
        .upsert_key_selector(KeySelectorRecord {
            id: Uuid::new_v4(),
            key_id: gk_id,
            key_hmac: gk_hmac,
            subject_id: "gem-user".into(),
            policy_name: "default".into(),
            label: "gemini".into(),
            daily_token_quota: None,
            enabled: true,
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // 1. countTokens authenticated via `?key=...`
    let ct = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:countTokens?key={gkey}"
        ))
        .json(&serde_json::json!({
            "contents": [{"role":"user","parts":[{"text":"Count sk-proj-GeminiCountTokenSecret111"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ct.status(), 200);
    assert_eq!(ct.json::<serde_json::Value>().await.unwrap()["totalTokens"], 42);

    // 2. Non-stream generateContent authenticated via `x-goog-api-key`
    let g1 = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:generateContent"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "systemInstruction": {"parts":[{"text":"Be precise"}]},
            "contents": [{
                "role":"user",
                "parts":[{"text":"Use sk-proj-GeminiMainSecret222 and phone 13900139000"}]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(g1.status(), 200);
    let g1_json: serde_json::Value = g1.json().await.unwrap();
    let g1_parts = g1_json["candidates"][0]["content"]["parts"].as_array().unwrap();
    assert!(g1_parts[0]["text"]
        .as_str()
        .unwrap()
        .contains("sk-proj-GeminiMainSecret222"));
    assert_eq!(g1_parts[1]["functionCall"]["args"]["name"], "sk-proj-GeminiMainSecret222");
    assert_eq!(g1_parts[1]["functionCall"]["args"]["phone"], "13900139000");

    // 3. Turn 2 replaying client's restored `thoughtSignature` part + local `continuationToken: "cont-local-1"`
    //    (Note: replay part has keys reordered! Upstream must receive ORIGINAL masked thought + sig!)
    let replayed_part = serde_json::json!({
        "thoughtSignature": "gem-sig-xyz-999",
        "text": g1_parts[0]["text"],
        "thought": true
    });
    let g2 = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:generateContent"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "continuationToken": "cont-local-1",
            "contents": [
                {"role":"model","parts":[replayed_part]},
                {"role":"user","parts":[{"functionResponse":{"name":"save_note","response":{"name":"ok"}}}]}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(g2.status(), 200);
    assert_eq!(
        g2.headers().get("x-maskd-coverage").unwrap().to_str().unwrap(),
        "checked"
    );

    // 4. Foreign continuationToken with clean text -> allowed as Partial; with secret -> fail-closed continuation_rewrite_conflict!
    let gf_clean = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:generateContent"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "continuationToken": "foreign-tok-xyz",
            "contents": [{"role":"user","parts":[{"text":"Hello world"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(gf_clean.status(), 200);
    assert_eq!(
        gf_clean.headers().get("x-maskd-coverage").unwrap().to_str().unwrap(),
        "partial"
    );

    let gf_conflict = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:generateContent"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "continuationToken": "foreign-tok-xyz",
            "contents": [{"role":"user","parts":[{"text":"Secret sk-proj-GeminiMainSecret222"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(gf_conflict.status(), 400);
    let err_body = gf_conflict.text().await.unwrap();
    assert!(err_body.contains("continuation_rewrite_conflict"), "got: {err_body}");

    // 5. :streamGenerateContent?alt=sse
    let g_sse = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "contents": [{"role":"user","parts":[{"text":"SSE sk-proj-GeminiMainSecret222 and 13900139000"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(g_sse.status(), 200);
    let sse_txt = g_sse.text().await.unwrap();
    let sse_combined: String = sse_txt
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|j| serde_json::from_str::<serde_json::Value>(j).ok())
        .filter_map(|v| v["candidates"][0]["content"]["parts"][0]["text"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        sse_combined,
        "SSE restored sk-proj-GeminiMainSecret222 and 13900139000",
        "raw sse: {sse_txt}"
    );

    // 6. :streamGenerateContent WITHOUT alt=sse -> JSON array stream
    let g_arr = client
        .post(format!(
            "http://{proxy}/v1beta/models/gemini-2.5-pro:streamGenerateContent"
        ))
        .header("x-goog-api-key", gkey)
        .json(&serde_json::json!({
            "contents": [{"role":"user","parts":[{"text":"Arr sk-proj-GeminiMainSecret222 and 13900139000"}]}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(g_arr.status(), 200);
    let arr_val: serde_json::Value = g_arr.json().await.unwrap();
    let arr = arr_val.as_array().expect("valid JSON array stream");
    let combined: String = arr
        .iter()
        .filter_map(|v| v["candidates"][0]["content"]["parts"][0]["text"].as_str())
        .collect();
    assert!(combined.contains("Array restored sk-proj-GeminiMainSecret222 tool=13900139000"), "got: {combined}");
    assert_eq!(arr[1]["candidates"][0]["content"]["parts"][1]["functionCall"]["args"]["num"], "13900139000");

    // Verify replayed thoughtSignature sent MASKED upstream text back, not client restored plaintext!
    let ups = seen_upstream.lock().unwrap();
    assert!(ups[2].contains("Thinking on __MASKD_SECRET_"));
    assert!(!ups[2].contains("sk-proj-GeminiMainSecret222"));
}

#[tokio::test]
async fn concurrent_mixed_streams_and_large_payload_isolation() {
    let mock = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<serde_json::Value>| async move {
            let txt = body["messages"][0]["content"].as_str().unwrap_or("");
            let alias = txt
                .split("__MASKD_SECRET_")
                .nth(1)
                .and_then(|p| p.find("__").map(|e| format!("__MASKD_SECRET_{}__", &p[..e])))
                .unwrap_or_else(|| "NONE".into());
            let sse = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                serde_json::json!({"id":"c","choices":[{"index":0,"delta":{"content":format!("OK {alias}")},"finish_reason":"stop"}]})
            );
            axum::response::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from(sse))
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
    let pol = PolicyConfig {
        enable_opf: false,
        ..Default::default()
    };
    cfg.policies.insert("default".into(), pol);

    let (proxy, _) = spawn_proxy_with(cfg).await;
    let client = reqwest::Client::new();

    let mut futs = Vec::new();
    for i in 0..30usize {
        let c = client.clone();
        futs.push(tokio::spawn(async move {
            let secret = format!("sk-proj-ConcurrentTenant{i:04}SecretXYZ");
            let key = format!("sk-tenant-{}", i % 3);
            let filler = if i == 0 { " padding".repeat(16_000) } else { String::new() };
            let r = c
                .post(format!("http://{proxy}/v1/chat/completions"))
                .header("authorization", format!("Bearer {key}"))
                .header("x-maskd-session", format!("sess-{i}"))
                .json(&serde_json::json!({
                    "model": "gpt-4o",
                    "stream": true,
                    "messages": [{"role": "user", "content": format!("Key {secret}{filler}")}]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            let txt = r.text().await.unwrap();
            assert!(txt.contains(&secret), "stream {i} lost its secret: {txt}");
        }));
    }

    for res in join_all(futs).await {
        res.unwrap();
    }
}
