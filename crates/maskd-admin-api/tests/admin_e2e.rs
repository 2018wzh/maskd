use maskd_admin_api::{build_admin_router, ensure_bootstrap_admin, AdminState};
use maskd_admin_types::{CreateKeySelectorReq, KeySelectorDto, LoginReq, LoginResp, SandboxRunReq, SandboxRunResp};
use maskd_core::{DispatchBarrierPair, MaskdConfig, StoreConfig, StoreKind};
use maskd_crypto::MasterKeyring;
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_opf::DetectionPipeline;
use maskd_proxy::ProxyState;
use maskd_store::MaskdStore;
use maskd_vault::VaultService;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn admin_ui_assets_rbac_csrf_key_isolation_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = MaskdConfig {
        store: StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: dir.path().join("core.db"),
            sqlite_stats_path: dir.path().join("stats.db"),
            postgres_url: None,
            postgres_max_pool_size: 4,
            sqlite_group_commit_ms: 0,
        },
        ..Default::default()
    };

    let store = MaskdStore::open(&cfg.store).await.unwrap();
    let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "admin-test-key");
    let barrier = DispatchBarrierPair::new_random([0x12u8; 32]);
    let vault = Arc::new(VaultService::new(
        store.clone(),
        kr,
        barrier.issuer(),
        8 * 1024 * 1024,
        cfg.privacy.placeholder.clone(),
    ));
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(DetectionPipeline::new(dict, None));
    let proxy = ProxyState::new(cfg, store, vault, pipeline, barrier.verifier()).unwrap();
    let admin = AdminState::new(proxy);
    ensure_bootstrap_admin(&admin, Some("test-admin-pw")).await.unwrap();

    let app = build_admin_router(admin);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Embedded UI HTML, MD3 CSS, and compiled WASM assets
    let idx = client.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(idx.status(), 200);
    assert!(idx.text().await.unwrap().contains("maskd"));

    let css = client.get(format!("http://{addr}/assets/md3.css")).send().await.unwrap();
    assert_eq!(css.status(), 200);
    assert!(css.text().await.unwrap().contains("--md-sys-color-primary"));

    let wasm = client.get(format!("http://{addr}/assets/maskd-admin-ui_bg.wasm")).send().await.unwrap();
    assert_eq!(wasm.status(), 200);
    assert!(wasm.bytes().await.unwrap().len() > 10_000);

    // 2. Unauthenticated overview denied
    let unauth = client.get(format!("http://{addr}/admin/v1/overview")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    // 3. Login + HttpOnly cookie + CSRF check
    let login_http = client
        .post(format!("http://{addr}/admin/v1/login"))
        .json(&LoginReq {
            username: "admin".into(),
            password: "test-admin-pw".into(),
        })
        .send()
        .await
        .unwrap();
    let set_cookie = login_http
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let login_resp: LoginResp = login_http.json().await.unwrap();
    assert_eq!(login_resp.role, "admin");

    // POST without CSRF header -> 403
    let no_csrf = client
        .post(format!("http://{addr}/admin/v1/key-selectors"))
        .header("cookie", &cookie_pair)
        .json(&CreateKeySelectorReq {
            raw_api_key: "sk-secret-raw-123".into(),
            subject_id: "sub1".into(),
            label: "k1".into(),
            policy_name: "default".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);

    // POST with CSRF header -> 201, and GET never echoes raw API key!
    let created = client
        .post(format!("http://{addr}/admin/v1/key-selectors"))
        .header("cookie", &cookie_pair)
        .header("x-csrf-token", &login_resp.csrf_token)
        .json(&CreateKeySelectorReq {
            raw_api_key: "sk-secret-raw-123".into(),
            subject_id: "sub1".into(),
            label: "k1".into(),
            policy_name: "default".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);

    let list_raw = client
        .get(format!("http://{addr}/admin/v1/key-selectors"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!list_raw.contains("sk-secret-raw-123"));
    let parsed: Vec<KeySelectorDto> = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(parsed.len(), 1);

    // DELETE key selector -> 204, list becomes empty, duplicate delete -> 404
    let key_id = parsed[0].id;
    let deleted = client
        .delete(format!("http://{addr}/admin/v1/key-selectors/{key_id}"))
        .header("cookie", &cookie_pair)
        .header("x-csrf-token", &login_resp.csrf_token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);

    let after_del: Vec<KeySelectorDto> = client
        .get(format!("http://{addr}/admin/v1/key-selectors"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(after_del.is_empty());

    let missing_del = client
        .delete(format!("http://{addr}/admin/v1/key-selectors/{key_id}"))
        .header("cookie", &cookie_pair)
        .header("x-csrf-token", &login_resp.csrf_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_del.status(), 404);

    // 4. Dictionary GET/POST roundtrip & Sandbox test
    let dict_up = client
        .post(format!("http://{addr}/admin/v1/dictionary"))
        .header("cookie", &cookie_pair)
        .header("x-csrf-token", &login_resp.csrf_token)
        .json(&maskd_admin_types::DictionaryUpdateReq {
            terms: vec![maskd_admin_types::DictionaryTermDto {
                term: "ProjectNebula".into(),
                category: maskd_core::EntityCategory::Custom,
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dict_up.status(), 204);

    let dict_get: maskd_admin_types::DictionaryUpdateReq = client
        .get(format!("http://{addr}/admin/v1/dictionary"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dict_get.terms.len(), 1);
    assert_eq!(dict_get.terms[0].term, "ProjectNebula");

    let sbx: SandboxRunResp = client
        .post(format!("http://{addr}/admin/v1/sandbox"))
        .header("cookie", &cookie_pair)
        .header("x-csrf-token", &login_resp.csrf_token)
        .json(&SandboxRunReq {
            text: "Call 13800138000".into(),
            session_id: "sbx".into(),
            policy_name: "default".into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sbx.masked_text.contains("__MASKD_PHONE_"));
    assert_eq!(sbx.restored_text, "Call 13800138000");

    // 5. Prometheus metrics
    let metrics = client.get(format!("http://{addr}/metrics")).send().await.unwrap();
    assert_eq!(metrics.status(), 200);
    assert!(metrics.text().await.unwrap().contains("maskd_admin_requests_total"));
}

#[tokio::test]
async fn desktop_local_direct_access_and_security_boundaries() {
    use maskd_core::RuntimeMode;
    use std::net::SocketAddr;

    async fn spawn_admin(mode: RuntimeMode) -> (SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MaskdConfig {
            mode,
            store: StoreConfig {
                kind: StoreKind::Sqlite,
                sqlite_core_path: dir.path().join("core.db"),
                sqlite_stats_path: dir.path().join("stats.db"),
                postgres_url: None,
                postgres_max_pool_size: 4,
                sqlite_group_commit_ms: 0,
            },
            ..Default::default()
        };
        let store = MaskdStore::open(&cfg.store).await.unwrap();
        let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "desktop-test-key");
        let barrier = DispatchBarrierPair::new_random([0x34u8; 32]);
        let vault = Arc::new(VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            8 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        ));
        let dict = Arc::new(DictionaryDetector::empty());
        let pipeline = Arc::new(DetectionPipeline::new(dict, None));
        let proxy = ProxyState::new(cfg, store, vault, pipeline, barrier.verifier()).unwrap();
        let admin = AdminState::new(proxy);
        ensure_bootstrap_admin(&admin, Some("test-admin-pw")).await.unwrap();

        let app = build_admin_router(admin);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
        (addr, dir)
    }

    let client = reqwest::Client::new();

    // 1. RuntimeMode::Local allows native Desktop direct access without login or CSRF
    let (local_addr, _local_dir) = spawn_admin(RuntimeMode::Local).await;

    let me_resp = client
        .get(format!("http://{local_addr}/admin/v1/me"))
        .header("x-maskd-client", "desktop")
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), 200);
    let me: LoginResp = me_resp.json().await.unwrap();
    assert_eq!(me.username, "desktop-local");
    assert_eq!(me.role, "admin");

    let ov = client
        .get(format!("http://{local_addr}/admin/v1/overview"))
        .header("x-maskd-client", "desktop")
        .send()
        .await
        .unwrap();
    assert_eq!(ov.status(), 200);

    let created = client
        .post(format!("http://{local_addr}/admin/v1/key-selectors"))
        .header("x-maskd-client", "desktop")
        .json(&CreateKeySelectorReq {
            raw_api_key: "sk-desktop-direct-key".into(),
            subject_id: "desktop-user".into(),
            label: "local-key".into(),
            policy_name: "default".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);

    // 2. Browser-originated requests or spoofed Host cannot bypass auth even with desktop header
    let with_origin = client
        .get(format!("http://{local_addr}/admin/v1/overview"))
        .header("x-maskd-client", "desktop")
        .header("origin", "http://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(with_origin.status(), 401);

    let with_sec_fetch = client
        .get(format!("http://{local_addr}/admin/v1/overview"))
        .header("x-maskd-client", "desktop")
        .header("sec-fetch-mode", "cors")
        .send()
        .await
        .unwrap();
    assert_eq!(with_sec_fetch.status(), 401);

    let with_bad_host = client
        .get(format!("http://{local_addr}/admin/v1/overview"))
        .header("x-maskd-client", "desktop")
        .header("host", "evil.example:8788")
        .send()
        .await
        .unwrap();
    assert_eq!(with_bad_host.status(), 401);

    // 3. RuntimeMode::Serve NEVER allows passwordless desktop bypass
    let (serve_addr, _serve_dir) = spawn_admin(RuntimeMode::Serve).await;
    let serve_denied = client
        .get(format!("http://{serve_addr}/admin/v1/overview"))
        .header("x-maskd-client", "desktop")
        .send()
        .await
        .unwrap();
    assert_eq!(serve_denied.status(), 401);
}
