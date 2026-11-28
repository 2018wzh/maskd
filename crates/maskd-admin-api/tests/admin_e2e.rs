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
            ..Default::default()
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
                ..Default::default()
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
        ensure_bootstrap_admin(&admin, Some("Test-Admin-Serve-Pw#2026!")).await.unwrap();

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

#[tokio::test]
async fn admin_security_hardening_bootstrap_logout_revocation_redaction_rate_limit_and_kek_rotation() {
    use maskd_admin_types::{ChangePasswordReq, ConfigRevisionDto, PolicyPublishReq, RotateKekReq};
    use maskd_core::{MaskdConfig, RuntimeMode};
    use maskd_crypto::hash_admin_password;
    use maskd_store::AdminUserRecord;

    // Finding 3: Serve config validation refuses non-loopback without TLS or trusted-edge assertion
    let mut insecure_serve = MaskdConfig {
        mode: RuntimeMode::Serve,
        listen: "0.0.0.0:8443".into(),
        ..Default::default()
    };
    assert!(insecure_serve.validate().is_err());
    insecure_serve.allow_insecure_http_behind_trusted_edge = true;
    assert!(insecure_serve.validate().is_ok());

    let dir = tempfile::tempdir().unwrap();
    let keyring_path = dir.path().join("master.keyring.json");
    let mut cfg = MaskdConfig {
        mode: RuntimeMode::Serve,
        store: StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: dir.path().join("core.db"),
            sqlite_stats_path: dir.path().join("stats.db"),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.admin.login_rate_limit_per_min = 4;
    cfg.admin.login_max_concurrent = 2;

    let store = MaskdStore::open(&cfg.store).await.unwrap();
    let ds = Uuid::from_u128(0xABCD_1234);
    let kr = MasterKeyring::from_passphrase_or_hex(ds, "initial-master-secret-key-2026");
    kr.save_to_file(&keyring_path).unwrap();
    let barrier = DispatchBarrierPair::new_random([0x88u8; 32]);
    let vault = Arc::new(
        VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            8 * 1024 * 1024,
            cfg.privacy.placeholder.clone(),
        )
        .with_keyring_file(Some(keyring_path.clone())),
    );
    let dict = Arc::new(DictionaryDetector::empty());
    let pipeline = Arc::new(DetectionPipeline::new(dict, None));
    let proxy = ProxyState::new(cfg.clone(), store.clone(), vault.clone(), pipeline, barrier.verifier()).unwrap();
    let admin = AdminState::new(proxy);

    // Finding 11: Serve bootstrap refuses missing, default, and weak passwords
    assert!(ensure_bootstrap_admin(&admin, None).await.is_err());
    assert!(ensure_bootstrap_admin(&admin, Some("maskd-admin")).await.is_err());
    assert!(ensure_bootstrap_admin(&admin, Some("short123")).await.is_err());
    let strong_pw = "Strong-Serve-Admin-Pw#2026!";
    ensure_bootstrap_admin(&admin, Some(strong_pw)).await.unwrap();

    // Also create a viewer user to test RBAC on /admin/v1/config/revisions
    let viewer_pw = "Viewer-Strong-Pass#2026!";
    store
        .upsert_admin_user(AdminUserRecord {
            username: "viewer1".into(),
            role: "viewer".into(),
            password_hash: hash_admin_password(viewer_pw).unwrap(),
            enabled: true,
        })
        .await
        .unwrap();

    // Pre-create an encrypted vault session before KEK rotation
    let pre_sess = vault
        .open_session("sub-rot", "up-rot", "rot-sess-1", 3600, 7200)
        .await
        .unwrap();
    let sess_id = pre_sess.session_id;

    let app = build_admin_router(admin);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();

    // Login as viewer
    let v_login: LoginResp = client
        .post(format!("http://{addr}/admin/v1/login"))
        .json(&LoginReq {
            username: "viewer1".into(),
            password: viewer_pw.into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v_tok = v_login.session_token.unwrap();

    // Finding 20: Viewer MUST get 403 on GET /admin/v1/config/revisions
    let v_rev = client
        .get(format!("http://{addr}/admin/v1/config/revisions"))
        .header("authorization", format!("Bearer {v_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(v_rev.status(), 403);

    // Login as admin
    let a_login: LoginResp = client
        .post(format!("http://{addr}/admin/v1/login"))
        .json(&LoginReq {
            username: "admin".into(),
            password: strong_pw.into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a_tok = a_login.session_token.unwrap();
    let a_csrf = a_login.csrf_token;

    // Finding 20: Published YAML containing plaintext postgres password is redacted in DB & response
    let yaml_with_secret = r#"
schema_version: 1
mode: local
listen: "127.0.0.1:8787"
store:
  kind: postgres
  postgres_url: "postgres://maskd_app:SuperSecretDbPass99@127.0.0.1:5432/maskd"
policies:
  default: {}
"#;
    let pub_resp = client
        .post(format!("http://{addr}/admin/v1/config/publish"))
        .header("authorization", format!("Bearer {a_tok}"))
        .header("x-csrf-token", &a_csrf)
        .json(&PolicyPublishReq {
            expected_revision: None,
            yaml_body: yaml_with_secret.into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), 200);
    let rev_dto: ConfigRevisionDto = pub_resp.json().await.unwrap();
    assert!(!rev_dto.yaml_body.contains("SuperSecretDbPass99"));
    assert!(rev_dto.yaml_body.contains("***:***@"));

    // Finding 16: Durable KEK rotation persists keyring and rewraps active session DEKs in DB
    let rot_resp = client
        .post(format!("http://{addr}/admin/v1/maintenance/rotate-kek"))
        .header("authorization", format!("Bearer {a_tok}"))
        .header("x-csrf-token", &a_csrf)
        .json(&RotateKekReq {
            new_key_id: "kek-v2".into(),
            new_secret_hex_or_passphrase: "Rotated-Secret-Material-2026-V2".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), 200);

    // Simulate process restart loading ONLY the persisted keyring file -> rewrapped session opens cleanly!
    let reloaded_kr = MasterKeyring::load_from_file(ds, &keyring_path).unwrap();
    assert_eq!(reloaded_kr.active_key_id, "kek-v2");
    let reloaded_vault = VaultService::new(
        store.clone(),
        reloaded_kr,
        barrier.issuer(),
        8 * 1024 * 1024,
        cfg.privacy.placeholder.clone(),
    );
    let reopened = reloaded_vault
        .open_session_by_id(sess_id, "sub-rot", "up-rot")
        .await
        .unwrap()
        .expect("session must decrypt after restart with rotated KEK");
    assert_eq!(reopened.session_id, sess_id);

    // Finding 19: Logout revokes server-side session immediately
    let lo = client
        .post(format!("http://{addr}/admin/v1/logout"))
        .header("authorization", format!("Bearer {v_tok}"))
        .header("x-csrf-token", &v_login.csrf_token)
        .send()
        .await
        .unwrap();
    assert_eq!(lo.status(), 204);
    let after_lo = client
        .get(format!("http://{addr}/admin/v1/me"))
        .header("authorization", format!("Bearer {v_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_lo.status(), 401);

    // Finding 19: Password change revokes all existing sessions for that user
    let chg = client
        .post(format!("http://{addr}/admin/v1/auth/password"))
        .header("authorization", format!("Bearer {a_tok}"))
        .header("x-csrf-token", &a_csrf)
        .json(&ChangePasswordReq {
            current_password: strong_pw.into(),
            new_password: "New-Strong-Admin-Pw#2027!".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(chg.status(), 204);
    let after_chg = client
        .get(format!("http://{addr}/admin/v1/me"))
        .header("authorization", format!("Bearer {a_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_chg.status(), 401);

    // Finding 17: Rate limit on /admin/v1/login returns 429 + Retry-After and records metrics
    // (Already made 2 logins from 127.0.0.1; 2 more hit limit=4, 5th returns 429)
    let mut saw_429 = false;
    for _ in 0..5 {
        let r = client
            .post(format!("http://{addr}/admin/v1/login"))
            .json(&LoginReq {
                username: "admin".into(),
                password: "wrong-password-123".into(),
            })
            .send()
            .await
            .unwrap();
        if r.status() == 429 {
            assert!(r.headers().contains_key("retry-after"));
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 Too Many Requests from login rate limiter");
    let prom = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("maskd_admin_login_rate_limited_total"));
    assert!(prom.contains("maskd_admin_login_failures_total"));
}
