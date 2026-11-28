use maskd_core::{CoverageReport, CoverageStatus, RequestOutcome, StoreConfig, StoreKind};
use maskd_crypto::MasterKeyring;
use maskd_store::{MaskdStore, NewVaultEntry, RequestCommitInput, SessionRecord};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

#[tokio::test]
async fn postgres_unnest_concurrent_convergence_and_revocation() {
    let Ok(pg_url) = std::env::var("MASKD_TEST_PG_URL") else {
        eprintln!("skipping postgres test: MASKD_TEST_PG_URL not set");
        return;
    };

    let store = Arc::new(
        MaskdStore::open(&StoreConfig {
            kind: StoreKind::Postgres,
            sqlite_core_path: Default::default(),
            sqlite_stats_path: Default::default(),
            postgres_url: Some(pg_url),
            postgres_max_pool_size: 16,
            sqlite_group_commit_ms: 0,
            ..Default::default()
        })
        .await
        .expect("connect postgres"),
    );

    let ds = Uuid::new_v4();
    let kr = MasterKeyring::from_passphrase_or_hex(ds, "pg-test-secret");
    let sid = Uuid::new_v4();
    let dek = maskd_crypto::SessionKeyMaterial::generate(ds, sid);
    let wrapped = kr.wrap_session_dek("pg-sub", sid, dek.raw_dek()).unwrap();

    let now = chrono::Utc::now();
    let sess = store
        .get_or_create_session(SessionRecord {
            session_id: sid,
            subject_id: "pg-sub".into(),
            upstream_id: "pg-up".into(),
            session_hash: [0x11u8; 32],
            generation: 1,
            wrapped_dek_key_id: wrapped.key_id,
            wrapped_dek_nonce: wrapped.nonce,
            wrapped_dek_ct: wrapped.ciphertext,
            idle_expires_at: now + chrono::Duration::hours(1),
            abs_expires_at: now + chrono::Duration::hours(24),
            revoked: false,
            created_at: now,
            last_active_at: now,
        })
        .await
        .unwrap();

    // 32 concurrent tasks racing on the same (session_id, orig_hmac) in PostgreSQL
    let orig_hmac = dek.original_hmac("SECRET", b"sk-pg-concurrent-key");
    let mut tasks = Vec::new();
    for i in 0..32usize {
        let st = Arc::clone(&store);
        let d = dek.clone();
        let s_id = sess.session_id;
        tasks.push(tokio::spawn(async move {
            let eid = Uuid::new_v4();
            let (nonce, ct) = d
                .encrypt_record("pg-sub", "vault_entry", &eid.to_string(), b"sk-pg-concurrent-key")
                .unwrap();
            let out = st
                .commit_request_and_entries(RequestCommitInput {
                    request_id: Uuid::new_v4(),
                    session_id: s_id,
                    session_generation: 1,
                    subject_id: "pg-sub".into(),
                    protocol: "openai_chat".into(),
                    config_revision: 1,
                    manifest_digest: [0x22u8; 32],
                    scanned_text_bytes: 128,
                    opaque_bytes: 0,
                    media_bytes: 0,
                    external_ref_count: 0,
                    coverage_status: "checked".into(),
                    new_entries: vec![NewVaultEntry {
                        entry_id: eid,
                        session_id: s_id,
                        orig_hmac,
                        alias: format!("__MASKD_SECRET_race{:06}__", i),
                        entity_type: "SECRET".into(),
                        is_literal_escape: false,
                        nonce,
                        ciphertext: ct,
                    }],
                    authorized_existing_entry_ids: vec![],
                    renew_idle_ttl_secs: 3600,
                })
                .await
                .unwrap();
            out.committed_entries[0].alias.clone()
        }));
    }

    let mut aliases = HashSet::new();
    for t in tasks {
        aliases.insert(t.await.unwrap());
    }
    assert_eq!(aliases.len(), 1);

    // Revoke session -> generation becomes 2 -> old generation commit must fail
    let generation = store.revoke_session(sess.session_id).await.unwrap();
    assert_eq!(generation, 2);

    let err = store
        .commit_request_and_entries(RequestCommitInput {
            request_id: Uuid::new_v4(),
            session_id: sess.session_id,
            session_generation: 1,
            subject_id: "pg-sub".into(),
            protocol: "openai_chat".into(),
            config_revision: 1,
            manifest_digest: [0u8; 32],
            scanned_text_bytes: 0,
            opaque_bytes: 0,
            media_bytes: 0,
            external_ref_count: 0,
            coverage_status: CoverageStatus::Checked.as_str().into(),
            new_entries: vec![],
            authorized_existing_entry_ids: vec![],
            renew_idle_ttl_secs: 3600,
        })
        .await;
    assert!(err.is_err());

    let _ = store
        .update_request_outcome(Uuid::new_v4(), RequestOutcome::Completed, "checked")
        .await;
    let _ = CoverageReport::default();
}
