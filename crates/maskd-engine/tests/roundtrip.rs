//! End-to-end checks for the in-process engine: masking, alias stability,
//! per-entity policies, JSON splicing, streaming restoration, and counters.

use maskd_core::{EntityAction, EntityCategory, ProtocolKind};
use maskd_engine::{EngineConfig, EngineError, MaskEngine};
use serde_json::json;

const PHONE: &str = "13800138000";
const SECRET: &str = "sk-proj-9x8y7z6w5v4u3t2s1r";

fn chat_request(text: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "model": "test-model",
        "stream": true,
        "messages": [
            { "role": "system", "content": "You are a helpful assistant." },
            { "role": "user", "content": text }
        ]
    }))
    .expect("request fixture serializes")
}

async fn engine(dir: &tempfile::TempDir) -> MaskEngine {
    MaskEngine::open(EngineConfig::new(dir.path()))
        .await
        .expect("engine opens")
}

/// Every alias in a masked body, for the stability assertions below.
fn aliases_in(body: &[u8]) -> Vec<String> {
    let value: serde_json::Value = serde_json::from_slice(body).expect("masked body stays JSON");
    let mut found = Vec::new();
    collect_aliases(&value, &mut found);
    found.sort();
    found.dedup();
    found
}

fn collect_aliases(value: &serde_json::Value, found: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => {
            for token in text.split_whitespace() {
                if token.starts_with("__MASKD_") || token.starts_with("[REDACTED_") {
                    found.push(token.trim_matches(|c: char| !c.is_alphanumeric() && c != '_').to_string());
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|item| collect_aliases(item, found)),
        serde_json::Value::Object(map) => map.values().for_each(|item| collect_aliases(item, found)),
        _ => {}
    }
}

#[tokio::test]
async fn masks_phone_and_secret_into_placeholders() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;

    let masked = engine
        .mask_body(
            ProtocolKind::OpenAiChat,
            &chat_request(&format!("Call {PHONE} with key {SECRET} please")),
            "session-a",
            false,
        )
        .await
        .expect("masking succeeds");

    let text = String::from_utf8(masked.body.clone()).expect("masked body is utf8");
    assert!(!text.contains(PHONE), "phone must not survive masking: {text}");
    assert!(!text.contains(SECRET), "secret must not survive masking: {text}");
    assert!(text.contains("__MASKD_"), "masked body carries aliases: {text}");
    assert!(masked.spans >= 2, "expected at least phone + secret: {}", masked.spans);
    assert!(masked.categories.contains_key("PHONE"));
    serde_json::from_slice::<serde_json::Value>(&masked.body).expect("masked body is valid JSON");

    let stats = engine.stats();
    assert_eq!(stats.requests_masked, 1);
    assert!(stats.spans_masked >= 2);
    assert!(stats.bytes_in > 0 && stats.bytes_out > 0);
}

#[tokio::test]
async fn aliases_are_stable_across_requests() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;
    let body = chat_request(&format!("Call {PHONE} tomorrow"));

    let first = engine
        .mask_body(ProtocolKind::OpenAiChat, &body, "session-stable", false)
        .await
        .expect("first mask");
    let second = engine
        .mask_body(ProtocolKind::OpenAiChat, &body, "session-stable", false)
        .await
        .expect("second mask");

    assert_eq!(first.body, second.body, "same session must reuse aliases");
    assert_eq!(aliases_in(&first.body), aliases_in(&second.body));
}

#[tokio::test]
async fn sessions_do_not_share_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;
    let body = chat_request(&format!("Call {PHONE} tomorrow"));

    let a = engine
        .mask_body(ProtocolKind::OpenAiChat, &body, "session-a", false)
        .await
        .expect("session a");
    let b = engine
        .mask_body(ProtocolKind::OpenAiChat, &body, "session-b", false)
        .await
        .expect("session b");

    assert_ne!(
        aliases_in(&a.body),
        aliases_in(&b.body),
        "different sessions must not collide on aliases"
    );
}

#[tokio::test]
async fn restores_non_stream_response() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;

    let masked = engine
        .mask_body(
            ProtocolKind::OpenAiChat,
            &chat_request(&format!("Call {PHONE}")),
            "session-restore",
            false,
        )
        .await
        .expect("mask");
    let alias = aliases_in(&masked.body)
        .into_iter()
        .find(|alias| alias.contains("PHONE"))
        .expect("a phone alias exists");

    let response = serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": format!("Dialing {alias} now") } }]
    }))
    .unwrap();

    let restored = engine
        .restore_body(&masked.restore_token, ProtocolKind::OpenAiChat, &response)
        .expect("restore");
    let text = String::from_utf8(restored).unwrap();
    assert!(text.contains(PHONE), "restored response carries the original: {text}");
    assert!(!text.contains("__MASKD_"));
    assert_eq!(engine.stats().restore_calls, 1);
}

#[tokio::test]
async fn restores_sse_alias_split_across_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;

    let masked = engine
        .mask_body(
            ProtocolKind::OpenAiChat,
            &chat_request(&format!("Call {PHONE}")),
            "session-sse",
            false,
        )
        .await
        .expect("mask");
    let alias = aliases_in(&masked.body)
        .into_iter()
        .find(|alias| alias.contains("PHONE"))
        .expect("a phone alias exists");

    let event = format!(
        "data: {}\n\n",
        json!({ "choices": [{ "index": 0, "delta": { "content": format!("dial {alias} today") } }] })
    );
    let split = alias.len() / 2;
    let cut = event.find(&alias).expect("alias is inside the event") + split;
    let (head, tail) = event.split_at(cut);

    let mut restorer = engine
        .take_restorer(&masked.restore_token, ProtocolKind::OpenAiChat, false)
        .expect("restorer");
    let mut out = restorer.push_chunk(head.as_bytes()).expect("head");
    out.extend(restorer.push_chunk(tail.as_bytes()).expect("tail"));
    out.extend(restorer.finish().expect("finish"));

    let text = String::from_utf8(out).unwrap();
    assert!(text.contains(PHONE), "split alias restored: {text}");
    assert!(!text.contains("__MASKD_"));
}

#[tokio::test]
async fn block_policy_refuses_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config
        .policy
        .entity_actions
        .insert(EntityCategory::Secret, EntityAction::Block);
    let engine = MaskEngine::open(config).await.expect("engine opens");

    let error = engine
        .mask_body(
            ProtocolKind::OpenAiChat,
            &chat_request(&format!("key {SECRET}")),
            "session-block",
            false,
        )
        .await
        .expect_err("block policy rejects the request");
    match error {
        EngineError::Blocked(category) => assert_eq!(category, "SECRET"),
        other => panic!("expected Blocked, got {other}"),
    }
    assert_eq!(engine.stats().requests_masked, 0);
}

#[tokio::test]
async fn redact_policy_replaces_without_alias() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config
        .policy
        .entity_actions
        .insert(EntityCategory::Phone, EntityAction::Redact);
    let engine = MaskEngine::open(config).await.expect("engine opens");

    let masked = engine
        .mask_body(
            ProtocolKind::OpenAiChat,
            &chat_request(&format!("Call {PHONE}")),
            "session-redact",
            false,
        )
        .await
        .expect("mask");
    let text = String::from_utf8(masked.body.clone()).unwrap();
    assert!(!text.contains(PHONE));
    assert!(text.contains("[REDACTED_PHONE]"), "redaction marker: {text}");
    assert_eq!(masked.categories.get("PHONE"), Some(&1));
}

#[tokio::test]
async fn detect_text_reports_categories_without_masking() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;

    let spans = engine
        .detect_text(&format!("Call {PHONE} or write to dev@acme-widgets.cn"), "session-detect")
        .await
        .expect("detect");
    let categories: Vec<&str> = spans.iter().map(|span| span.category.as_str()).collect();
    assert!(categories.contains(&"PHONE"), "categories: {categories:?}");
    assert!(categories.contains(&"EMAIL"), "categories: {categories:?}");
    assert_eq!(engine.stats().requests_masked, 0, "detect must not mask");
}

#[tokio::test]
async fn dictionary_terms_survive_policy_updates() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;

    let mut policy = engine.config().policy.clone();
    policy.dictionary_terms = vec!["Operation-Moonraker".to_string()];
    engine.update_policy(policy).expect("policy update");

    let spans = engine
        .detect_text("Project Operation-Moonraker ships Friday", "session-dict")
        .await
        .expect("detect");
    assert!(
        spans.iter().any(|span| span.category == "CUSTOM"),
        "dictionary hit expected: {spans:?}"
    );
}

#[tokio::test]
async fn unknown_restore_token_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&dir).await;
    let error = engine
        .restore_body("not-a-token", ProtocolKind::OpenAiChat, b"{}")
        .expect_err("unknown token");
    assert!(matches!(error, EngineError::RestoreTokenMissing));
}
