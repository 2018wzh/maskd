//! Neural-detector wire-up checks.
//!
//! A mock [`AsyncDetectorBackend`] exercises everything an in-process host does
//! with OPF — pipeline construction, span merging into masking, per-call token
//! counters, and status reporting — on every platform. This matters because the
//! real worker is POSIX-only, so a Windows CI run can still prove the wiring.
//!
//! The last test runs the real worker and is `#[ignore]`d; enable it with:
//!
//! ```text
//! MASKD_OPF_WORKER=<path to opf-worker>
//! MASKD_OPF_MODEL_DIR=<dir with tokenizer.json/config.json/*.gguf>
//! cargo test -p maskd-engine --test opf_backend -- --ignored
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use maskd_core::{DetectorEngine, DetectorPriority, EntityCategory, PolicyConfig, ScanUnit, Span};
use maskd_detect_core::{AsyncDetectorBackend, OpfBatchOutput};
use maskd_engine::{EngineConfig, MaskEngine};
use serde_json::json;
use tokio::time::Instant;

/// Marks the text the mock backend claims as a person.
const MARKER: &str = "Zeta-998877";

/// A phone number the deterministic rules always catch.
const PHONE: &str = "+86 138 0013 8000";

struct MarkerBackend {
    calls: AtomicU64,
}

impl AsyncDetectorBackend for MarkerBackend {
    fn name(&self) -> &'static str {
        "mock_opf"
    }

    fn detect_units<'a>(
        &'a self,
        _isolation_domain: &'a str,
        units: &'a [ScanUnit],
        _policy: &'a PolicyConfig,
        _queue_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = maskd_core::Result<OpfBatchOutput>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut spans_per_unit = Vec::with_capacity(units.len());
            let mut tokens = 0u64;
            for unit in units {
                let mut spans = Vec::new();
                for (start, _) in unit.text.match_indices(MARKER) {
                    spans.push(Span {
                        start,
                        end: start + MARKER.len(),
                        category: EntityCategory::Person,
                        confidence: 0.97,
                        priority: DetectorPriority::Model,
                        engine: DetectorEngine::Opf,
                    });
                    tokens += 1;
                }
                spans_per_unit.push(spans);
            }
            Ok(OpfBatchOutput {
                spans_per_unit,
                opf_tokens_total: tokens,
                forward_tokens_total: tokens,
                cache_hits: 0,
            })
        })
    }
}

fn chat_request(text: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "model": "test-model",
        "stream": true,
        "messages": [{ "role": "user", "content": text }]
    }))
    .expect("request fixture serializes")
}

#[tokio::test]
async fn neural_spans_join_the_rules_and_are_masked() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config.inference.enabled = true;
    let backend = Arc::new(MarkerBackend {
        calls: AtomicU64::new(0),
    });
    let engine = MaskEngine::open_with_opf_backend(config, backend.clone())
        .await
        .expect("engine opens with an injected backend");

    let masked = engine
        .mask_body(
            maskd_core::ProtocolKind::OpenAiChat,
            &chat_request(&format!("Client {MARKER} asked about invoices")),
            "session-opf",
            false,
        )
        .await
        .expect("masking succeeds");

    let text = String::from_utf8(masked.body.clone()).unwrap();
    assert!(!text.contains(MARKER), "the model span must be masked: {text}");
    assert_eq!(masked.categories.get("PERSON"), Some(&1), "{:?}", masked.categories);
    assert_eq!(backend.calls.load(Ordering::Relaxed), 1);

    let stats = engine.stats();
    assert!(stats.opf_enabled);
    assert_eq!(stats.opf_tokens, 1, "per-call token accounting");
    assert_eq!(stats.opf_forward_tokens, 1);
    assert_eq!(stats.opf_cache_hits, 0);
    assert_eq!(stats.opf_errors, 0);
}

#[tokio::test]
async fn rules_only_engines_report_disabled_neural_detection() {
    let dir = tempfile::tempdir().unwrap();
    let engine = MaskEngine::open(EngineConfig::new(dir.path()))
        .await
        .expect("engine opens");
    let stats = engine.stats();
    assert!(!stats.opf_enabled);
    assert_eq!(stats.opf_state, "disabled");
    assert_eq!(engine.opf_status().state, "disabled");
}

#[tokio::test]
async fn injected_backend_reports_starting_until_probed() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config.inference.enabled = true;
    let engine = MaskEngine::open_with_opf_backend(
        config,
        Arc::new(MarkerBackend {
            calls: AtomicU64::new(0),
        }),
    )
    .await
    .expect("engine opens");
    let status = engine.opf_status();
    assert_eq!(status.state, "starting");
    assert!(status.active());
    // Probing an injected backend reports health without a real worker.
    let probed = engine.refresh_opf_health().await;
    assert_eq!(probed.state, "ready");
}

#[tokio::test]
async fn oversized_bodies_keep_rules_but_skip_the_model() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config.inference.enabled = true;
    // One token of budget: every body is "too large" for the model.
    config.opf_max_scan_tokens = 1;
    let backend = Arc::new(MarkerBackend {
        calls: AtomicU64::new(0),
    });
    let engine = MaskEngine::open_with_opf_backend(config, backend.clone())
        .await
        .expect("engine opens");

    let masked = engine
        .mask_body(
            maskd_core::ProtocolKind::OpenAiChat,
            &chat_request(&format!("Client {MARKER} can be reached at {PHONE}")),
            "session-budget",
            false,
        )
        .await
        .expect("masking succeeds");

    let text = String::from_utf8(masked.body.clone()).unwrap();
    assert!(text.contains(MARKER), "the model must not run past the budget: {text}");
    assert!(text.contains("__MASKD_PHONE_"), "rules still apply: {text}");
    assert_eq!(backend.calls.load(Ordering::Relaxed), 0);
    let stats = engine.stats();
    assert_eq!(stats.opf_skipped, 1);
    assert_eq!(stats.opf_tokens, 0);
}

/// Real worker end-to-end; requires a built `opf-worker` and downloaded model.
#[cfg(any(unix, windows))]
#[tokio::test]
#[ignore = "requires MASKD_OPF_WORKER and MASKD_OPF_MODEL_DIR"]
async fn real_opf_worker_detects_a_person() {
    let worker = std::env::var("MASKD_OPF_WORKER").expect("MASKD_OPF_WORKER");
    let model_dir = std::env::var("MASKD_OPF_MODEL_DIR").expect("MASKD_OPF_MODEL_DIR");
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path());
    config.inference.enabled = true;
    config.inference.worker_bin = worker.into();
    config.inference.model_dir = model_dir.into();
    config.inference.device = maskd_core::OpfDeviceKind::Cpu;
    config.inference.normal_workers = 1;
    config.inference.threads_per_worker = 4;

    let engine = MaskEngine::open(config).await.expect("engine opens");
    // The pool loads the GGUF asynchronously; wait for the probe to settle.
    let mut status = engine.opf_status();
    for _ in 0..120 {
        status = engine.refresh_opf_health().await;
        if status.state == "ready" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert_eq!(status.state, "ready", "{status:?}");

    let spans = engine
        .detect_text("Contact Jane Doe at the Delhi office", "opf-session")
        .await
        .expect("detect");
    assert!(
        spans.iter().any(|span| span.category == "PERSON"),
        "expected a PERSON span, got {spans:?}"
    );
    assert!(engine.stats().opf_tokens > 0);
}
