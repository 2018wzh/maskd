use maskd_core::{
    CacheConfig, EntityCategory, InferenceConfig, OpfDeviceKind, PolicyConfig, ScanUnit,
};
use maskd_detect_core::AsyncDetectorBackend;
use maskd_detect_opf::OpfDetector;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::time::{Duration, Instant};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

#[tokio::test]
async fn live_opf_worker_shm_inference_and_cache_hit() {
    let root = workspace_root();
    let model_dir = root.join("models/privacy-filter");
    let worker_bin = root.join("worker/opf-worker/build/opf-worker");
    if !worker_bin.exists() || !model_dir.join("privacy-filter-q8.gguf").exists() {
        eprintln!("skipping live opf_worker test: worker or model not yet built/downloaded");
        return;
    }

    let inf = InferenceConfig {
        enabled: true,
        worker_bin,
        model_dir,
        gguf_filename: "privacy-filter-q8.gguf".into(),
        device: OpfDeviceKind::Cpu,
        normal_workers: 1,
        bulk_workers: 1,
        bulk_threshold_tokens: 32_768,
        threads_per_worker: 8,
        window_tokens: 4096,
        context_tokens_per_side: 1024,
        queue_deadline_ms: 2000,
    };
    let det = OpfDetector::load(
        &inf,
        &CacheConfig::default(),
        [0x33u8; 32],
        2_097_152,
        64 * 1024 * 1024,
    )
    .expect("load OpfDetector");
    det.warmup().await.expect("warmup");
    assert!(det.is_healthy().await);

    let text = "Hi, my name is Wolfgang Muller and I live at 742 Evergreen Terrace in Springfield. Email me at wolfgang@corp.org.";
    let unit = ScanUnit {
        unit_id: 0,
        field_context: "messages[0].content".into(),
        text: Arc::from(text),
    };
    let policy = PolicyConfig {
        enable_opf: true,
        ..Default::default()
    };

    // Cold pass
    let deadline = Instant::now() + Duration::from_millis(2000);
    let out1 = det
        .detect_units("tenant-1", std::slice::from_ref(&unit), &policy, deadline)
        .await
        .expect("cold detect");
    assert_eq!(out1.cache_hits, 0);
    assert!(out1.forward_tokens_total > 0);
    let spans = &out1.spans_per_unit[0];
    eprintln!("Detected OPF spans: {:?}", spans);
    assert!(spans.iter().any(|s| s.category == EntityCategory::Person));

    // Hot UnitCache pass -> 0 forward tokens, 1 cache hit!
    let out2 = det
        .detect_units(
            "tenant-1",
            &[unit],
            &policy,
            Instant::now() + Duration::from_millis(2000),
        )
        .await
        .expect("hot detect");
    assert_eq!(out2.forward_tokens_total, 0);
    assert_eq!(out2.cache_hits, 1);
    assert_eq!(out2.spans_per_unit[0].len(), spans.len());

    // Queue deadline already expired -> 429 maskd_queue_deadline_exceeded!
    let expired_unit = ScanUnit {
        unit_id: 0,
        field_context: "expired".into(),
        text: Arc::from("My name is Alice Smith"),
    };
    let err = det
        .detect_units(
            "tenant-1",
            &[expired_unit],
            &policy,
            Instant::now() - Duration::from_millis(10),
        )
        .await
        .unwrap_err();
    assert_eq!(err.http_status_u16(), 429);
    assert_eq!(err.machine_code(), "maskd_queue_deadline_exceeded");
}

#[tokio::test]
async fn chaos_opf_worker_sigkill_triggers_auto_respawn_and_recovers() {
    let root = workspace_root();
    let model_dir = root.join("models/privacy-filter");
    let worker_bin = root.join("worker/opf-worker/build/opf-worker");
    if !worker_bin.exists() || !model_dir.join("privacy-filter-q8.gguf").exists() {
        return;
    }

    let inf = InferenceConfig {
        enabled: true,
        worker_bin,
        model_dir,
        gguf_filename: "privacy-filter-q8.gguf".into(),
        device: OpfDeviceKind::Cpu,
        normal_workers: 1,
        bulk_workers: 1,
        bulk_threshold_tokens: 32_768,
        threads_per_worker: 4,
        window_tokens: 4096,
        context_tokens_per_side: 1024,
        queue_deadline_ms: 5000,
    };
    let det = OpfDetector::load(
        &inf,
        &CacheConfig::default(),
        [0x44u8; 32],
        2_097_152,
        64 * 1024 * 1024,
    )
    .expect("load OpfDetector");
    det.warmup().await.expect("warmup");

    // Simulate worker crash via SIGKILL on all opf-worker child processes
    let _ = std::process::Command::new("pkill")
        .args(["-9", "-f", "norm-0_"])
        .status();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Next request must auto-respawn worker with bumped generation and succeed!
    let unit = ScanUnit {
        unit_id: 0,
        field_context: "chaos".into(),
        text: Arc::from("My name is Clara Oswald and I live in London."),
    };
    let policy = PolicyConfig {
        enable_opf: true,
        ..Default::default()
    };
    let out = det
        .detect_units(
            "chaos-tenant",
            &[unit],
            &policy,
            Instant::now() + Duration::from_millis(5000),
        )
        .await
        .expect("detector should auto-respawn after SIGKILL");
    assert!(out.spans_per_unit[0]
        .iter()
        .any(|s| s.category == EntityCategory::Person));
}
