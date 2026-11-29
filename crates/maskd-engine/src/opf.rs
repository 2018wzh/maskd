//! Neural (OPF) detector wiring for the in-process engine.
//!
//! The ML detector never runs inside this process: `maskd-detect-opf` spawns the
//! isolated `opf-worker` child and talks to it over shared memory plus a control
//! socket, exactly as the reverse proxy does. This module owns the three things a
//! host integration needs on top of that: platform support, model/worker
//! readiness with actionable detail, and a status value a UI can render.
//!
//! OPF is POSIX-only upstream: the worker uses `shm_open`/`mmap` and a Unix
//! domain socket, and `maskd-detect-opf` ships a stub that refuses to start on
//! native Windows. This engine reports that as [`OpfStatus::unsupported`] instead
//! of failing the whole engine, so rules-only detection keeps working.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use maskd_core::InferenceConfig;
use maskd_detect_opf::OpfDetector;
use serde::Serialize;

/// Required model files, besides the configured GGUF itself.
pub const REQUIRED_MODEL_FILES: [&str; 2] = ["config.json", "tokenizer.json"];
/// Calibration file the loader treats as optional.
pub const OPTIONAL_MODEL_FILES: [&str; 1] = ["viterbi_calibration.json"];

/// Whether this build can host the isolated OPF worker at all.
///
/// Unix uses POSIX shared memory plus a Unix domain socket; Windows uses named
/// shared memory plus a named pipe (`maskd-detect-opf::shm_client`).
pub fn supported() -> bool {
    cfg!(any(unix, windows))
}

/// Explanation shown when the platform cannot run the worker.
pub fn unsupported_reason() -> String {
    "the isolated OPF worker needs a shared-memory transport, which this target provides \
     neither through POSIX shared memory nor through Win32 named shared memory; run maskd on \
     Linux, macOS, WSL2, or Windows"
        .to_string()
}

/// One model directory inspection result.
#[derive(Debug, Clone, Serialize)]
pub struct ModelReadiness {
    /// Directory inspected.
    pub dir: PathBuf,
    /// Required files that exist.
    pub present: Vec<String>,
    /// Required files that are missing.
    pub missing: Vec<String>,
    /// Optional files that are missing (degraded, not fatal).
    pub optional_missing: Vec<String>,
    /// Total size of the present files.
    pub bytes: u64,
}

impl ModelReadiness {
    /// Whether every required file is present.
    pub fn ready(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Inspect a model directory without loading the tokenizer or starting a worker.
pub fn inspect_model_dir(dir: &Path, gguf_filename: &str) -> ModelReadiness {
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut optional_missing = Vec::new();
    let mut bytes = 0u64;

    let mut required: Vec<String> = REQUIRED_MODEL_FILES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    required.push(gguf_filename.to_string());

    for name in required {
        let file = dir.join(&name);
        match std::fs::metadata(&file) {
            Ok(meta) if meta.is_file() => {
                present.push(name);
                bytes = bytes.saturating_add(meta.len());
            }
            _ => missing.push(name),
        }
    }
    for name in OPTIONAL_MODEL_FILES {
        if !dir.join(name).is_file() {
            optional_missing.push(name.to_string());
        }
    }

    ModelReadiness {
        dir: dir.to_path_buf(),
        present,
        missing,
        optional_missing,
        bytes,
    }
}

/// Lifecycle of the neural detector inside one engine.
///
/// `starting` means the worker pool exists but has not answered a probe yet;
/// detection still runs, and a failed warmup moves the state to `degraded`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct OpfStatus {
    /// Machine state: `disabled`, `unsupported_platform`, `missing_model`,
    /// `missing_worker`, `starting`, `ready`, `degraded`, or `failed`.
    pub state: String,
    /// Resolved device (`auto`, `cpu`, `cuda`).
    pub device: Option<String>,
    /// Normal-priority worker count.
    pub normal_workers: usize,
    /// Bulk worker count.
    pub bulk_workers: usize,
    /// GGUF file name in use.
    pub model: Option<String>,
    /// Model directory in use.
    pub model_dir: Option<PathBuf>,
    /// Worker executable in use.
    pub worker_bin: Option<PathBuf>,
    /// Human-readable explanation for a non-ready state.
    pub reason: Option<String>,
    /// Required model files that are missing.
    pub missing: Vec<String>,
    /// Optional model files that are missing.
    pub optional_missing: Vec<String>,
}

/// Internal state tags, kept private so the wire form stays a plain struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpfStatusState {
    Disabled,
    UnsupportedPlatform,
    MissingModel,
    MissingWorker,
    Starting,
    Ready,
    Degraded,
    Failed,
}

impl OpfStatus {
    /// The host disabled neural detection.
    pub fn disabled() -> Self {
        Self::from_state(OpfStatusState::Disabled, None)
    }

    /// This platform cannot host the isolated worker.
    pub fn unsupported(reason: String) -> Self {
        Self::from_state(OpfStatusState::UnsupportedPlatform, Some(reason))
    }

    /// Loading or probing failed for a reason the host should surface verbatim.
    pub fn failed(reason: String) -> Self {
        Self::from_state(OpfStatusState::Failed, Some(reason))
    }

    /// A worker pool exists but has not answered a probe yet.
    pub(crate) fn starting(config: &InferenceConfig) -> Self {
        Self::from_state(OpfStatusState::Starting, None).with_identity(config)
    }

    fn from_state(state: OpfStatusState, reason: Option<String>) -> Self {
        Self {
            state: match state {
                OpfStatusState::Disabled => "disabled",
                OpfStatusState::UnsupportedPlatform => "unsupported_platform",
                OpfStatusState::MissingModel => "missing_model",
                OpfStatusState::MissingWorker => "missing_worker",
                OpfStatusState::Starting => "starting",
                OpfStatusState::Ready => "ready",
                OpfStatusState::Degraded => "degraded",
                OpfStatusState::Failed => "failed",
            }
            .to_string(),
            reason,
            ..Default::default()
        }
    }

    /// Whether neural detection is participating in requests.
    pub fn active(&self) -> bool {
        matches!(self.state.as_str(), "starting" | "ready" | "degraded")
    }

    /// Whether a probe succeeded.
    pub fn ready(&self) -> bool {
        self.state == "ready"
    }

    /// Fill the identity fields every non-disabled status reports.
    fn with_identity(mut self, config: &InferenceConfig) -> Self {
        self.device = Some(format!("{:?}", config.device).to_lowercase());
        self.normal_workers = config.normal_workers;
        self.bulk_workers = config.bulk_workers;
        self.model = Some(config.gguf_filename.clone());
        self.model_dir = Some(config.model_dir.clone());
        self.worker_bin = Some(config.worker_bin.clone());
        self
    }
}

/// Attempt to load the neural detector, reporting why it is unavailable instead of failing.
pub(crate) fn load(
    config: &InferenceConfig,
    cache: &maskd_core::CacheConfig,
    cache_key: [u8; 32],
    max_scan_tokens: usize,
    max_decoded_bytes: usize,
) -> (Option<Arc<OpfDetector>>, OpfStatus) {
    if !config.enabled {
        return (None, OpfStatus::disabled().with_identity(config));
    }
    if !supported() {
        return (
            None,
            OpfStatus::unsupported(unsupported_reason()).with_identity(config),
        );
    }
    let readiness = inspect_model_dir(&config.model_dir, &config.gguf_filename);
    if !readiness.ready() {
        let mut status = OpfStatus::from_state(
            OpfStatusState::MissingModel,
            Some(format!(
                "model directory {} is missing {}",
                readiness.dir.display(),
                readiness.missing.join(", ")
            )),
        )
        .with_identity(config);
        status.missing = readiness.missing;
        status.optional_missing = readiness.optional_missing;
        return (None, status);
    }
    if !config.worker_bin.is_file() {
        let mut status = OpfStatus::from_state(
            OpfStatusState::MissingWorker,
            Some(format!(
                "opf-worker executable not found at {}",
                config.worker_bin.display()
            )),
        )
        .with_identity(config);
        status.optional_missing = readiness.optional_missing;
        return (None, status);
    }

    match OpfDetector::load(
        config,
        cache,
        cache_key,
        max_scan_tokens,
        max_decoded_bytes,
    ) {
        Ok(detector) => (
            Some(Arc::new(detector)),
            OpfStatus::starting(config),
        ),
        Err(error) => (
            None,
            OpfStatus::from_state(OpfStatusState::Failed, Some(error.to_string()))
                .with_identity(config),
        ),
    }
}

/// Map a warmup or health outcome onto the status the host displays.
pub(crate) fn settle(status: &OpfStatus, healthy: bool, detail: Option<String>) -> OpfStatus {
    if !status.active() {
        return status.clone();
    }
    let mut next = if healthy {
        OpfStatus::from_state(OpfStatusState::Ready, None)
    } else {
        OpfStatus::from_state(
            OpfStatusState::Degraded,
            Some(detail.unwrap_or_else(|| "worker pool reported an unhealthy state".to_string())),
        )
    };
    next.device = status.device.clone();
    next.normal_workers = status.normal_workers;
    next.bulk_workers = status.bulk_workers;
    next.model = status.model.clone();
    next.model_dir = status.model_dir.clone();
    next.worker_bin = status.worker_bin.clone();
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_reports_every_missing_file() {
        let dir = std::env::temp_dir().join(format!("maskd-engine-opf-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let readiness = inspect_model_dir(&dir, "privacy-filter-q8.gguf");
        assert!(!readiness.ready());
        assert_eq!(readiness.missing.len(), 3);
        assert_eq!(readiness.optional_missing.len(), 1);
        std::fs::write(dir.join("config.json"), b"{}").unwrap();
        let partial = inspect_model_dir(&dir, "privacy-filter-q8.gguf");
        assert_eq!(partial.present, vec!["config.json".to_string()]);
        assert_eq!(partial.missing.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn disabled_config_never_reports_platform_limits() {
        let config = InferenceConfig::default();
        let (detector, status) = load(&config, &Default::default(), [0u8; 32], 1024, 1024);
        assert!(detector.is_none());
        assert_eq!(status.state, "disabled");
        assert!(!status.active());
    }

    #[test]
    fn enabled_config_reports_the_platform_verdict() {
        let config = InferenceConfig {
            enabled: true,
            model_dir: std::env::temp_dir(),
            worker_bin: std::env::temp_dir().join("does-not-exist"),
            ..InferenceConfig::default()
        };
        let (detector, status) = load(&config, &Default::default(), [0u8; 32], 1024, 1024);
        assert!(detector.is_none());
        if supported() {
            assert_eq!(status.state, "missing_model");
        } else {
            assert_eq!(status.state, "unsupported_platform");
            assert!(status.reason.unwrap().contains("shared-memory"));
        }
    }

    #[test]
    fn settling_a_started_worker_reports_ready_or_degraded() {
        let config = InferenceConfig {
            enabled: true,
            ..InferenceConfig::default()
        };
        let starting = OpfStatus::from_state(OpfStatusState::Starting, None).with_identity(&config);
        assert!(starting.active());
        let ready = settle(&starting, true, None);
        assert_eq!(ready.state, "ready");
        assert!(ready.reason.is_none());
        let degraded = settle(&starting, false, Some("probe timed out".into()));
        assert_eq!(degraded.state, "degraded");
        assert_eq!(degraded.reason.as_deref(), Some("probe timed out"));
        assert_eq!(settle(&OpfStatus::disabled(), true, None).state, "disabled");
    }
}
