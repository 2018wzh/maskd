//! In-process masking engine.
//!
//! `maskd` normally runs as a reverse proxy: the HTTP layer reads a provider
//! request, the protocol crates extract scannable units, detection finds spans,
//! the vault assigns stable aliases and commits them, and the splicer rewrites
//! the body. This crate exposes the same pipeline as a library so a host that
//! intercepts provider traffic itself (a Node/Electron harness, an SDK bridge)
//! can mask request bytes and restore response bytes without opening a socket,
//! running a second process, or shipping the admin console.
//!
//! The wire-format work is not reimplemented here: request extraction, JSON
//! byte-span splicing, signed-block handling, and per-protocol SSE restoration
//! all come from [`maskd_protocol`], and alias convergence, literal escaping,
//! per-entity actions, and session key material come from [`maskd_vault`].
//!
//! Deliberately out of scope: the OPF neural detector (it needs the isolated
//! C++ worker), HTTP transport, admin API, metrics endpoint, and PostgreSQL
//! storage. Rules-only detection is what an in-process host can run safely.

pub mod opf;
pub mod protocol;
pub mod restore;
pub mod stats;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use maskd_core::{
    CoverageStatus, DispatchBarrierPair, EntityAction, EntityCategory, InferenceConfig, LimitsConfig,
    MaskdConfig, MaskdError, PlaceholderConfig, PolicyConfig, ProtocolKind, Result as MaskdResult,
    ScanUnit, Span, ToolArgsRestoreMode,
};
pub use maskd_core::ProtocolKind as Protocol;
use maskd_crypto::MasterKeyring;
use maskd_detect_core::AsyncDetectorBackend;
use maskd_detect_dict::{DictionaryDetector, DictionaryEntry};
use maskd_detect_opf::{DetectionPipeline, OpfDetector};
use maskd_protocol::{
    AnthropicChatAdapter, GeminiAdapter, OpenAiChatAdapter, OpenAiResponsesAdapter, RewritePlan,
    apply_rewrite_plan, flatten_chunks,
};
use maskd_store::MaskdStore;
use maskd_vault::{AuthorizedRestoreMap, SessionHandle, VaultService};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use opf::{ModelReadiness, OpfStatus, inspect_model_dir, supported as opf_supported};
pub use restore::EngineRestorer;
pub use stats::{EngineStats, StatsSnapshot};

/// Failures the host integration must distinguish.
#[derive(Debug)]
pub enum EngineError {
    /// A maskd pipeline step failed.
    Maskd(MaskdError),
    /// An entity policy said `block`: the request must not reach the provider.
    Blocked(String),
    /// The restore token was unknown, expired, or already consumed.
    RestoreTokenMissing,
    /// Local setup failed (directory, keyring, store).
    Setup(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Maskd(error) => write!(f, "{}", error.machine_code()),
            Self::Blocked(category) => {
                write!(f, "blocked entity category {category} matched a block policy")
            }
            Self::RestoreTokenMissing => write!(f, "restore token is unknown or already consumed"),
            Self::Setup(message) => write!(f, "engine setup failed: {message}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<MaskdError> for EngineError {
    fn from(error: MaskdError) -> Self {
        Self::Maskd(error)
    }
}

/// Result alias for engine operations.
pub type EngineResult<T> = std::result::Result<T, EngineError>;

/// Configuration for one in-process engine.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Directory holding `core.db`, `stats.db`, and the master keyring.
    pub data_dir: PathBuf,
    /// Vault subject used for session isolation (`"dsh"` for a coding harness).
    pub subject_id: String,
    /// Upstream id used for session isolation.
    pub upstream_id: String,
    pub policy: PolicyConfig,
    pub placeholder: PlaceholderConfig,
    pub limits: LimitsConfig,
    pub tool_args_restore_mode: ToolArgsRestoreMode,
    pub session_idle_ttl_secs: u64,
    pub session_abs_ttl_secs: u64,
    /// Upper bound on outstanding restore tokens (one per masked request).
    pub max_pending_restores: usize,
    /// Neural detector (OPF) wiring. Disabled by default, exactly as in `maskd`.
    pub inference: InferenceConfig,
    /// Detector cache sizing; `inference` reads `unit_cache_bytes` from here.
    pub cache: maskd_core::CacheConfig,
    /// Tenant key for detector caches. All-zero derives one from the subject.
    pub cache_key: [u8; 32],
    /// Scanned tokens above which one request skips the neural detector.
    ///
    /// Counted with the model tokenizer, before any inference: the worker
    /// sustains roughly 2.3k forwarded tokens per second, so a first scan of a
    /// multi-megabyte conversation body costs minutes. Requests above this budget
    /// are masked by the deterministic rules only, and the skip is counted; `0`
    /// disables the budget.
    pub opf_max_scan_tokens: usize,
}

impl EngineConfig {
    /// Defaults matching `maskd local`, rooted at `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        let base = MaskdConfig::default();
        Self {
            data_dir: data_dir.into(),
            subject_id: "dsh".to_string(),
            upstream_id: "dsh".to_string(),
            policy: base.policies.get("default").cloned().unwrap_or_default(),
            placeholder: base.privacy.placeholder.clone(),
            limits: base.limits.clone(),
            tool_args_restore_mode: base.privacy.tool_args_restore_mode,
            session_idle_ttl_secs: base.session.idle_ttl_secs,
            session_abs_ttl_secs: base.session.absolute_ttl_secs,
            max_pending_restores: 1024,
            inference: base.inference.clone(),
            cache: base.cache.clone(),
            cache_key: [0u8; 32],
            opf_max_scan_tokens: 131_072,
        }
    }

    /// Cache key actually used, derived from the subject when unset.
    pub fn resolved_cache_key(&self) -> [u8; 32] {
        if self.cache_key.iter().any(|byte| *byte != 0) {
            return self.cache_key;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"maskd-engine/v1/opf-cache/");
        hasher.update(self.subject_id.as_bytes());
        hasher.finalize().into()
    }
}

/// Outcome of masking one request body.
#[derive(Debug, Clone, Serialize)]
pub struct MaskedBody {
    /// Rewritten body bytes; identical to the input when nothing matched.
    #[serde(skip)]
    pub body: Vec<u8>,
    /// Number of spans replaced.
    pub spans: u64,
    /// Replaced spans per entity tag.
    pub categories: BTreeMap<String, u64>,
    /// Token consumed by [`MaskEngine::take_restorer`] or [`MaskEngine::restore_body`].
    pub restore_token: String,
    /// Signed thinking blocks this call had to drop (see the crate docs).
    pub dropped_thinking: u64,
}

/// One detected span, positioned in the original text.
#[derive(Debug, Clone, Serialize)]
pub struct DetectedSpan {
    pub start: usize,
    pub end: usize,
    pub category: String,
    pub confidence: f32,
}

struct PendingRestore {
    map: AuthorizedRestoreMap,
    created: Instant,
}

const RESTORE_TTL: Duration = Duration::from_secs(300);
const SESSION_CACHE_CAP: usize = 2048;

/// One live neural detector: the concrete worker-backed detector when this engine
/// owns it, plus the backend the pipeline actually calls.
struct OpfRuntime {
    detector: Option<Arc<OpfDetector>>,
    backend: Arc<dyn AsyncDetectorBackend>,
}

/// A live in-process masking engine.
pub struct MaskEngine {
    config: EngineConfig,
    store: MaskdStore,
    vault: Arc<VaultService>,
    pipeline: std::sync::RwLock<Arc<DetectionPipeline>>,
    /// Detection without a neural backend, used when a request exceeds the OPF budget.
    rules_pipeline: Arc<DetectionPipeline>,
    dict: Arc<DictionaryDetector>,
    policy: std::sync::RwLock<PolicyConfig>,
    inference: std::sync::RwLock<InferenceConfig>,
    opf: std::sync::RwLock<Option<OpfRuntime>>,
    opf_status: Arc<std::sync::RwLock<OpfStatus>>,
    stats: Arc<EngineStats>,
    sessions: DashMap<String, SessionHandle>,
    restores: DashMap<String, PendingRestore>,
}

impl MaskEngine {
    /// Open (or create) the engine state under `config.data_dir`.
    ///
    /// An unavailable neural detector never fails the open: rules-only detection
    /// stays available and [`MaskEngine::opf_status`] explains what is missing.
    pub async fn open(config: EngineConfig) -> EngineResult<Self> {
        Self::open_with(config, None).await
    }

    /// Open with an injected neural backend instead of loading the OPF worker.
    ///
    /// Exposed for tests and for hosts that bring their own `AsyncDetectorBackend`
    /// (a benchmark harness, a remote detector). A real host uses [`Self::open`].
    #[doc(hidden)]
    pub async fn open_with_opf_backend(
        config: EngineConfig,
        backend: Arc<dyn AsyncDetectorBackend>,
    ) -> EngineResult<Self> {
        Self::open_with(config, Some(backend)).await
    }

    async fn open_with(
        config: EngineConfig,
        injected: Option<Arc<dyn AsyncDetectorBackend>>,
    ) -> EngineResult<Self> {
        std::fs::create_dir_all(&config.data_dir).map_err(|error| {
            EngineError::Setup(format!(
                "creating data directory {}: {error}",
                config.data_dir.display()
            ))
        })?;

        let store_config = maskd_core::StoreConfig {
            kind: maskd_core::StoreKind::Sqlite,
            sqlite_core_path: config.data_dir.join("core.db"),
            sqlite_stats_path: config.data_dir.join("stats.db"),
            sqlite_group_commit_ms: 0,
            ..Default::default()
        };
        let store = MaskdStore::open(&store_config)
            .await
            .map_err(|error| EngineError::Setup(format!("opening store: {error}")))?;

        let keyring = load_or_create_keyring(&config.data_dir)?;
        let barrier = DispatchBarrierPair::new_random(engine_barrier_secret());
        let vault = Arc::new(VaultService::new(
            store.clone(),
            keyring,
            barrier.issuer(),
            8 * 1024 * 1024,
            config.placeholder.clone(),
        ));

        let mut policy = config.policy.clone();
        let cache_key = config.resolved_cache_key();
        let (runtime, status) = match injected {
            Some(backend) => {
                let status = if config.inference.enabled {
                    OpfStatus::starting(&config.inference)
                } else {
                    OpfStatus::disabled()
                };
                (
                    Some(OpfRuntime {
                        detector: None,
                        backend,
                    }),
                    status,
                )
            }
            None => {
                let (detector, status) = opf::load(
                    &config.inference,
                    &config.cache,
                    cache_key,
                    config.limits.max_scan_tokens,
                    config.limits.max_decoded_text_bytes,
                );
                let runtime = detector.map(|detector| {
                    let backend: Arc<dyn AsyncDetectorBackend> = detector.clone();
                    OpfRuntime {
                        detector: Some(detector),
                        backend,
                    }
                });
                (runtime, status)
            }
        };
        // The policy gate follows the detector that actually loaded. A detected
        // but unavailable backend (missing model, unsupported platform, failed
        // load) leaves detection rules-only instead of failing every request
        // with `maskd_detect_unavailable`; `opf_status` carries the reason.
        policy.enable_opf = runtime.is_some();
        let dict = Arc::new(DictionaryDetector::empty());
        reload_dictionary(&dict, &policy);

        let backend = runtime.as_ref().map(|runtime| Arc::clone(&runtime.backend));
        let rules_pipeline =
            build_pipeline(&dict, None, &config.limits, &config.cache, cache_key);
        let pipeline = build_pipeline(&dict, backend, &config.limits, &config.cache, cache_key);

        let engine = Self {
            policy: std::sync::RwLock::new(policy),
            inference: std::sync::RwLock::new(config.inference.clone()),
            config,
            store,
            vault,
            pipeline: std::sync::RwLock::new(pipeline),
            rules_pipeline,
            dict,
            opf: std::sync::RwLock::new(runtime),
            opf_status: Arc::new(std::sync::RwLock::new(status)),
            stats: Arc::new(EngineStats::new()),
            sessions: DashMap::new(),
            restores: DashMap::new(),
        };
        engine.spawn_opf_warmup();
        Ok(engine)
    }

    /// Detached configuration snapshot (data dir, subject, limits, policy).
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// The persistent store backing the vault (diagnostics and backups).
    pub fn store(&self) -> &MaskdStore {
        &self.store
    }

    /// Current neural detector state.
    pub fn opf_status(&self) -> OpfStatus {
        self.opf_status
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| OpfStatus::failed("opf status lock poisoned".into()))
    }

    /// Probe the neural backend and fold the answer into the reported status.
    pub async fn refresh_opf_health(&self) -> OpfStatus {
        let backend = self
            .opf
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|runtime| Arc::clone(&runtime.backend)));
        let Some(backend) = backend else {
            return self.opf_status();
        };
        let healthy = backend.is_healthy().await;
        let current = self.opf_status();
        let next = opf::settle(&current, healthy, None);
        if let Ok(mut guard) = self.opf_status.write() {
            *guard = next.clone();
        }
        if !healthy {
            self.stats.record_opf_error();
        }
        next
    }

    /// Replace the neural detector configuration and rebuild the detection pipeline.
    ///
    /// Dropping the previous detector shuts its worker pool down, so this is how a
    /// host applies a device/worker/model change without restarting the process.
    pub fn configure_inference(&self, inference: InferenceConfig) -> EngineResult<OpfStatus> {
        let cache_key = self.config.resolved_cache_key();
        let (detector, status) = opf::load(
            &inference,
            &self.config.cache,
            cache_key,
            self.config.limits.max_scan_tokens,
            self.config.limits.max_decoded_text_bytes,
        );
        let runtime = detector.map(|detector| {
            let backend: Arc<dyn AsyncDetectorBackend> = detector.clone();
            OpfRuntime {
                detector: Some(detector),
                backend,
            }
        });
        let backend = runtime.as_ref().map(|runtime| Arc::clone(&runtime.backend));
        let pipeline = build_pipeline(
            &self.dict,
            backend,
            &self.config.limits,
            &self.config.cache,
            cache_key,
        );
        {
            let mut guard = self
                .pipeline
                .write()
                .map_err(|_| EngineError::Setup("pipeline lock poisoned".into()))?;
            *guard = pipeline;
        }
        let opf_loaded = runtime.is_some();
        {
            let mut guard = self
                .opf
                .write()
                .map_err(|_| EngineError::Setup("opf lock poisoned".into()))?;
            *guard = runtime;
        }
        {
            let mut guard = self
                .inference
                .write()
                .map_err(|_| EngineError::Setup("inference lock poisoned".into()))?;
            *guard = inference.clone();
        }
        // The engine owns the policy-level gate: it follows the detector that is
        // actually loaded, so a missing model never fails every request.
        if let Ok(mut guard) = self.policy.write() {
            guard.enable_opf = opf_loaded;
        }
        if let Ok(mut guard) = self.opf_status.write() {
            *guard = status.clone();
        }
        self.spawn_opf_warmup();
        Ok(status)
    }

    /// Start the worker warmup probe in the background so `open` never blocks on model load.
    fn spawn_opf_warmup(&self) {
        let Some((detector, backend)) = self.opf.read().ok().and_then(|guard| {
            guard.as_ref().map(|runtime| {
                (
                    runtime.detector.as_ref().map(Arc::clone),
                    Arc::clone(&runtime.backend),
                )
            })
        }) else {
            return;
        };
        let status = Arc::clone(&self.opf_status);
        let stats = Arc::clone(&self.stats);
        tokio::spawn(async move {
            let (healthy, detail) = match detector {
                Some(detector) => {
                    let outcome = detector.warmup().await;
                    let detail = outcome.as_ref().err().map(|error| error.to_string());
                    (outcome.is_ok() && detector.is_healthy().await, detail)
                }
                // An injected backend has no model to load; a health probe is the warmup.
                None => (backend.is_healthy().await, None),
            };
            if let Ok(mut guard) = status.write() {
                let settled = opf::settle(&guard, healthy, detail);
                *guard = settled;
            }
            if !healthy {
                stats.record_opf_error();
            }
        });
    }

    fn pipeline_handle(&self) -> EngineResult<Arc<DetectionPipeline>> {
        self.pipeline
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| EngineError::Setup("pipeline lock poisoned".into()))
    }

    /// Replace the active policy and hot-reload its dictionary terms.
    ///
    /// `enable_opf` is owned by the engine (it follows whether a neural detector is
    /// loaded), so a host policy update cannot silently bypass the detector.
    pub fn update_policy(&self, policy: PolicyConfig) -> EngineResult<()> {
        reload_dictionary(&self.dict, &policy);
        let opf_loaded = self
            .opf
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        let mut guard = self
            .policy
            .write()
            .map_err(|_| EngineError::Setup("policy lock poisoned".into()))?;
        *guard = policy;
        guard.enable_opf = opf_loaded;
        Ok(())
    }

    /// Live counters, with the neural detector's participation folded in.
    pub fn stats(&self) -> StatsSnapshot {
        let mut snapshot = self.stats.snapshot();
        let status = self.opf_status();
        snapshot.opf_enabled = self
            .inference
            .read()
            .map(|guard| guard.enabled)
            .unwrap_or(false);
        snapshot.opf_state = status.state.clone();
        snapshot.opf_respawns = self
            .opf
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|runtime| runtime.backend.respawn_count()))
            .unwrap_or(0);
        snapshot
    }

    /// Detect sensitive spans in plain text without touching the vault.
    pub async fn detect_text(
        &self,
        text: &str,
        session_selector: &str,
    ) -> EngineResult<Vec<DetectedSpan>> {
        let policy = self.policy_snapshot()?;
        let session = self.session(session_selector).await?;
        let unit = ScanUnit {
            unit_id: 0,
            field_context: "utility".to_string(),
            text: Arc::from(text),
        };
        let output = self.detect(&session, &policy, &[unit]).await?;
        let spans = output
            .spans_per_unit
            .first()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|span: Span| DetectedSpan {
                start: span.start,
                end: span.end,
                category: span.category.as_tag().to_string(),
                confidence: span.confidence,
            })
            .collect();
        Ok(spans)
    }

    /// Mask one provider request body.
    ///
    /// `stream_hint` mirrors the proxy's Gemini handling: it tells the Gemini
    /// adapter that the call is a `:streamGenerateContent` request.
    pub async fn mask_body(
        &self,
        protocol: ProtocolKind,
        body: &[u8],
        session_selector: &str,
        stream_hint: bool,
    ) -> EngineResult<MaskedBody> {
        let started = Instant::now();
        let policy = self.policy_snapshot()?;
        let session = self.session(session_selector).await?;

        let mut raw = Bytes::copy_from_slice(body);
        let mut extracted = extract(protocol, &raw, stream_hint, &self.config.limits)?;
        let mut dropped_thinking = 0u64;
        if has_signed_replays(&extracted.plan) {
            // A replay block this engine never committed (maskd enabled
            // mid-session, or a different instance wrote the history) cannot be
            // verified. Dropping the signed material is fail-closed: the text
            // is re-scanned below, and no unverified signature reaches upstream.
            if let Some(cleaned) = drop_signed_replays(protocol, &raw) {
                raw = Bytes::from(cleaned);
                extracted = extract(protocol, &raw, stream_hint, &self.config.limits)?;
                dropped_thinking = 1;
            }
            if has_signed_replays(&extracted.plan) {
                return Err(EngineError::Maskd(MaskdError::RewriteConflict(
                    "unverifiable signed thinking block could not be dropped".into(),
                )));
            }
        }

        let output = self.detect(&session, &policy, &extracted.units).await?;
        if let Err(error) = check_blocked(&policy, &output.spans_per_unit) {
            self.stats.record_blocked();
            return Err(error);
        }

        let request_id = Uuid::new_v4();
        let bundle = self
            .vault
            .mask_and_commit_with_actions(
                request_id,
                &session,
                protocol,
                1,
                &extracted.units,
                output.spans_per_unit,
                Vec::new(),
                extracted.coverage.clone(),
                &policy.entity_actions,
            )
            .await?;

        let chunks = apply_rewrite_plan(&raw, &extracted.plan, &bundle.edits, &[])?;
        let masked = flatten_chunks(&chunks).to_vec();

        let mut categories: BTreeMap<String, u64> = BTreeMap::new();
        let mut spans = 0u64;
        for edit in &bundle.edits {
            for replacement in &edit.replacements {
                spans += 1;
                if let Some(tag) = tag_of_alias(&replacement.alias, &self.config.placeholder) {
                    *categories.entry(tag).or_insert(0) += 1;
                }
            }
        }

        let token = self.register_restore(bundle.restore_map);
        if dropped_thinking > 0 {
            self.stats.record_thinking_dropped(dropped_thinking);
        }
        self.stats.record_mask(
            &categories,
            spans,
            body.len() as u64,
            masked.len() as u64,
            started.elapsed().as_micros() as u64,
        );

        Ok(MaskedBody {
            body: masked,
            spans,
            categories,
            restore_token: token,
            dropped_thinking,
        })
    }

    /// Consume a restore token and build a streaming restorer for its response.
    pub fn take_restorer(
        &self,
        token: &str,
        protocol: ProtocolKind,
        is_gemini_json_array: bool,
    ) -> EngineResult<EngineRestorer> {
        let pending = self
            .restores
            .remove(token)
            .map(|(_, value)| value)
            .ok_or(EngineError::RestoreTokenMissing)?;
        Ok(EngineRestorer::new(
            protocol,
            is_gemini_json_array,
            pending.map,
            self.config.tool_args_restore_mode,
            self.config.limits.max_sse_event_bytes,
            self.config.limits.max_stream_channels,
            self.config.limits.max_json_depth,
        ))
    }

    /// Restore a non-streaming JSON response body.
    pub fn restore_body(
        &self,
        token: &str,
        protocol: ProtocolKind,
        body: &[u8],
    ) -> EngineResult<Vec<u8>> {
        let pending = self
            .restores
            .remove(token)
            .map(|(_, value)| value)
            .ok_or(EngineError::RestoreTokenMissing)?;
        let restored = match protocol {
            ProtocolKind::OpenAiChat => {
                OpenAiChatAdapter::restore_non_stream(body, &pending.map)?.to_vec()
            }
            ProtocolKind::OpenAiResponses => {
                OpenAiResponsesAdapter::restore_non_stream(body, &pending.map)?.0.to_vec()
            }
            ProtocolKind::AnthropicMessages => {
                AnthropicChatAdapter::restore_non_stream(body, &pending.map)?.0.to_vec()
            }
            ProtocolKind::GeminiNative => {
                GeminiAdapter::restore_non_stream(body, &pending.map)?.0.to_vec()
            }
            _ => return Err(EngineError::RestoreTokenMissing),
        };
        self.stats.record_restore(restored.len() as u64);
        Ok(restored)
    }

    /// Drop a restore token the host will not use (upstream error, aborted call).
    pub fn release_restore(&self, token: &str) {
        self.restores.remove(token);
    }

    /// Number of outstanding restore tokens (diagnostics and leak checks).
    pub fn pending_restores(&self) -> usize {
        self.restores.len()
    }

    fn policy_snapshot(&self) -> EngineResult<PolicyConfig> {
        self.policy
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| EngineError::Setup("policy lock poisoned".into()))
    }

    async fn session(&self, selector: &str) -> EngineResult<SessionHandle> {
        if let Some(cached) = self.sessions.get(selector) {
            return Ok(cached.clone());
        }
        let handle = self
            .vault
            .open_session(
                &self.config.subject_id,
                &self.config.upstream_id,
                selector,
                self.config.session_idle_ttl_secs,
                self.config.session_abs_ttl_secs,
            )
            .await?;
        if self.sessions.len() >= SESSION_CACHE_CAP {
            self.sessions.clear();
        }
        self.sessions.insert(selector.to_string(), handle.clone());
        Ok(handle)
    }

    async fn detect(
        &self,
        session: &SessionHandle,
        policy: &PolicyConfig,
        units: &[ScanUnit],
    ) -> EngineResult<maskd_detect_opf::PipelineOutput> {
        if units.is_empty() {
            return Ok(Default::default());
        }
        let scanned: u64 = units.iter().map(|unit| unit.text.len() as u64).sum();
        let opf_loaded = self
            .opf
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        // The budget is in tokens, counted with the model tokenizer, so the same
        // number means the same work on prose and on code. Falls back to a bytes
        // estimate (~4 bytes per token) when the backend cannot count cheaply.
        let budget = self.config.opf_max_scan_tokens;
        let counted = match opf_loaded {
            true => self.pipeline_handle().ok().and_then(|p| p.token_count(units)),
            false => None,
        };
        let over_budget = budget > 0
            && match counted {
                Some(tokens) => tokens > budget,
                None => scanned > (budget as u64).saturating_mul(4),
            };
        // A body past the budget keeps rules coverage without paying a multi-minute
        // first scan; the skip is counted so the host can surface it.
        let (pipeline, policy) = match opf_loaded {
            true if !over_budget => (self.pipeline_handle()?, std::borrow::Cow::Borrowed(policy)),
            true => {
                self.stats.record_opf_skipped();
                // The policy gate requires a backend; this request deliberately has none.
                let mut rules_only = policy.clone();
                rules_only.enable_opf = false;
                (
                    Arc::clone(&self.rules_pipeline),
                    std::borrow::Cow::Owned(rules_only),
                )
            }
            false => (
                Arc::clone(&self.rules_pipeline),
                std::borrow::Cow::Borrowed(policy),
            ),
        };
        let isolation_domain = format!("{}:{}", session.subject_id, session.session_id);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let future = pipeline.detect_all_with_budget(
            &isolation_domain,
            units,
            &policy,
            deadline,
            None,
        );
        let timeout = effective_detect_timeout(policy.timeout_ms, scanned);
        match tokio::time::timeout(timeout, future).await {
            Ok(Ok(output)) => {
                self.stats.record_opf(
                    output.opf_tokens,
                    output.forward_tokens,
                    output.cache_hits,
                    pipeline.has_opf(),
                );
                Ok(output)
            }
            Ok(Err(error)) => {
                self.stats.record_mask_error();
                if pipeline.has_opf() {
                    self.stats.record_opf_error();
                }
                Err(error.into())
            }
            Err(_) => {
                self.stats.record_mask_error();
                if pipeline.has_opf() {
                    self.stats.record_opf_error();
                }
                Err(EngineError::Maskd(MaskdError::ServiceUnavailable {
                    code: "maskd_detect_timeout",
                    message: "detection exceeded the per-window progress budget".into(),
                }))
            }
        }
    }

    fn register_restore(&self, map: AuthorizedRestoreMap) -> String {
        let token = Uuid::new_v4().simple().to_string();
        self.evict_stale_restores();
        self.restores.insert(
            token.clone(),
            PendingRestore {
                map,
                created: Instant::now(),
            },
        );
        token
    }

    fn evict_stale_restores(&self) {
        let cap = self.config.max_pending_restores.max(1);
        if self.restores.len() < cap {
            return;
        }
        let now = Instant::now();
        let stale: Vec<String> = self
            .restores
            .iter()
            .filter(|entry| now.duration_since(entry.value().created) > RESTORE_TTL)
            .map(|entry| entry.key().clone())
            .collect();
        for key in stale {
            self.restores.remove(&key);
        }
        while self.restores.len() >= cap {
            let oldest = self
                .restores
                .iter()
                .min_by_key(|entry| entry.value().created)
                .map(|entry| entry.key().clone());
            let Some(oldest) = oldest else { break };
            self.restores.remove(&oldest);
        }
    }
}

fn extract(
    protocol: ProtocolKind,
    raw: &Bytes,
    stream_hint: bool,
    limits: &LimitsConfig,
) -> MaskdResult<maskd_protocol::ExtractedRequest> {
    let limits = maskd_protocol::JsonScanLimits {
        max_depth: limits.max_json_depth,
        max_nodes: limits.max_json_nodes,
    };
    match protocol {
        ProtocolKind::OpenAiChat => OpenAiChatAdapter::extract(raw, &limits),
        ProtocolKind::OpenAiResponses => OpenAiResponsesAdapter::extract(raw, &limits),
        ProtocolKind::AnthropicMessages => AnthropicChatAdapter::extract(raw, &limits),
        ProtocolKind::GeminiNative => GeminiAdapter::extract(raw, &limits, stream_hint),
        _ => Err(MaskdError::ForbiddenRoute("unsupported protocol".into())),
    }
}

fn has_signed_replays(plan: &RewritePlan) -> bool {
    matches!(plan, RewritePlan::MixedTargets { signed_thinking_replays, .. } if !signed_thinking_replays.is_empty())
}

/// Remove signed replay material so the request can be re-scanned and masked.
///
/// Anthropic rejects a `thinking` block without its signature, so the whole
/// block goes; Gemini accepts a part without `thoughtSignature`, so only the
/// signature field goes and the text stays available for masking.
fn drop_signed_replays(protocol: ProtocolKind, raw: &Bytes) -> Option<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let mut changed = false;
    match protocol {
        ProtocolKind::AnthropicMessages => {
            if let Some(messages) = value.get_mut("messages").and_then(|v| v.as_array_mut()) {
                for message in messages {
                    let Some(blocks) = message.get_mut("content").and_then(|c| c.as_array_mut())
                    else {
                        continue;
                    };
                    let before = blocks.len();
                    blocks.retain(|block| {
                        let kind = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        kind != "thinking" && kind != "redacted_thinking"
                    });
                    changed |= blocks.len() != before;
                }
            }
        }
        ProtocolKind::GeminiNative => {
            if let Some(contents) = value.get_mut("contents").and_then(|v| v.as_array_mut()) {
                for content in contents {
                    let Some(parts) = content.get_mut("parts").and_then(|p| p.as_array_mut()) else {
                        continue;
                    };
                    for part in parts {
                        if let Some(object) = part.as_object_mut() {
                            changed |= object.remove("thoughtSignature").is_some();
                            changed |= object.remove("thought_signature").is_some();
                        }
                    }
                }
            }
        }
        _ => return None,
    }
    if !changed {
        return None;
    }
    serde_json::to_vec(&value).ok()
}

fn check_blocked(policy: &PolicyConfig, spans_per_unit: &[Vec<Span>]) -> EngineResult<()> {
    for spans in spans_per_unit {
        for span in spans {
            if matches!(
                policy.entity_actions.get(&span.category),
                Some(EntityAction::Block)
            ) {
                return Err(EngineError::Blocked(span.category.as_tag().to_string()));
            }
        }
    }
    Ok(())
}

/// Entity tag carried by a placeholder alias (`__MASKD_PHONE_ab12cd34ef__`).
fn tag_of_alias(alias: &str, placeholder: &PlaceholderConfig) -> Option<String> {
    if let Some(inner) = alias
        .strip_prefix("[REDACTED_")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return Some(inner.to_string());
    }
    let rest = alias.strip_prefix(&placeholder.prefix).unwrap_or(alias);
    let rest = rest.strip_suffix(&placeholder.suffix).unwrap_or(rest);
    let (tag, _) = rest.rsplit_once('_')?;
    if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        return None;
    }
    Some(tag.to_string())
}

fn build_pipeline(
    dict: &Arc<DictionaryDetector>,
    backend: Option<Arc<dyn AsyncDetectorBackend>>,
    limits: &LimitsConfig,
    cache: &maskd_core::CacheConfig,
    cache_key: [u8; 32],
) -> Arc<DetectionPipeline> {
    Arc::new(
        DetectionPipeline::with_cache_config(
            Arc::clone(dict),
            backend,
            cache.unit_cache_bytes.min(128 * 1024 * 1024),
            cache_key,
        )
        .with_limits(limits.max_decoded_text_bytes, limits.max_detected_spans),
    )
}

fn reload_dictionary(dict: &DictionaryDetector, policy: &PolicyConfig) {
    if !policy.enable_dict || policy.dictionary_terms.is_empty() {
        dict.reload(&[]);
        return;
    }
    let entries: Vec<DictionaryEntry> = policy
        .dictionary_terms
        .iter()
        .map(|term| DictionaryEntry {
            term: term.clone(),
            category: EntityCategory::Custom,
        })
        .collect();
    dict.reload(&entries);
}

fn effective_detect_timeout(policy_timeout_ms: u64, scanned_bytes: u64) -> Duration {
    let estimated_windows = (scanned_bytes / 6144).saturating_add(1).max(1);
    Duration::from_millis(
        policy_timeout_ms
            .max(50)
            .saturating_mul(estimated_windows),
    )
}

fn engine_barrier_secret() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"maskd-engine/v1/dispatch-barrier");
    hasher.finalize().into()
}

fn dataset_uuid() -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"maskd-engine/v1/dataset");
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

fn load_or_create_keyring(data_dir: &Path) -> EngineResult<MasterKeyring> {
    let dataset = dataset_uuid();
    let path = data_dir.join("keyring");
    if path.exists() {
        return MasterKeyring::load_from_file(dataset, &path)
            .map_err(|error| EngineError::Setup(format!("loading keyring: {error}")));
    }
    let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let keyring = MasterKeyring::from_passphrase_or_hex(dataset, &secret);
    keyring
        .save_to_file(&path)
        .map_err(|error| EngineError::Setup(format!("creating keyring: {error}")))?;
    Ok(keyring)
}

/// Coverage status name for a completed mask, for hosts that log it.
pub fn coverage_status_name(status: Option<CoverageStatus>) -> &'static str {
    status.unwrap_or(CoverageStatus::Checked).as_str()
}
