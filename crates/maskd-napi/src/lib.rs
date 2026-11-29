//! Node-API surface over [`maskd_engine`].
//!
//! A host that intercepts provider HTTP itself (a Node/Electron harness, an
//! SDK bridge) loads this addon to mask request bytes and restore response
//! bytes in-process: no listener, no child process, no admin console.
//!
//! Threading: masking and detection run on a dedicated multi-threaded Tokio
//! runtime, driven from Node's libuv pool through [`AsyncTask`], so the host's
//! JavaScript event loop is never blocked. Streaming restoration is small,
//! bounded work and stays synchronous per chunk.
//!
//! Panic policy: this crate is built with `panic = "unwind"` and every entry
//! point converts a panic into a thrown JavaScript error, so a defect in the
//! masking pipeline cannot take the host process down.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use napi::bindgen_prelude::{AsyncTask, Buffer};
use napi::{Env, Task};
use napi_derive::napi;
use tokio::runtime::Runtime;

use maskd_core::{EntityCategory, InferenceConfig, PolicyConfig, ProtocolKind, ToolArgsRestoreMode};
use maskd_engine::protocol::{is_gemini_json_array_stream, parse_protocol, protocol_name};
use maskd_engine::{
    EngineConfig, EngineError, EngineRestorer, MaskEngine, ModelReadiness, OpfStatus,
    inspect_model_dir,
};

/// One shared runtime for every engine instance in this process.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("maskd-engine")
            .enable_all()
            .build()
            .expect("maskd-napi: building the engine runtime")
    })
}

/// Convert an engine failure into a JavaScript exception with a stable prefix.
fn js_error(error: EngineError) -> napi::Error {
    match error {
        EngineError::Maskd(error) => {
            napi::Error::from_reason(format!("maskd:{}: {}", error.machine_code(), error))
        }
        other => napi::Error::from_reason(other.to_string()),
    }
}

/// Run one entry point with panics converted into exceptions.
fn protect<T>(body: impl FnOnce() -> napi::Result<T>) -> napi::Result<T> {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => result,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(napi::Error::from_reason(format!(
                "maskd_napi: panic caught: {message}"
            )))
        }
    }
}

fn protocol_of(name: &str) -> napi::Result<ProtocolKind> {
    parse_protocol(name).ok_or_else(|| {
        napi::Error::from_reason(format!("maskd_napi: unsupported protocol {name:?}"))
    })
}

/// Options accepted by [`MaskdEngine::open`].
#[napi(object)]
pub struct EngineOpenOptions {
    /// Directory that holds the vault database, the stats database, and the keyring.
    pub data_dir: String,
    /// Vault subject used for session isolation; defaults to `dsh`.
    pub subject_id: Option<String>,
    /// Upstream id used for session isolation; defaults to `dsh`.
    pub upstream_id: Option<String>,
    /// Partial `maskd` policy JSON: detection toggles, entity actions,
    /// allowlist, dictionary terms, timeout. Omitted fields keep maskd defaults.
    pub policy_json: Option<String>,
    /// `streaming_escape` (default) or `buffered_validate`.
    pub tool_args_restore_mode: Option<String>,
    /// Outstanding restore tokens kept before the oldest is evicted.
    pub max_pending_restores: Option<u32>,
    /// Idle session TTL in seconds; defaults to maskd's 24h.
    pub session_idle_ttl_secs: Option<u32>,
    /// Absolute session TTL in seconds; defaults to maskd's 7d.
    pub session_abs_ttl_secs: Option<u32>,
    /// Neural detector (OPF) configuration as JSON: `enabled`, `workerBin`,
    /// `modelDir`, `ggufFilename`, `device`, worker counts, window settings.
    /// Omitted fields keep maskd's defaults, and `enabled` defaults to false.
    pub inference_json: Option<String>,
}

/// Masked request body plus the token that restores its response.
#[napi(object)]
pub struct MaskedBody {
    /// Rewritten request bytes (identical to the input when nothing matched).
    pub body: Buffer,
    /// Number of spans replaced.
    pub spans: u32,
    /// Replaced spans per entity tag, e.g. `{ "PHONE": 2 }`.
    pub categories: HashMap<String, u32>,
    /// Consume with `openRestorer` (streaming) or `restoreBody` (JSON).
    pub restore_token: String,
    /// Signed thinking blocks dropped because their replay could not be verified.
    pub dropped_thinking: u32,
}

/// One detected span.
#[napi(object)]
pub struct DetectedSpan {
    pub start: u32,
    pub end: u32,
    pub category: String,
    pub confidence: f64,
}

/// Engine counters for a host's status page.
#[napi(object)]
pub struct Stats {
    pub requests_masked: f64,
    pub spans_masked: f64,
    pub mask_errors: f64,
    pub blocked: f64,
    pub thinking_dropped: f64,
    pub requests_skipped: f64,
    pub restore_calls: f64,
    pub restore_errors: f64,
    pub restore_bytes: f64,
    pub bytes_in: f64,
    pub bytes_out: f64,
    pub p50_mask_us: f64,
    pub p95_mask_us: f64,
    pub categories: HashMap<String, u32>,
    /// Whether the host configured neural detection.
    pub opf_enabled: bool,
    /// Neural detector state: `disabled`, `starting`, `ready`, `degraded`, ...
    pub opf_state: String,
    /// Tokens the neural detector classified.
    pub opf_tokens: f64,
    /// Tokens sent to the model after window/cache deduplication.
    pub opf_forward_tokens: f64,
    /// Window-cache hits.
    pub opf_cache_hits: f64,
    /// Detector failures (load, health probe, or per-request).
    pub opf_errors: f64,
    /// Worker respawns observed by the pool.
    pub opf_respawns: f64,
}

/// The in-process engine handle.
#[napi]
pub struct MaskdEngine {
    inner: Arc<MaskEngine>,
    closed: AtomicBool,
}

#[napi]
impl MaskdEngine {
    /// Open (or create) the engine state under `options.dataDir`.
    ///
    /// Synchronous by design: hosts call it once during plugin activation, and
    /// it only touches local SQLite state.
    #[napi(factory)]
    pub fn open(options: EngineOpenOptions) -> napi::Result<Self> {
        protect(|| {
            let mut config = EngineConfig::new(options.data_dir);
            if let Some(subject) = options.subject_id {
                config.subject_id = subject;
            }
            if let Some(upstream) = options.upstream_id {
                config.upstream_id = upstream;
            }
            if let Some(json) = options.policy_json {
                config.policy = parse_policy(&json)?;
            }
            if let Some(mode) = options.tool_args_restore_mode {
                config.tool_args_restore_mode = match mode.as_str() {
                    "buffered_validate" | "bufferedValidate" => {
                        ToolArgsRestoreMode::BufferedValidate
                    }
                    "streaming_escape" | "streamingEscape" => ToolArgsRestoreMode::StreamingEscape,
                    other => {
                        return Err(napi::Error::from_reason(format!(
                            "maskd_napi: unknown toolArgsRestoreMode {other:?}"
                        )));
                    }
                };
            }
            if let Some(limit) = options.max_pending_restores {
                config.max_pending_restores = limit as usize;
            }
            if let Some(ttl) = options.session_idle_ttl_secs {
                config.session_idle_ttl_secs = ttl as u64;
            }
            if let Some(ttl) = options.session_abs_ttl_secs {
                config.session_abs_ttl_secs = ttl as u64;
            }
            if let Some(json) = options.inference_json {
                config.inference = parse_inference(&json)?;
            }
            let engine = runtime()
                .block_on(MaskEngine::open(config))
                .map_err(js_error)?;
            Ok(Self {
                inner: Arc::new(engine),
                closed: AtomicBool::new(false),
            })
        })
    }

    /// Mask one provider request body. Resolves on the runtime pool.
    #[napi]
    pub fn mask_body(
        &self,
        protocol: String,
        body: Buffer,
        session_id: String,
        stream_hint: Option<bool>,
    ) -> napi::Result<AsyncTask<MaskBodyTask>> {
        let protocol = protocol_of(&protocol)?;
        self.ensure_open()?;
        Ok(AsyncTask::new(MaskBodyTask {
            engine: Arc::clone(&self.inner),
            protocol,
            body: body.to_vec(),
            session: session_id,
            stream_hint: stream_hint.unwrap_or(false),
        }))
    }

    /// Detect sensitive spans in plain text without masking.
    #[napi]
    pub fn detect(
        &self,
        text: String,
        session_id: String,
    ) -> napi::Result<AsyncTask<DetectTask>> {
        self.ensure_open()?;
        Ok(AsyncTask::new(DetectTask {
            engine: Arc::clone(&self.inner),
            text,
            session: session_id,
        }))
    }

    /// Build the streaming restorer for one masked request's response.
    #[napi]
    pub fn open_restorer(
        &self,
        restore_token: String,
        protocol: String,
        is_gemini_json_array: Option<bool>,
    ) -> napi::Result<Restorer> {
        protect(|| {
            self.ensure_open()?;
            let protocol = protocol_of(&protocol)?;
            let inner = self
                .inner
                .take_restorer(&restore_token, protocol, is_gemini_json_array.unwrap_or(false))
                .map_err(js_error)?;
            Ok(Restorer {
                inner: Mutex::new(Some(inner)),
            })
        })
    }

    /// Restore a non-streaming JSON response body.
    #[napi]
    pub fn restore_body(
        &self,
        restore_token: String,
        protocol: String,
        body: Buffer,
    ) -> napi::Result<Buffer> {
        protect(|| {
            self.ensure_open()?;
            let protocol = protocol_of(&protocol)?;
            let restored = self
                .inner
                .restore_body(&restore_token, protocol, &body)
                .map_err(js_error)?;
            Ok(Buffer::from(restored))
        })
    }

    /// Drop a token whose response will not be restored (upstream error, abort).
    #[napi]
    pub fn release_restore(&self, restore_token: String) {
        self.inner.release_restore(&restore_token);
    }

    /// Outstanding restore tokens; a rising number across settled requests is a leak.
    #[napi]
    pub fn pending_restores(&self) -> u32 {
        self.inner.pending_restores() as u32
    }

    /// Replace the active policy (detection toggles, actions, allowlist, dictionary).
    #[napi]
    pub fn update_policy(&self, policy_json: String) -> napi::Result<()> {
        protect(|| {
            let policy = parse_policy(&policy_json)?;
            self.inner.update_policy(policy).map_err(js_error)
        })
    }

    /// Current counters.
    #[napi]
    pub fn stats(&self) -> Stats {
        let snapshot = self.inner.stats();
        Stats {
            requests_masked: snapshot.requests_masked as f64,
            spans_masked: snapshot.spans_masked as f64,
            mask_errors: snapshot.mask_errors as f64,
            blocked: snapshot.blocked as f64,
            thinking_dropped: snapshot.thinking_dropped as f64,
            requests_skipped: snapshot.requests_skipped as f64,
            restore_calls: snapshot.restore_calls as f64,
            restore_errors: snapshot.restore_errors as f64,
            restore_bytes: snapshot.restore_bytes as f64,
            bytes_in: snapshot.bytes_in as f64,
            bytes_out: snapshot.bytes_out as f64,
            p50_mask_us: snapshot.p50_mask_us as f64,
            p95_mask_us: snapshot.p95_mask_us as f64,
            categories: snapshot
                .categories
                .into_iter()
                .map(|(key, value)| (key, value.min(u32::MAX as u64) as u32))
                .collect(),
            opf_enabled: snapshot.opf_enabled,
            opf_state: snapshot.opf_state,
            opf_tokens: snapshot.opf_tokens as f64,
            opf_forward_tokens: snapshot.opf_forward_tokens as f64,
            opf_cache_hits: snapshot.opf_cache_hits as f64,
            opf_errors: snapshot.opf_errors as f64,
            opf_respawns: snapshot.opf_respawns as f64,
        }
    }

    /// Neural detector status as JSON (`state`, `reason`, paths, worker counts).
    #[napi]
    pub fn opf_status(&self) -> napi::Result<String> {
        protect(|| {
            serde_json::to_string(&self.inner.opf_status())
                .map_err(|error| napi::Error::from_reason(format!("maskd_napi: {error}")))
        })
    }

    /// Whether this platform can host the isolated OPF worker at all.
    #[napi]
    pub fn opf_supported(&self) -> bool {
        maskd_engine::opf_supported()
    }

    /// Probe the worker pool and return the settled status as JSON.
    #[napi]
    pub fn refresh_opf_health(&self) -> napi::Result<AsyncTask<OpfHealthTask>> {
        self.ensure_open()?;
        Ok(AsyncTask::new(OpfHealthTask {
            engine: Arc::clone(&self.inner),
        }))
    }

    /// Replace the neural detector configuration and rebuild the pipeline.
    ///
    /// Worker startup and model loading happen off the JavaScript thread; the
    /// resolved status is returned as JSON.
    #[napi]
    pub fn configure_inference(
        &self,
        inference_json: String,
    ) -> napi::Result<AsyncTask<ConfigureInferenceTask>> {
        self.ensure_open()?;
        let inference = parse_inference(&inference_json)?;
        Ok(AsyncTask::new(ConfigureInferenceTask {
            engine: Arc::clone(&self.inner),
            inference,
        }))
    }

    /// Mark the handle closed; later calls throw.
    #[napi]
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

impl MaskdEngine {
    fn ensure_open(&self) -> napi::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(napi::Error::from_reason("maskd_napi: engine is closed"));
        }
        Ok(())
    }
}

/// Stateful restorer for one response stream.
#[napi]
pub struct Restorer {
    inner: Mutex<Option<EngineRestorer>>,
}

#[napi]
impl Restorer {
    /// Feed one upstream chunk; returns the bytes safe to forward now.
    #[napi]
    pub fn push(&self, chunk: Buffer) -> napi::Result<Buffer> {
        protect(|| {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| napi::Error::from_reason("maskd_napi: restorer lock poisoned"))?;
            let restorer = guard
                .as_mut()
                .ok_or_else(|| napi::Error::from_reason("maskd_napi: restorer is disposed"))?;
            let out = restorer.push_chunk(&chunk).map_err(|error| {
                napi::Error::from_reason(format!("maskd:{}: {}", error.machine_code(), error))
            })?;
            Ok(Buffer::from(out))
        })
    }

    /// Flush the placeholder holdback at end of stream.
    #[napi]
    pub fn finish(&self) -> napi::Result<Buffer> {
        protect(|| {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| napi::Error::from_reason("maskd_napi: restorer lock poisoned"))?;
            let restorer = guard
                .as_mut()
                .ok_or_else(|| napi::Error::from_reason("maskd_napi: restorer is disposed"))?;
            let out = restorer.finish().map_err(|error| {
                napi::Error::from_reason(format!("maskd:{}: {}", error.machine_code(), error))
            })?;
            Ok(Buffer::from(out))
        })
    }

    /// Bytes held back waiting for a placeholder to complete.
    #[napi]
    pub fn buffered_bytes(&self) -> u32 {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|restorer| restorer.buffered_bytes()))
            .unwrap_or(0) as u32
    }

    /// Release the Rust-side restorer.
    #[napi]
    pub fn dispose(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }
}

/// Classify one provider request by HTTP method and path.
#[napi]
pub fn classify_request(method: String, path: String) -> Option<String> {
    maskd_engine::protocol::classify_request(&method, &path)
        .map(|protocol| protocol_name(protocol).to_string())
}

/// Whether a Gemini streaming URL answers with a JSON array rather than SSE.
#[napi]
pub fn is_gemini_json_array(path: String) -> bool {
    is_gemini_json_array_stream(&path)
}

/// Supported protocol names, for host-side validation.
#[napi]
pub fn protocols() -> Vec<String> {
    [
        ProtocolKind::OpenAiChat,
        ProtocolKind::OpenAiResponses,
        ProtocolKind::AnthropicMessages,
        ProtocolKind::GeminiNative,
    ]
    .iter()
    .map(|protocol| protocol_name(*protocol).to_string())
    .collect()
}

/// Parse a partial neural-detector configuration; omitted fields keep maskd defaults.
fn parse_inference(json: &str) -> napi::Result<InferenceConfig> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(InferenceConfig::default());
    }
    serde_json::from_str(trimmed).map_err(|error| {
        napi::Error::from_reason(format!("maskd_napi: invalid inference JSON: {error}"))
    })
}

/// Inspect a model directory and report readiness as JSON.
#[napi]
pub fn inspect_model(model_dir: String, gguf_filename: String) -> String {
    let readiness: ModelReadiness = inspect_model_dir(model_dir.as_ref(), &gguf_filename);
    serde_json::to_string(&readiness).unwrap_or_else(|_| "{}".to_string())
}

/// Default neural-detector JSON, so a host can show the effective configuration.
#[napi]
pub fn default_inference_json() -> String {
    serde_json::to_string(&InferenceConfig::default()).unwrap_or_else(|_| "{}".to_string())
}

/// Whether this build can host the isolated OPF worker (Unix only upstream).
#[napi]
pub fn opf_supported_platform() -> bool {
    maskd_engine::opf_supported()
}

pub struct OpfHealthTask {
    engine: Arc<MaskEngine>,
}

impl Task for OpfHealthTask {
    type Output = String;
    type JsValue = String;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        let engine = Arc::clone(&self.engine);
        protect(|| {
            let status: OpfStatus = runtime()
                .block_on(engine.refresh_opf_health());
            serde_json::to_string(&status)
                .map_err(|error| napi::Error::from_reason(format!("maskd_napi: {error}")))
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> napi::Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct ConfigureInferenceTask {
    engine: Arc<MaskEngine>,
    inference: InferenceConfig,
}

impl Task for ConfigureInferenceTask {
    type Output = String;
    type JsValue = String;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        let engine = Arc::clone(&self.engine);
        let inference = self.inference.clone();
        protect(|| {
            let status = runtime()
                .block_on(async move {
                    tokio::task::spawn_blocking(move || engine.configure_inference(inference))
                        .await
                        .map_err(|error| {
                            napi::Error::from_reason(format!(
                                "maskd_napi: configuration task failed: {error}"
                            ))
                        })?
                        .map_err(js_error)
                })?;
            serde_json::to_string(&status)
                .map_err(|error| napi::Error::from_reason(format!("maskd_napi: {error}")))
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> napi::Result<Self::JsValue> {
        Ok(output)
    }
}

fn parse_policy(json: &str) -> napi::Result<PolicyConfig> {    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(PolicyConfig::default());
    }
    let mut policy: PolicyConfig = serde_json::from_str(trimmed)
        .map_err(|error| napi::Error::from_reason(format!("maskd_napi: invalid policy JSON: {error}")))?;
    // `entity_actions` arrives as tag strings; serde already mapped known tags.
    if policy.entity_actions.is_empty() {
        policy.entity_actions = HashMap::new();
    }
    Ok(policy)
}

/// Normalize an entity tag for hosts that report categories themselves.
#[napi]
pub fn category_tag(name: String) -> Option<String> {
    serde_json::from_value::<EntityCategory>(serde_json::Value::String(name))
        .ok()
        .map(|category| category.as_tag().to_string())
}

pub struct MaskBodyTask {
    engine: Arc<MaskEngine>,
    protocol: ProtocolKind,
    body: Vec<u8>,
    session: String,
    stream_hint: bool,
}

impl Task for MaskBodyTask {
    type Output = MaskedBody;
    type JsValue = MaskedBody;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        let engine = Arc::clone(&self.engine);
        let protocol = self.protocol;
        let body = std::mem::take(&mut self.body);
        let session = self.session.clone();
        let stream_hint = self.stream_hint;
        protect(|| {
            let masked = runtime()
                .block_on(engine.mask_body(protocol, &body, &session, stream_hint))
                .map_err(js_error)?;
            Ok(MaskedBody {
                body: Buffer::from(masked.body),
                spans: masked.spans.min(u32::MAX as u64) as u32,
                categories: masked
                    .categories
                    .into_iter()
                    .map(|(key, value)| (key, value.min(u32::MAX as u64) as u32))
                    .collect(),
                restore_token: masked.restore_token,
                dropped_thinking: masked.dropped_thinking.min(u32::MAX as u64) as u32,
            })
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> napi::Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct DetectTask {
    engine: Arc<MaskEngine>,
    text: String,
    session: String,
}

impl Task for DetectTask {
    type Output = Vec<DetectedSpan>;
    type JsValue = Vec<DetectedSpan>;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        let engine = Arc::clone(&self.engine);
        let text = self.text.clone();
        let session = self.session.clone();
        protect(|| {
            let spans = runtime()
                .block_on(engine.detect_text(&text, &session))
                .map_err(js_error)?;
            Ok(spans
                .into_iter()
                .map(|span| DetectedSpan {
                    start: span.start.min(u32::MAX as usize) as u32,
                    end: span.end.min(u32::MAX as usize) as u32,
                    category: span.category,
                    confidence: span.confidence as f64,
                })
                .collect())
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> napi::Result<Self::JsValue> {
        Ok(output)
    }
}
