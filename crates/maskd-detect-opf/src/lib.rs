//! OPF detector engine (`tokenizer.json`, two-tier `moka` cache, SHM worker pool,
//! algebraic O(K) Viterbi decoding) and unified 6-crate `DetectionPipeline`.

pub mod shm_client;
pub mod viterbi;
pub mod window;

use half::f16;
use maskd_core::{
    CacheConfig, InferenceConfig, MaskdError, MemoryPermit, PolicyConfig, Result, ScanUnit, Span,
};
use maskd_crypto::blake3_keyed;
use maskd_detect_cn::CnPiiDetector;
use maskd_detect_common::CommonPiiDetector;
use maskd_detect_core::{
    AsyncDetectorBackend, NormalizedView, OpfBatchOutput, SpanMerger, SyncDetector,
};
use maskd_detect_dict::DictionaryDetector;
use maskd_detect_secrets::SecretsDetector;
use moka::sync::Cache as MokaCache;
use rayon::prelude::*;
use shm_client::{OpfWorkerPool, WorkerSpawnSpec, NUM_OPF_CLASSES};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use tokenizers::Tokenizer;
use tokio::time::Instant;
use viterbi::{decode_viterbi_algebraic, path_to_spans, OpfLabelSchema, ViterbiBiases};
use window::plan_windows;

pub struct OpfDetector {
    tokenizer: Arc<Tokenizer>,
    schema: Arc<OpfLabelSchema>,
    biases: ViterbiBiases,
    pool: Arc<OpfWorkerPool>,
    unit_cache: MokaCache<[u8; 32], Arc<[Span]>>,
    window_cache: MokaCache<[u8; 32], Arc<[u16]>>,
    cache_key: [u8; 32],
    model_rev: String,
    window_tokens: usize,
    context_tokens_per_side: usize,
    queue_deadline_ms: u64,
    max_scan_tokens: usize,
    max_decoded_bytes: usize,
}

impl OpfDetector {
    pub fn load(
        inf: &InferenceConfig,
        cache_cfg: &CacheConfig,
        cache_key: [u8; 32],
        max_scan_tokens: usize,
        max_decoded_bytes: usize,
    ) -> Result<Self> {
        let tok_path = inf.model_dir.join("tokenizer.json");
        let cfg_path = inf.model_dir.join("config.json");
        let cal_path = inf.model_dir.join("viterbi_calibration.json");
        let gguf_path = inf.model_dir.join(&inf.gguf_filename);

        if !gguf_path.exists() {
            return Err(MaskdError::ServiceUnavailable {
                code: "maskd_model_unavailable",
                message: format!("GGUF model not found at {}", gguf_path.display()),
            });
        }

        let tokenizer = Tokenizer::from_file(&tok_path).map_err(|e| {
            MaskdError::ServiceUnavailable {
                code: "maskd_model_unavailable",
                message: format!("failed loading tokenizer {}: {e}", tok_path.display()),
            }
        })?;
        let schema = OpfLabelSchema::from_config_json(&cfg_path)?;
        let biases = if cal_path.exists() {
            ViterbiBiases::from_calibration_file(&cal_path)?
        } else {
            ViterbiBiases::default()
        };

        let spec = WorkerSpawnSpec {
            worker_bin: inf.worker_bin.clone(),
            model_gguf: gguf_path.clone(),
            device: inf.device,
            threads_per_worker: inf.threads_per_worker,
        };
        let pool = OpfWorkerPool::spawn(
            spec,
            inf.normal_workers,
            inf.bulk_workers,
            inf.bulk_threshold_tokens,
        )?;

        let unit_cache = MokaCache::builder()
            .max_capacity(cache_cfg.unit_cache_bytes.max(1024 * 1024))
            .weigher(|_, v: &Arc<[Span]>| -> u32 {
                ((v.len() * std::mem::size_of::<Span>()) + 64).min(u32::MAX as usize) as u32
            })
            .build();

        let window_cache = MokaCache::builder()
            .max_capacity(cache_cfg.window_cache_bytes.max(1024 * 1024))
            .weigher(|_, v: &Arc<[u16]>| -> u32 {
                ((v.len() * 2) + 64).min(u32::MAX as usize) as u32
            })
            .build();

        Ok(Self {
            tokenizer: Arc::new(tokenizer),
            schema: Arc::new(schema),
            biases,
            pool: Arc::new(pool),
            unit_cache,
            window_cache,
            cache_key,
            model_rev: format!(
                "{}:{}:{}:{}",
                inf.gguf_filename,
                std::fs::metadata(&gguf_path).map(|m| m.len()).unwrap_or(0),
                std::fs::metadata(&tok_path).map(|m| m.len()).unwrap_or(0),
                std::fs::metadata(&cal_path).map(|m| m.len()).unwrap_or(0),
            ),
            window_tokens: inf.window_tokens,
            context_tokens_per_side: inf.context_tokens_per_side,
            queue_deadline_ms: inf.queue_deadline_ms,
            max_scan_tokens,
            max_decoded_bytes,
        })
    }

    pub async fn warmup(&self) -> Result<()> {
        self.pool.warmup().await
    }

    pub async fn is_healthy(&self) -> bool {
        self.pool.is_healthy().await
    }

    pub fn worker_count(&self) -> (usize, usize) {
        self.pool.worker_count()
    }
}

impl AsyncDetectorBackend for OpfDetector {
    fn name(&self) -> &'static str {
        "opf_ggml_shm"
    }

    fn is_healthy(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move { self.pool.is_healthy().await })
    }

    /// Encode with the model tokenizer only: no inference, no worker round trip.
    fn count_tokens(&self, text: &str) -> Option<usize> {
        self.tokenizer.encode(text, false).ok().map(|enc| enc.get_ids().len())
    }

    fn respawn_count(&self) -> u64 {
        self.pool.respawn_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn detect_units<'a>(
        &'a self,
        isolation_domain: &'a str,
        units: &'a [ScanUnit],
        policy: &'a PolicyConfig,
        queue_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<OpfBatchOutput>> + Send + 'a>> {
        Box::pin(async move {
            let enter_instant = Instant::now();
            if units.is_empty() {
                return Ok(OpfBatchOutput::default());
            }

            let mut spans_per_unit = vec![Vec::new(); units.len()];
            let mut total_bytes = 0usize;
            for u in units {
                total_bytes = total_bytes.saturating_add(u.text.len());
            }
            if total_bytes > self.max_decoded_bytes {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "decoded text bytes {total_bytes} exceed max_decoded_text_bytes {}",
                    self.max_decoded_bytes
                )));
            }

            // 1. Check UnitCache first; tokenize only cache-misses on bounded CPU thread pool
            let mut misses: Vec<(usize, [u8; 32])> = Vec::new();
            let mut cache_hits = 0u64;
            for (idx, u) in units.iter().enumerate() {
                if u.text.is_empty() {
                    continue;
                }
                let u_key = blake3_keyed(
                    &self.cache_key,
                    &[
                        isolation_domain.as_bytes(),
                        self.model_rev.as_bytes(),
                        u.field_context.as_bytes(),
                        u.text.as_bytes(),
                    ],
                );
                if let Some(cached) = self.unit_cache.get(&u_key) {
                    spans_per_unit[idx] = cached.to_vec();
                    cache_hits += 1;
                } else {
                    misses.push((idx, u_key));
                }
            }

            if misses.is_empty() {
                return Ok(OpfBatchOutput {
                    spans_per_unit,
                    opf_tokens_total: 0,
                    forward_tokens_total: 0,
                    cache_hits,
                });
            }

            // Tokenize missed units off the async runtime
            let tok = Arc::clone(&self.tokenizer);
            let miss_texts: Vec<String> =
                misses.iter().map(|(i, _)| units[*i].text.to_string()).collect();
            let tokenized = tokio::task::spawn_blocking(move || {
                miss_texts
                    .into_par_iter()
                    .map(|t| {
                        let enc = tok.encode(t, false).map_err(|e| {
                            MaskdError::Internal(format!("tokenizer encode failed: {e}"))
                        })?;
                        let ids: Vec<i32> = enc.get_ids().iter().map(|&id| id as i32).collect();
                        let offsets: Vec<(usize, usize)> = enc.get_offsets().to_vec();
                        Ok((ids, offsets))
                    })
                    .collect::<Result<Vec<(Vec<i32>, Vec<(usize, usize)>)>>>()
            })
            .await
            .map_err(|e| MaskdError::Internal(format!("tokenize join error: {e}")))??;

            let total_tokens: usize = tokenized.iter().map(|(ids, _)| ids.len()).sum();
            if total_tokens > self.max_scan_tokens {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "OPF token count {total_tokens} exceeds max_scan_tokens {}",
                    self.max_scan_tokens
                )));
            }

            // Preserve caller's queue budget after tokenization completes (§9.2); already-expired deadlines stay expired.
            let lease_deadline = if queue_deadline <= enter_instant {
                queue_deadline
            } else {
                Instant::now()
                    + queue_deadline
                        .saturating_duration_since(enter_instant)
                        .min(std::time::Duration::from_millis(self.queue_deadline_ms))
            };
            let window_timeout = std::time::Duration::from_millis(policy.timeout_ms.max(50));
            let lease = self.pool.acquire_lease(total_tokens, lease_deadline).await?;

            let mut forward_tokens_total = 0u64;
            for ((unit_idx, u_key), (ids, offsets)) in misses.into_iter().zip(tokenized)
            {
                let n_tok = ids.len();
                if n_tok == 0 {
                    continue;
                }
                let windows = plan_windows(n_tok, self.window_tokens, self.context_tokens_per_side);
                let mut full_logprobs = vec![0.0f32; n_tok * NUM_OPF_CLASSES];
                let mut cursor = 0usize;

                for w in &windows {
                    let win_ids = &ids[w.global_start..w.global_end];
                    let w_key = blake3_keyed(
                        &self.cache_key,
                        &[
                            isolation_domain.as_bytes(),
                            self.model_rev.as_bytes(),
                            &[w.boundary_flags],
                            bytemuck::cast_slice(win_ids),
                        ],
                    );

                    let keep_len = w.local_keep_end - w.local_keep_start;
                    if let Some(cached_f16) = self.window_cache.get(&w_key) {
                        cache_hits += 1;
                        let dst = &mut full_logprobs
                            [cursor * NUM_OPF_CLASSES..(cursor + keep_len) * NUM_OPF_CLASSES];
                        for (d, &hbits) in dst.iter_mut().zip(cached_f16.iter()) {
                            *d = f16::from_bits(hbits).to_f32();
                        }
                    } else {
                        forward_tokens_total += win_ids.len() as u64;
                        let win_lp = lease.run_window(win_ids, window_timeout).await?;
                        let src = &win_lp[w.local_keep_start * NUM_OPF_CLASSES
                            ..w.local_keep_end * NUM_OPF_CLASSES];
                        let dst = &mut full_logprobs
                            [cursor * NUM_OPF_CLASSES..(cursor + keep_len) * NUM_OPF_CLASSES];
                        dst.copy_from_slice(src);

                        // Store compressed f16 interior logprobs into WindowCache
                        let compressed: Arc<[u16]> =
                            src.iter().map(|&v| f16::from_f32(v).to_bits()).collect();
                        self.window_cache.insert(w_key, compressed);
                    }
                    cursor += keep_len;
                }

                // Full-sequence O(K) BIOES Viterbi decoding off the async executor
                let schema = Arc::clone(&self.schema);
                let biases = self.biases;
                let spans = tokio::task::spawn_blocking(move || {
                    let path = decode_viterbi_algebraic(&schema, &biases, &full_logprobs, n_tok);
                    path_to_spans(&schema, &path, &offsets, &full_logprobs)
                })
                .await
                .map_err(|e| MaskdError::Internal(format!("viterbi join error: {e}")))?;

                let arc_spans: Arc<[Span]> = Arc::from(spans.clone());
                self.unit_cache.insert(u_key, arc_spans);
                spans_per_unit[unit_idx] = spans;
            }

            Ok(OpfBatchOutput {
                spans_per_unit,
                opf_tokens_total: total_tokens as u64,
                forward_tokens_total,
                cache_hits,
            })
        })
    }
}

struct SyncRuleSuite {
    cn: CnPiiDetector,
    common: CommonPiiDetector,
    secrets: SecretsDetector,
    dict: Arc<DictionaryDetector>,
    rule_cache: MokaCache<[u8; 32], Arc<[Span]>>,
    cache_key: [u8; 32],
}

/// Complete 6-crate detection orchestrator combining deterministic sync rules + optional OPF backend.
pub struct DetectionPipeline {
    rules: Arc<SyncRuleSuite>,
    opf: Option<Arc<dyn AsyncDetectorBackend>>,
    max_decoded_bytes: usize,
    max_detected_spans: usize,
}

const RULE_CACHE_MAX_SPANS_PER_UNIT: usize = 4096;

#[derive(Debug, Clone, Default)]
pub struct PipelineOutput {
    pub spans_per_unit: Vec<Vec<Span>>,
    pub opf_tokens: u64,
    pub forward_tokens: u64,
    pub cache_hits: u64,
}

impl DetectionPipeline {
    pub fn new(dict: Arc<DictionaryDetector>, opf: Option<Arc<dyn AsyncDetectorBackend>>) -> Self {
        Self::with_cache_config(dict, opf, 64 * 1024 * 1024, [0u8; 32])
    }

    pub fn with_cache_config(
        dict: Arc<DictionaryDetector>,
        opf: Option<Arc<dyn AsyncDetectorBackend>>,
        rule_cache_bytes: u64,
        cache_key: [u8; 32],
    ) -> Self {
        let rule_cache = MokaCache::builder()
            .max_capacity(rule_cache_bytes.max(1024 * 1024))
            .weigher(|_, v: &Arc<[Span]>| -> u32 {
                ((v.len() * std::mem::size_of::<Span>()) + 64).min(u32::MAX as usize) as u32
            })
            .build();
        let def_limits = maskd_core::LimitsConfig::default();
        Self {
            rules: Arc::new(SyncRuleSuite {
                cn: CnPiiDetector::new(),
                common: CommonPiiDetector::new(),
                secrets: SecretsDetector::new(),
                dict,
                rule_cache,
                cache_key,
            }),
            opf,
            max_decoded_bytes: def_limits.max_decoded_text_bytes,
            max_detected_spans: def_limits.max_detected_spans,
        }
    }

    pub fn with_limits(mut self, max_decoded_bytes: usize, max_detected_spans: usize) -> Self {
        self.max_decoded_bytes = max_decoded_bytes.max(1);
        self.max_detected_spans = max_detected_spans.max(1);
        self
    }

    pub fn dict(&self) -> &Arc<DictionaryDetector> {
        &self.rules.dict
    }

    pub fn has_opf(&self) -> bool {
        self.opf.is_some()
    }

    /// Total tokens the neural backend would scan for these units.
    ///
    /// `None` when no detector is loaded (the budget then does not matter) or when
    /// the backend cannot count cheaply; hosts fall back to a byte estimate.
    pub fn token_count(&self, units: &[ScanUnit]) -> Option<usize> {
        let backend = self.opf.as_ref()?;
        let mut total = 0usize;
        for unit in units {
            total = total.checked_add(backend.count_tokens(&unit.text)?)?;
        }
        Some(total)
    }

    pub async fn is_healthy(&self) -> bool {
        match &self.opf {
            Some(b) => b.is_healthy().await,
            None => true,
        }
    }

    pub fn respawn_count(&self) -> u64 {
        self.opf.as_ref().map(|b| b.respawn_count()).unwrap_or(0)
    }

    /// Run all enabled deterministic detectors off the Tokio runtime (`spawn_blocking` + `RuleCache`)
    /// concurrently with OPF (if enabled) and deterministically merge spans.
    pub async fn detect_all(
        &self,
        isolation_domain: &str,
        units: &[ScanUnit],
        policy: &PolicyConfig,
        queue_deadline: Instant,
    ) -> Result<PipelineOutput> {
        self.detect_all_with_budget(isolation_domain, units, policy, queue_deadline, None)
            .await
    }

    /// Run detection while charging decoded-text, span, and cache allocations against an optional
    /// request `MemoryPermit`, enforcing `max_decoded_bytes` and `max_detected_spans` before and
    /// during deterministic detection.
    pub async fn detect_all_with_budget(
        &self,
        isolation_domain: &str,
        units: &[ScanUnit],
        policy: &PolicyConfig,
        queue_deadline: Instant,
        mut req_permit: Option<&mut MemoryPermit>,
    ) -> Result<PipelineOutput> {
        if units.is_empty() {
            return Ok(PipelineOutput::default());
        }

        // Enforce decoded-text byte budget BEFORE any detector (deterministic or OPF) runs.
        let mut total_decoded_bytes = 0usize;
        for u in units {
            total_decoded_bytes = total_decoded_bytes.saturating_add(u.text.len());
            if total_decoded_bytes > self.max_decoded_bytes {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "decoded text bytes {total_decoded_bytes} exceed max_decoded_text_bytes {}",
                    self.max_decoded_bytes
                )));
            }
        }
        if let Some(ref mut permit) = req_permit {
            permit.try_grow(total_decoded_bytes as u64)?;
        }

        // Launch OPF async future concurrently with blocking sync rules if enabled!
        let opf_fut = if policy.enable_opf {
            let backend = self.opf.as_ref().ok_or_else(|| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "policy requires OPF detector, but inference backend is not loaded".into(),
            })?;
            Some(backend.detect_units(isolation_domain, units, policy, queue_deadline))
        } else {
            None
        };

        let rules_suite = Arc::clone(&self.rules);
        let unit_texts: Vec<Arc<str>> = units.iter().map(|u| Arc::clone(&u.text)).collect();
        let policy_owned = policy.clone();
        let dict_rev = self.rules.dict.revision();
        let max_spans = self.max_detected_spans;
        let rules_fp_input = [
            policy_owned.enable_cn_rules as u8,
            policy_owned.enable_common_rules as u8,
            policy_owned.enable_secrets as u8,
            policy_owned.enable_dict as u8,
        ];
        let mut fp_buf = Vec::with_capacity(12);
        fp_buf.extend_from_slice(&rules_fp_input);
        fp_buf.extend_from_slice(&dict_rev.to_le_bytes());
        let rules_policy_fp = blake3_keyed(
            &rules_suite.cache_key,
            &[isolation_domain.as_bytes(), &fp_buf[..]],
        );

        let sync_handle = tokio::task::spawn_blocking(move || -> Result<(Vec<Vec<Span>>, u64, usize)> {
            let mut spans_out: Vec<Vec<Span>> = vec![Vec::new(); unit_texts.len()];
            let mut misses: Vec<(usize, [u8; 32], Arc<str>)> = Vec::new();
            let mut rule_hits = 0u64;
            let mut total_spans = 0usize;

            for (idx, txt) in unit_texts.iter().enumerate() {
                let ukey = blake3_keyed(&rules_policy_fp, &[txt.as_bytes()]);
                if let Some(cached) = rules_suite.rule_cache.get(&ukey) {
                    total_spans = total_spans.saturating_add(cached.len());
                    if total_spans > max_spans {
                        return Err(MaskdError::PayloadTooLarge(format!(
                            "detected span count exceeds max_detected_spans ({max_spans})"
                        )));
                    }
                    spans_out[idx] = cached.to_vec();
                    rule_hits += 1;
                } else {
                    misses.push((idx, ukey, Arc::clone(txt)));
                }
            }

            if !misses.is_empty() {
                let remaining_budget = max_spans.saturating_sub(total_spans);
                let total_miss_bytes: usize = misses.iter().map(|(_, _, t)| t.len()).sum();
                let run_one =
                    |suite: &SyncRuleSuite, txt: &str, pol: &PolicyConfig, cap: usize| -> Result<Vec<Span>> {
                        let view = NormalizedView::new(txt);
                        let mut acc = suite.secrets.detect_bounded(&view, pol, cap)?;
                        let rem = cap.saturating_sub(acc.len());
                        acc.extend(suite.cn.detect_bounded(&view, pol, rem)?);
                        let rem = cap.saturating_sub(acc.len());
                        acc.extend(suite.common.detect_bounded(&view, pol, rem)?);
                        let rem = cap.saturating_sub(acc.len());
                        acc.extend(suite.dict.detect_bounded(&view, pol, rem)?);
                        Ok(acc)
                    };

                let computed: Vec<(usize, [u8; 32], Vec<Span>)> =
                    if misses.len() >= 2 && total_miss_bytes > 16_384 {
                        misses
                            .par_iter()
                            .map(|(idx, ukey, txt)| {
                                Ok((*idx, *ukey, run_one(&rules_suite, txt, &policy_owned, remaining_budget)?))
                            })
                            .collect::<Result<Vec<_>>>()?
                    } else {
                        let mut seq_rem = remaining_budget;
                        let mut res = Vec::with_capacity(misses.len());
                        for (idx, ukey, txt) in &misses {
                            let sp = run_one(&rules_suite, txt, &policy_owned, seq_rem)?;
                            seq_rem = seq_rem.saturating_sub(sp.len());
                            res.push((*idx, *ukey, sp));
                        }
                        res
                    };

                for (idx, ukey, spans) in computed {
                    total_spans = total_spans.saturating_add(spans.len());
                    if total_spans > max_spans {
                        return Err(MaskdError::PayloadTooLarge(format!(
                            "detected span count exceeds max_detected_spans ({max_spans})"
                        )));
                    }
                    // Avoid cloning oversized span vectors into the shared rule cache.
                    if spans.len() <= RULE_CACHE_MAX_SPANS_PER_UNIT {
                        let cached_arc: Arc<[Span]> = Arc::from(spans.as_slice());
                        rules_suite.rule_cache.insert(ukey, cached_arc);
                    }
                    spans_out[idx] = spans;
                }
            }

            Ok((spans_out, rule_hits, total_spans))
        });

        let (sync_res, opf_res) = tokio::join!(sync_handle, async {
            match opf_fut {
                Some(f) => Some(f.await),
                None => None,
            }
        });

        let (mut sync_spans, rule_cache_hits, mut total_spans) =
            sync_res.map_err(|e| MaskdError::Internal(format!("sync detector task failed: {e}")))??;

        let (opf_tokens, forward_tokens, opf_cache_hits) = if let Some(res) = opf_res {
            let opf_out = res?;
            for (acc, extra) in sync_spans.iter_mut().zip(opf_out.spans_per_unit) {
                total_spans = total_spans.saturating_add(extra.len());
                if total_spans > self.max_detected_spans {
                    return Err(MaskdError::PayloadTooLarge(format!(
                        "detected span count exceeds max_detected_spans ({})",
                        self.max_detected_spans
                    )));
                }
                acc.extend(extra);
            }
            (
                opf_out.opf_tokens_total,
                opf_out.forward_tokens_total,
                opf_out.cache_hits,
            )
        } else {
            (0, 0, 0)
        };

        // Charge emitted span allocations to the request memory permit before sorting/merging.
        if let Some(permit) = req_permit {
            let span_bytes = (total_spans.saturating_mul(std::mem::size_of::<Span>())) as u64;
            permit.try_grow(span_bytes)?;
        }

        // Deterministic span merging & allowlist filtering per unit (offloaded for large payloads)
        let merged: Vec<Vec<Span>> = if total_decoded_bytes > 32_768 {
            let texts: Vec<Arc<str>> = units.iter().map(|u| Arc::clone(&u.text)).collect();
            let pol = policy.clone();
            tokio::task::spawn_blocking(move || {
                texts
                    .into_iter()
                    .zip(sync_spans)
                    .map(|(t, spans)| SpanMerger::merge_and_filter(&t, spans, &pol))
                    .collect()
            })
            .await
            .map_err(|e| MaskdError::Internal(format!("span merge task failed: {e}")))?
        } else {
            units
                .iter()
                .zip(sync_spans)
                .map(|(u, spans)| SpanMerger::merge_and_filter(&u.text, spans, policy))
                .collect()
        };

        Ok(PipelineOutput {
            spans_per_unit: merged,
            opf_tokens,
            forward_tokens,
            cache_hits: rule_cache_hits + opf_cache_hits,
        })
    }
}

pub fn model_dir_ready(dir: &Path, gguf_filename: &str) -> bool {
    dir.join("tokenizer.json").is_file()
        && dir.join("config.json").is_file()
        && dir.join(gguf_filename).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maskd_detect_dict::DictionaryEntry;

    #[tokio::test(flavor = "current_thread")]
    async fn rule_cache_hits_and_invalidates_on_dict_reload() {
        let dict = Arc::new(DictionaryDetector::from_entries(&[DictionaryEntry {
            term: "ProjectNebula".into(),
            category: maskd_core::EntityCategory::Custom,
        }]));
        let pipeline = DetectionPipeline::with_cache_config(
            Arc::clone(&dict),
            None,
            8 * 1024 * 1024,
            [0x11u8; 32],
        );
        let policy = PolicyConfig::default();
        let units = vec![ScanUnit {
            unit_id: 0,
            field_context: "/messages/0/content".into(),
            text: Arc::from("Secret ProjectNebula token ProjectOrion"),
        }];
        let dl = Instant::now() + std::time::Duration::from_secs(5);

        let o1 = pipeline.detect_all("dom", &units, &policy, dl).await.unwrap();
        assert_eq!(o1.cache_hits, 0);
        assert_eq!(o1.spans_per_unit[0].len(), 1);

        let o2 = pipeline.detect_all("dom", &units, &policy, dl).await.unwrap();
        assert_eq!(o2.cache_hits, 1);
        assert_eq!(o2.spans_per_unit[0].len(), 1);

        // Reload dict -> revision bumps -> RuleCache entry invalidates cleanly
        dict.reload(&[
            DictionaryEntry {
                term: "ProjectNebula".into(),
                category: maskd_core::EntityCategory::Custom,
            },
            DictionaryEntry {
                term: "ProjectOrion".into(),
                category: maskd_core::EntityCategory::Custom,
            },
        ]);
        let o3 = pipeline.detect_all("dom", &units, &policy, dl).await.unwrap();
        assert_eq!(o3.cache_hits, 0);
        assert_eq!(o3.spans_per_unit[0].len(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sync_rules_do_not_block_tokio_runtime() {
        let dict = Arc::new(DictionaryDetector::empty());
        let pipeline = Arc::new(DetectionPipeline::new(dict, None));
        let pol = PolicyConfig {
            enable_opf: false,
            ..Default::default()
        };
        let big = "call 13800138000 email a@corp.cn ".repeat(2000);
        let units = vec![ScanUnit {
            unit_id: 0,
            field_context: "/messages/0/content".into(),
            text: Arc::from(big),
        }];
        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ticks_c = Arc::clone(&ticks);
        let sleeper = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                ticks_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let dl = Instant::now() + std::time::Duration::from_secs(5);
        let out = pipeline.detect_all("d", &units, &pol, dl).await.unwrap();
        assert!(!out.spans_per_unit[0].is_empty());
        sleeper.await.unwrap();
        assert_eq!(ticks.load(std::sync::atomic::Ordering::Relaxed), 5);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn deterministic_detectors_enforce_decoded_bytes_and_span_limits() {
        let dict = Arc::new(DictionaryDetector::empty());
        let pipeline = DetectionPipeline::new(dict, None).with_limits(1024, 5);
        let pol = PolicyConfig {
            enable_opf: false,
            ..Default::default()
        };
        let dl = Instant::now() + std::time::Duration::from_secs(5);

        // 1. Exceeds max_decoded_text_bytes even with OPF disabled
        let oversized = vec![ScanUnit {
            unit_id: 0,
            field_context: "/messages/0/content".into(),
            text: Arc::from("a".repeat(2048)),
        }];
        let err1 = pipeline.detect_all("tenant-a", &oversized, &pol, dl).await.unwrap_err();
        assert_eq!(err1.http_status_u16(), 413);

        // 2. Exceeds max_detected_spans via deterministic detector
        let many_matches = vec![ScanUnit {
            unit_id: 0,
            field_context: "/messages/0/content".into(),
            text: Arc::from("13800138000 ".repeat(10)),
        }];
        let err2 = pipeline.detect_all("tenant-a", &many_matches, &pol, dl).await.unwrap_err();
        assert_eq!(err2.http_status_u16(), 413);

        // 3. Tenant isolation in rule_cache
        let units = vec![ScanUnit {
            unit_id: 0,
            field_context: "/messages/0/content".into(),
            text: Arc::from("phone 13800138000"),
        }];
        let o_a = pipeline.detect_all("tenant-a", &units, &pol, dl).await.unwrap();
        assert_eq!(o_a.cache_hits, 0);
        let o_b = pipeline.detect_all("tenant-b", &units, &pol, dl).await.unwrap();
        assert_eq!(o_b.cache_hits, 0, "tenant-b must not reuse tenant-a rule_cache entry");
    }
}
