//! Engine-owned counters, category tallies, and mask-latency percentiles.
//!
//! The in-process engine never runs a metrics HTTP endpoint, so the numbers a
//! host integration needs to show a user live here as plain atomics. Latency is
//! a fixed 1 ms-resolution histogram capped at one second with an overflow
//! bucket: recording costs one relaxed increment, and a percentile read walks
//! at most 1001 slots.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::Serialize;

/// Histogram buckets: microseconds / 1000, so index 0 is `<1ms` and the last
/// index collects everything from 1000 ms upward.
const LATENCY_BUCKETS: usize = 1001;

/// Detached snapshot handed to a host integration.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StatsSnapshot {
    pub requests_masked: u64,
    pub spans_masked: u64,
    pub mask_errors: u64,
    pub blocked: u64,
    pub thinking_dropped: u64,
    pub requests_skipped: u64,
    pub restore_calls: u64,
    pub restore_errors: u64,
    pub restore_bytes: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub p50_mask_us: u64,
    pub p95_mask_us: u64,
    pub categories: BTreeMap<String, u64>,
    /// Neural detector participation.
    pub opf_enabled: bool,
    pub opf_state: String,
    pub opf_tokens: u64,
    pub opf_forward_tokens: u64,
    pub opf_cache_hits: u64,
    pub opf_errors: u64,
    pub opf_respawns: u64,
    /// Requests that skipped the neural detector because they exceeded the scan budget.
    pub opf_skipped: u64,
}

/// Live counter set owned by one [`crate::MaskEngine`].
pub struct EngineStats {
    requests_masked: AtomicU64,
    spans_masked: AtomicU64,
    mask_errors: AtomicU64,
    blocked: AtomicU64,
    thinking_dropped: AtomicU64,
    requests_skipped: AtomicU64,
    restore_calls: AtomicU64,
    restore_errors: AtomicU64,
    restore_bytes: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    opf_tokens: AtomicU64,
    opf_forward_tokens: AtomicU64,
    opf_cache_hits: AtomicU64,
    opf_errors: AtomicU64,
    opf_skipped: AtomicU64,
    latency: Vec<AtomicU64>,
    categories: Mutex<BTreeMap<String, u64>>,
}

impl Default for EngineStats {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineStats {
    pub fn new() -> Self {
        Self {
            requests_masked: AtomicU64::new(0),
            spans_masked: AtomicU64::new(0),
            mask_errors: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            thinking_dropped: AtomicU64::new(0),
            requests_skipped: AtomicU64::new(0),
            restore_calls: AtomicU64::new(0),
            restore_errors: AtomicU64::new(0),
            restore_bytes: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            opf_tokens: AtomicU64::new(0),
            opf_forward_tokens: AtomicU64::new(0),
            opf_cache_hits: AtomicU64::new(0),
            opf_errors: AtomicU64::new(0),
            opf_skipped: AtomicU64::new(0),
            latency: (0..LATENCY_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            categories: Mutex::new(BTreeMap::new()),
        }
    }

    /// Record neural-detector work for one detection pass.
    ///
    /// `present` is false when the engine runs rules-only, so a host can tell
    /// "no spans" apart from "the neural detector never ran".
    pub fn record_opf(&self, tokens: u64, forward_tokens: u64, cache_hits: u64, present: bool) {
        if !present {
            return;
        }
        self.opf_tokens.fetch_add(tokens, Ordering::Relaxed);
        self.opf_forward_tokens
            .fetch_add(forward_tokens, Ordering::Relaxed);
        self.opf_cache_hits.fetch_add(cache_hits, Ordering::Relaxed);
    }

    pub fn record_opf_error(&self) {
        self.opf_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one request that exceeded the neural scan budget.
    pub fn record_opf_skipped(&self) {
        self.opf_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one successfully masked request.
    pub fn record_mask(
        &self,
        categories: &BTreeMap<String, u64>,
        spans: u64,
        bytes_in: u64,
        bytes_out: u64,
        elapsed_us: u64,
    ) {
        self.requests_masked.fetch_add(1, Ordering::Relaxed);
        self.spans_masked.fetch_add(spans, Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
        if !categories.is_empty() {
            let mut guard = self.categories.lock().unwrap_or_else(|e| e.into_inner());
            for (category, count) in categories {
                *guard.entry(category.clone()).or_insert(0) += count;
            }
        }
        let bucket = (elapsed_us / 1000) as usize;
        self.latency[bucket.min(LATENCY_BUCKETS - 1)].fetch_add(1, Ordering::Relaxed);
    }

    /// Record a request the host passed through without masking.
    pub fn record_skip(&self) {
        self.requests_skipped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mask_error(&self) {
        self.mask_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_blocked(&self) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_thinking_dropped(&self, count: u64) {
        self.thinking_dropped.fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_restore(&self, bytes: u64) {
        self.restore_calls.fetch_add(1, Ordering::Relaxed);
        self.restore_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_restore_error(&self) {
        self.restore_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Detached snapshot with percentiles resolved.
    ///
    /// Neural-detector fields are filled by the engine, which owns the detector;
    /// this method reports the counters it can see.
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            requests_masked: self.requests_masked.load(Ordering::Relaxed),
            spans_masked: self.spans_masked.load(Ordering::Relaxed),
            mask_errors: self.mask_errors.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            thinking_dropped: self.thinking_dropped.load(Ordering::Relaxed),
            requests_skipped: self.requests_skipped.load(Ordering::Relaxed),
            restore_calls: self.restore_calls.load(Ordering::Relaxed),
            restore_errors: self.restore_errors.load(Ordering::Relaxed),
            restore_bytes: self.restore_bytes.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            p50_mask_us: self.percentile_us(50),
            p95_mask_us: self.percentile_us(95),
            categories: self
                .categories
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            opf_enabled: false,
            opf_state: "disabled".to_string(),
            opf_tokens: self.opf_tokens.load(Ordering::Relaxed),
            opf_forward_tokens: self.opf_forward_tokens.load(Ordering::Relaxed),
            opf_cache_hits: self.opf_cache_hits.load(Ordering::Relaxed),
            opf_errors: self.opf_errors.load(Ordering::Relaxed),
            opf_respawns: 0,
            opf_skipped: self.opf_skipped.load(Ordering::Relaxed),
        }
    }

    fn percentile_us(&self, percentile: u64) -> u64 {
        let total: u64 = self
            .latency
            .iter()
            .map(|bucket| bucket.load(Ordering::Relaxed))
            .sum();
        if total == 0 {
            return 0;
        }
        let target = total.saturating_mul(percentile).div_ceil(100);
        let mut seen = 0u64;
        for (index, bucket) in self.latency.iter().enumerate() {
            seen += bucket.load(Ordering::Relaxed);
            if seen >= target {
                return (index as u64) * 1000;
            }
        }
        ((LATENCY_BUCKETS - 1) as u64) * 1000
    }
}
