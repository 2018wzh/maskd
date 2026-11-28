//! Bounded-label Prometheus metrics shared between `maskd-proxy` and `maskd-admin-api`.

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::sync::Arc;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RequestMetricLabels {
    pub protocol: &'static str,
    pub coverage: &'static str,
    pub outcome: &'static str,
}

#[derive(Clone)]
pub struct ProxyMetrics {
    pub registry: Arc<Registry>,
    pub requests_total: Family<RequestMetricLabels, Counter>,
    pub redactions_total: Counter,
    pub opf_tokens_total: Counter,
    pub opf_forward_tokens_total: Counter,
    pub opf_cache_hits_total: Counter,
    pub detect_latency_us_total: Counter,
    pub store_latency_us_total: Counter,
    pub admin_requests_total: Counter,
    pub admin_login_attempts_total: Counter,
    pub admin_login_failures_total: Counter,
    pub admin_login_rate_limited_total: Counter,
    pub active_streams: Gauge,
    pub worker_respawns: Gauge,
    pub request_budget_used_bytes: Gauge,
    pub response_budget_used_bytes: Gauge,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    pub fn new() -> Self {
        let mut registry = Registry::default();
        let requests_total = Family::<RequestMetricLabels, Counter>::default();
        let redactions_total = Counter::default();
        let opf_tokens_total = Counter::default();
        let opf_forward_tokens_total = Counter::default();
        let opf_cache_hits_total = Counter::default();
        let detect_latency_us_total = Counter::default();
        let store_latency_us_total = Counter::default();
        let admin_requests_total = Counter::default();
        let admin_login_attempts_total = Counter::default();
        let admin_login_failures_total = Counter::default();
        let admin_login_rate_limited_total = Counter::default();
        let active_streams = Gauge::default();
        let worker_respawns = Gauge::default();
        let request_budget_used_bytes = Gauge::default();
        let response_budget_used_bytes = Gauge::default();

        registry.register(
            "maskd_requests_total",
            "Total requests handled by maskd grouped by protocol, coverage, and outcome",
            requests_total.clone(),
        );
        registry.register(
            "maskd_redactions_total",
            "Total sensitive spans masked across all protected requests",
            redactions_total.clone(),
        );
        registry.register(
            "maskd_opf_tokens_total",
            "Total OPF tokenizer tokens inspected across protected requests",
            opf_tokens_total.clone(),
        );
        registry.register(
            "maskd_opf_forward_tokens_total",
            "Total tokens evaluated in OPF worker forward passes (including window overlap)",
            opf_forward_tokens_total.clone(),
        );
        registry.register(
            "maskd_opf_cache_hits_total",
            "Total UnitCache and WindowCache hits in OPF detector",
            opf_cache_hits_total.clone(),
        );
        registry.register(
            "maskd_detect_latency_us_total",
            "Cumulative detection latency in microseconds",
            detect_latency_us_total.clone(),
        );
        registry.register(
            "maskd_store_latency_us_total",
            "Cumulative pre-dispatch ACID commit latency in microseconds",
            store_latency_us_total.clone(),
        );
        registry.register(
            "maskd_admin_requests_total",
            "Total admin API calls",
            admin_requests_total.clone(),
        );
        registry.register(
            "maskd_admin_login_attempts_total",
            "Total admin login attempts",
            admin_login_attempts_total.clone(),
        );
        registry.register(
            "maskd_admin_login_failures_total",
            "Total failed admin login attempts",
            admin_login_failures_total.clone(),
        );
        registry.register(
            "maskd_admin_login_rate_limited_total",
            "Total rate-limited or concurrency-rejected admin login attempts",
            admin_login_rate_limited_total.clone(),
        );
        registry.register(
            "maskd_active_streams",
            "Currently active protected response streams",
            active_streams.clone(),
        );
        registry.register(
            "maskd_worker_respawns",
            "Cumulative OPF worker process respawns triggered by crashes or timeouts",
            worker_respawns.clone(),
        );
        registry.register(
            "maskd_request_budget_used_bytes",
            "Current request memory semaphore usage in bytes",
            request_budget_used_bytes.clone(),
        );
        registry.register(
            "maskd_response_budget_used_bytes",
            "Current response memory semaphore usage in bytes",
            response_budget_used_bytes.clone(),
        );

        Self {
            registry: Arc::new(registry),
            requests_total,
            redactions_total,
            opf_tokens_total,
            opf_forward_tokens_total,
            opf_cache_hits_total,
            detect_latency_us_total,
            store_latency_us_total,
            admin_requests_total,
            admin_login_attempts_total,
            admin_login_failures_total,
            admin_login_rate_limited_total,
            active_streams,
            worker_respawns,
            request_budget_used_bytes,
            response_budget_used_bytes,
        }
    }
}
