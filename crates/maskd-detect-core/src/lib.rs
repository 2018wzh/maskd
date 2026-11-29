//! Shared detection traits, lazy offset-preserving text normalizer, and deterministic span merger.

use maskd_core::{EntityAction, EntityCategory, MaskdError, PolicyConfig, Result, ScanUnit, Span};
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use tokio::time::Instant;

/// Synchronous high-speed deterministic detector trait (rules, secrets, dictionary).
pub trait SyncDetector: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, view: &NormalizedView<'_>, policy: &PolicyConfig) -> Vec<Span>;

    /// Bounded detection that aborts with `PayloadTooLarge` if match count exceeds `max_spans`.
    fn detect_bounded(
        &self,
        view: &NormalizedView<'_>,
        policy: &PolicyConfig,
        max_spans: usize,
    ) -> Result<Vec<Span>> {
        let spans = self.detect(view, policy);
        if spans.len() > max_spans {
            return Err(MaskdError::PayloadTooLarge(format!(
                "detector '{}' exceeded max_detected_spans ({max_spans})",
                self.name()
            )));
        }
        Ok(spans)
    }
}

/// Asynchronous detector backend trait (isolated OPF worker, optional ORT backend, etc.).
pub trait AsyncDetectorBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect_units<'a>(
        &'a self,
        isolation_domain: &'a str,
        units: &'a [ScanUnit],
        policy: &'a PolicyConfig,
        queue_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<OpfBatchOutput>> + Send + 'a>>;
    fn is_healthy(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { true })
    }
    fn respawn_count(&self) -> u64 {
        0
    }
    /// Tokens this backend would encode for one unit of text, when it can answer
    /// cheaply. Hosts use it to size a scan budget in tokens instead of bytes.
    fn count_tokens(&self, _text: &str) -> Option<usize> {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct OpfBatchOutput {
    pub spans_per_unit: Vec<Vec<Span>>,
    pub opf_tokens_total: u64,
    pub forward_tokens_total: u64,
    pub cache_hits: u64,
}

/// Lazy zero-copy UTF-8 text view.
/// When no fullwidth ASCII (`U+FF01..=U+FF5E`) or zero-width chars exist (the common case),
/// borrows the raw `&str` with zero heap allocation and zero offset mapping overhead.
pub struct NormalizedView<'a> {
    raw: &'a str,
    normalized: Cow<'a, str>,
    /// For each char in `normalized`, `(norm_byte_start, raw_byte_start, raw_byte_end)` when normalized differs.
    norm_to_raw: Option<Vec<(usize, usize, usize)>>,
}

impl<'a> NormalizedView<'a> {
    pub fn new(raw: &'a str) -> Self {
        let bytes = raw.as_bytes();
        // Fast SIMD byte scan: fullwidth ASCII starts with 0xEF, zero-width starts with 0xE2 or 0xEF
        let might_need_norm =
            memchr::memchr2(0xEF, 0xE2, bytes).is_some();
        if !might_need_norm {
            return Self {
                raw,
                normalized: Cow::Borrowed(raw),
                norm_to_raw: None,
            };
        }

        // Check if any char actually normalizes before allocating
        let mut needs_change = false;
        for ch in raw.chars() {
            if is_zero_width(ch) || to_halfwidth_ascii(ch).is_some() {
                needs_change = true;
                break;
            }
        }
        if !needs_change {
            return Self {
                raw,
                normalized: Cow::Borrowed(raw),
                norm_to_raw: None,
            };
        }

        let mut norm = String::with_capacity(raw.len());
        let mut map = Vec::with_capacity(raw.chars().count() + 1);
        for (raw_start, ch) in raw.char_indices() {
            let raw_end = raw_start + ch.len_utf8();
            if is_zero_width(ch) {
                continue;
            }
            let out_ch = to_halfwidth_ascii(ch).unwrap_or(ch);
            let norm_start = norm.len();
            norm.push(out_ch);
            map.push((norm_start, raw_start, raw_end));
        }
        map.push((norm.len(), raw.len(), raw.len()));

        Self {
            raw,
            normalized: Cow::Owned(norm),
            norm_to_raw: Some(map),
        }
    }

    #[inline]
    pub fn raw(&self) -> &'a str {
        self.raw
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    #[inline]
    pub fn is_identity(&self) -> bool {
        self.norm_to_raw.is_none()
    }

    /// Map a `[norm_start..norm_end]` byte range back to exact UTF-8 byte offsets in `raw`.
    pub fn map_range(&self, norm_start: usize, norm_end: usize) -> Option<(usize, usize)> {
        if norm_start >= norm_end || norm_end > self.normalized.len() {
            return None;
        }
        match &self.norm_to_raw {
            None => {
                if self.raw.is_char_boundary(norm_start) && self.raw.is_char_boundary(norm_end) {
                    Some((norm_start, norm_end))
                } else {
                    None
                }
            }
            Some(map) => {
                let idx_s = map.binary_search_by_key(&norm_start, |x| x.0).ok()?;
                let raw_start = map[idx_s].1;
                // Find the entry matching norm_end (which is either sentinel or start of next char)
                let raw_end = if norm_end == self.normalized.len() {
                    map.last()?.1
                } else {
                    let idx_e = map.binary_search_by_key(&norm_end, |x| x.0).ok()?;
                    // Use previous char's raw_end so trailing stripped zero-width chars aren't swallowed
                    if idx_e > 0 {
                        map[idx_e - 1].2
                    } else {
                        map[idx_e].1
                    }
                };
                if raw_start < raw_end
                    && self.raw.is_char_boundary(raw_start)
                    && self.raw.is_char_boundary(raw_end)
                {
                    Some((raw_start, raw_end))
                } else {
                    None
                }
            }
        }
    }
}

#[inline]
fn is_zero_width(ch: char) -> bool {
    matches!(ch, '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{2060}')
}

#[inline]
fn to_halfwidth_ascii(ch: char) -> Option<char> {
    match ch {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0),
        '\u{3000}' => Some(' '),
        _ => None,
    }
}

/// Deterministic, versioned span overlap merger & allowlist filter.
pub struct SpanMerger;

impl SpanMerger {
    pub fn merge_and_filter(raw: &str, mut spans: Vec<Span>, policy: &PolicyConfig) -> Vec<Span> {
        spans.retain(|s| {
            s.start < s.end
                && s.end <= raw.len()
                && raw.is_char_boundary(s.start)
                && raw.is_char_boundary(s.end)
                && !matches!(
                    policy.entity_actions.get(&s.category),
                    Some(EntityAction::Allow)
                )
                && !is_allowlisted(&raw[s.start..s.end], s.category, policy)
                && meets_min_score(s, policy)
        });

        if spans.is_empty() {
            return spans;
        }

        // Sort deterministically: earliest start, then highest priority, longest span, highest confidence
        spans.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
                .then_with(|| b.confidence.total_cmp(&a.confidence))
        });

        let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
        for cand in spans {
            if let Some(last) = merged.last_mut()
                && cand.start < last.end
            {
                // Preserve the full union of overlapping sensitive intervals so no sensitive
                // bytes covered by a broader span can be left unmasked.
                let union_end = last.end.max(cand.end);
                let last_len = last.end - last.start;
                let cand_len = cand.end - cand.start;
                let cand_wins_meta = metadata_rank(&cand, cand_len, policy)
                    > metadata_rank(last, last_len, policy);
                if cand_wins_meta {
                    last.category = cand.category;
                    last.confidence = cand.confidence;
                    last.priority = cand.priority;
                    last.engine = cand.engine;
                }
                last.end = union_end;
                continue;
            }
            merged.push(cand);
        }

        merged
    }
}

fn action_severity(action: EntityAction) -> u8 {
    match action {
        EntityAction::Block => 4,
        EntityAction::Redact => 3,
        EntityAction::Hash => 2,
        EntityAction::Pseudonymize => 1,
        EntityAction::Allow => 0,
    }
}

fn metadata_rank(span: &Span, len: usize, policy: &PolicyConfig) -> (u8, u8, u32, usize) {
    let action = policy
        .entity_actions
        .get(&span.category)
        .copied()
        .unwrap_or_default();
    let conf_bits = (span.confidence.clamp(0.0, 1.0) * 10000.0) as u32;
    (action_severity(action), span.priority as u8, conf_bits, len)
}

fn meets_min_score(span: &Span, policy: &PolicyConfig) -> bool {
    if let Some(&min_s) = policy.min_scores.get(&span.category) {
        span.confidence >= min_s
    } else {
        true
    }
}

fn is_critical_category(cat: EntityCategory) -> bool {
    matches!(
        cat,
        EntityCategory::Secret
            | EntityCategory::IdCard
            | EntityCategory::BankCard
            | EntityCategory::CreditCode
            | EntityCategory::Passport
            | EntityCategory::Account
    )
}

fn is_allowlisted(slice: &str, cat: EntityCategory, policy: &PolicyConfig) -> bool {
    if policy.allowlist.is_empty() || is_critical_category(cat) {
        // Never allowlist Secret or critical credential/identity categories via allowlist entries.
        // Callers requiring explicit category exemption must set `entity_actions[cat] = allow`.
        return false;
    }
    let lower = slice.to_ascii_lowercase();
    policy.allowlist.iter().any(|raw_entry| {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            return false;
        }
        // Typed rule format: `<type>:<value>`, e.g. `domain:example.com`, `email:a@b.com`,
        // `url:https://...`, `path:/tmp/x`, `custom:term`.
        if let Some((kind, val)) = entry.split_once(':') {
            let val_lower = val.trim().to_ascii_lowercase();
            if val_lower.is_empty() {
                return false;
            }
            match kind.trim().to_ascii_lowercase().as_str() {
                "domain" => matches_domain_rule(&lower, cat, &val_lower),
                "email" => cat == EntityCategory::Email && lower == val_lower,
                "url" => cat == EntityCategory::Url && !url_has_credentials(&lower) && lower == val_lower,
                "ip" => cat == EntityCategory::Ip && lower == val_lower,
                "path" => cat == EntityCategory::Path && lower == val_lower,
                "custom" => cat == EntityCategory::Custom && lower == val_lower,
                "person" => cat == EntityCategory::Person && lower == val_lower,
                "address" => cat == EntityCategory::Address && lower == val_lower,
                "phone" => cat == EntityCategory::Phone && lower == val_lower,
                _ => false,
            }
        } else {
            // Untyped bare entries (legacy default `["example.com", "localhost"]`) are treated
            // strictly as domain rules and ONLY apply to Email / non-credential Url / localhost Ip.
            let e = entry.to_ascii_lowercase();
            matches_domain_rule(&lower, cat, &e)
        }
    })
}

fn url_has_credentials(url_lower: &str) -> bool {
    let after_scheme = url_lower
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url_lower);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
        || url_lower.contains("token=")
        || url_lower.contains("secret=")
        || url_lower.contains("sig=")
        || url_lower.contains("password=")
        || url_lower.contains("passwd=")
        || url_lower.contains("api_key=")
        || url_lower.contains("apikey=")
}

fn matches_domain_rule(slice_lower: &str, cat: EntityCategory, domain: &str) -> bool {
    match cat {
        EntityCategory::Email => {
            let Some((_, host)) = slice_lower.rsplit_once('@') else {
                return false;
            };
            host == domain || host.ends_with(&format!(".{domain}"))
        }
        EntityCategory::Url => {
            if url_has_credentials(slice_lower) {
                return false;
            }
            let after_scheme = slice_lower
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(slice_lower);
            let host_port = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            let host = host_port.split(':').next().unwrap_or("");
            host == domain || host.ends_with(&format!(".{domain}"))
        }
        EntityCategory::Ip => slice_lower == domain,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maskd_core::{DetectorEngine, DetectorPriority};

    #[test]
    fn normalizer_fast_path_and_fullwidth_zero_width_mapping() {
        let ascii = "Hello 张三 13800138000";
        let v1 = NormalizedView::new(ascii);
        assert!(v1.is_identity());

        let obf = "手机：１３８\u{200B}００１３\u{FEFF}８０００结束";
        let v2 = NormalizedView::new(obf);
        assert!(!v2.is_identity());
        assert_eq!(v2.as_str(), "手机:13800138000结束");
        let norm_start = v2.as_str().find("13800138000").unwrap();
        let norm_end = norm_start + 11;
        let (rs, re) = v2.map_range(norm_start, norm_end).unwrap();
        assert_eq!(&obf[rs..re], "１３８\u{200B}００１３\u{FEFF}８０００");
    }

    #[test]
    fn merger_respects_priority_and_allowlist() {
        let text = "user@example.com secret=sk-123456";
        let policy = PolicyConfig::default();
        let spans = vec![
            Span {
                start: 0,
                end: 16,
                category: EntityCategory::Email,
                confidence: 0.99,
                priority: DetectorPriority::ValidatedRule,
                engine: DetectorEngine::CommonRules,
            },
            Span {
                start: 24,
                end: 33,
                category: EntityCategory::Secret,
                confidence: 1.0,
                priority: DetectorPriority::Secret,
                engine: DetectorEngine::Secrets,
            },
        ];
        let out = SpanMerger::merge_and_filter(text, spans, &policy);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].category, EntityCategory::Secret);
    }

    #[test]
    fn domain_allowlist_never_discards_secret_uris() {
        let text = "postgres://admin:superpass@example.com/prod alice@example.com";
        let policy = PolicyConfig::default();
        let spans = vec![
            Span {
                start: 0,
                end: 43,
                category: EntityCategory::Secret,
                confidence: 0.99,
                priority: DetectorPriority::Secret,
                engine: DetectorEngine::CommonRules,
            },
            Span {
                start: 44,
                end: 61,
                category: EntityCategory::Email,
                confidence: 0.98,
                priority: DetectorPriority::ValidatedRule,
                engine: DetectorEngine::CommonRules,
            },
        ];
        let out = SpanMerger::merge_and_filter(text, spans, &policy);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].category, EntityCategory::Secret);
        assert_eq!(&text[out[0].start..out[0].end], "postgres://admin:superpass@example.com/prod");
    }

    #[test]
    fn overlap_merger_preserves_full_union_of_sensitive_bytes() {
        let text = "prefix_sk-proj-secret123456_suffix";
        let policy = PolicyConfig::default();
        let spans = vec![
            Span {
                start: 0,
                end: text.len(),
                category: EntityCategory::Url,
                confidence: 0.90,
                priority: DetectorPriority::ValidatedRule,
                engine: DetectorEngine::CommonRules,
            },
            Span {
                start: 7,
                end: 27,
                category: EntityCategory::Secret,
                confidence: 0.99,
                priority: DetectorPriority::Secret,
                engine: DetectorEngine::Secrets,
            },
        ];
        let out = SpanMerger::merge_and_filter(text, spans, &policy);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].start, 0);
        assert_eq!(out[0].end, text.len());
        assert_eq!(out[0].category, EntityCategory::Secret);
    }
}
