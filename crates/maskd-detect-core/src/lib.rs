//! Shared detection traits, lazy offset-preserving text normalizer, and deterministic span merger.

use maskd_core::{EntityAction, EntityCategory, PolicyConfig, Result, ScanUnit, Span};
use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use tokio::time::Instant;

/// Synchronous high-speed deterministic detector trait (rules, secrets, dictionary).
pub trait SyncDetector: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, view: &NormalizedView<'_>, policy: &PolicyConfig) -> Vec<Span>;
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
            if let Some(last) = merged.last_mut() {
                if cand.start < last.end {
                    // Overlap detected
                    if cand.start == last.start && cand.end == last.end {
                        // Exact same range: keep higher priority/confidence (already in `last` unless equal)
                        continue;
                    }
                    // Containment: prefer outer span if priority >= candidate, or if candidate is strictly higher priority & longer/critical
                    if cand.end <= last.end {
                        if cand.priority > last.priority {
                            // Higher priority inner secret overrides broad outer match
                            *last = cand;
                        }
                        continue;
                    }
                    // Partial overlap where cand extends past last.end:
                    if cand.priority > last.priority {
                        *last = cand;
                    }
                    continue;
                }
            }
            merged.push(cand);
        }

        merged
    }
}

fn meets_min_score(span: &Span, policy: &PolicyConfig) -> bool {
    if let Some(&min_s) = policy.min_scores.get(&span.category) {
        span.confidence >= min_s
    } else {
        true
    }
}

fn is_allowlisted(slice: &str, _cat: EntityCategory, policy: &PolicyConfig) -> bool {
    if policy.allowlist.is_empty() {
        return false;
    }
    let lower = slice.to_ascii_lowercase();
    policy.allowlist.iter().any(|entry| {
        let e = entry.to_ascii_lowercase();
        lower == e || lower.ends_with(&format!("@{e}")) || lower.ends_with(&format!(".{e}"))
    })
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
}
