//! Lock-free hot-reloadable custom dictionary detector powered by Double-Array Aho-Corasick (`daachorse`).

use arc_swap::ArcSwap;
use daachorse::{DoubleArrayAhoCorasick, DoubleArrayAhoCorasickBuilder, MatchKind};
use maskd_core::{DetectorEngine, DetectorPriority, EntityCategory, MaskdError, PolicyConfig, Result, Span};
use maskd_detect_core::{NormalizedView, SyncDetector};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone)]
pub struct DictionaryEntry {
    pub term: String,
    pub category: EntityCategory,
}

struct CompiledDictionary {
    automaton: Option<DoubleArrayAhoCorasick<u32>>,
    categories: Vec<EntityCategory>,
    is_ascii_word: Vec<bool>,
    entries: Vec<DictionaryEntry>,
}

pub struct DictionaryDetector {
    compiled: ArcSwap<CompiledDictionary>,
    revision: AtomicU64,
}

impl DictionaryDetector {
    pub fn empty() -> Self {
        Self {
            compiled: ArcSwap::from_pointee(CompiledDictionary {
                automaton: None,
                categories: Vec::new(),
                is_ascii_word: Vec::new(),
                entries: Vec::new(),
            }),
            revision: AtomicU64::new(1),
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn entries(&self) -> Vec<DictionaryEntry> {
        self.compiled.load().entries.clone()
    }

    pub fn from_entries(entries: &[DictionaryEntry]) -> Self {
        let det = Self::empty();
        det.reload(entries);
        det
    }

    pub fn from_terms(terms: &[String]) -> Self {
        let entries: Vec<DictionaryEntry> = terms
            .iter()
            .filter(|t| !t.trim().is_empty())
            .map(|t| DictionaryEntry {
                term: t.trim().to_string(),
                category: EntityCategory::Custom,
            })
            .collect();
        Self::from_entries(&entries)
    }

    /// Lock-free atomic hot reload of dictionary terms.
    pub fn reload(&self, entries: &[DictionaryEntry]) {
        let mut patterns = Vec::new();
        let mut categories = Vec::new();
        let mut is_ascii_word = Vec::new();
        let mut stored_entries = Vec::new();

        for ent in entries {
            let trimmed = ent.term.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val_idx = categories.len() as u32;
            patterns.push((trimmed.to_string(), val_idx));
            categories.push(ent.category);
            is_ascii_word.push(trimmed.is_ascii());
            stored_entries.push(DictionaryEntry {
                term: trimmed.to_string(),
                category: ent.category,
            });
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            // LeftmostLongest guarantees greedy full-term match over shorter prefixes
            DoubleArrayAhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build_with_values(patterns)
                .ok()
        };

        self.compiled.store(Arc::new(CompiledDictionary {
            automaton,
            categories,
            is_ascii_word,
            entries: stored_entries,
        }));
        self.revision.fetch_add(1, Ordering::AcqRel);
    }
}

impl SyncDetector for DictionaryDetector {
    fn name(&self) -> &'static str {
        "dictionary"
    }

    fn detect(&self, view: &NormalizedView<'_>, policy: &PolicyConfig) -> Vec<Span> {
        self.detect_bounded(view, policy, usize::MAX).unwrap_or_default()
    }

    fn detect_bounded(
        &self,
        view: &NormalizedView<'_>,
        policy: &PolicyConfig,
        max_spans: usize,
    ) -> Result<Vec<Span>> {
        if !policy.enable_dict {
            return Ok(Vec::new());
        }
        let guard = self.compiled.load();
        let Some(ac) = &guard.automaton else {
            return Ok(Vec::new());
        };

        let s = view.as_str();
        let bytes = s.as_bytes();
        let mut out = Vec::new();

        for m in ac.leftmost_find_iter(s) {
            let val_idx = m.value() as usize;
            if guard.is_ascii_word[val_idx] {
                let left_ok = m.start() == 0 || !bytes[m.start() - 1].is_ascii_alphanumeric();
                let right_ok = m.end() >= bytes.len() || !bytes[m.end()].is_ascii_alphanumeric();
                if !(left_ok && right_ok) {
                    continue;
                }
            }
            if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                if out.len() >= max_spans {
                    return Err(MaskdError::PayloadTooLarge(format!(
                        "dictionary detector exceeded max_detected_spans ({max_spans})"
                    )));
                }
                out.push(Span {
                    start: rs,
                    end: re_end,
                    category: guard.categories[val_idx],
                    confidence: 0.97,
                    priority: DetectorPriority::Dictionary,
                    engine: DetectorEngine::Dictionary,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_matches_cjk_and_ascii_word_boundaries_and_hot_reloads() {
        let det = DictionaryDetector::from_entries(&[
            DictionaryEntry {
                term: "星辰内部项目".into(),
                category: EntityCategory::Custom,
            },
            DictionaryEntry {
                term: "Acme".into(),
                category: EntityCategory::Custom,
            },
        ]);
        let policy = PolicyConfig::default();

        let txt = "正在推进星辰内部项目，客户Acme已确认，但Acmexxx不应命中";
        let spans = det.detect(&NormalizedView::new(txt), &policy);
        assert_eq!(spans.len(), 2);
        assert_eq!(&txt[spans[0].start..spans[0].end], "星辰内部项目");
        assert_eq!(&txt[spans[1].start..spans[1].end], "Acme");

        det.reload(&[DictionaryEntry {
            term: "新代号Alpha".into(),
            category: EntityCategory::Custom,
        }]);
        let spans2 = det.detect(&NormalizedView::new("新代号Alpha上线 Acme"), &policy);
        assert_eq!(spans2.len(), 1);
    }
}
