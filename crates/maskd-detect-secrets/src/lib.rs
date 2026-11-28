//! High-speed credential & secret detector:
//! Stage 1: Single-pass Aho-Corasick prefix anchor pre-screen (sub-microsecond fast-reject).
//! Stage 2: Non-backtracking DFA regexes + context-gated Shannon entropy verifier.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use maskd_core::{DetectorEngine, DetectorPriority, EntityCategory, MaskdError, PolicyConfig, Result, Span};
use maskd_detect_core::{NormalizedView, SyncDetector};
use regex::Regex;
use std::sync::OnceLock;

pub struct SecretsDetector;

impl SecretsDetector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SecretsDetector {
    fn default() -> Self {
        Self::new()
    }
}

struct SecretTables {
    prefilter: AhoCorasick,
    patterns: Vec<(&'static str, Regex)>,
    assign_context_re: Regex,
}

fn tables() -> &'static SecretTables {
    static TBL: OnceLock<SecretTables> = OnceLock::new();
    TBL.get_or_init(|| {
        let anchors = [
            "sk-",
            "sk-ant-",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "AKIA",
            "ASIA",
            "AIza",
            "xoxb-",
            "xoxp-",
            "xapp-",
            "glpat-",
            "hf_",
            "rk_live_",
            "sk_live_",
            "eyJ",
            "-----BEGIN ",
            "Bearer ",
            "bearer ",
            "api_key",
            "apikey",
            "api-key",
            "secret",
            "password",
            "passwd",
            "private_key",
            "access_token",
            "auth_token",
        ];
        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(anchors)
            .expect("valid secret anchor AC");

        let patterns = vec![
            (
                "pem_private_key",
                Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----")
                    .unwrap(),
            ),
            (
                "anthropic_key",
                Regex::new(r"\bsk-ant-[A-Za-z0-9\-_]{16,160}\b").unwrap(),
            ),
            (
                "openai_key",
                Regex::new(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{20,180}\b").unwrap(),
            ),
            (
                "github_token",
                Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,80}|github_pat_[A-Za-z0-9_]{24,100})\b")
                    .unwrap(),
            ),
            (
                "aws_access_key",
                Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            ),
            (
                "google_api_key",
                Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap(),
            ),
            (
                "slack_token",
                Regex::new(r"\bxox[bpa]-[0-9A-Za-z\-]{16,100}\b").unwrap(),
            ),
            (
                "gitlab_token",
                Regex::new(r"\bglpat-[0-9A-Za-z\-_]{20,64}\b").unwrap(),
            ),
            (
                "huggingface_token",
                Regex::new(r"\bhf_[A-Za-z0-9]{20,64}\b").unwrap(),
            ),
            (
                "stripe_live_key",
                Regex::new(r"\b[rs]k_live_[0-9A-Za-z]{20,100}\b").unwrap(),
            ),
            (
                "jwt",
                Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
                    .unwrap(),
            ),
            (
                "bearer_token",
                Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,256}=*)").unwrap(),
            ),
        ];

        let assign_context_re = Regex::new(
            r#"(?i)\b[A-Za-z0-9_]*(?:api_?key|api-key|secret(?:_[A-Za-z0-9_]+)?|password|passwd|private_?key|access_?token|auth_?token)\b\s*[:=]\s*["']?([A-Za-z0-9+/=_\-]{16,160})["']?"#,
        )
        .unwrap();

        SecretTables {
            prefilter,
            patterns,
            assign_context_re,
        }
    })
}

impl SyncDetector for SecretsDetector {
    fn name(&self) -> &'static str {
        "secrets"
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
        if !policy.enable_secrets {
            return Ok(Vec::new());
        }
        let s = view.as_str();
        let tbl = tables();

        // Fast-Reject: single AC pass over normalized bytes
        if tbl.prefilter.find(s.as_bytes()).is_none() {
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        let push_span = |out: &mut Vec<Span>, sp: Span| -> Result<()> {
            if out.len() >= max_spans {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "secrets detector exceeded max_detected_spans ({max_spans})"
                )));
            }
            out.push(sp);
            Ok(())
        };

        for (name, re) in &tbl.patterns {
            if *name == "bearer_token" {
                for caps in re.captures_iter(s) {
                    if let Some(m) = caps.get(1)
                        && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                    {
                        push_span(
                            &mut out,
                            Span {
                                start: rs,
                                end: re_end,
                                category: EntityCategory::Secret,
                                confidence: 0.98,
                                priority: DetectorPriority::Secret,
                                engine: DetectorEngine::Secrets,
                            },
                        )?;
                    }
                }
            } else {
                for m in re.find_iter(s) {
                    if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                        push_span(
                            &mut out,
                            Span {
                                start: rs,
                                end: re_end,
                                category: EntityCategory::Secret,
                                confidence: 0.99,
                                priority: DetectorPriority::Secret,
                                engine: DetectorEngine::Secrets,
                            },
                        )?;
                    }
                }
            }
        }

        // Context-gated entropy secret detection on assignments (`secret = "..."`)
        for caps in tbl.assign_context_re.captures_iter(s) {
            if let Some(val) = caps.get(1) {
                let raw_val = val.as_str();
                if shannon_entropy(raw_val.as_bytes()) >= 3.4
                    && !looks_like_placeholder(raw_val)
                    && let Some((rs, re_end)) = view.map_range(val.start(), val.end())
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Secret,
                            confidence: 0.92,
                            priority: DetectorPriority::Secret,
                            engine: DetectorEngine::Secrets,
                        },
                    )?;
                }
            }
        }

        Ok(out)
    }
}

fn looks_like_placeholder(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("your_")
        || lower.starts_with("__maskd_")
        || s.bytes().all(|b| b == s.as_bytes()[0])
}

pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f32;
    let mut h = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            h -= p * p.log2();
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_api_keys_pem_jwt_and_rejects_clean_prose() {
        let det = SecretsDetector::new();
        let policy = PolicyConfig::default();

        let clean = "This is a completely clean Rust function fn add(a: i32, b: i32) -> i32 { a + b }";
        assert!(det.detect(&NormalizedView::new(clean), &policy).is_empty());

        let dirty = "export OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\n\
                     export GH=ghp_1234567890abcdef1234567890abcdef1234\n\
                     aws_secret_access_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCY99887766ZZ\"\n\
                     -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----";
        let spans = det.detect(&NormalizedView::new(dirty), &policy);
        assert!(spans.len() >= 4);
        assert!(spans.iter().all(|s| s.category == EntityCategory::Secret));
    }
}
