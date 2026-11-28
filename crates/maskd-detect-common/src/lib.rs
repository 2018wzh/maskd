//! Universal structured PII detector:
//! Email, IPv4/IPv6, MAC address, internal/private URLs, DB connection URIs, and local filesystem paths.

use maskd_core::{DetectorEngine, DetectorPriority, EntityCategory, MaskdError, PolicyConfig, Result, Span};
use maskd_detect_core::{NormalizedView, SyncDetector};
use regex::Regex;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

pub struct CommonPiiDetector;

impl CommonPiiDetector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CommonPiiDetector {
    fn default() -> Self {
        Self::new()
    }
}

struct CommonRegexes {
    email: Regex,
    ipv4: Regex,
    ipv6: Regex,
    mac: Regex,
    conn_uri: Regex,
    url: Regex,
    unix_sensitive_path: Regex,
    unix_home_prefix: Regex,
    win_sensitive_path: Regex,
    win_home_prefix: Regex,
}

fn regexes() -> &'static CommonRegexes {
    static RE: OnceLock<CommonRegexes> = OnceLock::new();
    RE.get_or_init(|| CommonRegexes {
        email: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b").unwrap(),
        ipv4: Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap(),
        ipv6: Regex::new(r"(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}").unwrap(),
        mac: Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap(),
        conn_uri: Regex::new(
            r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|valkey|mongodb(?:\+srv)?|amqp|amqps|mssql)://[^\s"'<>`]+"#,
        )
        .unwrap(),
        url: Regex::new(r#"(?i)\bhttps?://[^\s"'<>`]+"#).unwrap(),
        unix_sensitive_path: Regex::new(
            r#"(?:/etc/ssl|/var/log|/root/\.[^\s"'<>`\n\r\t,;/)]+|(?:/home|/Users)/[^/\s"'<>`\n\r\t,;)]+/\.(?:ssh|aws|kube|gnupg|docker|npmrc|pypirc|netrc|env|config/gcloud|config/gh)[^\s"'<>`\n\r\t,;)]*)"#,
        )
        .unwrap(),
        unix_home_prefix: Regex::new(r#"(?:/home|/Users)/[A-Za-z0-9._\-]+"#).unwrap(),
        win_sensitive_path: Regex::new(
            r#"(?i)\b[C-Z]:\\(?:Users\\[^\\\s"'<>`\n\r\t,;)]+\\\.(?:ssh|aws|kube|gnupg|npmrc|env)[^\s"'<>`\n\r\t,;)]*)"#,
        )
        .unwrap(),
        win_home_prefix: Regex::new(
            r#"(?i)\b[C-Z]:\\(?:Users|Documents and Settings)\\[A-Za-z0-9._\-]+"#,
        )
        .unwrap(),
    })
}

impl SyncDetector for CommonPiiDetector {
    fn name(&self) -> &'static str {
        "common_rules"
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
        if !policy.enable_common_rules {
            return Ok(Vec::new());
        }
        let s = view.as_str();
        let bytes = s.as_bytes();
        // Fast pre-screening using memchr on structural delimiter characters
        let has_at = memchr::memchr(b'@', bytes).is_some();
        let has_dot = memchr::memchr(b'.', bytes).is_some();
        let has_colon = memchr::memchr(b':', bytes).is_some();
        let has_slash = memchr::memchr(b'/', bytes).is_some();
        let has_bslash = memchr::memchr(b'\\', bytes).is_some();

        if !(has_at || has_dot || has_colon || has_slash || has_bslash) {
            return Ok(Vec::new());
        }

        let re = regexes();
        let mut out = Vec::new();
        let push_span = |out: &mut Vec<Span>, sp: Span| -> Result<()> {
            if out.len() >= max_spans {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "common_rules exceeded max_detected_spans ({max_spans})"
                )));
            }
            out.push(sp);
            Ok(())
        };

        if has_at {
            for m in re.email.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Email,
                            confidence: 0.98,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        if has_colon && has_slash {
            for m in re.conn_uri.find_iter(s) {
                // DB connection strings with credentials get Secret priority
                let has_creds = m.as_str().contains('@');
                let prio = if has_creds {
                    DetectorPriority::Secret
                } else {
                    DetectorPriority::ValidatedRule
                };
                let cat = if has_creds {
                    EntityCategory::Secret
                } else {
                    EntityCategory::Url
                };
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: cat,
                            confidence: 0.99,
                            priority: prio,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }

            for m in re.url.find_iter(s) {
                if let Some(is_secret_url) = classify_sensitive_url(m.as_str())
                    && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: if is_secret_url {
                                EntityCategory::Secret
                            } else {
                                EntityCategory::Url
                            },
                            confidence: if is_secret_url { 0.98 } else { 0.93 },
                            priority: if is_secret_url {
                                DetectorPriority::Secret
                            } else {
                                DetectorPriority::ValidatedRule
                            },
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        if has_dot {
            for m in re.ipv4.find_iter(s) {
                if let Ok(ip) = m.as_str().parse::<Ipv4Addr>()
                    && is_sensitive_ipv4(ip)
                    && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Ip,
                            confidence: 0.96,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        if has_colon {
            for m in re.mac.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Mac,
                            confidence: 0.95,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
            for m in re.ipv6.find_iter(s) {
                if m.as_str().parse::<Ipv6Addr>().is_ok()
                    && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Ip,
                            confidence: 0.92,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        if has_slash {
            let mut sensitive_ranges: Vec<(usize, usize)> = Vec::new();
            for m in re.unix_sensitive_path.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    sensitive_ranges.push((rs, re_end));
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Path,
                            confidence: 0.95,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
            for m in re.unix_home_prefix.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                    && !sensitive_ranges.iter().any(|&(ss, se)| rs >= ss && re_end <= se)
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Path,
                            confidence: 0.93,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        if has_bslash && has_colon {
            let mut sensitive_ranges: Vec<(usize, usize)> = Vec::new();
            for m in re.win_sensitive_path.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    sensitive_ranges.push((rs, re_end));
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Path,
                            confidence: 0.95,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
            for m in re.win_home_prefix.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end())
                    && !sensitive_ranges.iter().any(|&(ss, se)| rs >= ss && re_end <= se)
                {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Path,
                            confidence: 0.93,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CommonRules,
                        },
                    )?;
                }
            }
        }

        Ok(out)
    }
}

fn is_sensitive_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() {
        return false;
    }
    let o = ip.octets();
    // Skip RFC 5737 documentation IPs (192.0.2.x, 198.51.100.x, 203.0.113.x)
    !((o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113))
}

/// Returns `Some(true)` if the URL embeds credentials (Secret), `Some(false)` if it is an
/// internal/private URL, or `None` if it is an ordinary public URL.
fn classify_sensitive_url(url: &str) -> Option<bool> {
    let lower = url.to_ascii_lowercase();
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host_port = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if host_port.contains('@')
        || lower.contains("token=")
        || lower.contains("sig=")
        || lower.contains("secret=")
        || lower.contains("password=")
        || lower.contains("api_key=")
    {
        return Some(true);
    }
    let host = host_port.split(':').next().unwrap_or("");
    if host.ends_with(".internal")
        || host.ends_with(".local")
        || host.ends_with(".corp")
        || host.ends_with(".lan")
        || host.ends_with(".intranet")
        || host.parse::<Ipv4Addr>().map(is_sensitive_ipv4).unwrap_or(false)
    {
        return Some(false);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_emails_paths_db_uris_and_internal_urls() {
        let det = CommonPiiDetector::new();
        let policy = PolicyConfig::default();
        let txt = "alice@corp.cn postgres://admin:p4ss@10.0.1.5:5432/prod /home/alice/.ssh/id_ed25519 https://git.internal/repo";
        let view = NormalizedView::new(txt);
        let spans = det.detect(&view, &policy);
        assert!(spans.iter().any(|s| s.category == EntityCategory::Email));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Secret));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Path));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Url));
    }

    #[test]
    fn masks_home_prefix_preserving_workspace_subpath_while_masking_ssh_full_path() {
        let det = CommonPiiDetector::new();
        let policy = PolicyConfig::default();
        let txt = "edit /home/alice/project/src/lib.rs and avoid /home/alice/.ssh/id_ed25519";
        let view = NormalizedView::new(txt);
        let mut spans = det.detect(&view, &policy);
        spans.sort_by_key(|s| s.start);
        let path_slices: Vec<&str> = spans
            .iter()
            .filter(|s| s.category == EntityCategory::Path)
            .map(|s| &txt[s.start..s.end])
            .collect();
        assert_eq!(path_slices, vec!["/home/alice", "/home/alice/.ssh/id_ed25519"]);
    }
}
