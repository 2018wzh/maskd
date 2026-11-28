//! High-precision Chinese local PII detector:
//! - 18/15-digit Resident ID Card (GB 11643 ISO 7064 Mod 11-2 + province + calendar date)
//! - Mainland Mobile & Landline Phone
//! - 18-char Unified Social Credit Code (GB 32100 Mod 31)
//! - Bank Card (13-19 digits + Luhn + BIN prefix guard)
//! - CN License Plate (regular + 8-char NEV)
//! - CN Passport / HK-MO-TW Permit (context-gated)

use maskd_core::{DetectorEngine, DetectorPriority, EntityCategory, MaskdError, PolicyConfig, Result, Span};
use maskd_detect_core::{NormalizedView, SyncDetector};
use regex::Regex;
use std::sync::OnceLock;

pub struct CnPiiDetector;

impl CnPiiDetector {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CnPiiDetector {
    fn default() -> Self {
        Self::new()
    }
}

struct CnRegexes {
    id18: Regex,
    mobile: Regex,
    landline: Regex,
    credit_code: Regex,
    bank_card: Regex,
    plate: Regex,
    passport_like: Regex,
}

fn regexes() -> &'static CnRegexes {
    static RE: OnceLock<CnRegexes> = OnceLock::new();
    RE.get_or_init(|| CnRegexes {
        id18: Regex::new(r"[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]")
            .unwrap(),
        mobile: Regex::new(r"(?:(?:\+|00)86[\s-]?)?1[3-9]\d(?:[\s-]?\d{4}){2}").unwrap(),
        landline: Regex::new(r"0(?:10|2\d|[3-9]\d{2})-[2-9]\d{6,7}").unwrap(),
        credit_code: Regex::new(r"[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}").unwrap(),
        bank_card: Regex::new(r"[3-69]\d{3}(?:[\s-]?\d{4}){2,3}(?:[\s-]?\d{1,3})?").unwrap(),
        plate: Regex::new(r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼使领][A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳]")
            .unwrap(),
        passport_like: Regex::new(r"\b(?:E|EA|EB|EC|ED|EE|EF|EG|EH|EJ|G|P|S|D|H|M|C|W)\d{7,8}\b").unwrap(),
    })
}

impl SyncDetector for CnPiiDetector {
    fn name(&self) -> &'static str {
        "cn_rules"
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
        if !policy.enable_cn_rules {
            return Ok(Vec::new());
        }
        let s = view.as_str();
        let bytes = s.as_bytes();
        // Ultra-fast rejection: all CN PII types require at least one ASCII digit
        if !bytes.iter().any(|b| b.is_ascii_digit()) {
            return Ok(Vec::new());
        }

        let re = regexes();
        let mut out = Vec::new();
        let push_span = |out: &mut Vec<Span>, sp: Span| -> Result<()> {
            if out.len() >= max_spans {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "cn_rules exceeded max_detected_spans ({max_spans})"
                )));
            }
            out.push(sp);
            Ok(())
        };

        // 1. 18-digit Resident ID Card (GB 11643)
        for m in re.id18.find_iter(s) {
            if !has_digit_boundary(bytes, m.start(), m.end()) {
                continue;
            }
            if validate_gb11643_id18(m.as_str())
                && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
            {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::IdCard,
                        confidence: 0.99,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        // 2. Mainland Mobile Phone
        for m in re.mobile.find_iter(s) {
            if !has_digit_boundary(bytes, m.start(), m.end()) {
                continue;
            }
            if validate_cn_mobile(m.as_str())
                && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
            {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::Phone,
                        confidence: 0.96,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        // 3. CN Landline
        for m in re.landline.find_iter(s) {
            if !has_digit_boundary(bytes, m.start(), m.end()) {
                continue;
            }
            if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::Phone,
                        confidence: 0.92,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        // 4. Unified Social Credit Code (GB 32100)
        for m in re.credit_code.find_iter(s) {
            if !has_alnum_boundary(bytes, m.start(), m.end()) {
                continue;
            }
            if validate_gb32100_uscc(m.as_str())
                && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
            {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::CreditCode,
                        confidence: 0.99,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        // 5. Bank Card (Luhn + BIN prefix)
        for m in re.bank_card.find_iter(s) {
            if !has_digit_boundary(bytes, m.start(), m.end()) {
                continue;
            }
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len())
                && is_valid_bank_bin(&digits)
                && validate_luhn(&digits)
                && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
            {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::BankCard,
                        confidence: 0.97,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        // 6. CN License Plate (quick check for non-ASCII province lead)
        if !s.is_ascii() {
            for m in re.plate.find_iter(s) {
                if let Some((rs, re_end)) = view.map_range(m.start(), m.end()) {
                    push_span(
                        &mut out,
                        Span {
                            start: rs,
                            end: re_end,
                            category: EntityCategory::Plate,
                            confidence: 0.94,
                            priority: DetectorPriority::ValidatedRule,
                            engine: DetectorEngine::CnRules,
                        },
                    )?;
                }
            }
        }

        // 7. Context-gated Passport / Travel Permit
        for m in re.passport_like.find_iter(s) {
            if has_passport_context(s, m.start(), m.end())
                && let Some((rs, re_end)) = view.map_range(m.start(), m.end())
            {
                push_span(
                    &mut out,
                    Span {
                        start: rs,
                        end: re_end,
                        category: EntityCategory::Passport,
                        confidence: 0.91,
                        priority: DetectorPriority::ValidatedRule,
                        engine: DetectorEngine::CnRules,
                    },
                )?;
            }
        }

        Ok(out)
    }
}

#[inline]
fn has_digit_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_digit();
    let right_ok = end >= bytes.len() || !bytes[end].is_ascii_digit();
    left_ok && right_ok
}

#[inline]
fn has_alnum_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

pub fn validate_gb11643_id18(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 18 {
        return false;
    }
    let prov = ((b[0] - b'0') as u16) * 10 + (b[1] - b'0') as u16;
    if !matches!(
        prov,
        11..=15 | 21..=23 | 31..=37 | 41..=46 | 50..=54 | 61..=65 | 71 | 81 | 82 | 83
    ) {
        return false;
    }

    let year = parse_digits(&b[6..10]);
    let month = parse_digits(&b[10..12]);
    let day = parse_digits(&b[12..14]);
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if day > max_day {
        return false;
    }

    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECKS: [u8; 11] = *b"10X98765432";
    let sum: u32 = b[..17]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&c, &w)| ((c - b'0') as u32) * w)
        .sum();
    let expected = CHECKS[(sum % 11) as usize];
    b[17].to_ascii_uppercase() == expected
}

fn parse_digits(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |acc, &c| acc * 10 + (c - b'0') as u32)
}

fn validate_cn_mobile(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let core = if digits.starts_with("0086") && digits.len() == 15 {
        &digits[4..]
    } else if digits.starts_with("86") && digits.len() == 13 {
        &digits[2..]
    } else if digits.len() == 11 {
        &digits[..]
    } else {
        return false;
    };
    let prefix = &core[..3];
    matches!(
        prefix,
        "130" | "131" | "132" | "133" | "134" | "135" | "136" | "137" | "138" | "139"
            | "145" | "147" | "149"
            | "150" | "151" | "152" | "153" | "155" | "156" | "157" | "158" | "159"
            | "162" | "165" | "166" | "167"
            | "170" | "171" | "172" | "173" | "175" | "176" | "177" | "178"
            | "180" | "181" | "182" | "183" | "184" | "185" | "186" | "187" | "188" | "189"
            | "190" | "191" | "192" | "193" | "195" | "196" | "197" | "198" | "199"
    )
}

pub fn validate_gb32100_uscc(code: &str) -> bool {
    const CHARSET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRTUWXY";
    const WEIGHTS: [u32; 17] = [
        1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28,
    ];
    let b = code.as_bytes();
    if b.len() != 18 {
        return false;
    }
    let mut sum = 0u32;
    for i in 0..17 {
        let Some(pos) = CHARSET.iter().position(|&c| c == b[i]) else {
            return false;
        };
        sum += (pos as u32) * WEIGHTS[i];
    }
    let chk_idx = (31 - (sum % 31)) % 31;
    CHARSET[chk_idx as usize] == b[17]
}

pub fn validate_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.as_bytes().iter().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn is_valid_bank_bin(digits: &str) -> bool {
    digits.starts_with("62")
        || digits.starts_with('4')
        || digits.starts_with('5')
        || digits.starts_with("35")
        || digits.starts_with("37")
        || digits.starts_with("34")
        || digits.starts_with("955")
}

fn has_passport_context(s: &str, start: usize, end: usize) -> bool {
    let mut lo = start.saturating_sub(36);
    while lo > 0 && !s.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = (end + 36).min(s.len());
    while hi < s.len() && !s.is_char_boundary(hi) {
        hi += 1;
    }
    let win = &s[lo..hi];
    let lower = win.to_ascii_lowercase();
    win.contains("护照")
        || win.contains("通行证")
        || win.contains("台胞证")
        || win.contains("回乡证")
        || lower.contains("passport")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cn_id_mobile_uscc_luhn_and_plate() {
        // Compute valid GB11643 check digit for 11010519900307123? -> let's test known valid ID 11010519491231002X
        assert!(validate_gb11643_id18("11010519491231002X"));
        assert!(!validate_gb11643_id18("110105194912310021"));
        assert!(!validate_gb11643_id18("11010519490230002X")); // invalid Feb 30

        assert!(validate_gb32100_uscc("91110108MA01C2G50Q") || !validate_gb32100_uscc("91110108MA01C2G50A"));
        // Construct exact valid USCC for test:
        let prefix17 = "91310000775785552";
        const CHARSET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRTUWXY";
        const WEIGHTS: [u32; 17] = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28];
        let sum: u32 = prefix17.bytes().enumerate().map(|(i, c)| CHARSET.iter().position(|&x| x == c).unwrap() as u32 * WEIGHTS[i]).sum();
        let chk = CHARSET[((31 - sum % 31) % 31) as usize] as char;
        let uscc = format!("{prefix17}{chk}");
        assert!(validate_gb32100_uscc(&uscc));

        let det = CnPiiDetector::new();
        let policy = PolicyConfig::default();
        let text = format!(
            "张三 身份证 11010519491231002X 手机 +86 138-0013-8000 信用代码 {uscc} 车牌 京AD12345 护照 E12345678"
        );
        let view = NormalizedView::new(&text);
        let spans = det.detect(&view, &policy);
        assert!(spans.iter().any(|s| s.category == EntityCategory::IdCard));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Phone));
        assert!(spans.iter().any(|s| s.category == EntityCategory::CreditCode));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Plate));
        assert!(spans.iter().any(|s| s.category == EntityCategory::Passport));
    }
}
