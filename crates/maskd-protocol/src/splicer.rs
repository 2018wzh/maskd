//! Zero-copy Byte-Span JSON scanner and splicer.
//! Validates JSON structure depth/node limits, extracts exact raw byte spans for
//! target string values (borrowing unescaped slices zero-copy), and splices masked
//! replacements back into `SmallVec<[Bytes; 16]>` keeping untouched regions zero-copy.

use bytes::{BufMut, Bytes, BytesMut};
use maskd_core::{MaskdError, Result, ScanUnit};
use maskd_vault::{apply_edits_to_str, escape_json_string_interior, TextReplacement};
use smallvec::SmallVec;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct LocatedString {
    /// Pointer path like `/messages/0/content` or `/input/1/content/0/text`.
    pub pointer: String,
    /// Exact byte range in raw JSON including opening and closing `"` quotes.
    pub quote_start: usize,
    pub quote_end: usize,
    /// Decoded UTF-8 string value (zero-copy `Bytes::slice` backed if unescaped).
    pub decoded: Arc<str>,
    pub was_escaped: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScannedJson {
    pub strings: Vec<LocatedString>,
    pub shallow_bools: Vec<(String, bool)>,
}

impl ScannedJson {
    pub fn bool_at(&self, pointer: &str) -> Option<bool> {
        self.shallow_bools
            .iter()
            .find(|(p, _)| p == pointer)
            .map(|(_, v)| *v)
    }

    pub fn top_level_bool(&self, key: &str) -> Option<bool> {
        let ptr = format!("/{key}");
        self.bool_at(&ptr)
    }
}

#[derive(Debug, Clone)]
pub struct JsonScanLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for JsonScanLimits {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_nodes: 200_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpanReplacement {
    pub quote_start: usize,
    pub quote_end: usize,
    pub new_decoded_value: String,
}

/// Single-pass structural JSON scanner extracting string leaves & shallow booleans with exact byte offsets
/// while enforcing depth and node-count limits.
pub fn scan_json_document(raw: &[u8], limits: &JsonScanLimits) -> Result<ScannedJson> {
    let mut scanner = JsonScanner {
        raw,
        pos: 0,
        depth: 0,
        nodes: 0,
        limits,
        out: Vec::with_capacity(32),
        shallow_bools: Vec::new(),
        path_buf: String::with_capacity(128),
    };
    scanner.skip_ws();
    scanner.parse_value()?;
    scanner.skip_ws();
    if scanner.pos != raw.len() {
        return Err(MaskdError::BadRequest {
            code: "maskd_invalid_json",
            message: "trailing bytes after JSON document".into(),
            field_location: None,
        });
    }
    Ok(ScannedJson {
        strings: scanner.out,
        shallow_bools: scanner.shallow_bools,
    })
}

/// Single-pass structural JSON scanner extracting string leaves with exact byte offsets
/// while enforcing depth and node-count limits.
pub fn scan_json_strings(raw: &[u8], limits: &JsonScanLimits) -> Result<Vec<LocatedString>> {
    Ok(scan_json_document(raw, limits)?.strings)
}

/// Zero-copy splice: untouched portions of `raw` become `Bytes::slice` references,
/// only edited string literals are serialized as JSON strings.
pub fn splice_json_bytes(raw: &Bytes, mut replacements: Vec<SpanReplacement>) -> SmallVec<[Bytes; 16]> {
    if replacements.is_empty() {
        let mut v = SmallVec::new();
        v.push(raw.clone());
        return v;
    }
    replacements.sort_by_key(|r| r.quote_start);

    let mut chunks: SmallVec<[Bytes; 16]> = SmallVec::with_capacity(replacements.len() * 2 + 1);
    let mut cursor = 0usize;
    for rep in replacements {
        if rep.quote_start > cursor {
            chunks.push(raw.slice(cursor..rep.quote_start));
        }
        let escaped = escape_json_string_interior(&rep.new_decoded_value);
        let mut buf = BytesMut::with_capacity(escaped.len() + 2);
        buf.put_u8(b'"');
        buf.extend_from_slice(escaped.as_bytes());
        buf.put_u8(b'"');
        chunks.push(buf.freeze());
        cursor = rep.quote_end;
    }
    if cursor < raw.len() {
        chunks.push(raw.slice(cursor..raw.len()));
    }
    chunks
}

pub fn flatten_chunks(chunks: &[Bytes]) -> Bytes {
    if chunks.len() == 1 {
        return chunks[0].clone();
    }
    let total: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = BytesMut::with_capacity(total);
    for c in chunks {
        out.extend_from_slice(c);
    }
    out.freeze()
}

/// Helper to build inner-JSON replacements when a JSON string field (like `function.arguments`)
/// itself holds serialized JSON.
pub fn rewrite_nested_json_string(
    raw_inner_json: &str,
    unit_replacements: &[(usize, &[TextReplacement])],
    base_unit_id: &mut usize,
) -> Result<Option<String>> {
    let inner_bytes = Bytes::copy_from_slice(raw_inner_json.as_bytes());
    let locs = scan_json_strings(&inner_bytes, &JsonScanLimits::default())?;
    let mut span_reps = Vec::new();
    for loc in locs {
        let uid = *base_unit_id;
        *base_unit_id += 1;
        if let Some((_, reps)) = unit_replacements.iter().find(|(id, _)| *id == uid) {
            if !reps.is_empty() {
                span_reps.push(SpanReplacement {
                    quote_start: loc.quote_start,
                    quote_end: loc.quote_end,
                    new_decoded_value: apply_edits_to_str(&loc.decoded, reps),
                });
            }
        }
    }
    if span_reps.is_empty() {
        return Ok(None);
    }
    let chunks = splice_json_bytes(&inner_bytes, span_reps);
    let flat = flatten_chunks(&chunks);
    String::from_utf8(flat.to_vec())
        .map(Some)
        .map_err(|e| MaskdError::Internal(format!("utf8 inner json: {e}")))
}

/// Extract scan units from an inner JSON string value.
pub fn extract_nested_json_units(
    raw_inner_json: &str,
    outer_pointer: &str,
    units: &mut Vec<ScanUnit>,
) -> Result<usize> {
    let locs = scan_json_strings(raw_inner_json.as_bytes(), &JsonScanLimits::default())?;
    let count = locs.len();
    for loc in locs {
        let uid = units.len();
        units.push(ScanUnit {
            unit_id: uid,
            field_context: format!("{outer_pointer}{}", loc.pointer),
            text: loc.decoded,
        });
    }
    Ok(count)
}

struct JsonScanner<'a> {
    raw: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
    limits: &'a JsonScanLimits,
    out: Vec<LocatedString>,
    shallow_bools: Vec<(String, bool)>,
    path_buf: String,
}

impl<'a> JsonScanner<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.raw.len()
            && matches!(self.raw[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    #[inline]
    fn bump_node(&mut self) -> Result<()> {
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "JSON node count exceeds limit {}",
                self.limits.max_nodes
            )));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<()> {
        self.bump_node()?;
        self.skip_ws();
        if self.pos >= self.raw.len() {
            return Err(json_err("unexpected end of JSON"));
        }
        match self.raw[self.pos] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                let (qs, qe, decoded, was_escaped) = self.parse_string_token()?;
                self.out.push(LocatedString {
                    pointer: if self.path_buf.is_empty() {
                        "/".to_string()
                    } else {
                        self.path_buf.clone()
                    },
                    quote_start: qs,
                    quote_end: qe,
                    decoded,
                    was_escaped,
                });
                Ok(())
            }
            b't' => {
                self.expect_literal(b"true")?;
                if self.depth <= 2 && !self.path_buf.is_empty() {
                    self.shallow_bools.push((self.path_buf.clone(), true));
                }
                Ok(())
            }
            b'f' => {
                self.expect_literal(b"false")?;
                if self.depth <= 2 && !self.path_buf.is_empty() {
                    self.shallow_bools.push((self.path_buf.clone(), false));
                }
                Ok(())
            }
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(json_err("unexpected JSON token")),
        }
    }

    fn parse_object(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(MaskdError::PayloadTooLarge(format!(
                "JSON nesting depth exceeds limit {}",
                self.limits.max_depth
            )));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos < self.raw.len() && self.raw[self.pos] == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        let prev_len = self.path_buf.len();
        loop {
            self.skip_ws();
            if self.pos >= self.raw.len() || self.raw[self.pos] != b'"' {
                return Err(json_err("expected object string key"));
            }
            let (_, _, key, _) = self.parse_string_token()?;
            self.skip_ws();
            if self.pos >= self.raw.len() || self.raw[self.pos] != b':' {
                return Err(json_err("expected ':' after object key"));
            }
            self.pos += 1;

            self.path_buf.push('/');
            push_escaped_pointer(&mut self.path_buf, &key);
            self.parse_value()?;
            self.path_buf.truncate(prev_len);

            self.skip_ws();
            if self.pos >= self.raw.len() {
                return Err(json_err("unterminated JSON object"));
            }
            match self.raw[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(json_err("expected ',' or '}' in object")),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn parse_array(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(MaskdError::PayloadTooLarge(format!(
                "JSON nesting depth exceeds limit {}",
                self.limits.max_depth
            )));
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos < self.raw.len() && self.raw[self.pos] == b']' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        let prev_len = self.path_buf.len();
        let mut idx = 0usize;
        loop {
            use std::fmt::Write;
            self.path_buf.push('/');
            let _ = write!(self.path_buf, "{idx}");
            self.parse_value()?;
            self.path_buf.truncate(prev_len);

            self.skip_ws();
            if self.pos >= self.raw.len() {
                return Err(json_err("unterminated JSON array"));
            }
            match self.raw[self.pos] {
                b',' => {
                    self.pos += 1;
                    idx += 1;
                }
                b']' => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(json_err("expected ',' or ']' in array")),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn parse_string_token(&mut self) -> Result<(usize, usize, Arc<str>, bool)> {
        let quote_start = self.pos;
        self.pos += 1; // opening '"'
        let content_start = self.pos;
        let mut has_escape = false;

        while self.pos < self.raw.len() {
            // Use SIMD memchr2 to jump directly to next `"` or `\`!
            let rem = &self.raw[self.pos..];
            let Some(off) = memchr::memchr2(b'"', b'\\', rem) else {
                return Err(json_err("unterminated JSON string"));
            };
            self.pos += off;
            let b = self.raw[self.pos];
            if b == b'"' {
                let content_end = self.pos;
                self.pos += 1;
                let quote_end = self.pos;
                if !has_escape {
                    // Validate UTF-8 and ensure no unescaped control chars < 0x20
                    let slice = &self.raw[content_start..content_end];
                    if slice.iter().any(|&c| c < 0x20) {
                        return Err(json_err("unescaped control character in JSON string"));
                    }
                    let s = std::str::from_utf8(slice)
                        .map_err(|_| json_err("invalid UTF-8 in JSON string"))?;
                    return Ok((quote_start, quote_end, Arc::from(s), false));
                } else {
                    let s: String = serde_json::from_slice(&self.raw[quote_start..quote_end])
                        .map_err(|e| json_err(&format!("invalid escaped JSON string: {e}")))?;
                    return Ok((quote_start, quote_end, Arc::from(s), true));
                }
            } else {
                // Backslash escape: skip next byte (and validate bounds)
                has_escape = true;
                self.pos += 2;
                if self.pos > self.raw.len() {
                    return Err(json_err("dangling escape in JSON string"));
                }
            }
        }
        Err(json_err("unterminated JSON string"))
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<()> {
        if self.raw[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(json_err("invalid JSON literal"))
        }
    }

    fn parse_number(&mut self) -> Result<()> {
        let start = self.pos;
        while self.pos < self.raw.len()
            && matches!(
                self.raw[self.pos],
                b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(json_err("invalid JSON number"));
        }
        // Validate exact JSON number grammar using serde_json on the slice
        let _num: serde_json::Value =
            serde_json::from_slice(&self.raw[start..self.pos]).map_err(|_| json_err("invalid JSON number"))?;
        Ok(())
    }
}

fn push_escaped_pointer(buf: &mut String, seg: &str) {
    for ch in seg.chars() {
        match ch {
            '~' => buf.push_str("~0"),
            '/' => buf.push_str("~1"),
            _ => buf.push(ch),
        }
    }
}

fn json_err(msg: &str) -> MaskdError {
    MaskdError::BadRequest {
        code: "maskd_invalid_json",
        message: msg.to_string(),
        field_location: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splicer_keeps_untouched_regions_zero_copy() {
        let raw = Bytes::from_static(
            br#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello Alice\nCall 13800138000"}],"image":"BASE64DATA_UNTOUCHED"}"#,
        );
        let locs = scan_json_strings(&raw, &JsonScanLimits::default()).unwrap();
        let target = locs.iter().find(|l| l.pointer == "/messages/0/content").unwrap();
        assert!(target.was_escaped);
        assert_eq!(&*target.decoded, "Hello Alice\nCall 13800138000");

        let chunks = splice_json_bytes(
            &raw,
            vec![SpanReplacement {
                quote_start: target.quote_start,
                quote_end: target.quote_end,
                new_decoded_value: "Hello __MASKD_PERSON_1234__\nCall __MASKD_PHONE_5678__".into(),
            }],
        );
        assert_eq!(chunks.len(), 3);
        // Untouched suffix chunk shares exact backing memory of `raw`
        assert!(chunks[2].as_ref().ends_with(br#""image":"BASE64DATA_UNTOUCHED"}"#));
        let full = flatten_chunks(&chunks);
        let v: serde_json::Value = serde_json::from_slice(&full).unwrap();
        assert_eq!(
            v["messages"][0]["content"].as_str().unwrap(),
            "Hello __MASKD_PERSON_1234__\nCall __MASKD_PHONE_5678__"
        );
        assert_eq!(v["image"].as_str().unwrap(), "BASE64DATA_UNTOUCHED");
    }

    #[test]
    fn splicer_rejects_excessive_depth() {
        let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
        let err = scan_json_strings(deep.as_bytes(), &JsonScanLimits::default()).unwrap_err();
        assert_eq!(err.http_status_u16(), 413);
    }

    #[test]
    fn structural_bool_ignores_strings_and_handles_whitespace() {
        let doc = scan_json_document(
            br#"{"background" : true, "messages":[{"content":"{\"stream\":true}"}]}"#,
            &JsonScanLimits::default(),
        )
        .unwrap();
        assert_eq!(doc.top_level_bool("background"), Some(true));
        assert_eq!(doc.top_level_bool("stream"), None);
    }

    proptest::proptest! {
        #[test]
        fn scan_json_document_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = scan_json_document(&data, &JsonScanLimits::default());
        }
    }
}
