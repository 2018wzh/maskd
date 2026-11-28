//! WHATWG-compliant incremental SSE parser supporting CRLF/CR/LF, BOM, multi-line `data:`,
//! comments/heartbeats, and arbitrary byte-level chunk splits, with strict memory bounds.

use maskd_core::{MaskdError, Result};

const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseItem {
    Event {
        event: Option<String>,
        data: String,
        id: Option<String>,
        retry: Option<String>,
    },
    Comment(String),
}

pub struct IncrementalSseParser {
    buf: Vec<u8>,
    saw_bom: bool,
    cur_event: Option<String>,
    cur_data: Vec<String>,
    cur_data_bytes: usize,
    cur_id: Option<String>,
    cur_retry: Option<String>,
    has_fields: bool,
    max_event_bytes: usize,
}

impl IncrementalSseParser {
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_SSE_EVENT_BYTES)
    }

    pub fn with_max_bytes(max_event_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            saw_bom: false,
            cur_event: None,
            cur_data: Vec::new(),
            cur_data_bytes: 0,
            cur_id: None,
            cur_retry: None,
            has_fields: false,
            max_event_bytes: max_event_bytes.max(1024),
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buf.len().saturating_add(self.cur_data_bytes)
    }

    /// Push arbitrary incoming bytes; returns all complete SSE events/comments ready now.
    /// Fails closed with `PayloadTooLarge` if buffered line/event bytes exceed `max_event_bytes`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseItem>> {
        if !chunk.is_empty() {
            if self.buf.len().saturating_add(chunk.len()) > self.max_event_bytes {
                return Err(MaskdError::PayloadTooLarge(format!(
                    "SSE line buffer exceeded max_sse_event_bytes ({})",
                    self.max_event_bytes
                )));
            }
            self.buf.extend_from_slice(chunk);
            if !self.saw_bom {
                if self.buf.len() >= 3 {
                    self.saw_bom = true;
                    if self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        self.buf.drain(0..3);
                    }
                } else {
                    return Ok(Vec::new());
                }
            }
        }

        let mut items = Vec::new();
        while let Some((line_end, delim_len)) = find_line_end(&self.buf) {
            let line_bytes = self.buf[..line_end].to_vec();
            self.buf.drain(..line_end + delim_len);
            let line = String::from_utf8_lossy(&line_bytes);
            self.process_line(&line, &mut items)?;
        }
        Ok(items)
    }

    /// Flush any trailing line / event on EOF.
    pub fn finish(&mut self) -> Result<Vec<SseItem>> {
        let mut items = Vec::new();
        if !self.buf.is_empty() {
            if !self.saw_bom && self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buf.drain(0..3);
            }
            if !self.buf.is_empty() {
                let line = String::from_utf8_lossy(&self.buf).into_owned();
                self.buf.clear();
                self.process_line(&line, &mut items)?;
            }
        }
        if self.has_fields {
            self.dispatch(&mut items);
        }
        Ok(items)
    }

    fn process_line(&mut self, line: &str, items: &mut Vec<SseItem>) -> Result<()> {
        if line.is_empty() {
            if self.has_fields {
                self.dispatch(items);
            }
            return Ok(());
        }
        if let Some(comment) = line.strip_prefix(':') {
            items.push(SseItem::Comment(comment.to_string()));
            return Ok(());
        }
        self.has_fields = true;
        let (field, val) = match line.find(':') {
            Some(idx) => {
                let f = &line[..idx];
                let mut v = &line[idx + 1..];
                if let Some(stripped) = v.strip_prefix(' ') {
                    v = stripped;
                }
                (f, v)
            }
            None => (line, ""),
        };

        match field {
            "event" => self.cur_event = Some(val.to_string()),
            "data" => {
                let next_bytes = self.cur_data_bytes.saturating_add(val.len()).saturating_add(1);
                if next_bytes > self.max_event_bytes {
                    return Err(MaskdError::PayloadTooLarge(format!(
                        "SSE event data exceeded max_sse_event_bytes ({})",
                        self.max_event_bytes
                    )));
                }
                self.cur_data_bytes = next_bytes;
                self.cur_data.push(val.to_string());
            }
            "id" => {
                if !val.contains('\0') {
                    self.cur_id = Some(val.to_string());
                }
            }
            "retry" => self.cur_retry = Some(val.to_string()),
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, items: &mut Vec<SseItem>) {
        let data = self.cur_data.join("\n");
        let ev = self.cur_event.take();
        let id = self.cur_id.take();
        let retry = self.cur_retry.take();
        self.cur_data.clear();
        self.cur_data_bytes = 0;
        self.has_fields = false;
        items.push(SseItem::Event {
            event: ev,
            data,
            id,
            retry,
        });
    }
}

impl Default for IncrementalSseParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Find `\r\n`, `\n`, or `\r` (note: lone `\r` at buffer end waits for next chunk to check `\r\n`).
fn find_line_end(buf: &[u8]) -> Option<(usize, usize)> {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            return Some((i, 1));
        }
        if b == b'\r' {
            if i + 1 < buf.len() {
                if buf[i + 1] == b'\n' {
                    return Some((i, 2));
                } else {
                    return Some((i, 1));
                }
            } else {
                // Wait for next byte to distinguish \r vs \r\n
                return None;
            }
        }
    }
    None
}

pub fn format_sse_item(item: &SseItem) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    match item {
        SseItem::Comment(c) => {
            out.extend_from_slice(b":");
            out.extend_from_slice(c.as_bytes());
            out.extend_from_slice(b"\n\n");
        }
        SseItem::Event {
            event,
            data,
            id,
            retry,
        } => {
            if let Some(ev) = event {
                out.extend_from_slice(b"event: ");
                out.extend_from_slice(ev.as_bytes());
                out.push(b'\n');
            }
            if let Some(id_v) = id {
                out.extend_from_slice(b"id: ");
                out.extend_from_slice(id_v.as_bytes());
                out.push(b'\n');
            }
            if let Some(r) = retry {
                out.extend_from_slice(b"retry: ");
                out.extend_from_slice(r.as_bytes());
                out.push(b'\n');
            }
            for line in data.split('\n') {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
            out.push(b'\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_bom_crlf_comments_and_one_byte_splits() {
        let raw = b"\xEF\xBB\xBF: keepalive\r\nevent: content_block_delta\r\ndata: {\"a\":1}\r\ndata: {\"b\":2}\r\n\r\ndata: [DONE]\n\n";
        let mut p = IncrementalSseParser::new();
        let mut items = Vec::new();
        for b in raw.chunks(1) {
            items.extend(p.push(b).unwrap());
        }
        items.extend(p.finish().unwrap());
        assert_eq!(items.len(), 3);
        assert!(matches!(&items[0], SseItem::Comment(_)));
        assert_eq!(
            items[1],
            SseItem::Event {
                event: Some("content_block_delta".into()),
                data: "{\"a\":1}\n{\"b\":2}".into(),
                id: None,
                retry: None,
            }
        );
        assert_eq!(
            items[2],
            SseItem::Event {
                event: None,
                data: "[DONE]".into(),
                id: None,
                retry: None,
            }
        );
    }
}
