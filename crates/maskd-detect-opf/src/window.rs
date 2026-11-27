//! Sliding-window forward pass planner for arbitrary sequence lengths (128..2M+ tokens).
//! Matches `privacy-filter.cpp` stitch semantics: W = 4096, H = 1024, S = 2048.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSpec {
    pub win_idx: usize,
    /// Range in full sequence `[global_start..global_end]` fed to model forward pass (`len <= W`).
    pub global_start: usize,
    pub global_end: usize,
    /// Trusted interior range *within* this window `[local_keep_start..local_keep_end]`.
    pub local_keep_start: usize,
    pub local_keep_end: usize,
    /// Boundary flags for WindowCache key isolation (bit 0 = is_doc_start, bit 1 = is_doc_end).
    pub boundary_flags: u8,
}

/// Plan seamless non-overlapping interior output slices covering `[0..n_tokens]`.
pub fn plan_windows(n_tokens: usize, w: usize, h: usize) -> Vec<WindowSpec> {
    assert!(w > 2 * h, "window_tokens must exceed 2 * context_tokens_per_side");
    if n_tokens == 0 {
        return Vec::new();
    }
    if n_tokens <= w {
        return vec![WindowSpec {
            win_idx: 0,
            global_start: 0,
            global_end: n_tokens,
            local_keep_start: 0,
            local_keep_end: n_tokens,
            boundary_flags: 0b11,
        }];
    }

    let stride = w - 2 * h; // 2048
    let mut windows = Vec::new();
    let mut win_idx = 0usize;
    let mut pos = 0usize;

    loop {
        if pos + w >= n_tokens {
            let start = n_tokens - w;
            let covered_until = if windows.is_empty() {
                0
            } else {
                let prev: &WindowSpec = windows.last().unwrap();
                prev.global_start + prev.local_keep_end
            };
            let local_keep_start = covered_until - start;
            windows.push(WindowSpec {
                win_idx,
                global_start: start,
                global_end: n_tokens,
                local_keep_start,
                local_keep_end: w,
                boundary_flags: 0b10, // doc end
            });
            break;
        }

        let local_keep_start = if win_idx == 0 { 0 } else { h };
        let local_keep_end = w - h;
        let bflags = if win_idx == 0 { 0b01 } else { 0b00 };
        windows.push(WindowSpec {
            win_idx,
            global_start: pos,
            global_end: pos + w,
            local_keep_start,
            local_keep_end,
            boundary_flags: bflags,
        });
        win_idx += 1;
        pos += stride;
    }

    windows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_stitch_covers_exact_sequence_up_to_two_million() {
        for &n in &[1usize, 128, 4096, 4097, 8192, 32768, 128_000, 1_048_576, 2_097_152] {
            let wins = plan_windows(n, 4096, 1024);
            let mut cursor = 0usize;
            for w in &wins {
                assert!(w.global_end - w.global_start <= 4096);
                let g_keep_start = w.global_start + w.local_keep_start;
                let g_keep_end = w.global_start + w.local_keep_end;
                assert_eq!(g_keep_start, cursor, "gap or overlap at n={n}");
                cursor = g_keep_end;
            }
            assert_eq!(cursor, n, "total covered mismatch at n={n}");
        }
    }
}
