#![allow(unsafe_code)]

//! Runtime-dispatched AVX2 `simdjson`-style JSON structural scanner and
//! zero-allocation JSON-RPC 2.0 `"method"` fast-path extractor.

/// Scans `input` and returns the byte offsets of all JSON structural characters
/// (`{`, `}`, `[`, `]`, `:`, `,`) occurring outside of quoted strings.
///
/// Properly tracks `\"` and `\\` escape sequences across 32-byte SIMD chunk
/// boundaries. Dispatches to an AVX2 `_mm256_cmpeq_epi8` + `_mm256_movemask_epi8`
/// kernel on `x86_64` CPUs advertising AVX2, with an exact scalar fallback.
#[inline]
#[must_use]
pub fn scan_structural_positions(input: &[u8]) -> Vec<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { scan_structural_positions_avx2(input) };
        }
    }
    scan_structural_positions_scalar(input)
}

#[inline]
fn scan_structural_positions_scalar(input: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    scan_structural_positions_scalar_tail(input, 0, false, false, &mut out);
    out
}

#[inline]
fn scan_structural_positions_scalar_tail(
    input: &[u8],
    start: usize,
    mut in_string: bool,
    mut escaped: bool,
    out: &mut Vec<u32>,
) {
    for (rel, &b) in input[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'}' | b'[' | b']' | b':' | b',' => {
                    out.push((start + rel) as u32);
                }
                _ => {}
            }
        }
    }
}

/// Computes the inclusive prefix XOR of a 32-bit mask (carryless multiply by
/// `0xFFFF_FFFF`), turning toggle bits into contiguous string-interior spans.
#[cfg(target_arch = "x86_64")]
#[inline]
fn prefix_xor_u32(mut x: u32) -> u32 {
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_structural_positions_avx2(input: &[u8]) -> Vec<u32> {
    use core::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256,
        _mm256_set1_epi8,
    };

    let len = input.len();
    let ptr = input.as_ptr();
    let mut out = Vec::with_capacity(len / 8);
    let mut offset = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    // SAFETY: Loop condition `offset + 32 <= len` guarantees every 32-byte
    // unaligned load stays strictly within `input`.
    unsafe {
        let v_quote = _mm256_set1_epi8(b'"' as i8);
        let v_bs = _mm256_set1_epi8(b'\\' as i8);
        let v_lbrace = _mm256_set1_epi8(b'{' as i8);
        let v_rbrace = _mm256_set1_epi8(b'}' as i8);
        let v_lbrack = _mm256_set1_epi8(b'[' as i8);
        let v_rbrack = _mm256_set1_epi8(b']' as i8);
        let v_colon = _mm256_set1_epi8(b':' as i8);
        let v_comma = _mm256_set1_epi8(b',' as i8);

        while offset + 32 <= len {
            let chunk = _mm256_loadu_si256(ptr.add(offset).cast::<__m256i>());

            let quote_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_quote)) as u32;
            let bs_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_bs)) as u32;

            let s1 = _mm256_or_si256(
                _mm256_cmpeq_epi8(chunk, v_lbrace),
                _mm256_cmpeq_epi8(chunk, v_rbrace),
            );
            let s2 = _mm256_or_si256(
                _mm256_cmpeq_epi8(chunk, v_lbrack),
                _mm256_cmpeq_epi8(chunk, v_rbrack),
            );
            let s3 = _mm256_or_si256(
                _mm256_cmpeq_epi8(chunk, v_colon),
                _mm256_cmpeq_epi8(chunk, v_comma),
            );
            let struct_mask =
                _mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(s1, s2), s3)) as u32;

            let inside_mask = if bs_mask == 0 && !escaped {
                // Fast branchless prefix-XOR path when no backslashes are active.
                let px = prefix_xor_u32(quote_mask);
                let inside = if in_string { !px } else { px };
                in_string = (inside >> 31) != 0;
                inside
            } else {
                // Exact bitmask state machine when backslashes or carry-in escapes exist.
                let mut inside = 0u32;
                let mut bit = 0u32;
                while bit < 32 {
                    let m = 1u32 << bit;
                    if in_string {
                        inside |= m;
                        if escaped {
                            escaped = false;
                        } else if (bs_mask & m) != 0 {
                            escaped = true;
                        } else if (quote_mask & m) != 0 {
                            in_string = false;
                        }
                    } else if (quote_mask & m) != 0 {
                        in_string = true;
                        inside |= m;
                    }
                    bit += 1;
                }
                inside
            };

            let mut visible = struct_mask & !inside_mask;
            while visible != 0 {
                let bit = visible.trailing_zeros() as usize;
                out.push((offset + bit) as u32);
                visible &= visible - 1;
            }

            offset += 32;
        }
    }

    if offset < len {
        scan_structural_positions_scalar_tail(input, offset, in_string, escaped, &mut out);
    }

    out
}

/// Zero-allocation fast-path that scans a top-level JSON-RPC 2.0 object frame
/// and extracts the `"method"` string value when it consists solely of
/// unescaped printable ASCII (`0x20..=0x7E`, no `\` escapes).
///
/// Returns `None` if `input` is not a top-level JSON object, has no top-level
/// `"method"` string field, or if the `"method"` value contains escape
/// sequences or non-ASCII bytes (signaling the caller to fall back to a full
/// JSON parser).
#[must_use]
pub fn fast_extract_jsonrpc_method(input: &[u8]) -> Option<&str> {
    #[inline]
    fn skip_ws(data: &[u8], mut pos: usize) -> usize {
        while pos < data.len() {
            match data[pos] {
                b' ' | b'\t' | b'\r' | b'\n' => pos += 1,
                _ => break,
            }
        }
        pos
    }

    /// Skips a JSON string starting at `pos` (where `data[pos] == b'"'`).
    /// Returns the index immediately after the closing `"`, or `None` if unterminated.
    #[inline]
    fn skip_string(data: &[u8], mut pos: usize) -> Option<usize> {
        pos += 1; // skip opening '"'
        let mut escaped = false;
        while pos < data.len() {
            let b = data[pos];
            pos += 1;
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                return Some(pos);
            }
        }
        None
    }

    /// Skips any JSON value starting at `pos`.
    fn skip_value(data: &[u8], pos: usize) -> Option<usize> {
        let &first = data.get(pos)?;
        match first {
            b'"' => skip_string(data, pos),
            b'{' | b'[' => {
                let mut i = pos + 1;
                let mut depth = 1usize;
                while i < data.len() && depth > 0 {
                    match data[i] {
                        b'"' => {
                            i = skip_string(data, i)?;
                        }
                        b'{' | b'[' => {
                            depth += 1;
                            i += 1;
                        }
                        b'}' | b']' => {
                            depth -= 1;
                            i += 1;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                if depth == 0 { Some(i) } else { None }
            }
            _ => {
                let mut i = pos;
                while i < data.len() {
                    match data[i] {
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n' => break,
                        _ => i += 1,
                    }
                }
                if i > pos { Some(i) } else { None }
            }
        }
    }

    let mut pos = skip_ws(input, 0);
    if *input.get(pos)? != b'{' {
        return None;
    }
    pos += 1;

    loop {
        pos = skip_ws(input, pos);
        let &b = input.get(pos)?;
        if b == b'}' {
            return None;
        }
        if b != b'"' {
            return None;
        }

        // Parse top-level object key.
        let key_start = pos + 1;
        let mut key_pos = key_start;
        let mut key_escaped = false;
        let mut key_has_escape = false;
        let key_end = loop {
            let &kb = input.get(key_pos)?;
            if key_escaped {
                key_escaped = false;
                key_pos += 1;
            } else if kb == b'\\' {
                key_escaped = true;
                key_has_escape = true;
                key_pos += 1;
            } else if kb == b'"' {
                break key_pos;
            } else {
                key_pos += 1;
            }
        };
        pos = skip_ws(input, key_end + 1);

        if *input.get(pos)? != b':' {
            return None;
        }
        pos = skip_ws(input, pos + 1);

        let is_method_key = !key_has_escape && &input[key_start..key_end] == b"method";
        if is_method_key {
            if *input.get(pos)? != b'"' {
                return None;
            }
            let val_start = pos + 1;
            let mut val_pos = val_start;
            while val_pos < input.len() {
                let vb = input[val_pos];
                if vb == b'"' {
                    return core::str::from_utf8(&input[val_start..val_pos]).ok();
                }
                // Bail out to full parser on escapes, non-ASCII, or control bytes.
                if vb == b'\\' || !vb.is_ascii() || vb < 0x20 {
                    return None;
                }
                val_pos += 1;
            }
            return None;
        }

        pos = skip_value(input, pos)?;
        pos = skip_ws(input, pos);
        match *input.get(pos)? {
            b',' => pos += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn assert_avx2_matches_scalar(input: &[u8]) {
        let expected = scan_structural_positions_scalar(input);
        assert_eq!(scan_structural_positions(input), expected);
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            let actual = unsafe { scan_structural_positions_avx2(input) };
            assert_eq!(actual, expected, "AVX2 mismatch on len={}", input.len());
        }
    }

    #[test]
    fn differential_scan_structural_lengths_0_to_513() {
        let corpus = br#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"text":"a\"b\\c\\\"d\\\\e{[:,]}","arr":[1,2,{"k":"v\"\\"}]}}"#;

        for len in 0usize..=513 {
            let mut buf = Vec::with_capacity(len);
            while buf.len() < len {
                let remaining = len - buf.len();
                let take = remaining.min(corpus.len());
                buf.extend_from_slice(&corpus[..take]);
            }
            assert_avx2_matches_scalar(&buf);
        }
    }

    #[test]
    fn differential_scan_structural_chunk_boundary_escapes() {
        // Place `\"`, `\\`, `\\\"`, and `\\\\"` right across 32-byte boundaries (31/32, 63/64).
        for prefix_len in [28usize, 29, 30, 31, 32, 33, 61, 62, 63, 64] {
            for suffix in [
                br#""a\"{:}"}"#.as_slice(),
                br#""a\\":{},"b":1}"#.as_slice(),
                br#""a\\\"{:}"}"#.as_slice(),
                br#""a\\\\":{},"b":[1,2]}"#.as_slice(),
                br#""unterminated\"\\{[:,]"#.as_slice(),
            ] {
                let mut buf = Vec::with_capacity(prefix_len + suffix.len() + 4);
                buf.push(b'{');
                buf.resize(prefix_len, b' ');
                buf.extend_from_slice(suffix);
                assert_avx2_matches_scalar(&buf);
            }
        }
    }

    #[test]
    fn fast_extract_jsonrpc_method_cases() {
        assert_eq!(
            fast_extract_jsonrpc_method(
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"method":"inner"}}"#
            ),
            Some("tools/call")
        );

        // Nested "method" before top-level "method" must be skipped.
        assert_eq!(
            fast_extract_jsonrpc_method(
                br#"  {"jsonrpc": "2.0", "params": {"method": "wrong", "arr": [1, {"method": "nope"}]}, "method" : "initialize" , "id": 7} "#
            ),
            Some("initialize")
        );

        // String containing escaped `"method"` must not fool the scanner.
        assert_eq!(
            fast_extract_jsonrpc_method(
                br#"{"note":"\"method\":\"fake\"","method":"notifications/initialized"}"#
            ),
            Some("notifications/initialized")
        );

        // Only nested "method" -> None.
        assert_eq!(
            fast_extract_jsonrpc_method(
                br#"{"jsonrpc":"2.0","id":1,"result":{"method":"nested_only"}}"#
            ),
            None
        );

        // Escaped or non-ASCII "method" -> None (caller falls back to full parser).
        assert_eq!(
            fast_extract_jsonrpc_method(br#"{"jsonrpc":"2.0","method":"foo\"bar"}"#),
            None
        );
        assert_eq!(
            fast_extract_jsonrpc_method(br#"{"jsonrpc":"2.0","method":"foo\\bar"}"#),
            None
        );
        assert_eq!(
            fast_extract_jsonrpc_method("{\"jsonrpc\":\"2.0\",\"method\":\"café\"}".as_bytes()),
            None
        );

        // Non-string method, non-object root, empty input -> None.
        assert_eq!(
            fast_extract_jsonrpc_method(br#"{"jsonrpc":"2.0","method":123}"#),
            None
        );
        assert_eq!(fast_extract_jsonrpc_method(br#"["method"]"#), None);
        assert_eq!(fast_extract_jsonrpc_method(b""), None);
        assert_eq!(fast_extract_jsonrpc_method(b"{}"), None);
    }
}
