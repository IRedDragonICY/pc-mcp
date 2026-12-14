#![allow(unsafe_code)]

//! Audited, isolated x86_64 AVX2 SIMD and Linux raw-syscall hot kernels.
//!
//! All `unsafe` operations in this module are strictly confined to:
//! - Runtime-dispatched AVX2 (`is_x86_feature_detected!("avx2")`) byte scanning kernels
//!   with safe scalar fallbacks for non-AVX2 CPUs and sub-32-byte tails.
//! - Direct Linux x86_64 `openat`/`getdents64`/`close` directory enumeration with
//!   `DT_UNKNOWN` metadata fallback.
//! - Direct Linux x86_64 read-only `mmap`/`munmap` file views for large regular files.
//! - Direct Linux `inotify_init1`/`inotify_add_watch`/`read`/`close` directory change
//!   watcher via libc symbols (zero external crate).
//! - Direct Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` directory confinement
//!   (`SafeDir` / `SafeMetadata`, zero `cap-std` dependency).
//! - Runtime-dispatched AVX2 256-bit bitset intersection (`intersect_bitsets_inplace`).

use std::fmt;
use std::io;
use std::ops::Deref;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicI32, Ordering};

/// Minimum regular file size (64 KiB) eligible for `map_file_readonly`.
const MMAP_MIN_BYTES: usize = 64 * 1024;

/// Directory entry returned by [`read_dir_fast`].
#[derive(Debug, Clone)]
pub struct FastDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

/// Read-only private memory-mapped view of a regular file.
///
/// Automatically unmaps the region via `SYS_MUNMAP` on [`Drop`].
pub struct MmapSlice {
    ptr: *const u8,
    len: usize,
}

/// Alias for [`MmapSlice`] providing a read-only memory-mapped file view.
pub type MmapFile = MmapSlice;

// SAFETY: `MmapSlice` owns an immutable `PROT_READ | MAP_PRIVATE` kernel mapping.
// Its backing bytes are never mutated through `MmapSlice`, so sharing or transferring
// the handle across threads is sound.
unsafe impl Send for MmapSlice {}
// SAFETY: Shared references only expose `&[u8]` over a read-only private mapping.
unsafe impl Sync for MmapSlice {}

impl Deref for MmapSlice {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        if self.len == 0 || self.ptr.is_null() {
            return &[];
        }
        // SAFETY: `self.ptr` was returned by a successful `SYS_MMAP` of `self.len`
        // readable bytes and remains valid and immutable until `Drop`.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl fmt::Debug for MmapSlice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MmapSlice")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for MmapSlice {
    fn drop(&mut self) {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.len > 0 && !self.ptr.is_null() {
            // SAFETY: `self.ptr` and `self.len` come directly from a successful
            // `SYS_MMAP` call and are unmapped exactly once in `Drop`.
            unsafe {
                let _ = linux_x86_64::syscall_munmap(self.ptr.cast_mut(), self.len);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Subslice search (AVX2 first+last byte SIMD + scalar fallback)
// ---------------------------------------------------------------------------

/// Returns `true` if `needle` occurs anywhere inside `haystack`.
///
/// Dispatches to an AVX2 32-byte/cycle dual-byte (first & last byte) kernel on
/// x86_64 CPUs that advertise AVX2, falling back to a safe scalar scan otherwise.
#[inline]
#[must_use]
pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { contains_subslice_avx2(haystack, needle) };
        }
    }
    contains_subslice_scalar(haystack, needle)
}

#[inline]
fn contains_subslice_scalar(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    if nlen > haystack.len() {
        return false;
    }
    let first = needle[0];
    let last_offset = nlen - 1;
    let last = needle[last_offset];
    haystack
        .windows(nlen)
        .any(|w| w[0] == first && w[last_offset] == last && w == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn contains_subslice_avx2(haystack: &[u8], needle: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_set1_epi8,
    };

    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    let hlen = haystack.len();
    if nlen > hlen {
        return false;
    }

    let last_offset = nlen - 1;
    // Number of valid starting positions: `0..limit`.
    let limit = hlen - last_offset;
    let base = haystack.as_ptr();
    let mut i = 0usize;

    // SAFETY: Every load reads 32 bytes from `base + i` and `base + i + last_offset`.
    // The loop condition `i + 32 <= limit` guarantees `i + last_offset + 32 <= hlen`,
    // so both unaligned 32-byte loads stay strictly within `haystack`.
    unsafe {
        let first_vec = _mm256_set1_epi8(needle[0] as i8);
        let last_vec = _mm256_set1_epi8(needle[last_offset] as i8);

        while i + 32 <= limit {
            let block_first = _mm256_loadu_si256(base.add(i).cast::<__m256i>());
            let block_last = _mm256_loadu_si256(base.add(i + last_offset).cast::<__m256i>());
            let eq_first = _mm256_cmpeq_epi8(block_first, first_vec);
            let eq_last = _mm256_cmpeq_epi8(block_last, last_vec);
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_first, eq_last)) as u32;

            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_offset] == needle[1..last_offset] {
                    return true;
                }
                mask &= mask - 1;
            }

            i += 32;
        }
    }

    if i < limit {
        contains_subslice_scalar(&haystack[i..], needle)
    } else {
        false
    }
}

/// Returns `true` if `needle` occurs anywhere inside `haystack` using ASCII
/// case-insensitive matching.
///
/// Dispatches to an AVX2 32-byte/cycle dual-byte (first & last byte, lower+upper
/// mask) kernel on x86_64 CPUs that advertise AVX2, falling back to a safe scalar
/// scan otherwise.
#[inline]
#[must_use]
pub fn contains_subslice_ascii_nocase(haystack: &[u8], needle: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { contains_subslice_ascii_nocase_avx2(haystack, needle) };
        }
    }
    contains_subslice_ascii_nocase_scalar(haystack, needle)
}

#[inline]
fn contains_subslice_ascii_nocase_scalar(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    if nlen > haystack.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let last_offset = nlen - 1;
    let last_lo = needle[last_offset].to_ascii_lowercase();
    haystack.windows(nlen).any(|w| {
        w[0].to_ascii_lowercase() == first_lo
            && w[last_offset].to_ascii_lowercase() == last_lo
            && w.eq_ignore_ascii_case(needle)
    })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn contains_subslice_ascii_nocase_avx2(haystack: &[u8], needle: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8,
    };

    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    let hlen = haystack.len();
    if nlen > hlen {
        return false;
    }

    let last_offset = nlen - 1;
    let limit = hlen - last_offset;
    let base = haystack.as_ptr();
    let mut i = 0usize;

    // SAFETY: `i + 32 <= limit` guarantees `i + last_offset + 32 <= hlen`,
    // so both unaligned 32-byte loads stay strictly within `haystack`.
    unsafe {
        let v_first_lo = _mm256_set1_epi8(needle[0].to_ascii_lowercase() as i8);
        let v_first_hi = _mm256_set1_epi8(needle[0].to_ascii_uppercase() as i8);
        let v_last_lo = _mm256_set1_epi8(needle[last_offset].to_ascii_lowercase() as i8);
        let v_last_hi = _mm256_set1_epi8(needle[last_offset].to_ascii_uppercase() as i8);

        while i + 32 <= limit {
            let block_first = _mm256_loadu_si256(base.add(i).cast::<__m256i>());
            let eq_first = _mm256_or_si256(
                _mm256_cmpeq_epi8(block_first, v_first_lo),
                _mm256_cmpeq_epi8(block_first, v_first_hi),
            );
            let block_last = _mm256_loadu_si256(base.add(i + last_offset).cast::<__m256i>());
            let eq_last = _mm256_or_si256(
                _mm256_cmpeq_epi8(block_last, v_last_lo),
                _mm256_cmpeq_epi8(block_last, v_last_hi),
            );
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_first, eq_last)) as u32;

            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2
                    || haystack[pos + 1..pos + last_offset]
                        .eq_ignore_ascii_case(&needle[1..last_offset])
                {
                    return true;
                }
                mask &= mask - 1;
            }

            i += 32;
        }
    }

    if i < limit {
        contains_subslice_ascii_nocase_scalar(&haystack[i..], needle)
    } else {
        false
    }
}

/// Alias for [`find_all_subslice_positions`].
pub use self::find_all_subslice_positions as find_all_subslice;

/// Collects up to `max_hits` non-overlapping byte offsets where `needle` occurs
/// inside `haystack`.
///
/// Returns an empty `Vec` if `max_hits == 0`, `needle` is empty, or `needle` is
/// longer than `haystack`.
#[inline]
#[must_use]
pub fn find_all_subslice_positions(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { find_all_subslice_positions_avx2(haystack, needle, max_hits) };
        }
    }
    find_all_subslice_positions_scalar(haystack, needle, max_hits)
}

#[inline]
fn find_all_subslice_positions_scalar(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    let mut hits = Vec::new();
    find_all_subslice_positions_scalar_into(haystack, needle, 0, max_hits, &mut hits);
    hits
}

#[inline]
fn find_all_subslice_positions_scalar_into(
    haystack: &[u8],
    needle: &[u8],
    start: usize,
    max_hits: usize,
    hits: &mut Vec<usize>,
) {
    if max_hits == 0 || needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    let nlen = needle.len();
    let last_offset = nlen - 1;
    let limit = haystack.len() - last_offset;
    let first = needle[0];
    let last = needle[last_offset];
    let mut pos = start;
    while pos < limit && hits.len() < max_hits {
        if haystack[pos] == first
            && haystack[pos + last_offset] == last
            && (nlen <= 2 || haystack[pos + 1..pos + last_offset] == needle[1..last_offset])
        {
            hits.push(pos);
            pos += nlen;
        } else {
            pos += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_all_subslice_positions_avx2(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_set1_epi8,
    };

    let mut hits = Vec::new();
    if max_hits == 0 || needle.is_empty() || needle.len() > haystack.len() {
        return hits;
    }

    let nlen = needle.len();
    let hlen = haystack.len();
    let last_offset = nlen - 1;
    let limit = hlen - last_offset;
    let base = haystack.as_ptr();
    let mut i = 0usize;

    // SAFETY: `i + 32 <= limit` guarantees `i + last_offset + 32 <= hlen`,
    // so both unaligned 32-byte loads stay strictly within `haystack`.
    unsafe {
        let first_vec = _mm256_set1_epi8(needle[0] as i8);
        let last_vec = _mm256_set1_epi8(needle[last_offset] as i8);

        while i + 32 <= limit && hits.len() < max_hits {
            let block_first = _mm256_loadu_si256(base.add(i).cast::<__m256i>());
            let block_last = _mm256_loadu_si256(base.add(i + last_offset).cast::<__m256i>());
            let eq_first = _mm256_cmpeq_epi8(block_first, first_vec);
            let eq_last = _mm256_cmpeq_epi8(block_last, last_vec);
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_first, eq_last)) as u32;

            let mut next_allowed = i;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let pos = i + bit;
                if pos < next_allowed {
                    continue;
                }
                if nlen <= 2 || haystack[pos + 1..pos + last_offset] == needle[1..last_offset] {
                    hits.push(pos);
                    if hits.len() >= max_hits {
                        return hits;
                    }
                    next_allowed = pos + nlen;
                }
            }

            i = (i + 32).max(next_allowed);
        }
    }

    if i < limit && hits.len() < max_hits {
        find_all_subslice_positions_scalar_into(haystack, needle, i, max_hits, &mut hits);
    }

    hits
}

/// Collects up to `max_hits` non-overlapping byte offsets where `needle` occurs
/// inside `haystack` using ASCII case-insensitive matching.
///
/// Returns an empty `Vec` if `max_hits == 0`, `needle` is empty, or `needle` is
/// longer than `haystack`.
#[inline]
#[must_use]
pub fn find_all_subslice_ascii_nocase(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { find_all_subslice_ascii_nocase_avx2(haystack, needle, max_hits) };
        }
    }
    find_all_subslice_ascii_nocase_scalar(haystack, needle, max_hits)
}

#[inline]
fn find_all_subslice_ascii_nocase_scalar(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    let mut hits = Vec::new();
    find_all_subslice_ascii_nocase_scalar_into(haystack, needle, 0, max_hits, &mut hits);
    hits
}

#[inline]
fn find_all_subslice_ascii_nocase_scalar_into(
    haystack: &[u8],
    needle: &[u8],
    start: usize,
    max_hits: usize,
    hits: &mut Vec<usize>,
) {
    if max_hits == 0 || needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    let nlen = needle.len();
    let last_offset = nlen - 1;
    let limit = haystack.len() - last_offset;
    let first_lo = needle[0].to_ascii_lowercase();
    let last_lo = needle[last_offset].to_ascii_lowercase();
    let mut pos = start;
    while pos < limit && hits.len() < max_hits {
        if haystack[pos].to_ascii_lowercase() == first_lo
            && haystack[pos + last_offset].to_ascii_lowercase() == last_lo
            && (nlen <= 2
                || haystack[pos + 1..pos + last_offset]
                    .eq_ignore_ascii_case(&needle[1..last_offset]))
        {
            hits.push(pos);
            pos += nlen;
        } else {
            pos += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_all_subslice_ascii_nocase_avx2(
    haystack: &[u8],
    needle: &[u8],
    max_hits: usize,
) -> Vec<usize> {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8,
    };

    let mut hits = Vec::new();
    if max_hits == 0 || needle.is_empty() || needle.len() > haystack.len() {
        return hits;
    }

    let nlen = needle.len();
    let hlen = haystack.len();
    let last_offset = nlen - 1;
    let limit = hlen - last_offset;
    let base = haystack.as_ptr();
    let mut i = 0usize;

    // SAFETY: `i + 32 <= limit` guarantees `i + last_offset + 32 <= hlen`,
    // so both unaligned 32-byte loads stay strictly within `haystack`.
    unsafe {
        let v_first_lo = _mm256_set1_epi8(needle[0].to_ascii_lowercase() as i8);
        let v_first_hi = _mm256_set1_epi8(needle[0].to_ascii_uppercase() as i8);
        let v_last_lo = _mm256_set1_epi8(needle[last_offset].to_ascii_lowercase() as i8);
        let v_last_hi = _mm256_set1_epi8(needle[last_offset].to_ascii_uppercase() as i8);

        while i + 32 <= limit && hits.len() < max_hits {
            let block_first = _mm256_loadu_si256(base.add(i).cast::<__m256i>());
            let eq_first = _mm256_or_si256(
                _mm256_cmpeq_epi8(block_first, v_first_lo),
                _mm256_cmpeq_epi8(block_first, v_first_hi),
            );
            let block_last = _mm256_loadu_si256(base.add(i + last_offset).cast::<__m256i>());
            let eq_last = _mm256_or_si256(
                _mm256_cmpeq_epi8(block_last, v_last_lo),
                _mm256_cmpeq_epi8(block_last, v_last_hi),
            );
            let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_first, eq_last)) as u32;

            let mut next_allowed = i;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let pos = i + bit;
                if pos < next_allowed {
                    continue;
                }
                if nlen <= 2
                    || haystack[pos + 1..pos + last_offset]
                        .eq_ignore_ascii_case(&needle[1..last_offset])
                {
                    hits.push(pos);
                    if hits.len() >= max_hits {
                        return hits;
                    }
                    next_allowed = pos + nlen;
                }
            }

            i = (i + 32).max(next_allowed);
        }
    }

    if i < limit && hits.len() < max_hits {
        find_all_subslice_ascii_nocase_scalar_into(haystack, needle, i, max_hits, &mut hits);
    }

    hits
}

/// Returns `(line_start, line_end)` for the line containing byte `offset` in `data`.
///
/// `line_start` is the byte immediately after the preceding `b'\n'` (or `0`),
/// and `line_end` is at the next `b'\n'` (or `data.len()`), trimmed of a single
/// trailing `b'\r'` if present. Out-of-bounds offsets are clamped to `data.len()`.
#[inline]
#[must_use]
pub fn line_bounds_at(data: &[u8], offset: usize) -> (usize, usize) {
    let pos = offset.min(data.len());
    let line_start = data[..pos]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |idx| idx + 1);
    let mut line_end = data[pos..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(data.len(), |rel| pos + rel);
    if line_end > line_start && data[line_end - 1] == b'\r' {
        line_end -= 1;
    }
    (line_start, line_end)
}

// ---------------------------------------------------------------------------
// 2. NUL-byte detector (AVX2 32-byte/cycle + scalar fallback)
// ---------------------------------------------------------------------------

/// Returns `true` if `haystack` contains at least one `0x00` byte.
#[inline]
#[must_use]
pub fn contains_nul(haystack: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { contains_nul_avx2(haystack) };
        }
    }
    contains_nul_scalar(haystack)
}

#[inline]
fn contains_nul_scalar(haystack: &[u8]) -> bool {
    haystack.contains(&0u8)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn contains_nul_avx2(haystack: &[u8]) -> bool {
    use core::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_setzero_si256,
    };

    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let mut i = 0usize;

    // SAFETY: `i + 32 <= len` guarantees every 32-byte unaligned load is in bounds.
    unsafe {
        let zero = _mm256_setzero_si256();
        while i + 32 <= len {
            let chunk = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
            let cmp = _mm256_cmpeq_epi8(chunk, zero);
            if _mm256_movemask_epi8(cmp) != 0 {
                return true;
            }
            i += 32;
        }
    }

    contains_nul_scalar(&haystack[i..])
}

// ---------------------------------------------------------------------------
// 3. Newline counter (AVX2 32-byte/cycle + scalar fallback)
// ---------------------------------------------------------------------------

/// Counts the number of `b'\n'` bytes in `haystack`.
#[inline]
#[must_use]
pub fn count_newlines(haystack: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            return unsafe { count_newlines_avx2(haystack) };
        }
    }
    count_newlines_scalar(haystack)
}

#[inline]
fn count_newlines_scalar(haystack: &[u8]) -> usize {
    haystack.iter().filter(|&&b| b == b'\n').count()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_newlines_avx2(haystack: &[u8]) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };

    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let mut i = 0usize;
    let mut count = 0usize;

    // SAFETY: `i + 32 <= len` guarantees every 32-byte unaligned load is in bounds.
    unsafe {
        let nl = _mm256_set1_epi8(b'\n' as i8);
        while i + 32 <= len {
            let chunk = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
            let cmp = _mm256_cmpeq_epi8(chunk, nl);
            count += (_mm256_movemask_epi8(cmp) as u32).count_ones() as usize;
            i += 32;
        }
    }

    count + count_newlines_scalar(&haystack[i..])
}

// ---------------------------------------------------------------------------
// 4 & 5. Raw Linux x86_64 syscalls (openat, getdents64, close, mmap, munmap)
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use core::arch::asm;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    use super::{FastDirEntry, MMAP_MIN_BYTES, MmapSlice};

    const SYS_CLOSE: isize = 3;
    const SYS_MMAP: usize = 9;
    const SYS_MUNMAP: isize = 11;
    const SYS_GETDENTS64: isize = 217;
    const SYS_OPENAT: isize = 257;

    const AT_FDCWD: isize = -100;
    // O_RDONLY (0) | O_DIRECTORY (0x10000) | O_CLOEXEC (0x80000)
    const O_RDONLY_DIRECTORY_CLOEXEC: usize = 0x90000;

    const PROT_READ: usize = 1;
    const MAP_PRIVATE: usize = 2;

    const DT_UNKNOWN: u8 = 0;
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;

    const EINTR: i32 = 4;
    const DIRENT64_HEADER_LEN: usize = 19;
    const GETDENTS_BUF_BYTES: usize = 32 * 1024;

    #[inline]
    unsafe fn syscall_openat(dirfd: isize, path: *const u8, flags: usize, mode: usize) -> isize {
        let mut ret = SYS_OPENAT;
        // SAFETY: Caller supplies a valid NUL-terminated path pointer.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") ret,
                in("rdi") dirfd,
                in("rsi") path,
                in("rdx") flags,
                in("r10") mode,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    #[inline]
    unsafe fn syscall_getdents64(fd: i32, buf: *mut u8, count: usize) -> isize {
        let mut ret = SYS_GETDENTS64;
        // SAFETY: Caller supplies a valid writable buffer of at least `count` bytes.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") ret,
                in("rdi") fd as isize,
                in("rsi") buf,
                in("rdx") count,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    #[inline]
    unsafe fn syscall_close(fd: i32) -> isize {
        let mut ret = SYS_CLOSE;
        // SAFETY: Closing an owned file descriptor via Linux x86_64 `SYS_CLOSE`.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") ret,
                in("rdi") fd as isize,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    #[inline]
    unsafe fn syscall_mmap(
        addr: usize,
        len: usize,
        prot: usize,
        flags: usize,
        fd: i32,
        offset: usize,
    ) -> usize {
        let mut ret = SYS_MMAP;
        // SAFETY: Invokes Linux x86_64 `SYS_MMAP` with validated length and open fd.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") ret,
                in("rdi") addr,
                in("rsi") len,
                in("rdx") prot,
                in("r10") flags,
                in("r8") fd as isize,
                in("r9") offset,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    #[inline]
    pub(super) unsafe fn syscall_munmap(addr: *mut u8, len: usize) -> isize {
        let mut ret = SYS_MUNMAP;
        // SAFETY: Caller passes the exact pointer and length from a live `SYS_MMAP`.
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") ret,
                in("rdi") addr,
                in("rsi") len,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            );
        }
        ret
    }

    struct RawFdGuard(i32);

    impl Drop for RawFdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open fd owned exclusively by this guard.
                unsafe {
                    let _ = syscall_close(self.0);
                }
            }
        }
    }

    pub(super) fn read_dir_linux(path: &Path) -> io::Result<Vec<FastDirEntry>> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory path contains interior NUL byte",
            )
        })?;

        let fd = loop {
            // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated byte string.
            let ret = unsafe {
                syscall_openat(
                    AT_FDCWD,
                    c_path.as_ptr().cast::<u8>(),
                    O_RDONLY_DIRECTORY_CLOEXEC,
                    0,
                )
            };
            if ret < 0 {
                let errno = (-ret) as i32;
                if errno == EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(errno));
            }
            break ret as i32;
        };
        let _fd_guard = RawFdGuard(fd);

        let mut buf = vec![0u8; GETDENTS_BUF_BYTES];
        let mut entries = Vec::new();

        loop {
            // SAFETY: `buf` is a live writable allocation of `buf.len()` bytes.
            let nread_raw = unsafe { syscall_getdents64(fd, buf.as_mut_ptr(), buf.len()) };
            if nread_raw < 0 {
                let errno = (-nread_raw) as i32;
                if errno == EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(errno));
            }
            let nread = nread_raw as usize;
            if nread == 0 {
                break;
            }

            let mut offset = 0usize;
            while offset + DIRENT64_HEADER_LEN <= nread {
                let reclen = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
                if reclen < DIRENT64_HEADER_LEN || offset + reclen > nread {
                    break;
                }
                let d_type = buf[offset + 18];
                let name_region = &buf[offset + DIRENT64_HEADER_LEN..offset + reclen];
                let name_len = name_region
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_region.len());
                let name_bytes = &name_region[..name_len];
                offset += reclen;

                if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                    continue;
                }

                let name = String::from_utf8_lossy(name_bytes).into_owned();
                let (is_dir, is_file, is_symlink) = match d_type {
                    DT_DIR => (true, false, false),
                    DT_REG => (false, true, false),
                    DT_LNK => (false, false, true),
                    DT_UNKNOWN => match std::fs::symlink_metadata(path.join(&name)) {
                        Ok(meta) => {
                            let ft = meta.file_type();
                            (ft.is_dir(), ft.is_file(), ft.is_symlink())
                        }
                        Err(_) => (false, false, false),
                    },
                    _ => (false, false, false),
                };

                entries.push(FastDirEntry {
                    name,
                    is_dir,
                    is_file,
                    is_symlink,
                });
            }
        }

        Ok(entries)
    }

    pub(super) fn map_file_readonly_linux(
        path: &Path,
        max_bytes: usize,
    ) -> io::Result<Option<MmapSlice>> {
        if max_bytes < MMAP_MIN_BYTES {
            return Ok(None);
        }

        let file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Ok(None);
        }

        let Ok(len) = usize::try_from(meta.len()) else {
            return Ok(None);
        };
        if len < MMAP_MIN_BYTES || len > max_bytes {
            return Ok(None);
        }

        // SAFETY: `file.as_raw_fd()` is an open read-only regular file descriptor and
        // `len` is non-zero (`>= 64 KiB`).
        let ret = unsafe { syscall_mmap(0, len, PROT_READ, MAP_PRIVATE, file.as_raw_fd(), 0) };
        if ret >= (-4095isize) as usize {
            let errno = (-(ret as isize)) as i32;
            return Err(io::Error::from_raw_os_error(errno));
        }
        if ret == 0 {
            return Err(io::Error::other("mmap returned null pointer"));
        }

        Ok(Some(MmapSlice {
            ptr: ret as *const u8,
            len,
        }))
    }
}

/// Enumerates entries in `path` (excluding `.` and `..`).
///
/// On Linux x86_64, uses direct `openat`/`getdents64`/`close` syscalls into a 32 KiB
/// buffer, falling back to `symlink_metadata` only when the filesystem reports `DT_UNKNOWN`.
/// On other targets, delegates to [`std::fs::read_dir`].
pub fn read_dir_fast(path: &Path) -> io::Result<Vec<FastDirEntry>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux_x86_64::read_dir_linux(path)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let mut entries = Vec::new();
        for entry_res in std::fs::read_dir(path)? {
            let entry = entry_res?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            let ft = entry.file_type()?;
            entries.push(FastDirEntry {
                name,
                is_dir: ft.is_dir(),
                is_file: ft.is_file(),
                is_symlink: ft.is_symlink(),
            });
        }
        Ok(entries)
    }
}

/// Maps a regular file read-only if `64 KiB <= len <= max_bytes` on Linux x86_64.
///
/// Returns `Ok(None)` if the file is not a regular file, is smaller than 64 KiB,
/// is empty, exceeds `max_bytes`, or on non-Linux-x86_64 targets.
pub fn map_file_readonly(path: &Path, max_bytes: usize) -> io::Result<Option<MmapSlice>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux_x86_64::map_file_readonly_linux(path, max_bytes)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (path, max_bytes, MMAP_MIN_BYTES);
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// 6. Non-blocking Linux inotify directory watcher (zero external crate)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_inotify {
    use core::ffi::{c_char, c_int, c_void};

    pub(super) const IN_NONBLOCK: c_int = 0o000_4000;
    pub(super) const IN_CLOEXEC: c_int = 0o200_0000;

    pub(super) const IN_MODIFY: u32 = 0x0000_0002;
    pub(super) const IN_ATTRIB: u32 = 0x0000_0004;
    pub(super) const IN_CLOSE_WRITE: u32 = 0x0000_0008;
    pub(super) const IN_MOVED_FROM: u32 = 0x0000_0040;
    pub(super) const IN_MOVED_TO: u32 = 0x0000_0080;
    pub(super) const IN_CREATE: u32 = 0x0000_0100;
    pub(super) const IN_DELETE: u32 = 0x0000_0200;
    pub(super) const IN_DELETE_SELF: u32 = 0x0000_0400;
    pub(super) const IN_MOVE_SELF: u32 = 0x0000_0800;

    pub(super) const WATCH_MASK: u32 = IN_MODIFY
        | IN_ATTRIB
        | IN_CREATE
        | IN_DELETE
        | IN_MOVED_FROM
        | IN_MOVED_TO
        | IN_CLOSE_WRITE
        | IN_DELETE_SELF
        | IN_MOVE_SELF;

    unsafe extern "C" {
        pub(super) fn inotify_init1(flags: c_int) -> c_int;
        pub(super) fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
        pub(super) fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub(super) fn close(fd: c_int) -> c_int;
    }
}

/// Non-blocking Linux `inotify` directory change watcher backed by raw libc
/// syscall wrappers (zero external crate).
///
/// On non-Linux targets, acts as a safe no-op stub whose [`Self::drain_has_events`]
/// conservatively returns `true`.
pub struct InotifyWatcher {
    #[cfg(target_os = "linux")]
    fd: AtomicI32,
}

impl fmt::Debug for InotifyWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        {
            f.debug_struct("InotifyWatcher")
                .field("fd", &self.fd.load(Ordering::Relaxed))
                .finish()
        }
        #[cfg(not(target_os = "linux"))]
        {
            f.debug_struct("InotifyWatcher").finish()
        }
    }
}

impl InotifyWatcher {
    /// Creates a new non-blocking, close-on-exec `inotify` watcher.
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `inotify_init1` with `IN_NONBLOCK | IN_CLOEXEC` is a standard Linux syscall.
            let fd = unsafe {
                linux_inotify::inotify_init1(
                    linux_inotify::IN_NONBLOCK | linux_inotify::IN_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: AtomicI32::new(fd),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {})
        }
    }

    /// Registers `path` for modification, metadata, creation, deletion, and move events.
    pub fn watch_dir(&self, path: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;

            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "inotify descriptor is closed",
                ));
            }
            let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "watch path contains interior NUL byte",
                )
            })?;
            // SAFETY: `fd` is an open inotify descriptor and `c_path` is a valid NUL-terminated path.
            let wd = unsafe {
                linux_inotify::inotify_add_watch(fd, c_path.as_ptr(), linux_inotify::WATCH_MASK)
            };
            if wd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Ok(())
        }
    }

    /// Drains all pending inotify events without blocking and returns `true` if
    /// at least one event byte was read.
    ///
    /// On non-Linux targets, always returns `true` to conservatively invalidate caches.
    #[must_use]
    pub fn drain_has_events(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let fd = self.fd.load(Ordering::Acquire);
            if fd < 0 {
                return false;
            }
            let mut buf = [0u8; 4096];
            let mut had_events = false;
            loop {
                // SAFETY: `fd` is an open non-blocking inotify fd and `buf` is a 4096-byte stack buffer.
                let n = unsafe {
                    linux_inotify::read(
                        fd,
                        buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                        buf.len(),
                    )
                };
                if n > 0 {
                    had_events = true;
                    continue;
                }
                if n == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            had_events
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }
}

impl Drop for InotifyWatcher {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let fd = self.fd.swap(-1, Ordering::AcqRel);
            if fd >= 0 {
                // SAFETY: `fd` was obtained from `inotify_init1` and is closed at most once.
                unsafe {
                    let _ = linux_inotify::close(fd);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Raw Linux openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) SafeDir
// ---------------------------------------------------------------------------

const POSIX_S_IFMT: u32 = 0o170_000;
const POSIX_S_IFREG: u32 = 0o100_000;
const POSIX_S_IFDIR: u32 = 0o040_000;
const POSIX_S_IFLNK: u32 = 0o120_000;

/// File metadata returned by [`SafeDir::symlink_metadata`].
#[derive(Debug, Clone, Copy)]
pub struct SafeMetadata {
    pub size: u64,
    pub mtime_nanos: u128,
    pub nlink: u64,
    pub mode: u32,
}

impl SafeMetadata {
    /// Returns `true` if the entry is a regular file.
    #[inline]
    #[must_use]
    pub fn is_file(&self) -> bool {
        (self.mode & POSIX_S_IFMT) == POSIX_S_IFREG
    }

    /// Returns `true` if the entry is a directory.
    #[inline]
    #[must_use]
    pub fn is_dir(&self) -> bool {
        (self.mode & POSIX_S_IFMT) == POSIX_S_IFDIR
    }

    /// Returns `true` if the entry is a symbolic link.
    #[inline]
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        (self.mode & POSIX_S_IFMT) == POSIX_S_IFLNK
    }

    /// Returns the file size in bytes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> u64 {
        self.size
    }

    /// Returns `true` if the file size is zero bytes.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Returns the hard-link count of the entry.
    #[inline]
    #[must_use]
    pub fn nlink(&self) -> u64 {
        self.nlink
    }

    /// Returns the modification timestamp in nanoseconds since the Unix epoch.
    #[inline]
    #[must_use]
    pub fn modified_nanos(&self) -> u128 {
        self.mtime_nanos
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_OPENAT2: libc::c_long = libc::SYS_openat2;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
const SYS_OPENAT2: libc::c_long = 437;

#[cfg(unix)]
struct OwnedFdGuard(std::os::unix::io::RawFd);

#[cfg(unix)]
impl Drop for OwnedFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned open file descriptor.
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn openat2_raw(
    dirfd: std::os::unix::io::RawFd,
    c_path: &std::ffi::CStr,
    flags: i32,
    mode: u32,
) -> io::Result<std::os::unix::io::RawFd> {
    let flags_with_cloexec = flags | libc::O_CLOEXEC;
    let creates_file = (flags_with_cloexec & libc::O_CREAT) != 0
        || (flags_with_cloexec & libc::O_TMPFILE) == libc::O_TMPFILE;
    let clean_mode = if creates_file {
        u64::from(mode & 0o7777)
    } else {
        0
    };
    let how = OpenHow {
        flags: u64::from(flags_with_cloexec as u32),
        mode: clean_mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };

    loop {
        // SAFETY: `dirfd` is an open directory fd, `c_path` is a valid NUL-terminated
        // path, and `how` is a valid `OpenHow` struct whose size matches `size_of::<OpenHow>()`.
        let ret = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                dirfd as libc::c_long,
                c_path.as_ptr(),
                (&how as *const OpenHow).cast::<libc::c_void>(),
                core::mem::size_of::<OpenHow>(),
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(ret as std::os::unix::io::RawFd);
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn openat_nofollow_raw(
    dirfd: std::os::unix::io::RawFd,
    c_path: &std::ffi::CStr,
    flags: i32,
    mode: u32,
) -> io::Result<std::os::unix::io::RawFd> {
    let flags_with_cloexec = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    loop {
        // SAFETY: `dirfd` is an open directory fd and `c_path` is a valid NUL-terminated path.
        let ret = unsafe {
            libc::openat(
                dirfd,
                c_path.as_ptr(),
                flags_with_cloexec,
                mode as libc::c_uint,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(ret);
    }
}

#[cfg(unix)]
fn open_confined_fd(
    dirfd: std::os::unix::io::RawFd,
    c_path: &std::ffi::CStr,
    flags: i32,
    mode: u32,
) -> io::Result<std::os::unix::io::RawFd> {
    #[cfg(target_os = "linux")]
    {
        openat2_raw(dirfd, c_path, flags, mode)
    }
    #[cfg(not(target_os = "linux"))]
    {
        openat_nofollow_raw(dirfd, c_path, flags, mode)
    }
}

#[cfg(unix)]
fn stat_to_safe_metadata(st: &libc::stat) -> SafeMetadata {
    let secs = u128::try_from(st.st_mtime).unwrap_or(0);
    let nanos = u128::try_from(st.st_mtime_nsec).unwrap_or(0);
    SafeMetadata {
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_nanos: secs.saturating_mul(1_000_000_000).saturating_add(nanos),
        nlink: st.st_nlink as u64,
        mode: st.st_mode as u32,
    }
}

#[cfg(unix)]
fn collect_normal_components(rel: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    use std::path::Component;

    if rel.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative path must not be empty",
        ));
    }
    if rel.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute path is not allowed inside SafeDir",
        ));
    }

    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path traversal or root component is not allowed inside SafeDir",
                ));
            }
        }
    }
    Ok(components)
}

#[cfg(unix)]
fn validate_rel_cpath(rel: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;

    let _ = collect_normal_components(rel)?;
    std::ffi::CString::new(rel.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })
}

#[cfg(unix)]
fn join_components_cstr(parts: &[&std::ffi::OsStr]) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;

    let total_len: usize =
        parts.iter().map(|p| p.len()).sum::<usize>() + parts.len().saturating_sub(1);
    let mut joined = Vec::with_capacity(total_len);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            joined.push(b'/');
        }
        joined.extend_from_slice(part.as_bytes());
    }
    std::ffi::CString::new(joined).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

/// Capability-confined directory handle backed by raw Linux
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
///
/// Closes its owned directory file descriptor automatically on [`Drop`].
#[derive(Debug)]
pub struct SafeDir {
    #[cfg(unix)]
    fd: std::os::unix::io::RawFd,
}

#[cfg(unix)]
impl Drop for SafeDir {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an exclusively owned directory descriptor.
            unsafe {
                let _ = libc::close(self.fd);
            }
        }
    }
}

impl SafeDir {
    /// Opens an existing ambient directory with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`.
    pub fn open_ambient_dir(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            if path.as_os_str().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory path must not be empty",
                ));
            }
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory path contains interior NUL byte",
                )
            })?;
            let fd = loop {
                // SAFETY: `c_path` is a valid NUL-terminated path string.
                let ret = unsafe {
                    libc::open(
                        c_path.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                break ret;
            };
            Ok(Self { fd })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Duplicates the underlying directory file descriptor with `F_DUPFD_CLOEXEC`.
    pub fn try_clone(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let new_fd = loop {
                // SAFETY: `self.fd` is a live directory descriptor owned by `self`.
                let ret = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                break ret;
            };
            Ok(Self { fd: new_fd })
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Opens a file read-only beneath this directory via `openat2` with
    /// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (`O_RDONLY | O_CLOEXEC`).
    ///
    /// Rejects empty, absolute, `..`, and interior-NUL paths with `InvalidInput`.
    pub fn open_file(&self, rel: &Path) -> io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            self.open_with_flags(rel, libc::O_RDONLY | libc::O_CLOEXEC, 0)
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Opens or creates a file beneath this directory via `openat2` with
    /// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`.
    pub fn open_with_flags(&self, rel: &Path, flags: i32, mode: u32) -> io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            use std::os::unix::io::FromRawFd;

            let c_path = validate_rel_cpath(rel)?;
            let fd = open_confined_fd(self.fd, &c_path, flags, mode)?;
            // SAFETY: `fd` is a freshly opened owned file descriptor returned by the kernel.
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        }
        #[cfg(not(unix))]
        {
            let _ = (rel, flags, mode);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Opens the confined parent directory of `rel` (if any) via `openat2` and returns
    /// `(optional_parent_guard, parent_fd, leaf_cstr)`.
    #[cfg(unix)]
    fn open_parent_and_leaf(
        &self,
        rel: &Path,
    ) -> io::Result<(
        Option<OwnedFdGuard>,
        std::os::unix::io::RawFd,
        std::ffi::CString,
    )> {
        use std::os::unix::ffi::OsStrExt;

        let mut comps = collect_normal_components(rel)?;
        let Some(leaf) = comps.pop() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must refer to an entry beneath SafeDir",
            ));
        };
        let leaf_cstr = std::ffi::CString::new(leaf.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path leaf contains interior NUL byte",
            )
        })?;

        if comps.is_empty() {
            return Ok((None, self.fd, leaf_cstr));
        }

        let parent_cstr = join_components_cstr(&comps)?;
        let parent_fd = open_confined_fd(
            self.fd,
            &parent_cstr,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )?;
        Ok((Some(OwnedFdGuard(parent_fd)), parent_fd, leaf_cstr))
    }

    /// Retrieves metadata for `rel` without following a leaf symlink, while rejecting
    /// symlinks anywhere in parent components via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
    pub fn symlink_metadata(&self, rel: &Path) -> io::Result<SafeMetadata> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            let mut comps = collect_normal_components(rel)?;
            let mut st = core::mem::MaybeUninit::<libc::stat>::zeroed();

            let Some(leaf) = comps.pop() else {
                // `rel` resolved to `.` (the confined root directory itself).
                // SAFETY: `self.fd` is an open directory fd and `st` is valid writable storage.
                let ret = unsafe { libc::fstat(self.fd, st.as_mut_ptr()) };
                if ret < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fstat` succeeded and initialized `st`.
                let st_init = unsafe { st.assume_init() };
                return Ok(stat_to_safe_metadata(&st_init));
            };

            let leaf_cstr = std::ffi::CString::new(leaf.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path leaf contains interior NUL byte",
                )
            })?;

            let _parent_guard;
            let parent_fd = if comps.is_empty() {
                _parent_guard = None;
                self.fd
            } else {
                let parent_cstr = join_components_cstr(&comps)?;
                let fd = open_confined_fd(
                    self.fd,
                    &parent_cstr,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    0,
                )?;
                _parent_guard = Some(OwnedFdGuard(fd));
                fd
            };

            // SAFETY: `parent_fd` is a verified confined directory fd, `leaf_cstr` is a valid
            // single-component C string, and `st` is valid writable storage.
            let ret = unsafe {
                libc::fstatat(
                    parent_fd,
                    leaf_cstr.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fstatat` succeeded and initialized `st`.
            let st_init = unsafe { st.assume_init() };
            Ok(stat_to_safe_metadata(&st_init))
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Recursively creates directories for `rel` by creating each component via `mkdirat`
    /// and stepping into it via `openat2(O_RDONLY | O_DIRECTORY | O_CLOEXEC, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
    pub fn create_dir_all(&self, rel: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            let comps = collect_normal_components(rel)?;
            if comps.is_empty() {
                return Ok(());
            }

            let mut owned_guard: Option<OwnedFdGuard> = None;
            let mut cur_fd = self.fd;

            for comp in comps {
                let c_comp = std::ffi::CString::new(comp.as_bytes()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "directory component contains interior NUL byte",
                    )
                })?;

                loop {
                    // SAFETY: `cur_fd` is a verified confined directory fd and `c_comp` is NUL-terminated.
                    let ret = unsafe { libc::mkdirat(cur_fd, c_comp.as_ptr(), 0o755) };
                    if ret < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(err);
                        }
                    }
                    break;
                }

                let next_fd = open_confined_fd(
                    cur_fd,
                    &c_comp,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    0,
                )?;
                owned_guard = Some(OwnedFdGuard(next_fd));
                cur_fd = next_fd;
            }
            drop(owned_guard);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Removes a file beneath this directory by opening its parent via `openat2` and
    /// calling `unlinkat(parent_fd, leaf, 0)`.
    pub fn remove_file(&self, rel: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (_guard, parent_fd, leaf_cstr) = self.open_parent_and_leaf(rel)?;
            loop {
                // SAFETY: `parent_fd` is a verified confined directory fd and `leaf_cstr` is NUL-terminated.
                let ret = unsafe { libc::unlinkat(parent_fd, leaf_cstr.as_ptr(), 0) };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Removes an empty directory beneath this directory by opening its parent via `openat2`
    /// and calling `unlinkat(parent_fd, leaf, AT_REMOVEDIR)`.
    pub fn remove_dir(&self, rel: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (_guard, parent_fd, leaf_cstr) = self.open_parent_and_leaf(rel)?;
            loop {
                // SAFETY: `parent_fd` is a verified confined directory fd and `leaf_cstr` is NUL-terminated.
                let ret =
                    unsafe { libc::unlinkat(parent_fd, leaf_cstr.as_ptr(), libc::AT_REMOVEDIR) };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Atomically renames `from` to `to` beneath this directory by opening both parents
    /// via `openat2` and calling `renameat`.
    pub fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (_from_guard, from_parent_fd, from_leaf) = self.open_parent_and_leaf(from)?;
            let (_to_guard, to_parent_fd, to_leaf) = self.open_parent_and_leaf(to)?;
            loop {
                // SAFETY: Both parent fds are verified confined directory fds and both leaf names
                // are valid NUL-terminated single components.
                let ret = unsafe {
                    libc::renameat(
                        from_parent_fd,
                        from_leaf.as_ptr(),
                        to_parent_fd,
                        to_leaf.as_ptr(),
                    )
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (from, to);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }

    /// Opens `rel` via [`Self::open_file`] and reads its full contents into a `Vec<u8>`.
    pub fn read_to_vec(&self, rel: &Path) -> io::Result<Vec<u8>> {
        use std::io::Read;

        let mut file = self.open_file(rel)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Atomically writes `data` to `rel` by creating `temp_rel` with
    /// `O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC` (mode `0o600`), calling `sync_all`,
    /// and renaming `temp_rel` onto `rel`.
    pub fn write_atomic(&self, rel: &Path, temp_rel: &Path, data: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::io::Write;

            let mut file = self.open_with_flags(
                temp_rel,
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                0o600,
            )?;
            if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = self.remove_file(temp_rel);
                return Err(err);
            }
            drop(file);
            if let Err(err) = self.rename(temp_rel, rel) {
                let _ = self.remove_file(temp_rel);
                return Err(err);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (rel, temp_rel, data);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SafeDir requires a Unix target",
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// 8. AVX2 Bitset Intersector for Trigram Index (256-bit / 4x u64 per cycle)
// ---------------------------------------------------------------------------

/// Computes `dst[i] &= src[i]` in place for `0..dst.len().min(src.len())`.
///
/// Dispatches to an AVX2 `_mm256_and_si256` kernel (4× `u64` = 256 bits per
/// iteration) on x86_64 CPUs that advertise AVX2, with a safe scalar tail and
/// fallback for non-AVX2 targets.
#[inline]
pub fn intersect_bitsets_inplace(dst: &mut [u64], src: &[u64]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified at runtime above.
            unsafe {
                intersect_bitsets_inplace_avx2(dst, src);
            }
            return;
        }
    }
    intersect_bitsets_inplace_scalar(dst, src);
}

#[inline]
fn intersect_bitsets_inplace_scalar(dst: &mut [u64], src: &[u64]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d &= s;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn intersect_bitsets_inplace_avx2(dst: &mut [u64], src: &[u64]) {
    use core::arch::x86_64::{__m256i, _mm256_and_si256, _mm256_loadu_si256, _mm256_storeu_si256};

    let n = dst.len().min(src.len());
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    let mut i = 0usize;

    // SAFETY: `i + 4 <= n` guarantees 4 `u64` elements (32 bytes) are in bounds for
    // both `dst` and `src`. Rust's aliasing rules guarantee `dst` (`&mut`) and `src` (`&`)
    // do not overlap, and unaligned 256-bit loads/stores require no 32-byte alignment.
    unsafe {
        while i + 4 <= n {
            let d_ptr = dst_ptr.add(i).cast::<__m256i>();
            let s_ptr = src_ptr.add(i).cast::<__m256i>();
            let dv = _mm256_loadu_si256(d_ptr);
            let sv = _mm256_loadu_si256(s_ptr);
            _mm256_storeu_si256(d_ptr, _mm256_and_si256(dv, sv));
            i += 4;
        }
    }

    for (d, &s) in dst[i..n].iter_mut().zip(&src[i..n]) {
        *d &= s;
    }
}

// ---------------------------------------------------------------------------
// Differential & integration unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> io::Result<Self> {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("pc_metal_simd_fs_test_{pid}_{id}"));
            std::fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn make_pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            // Keep bytes in ASCII printable range 0x21..=0x7E so we can inject
            // deliberate markers (`0x00`, `b'\n'`, needle bytes) cleanly.
            let b = 0x21u8 + ((x >> 33) as u8 % 90);
            out.push(b);
        }
        out
    }

    fn flip_ascii_case(bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .map(|&b| {
                if b.is_ascii_lowercase() {
                    b.to_ascii_uppercase()
                } else if b.is_ascii_uppercase() {
                    b.to_ascii_lowercase()
                } else {
                    b
                }
            })
            .collect()
    }

    #[test]
    fn differential_contains_subslice_all_lengths_and_positions() {
        // Empty needle always matches.
        for hlen in [0usize, 1, 31, 32, 33, 64, 128] {
            let hay = make_pattern(hlen, hlen as u64);
            assert!(contains_subslice(&hay, b""));
            assert!(contains_subslice_scalar(&hay, b""));
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert!(unsafe { contains_subslice_avx2(&hay, b"") });
            }
        }

        // Sweep haystack lengths 0..=256 and needle lengths 1..=40.
        for hlen in 0usize..=256 {
            let base = make_pattern(hlen, hlen as u64 + 17);
            for nlen in 1usize..=40 {
                // 1) Guaranteed non-match needle (uses 0xFE/0xFF outside base alphabet).
                let mut absent = vec![0xFEu8; nlen];
                absent[0] = 0xFD;
                absent[nlen - 1] = 0xFF;

                let expected = contains_subslice_scalar(&base, &absent);
                assert!(!expected);
                assert_eq!(contains_subslice(&base, &absent), expected);
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(unsafe { contains_subslice_avx2(&base, &absent) }, expected);
                }

                if nlen > hlen {
                    continue;
                }

                // 2) Matches at start, middle, 31, 32, 33, and end.
                let max_pos = hlen - nlen;
                let candidate_positions = [0, max_pos / 2, 31, 32, 33, max_pos];
                for &pos in &candidate_positions {
                    if pos > max_pos {
                        continue;
                    }
                    let mut hay = base.clone();
                    let mut needle = Vec::with_capacity(nlen);
                    for k in 0..nlen {
                        needle.push(0x80u8.wrapping_add(k as u8));
                    }
                    hay[pos..pos + nlen].copy_from_slice(&needle);

                    let expected = contains_subslice_scalar(&hay, &needle);
                    assert!(
                        expected,
                        "scalar should match hlen={hlen} nlen={nlen} pos={pos}"
                    );
                    assert_eq!(
                        contains_subslice(&hay, &needle),
                        expected,
                        "dispatch mismatch hlen={hlen} nlen={nlen} pos={pos}"
                    );
                    #[cfg(target_arch = "x86_64")]
                    if std::arch::is_x86_feature_detected!("avx2") {
                        assert_eq!(
                            unsafe { contains_subslice_avx2(&hay, &needle) },
                            expected,
                            "avx2 mismatch hlen={hlen} nlen={nlen} pos={pos}"
                        );
                    }

                    // 3) Adversarial false-positive first+last byte match with interior mismatch.
                    if nlen >= 3 {
                        let mut decoy_hay = base.clone();
                        decoy_hay[pos] = needle[0];
                        decoy_hay[pos + nlen - 1] = needle[nlen - 1];
                        let expected_decoy = contains_subslice_scalar(&decoy_hay, &needle);
                        assert!(!expected_decoy);
                        assert_eq!(contains_subslice(&decoy_hay, &needle), expected_decoy);
                        #[cfg(target_arch = "x86_64")]
                        if std::arch::is_x86_feature_detected!("avx2") {
                            assert_eq!(
                                unsafe { contains_subslice_avx2(&decoy_hay, &needle) },
                                expected_decoy
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn differential_contains_subslice_ascii_nocase_all_lengths_and_cases() {
        // Empty needle always matches.
        for hlen in [0usize, 1, 31, 32, 33, 64, 128] {
            let hay = make_pattern(hlen, hlen as u64 + 3);
            assert!(contains_subslice_ascii_nocase(&hay, b""));
            assert!(contains_subslice_ascii_nocase_scalar(&hay, b""));
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert!(unsafe { contains_subslice_ascii_nocase_avx2(&hay, b"") });
            }
        }

        // Non-ASCII bytes must not fold (0xC1 != 0xE1).
        let non_ascii_hay = [0xC1u8; 64];
        assert!(!contains_subslice_ascii_nocase(&non_ascii_hay, &[0xE1u8]));
        assert!(contains_subslice_ascii_nocase(&non_ascii_hay, &[0xC1u8]));

        // Sweep haystack lengths 0..=160 and needle lengths 1..=40.
        for hlen in 0usize..=160 {
            let base = vec![b'0'; hlen];
            for nlen in 1usize..=40 {
                let mut needle = Vec::with_capacity(nlen);
                for k in 0..nlen {
                    let letter = b'a' + (k % 26) as u8;
                    needle.push(if k % 2 == 0 {
                        letter
                    } else {
                        letter.to_ascii_uppercase()
                    });
                }

                // 1) Absent needle
                assert!(!contains_subslice_ascii_nocase(&base, &needle));
                assert!(!contains_subslice_ascii_nocase_scalar(&base, &needle));
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert!(!unsafe { contains_subslice_ascii_nocase_avx2(&base, &needle) });
                }

                if nlen > hlen {
                    continue;
                }

                let flipped = flip_ascii_case(&needle);
                let max_pos = hlen - nlen;
                let positions = [0, max_pos / 2, 31, 32, 33, max_pos];
                for &pos in &positions {
                    if pos > max_pos {
                        continue;
                    }
                    let mut hay = base.clone();
                    hay[pos..pos + nlen].copy_from_slice(&flipped);

                    let expected = contains_subslice_ascii_nocase_scalar(&hay, &needle);
                    assert!(expected, "scalar nocase hlen={hlen} nlen={nlen} pos={pos}");
                    assert_eq!(contains_subslice_ascii_nocase(&hay, &needle), expected);
                    #[cfg(target_arch = "x86_64")]
                    if std::arch::is_x86_feature_detected!("avx2") {
                        assert_eq!(
                            unsafe { contains_subslice_ascii_nocase_avx2(&hay, &needle) },
                            expected
                        );
                    }

                    // Decoy: matching flipped first+last bytes, mismatching interior.
                    if nlen >= 3 {
                        let mut decoy = base.clone();
                        decoy[pos] = flipped[0];
                        decoy[pos + nlen - 1] = flipped[nlen - 1];
                        let expected_decoy = contains_subslice_ascii_nocase_scalar(&decoy, &needle);
                        assert!(!expected_decoy);
                        assert_eq!(
                            contains_subslice_ascii_nocase(&decoy, &needle),
                            expected_decoy
                        );
                        #[cfg(target_arch = "x86_64")]
                        if std::arch::is_x86_feature_detected!("avx2") {
                            assert_eq!(
                                unsafe { contains_subslice_ascii_nocase_avx2(&decoy, &needle) },
                                expected_decoy
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn differential_find_all_subslice_positions() {
        // Edge cases: empty needle, zero max_hits, needle > haystack.
        assert!(find_all_subslice_positions(b"abcdef", b"", 10).is_empty());
        assert!(find_all_subslice_positions(b"abcdef", b"abc", 0).is_empty());
        assert!(find_all_subslice_positions(b"ab", b"abc", 10).is_empty());

        // Overlapping runs produce non-overlapping hits.
        assert_eq!(find_all_subslice_positions(b"aaaaa", b"aa", 10), vec![0, 2]);
        assert_eq!(
            find_all_subslice_positions(b"abababa", b"aba", 10),
            vec![0, 4]
        );
        assert_eq!(find_all_subslice_positions(b"aaaaa", b"aa", 1), vec![0]);

        // Cross-32-byte boundary overlapping runs.
        let run = vec![b'z'; 96];
        for nlen in [1usize, 2, 3, 5, 17, 32, 33] {
            for max_hits in [0usize, 1, 2, 4, 16, 100] {
                let needle = vec![b'z'; nlen];
                let expected = find_all_subslice_positions_scalar(&run, &needle, max_hits);
                assert_eq!(
                    find_all_subslice_positions(&run, &needle, max_hits),
                    expected
                );
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(
                        unsafe { find_all_subslice_positions_avx2(&run, &needle, max_hits) },
                        expected
                    );
                }
            }
        }

        // Sweep mixed haystack lengths with injected matches and decoys.
        for hlen in 0usize..=160 {
            let mut hay = vec![b'.'; hlen];
            let needle = b"FoO!";
            for &pos in &[0usize, 5, 30, 31, 32, 36, 62, 63, 64, 95, 128] {
                if pos + needle.len() <= hlen {
                    hay[pos..pos + needle.len()].copy_from_slice(needle);
                }
            }
            // Inject a decoy with matching first & last bytes.
            if hlen >= 50 {
                hay[45] = needle[0];
                hay[48] = needle[3];
            }
            for max_hits in [0usize, 1, 2, 3, 8, 50] {
                let expected = find_all_subslice_positions_scalar(&hay, needle, max_hits);
                assert_eq!(
                    find_all_subslice_positions(&hay, needle, max_hits),
                    expected,
                    "hlen={hlen} max_hits={max_hits}"
                );
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(
                        unsafe { find_all_subslice_positions_avx2(&hay, needle, max_hits) },
                        expected,
                        "avx2 hlen={hlen} max_hits={max_hits}"
                    );
                }
            }
        }
    }

    #[test]
    fn differential_find_all_subslice_ascii_nocase() {
        assert!(find_all_subslice_ascii_nocase(b"abcdef", b"", 10).is_empty());
        assert!(find_all_subslice_ascii_nocase(b"abcdef", b"ABC", 0).is_empty());
        assert!(find_all_subslice_ascii_nocase(b"ab", b"ABC", 10).is_empty());

        // Mixed-case non-overlapping runs.
        assert_eq!(
            find_all_subslice_ascii_nocase(b"AaAaA", b"aA", 10),
            vec![0, 2]
        );
        assert_eq!(
            find_all_subslice_ascii_nocase(b"AbAbAbA", b"aBa", 10),
            vec![0, 4]
        );

        // Cross-32-byte boundary alternating case.
        let alt: Vec<u8> = (0..96)
            .map(|i| if i % 2 == 0 { b'a' } else { b'A' })
            .collect();
        for nlen in [1usize, 2, 3, 5, 17, 32, 33] {
            let needle = vec![b'A'; nlen];
            for max_hits in [0usize, 1, 2, 4, 16, 100] {
                let expected = find_all_subslice_ascii_nocase_scalar(&alt, &needle, max_hits);
                assert_eq!(
                    find_all_subslice_ascii_nocase(&alt, &needle, max_hits),
                    expected
                );
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(
                        unsafe { find_all_subslice_ascii_nocase_avx2(&alt, &needle, max_hits) },
                        expected
                    );
                }
            }
        }

        // Sweep mixed haystack lengths with varied case occurrences & decoys.
        let variants: [&[u8]; 4] = [b"fn_x", b"FN_X", b"Fn_x", b"fN_X"];
        for hlen in 0usize..=160 {
            let mut hay = vec![b'-'; hlen];
            for (idx, &pos) in [0usize, 6, 30, 31, 32, 36, 63, 64, 95, 128]
                .iter()
                .enumerate()
            {
                if pos + 4 <= hlen {
                    hay[pos..pos + 4].copy_from_slice(variants[idx % variants.len()]);
                }
            }
            if hlen >= 50 {
                hay[44] = b'F';
                hay[47] = b'x';
            }
            for max_hits in [0usize, 1, 2, 3, 8, 50] {
                let expected = find_all_subslice_ascii_nocase_scalar(&hay, b"Fn_X", max_hits);
                assert_eq!(
                    find_all_subslice_ascii_nocase(&hay, b"Fn_X", max_hits),
                    expected,
                    "hlen={hlen} max_hits={max_hits}"
                );
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(
                        unsafe { find_all_subslice_ascii_nocase_avx2(&hay, b"Fn_X", max_hits) },
                        expected,
                        "avx2 hlen={hlen} max_hits={max_hits}"
                    );
                }
            }
        }
    }

    #[test]
    fn line_bounds_at_edge_cases_and_crlf() {
        // Empty input
        assert_eq!(line_bounds_at(b"", 0), (0, 0));
        assert_eq!(line_bounds_at(b"", 5), (0, 0));

        // Single line without newline
        let single = b"hello world";
        assert_eq!(line_bounds_at(single, 0), (0, 11));
        assert_eq!(line_bounds_at(single, 5), (0, 11));
        assert_eq!(line_bounds_at(single, 11), (0, 11));
        assert_eq!(line_bounds_at(single, 99), (0, 11));

        // Multi-line LF
        let lf = b"first\nsecond\n\nlast";
        assert_eq!(line_bounds_at(lf, 0), (0, 5));
        assert_eq!(line_bounds_at(lf, 5), (0, 5)); // on '\n'
        assert_eq!(line_bounds_at(lf, 6), (6, 12));
        assert_eq!(line_bounds_at(lf, 10), (6, 12));
        assert_eq!(line_bounds_at(lf, 13), (13, 13)); // empty line
        assert_eq!(line_bounds_at(lf, 14), (14, 18));
        assert_eq!(line_bounds_at(lf, 18), (14, 18));

        // Multi-line CRLF
        let crlf = b"alpha\r\nbeta\r\n\r\ngamma\r\n";
        assert_eq!(line_bounds_at(crlf, 0), (0, 5));
        assert_eq!(line_bounds_at(crlf, 5), (0, 5)); // on '\r'
        assert_eq!(line_bounds_at(crlf, 6), (0, 5)); // on '\n'
        assert_eq!(line_bounds_at(crlf, 7), (7, 11));
        assert_eq!(line_bounds_at(crlf, 13), (13, 13)); // empty CRLF line
        assert_eq!(line_bounds_at(crlf, 14), (13, 13));
        assert_eq!(line_bounds_at(crlf, 15), (15, 20));
        assert_eq!(line_bounds_at(crlf, crlf.len()), (22, 22));
    }

    #[test]
    fn inotify_watcher_detects_directory_changes() {
        let tmp = TempDir::new().unwrap();
        let watcher = InotifyWatcher::new().unwrap();
        watcher.watch_dir(tmp.path()).unwrap();

        let dbg = format!("{watcher:?}");
        assert!(dbg.contains("InotifyWatcher"));

        #[cfg(target_os = "linux")]
        {
            assert!(!watcher.drain_has_events());

            std::fs::write(tmp.path().join("created.txt"), b"hello").unwrap();
            assert!(watcher.drain_has_events());
            assert!(!watcher.drain_has_events());
        }

        #[cfg(not(target_os = "linux"))]
        {
            assert!(watcher.drain_has_events());
        }
    }

    #[test]
    fn differential_contains_nul_all_lengths_and_positions() {
        for len in 0usize..=130 {
            let mut buf = vec![b'A'; len];

            // Without NUL
            let expected = contains_nul_scalar(&buf);
            assert!(!expected);
            assert_eq!(contains_nul(&buf), expected);
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert_eq!(unsafe { contains_nul_avx2(&buf) }, expected);
            }

            // With NUL at every single byte position
            for pos in 0..len {
                buf[pos] = 0;
                let expected = contains_nul_scalar(&buf);
                assert!(expected);
                assert_eq!(contains_nul(&buf), expected, "len={len} pos={pos}");
                #[cfg(target_arch = "x86_64")]
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(
                        unsafe { contains_nul_avx2(&buf) },
                        expected,
                        "avx2 len={len} pos={pos}"
                    );
                }
                buf[pos] = b'A';
            }
        }
    }

    #[test]
    fn differential_count_newlines_all_lengths() {
        for len in 0usize..=200 {
            // Case 1: no newlines
            let clean = vec![b'x'; len];
            assert_eq!(count_newlines(&clean), 0);
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert_eq!(unsafe { count_newlines_avx2(&clean) }, 0);
            }

            // Case 2: all newlines
            let all_nl = vec![b'\n'; len];
            assert_eq!(count_newlines(&all_nl), len);
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert_eq!(unsafe { count_newlines_avx2(&all_nl) }, len);
            }

            // Case 3: pseudo-random mix with boundary newlines
            let mut mixed = make_pattern(len, len as u64 + 99);
            for (idx, b) in mixed.iter_mut().enumerate() {
                if idx % 7 == 0 || idx == 31 || idx == 32 || idx == 33 || idx == 63 || idx == 64 {
                    *b = b'\n';
                }
            }
            let expected = count_newlines_scalar(&mixed);
            assert_eq!(count_newlines(&mixed), expected, "len={len}");
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                assert_eq!(
                    unsafe { count_newlines_avx2(&mixed) },
                    expected,
                    "avx2 len={len}"
                );
            }
        }
    }

    #[test]
    fn differential_read_dir_fast_vs_std() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        std::fs::write(root.join("alpha.txt"), b"hello").unwrap();
        std::fs::write(root.join("beta.rs"), b"fn main() {}").unwrap();
        std::fs::create_dir(root.join("subdir_a")).unwrap();
        std::fs::create_dir(root.join("subdir_b")).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("alpha.txt"), root.join("link_file")).unwrap();
            std::os::unix::fs::symlink(root.join("subdir_a"), root.join("link_dir")).unwrap();
        }

        let fast_entries = read_dir_fast(root).unwrap();
        let mut fast_map: BTreeMap<String, (bool, bool, bool)> = BTreeMap::new();
        for e in fast_entries {
            assert_ne!(e.name, ".");
            assert_ne!(e.name, "..");
            fast_map.insert(e.name, (e.is_dir, e.is_file, e.is_symlink));
        }

        let mut std_map: BTreeMap<String, (bool, bool, bool)> = BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let ft = entry.file_type().unwrap();
            std_map.insert(name, (ft.is_dir(), ft.is_file(), ft.is_symlink()));
        }

        assert_eq!(fast_map, std_map);
    }

    #[test]
    fn map_file_readonly_100kib_and_boundaries() {
        let tmp = TempDir::new().unwrap();

        // 100 KiB deterministic payload
        let big_len = 100 * 1024;
        let payload: Vec<u8> = (0..big_len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let big_path = tmp.path().join("payload_100k.bin");
        std::fs::write(&big_path, &payload).unwrap();

        let mapped = map_file_readonly(&big_path, 256 * 1024).unwrap();
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let slice = mapped.expect("100 KiB regular file should be mmap'd on Linux x86_64");
            assert_eq!(slice.len(), payload.len());
            assert_eq!(&*slice, payload.as_slice());
            let dbg = format!("{slice:?}");
            assert!(dbg.contains("MmapSlice"));
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            assert!(mapped.is_none());
        }

        // Exceeds max_bytes -> Ok(None)
        assert!(map_file_readonly(&big_path, 80 * 1024).unwrap().is_none());

        // Below 64 KiB -> Ok(None)
        let small_path = tmp.path().join("small.bin");
        std::fs::write(&small_path, b"tiny").unwrap();
        assert!(map_file_readonly(&small_path, 256 * 1024).unwrap().is_none());

        // Empty file -> Ok(None)
        let empty_path = tmp.path().join("empty.bin");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(map_file_readonly(&empty_path, 256 * 1024).unwrap().is_none());

        // Directory -> Ok(None)
        assert!(map_file_readonly(tmp.path(), 256 * 1024).unwrap().is_none());
    }

    #[test]
    fn safe_dir_crud_and_metadata_operations() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SafeDir>();
        assert_send_sync::<SafeMetadata>();

        #[cfg(unix)]
        {
            use std::io::Read;

            let tmp = TempDir::new().unwrap();
            let dir = SafeDir::open_ambient_dir(tmp.path()).unwrap();
            assert!(format!("{dir:?}").contains("SafeDir"));

            let cloned = dir.try_clone().unwrap();

            // Recursive directory creation + idempotency
            dir.create_dir_all(Path::new("nested/a/b")).unwrap();
            cloned.create_dir_all(Path::new("nested/a/b")).unwrap();

            let dir_meta = dir.symlink_metadata(Path::new("nested/a/b")).unwrap();
            assert!(dir_meta.is_dir());
            assert!(!dir_meta.is_file());
            assert!(!dir_meta.is_symlink());
            assert!(format!("{dir_meta:?}").contains("SafeMetadata"));

            // Root "." metadata
            let root_meta = dir.symlink_metadata(Path::new(".")).unwrap();
            assert!(root_meta.is_dir());

            // Atomic write + read_to_vec + open_file
            let payload = b"hello bare-metal openat2";
            dir.write_atomic(
                Path::new("nested/a/b/data.txt"),
                Path::new("nested/a/b/.data.tmp"),
                payload,
            )
            .unwrap();
            assert_eq!(
                cloned.read_to_vec(Path::new("nested/a/b/data.txt")).unwrap(),
                payload
            );

            let mut f = dir.open_file(Path::new("nested/a/b/data.txt")).unwrap();
            let mut read_back = Vec::new();
            f.read_to_end(&mut read_back).unwrap();
            assert_eq!(read_back, payload);

            let file_meta = dir.symlink_metadata(Path::new("nested/a/b/data.txt")).unwrap();
            assert!(file_meta.is_file());
            assert!(!file_meta.is_dir());
            assert!(!file_meta.is_symlink());
            assert_eq!(file_meta.len(), payload.len() as u64);
            assert!(!file_meta.is_empty());
            assert!(file_meta.nlink() >= 1);
            assert!(file_meta.modified_nanos() > 0);

            // Create empty file via open_with_flags
            let empty_file = dir
                .open_with_flags(
                    Path::new("empty.txt"),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
                .unwrap();
            drop(empty_file);
            let empty_meta = dir.symlink_metadata(Path::new("empty.txt")).unwrap();
            assert!(empty_meta.is_file());
            assert_eq!(empty_meta.len(), 0);
            assert!(empty_meta.is_empty());

            // Rename across subdirectories
            dir.rename(
                Path::new("nested/a/b/data.txt"),
                Path::new("nested/a/moved.txt"),
            )
            .unwrap();
            assert!(dir.open_file(Path::new("nested/a/b/data.txt")).is_err());
            assert_eq!(
                dir.read_to_vec(Path::new("nested/a/moved.txt")).unwrap(),
                payload
            );

            // Remove files and empty directory
            dir.remove_file(Path::new("nested/a/moved.txt")).unwrap();
            dir.remove_file(Path::new("empty.txt")).unwrap();
            dir.remove_dir(Path::new("nested/a/b")).unwrap();
            assert!(dir.symlink_metadata(Path::new("nested/a/b")).is_err());
        }
    }

    #[test]
    fn safe_dir_rejects_traversal_and_symlink_escapes() {
        #[cfg(unix)]
        {
            let outer = TempDir::new().unwrap();
            let outside_dir = outer.path().join("outside");
            let confined_dir = outer.path().join("confined");
            std::fs::create_dir(&outside_dir).unwrap();
            std::fs::create_dir(&confined_dir).unwrap();
            std::fs::write(outside_dir.join("secret.txt"), b"TOP_SECRET").unwrap();
            std::fs::write(confined_dir.join("inside.txt"), b"SAFE_DATA").unwrap();

            // Symlinks pointing outside and inside the confined root
            std::os::unix::fs::symlink(
                outside_dir.join("secret.txt"),
                confined_dir.join("link_escape_file"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_dir, confined_dir.join("link_escape_dir"))
                .unwrap();
            std::os::unix::fs::symlink(
                confined_dir.join("inside.txt"),
                confined_dir.join("link_internal"),
            )
            .unwrap();

            let dir = SafeDir::open_ambient_dir(&confined_dir).unwrap();

            // 1) Empty, absolute, `..`, and NUL paths are rejected with InvalidInput
            for bad in [
                Path::new(""),
                Path::new("/etc/hosts"),
                Path::new(".."),
                Path::new("../outside/secret.txt"),
                Path::new("sub/../../outside/secret.txt"),
                Path::new("bad\0name"),
            ] {
                let err = dir.open_file(bad).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::InvalidInput,
                    "expected InvalidInput for {bad:?}, got {err:?}"
                );
            }

            // 2) Verify Linux kernel `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` directly
            //    rejects `..` escape even without user-space path filtering.
            #[cfg(target_os = "linux")]
            {
                let c_escape = std::ffi::CString::new("../outside/secret.txt").unwrap();
                let kernel_err =
                    openat2_raw(dir.fd, &c_escape, libc::O_RDONLY | libc::O_CLOEXEC, 0)
                        .unwrap_err();
                assert_eq!(
                    kernel_err.raw_os_error(),
                    Some(libc::EXDEV),
                    "expected kernel EXDEV for RESOLVE_BENEATH escape, got {kernel_err:?}"
                );
            }

            // 3) Symlink escapes (leaf and intermediate) and internal symlinks are rejected
            for sym_path in [
                Path::new("link_escape_file"),
                Path::new("link_escape_dir/secret.txt"),
                Path::new("link_internal"),
            ] {
                let err = dir.open_file(sym_path).unwrap_err();
                #[cfg(target_os = "linux")]
                assert_eq!(
                    err.raw_os_error(),
                    Some(libc::ELOOP),
                    "expected kernel ELOOP for {sym_path:?}, got {err:?}"
                );
                #[cfg(not(target_os = "linux"))]
                let _ = err;
                assert!(dir.read_to_vec(sym_path).is_err());
            }

            // 4) symlink_metadata detects leaf symlinks and rejects intermediate symlinks
            let leaf_sym_meta = dir.symlink_metadata(Path::new("link_escape_file")).unwrap();
            assert!(leaf_sym_meta.is_symlink());
            assert!(!leaf_sym_meta.is_file());

            let inter_sym_err = dir
                .symlink_metadata(Path::new("link_escape_dir/secret.txt"))
                .unwrap_err();
            #[cfg(target_os = "linux")]
            assert_eq!(inter_sym_err.raw_os_error(), Some(libc::ELOOP));
            #[cfg(not(target_os = "linux"))]
            let _ = inter_sym_err;

            // 5) Mutations through symlinked parent directories are rejected
            assert!(dir.create_dir_all(Path::new("link_escape_dir/pwn")).is_err());
            assert!(dir
                .remove_file(Path::new("link_escape_dir/secret.txt"))
                .is_err());
            assert!(dir
                .rename(
                    Path::new("inside.txt"),
                    Path::new("link_escape_dir/stolen.txt")
                )
                .is_err());

            // Confirm outside secret file was completely untouched
            assert_eq!(
                std::fs::read(outside_dir.join("secret.txt")).unwrap(),
                b"TOP_SECRET"
            );
        }
    }

    #[test]
    fn differential_intersect_bitsets_inplace_lengths_0_to_129() {
        fn make_words(len: usize, seed: u64) -> Vec<u64> {
            let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                out.push(x ^ (x >> 17));
            }
            out
        }

        // Sweep exact equal lengths 0..=129
        for len in 0usize..=129 {
            let dst_init = make_words(len, len as u64 + 11);
            let src = make_words(len, len as u64 + 73);

            let mut expected = dst_init.clone();
            intersect_bitsets_inplace_scalar(&mut expected, &src);

            let mut actual = dst_init.clone();
            intersect_bitsets_inplace(&mut actual, &src);
            assert_eq!(actual, expected, "dispatch mismatch at len={len}");

            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                let mut avx2_out = dst_init.clone();
                unsafe {
                    intersect_bitsets_inplace_avx2(&mut avx2_out, &src);
                }
                assert_eq!(avx2_out, expected, "avx2 mismatch at len={len}");
            }
        }

        // Verify mismatched lengths: only `0..dst.len().min(src.len())` is modified
        for (dst_len, src_len) in [(0usize, 10), (10, 0), (17, 5), (5, 17), (33, 19), (19, 33)] {
            let dst_init = make_words(dst_len, (dst_len * 31 + src_len) as u64);
            let src = make_words(src_len, (src_len * 17 + dst_len) as u64);

            let mut expected = dst_init.clone();
            intersect_bitsets_inplace_scalar(&mut expected, &src);

            let mut actual = dst_init.clone();
            intersect_bitsets_inplace(&mut actual, &src);
            assert_eq!(
                actual, expected,
                "mismatched length dst_len={dst_len} src_len={src_len}"
            );
            if dst_len > src_len {
                assert_eq!(&actual[src_len..], &dst_init[src_len..]);
            }
        }
    }
}
