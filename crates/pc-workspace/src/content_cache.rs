#![forbid(unsafe_code)]

//! Thread-safe in-memory file content cache and per-workspace trigram inverted index
//! keyed by `(workspace, rel_path)` and validated against `(size, mtime_nanos)`.
//!
//! Avoids repeated `open`/`read`/`close` syscalls across hot workspace search, glob, and read
//! operations while bounding memory usage to a configurable byte budget (64 MiB default) and
//! skipping caching for files larger than 4 MiB.
//!
//! Additionally maintains a per-workspace [`TrigramIndex`] mapping 3-byte ASCII-lowercased
//! trigrams to dense `Vec<u64>` bitsets intersected via `simd_metal::intersect_bitsets_inplace`
//! for sub-millisecond search candidate pruning with zero false negatives.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use crate::IndexedFile;

/// Default maximum total cached content size across all workspaces (64 MiB).
pub const DEFAULT_MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of workspace files eligible for automatic trigram index construction.
pub const MAX_TRIGRAM_INDEX_FILES: usize = 5_000;

/// Maximum individual file size eligible for caching (4 MiB).
const MAX_CACHEABLE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Minimum file size for using `simd_metal::map_file_readonly` (64 KiB).
const MMAP_THRESHOLD_BYTES: u64 = 64 * 1024;

/// Maximum prefix length scanned for NUL bytes to detect binary files.
const BINARY_PROBE_BYTES: usize = 8192;

/// Immutable cached representation of a regular file's bytes and metadata.
#[derive(Debug, Clone)]
pub struct CachedFile {
    pub bytes: Arc<[u8]>,
    pub size: u64,
    pub mtime_nanos: u128,
    pub is_binary: bool,
}

/// Packs 3 ASCII-lowercased bytes into a 24-bit trigram key `(b0 << 16) | (b1 << 8) | b2`.
#[inline]
fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0.to_ascii_lowercase() as u32) << 16)
        | ((b1.to_ascii_lowercase() as u32) << 8)
        | (b2.to_ascii_lowercase() as u32)
}

/// Computes a fast fingerprint of `files` (length, sizes, mtimes, and path lengths) so stale
/// trigram indexes are automatically rebuilt if the file list changes.
fn compute_files_signature(files: &[IndexedFile]) -> u64 {
    let mut h: u64 = (files.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for (idx, f) in files.iter().enumerate() {
        let mut mix = f.size ^ (f.mtime_nanos as u64) ^ ((f.mtime_nanos >> 64) as u64);
        mix = mix.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mix ^= (f.rel_display.len() as u64).wrapping_shl(17) ^ (idx as u64);
        h = h.rotate_left(13) ^ mix;
    }
    h
}

/// Per-workspace 3-byte ASCII-lowercased trigram inverted index backed by dense `u64` bitsets.
///
/// Each bit position `i` corresponds to `files[i]` in the workspace's [`IndexedFile`] slice.
/// Any file that could not be indexed (e.g. due to a transient I/O error) is tracked in
/// `unindexed_mask` and always included in query results to guarantee zero false negatives.
#[derive(Debug, Clone)]
pub struct TrigramIndex {
    num_files: usize,
    words_per_bitset: usize,
    files_signature: u64,
    postings: HashMap<u32, Vec<u64>>,
    unindexed_mask: Vec<u64>,
}

impl TrigramIndex {
    /// Creates an empty `TrigramIndex` sized for `num_files` files.
    #[must_use]
    pub fn new(num_files: usize, files_signature: u64) -> Self {
        let words_per_bitset = num_files.div_ceil(64);
        Self {
            num_files,
            words_per_bitset,
            files_signature,
            postings: HashMap::new(),
            unindexed_mask: vec![0u64; words_per_bitset],
        }
    }

    /// Returns the number of files this index was built for.
    #[must_use]
    pub fn num_files(&self) -> usize {
        self.num_files
    }

    /// Returns the number of distinct 3-byte trigrams stored in the inverted index.
    #[must_use]
    pub fn trigram_count(&self) -> usize {
        self.postings.len()
    }

    /// Indexes all 3-byte ASCII-lowercased trigrams present in `bytes` for `file_idx`.
    pub fn index_file(&mut self, file_idx: usize, bytes: &[u8]) {
        if file_idx >= self.num_files || bytes.len() < 3 {
            return;
        }
        let word = file_idx / 64;
        let bit = 1u64 << (file_idx % 64);
        let words = self.words_per_bitset;

        for w in bytes.windows(3) {
            let tri = pack_trigram(w[0], w[1], w[2]);
            let bitset = self
                .postings
                .entry(tri)
                .or_insert_with(|| vec![0u64; words]);
            bitset[word] |= bit;
        }
    }

    /// Marks `file_idx` as unindexed so it is conservatively retained in every candidate set.
    pub fn mark_unindexed(&mut self, file_idx: usize) {
        if file_idx >= self.num_files {
            return;
        }
        let word = file_idx / 64;
        let bit = 1u64 << (file_idx % 64);
        self.unindexed_mask[word] |= bit;
    }

    /// Intersects the bitsets for every 3-byte ASCII-lowercased trigram in `query` using
    /// `crate::simd_metal::intersect_bitsets_inplace`, returning sorted candidate file indices.
    ///
    /// Returns `None` if `query.len() < 3`.
    #[must_use]
    pub fn query_candidates(&self, query: &[u8]) -> Option<Vec<usize>> {
        if query.len() < 3 {
            return None;
        }
        if self.num_files == 0 {
            return Some(Vec::new());
        }

        let mut acc: Option<Vec<u64>> = None;
        let mut matched_all = true;

        for w in query.windows(3) {
            let tri = pack_trigram(w[0], w[1], w[2]);
            match self.postings.get(&tri) {
                Some(bitset) => match acc.as_mut() {
                    None => acc = Some(bitset.clone()),
                    Some(dst) => {
                        crate::simd_metal::intersect_bitsets_inplace(dst, bitset);
                        if dst.iter().all(|&word| word == 0) {
                            matched_all = false;
                            break;
                        }
                    }
                },
                None => {
                    matched_all = false;
                    break;
                }
            }
        }

        let mut result_bits = if matched_all {
            acc.unwrap_or_else(|| vec![0u64; self.words_per_bitset])
        } else {
            vec![0u64; self.words_per_bitset]
        };

        // Always union any unindexed files so zero false negatives are guaranteed.
        for (dst, &unidx) in result_bits.iter_mut().zip(self.unindexed_mask.iter()) {
            *dst |= unidx;
        }

        let mut candidates = Vec::new();
        for (word_idx, &word) in result_bits.iter().enumerate() {
            let mut bits = word;
            let base = word_idx * 64;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let idx = base + tz;
                if idx < self.num_files {
                    candidates.push(idx);
                }
                bits &= bits - 1;
            }
        }

        Some(candidates)
    }
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<(String, String), Arc<CachedFile>>,
    total_bytes: usize,
    trigrams: HashMap<String, TrigramIndex>,
}

/// Thread-safe, byte-bounded in-memory file content cache with per-workspace [`TrigramIndex`].
#[derive(Debug)]
pub struct ContentCache {
    inner: RwLock<CacheInner>,
    max_bytes: usize,
}

impl Default for ContentCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentCache {
    /// Creates a new `ContentCache` with the default 64 MiB capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_CACHE_BYTES)
    }

    /// Creates a new `ContentCache` with a custom maximum byte capacity.
    #[must_use]
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            inner: RwLock::new(CacheInner::default()),
            max_bytes,
        }
    }

    /// Returns a cached [`CachedFile`] if `(workspace, rel_path)` is present with matching
    /// `(size, mtime_nanos)`, otherwise reads from `full_path` and caches if within limits.
    pub fn get_or_read(
        &self,
        workspace: &str,
        rel_path: &str,
        full_path: &Path,
        size: u64,
        mtime_nanos: u128,
    ) -> io::Result<Arc<CachedFile>> {
        let key = (workspace.to_owned(), rel_path.to_owned());

        // Fast path: read-lock hit when (size, mtime_nanos) match.
        {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.entries.get(&key) {
                if cached.size == size && cached.mtime_nanos == mtime_nanos {
                    return Ok(Arc::clone(cached));
                }
            }
        }

        // Cache miss: read bytes from disk (using mmap for >= 64 KiB regular files).
        let bytes = read_file_bytes(full_path, size)?;
        let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
        let is_binary = crate::simd_metal::contains_nul(&bytes[..probe_len]);
        let entry_len = bytes.len();

        let entry = Arc::new(CachedFile {
            bytes,
            size,
            mtime_nanos,
            is_binary,
        });

        // Skip caching oversized files (> 4 MiB).
        if size > MAX_CACHEABLE_FILE_BYTES || entry_len as u64 > MAX_CACHEABLE_FILE_BYTES {
            return Ok(entry);
        }

        // Insert into cache under write lock, evicting if capacity would be exceeded.
        {
            let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(prev) = guard.entries.remove(&key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(prev.bytes.len());
            }
            if guard.total_bytes.saturating_add(entry_len) > self.max_bytes {
                guard.entries.clear();
                guard.total_bytes = 0;
            }
            if entry_len <= self.max_bytes {
                guard.total_bytes = guard.total_bytes.saturating_add(entry_len);
                guard.entries.insert(key, Arc::clone(&entry));
            }
        }

        Ok(entry)
    }

    /// Ensures the per-workspace [`TrigramIndex`] is built and up to date for `files`
    /// (for workspaces with `files.len() <= MAX_TRIGRAM_INDEX_FILES`), returning all
    /// valid file indices `0..files.len()`.
    pub fn ensure_trigram_index(&self, workspace: &str, files: &[IndexedFile]) -> Vec<usize> {
        let all_indices: Vec<usize> = (0..files.len()).collect();
        if files.len() > MAX_TRIGRAM_INDEX_FILES {
            return all_indices;
        }

        let sig = compute_files_signature(files);
        {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.trigrams.get(workspace) {
                if existing.num_files == files.len() && existing.files_signature == sig {
                    return all_indices;
                }
            }
        }

        let mut index = TrigramIndex::new(files.len(), sig);
        for (idx, file) in files.iter().enumerate() {
            match self.get_or_read(
                workspace,
                &file.rel_display,
                &file.abs_path,
                file.size,
                file.mtime_nanos,
            ) {
                Ok(cached) => {
                    if !cached.is_binary {
                        index.index_file(idx, &cached.bytes);
                    }
                }
                Err(_) => {
                    index.mark_unindexed(idx);
                }
            }
        }

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.trigrams.insert(workspace.to_owned(), index);
        all_indices
    }

    /// Queries the per-workspace [`TrigramIndex`] for candidate file indices matching
    /// every 3-byte ASCII-lowercased trigram in `query_ascii`.
    ///
    /// Lazily builds the workspace trigram index on first call when `files.len() <= 5000`.
    /// Returns `None` if `query_ascii.len() < 3` or `files.len() > 5000` (caller scans all files).
    #[must_use]
    pub fn query_trigram_candidates(
        &self,
        workspace: &str,
        files: &[IndexedFile],
        query_ascii: &[u8],
    ) -> Option<Vec<usize>> {
        if query_ascii.len() < 3 || files.len() > MAX_TRIGRAM_INDEX_FILES {
            return None;
        }

        let sig = compute_files_signature(files);
        {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.trigrams.get(workspace) {
                if existing.num_files == files.len() && existing.files_signature == sig {
                    return existing.query_candidates(query_ascii);
                }
            }
        }

        let _ = self.ensure_trigram_index(workspace, files);
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .trigrams
            .get(workspace)
            .filter(|idx| idx.num_files == files.len() && idx.files_signature == sig)
            .and_then(|idx| idx.query_candidates(query_ascii))
    }

    /// Alias for [`Self::query_trigram_candidates`], returning exact sorted candidate file
    /// indices for `needle` (or `None` if `needle.len() < 3` or workspace exceeds index limit).
    #[must_use]
    pub fn candidate_indices_for_query(
        &self,
        workspace: &str,
        files: &[IndexedFile],
        needle: &[u8],
    ) -> Option<Vec<usize>> {
        self.query_trigram_candidates(workspace, files, needle)
    }

    /// Invalidates all cached entries and any [`TrigramIndex`] belonging to `workspace`.
    pub fn invalidate_workspace(&self, workspace: &str) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut removed_bytes = 0usize;
        guard.entries.retain(|(ws, _), val| {
            if ws == workspace {
                removed_bytes = removed_bytes.saturating_add(val.bytes.len());
                false
            } else {
                true
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed_bytes);
        guard.trigrams.remove(workspace);
    }

    /// Invalidates a single cached file entry `(workspace, rel_path)` and the workspace's
    /// [`TrigramIndex`] so stale file trigrams are never returned.
    pub fn invalidate_file(&self, workspace: &str, rel_path: &str) {
        let key = (workspace.to_owned(), rel_path.to_owned());
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(removed) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes.len());
        }
        guard.trigrams.remove(workspace);
    }
}

fn read_file_bytes(full_path: &Path, size: u64) -> io::Result<Arc<[u8]>> {
    if size >= MMAP_THRESHOLD_BYTES {
        let max_map = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .max(MMAP_THRESHOLD_BYTES as usize);
        if let Some(mapped) = crate::simd_metal::map_file_readonly(full_path, max_map)? {
            return Ok(Arc::from(&*mapped));
        }
    }
    let vec = std::fs::read(full_path)?;
    Ok(Arc::from(vec))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use pc_core::util::TempDir;

    fn make_indexed_file(dir: &Path, name: &str, content: &[u8], mtime_nanos: u128) -> IndexedFile {
        let abs_path = dir.join(name);
        std::fs::write(&abs_path, content).unwrap();
        IndexedFile {
            rel_path: PathBuf::from(name),
            rel_display: name.to_string(),
            abs_path,
            size: content.len() as u64,
            mtime_nanos,
        }
    }

    #[test]
    fn cache_hit_and_mtime_miss() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("hello.txt");
        std::fs::write(&file_path, b"hello world").unwrap();

        let cache = ContentCache::new();
        let first = cache
            .get_or_read("ws", "hello.txt", &file_path, 11, 1000)
            .unwrap();
        assert_eq!(&*first.bytes, b"hello world");
        assert!(!first.is_binary);

        // Overwrite on disk but pass same (size, mtime_nanos) -> must hit cache.
        std::fs::write(&file_path, b"HELLO WORLD").unwrap();
        let hit = cache
            .get_or_read("ws", "hello.txt", &file_path, 11, 1000)
            .unwrap();
        assert!(Arc::ptr_eq(&first, &hit));
        assert_eq!(&*hit.bytes, b"hello world");

        // Bump mtime_nanos -> must miss cache and read updated bytes.
        let miss = cache
            .get_or_read("ws", "hello.txt", &file_path, 11, 2000)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &miss));
        assert_eq!(&*miss.bytes, b"HELLO WORLD");
    }

    #[test]
    fn detects_binary_files_via_nul_bytes() {
        let tmp = TempDir::new().unwrap();
        let text_path = tmp.path().join("text.rs");
        let bin_path = tmp.path().join("blob.bin");
        std::fs::write(&text_path, b"fn main() {}\n").unwrap();
        std::fs::write(&bin_path, b"ELF\x00\x01\x02\x03").unwrap();

        let cache = ContentCache::new();
        let text = cache
            .get_or_read("ws", "text.rs", &text_path, 13, 10)
            .unwrap();
        assert!(!text.is_binary);

        let bin = cache
            .get_or_read("ws", "blob.bin", &bin_path, 7, 10)
            .unwrap();
        assert!(bin.is_binary);
    }

    #[test]
    fn invalidates_single_file_and_entire_workspace() {
        let tmp = TempDir::new().unwrap();
        let a_path = tmp.path().join("a.txt");
        let b_path = tmp.path().join("b.txt");
        std::fs::write(&a_path, b"aaa").unwrap();
        std::fs::write(&b_path, b"bbb").unwrap();

        let cache = ContentCache::new();
        let a1 = cache.get_or_read("ws1", "a.txt", &a_path, 3, 1).unwrap();
        let b1 = cache.get_or_read("ws1", "b.txt", &b_path, 3, 1).unwrap();
        let a_ws2 = cache.get_or_read("ws2", "a.txt", &a_path, 3, 1).unwrap();

        // Invalidate only ws1/a.txt.
        std::fs::write(&a_path, b"AAA").unwrap();
        cache.invalidate_file("ws1", "a.txt");

        let a2 = cache.get_or_read("ws1", "a.txt", &a_path, 3, 1).unwrap();
        assert!(!Arc::ptr_eq(&a1, &a2));
        assert_eq!(&*a2.bytes, b"AAA");

        // ws1/b.txt and ws2/a.txt remain cached.
        let b_still = cache.get_or_read("ws1", "b.txt", &b_path, 3, 1).unwrap();
        assert!(Arc::ptr_eq(&b1, &b_still));
        let a_ws2_still = cache.get_or_read("ws2", "a.txt", &a_path, 3, 1).unwrap();
        assert!(Arc::ptr_eq(&a_ws2, &a_ws2_still));

        // Invalidate entire ws1.
        std::fs::write(&b_path, b"BBB").unwrap();
        cache.invalidate_workspace("ws1");

        let b2 = cache.get_or_read("ws1", "b.txt", &b_path, 3, 1).unwrap();
        assert!(!Arc::ptr_eq(&b1, &b2));
        assert_eq!(&*b2.bytes, b"BBB");

        // ws2 is unaffected.
        let a_ws2_after = cache.get_or_read("ws2", "a.txt", &a_path, 3, 1).unwrap();
        assert!(Arc::ptr_eq(&a_ws2, &a_ws2_after));
    }

    #[test]
    fn evicts_entries_when_budget_exceeded() {
        let tmp = TempDir::new().unwrap();
        let p1 = tmp.path().join("1.txt");
        let p2 = tmp.path().join("2.txt");
        std::fs::write(&p1, b"123456").unwrap();
        std::fs::write(&p2, b"abcdef").unwrap();

        let cache = ContentCache::with_max_bytes(8);
        let f1 = cache.get_or_read("ws", "1.txt", &p1, 6, 1).unwrap();
        let _f2 = cache.get_or_read("ws", "2.txt", &p2, 6, 1).unwrap();

        // Inserting p2 exceeded 8 bytes, so p1 was evicted.
        let f1_again = cache.get_or_read("ws", "1.txt", &p1, 6, 1).unwrap();
        assert!(!Arc::ptr_eq(&f1, &f1_again));
    }

    #[test]
    fn trigram_index_exact_recall_and_high_pruning_ratio() {
        let tmp = TempDir::new().unwrap();
        let mut files = Vec::new();
        let mut expected_hits = Vec::new();

        // Create 150 files spanning multiple 64-bit bitset words; only 3 contain the rare token.
        for i in 0..150usize {
            let name = format!("file_{i:03}.rs");
            let body = if i == 7 || i == 64 || i == 142 {
                expected_hits.push(i);
                format!("pub fn Handler_{i}() {{ let _ = QuantumHyperEngine::new(); }}\n")
            } else {
                format!("pub fn worker_{i}() {{ let x = {i} + 1; println!(\"ok {{x}}\"); }}\n")
            };
            files.push(make_indexed_file(tmp.path(), &name, body.as_bytes(), 100 + i as u128));
        }

        let cache = ContentCache::new();

        // Short queries (< 3 bytes) return None so caller falls back to scanning all files.
        assert!(cache.query_trigram_candidates("ws", &files, b"ab").is_none());
        assert!(cache.candidate_indices_for_query("ws", &files, b"").is_none());

        // Case-insensitive trigram query finds exact 3 hits (zero false negatives) and prunes 98%.
        let candidates = cache
            .query_trigram_candidates("ws", &files, b"quantumhyperengine")
            .unwrap();
        assert_eq!(candidates, expected_hits);
        assert!(
            candidates.len() * 20 < files.len(),
            "expected >95% pruning ratio, got {}/{}",
            candidates.len(),
            files.len()
        );

        // Mixed-case query matches identically.
        let mixed = cache
            .candidate_indices_for_query("ws", &files, b"QUANTUMhyperENGINE")
            .unwrap();
        assert_eq!(mixed, expected_hits);

        // Non-existent token prunes 100% of indexed files.
        let empty = cache
            .query_trigram_candidates("ws", &files, b"zzzz_nonexistent_token")
            .unwrap();
        assert!(empty.is_empty());

        // Updating a file and invalidating rebuilds the trigram index without stale results.
        let updated_body = b"pub fn worker_10() { let _ = QuantumHyperEngine::boot(); }\n";
        std::fs::write(&files[10].abs_path, updated_body).unwrap();
        files[10].size = updated_body.len() as u64;
        files[10].mtime_nanos = 9999;
        cache.invalidate_file("ws", &files[10].rel_display);

        let after_update = cache
            .query_trigram_candidates("ws", &files, b"QuantumHyperEngine")
            .unwrap();
        assert_eq!(after_update, vec![7, 10, 64, 142]);

        // Full workspace invalidation also clears and rebuilds cleanly.
        cache.invalidate_workspace("ws");
        let after_ws_inval = cache
            .query_trigram_candidates("ws", &files, b"QuantumHyperEngine")
            .unwrap();
        assert_eq!(after_ws_inval, vec![7, 10, 64, 142]);
    }

    #[test]
    fn trigram_index_preserves_unindexed_files_for_zero_false_negatives() {
        let mut idx = TrigramIndex::new(130, 42);
        idx.index_file(5, b"alpha beta gamma");
        idx.index_file(70, b"delta epsilon zeta");
        idx.mark_unindexed(129);

        let hits = idx.query_candidates(b"ALPHA").unwrap();
        assert_eq!(hits, vec![5, 129]);

        // Even when a trigram is absent from all indexed files, unindexed file 129 is preserved.
        let absent = idx.query_candidates(b"nonexistent").unwrap();
        assert_eq!(absent, vec![129]);
    }
}
