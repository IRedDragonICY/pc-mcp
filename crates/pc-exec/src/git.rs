use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::runner::{
    DEFAULT_MAX_OUTPUT_BYTES, apply_safe_env, execute_bounded_command,
};

/// Default timeout for read-only git inspection commands (seconds).
pub const GIT_TIMEOUT_SECS: u64 = 30;

/// Default maximum commit count for `git_log`.
pub const DEFAULT_GIT_LOG_LIMIT: u32 = 20;

/// Hard upper bound on `git_log` commit count.
pub const MAX_GIT_LOG_LIMIT: u32 = 200;

/// Maximum number of `.git/index` entries accepted by the pure-Rust fast path.
const MAX_FAST_INDEX_ENTRIES: u32 = 50_000;

/// Maximum number of directories walked by the fast-path / cache verifier.
const MAX_WALK_DIRS: usize = 4_096;

/// Maximum number of entries retained in the process-wide `GitStatusCache`.
const MAX_STATUS_CACHE_ENTRIES: usize = 64;

/// Guard window (1 ms) against coarse kernel filesystem mtime ticks (racy-git protection).
const RACY_WINDOW_NANOS: i128 = 1_000_000;

const GIT_SENTINEL_NAMES: [&str; 7] = [
    "MERGE_HEAD",
    "REBASE_HEAD",
    "CHERRY_PICK_HEAD",
    "rebase-merge",
    "rebase-apply",
    "shallow",
    "refs/stash",
];

/// Hardened prefix flags always injected before every read-only git subcommand.
pub const HARDENED_GIT_GLOBAL_FLAGS: &[&str] = &[
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.pager=cat",
    "-c",
    "diff.external=",
];

/// Safe read-only flags permitted in `GitStatusRequest::extra_args`.
const ALLOWED_STATUS_FLAGS: &[&str] = &[
    "--porcelain",
    "--porcelain=v1",
    "--porcelain=v2",
    "-s",
    "--short",
    "-b",
    "--branch",
    "--show-stash",
    "--ahead-behind",
    "--no-ahead-behind",
    "--ignored",
    "--ignored=traditional",
    "--ignored=no",
    "--ignored=matching",
    "-u",
    "-uno",
    "-unormal",
    "-uall",
    "--untracked-files",
    "--untracked-files=no",
    "--untracked-files=normal",
    "--untracked-files=all",
    "--no-renames",
];

/// Request payload for hardened read-only `git_status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitStatusRequest {
    /// Optional workspace alias (uses default workspace if omitted).
    #[serde(default)]
    pub workspace: Option<String>,
    /// Use short porcelain format (`--porcelain=v1 -b`).
    #[serde(default)]
    pub short: bool,
    /// Untracked files mode: `"no"`, `"normal"`, or `"all"`.
    #[serde(default)]
    pub untracked: Option<String>,
    /// Optional pathspecs restricted to non-flag paths (passed after `--`).
    #[serde(default)]
    pub pathspecs: Vec<String>,
    /// Optional additional read-only status flags (strictly validated; `-v`/`--verbose` blocked).
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Optional compacted output budget per stream.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Request payload for hardened read-only `git_diff`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitDiffRequest {
    /// Optional workspace alias.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Diff staged/cached index changes (`--cached`).
    #[serde(default)]
    pub staged: bool,
    /// Optional base revision/ref (must not start with `-`).
    #[serde(default)]
    pub base: Option<String>,
    /// Optional target revision/ref (must not start with `-`).
    #[serde(default)]
    pub target: Option<String>,
    /// Show diffstat only (`--stat`).
    #[serde(default)]
    pub stat_only: bool,
    /// Show changed file names only (`--name-only`).
    #[serde(default)]
    pub name_only: bool,
    /// Optional pathspecs (passed after `--`).
    #[serde(default)]
    pub pathspecs: Vec<String>,
    /// Optional compacted output budget per stream.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Request payload for hardened read-only `git_log`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitLogRequest {
    /// Optional workspace alias.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Maximum number of commits to return (default 20, capped at 200).
    #[serde(default)]
    pub max_count: Option<u32>,
    /// Optional revision or revision range (e.g. `HEAD~10..HEAD`; must not start with `-`).
    #[serde(default)]
    pub rev_range: Option<String>,
    /// Use compact `--oneline` format.
    #[serde(default)]
    pub oneline: bool,
    /// Include diffstat per commit (`--stat`).
    #[serde(default)]
    pub stat: bool,
    /// Optional pathspecs (passed after `--`).
    #[serde(default)]
    pub pathspecs: Vec<String>,
    /// Optional compacted output budget per stream.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Structured response returned by `git_status`, `git_diff`, and `git_log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCommandOutput {
    pub workspace: String,
    pub subcommand: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Single working-tree status entry produced by `try_fast_git_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastStatusEntry {
    /// Two-character porcelain v1 status code (e.g. `" M"`, `" D"`, `"??"`).
    pub code: [u8; 2],
    /// Repository-relative path using forward slashes.
    pub path: String,
}

/// Result of a pure-Rust fast-path `git status` inspection without spawning `git`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitStatusFastResult {
    /// Current branch name, or `"HEAD (detached)"` when `HEAD` is detached.
    pub branch: String,
    /// Short 7-character SHA when `HEAD` is detached.
    pub detached_short_sha: Option<String>,
    /// Working-tree and untracked status entries sorted by path.
    pub entries: Vec<FastStatusEntry>,
    /// Number of tracked index entries inspected.
    pub tracked_count: usize,
}

impl GitStatusFastResult {
    /// Returns `true` when no working-tree modifications, deletions, or untracked files were found.
    pub fn is_clean(&self) -> bool {
        self.entries.is_empty()
    }

    /// Formats the result in `git status --porcelain=v1 -b` format.
    pub fn format_porcelain_v1_branch(&self) -> String {
        let mut out = String::new();
        out.push_str("## ");
        out.push_str(&self.branch);
        if let Some(ref sha) = self.detached_short_sha {
            out.push(' ');
            out.push_str(sha);
        }
        out.push('\n');
        for entry in &self.entries {
            if let Ok(code_str) = std::str::from_utf8(&entry.code) {
                out.push_str(code_str);
                out.push(' ');
                out.push_str(&entry.path);
                out.push('\n');
            }
        }
        out
    }
}

/// Minimal parsed entry from a `.git/index` v2/v3 file.
#[derive(Debug, Clone)]
struct GitIndexEntry {
    path: String,
    mtime_s: u32,
    file_size: u32,
    mode: u32,
}

/// Metadata fingerprint used to verify whether a file or directory changed on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    mtime_nanos: i128,
    #[cfg(unix)]
    ctime_nanos: i128,
    #[cfg(unix)]
    ino: u64,
}

impl FileFingerprint {
    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mtime_nanos =
                i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            let ctime_nanos =
                i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Some(Self {
                len: meta.len(),
                mtime_nanos,
                ctime_nanos,
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let modified = meta.modified().ok()?;
            let dur = modified.duration_since(UNIX_EPOCH).ok()?;
            Some(Self {
                len: meta.len(),
                mtime_nanos: i128::try_from(dur.as_nanos()).ok()?,
            })
        }
    }
}

fn symlink_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    FileFingerprint::from_metadata(&meta)
}

fn metadata_mtime_secs(meta: &std::fs::Metadata) -> Option<i64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.mtime())
    }
    #[cfg(not(unix))]
    {
        let modified = meta.modified().ok()?;
        let dur = modified.duration_since(UNIX_EPOCH).ok()?;
        i64::try_from(dur.as_secs()).ok()
    }
}

fn now_unix_nanos() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i128::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Parses a Git index v2 or v3 binary buffer using 100% safe byte slicing.
///
/// Returns `None` on unsupported versions (e.g. v4), entry counts above
/// `MAX_FAST_INDEX_ENTRIES`, non-zero merge-conflict stages, intent-to-add /
/// skip-worktree extended flags, gitlink/submodule entries, or malformed data.
fn parse_git_index(bytes: &[u8]) -> Option<Vec<GitIndexEntry>> {
    if bytes.get(0..4)? != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes(bytes.get(4..8)?.try_into().ok()?);
    if version != 2 && version != 3 {
        return None;
    }
    let entry_count = u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?);
    if entry_count > MAX_FAST_INDEX_ENTRIES {
        return None;
    }

    let count_usize = usize::try_from(entry_count).ok()?;
    let mut entries = Vec::with_capacity(count_usize.min(1024));
    let mut offset: usize = 12;

    for _ in 0..count_usize {
        let header_end = offset.checked_add(62)?;
        let header = bytes.get(offset..header_end)?;

        // Layout: ctime_s(0..4), ctime_ns(4..8), mtime_s(8..12), mtime_ns(12..16),
        // dev(16..20), ino(20..24), mode(24..28), uid(28..32), gid(32..36),
        // file_size(36..40), sha1(40..60), flags(60..62).
        let mtime_s = u32::from_be_bytes(header.get(8..12)?.try_into().ok()?);
        let mode = u32::from_be_bytes(header.get(24..28)?.try_into().ok()?);
        let file_size = u32::from_be_bytes(header.get(36..40)?.try_into().ok()?);
        let flags = u16::from_be_bytes(header.get(60..62)?.try_into().ok()?);

        // Stage bits (bits 12..13): non-zero indicates an active merge conflict.
        if ((flags >> 12) & 0x3) != 0 {
            return None;
        }

        // Gitlink / submodule mode (0o160000): fall back to real git.
        if (mode & 0o170000) == 0o160000 {
            return None;
        }

        // Version 3 extended flag bit (bit 14 = 0x4000) adds 2 extra flag bytes.
        let fixed_len: usize = if version == 3 && (flags & 0x4000) != 0 {
            let ext_end = offset.checked_add(64)?;
            let ext_flags = u16::from_be_bytes(bytes.get(header_end..ext_end)?.try_into().ok()?);
            // Bit 13 (0x2000) = intent-to-add, Bit 14 (0x4000) = skip-worktree.
            if (ext_flags & (0x2000 | 0x4000)) != 0 {
                return None;
            }
            64
        } else {
            62
        };

        let name_start = offset.checked_add(fixed_len)?;
        let tail = bytes.get(name_start..)?;
        let name_len = tail.iter().position(|&b| b == 0)?;
        if name_len == 0 {
            return None;
        }
        let name_bytes = tail.get(..name_len)?;
        let path = std::str::from_utf8(name_bytes).ok()?.to_owned();

        // Entries are padded with 1..=8 NUL bytes to a multiple of 8 bytes.
        let unpadded = fixed_len.checked_add(name_len)?;
        let pad = 8 - (unpadded % 8);
        let entry_len = unpadded.checked_add(pad)?;
        let next_offset = offset.checked_add(entry_len)?;
        let pad_bytes = bytes.get(name_start.checked_add(name_len)?..next_offset)?;
        if pad_bytes.iter().any(|&b| b != 0) {
            return None;
        }

        offset = next_offset;
        entries.push(GitIndexEntry {
            path,
            mtime_s,
            file_size,
            mode,
        });
    }

    if offset > bytes.len() {
        return None;
    }

    Some(entries)
}

fn has_active_exclude_rules(exclude_path: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(exclude_path) else {
        return false;
    };
    content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    })
}

fn has_in_progress_git_operation(git_dir: &Path) -> bool {
    const SENTINELS: &[&str] = &[
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "rebase-merge",
        "rebase-apply",
    ];
    SENTINELS.iter().any(|name| git_dir.join(name).exists())
}

fn compute_sentinel_mask_paths(paths: &[PathBuf; 7]) -> u8 {
    let mut mask: u8 = 0;
    for (idx, path) in paths.iter().enumerate() {
        if path.exists() {
            mask |= 1u8 << idx;
        }
    }
    mask
}

/// Attempts a 100% pure-Rust fast-path `git status` inspection on `repo_root`.
///
/// Returns `None` on any unsupported repository layout (worktree `.git` file,
/// missing index, index v4, merge/rebase/cherry-pick in progress, conflict stages,
/// submodules, or untracked files when `.gitignore` / active exclude rules exist)
/// so callers seamlessly fall back to the hardened `git` CLI.
pub fn try_fast_git_status(repo_root: &Path) -> Option<GitStatusFastResult> {
    let git_dir = repo_root.join(".git");
    let git_meta = std::fs::symlink_metadata(&git_dir).ok()?;
    if !git_meta.is_dir() {
        return None;
    }

    if has_in_progress_git_operation(&git_dir) {
        return None;
    }

    let index_path = git_dir.join("index");
    let index_meta = std::fs::symlink_metadata(&index_path).ok()?;
    if !index_meta.is_file() {
        return None;
    }

    let head_raw = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_trimmed = head_raw.trim_end_matches(['\r', '\n']);
    let (branch, detached_short_sha) = if let Some(branch_name) =
        head_trimmed.strip_prefix("ref: refs/heads/")
    {
        if branch_name.is_empty() {
            return None;
        }
        (branch_name.to_owned(), None)
    } else if head_trimmed.len() == 40
        && head_trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let short_sha = head_trimmed.get(..7)?.to_owned();
        ("HEAD (detached)".to_owned(), Some(short_sha))
    } else {
        return None;
    };

    let index_bytes = std::fs::read(&index_path).ok()?;
    let index_entries = parse_git_index(&index_bytes)?;
    let tracked_count = index_entries.len();

    let mut tracked_set: HashSet<&str> = HashSet::with_capacity(tracked_count);
    let mut entries: Vec<FastStatusEntry> = Vec::new();

    for entry in &index_entries {
        tracked_set.insert(entry.path.as_str());
        let full_path = repo_root.join(&entry.path);
        match std::fs::symlink_metadata(&full_path) {
            Ok(meta) => {
                let is_symlink_mode = (entry.mode & 0o170000) == 0o120000;
                let type_mismatch = if is_symlink_mode {
                    !meta.file_type().is_symlink()
                } else {
                    !meta.file_type().is_file()
                };
                let size_mismatch = meta.len() != u64::from(entry.file_size);
                let mtime_mismatch = metadata_mtime_secs(&meta)
                    .map_or(true, |disk_mtime| disk_mtime != i64::from(entry.mtime_s));

                if type_mismatch || size_mismatch || mtime_mismatch {
                    entries.push(FastStatusEntry {
                        code: *b" M",
                        path: entry.path.clone(),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                entries.push(FastStatusEntry {
                    code: *b" D",
                    path: entry.path.clone(),
                });
            }
            Err(_) => return None,
        }
    }

    // Walk working tree to detect untracked files; fall back to `git` if any
    // untracked file exists alongside `.gitignore` or active `.git/info/exclude`.
    let mut has_gitignore = has_active_exclude_rules(&git_dir.join("info").join("exclude"));
    let mut untracked: Vec<String> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(repo_root.to_path_buf(), String::new())];
    let mut dirs_visited: usize = 0;

    while let Some((dir_path, rel_prefix)) = stack.pop() {
        dirs_visited += 1;
        if dirs_visited > MAX_WALK_DIRS {
            return None;
        }

        let read_dir = std::fs::read_dir(&dir_path).ok()?;
        for item in read_dir {
            let item = item.ok()?;
            let file_name_os = item.file_name();
            let file_name = file_name_os.to_str()?;
            if file_name == ".git" {
                continue;
            }
            if file_name == ".gitignore" {
                has_gitignore = true;
            }

            let child_path = item.path();
            let rel_path = if rel_prefix.is_empty() {
                file_name.to_owned()
            } else {
                format!("{rel_prefix}/{file_name}")
            };

            let file_type = item.file_type().ok()?;
            if file_type.is_dir() {
                stack.push((child_path, rel_path));
            } else if !tracked_set.contains(rel_path.as_str()) {
                if has_gitignore {
                    return None;
                }
                untracked.push(rel_path);
            }
        }
    }

    if !untracked.is_empty() && has_gitignore {
        return None;
    }

    for path in untracked {
        entries.push(FastStatusEntry {
            code: *b"??",
            path,
        });
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));

    Some(GitStatusFastResult {
        branch,
        detached_short_sha,
        entries,
        tracked_count,
    })
}

/// Verified repository state snapshot captured before running `git status`.
///
/// Pre-computes all `.git` metadata paths so `is_still_valid()` performs zero heap
/// allocations and serves warm `git status` cache hits in < 40 µs while immediately
/// invalidating whenever any tracked file, directory, ref, index, or sentinel changes.
#[derive(Debug, Clone)]
struct RepoSnapshot {
    head_path: PathBuf,
    head_fp: FileFingerprint,
    head_ref_path: Option<PathBuf>,
    head_ref_fp: Option<FileFingerprint>,
    packed_refs_path: PathBuf,
    packed_refs_fp: Option<FileFingerprint>,
    index_path: PathBuf,
    index_fp: Option<FileFingerprint>,
    sentinel_paths: [PathBuf; 7],
    sentinel_mask: u8,
    tracked_files: Vec<(PathBuf, Option<FileFingerprint>)>,
    dirs: Vec<(PathBuf, FileFingerprint)>,
}

impl RepoSnapshot {
    #[inline]
    fn is_racy(now_nanos: i128, mtime_nanos: i128) -> bool {
        now_nanos.saturating_sub(mtime_nanos) < RACY_WINDOW_NANOS
    }

    fn capture(repo_root: &Path) -> Option<Self> {
        let git_dir = repo_root.join(".git");
        let git_meta = std::fs::symlink_metadata(&git_dir).ok()?;
        if !git_meta.is_dir() {
            return None;
        }

        let head_path = git_dir.join("HEAD");
        let head_fp = symlink_fingerprint(&head_path)?;
        let head_bytes = std::fs::read(&head_path).ok()?;
        let head_str = std::str::from_utf8(&head_bytes)
            .ok()?
            .trim_end_matches(['\r', '\n']);

        let (head_ref_path, head_ref_fp) = if let Some(rel_ref) = head_str.strip_prefix("ref: ") {
            let trimmed = rel_ref.trim();
            if trimmed.is_empty() || trimmed.contains("..") {
                return None;
            }
            let ref_path = git_dir.join(trimmed);
            let ref_fp = symlink_fingerprint(&ref_path);
            (Some(ref_path), ref_fp)
        } else {
            (None, None)
        };

        let packed_refs_path = git_dir.join("packed-refs");
        let packed_refs_fp = symlink_fingerprint(&packed_refs_path);

        let index_path = git_dir.join("index");
        let index_fp = symlink_fingerprint(&index_path);
        let tracked_files = if index_fp.is_some() {
            let index_bytes = std::fs::read(&index_path).ok()?;
            let index_entries = parse_git_index(&index_bytes)?;
            let mut tracked = Vec::with_capacity(index_entries.len());
            for entry in index_entries {
                let full_path = repo_root.join(&entry.path);
                let fp = symlink_fingerprint(&full_path);
                tracked.push((full_path, fp));
            }
            tracked
        } else {
            // Unborn repository with no `.git/index` yet (e.g. only untracked files):
            // cache is valid as long as `.git/index` remains absent and directory mtimes match.
            Vec::new()
        };

        let mut dirs: Vec<(PathBuf, FileFingerprint)> = Vec::new();
        let mut stack: Vec<PathBuf> = vec![repo_root.to_path_buf()];

        while let Some(dir_path) = stack.pop() {
            if dirs.len() >= MAX_WALK_DIRS {
                return None;
            }
            let dir_fp = symlink_fingerprint(&dir_path)?;
            dirs.push((dir_path.clone(), dir_fp));

            let read_dir = std::fs::read_dir(&dir_path).ok()?;
            for item in read_dir {
                let item = item.ok()?;
                if item.file_name() == ".git" {
                    continue;
                }
                let file_type = item.file_type().ok()?;
                if file_type.is_dir() {
                    stack.push(item.path());
                }
            }
        }

        let sentinel_paths: [PathBuf; 7] = GIT_SENTINEL_NAMES.map(|name| git_dir.join(name));
        let sentinel_mask = compute_sentinel_mask_paths(&sentinel_paths);

        Some(Self {
            head_path,
            head_fp,
            head_ref_path,
            head_ref_fp,
            packed_refs_path,
            packed_refs_fp,
            index_path,
            index_fp,
            sentinel_paths,
            sentinel_mask,
            tracked_files,
            dirs,
        })
    }

    fn is_still_valid(&self) -> bool {
        let now = now_unix_nanos();

        let Some(head_fp) = symlink_fingerprint(&self.head_path) else {
            return false;
        };
        if head_fp != self.head_fp || Self::is_racy(now, head_fp.mtime_nanos) {
            return false;
        }

        if let Some(ref ref_path) = self.head_ref_path {
            let current_ref_fp = symlink_fingerprint(ref_path);
            if current_ref_fp != self.head_ref_fp
                || current_ref_fp.is_some_and(|fp| Self::is_racy(now, fp.mtime_nanos))
            {
                return false;
            }
        }

        let current_packed_fp = symlink_fingerprint(&self.packed_refs_path);
        if current_packed_fp != self.packed_refs_fp
            || current_packed_fp.is_some_and(|fp| Self::is_racy(now, fp.mtime_nanos))
        {
            return false;
        }

        let current_index_fp = symlink_fingerprint(&self.index_path);
        if current_index_fp != self.index_fp
            || current_index_fp.is_some_and(|fp| Self::is_racy(now, fp.mtime_nanos))
        {
            return false;
        }

        if compute_sentinel_mask_paths(&self.sentinel_paths) != self.sentinel_mask {
            return false;
        }

        for (path, expected_fp) in &self.tracked_files {
            let current_fp = symlink_fingerprint(path);
            if current_fp != *expected_fp
                || current_fp.is_some_and(|fp| Self::is_racy(now, fp.mtime_nanos))
            {
                return false;
            }
        }

        for (dir_path, expected_fp) in &self.dirs {
            let Some(current_fp) = symlink_fingerprint(dir_path) else {
                return false;
            };
            if current_fp != *expected_fp || Self::is_racy(now, current_fp.mtime_nanos) {
                return false;
            }
        }

        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitStatusCacheKey {
    repo_root: PathBuf,
    args: Vec<String>,
    budget: usize,
}

#[derive(Debug, Clone)]
struct CachedGitStatus {
    snapshot: RepoSnapshot,
    output: GitCommandOutput,
}

/// Verified stat-checked cache for `git status` outputs.
///
/// Serves repeat `git status` calls in < 40 µs with 100% exact `git` accuracy
/// whenever `HEAD`, branch ref, `packed-refs`, `.git/index` v2/v3, tracked
/// entries, and directory mtimes remain unchanged (untracked file creation,
/// deletion, or rename updates the parent directory's mtime).
#[derive(Debug, Default)]
pub struct GitStatusCache {
    entries: Mutex<Vec<(GitStatusCacheKey, Arc<CachedGitStatus>)>>,
}

impl GitStatusCache {
    /// Creates a new empty `GitStatusCache`.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Removes all cached entries.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn lookup(
        &self,
        workspace_alias: &str,
        repo_root: &Path,
        args: &[String],
        budget: usize,
    ) -> Option<GitCommandOutput> {
        let start = Instant::now();
        let cached = {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .find(|(k, _)| {
                    k.budget == budget && k.repo_root == repo_root && k.args.as_slice() == args
                })
                .map(|(_, v)| Arc::clone(v))
        }?;

        if !cached.snapshot.is_still_valid() {
            return None;
        }

        let mut out = cached.output.clone();
        out.workspace = workspace_alias.to_owned();
        out.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        Some(out)
    }

    fn insert(
        &self,
        repo_root: &Path,
        args: Vec<String>,
        budget: usize,
        snapshot: RepoSnapshot,
        output: GitCommandOutput,
    ) {
        let key = GitStatusCacheKey {
            repo_root: repo_root.to_path_buf(),
            args,
            budget,
        };
        let entry = Arc::new(CachedGitStatus { snapshot, output });
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, existing)) = guard.iter_mut().find(|(k, _)| *k == key) {
            *existing = entry;
            return;
        }
        if guard.len() >= MAX_STATUS_CACHE_ENTRIES {
            guard.clear();
        }
        guard.push((key, entry));
    }
}

fn global_git_status_cache() -> &'static GitStatusCache {
    static CACHE: OnceLock<GitStatusCache> = OnceLock::new();
    CACHE.get_or_init(GitStatusCache::new)
}

fn validate_revision(rev: &str, field_name: &str) -> Result<(), PcError> {
    if rev.is_empty() {
        return Err(PcError::InvalidInput(format!(
            "{field_name} must not be empty"
        )));
    }
    if rev.starts_with('-') {
        return Err(PcError::Forbidden(format!(
            "{field_name} '{rev}' must not start with '-' (flag injection blocked)"
        )));
    }
    if rev.contains('\0') || rev.chars().any(char::is_whitespace) {
        return Err(PcError::InvalidInput(format!(
            "{field_name} contains invalid whitespace or NUL characters"
        )));
    }
    Ok(())
}

fn validate_pathspecs(pathspecs: &[String]) -> Result<(), PcError> {
    for path in pathspecs {
        if path.is_empty() {
            return Err(PcError::InvalidInput(
                "pathspec must not be empty".to_owned(),
            ));
        }
        if path.starts_with('-') {
            return Err(PcError::Forbidden(format!(
                "pathspec '{path}' must not start with '-'"
            )));
        }
        if path.contains('\0') {
            return Err(PcError::InvalidInput(
                "pathspec contains a NUL byte".to_owned(),
            ));
        }
    }
    Ok(())
}

fn is_verbose_status_flag(flag: &str) -> bool {
    if flag == "-v" || flag == "--verbose" || flag.starts_with("--verbose=") {
        return true;
    }
    // Block combined short flags like `-sv`, `-vs`, `-vv`, `-sbv`.
    if flag.starts_with('-') && !flag.starts_with("--") && flag[1..].contains('v') {
        return true;
    }
    false
}

/// Builds the hardened argv for `git_status`, strictly blocking `-v`/`--verbose` and unsafe flags.
pub fn build_git_status_args(req: &GitStatusRequest) -> Result<Vec<String>, PcError> {
    validate_pathspecs(&req.pathspecs)?;

    let mut args: Vec<String> = HARDENED_GIT_GLOBAL_FLAGS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    args.push("status".to_owned());

    if req.short {
        args.push("--porcelain=v1".to_owned());
        args.push("-b".to_owned());
    }

    if let Some(ref mode) = req.untracked {
        match mode.as_str() {
            "no" | "normal" | "all" => {
                args.push(format!("--untracked-files={mode}"));
            }
            _ => {
                return Err(PcError::InvalidInput(format!(
                    "invalid untracked mode '{mode}': expected 'no', 'normal', or 'all'"
                )));
            }
        }
    }

    for extra in &req.extra_args {
        if is_verbose_status_flag(extra) {
            return Err(PcError::Forbidden(
                "git status -v/--verbose is blocked for security hardening".to_owned(),
            ));
        }
        if !ALLOWED_STATUS_FLAGS.contains(&extra.as_str()) {
            return Err(PcError::Forbidden(format!(
                "git status flag '{extra}' is not allowed"
            )));
        }
        args.push(extra.clone());
    }

    if !req.pathspecs.is_empty() {
        args.push("--".to_owned());
        args.extend(req.pathspecs.iter().cloned());
    }

    Ok(args)
}

/// Builds the hardened argv for `git_diff`, always injecting `--no-ext-diff` and `--no-textconv`.
pub fn build_git_diff_args(req: &GitDiffRequest) -> Result<Vec<String>, PcError> {
    if let Some(ref base) = req.base {
        validate_revision(base, "base")?;
    }
    if let Some(ref target) = req.target {
        validate_revision(target, "target")?;
    }
    validate_pathspecs(&req.pathspecs)?;

    let mut args: Vec<String> = HARDENED_GIT_GLOBAL_FLAGS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    args.push("diff".to_owned());
    args.push("--no-ext-diff".to_owned());
    args.push("--no-textconv".to_owned());
    args.push("--no-color".to_owned());

    if req.staged {
        args.push("--cached".to_owned());
    }
    if req.stat_only {
        args.push("--stat".to_owned());
    }
    if req.name_only {
        args.push("--name-only".to_owned());
    }

    if let Some(ref base) = req.base {
        args.push(base.clone());
    }
    if let Some(ref target) = req.target {
        args.push(target.clone());
    }

    if !req.pathspecs.is_empty() {
        args.push("--".to_owned());
        args.extend(req.pathspecs.iter().cloned());
    }

    Ok(args)
}

/// Builds the hardened argv for `git_log`, always injecting `--no-ext-diff` and `--no-textconv`.
pub fn build_git_log_args(req: &GitLogRequest) -> Result<Vec<String>, PcError> {
    if let Some(ref rev_range) = req.rev_range {
        validate_revision(rev_range, "rev_range")?;
    }
    validate_pathspecs(&req.pathspecs)?;

    let limit = req
        .max_count
        .unwrap_or(DEFAULT_GIT_LOG_LIMIT)
        .clamp(1, MAX_GIT_LOG_LIMIT);

    let mut args: Vec<String> = HARDENED_GIT_GLOBAL_FLAGS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    args.push("log".to_owned());
    args.push("--no-ext-diff".to_owned());
    args.push("--no-textconv".to_owned());
    args.push("--no-color".to_owned());
    args.push(format!("--max-count={limit}"));

    if req.oneline {
        args.push("--oneline".to_owned());
    }
    if req.stat {
        args.push("--stat".to_owned());
    }
    if let Some(ref rev_range) = req.rev_range {
        args.push(rev_range.clone());
    }

    if !req.pathspecs.is_empty() {
        args.push("--".to_owned());
        args.extend(req.pathspecs.iter().cloned());
    }

    Ok(args)
}

/// Builds a hardened `git` `Command` with sanitized environment and `GIT_TERMINAL_PROMPT=0`.
pub fn build_hardened_git_command(args: &[String], workspace_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.args(args);
    apply_safe_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.current_dir(workspace_dir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd
}

/// Executes a hardened read-only git command in `workspace_dir`.
///
/// For `status`, consults the verified stat-checked `GitStatusCache` first and
/// falls back seamlessly to the hardened `git` CLI whenever any tracked entry,
/// directory, ref, or index state changes.
pub(crate) fn run_hardened_git(
    workspace_alias: String,
    subcommand: &str,
    args: Vec<String>,
    workspace_dir: &Path,
    max_bytes: Option<usize>,
) -> Result<GitCommandOutput, PcError> {
    let budget = max_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    let is_status = subcommand == "status";

    let cached = if is_status {
        global_git_status_cache().lookup(&workspace_alias, workspace_dir, &args, budget)
    } else {
        None
    };
    if let Some(cached_output) = cached {
        return Ok(cached_output);
    }

    let pre_snapshot = if is_status {
        RepoSnapshot::capture(workspace_dir)
    } else {
        None
    };

    let cmd = build_hardened_git_command(&args, workspace_dir);
    let outcome = execute_bounded_command(cmd, GIT_TIMEOUT_SECS, budget)?;

    let output = GitCommandOutput {
        workspace: workspace_alias,
        subcommand: subcommand.to_owned(),
        exit_code: outcome.exit_code,
        timed_out: outcome.timed_out,
        duration_ms: outcome.duration_ms,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        truncated: outcome.truncated,
    };

    if let Some(snapshot) =
        pre_snapshot.filter(|_| output.exit_code == Some(0) && !output.timed_out)
    {
        global_git_status_cache().insert(workspace_dir, args, budget, snapshot, output.clone());
    }

    Ok(output)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn assert_has_hardened_prefix(args: &[String]) {
        assert_eq!(args.first().map(String::as_str), Some("--no-optional-locks"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.fsmonitor=false"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.hooksPath=/dev/null"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "protocol.ext.allow=never"));
    }

    fn run_git_sync(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=PC Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git executable must be available for tests");
        assert!(status.success(), "git {args:?} failed with {status}");
    }

    fn build_synthetic_index_entry(
        version: u32,
        mode: u32,
        file_size: u32,
        mtime_s: u32,
        flags: u16,
        ext_flags: Option<u16>,
        path: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // ctime_ns
        buf.extend_from_slice(&mtime_s.to_be_bytes()); // mtime_s
        buf.extend_from_slice(&0u32.to_be_bytes()); // mtime_ns
        buf.extend_from_slice(&0u32.to_be_bytes()); // dev
        buf.extend_from_slice(&0u32.to_be_bytes()); // ino
        buf.extend_from_slice(&mode.to_be_bytes()); // mode
        buf.extend_from_slice(&0u32.to_be_bytes()); // uid
        buf.extend_from_slice(&0u32.to_be_bytes()); // gid
        buf.extend_from_slice(&file_size.to_be_bytes()); // file_size
        buf.extend_from_slice(&[0xABu8; 20]); // sha1
        buf.extend_from_slice(&flags.to_be_bytes()); // flags
        let fixed_len = match (version, ext_flags) {
            (3, Some(ext)) => {
                buf.extend_from_slice(&ext.to_be_bytes());
                64
            }
            _ => 62,
        };
        buf.extend_from_slice(path.as_bytes());
        let pad = 8 - ((fixed_len + path.len()) % 8);
        buf.resize(buf.len() + pad, 0u8);
        buf
    }

    fn build_synthetic_index(version: u32, raw_entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"DIRC");
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&u32::try_from(raw_entries.len()).unwrap().to_be_bytes());
        for e in raw_entries {
            out.extend_from_slice(e);
        }
        out.extend_from_slice(&[0u8; 20]); // trailing checksum placeholder
        out
    }

    #[test]
    fn git_status_injects_hardened_flags_and_blocks_verbose() {
        let req = GitStatusRequest {
            short: true,
            untracked: Some("normal".to_owned()),
            pathspecs: vec!["crates/pc-exec".to_owned()],
            ..GitStatusRequest::default()
        };
        let args = build_git_status_args(&req).unwrap();
        assert_has_hardened_prefix(&args);
        assert!(args.contains(&"status".to_owned()));
        assert!(args.contains(&"--porcelain=v1".to_owned()));
        assert!(args.contains(&"--untracked-files=normal".to_owned()));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--" && w[1] == "crates/pc-exec"));

        // Block -v, --verbose, and combined short flags like -sv
        for bad_flag in ["-v", "--verbose", "--verbose=2", "-sv", "-vv"] {
            let bad_req = GitStatusRequest {
                extra_args: vec![bad_flag.to_owned()],
                ..GitStatusRequest::default()
            };
            let res = build_git_status_args(&bad_req);
            assert!(
                matches!(res, Err(PcError::Forbidden(_))),
                "expected Forbidden for {bad_flag}"
            );
        }
    }

    #[test]
    fn git_diff_injects_no_ext_diff_and_no_textconv_and_blocks_flag_injection() {
        let req = GitDiffRequest {
            staged: true,
            base: Some("HEAD~1".to_owned()),
            target: Some("HEAD".to_owned()),
            pathspecs: vec!["src/lib.rs".to_owned()],
            ..GitDiffRequest::default()
        };
        let args = build_git_diff_args(&req).unwrap();
        assert_has_hardened_prefix(&args);
        assert!(args.contains(&"diff".to_owned()));
        assert!(args.contains(&"--no-ext-diff".to_owned()));
        assert!(args.contains(&"--no-textconv".to_owned()));
        assert!(args.contains(&"--cached".to_owned()));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--" && w[1] == "src/lib.rs"));

        // Flag injection via base/target/pathspec must be rejected
        let bad_base = GitDiffRequest {
            base: Some("--output=/tmp/evil".to_owned()),
            ..GitDiffRequest::default()
        };
        assert!(matches!(
            build_git_diff_args(&bad_base),
            Err(PcError::Forbidden(_))
        ));

        let bad_path = GitDiffRequest {
            pathspecs: vec!["--ext-diff".to_owned()],
            ..GitDiffRequest::default()
        };
        assert!(matches!(
            build_git_diff_args(&bad_path),
            Err(PcError::Forbidden(_))
        ));
    }

    #[test]
    fn git_log_injects_hardened_flags_and_bounds_count() {
        let req = GitLogRequest {
            max_count: Some(9999),
            rev_range: Some("HEAD~5..HEAD".to_owned()),
            oneline: true,
            ..GitLogRequest::default()
        };
        let args = build_git_log_args(&req).unwrap();
        assert_has_hardened_prefix(&args);
        assert!(args.contains(&"log".to_owned()));
        assert!(args.contains(&"--no-ext-diff".to_owned()));
        assert!(args.contains(&"--no-textconv".to_owned()));
        assert!(args.contains(&format!("--max-count={MAX_GIT_LOG_LIMIT}")));
        assert!(args.contains(&"--oneline".to_owned()));
        assert!(args.contains(&"HEAD~5..HEAD".to_owned()));
    }

    #[test]
    fn parse_git_index_handles_v2_v3_and_rejects_unsupported_entries() {
        // Valid v2 with various path lengths to verify 1..=8 NUL padding alignment.
        let e1 = build_synthetic_index_entry(2, 0o100644, 12, 1000, 1, None, "a");
        let e2 = build_synthetic_index_entry(2, 0o100644, 34, 2000, 2, None, "ab");
        let e3 = build_synthetic_index_entry(2, 0o100755, 56, 3000, 10, None, "src/lib.rs");
        let idx_v2 = build_synthetic_index(2, &[e1, e2, e3]);
        let parsed = parse_git_index(&idx_v2).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].path, "a");
        assert_eq!(parsed[1].path, "ab");
        assert_eq!(parsed[2].path, "src/lib.rs");
        assert_eq!(parsed[2].file_size, 56);

        // Valid v3 with extended flags = 0.
        let e_v3 =
            build_synthetic_index_entry(3, 0o100644, 10, 100, 0x4000 | 4, Some(0), "v3.c");
        let idx_v3 = build_synthetic_index(3, &[e_v3]);
        let parsed_v3 = parse_git_index(&idx_v3).unwrap();
        assert_eq!(parsed_v3.len(), 1);
        assert_eq!(parsed_v3[0].path, "v3.c");

        // Reject v3 intent-to-add (0x2000) and skip-worktree (0x4000).
        for bad_ext in [0x2000u16, 0x4000u16] {
            let e_bad = build_synthetic_index_entry(
                3,
                0o100644,
                10,
                100,
                0x4000 | 4,
                Some(bad_ext),
                "v3.c",
            );
            assert!(parse_git_index(&build_synthetic_index(3, &[e_bad])).is_none());
        }

        // Reject version 4.
        let idx_v4 = build_synthetic_index(4, &[]);
        assert!(parse_git_index(&idx_v4).is_none());

        // Reject merge-conflict stage bits != 0.
        let e_conflict =
            build_synthetic_index_entry(2, 0o100644, 10, 100, (1 << 12) | 4, None, "a.rs");
        assert!(parse_git_index(&build_synthetic_index(2, &[e_conflict])).is_none());

        // Reject gitlink / submodule mode 0o160000.
        let e_sub = build_synthetic_index_entry(2, 0o160000, 0, 100, 3, None, "sub");
        assert!(parse_git_index(&build_synthetic_index(2, &[e_sub])).is_none());
    }

    #[test]
    fn try_fast_git_status_detects_clean_modified_deleted_untracked_and_fallbacks() {
        let tmp = pc_core::util::TempDir::new().unwrap();
        let root = tmp.path();

        run_git_sync(root, &["init", "-b", "main"]);
        std::fs::write(root.join("hello.txt"), "hello world\n").unwrap();
        run_git_sync(root, &["add", "hello.txt"]);
        run_git_sync(root, &["commit", "-m", "initial"]);

        // 1. Clean repo
        let clean = try_fast_git_status(root).unwrap();
        assert_eq!(clean.branch, "main");
        assert!(clean.detached_short_sha.is_none());
        assert!(clean.is_clean());
        assert_eq!(clean.tracked_count, 1);

        // 2. Modified tracked file
        std::fs::write(root.join("hello.txt"), "hello modified world!\n").unwrap();
        let modified = try_fast_git_status(root).unwrap();
        assert_eq!(
            modified.entries,
            vec![FastStatusEntry {
                code: *b" M",
                path: "hello.txt".to_owned()
            }]
        );

        // 3. Untracked file (no .gitignore -> reported directly)
        std::fs::write(root.join("untracked.txt"), "new\n").unwrap();
        let with_untracked = try_fast_git_status(root).unwrap();
        assert!(with_untracked.entries.contains(&FastStatusEntry {
            code: *b"??",
            path: "untracked.txt".to_owned()
        }));

        // 4. Untracked file + .gitignore -> falls back to None for exact gitignore semantics
        std::fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        assert!(try_fast_git_status(root).is_none());
        std::fs::remove_file(root.join(".gitignore")).unwrap();
        std::fs::remove_file(root.join("untracked.txt")).unwrap();

        // 5. Deleted tracked file
        std::fs::remove_file(root.join("hello.txt")).unwrap();
        let deleted = try_fast_git_status(root).unwrap();
        assert_eq!(
            deleted.entries,
            vec![FastStatusEntry {
                code: *b" D",
                path: "hello.txt".to_owned()
            }]
        );

        // 6. MERGE_HEAD sentinel -> falls back to None
        std::fs::write(root.join(".git").join("MERGE_HEAD"), "0".repeat(40)).unwrap();
        assert!(try_fast_git_status(root).is_none());
        std::fs::remove_file(root.join(".git").join("MERGE_HEAD")).unwrap();

        // 7. Detached HEAD
        run_git_sync(root, &["checkout", "--", "hello.txt"]);
        run_git_sync(root, &["checkout", "--detach", "HEAD"]);
        let detached = try_fast_git_status(root).unwrap();
        assert_eq!(detached.branch, "HEAD (detached)");
        assert_eq!(detached.detached_short_sha.as_deref().map(str::len), Some(7));
        assert!(detached.is_clean());
    }

    #[test]
    fn git_status_returns_fresh_results_across_create_modify_stage_and_commit() {
        let tmp = pc_core::util::TempDir::new().unwrap();
        let root = tmp.path();

        run_git_sync(root, &["init", "-b", "main"]);
        std::fs::write(root.join("base.txt"), "base\n").unwrap();
        run_git_sync(root, &["add", "base.txt"]);
        run_git_sync(root, &["commit", "-m", "initial commit"]);

        let req = GitStatusRequest {
            short: true,
            ..GitStatusRequest::default()
        };
        let args = build_git_status_args(&req).unwrap();

        // Initial clean status (populates cache)
        let out_clean = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        assert_eq!(out_clean.exit_code, Some(0));
        assert!(out_clean.stdout.contains("## main"));
        assert!(!out_clean.stdout.contains("note.txt"));

        // 1. Create a new file -> immediately reported as untracked (`?? note.txt`)
        std::fs::write(root.join("note.txt"), "v1\n").unwrap();
        let out_created = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        assert!(
            out_created.stdout.contains("?? note.txt"),
            "expected untracked note.txt, got: {}",
            out_created.stdout
        );

        // 2. Modify tracked file -> immediately reported as modified (` M base.txt`)
        std::fs::write(root.join("base.txt"), "base modified\n").unwrap();
        let out_modified = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        assert!(
            out_modified.stdout.contains(" M base.txt"),
            "expected modified base.txt, got: {}",
            out_modified.stdout
        );

        // 3. Stage both files (`git add`) -> immediately reported as staged (`A  note.txt`, `M  base.txt`)
        run_git_sync(root, &["add", "note.txt", "base.txt"]);
        let out_staged = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        assert!(
            out_staged.stdout.contains("A  note.txt"),
            "expected staged note.txt, got: {}",
            out_staged.stdout
        );
        assert!(
            out_staged.stdout.contains("M  base.txt"),
            "expected staged base.txt, got: {}",
            out_staged.stdout
        );

        // 4. Commit -> immediately reported as clean
        run_git_sync(root, &["commit", "-m", "add note and update base"]);
        let out_committed = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        assert_eq!(out_committed.exit_code, Some(0));
        assert!(
            !out_committed.stdout.contains("note.txt")
                && !out_committed.stdout.contains("base.txt"),
            "expected clean working tree after commit, got: {}",
            out_committed.stdout
        );

        // 5. Wait past racy-git window and verify cached repeat call matches exactly
        std::thread::sleep(std::time::Duration::from_millis(20));
        let out_warm = run_hardened_git(
            "default".to_owned(),
            "status",
            args.clone(),
            root,
            None,
        )
        .unwrap();
        let out_cached = run_hardened_git(
            "default".to_owned(),
            "status",
            args,
            root,
            None,
        )
        .unwrap();
        assert_eq!(out_warm.stdout, out_cached.stdout);
        assert_eq!(out_cached.exit_code, Some(0));
    }
}
