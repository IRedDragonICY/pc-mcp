#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::jail::WorkspaceJail;
use crate::secrets::SecretGuard;
use crate::FileIndex;

const DEFAULT_MAX_RESULTS: usize = 200;
const HARD_MAX_RESULTS: usize = 2_000;
const HARD_MAX_COLLECT: usize = 8_000;
const MAX_PATTERN_BYTES: usize = 2048;
const MAX_BRACE_EXPANSIONS: usize = 1024;

/// Request payload for bounded, `.gitignore`-aware workspace file globbing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobRequest {
    #[serde(default, alias = "mount")]
    pub workspace: String,
    pub pattern: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub max_results: Option<usize>,
    #[serde(default)]
    pub sort_by_mtime: bool,
    #[serde(default)]
    pub include_hidden: bool,
}

/// A single matched file entry returned by `run_glob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobEntry {
    pub path: String,
    pub bytes: u64,
    pub modified_epoch: u64,
}

/// Bounded glob search results with truncation and scan accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobResponse {
    pub mount: String,
    pub pattern: String,
    pub entries: Vec<GlobEntry>,
    pub truncated: bool,
    pub files_scanned: usize,
}

#[derive(Debug, Clone, Copy)]
enum GlobToken<'a> {
    Literal(char),
    AnyChar,
    Star,
    DoubleStar,
    DoubleStarSlash,
    CharClass { negated: bool, raw: &'a str },
}

/// Fast, zero-dependency path glob matcher supporting:
/// - `*` (zero or more non-`/` characters)
/// - `**` (zero or more path segments including `/`)
/// - `?` (single non-`/` character)
/// - `[abc]`, `[a-z]`, `[!abc]` / `[^abc]` character classes
/// - `{a,b,c}` brace alternation (including nested alternatives)
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let mut budget = MAX_BRACE_EXPANSIONS;
    glob_match_braces(pattern, text, &mut budget)
}

fn glob_match_braces(pattern: &str, text: &str, budget: &mut usize) -> bool {
    if !pattern.as_bytes().contains(&b'{') {
        return glob_match_no_braces(pattern, text);
    }

    if let Some((start, end, parts)) = find_first_brace_group(pattern) {
        let prefix = &pattern[..start];
        let suffix = &pattern[end + 1..];
        let mut candidate = String::with_capacity(pattern.len());

        for part in parts {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;

            candidate.clear();
            candidate.push_str(prefix);
            candidate.push_str(part);
            candidate.push_str(suffix);

            if glob_match_braces(&candidate, text, budget) {
                return true;
            }
        }
        return false;
    }

    glob_match_no_braces(pattern, text)
}

fn find_first_brace_group(pattern: &str) -> Option<(usize, usize, Vec<&str>)> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut in_class = false;
    let mut class_first = false;
    let mut open_idx = None;

    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if let Some(next_ch) = pattern[i..].chars().next() {
                i += next_ch.len_utf8();
            }
            class_first = false;
            continue;
        }
        if in_class {
            if b == b']' && !class_first {
                in_class = false;
            }
            class_first = false;
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            if i < len && (bytes[i] == b'!' || bytes[i] == b'^') {
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            open_idx = Some(i);
            break;
        }
        i += 1;
    }

    let start = open_idx?;
    let mut depth = 1usize;
    let mut j = start + 1;
    let mut part_start = j;
    let mut parts = Vec::new();
    in_class = false;
    class_first = false;

    while j < len {
        let b = bytes[j];
        if b == b'\\' {
            j += 1;
            if let Some(next_ch) = pattern[j..].chars().next() {
                j += next_ch.len_utf8();
            }
            class_first = false;
            continue;
        }
        if in_class {
            if b == b']' && !class_first {
                in_class = false;
            }
            class_first = false;
            j += 1;
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_first = true;
                j += 1;
                if j < len && (bytes[j] == b'!' || bytes[j] == b'^') {
                    j += 1;
                }
                continue;
            }
            b'{' => {
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    parts.push(&pattern[part_start..j]);
                    return Some((start, j, parts));
                }
            }
            b',' if depth == 1 => {
                parts.push(&pattern[part_start..j]);
                part_start = j + 1;
            }
            _ => {}
        }
        j += 1;
    }

    None
}

fn glob_match_no_braces(pattern: &str, text: &str) -> bool {
    let tokens = parse_glob_tokens(pattern);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();

    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;

    for token in tokens {
        next.fill(false);
        let mut any = false;

        match token {
            GlobToken::Literal(expected) => {
                for j in 0..n {
                    if dp[j] && chars[j] == expected {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::AnyChar => {
                for j in 0..n {
                    if dp[j] && chars[j] != '/' {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::CharClass { negated, raw } => {
                for j in 0..n {
                    if dp[j] && chars[j] != '/' && match_char_class(raw, negated, chars[j]) {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::Star => {
                let mut active = false;
                for j in 0..=n {
                    if dp[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                        any = true;
                    }
                    if j < n && chars[j] == '/' {
                        active = false;
                    }
                }
            }
            GlobToken::DoubleStar => {
                let mut active = false;
                for j in 0..=n {
                    if dp[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                        any = true;
                    }
                }
            }
            GlobToken::DoubleStarSlash => {
                let mut seen = false;
                for j in 0..=n {
                    if dp[j] {
                        seen = true;
                        next[j] = true;
                        any = true;
                    } else if seen && j > 0 && chars[j - 1] == '/' {
                        next[j] = true;
                        any = true;
                    }
                }
            }
        }

        if !any {
            return false;
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[n]
}

fn parse_glob_tokens(pattern: &str) -> Vec<GlobToken<'_>> {
    let mut tokens = Vec::with_capacity(pattern.len().min(64));
    let mut iter = pattern.char_indices().peekable();
    let mut at_segment_start = true;

    while let Some((_, ch)) = iter.next() {
        match ch {
            '\\' => {
                if let Some((_, esc)) = iter.next() {
                    tokens.push(GlobToken::Literal(esc));
                    at_segment_start = esc == '/';
                } else {
                    tokens.push(GlobToken::Literal('\\'));
                    at_segment_start = false;
                }
            }
            '?' => {
                tokens.push(GlobToken::AnyChar);
                at_segment_start = false;
            }
            '*' => {
                let mut star_count = 1usize;
                while matches!(iter.peek(), Some((_, '*'))) {
                    let _ = iter.next();
                    star_count += 1;
                }
                if star_count >= 2 {
                    if at_segment_start && matches!(iter.peek(), Some((_, '/'))) {
                        let _ = iter.next();
                        tokens.push(GlobToken::DoubleStarSlash);
                        at_segment_start = true;
                    } else {
                        tokens.push(GlobToken::DoubleStar);
                        at_segment_start = false;
                    }
                } else {
                    tokens.push(GlobToken::Star);
                    at_segment_start = false;
                }
            }
            '[' => {
                let mut probe = iter.clone();
                let mut negated = false;
                if matches!(probe.peek(), Some((_, '!' | '^'))) {
                    let _ = probe.next();
                    negated = true;
                }
                let content_start = probe.peek().map_or(pattern.len(), |&(i, _)| i);
                let mut content_end = None;
                let mut first = true;

                while let Some((ci, cc)) = probe.next() {
                    if cc == '\\' {
                        let _ = probe.next();
                        first = false;
                        continue;
                    }
                    if cc == ']' && !first {
                        content_end = Some(ci);
                        break;
                    }
                    first = false;
                }

                if let Some(end_idx) = content_end {
                    iter = probe;
                    tokens.push(GlobToken::CharClass {
                        negated,
                        raw: &pattern[content_start..end_idx],
                    });
                } else {
                    tokens.push(GlobToken::Literal('['));
                }
                at_segment_start = false;
            }
            other => {
                tokens.push(GlobToken::Literal(other));
                at_segment_start = other == '/';
            }
        }
    }

    tokens
}

fn match_char_class(raw: &str, negated: bool, ch: char) -> bool {
    let mut chars = raw.chars().peekable();
    let mut matched = false;

    while let Some(c) = chars.next() {
        let start = if c == '\\' {
            chars.next().unwrap_or('\\')
        } else {
            c
        };

        if matches!(chars.peek(), Some('-')) {
            let mut lookahead = chars.clone();
            let _ = lookahead.next();
            if let Some(next_c) = lookahead.next() {
                let end = if next_c == '\\' {
                    lookahead.next().unwrap_or('\\')
                } else {
                    next_c
                };
                chars = lookahead;
                if start <= ch && ch <= end {
                    matched = true;
                    break;
                }
                continue;
            }
        }

        if start == ch {
            matched = true;
            break;
        }
    }

    if negated { !matched } else { matched }
}

fn validate_glob_pattern(pattern: &str) -> Result<(), PcError> {
    let mut chars = pattern.chars().peekable();
    let mut brace_depth = 0usize;

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let _ = chars.next();
            }
            '[' => {
                let mut closed = false;
                let mut first = true;
                if matches!(chars.peek(), Some('!' | '^')) {
                    let _ = chars.next();
                }
                while let Some(cc) = chars.next() {
                    if cc == '\\' {
                        let _ = chars.next();
                        first = false;
                        continue;
                    }
                    if cc == ']' && !first {
                        closed = true;
                        break;
                    }
                    first = false;
                }
                if !closed {
                    return Err(PcError::InvalidInput(format!(
                        "invalid glob pattern '{pattern}': unclosed character class '['"
                    )));
                }
            }
            '{' => {
                brace_depth += 1;
            }
            '}' => {
                if brace_depth == 0 {
                    return Err(PcError::InvalidInput(format!(
                        "invalid glob pattern '{pattern}': unmatched '}}'"
                    )));
                }
                brace_depth -= 1;
            }
            _ => {}
        }
    }

    if brace_depth != 0 {
        return Err(PcError::InvalidInput(format!(
            "invalid glob pattern '{pattern}': unclosed brace alternation '{{'"
        )));
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct GitIgnoreRule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

impl GitIgnoreRule {
    fn matches_path(&self, candidate: &str) -> bool {
        if self.anchored {
            glob_match(&self.pattern, candidate)
        } else {
            let basename = candidate.rsplit('/').next().unwrap_or(candidate);
            glob_match(&self.pattern, basename) || glob_match(&self.pattern, candidate)
        }
    }

    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if (!self.dir_only || is_dir) && self.matches_path(rel_path) {
            return true;
        }

        // For non-negated rules (or dir-only rules), also check ancestor directories so
        // paths inside an ignored directory are treated as ignored even without pruning.
        if !self.negated || self.dir_only {
            let mut prefix_end = 0;
            while let Some(rel_slash) = rel_path[prefix_end..].find('/') {
                let slash_idx = prefix_end + rel_slash;
                if slash_idx > 0 && self.matches_path(&rel_path[..slash_idx]) {
                    return true;
                }
                prefix_end = slash_idx + 1;
            }
        }

        false
    }
}

/// Zero-dependency `.gitignore` matcher for confined workspace traversal.
#[derive(Debug, Clone, Default)]
pub struct GitIgnoreMatcher {
    rules: Vec<GitIgnoreRule>,
}

impl GitIgnoreMatcher {
    /// Reads `<root>/.gitignore` (if present) and parses all active ignore rules.
    #[must_use]
    pub fn from_root(root: &Path) -> Self {
        let Ok(content) = std::fs::read_to_string(root.join(".gitignore")) else {
            return Self::default();
        };
        Self::parse(&content)
    }

    #[must_use]
    fn parse(content: &str) -> Self {
        let mut rules = Vec::new();

        for raw_line in content.lines() {
            let line = trim_unescaped_trailing_spaces(raw_line.trim_end_matches('\r'));
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let (negated, rest) = if let Some(stripped) = line.strip_prefix('!') {
                (true, stripped)
            } else {
                (false, line)
            };

            let rest = if rest.starts_with(r"\#") || rest.starts_with(r"\!") {
                &rest[1..]
            } else {
                rest
            };

            let dir_only = rest.ends_with('/');
            let rest = rest.trim_end_matches('/');
            if rest.is_empty() {
                continue;
            }

            let (anchored, pattern) = if let Some(stripped) = rest.strip_prefix('/') {
                (true, stripped)
            } else if rest.contains('/') {
                (true, rest)
            } else {
                (false, rest)
            };

            if pattern.is_empty() {
                continue;
            }

            rules.push(GitIgnoreRule {
                pattern: pattern.to_string(),
                negated,
                dir_only,
                anchored,
            });
        }

        Self { rules }
    }

    /// Returns `true` if `rel_path` should be ignored.
    ///
    /// Always ignores `.git` and `.git/...`, then evaluates `.gitignore` rules in order
    /// (last matching rule wins, respecting `!` negation).
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let normalized_owned;
        let normalized = if rel_path.contains('\\') {
            normalized_owned = rel_path.replace('\\', "/");
            normalized_owned
                .trim_start_matches("./")
                .trim_matches('/')
        } else {
            rel_path.trim_start_matches("./").trim_matches('/')
        };

        if normalized.is_empty() {
            return false;
        }
        if normalized == ".git"
            || normalized.starts_with(".git/")
            || normalized.split('/').any(|seg| seg == ".git")
        {
            return true;
        }

        let mut ignored = false;
        for rule in &self.rules {
            if rule.matches(normalized, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn trim_unescaped_trailing_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        // Count preceding backslashes; an odd count means the space is escaped.
        let mut bs = 0usize;
        let mut idx = end - 1;
        while idx > 0 && bytes[idx - 1] == b'\\' {
            bs += 1;
            idx -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn mtime_nanos_to_epoch_secs(mtime_nanos: u128) -> u64 {
    u64::try_from(mtime_nanos / 1_000_000_000).unwrap_or(u64::MAX)
}

fn matches_subpath(rel_path: &str, subpath_prefix: &str) -> bool {
    rel_path == subpath_prefix
        || (rel_path.len() > subpath_prefix.len()
            && rel_path.starts_with(subpath_prefix)
            && rel_path.as_bytes().get(subpath_prefix.len()) == Some(&b'/'))
}

fn matches_glob_entry(pattern: &str, rel_display: &str, subpath_prefix: Option<&str>) -> bool {
    if let Some(prefix) = subpath_prefix {
        let sub_display = rel_display
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(rel_display);
        glob_match(pattern, sub_display) || glob_match(pattern, rel_display)
    } else {
        glob_match(pattern, rel_display)
    }
}

fn stat_entry_meta(path: &Path) -> (u64, u64) {
    let meta = std::fs::metadata(path).ok();
    let bytes = meta.as_ref().map_or(0, std::fs::Metadata::len);
    let modified_epoch = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    (bytes, modified_epoch)
}

/// Executes a bounded, `.gitignore`-aware, `SecretGuard`-filtered file glob inside `jail`.
pub fn run_glob(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: GlobRequest,
) -> Result<GlobResponse, PcError> {
    run_glob_indexed(jail, secrets, req, None)
}

/// Executes a bounded file glob inside `jail`, matching directly against `FileIndex` in RAM
/// when provided and `req.include_hidden == false`.
pub fn run_glob_indexed(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: GlobRequest,
    index: Option<&FileIndex>,
) -> Result<GlobResponse, PcError> {
    let trimmed_pattern = req.pattern.trim();
    if trimmed_pattern.is_empty() {
        return Err(PcError::InvalidInput(
            "glob pattern must not be empty".to_string(),
        ));
    }
    if req.pattern.len() > MAX_PATTERN_BYTES {
        return Err(PcError::InvalidInput(format!(
            "glob pattern exceeds maximum length of {MAX_PATTERN_BYTES} bytes"
        )));
    }
    validate_glob_pattern(trimmed_pattern)?;

    let ws_opt = if req.workspace.trim().is_empty() {
        None
    } else {
        Some(req.workspace.as_str())
    };
    let (resolved_mount, mount_root) = jail.canonical_root(ws_opt)?;

    let rel_subpath = match req.path.as_deref() {
        Some(rel) if !rel.trim().is_empty() && rel != "." => {
            let clean = WorkspaceJail::validate_rel_path(rel)?;
            // Verify path exists and contains no symlinks via the capability jail.
            let _ = jail.symlink_metadata(
                Some(&resolved_mount),
                &WorkspaceJail::format_rel_path(&clean),
            )?;
            clean
        }
        _ => PathBuf::from("."),
    };

    let has_subpath = rel_subpath != Path::new(".");
    let search_root = if has_subpath {
        mount_root.join(&rel_subpath)
    } else {
        mount_root.clone()
    };

    secrets.check_path(&rel_subpath, Some(&search_root))?;

    let max_results = req
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, HARD_MAX_RESULTS);
    let collect_limit = HARD_MAX_COLLECT.max(max_results);

    let subpath_prefix = has_subpath.then(|| WorkspaceJail::format_rel_path(&rel_subpath));

    // Fast path: when a specific subpath is targeted, walk only that subpath directly
    // instead of triggering a full-workspace root index build. Otherwise match against
    // the in-memory FileIndex (pre-sorted by `mtime_nanos` descending).
    if !req.include_hidden {
        let subpath_files;
        let index_arc;
        let jail_arc;
        let indexed_files: &[crate::IndexedFile] = if let Some(ref prefix) = subpath_prefix {
            subpath_files = crate::jail::walk_subpath_files(
                &mount_root,
                &search_root,
                prefix,
                crate::jail::MAX_INDEXED_FILES,
            );
            &subpath_files
        } else if let Some(file_index) = index {
            index_arc = file_index.get_or_build(&resolved_mount, &mount_root);
            &index_arc
        } else {
            jail_arc = jail.get_or_build_file_index(&resolved_mount)?;
            &jail_arc
        };

        let mut files_scanned = 0usize;
        let mut truncated = false;

        let entries = if req.sort_by_mtime {
            let mut entries = Vec::with_capacity(max_results.min(256));
            for entry in indexed_files.iter() {
                if let Some(ref prefix) = subpath_prefix {
                    if !matches_subpath(&entry.rel_display, prefix) {
                        continue;
                    }
                }
                if secrets.is_path_blocked(&entry.rel_path, Some(&entry.abs_path)) {
                    continue;
                }

                files_scanned = files_scanned.saturating_add(1);

                if !matches_glob_entry(
                    trimmed_pattern,
                    &entry.rel_display,
                    subpath_prefix.as_deref(),
                ) {
                    continue;
                }

                if entries.len() >= max_results {
                    truncated = true;
                    break;
                }
                entries.push(GlobEntry {
                    path: entry.rel_display.clone(),
                    bytes: entry.size,
                    modified_epoch: mtime_nanos_to_epoch_secs(entry.mtime_nanos),
                });
            }
            entries
        } else {
            let mut matched_refs: Vec<&crate::IndexedFile> =
                Vec::with_capacity(max_results.min(256));
            for entry in indexed_files.iter() {
                if let Some(ref prefix) = subpath_prefix {
                    if !matches_subpath(&entry.rel_display, prefix) {
                        continue;
                    }
                }
                if secrets.is_path_blocked(&entry.rel_path, Some(&entry.abs_path)) {
                    continue;
                }

                files_scanned = files_scanned.saturating_add(1);

                if !matches_glob_entry(
                    trimmed_pattern,
                    &entry.rel_display,
                    subpath_prefix.as_deref(),
                ) {
                    continue;
                }

                if matched_refs.len() >= collect_limit {
                    truncated = true;
                    break;
                }
                matched_refs.push(entry);
            }

            if matched_refs.len() > max_results {
                matched_refs.select_nth_unstable_by(max_results - 1, |a, b| {
                    a.rel_display.cmp(&b.rel_display)
                });
                matched_refs.truncate(max_results);
                truncated = true;
            }
            matched_refs.sort_unstable_by(|a, b| a.rel_display.cmp(&b.rel_display));

            matched_refs
                .into_iter()
                .map(|entry| GlobEntry {
                    path: entry.rel_display.clone(),
                    bytes: entry.size,
                    modified_epoch: mtime_nanos_to_epoch_secs(entry.mtime_nanos),
                })
                .collect()
        };

        return Ok(GlobResponse {
            mount: resolved_mount,
            pattern: req.pattern,
            entries,
            truncated,
            files_scanned,
        });
    }

    // Zero-dependency directory walk using `read_dir_fast` + `GitIgnoreMatcher`.
    let gitignore = GitIgnoreMatcher::from_root(&mount_root);
    let subpath_prefix = subpath_prefix.unwrap_or_default();

    let mut stack: Vec<(PathBuf, String, PathBuf)> =
        vec![(rel_subpath, subpath_prefix.clone(), search_root)];
    let mut matched_paths: Vec<(String, PathBuf)> = Vec::with_capacity(max_results.min(256));
    let mut files_scanned = 0usize;
    let mut truncated = false;

    while let Some((rel_dir, rel_dir_display, abs_dir)) = stack.pop() {
        let Ok(dir_entries) = crate::simd_metal::read_dir_fast(&abs_dir) else {
            continue;
        };

        for entry in dir_entries {
            if entry.is_symlink || entry.name == "." || entry.name == ".." {
                continue;
            }
            if !req.include_hidden && entry.name.starts_with('.') {
                continue;
            }
            if !entry.is_dir && !entry.is_file {
                continue;
            }

            let child_rel = if rel_dir == Path::new(".") {
                PathBuf::from(&entry.name)
            } else {
                rel_dir.join(&entry.name)
            };
            let child_display = if rel_dir_display.is_empty() {
                entry.name.clone()
            } else {
                format!("{rel_dir_display}/{}", entry.name)
            };

            if gitignore.is_ignored(&child_display, entry.is_dir) {
                continue;
            }

            let child_abs = abs_dir.join(&entry.name);
            if secrets.is_path_blocked(&child_rel, Some(&child_abs)) {
                continue;
            }

            if entry.is_dir {
                stack.push((child_rel, child_display, child_abs));
                continue;
            }

            files_scanned = files_scanned.saturating_add(1);

            let matched = if has_subpath {
                let sub_display = child_display
                    .strip_prefix(&subpath_prefix)
                    .and_then(|s| s.strip_prefix('/'))
                    .unwrap_or(child_display.as_str());
                glob_match(trimmed_pattern, sub_display)
                    || glob_match(trimmed_pattern, child_display.as_str())
            } else {
                glob_match(trimmed_pattern, child_display.as_str())
            };

            if !matched {
                continue;
            }

            if matched_paths.len() >= collect_limit {
                truncated = true;
                break;
            }
            matched_paths.push((child_display, child_abs));
        }

        if truncated {
            break;
        }
    }

    let entries = if req.sort_by_mtime {
        let mut with_meta: Vec<GlobEntry> = matched_paths
            .into_iter()
            .map(|(path, abs_path)| {
                let (bytes, modified_epoch) = stat_entry_meta(&abs_path);
                GlobEntry {
                    path,
                    bytes,
                    modified_epoch,
                }
            })
            .collect();
        with_meta.sort_unstable_by(|a, b| {
            b.modified_epoch
                .cmp(&a.modified_epoch)
                .then_with(|| a.path.cmp(&b.path))
        });
        if with_meta.len() > max_results {
            with_meta.truncate(max_results);
            truncated = true;
        }
        with_meta
    } else {
        matched_paths.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if matched_paths.len() > max_results {
            matched_paths.truncate(max_results);
            truncated = true;
        }
        matched_paths
            .into_iter()
            .map(|(path, abs_path)| {
                let (bytes, modified_epoch) = stat_entry_meta(&abs_path);
                GlobEntry {
                    path,
                    bytes,
                    modified_epoch,
                }
            })
            .collect()
    };

    Ok(GlobResponse {
        mount: resolved_mount,
        pattern: req.pattern,
        entries,
        truncated,
        files_scanned,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::{MountMode, WorkspaceMount};
    use std::fs;
    use std::time::Duration;
    use pc_core::util::TempDir;

    fn test_jail_and_secrets(root: &Path) -> (WorkspaceJail, SecretGuard) {
        let mount = WorkspaceMount {
            alias: "repo".to_string(),
            path: root.to_path_buf(),
            mode: MountMode::ReadWrite,
        };
        let jail = WorkspaceJail::new(&[mount]).unwrap();
        let secrets = SecretGuard::default();
        (jail, secrets)
    }

    #[test]
    fn glob_match_supports_stars_double_star_question_classes_and_braces() {
        // Single star does not cross '/'
        assert!(glob_match("*.rs", "main.rs"));
        assert!(!glob_match("*.rs", "src/main.rs"));

        // Double star matches zero or more path segments
        assert!(glob_match("**/*.rs", "main.rs"));
        assert!(glob_match("**/*.rs", "src/main.rs"));
        assert!(glob_match("**/*.rs", "a/b/c/main.rs"));
        assert!(!glob_match("**/*.rs", "src/main.txt"));
        assert!(glob_match("src/**/*.rs", "src/lib.rs"));
        assert!(glob_match("src/**/*.rs", "src/a/b/lib.rs"));
        assert!(!glob_match("src/**/*.rs", "other/lib.rs"));
        assert!(glob_match("src/**", "src/a/b.rs"));

        // Question mark matches single non-'/' char
        assert!(glob_match("file_?.txt", "file_1.txt"));
        assert!(!glob_match("file_?.txt", "file_12.txt"));
        assert!(!glob_match("a?b", "a/b"));

        // Character classes: explicit, ranges, and negation
        assert!(glob_match("file_[abc].rs", "file_b.rs"));
        assert!(!glob_match("file_[abc].rs", "file_d.rs"));
        assert!(glob_match("v[0-9].toml", "v7.toml"));
        assert!(!glob_match("v[0-9].toml", "vx.toml"));
        assert!(glob_match("file_[!0-9].rs", "file_a.rs"));
        assert!(!glob_match("file_[!0-9].rs", "file_5.rs"));
        assert!(!glob_match("a[!z]b", "a/b"));

        // Brace alternation (simple and nested)
        assert!(glob_match("*.{rs,toml,md}", "Cargo.toml"));
        assert!(glob_match("*.{rs,toml,md}", "lib.rs"));
        assert!(!glob_match("*.{rs,toml,md}", "notes.txt"));
        assert!(glob_match("src/{a,b/{c,d}}/*.rs", "src/b/d/mod.rs"));
        assert!(glob_match("src/{a,b/{c,d}}/*.rs", "src/a/mod.rs"));
        assert!(!glob_match("src/{a,b/{c,d}}/*.rs", "src/b/e/mod.rs"));
    }

    #[test]
    fn gitignore_matcher_handles_git_dir_rules_negation_and_anchoring() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(
            root.join(".gitignore"),
            "# comment\n\n*.log\n!important.log\nbuild/\n/root_only.txt\ndocs/generated/*.md\n",
        )
        .unwrap();

        let matcher = GitIgnoreMatcher::from_root(root);

        // .git and .git/... are always ignored
        assert!(matcher.is_ignored(".git", true));
        assert!(matcher.is_ignored(".git/HEAD", false));
        assert!(matcher.is_ignored("sub/.git/config", false));

        // Unanchored wildcard + negation (last match wins)
        assert!(matcher.is_ignored("debug.log", false));
        assert!(matcher.is_ignored("nested/debug.log", false));
        assert!(!matcher.is_ignored("important.log", false));
        assert!(!matcher.is_ignored("nested/important.log", false));

        // Trailing '/' dir-only rule
        assert!(matcher.is_ignored("build", true));
        assert!(!matcher.is_ignored("build", false));
        assert!(matcher.is_ignored("build/out.o", false));
        assert!(matcher.is_ignored("sub/build", true));

        // Leading '/' root-anchored rule
        assert!(matcher.is_ignored("root_only.txt", false));
        assert!(!matcher.is_ignored("sub/root_only.txt", false));

        // Subpath pattern (implicitly anchored by interior '/')
        assert!(matcher.is_ignored("docs/generated/api.md", false));
        assert!(!matcher.is_ignored("other/docs/generated/api.md", false));
    }

    #[test]
    fn glob_respects_gitignore_secret_guard_and_max_results() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "fn a() {}").unwrap();
        fs::write(root.join("src/b.rs"), "fn b() {}").unwrap();
        fs::write(root.join("src/c.rs"), "fn c() {}").unwrap();

        fs::create_dir_all(root.join("ignored_dir")).unwrap();
        fs::write(root.join("ignored_dir/skip.rs"), "fn skip() {}").unwrap();
        fs::write(root.join("debug.log"), "log").unwrap();
        fs::write(root.join("credentials.json"), "{}").unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        let resp = run_glob(
            &jail,
            &secrets,
            GlobRequest {
                workspace: "repo".to_string(),
                pattern: "**/*.rs".to_string(),
                path: None,
                max_results: Some(2),
                sort_by_mtime: false,
                include_hidden: false,
            },
        )
        .unwrap();

        assert_eq!(resp.mount, "repo");
        assert_eq!(resp.entries.len(), 2);
        assert!(resp.truncated);
        assert_eq!(resp.entries[0].path, "src/a.rs");
        assert_eq!(resp.entries[1].path, "src/b.rs");
        assert_eq!(resp.entries[0].bytes, 9);
        assert!(resp.files_scanned >= 3);
    }

    #[test]
    fn glob_sorts_by_mtime_descending() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        let older_path = root.join("older.txt");
        let newer_path = root.join("newer.txt");
        fs::write(&older_path, "old").unwrap();
        fs::write(&newer_path, "newer-content").unwrap();

        let older_file = fs::OpenOptions::new().write(true).open(&older_path).unwrap();
        older_file
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .unwrap();
        let newer_file = fs::OpenOptions::new().write(true).open(&newer_path).unwrap();
        newer_file
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_500))
            .unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        let resp = run_glob(
            &jail,
            &secrets,
            GlobRequest {
                workspace: "repo".to_string(),
                pattern: "*.txt".to_string(),
                path: None,
                max_results: None,
                sort_by_mtime: true,
                include_hidden: false,
            },
        )
        .unwrap();

        assert!(!resp.truncated);
        assert_eq!(resp.entries.len(), 2);
        assert_eq!(resp.entries[0].path, "newer.txt");
        assert_eq!(resp.entries[0].bytes, 13);
        assert_eq!(resp.entries[0].modified_epoch, 1_700_000_500);
        assert_eq!(resp.entries[1].path, "older.txt");
        assert_eq!(resp.entries[1].bytes, 3);
        assert_eq!(resp.entries[1].modified_epoch, 1_700_000_000);
    }

    #[test]
    fn glob_validates_pattern_and_supports_subpath() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("root.rs"), "fn root() {}").unwrap();
        fs::write(root.join("src/mod.rs"), "fn inner() {}").unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        assert!(matches!(
            run_glob(
                &jail,
                &secrets,
                GlobRequest {
                    workspace: "repo".to_string(),
                    pattern: "   ".to_string(),
                    path: None,
                    max_results: None,
                    sort_by_mtime: false,
                    include_hidden: false,
                }
            ),
            Err(PcError::InvalidInput(_))
        ));

        assert!(matches!(
            run_glob(
                &jail,
                &secrets,
                GlobRequest {
                    workspace: "repo".to_string(),
                    pattern: "[unclosed".to_string(),
                    path: None,
                    max_results: None,
                    sort_by_mtime: false,
                    include_hidden: false,
                }
            ),
            Err(PcError::InvalidInput(_))
        ));

        let resp = run_glob(
            &jail,
            &secrets,
            GlobRequest {
                workspace: "repo".to_string(),
                pattern: "*.rs".to_string(),
                path: Some("src".to_string()),
                max_results: None,
                sort_by_mtime: false,
                include_hidden: false,
            },
        )
        .unwrap();

        assert_eq!(resp.entries.len(), 1);
        assert_eq!(resp.entries[0].path, "src/mod.rs");
        assert!(
            !jail.has_cached_file_index("repo"),
            "subpath glob must not trigger a full-workspace file index build"
        );
    }
}
