#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use pc_core::PcError;
use regex_lite::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::jail::WorkspaceJail;
use crate::secrets::SecretGuard;
use crate::FileIndex;

const DEFAULT_MAX_RESULTS: usize = 200;
const HARD_MAX_RESULTS: usize = 2_000;
const DEFAULT_MAX_BYTES: usize = 256 * 1024;
const HARD_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONTEXT_LINES: usize = 5;
const MAX_FILE_SIZE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MATCHES_PER_FILE: usize = 500;
const PARALLEL_THRESHOLD_FILES: usize = 128;

/// Request payload for bounded SIMD / RAM-cached workspace code search.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchRequest {
    #[serde(default, alias = "workspace")]
    pub mount: String,
    #[serde(default)]
    pub path: Option<String>,
    pub query: String,
    #[serde(default, alias = "regex")]
    pub is_regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default, alias = "include_glob")]
    pub glob: Option<String>,
    #[serde(default, alias = "max_matches")]
    pub max_results: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub context_lines: Option<usize>,
}

/// A single line match returned by `run_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    pub line_number: u64,
    pub line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

/// Bounded search results with truncation and skip accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub mount: String,
    pub query: String,
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
    pub files_searched: usize,
    pub files_skipped_secret: usize,
    pub total_bytes_returned: usize,
}

enum SearchMode<'a> {
    LiteralSensitive(&'a [u8]),
    LiteralInsensitive(&'a [u8]),
    Regex(Regex),
}

struct ChunkOutcome {
    matches: Vec<SearchMatch>,
    files_searched: usize,
    truncated: bool,
}

/// Executes a bounded, `.gitignore`-aware, `SecretGuard`-filtered code search inside `jail`.
pub fn run_search(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: SearchRequest,
) -> Result<SearchResponse, PcError> {
    run_search_indexed(jail, secrets, req, None)
}

/// Executes a bounded code search inside `jail` backed by the jail's cached file index,
/// in-memory `ContentCache`, and SIMD / `regex_lite` scanning kernels.
pub fn run_search_indexed(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: SearchRequest,
    _index: Option<&FileIndex>,
) -> Result<SearchResponse, PcError> {
    if req.query.is_empty() {
        return Err(PcError::InvalidInput(
            "search query must not be empty".to_string(),
        ));
    }
    if req.query.len() > 2048 {
        return Err(PcError::InvalidInput(
            "search query exceeds maximum length of 2048 bytes".to_string(),
        ));
    }

    let ws_opt = if req.mount.trim().is_empty() {
        None
    } else {
        Some(req.mount.as_str())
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
    let max_bytes = req
        .max_bytes
        .unwrap_or(DEFAULT_MAX_BYTES)
        .clamp(1024, HARD_MAX_BYTES);
    let context_lines = req.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);
    let max_matches_per_file = max_results.min(MAX_MATCHES_PER_FILE);

    let needle_bytes = req.query.as_bytes();
    let mode = if req.is_regex {
        let compiled = RegexBuilder::new(&req.query)
            .case_insensitive(!req.case_sensitive)
            .build()
            .map_err(|e| PcError::InvalidInput(format!("invalid search pattern: {e}")))?;
        SearchMode::Regex(compiled)
    } else if req.case_sensitive {
        SearchMode::LiteralSensitive(needle_bytes)
    } else {
        SearchMode::LiteralInsensitive(needle_bytes)
    };

    let subpath_prefix = has_subpath.then(|| WorkspaceJail::format_rel_path(&rel_subpath));
    let subpath_files;
    let full_index;
    let indexed_files: &[crate::IndexedFile] = if let Some(ref prefix) = subpath_prefix {
        subpath_files = crate::jail::walk_subpath_files(
            &mount_root,
            &search_root,
            prefix,
            crate::jail::MAX_INDEXED_FILES,
        );
        &subpath_files
    } else {
        full_index = jail.get_or_build_file_index(&resolved_mount)?;
        &full_index
    };
    let glob_pattern = req
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|pat| !pat.is_empty());

    let trigram_candidates = if !has_subpath && !req.is_regex && needle_bytes.len() >= 3 {
        jail.content_cache().query_trigram_candidates(
            &resolved_mount,
            indexed_files,
            needle_bytes,
        )
    } else {
        None
    };

    let mut files_skipped_secret = 0usize;
    let mut candidates = Vec::with_capacity(
        trigram_candidates
            .as_ref()
            .map_or_else(|| indexed_files.len().min(512), |v| v.len().min(512)),
    );

    if let Some(indices) = trigram_candidates {
        for idx in indices {
            if let Some(entry) = indexed_files.get(idx) {
                if is_candidate_entry(
                    entry,
                    subpath_prefix.as_deref(),
                    glob_pattern,
                    secrets,
                    &mut files_skipped_secret,
                ) {
                    candidates.push(entry);
                }
            }
        }
    } else {
        for entry in indexed_files.iter() {
            if is_candidate_entry(
                entry,
                subpath_prefix.as_deref(),
                glob_pattern,
                secrets,
                &mut files_skipped_secret,
            ) {
                candidates.push(entry);
            }
        }
    }

    let mut matches = Vec::with_capacity(max_results.min(256));
    let mut total_bytes_returned = 0usize;
    let mut files_searched = 0usize;
    let mut truncated = false;

    if candidates.len() >= PARALLEL_THRESHOLD_FILES {
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4)
            .max(1);
        let chunk_size = candidates.len().div_ceil(num_threads);

        let chunk_outcomes: Vec<ChunkOutcome> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads);
            for chunk in candidates.chunks(chunk_size) {
                let mount_ref = resolved_mount.as_str();
                let mode_ref = &mode;
                handles.push(scope.spawn(move || {
                    scan_candidate_chunk(
                        jail,
                        secrets,
                        mount_ref,
                        chunk,
                        mode_ref,
                        context_lines,
                        max_results,
                        max_bytes,
                        max_matches_per_file,
                    )
                }));
            }

            let mut results = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(outcome) = handle.join() {
                    results.push(outcome);
                }
            }
            results
        });

        for outcome in chunk_outcomes {
            files_searched = files_searched.saturating_add(outcome.files_searched);
            if outcome.truncated {
                truncated = true;
            }
            for item in outcome.matches {
                let cost = match_byte_cost(&item);
                if matches.len() >= max_results
                    || total_bytes_returned.saturating_add(cost) > max_bytes
                {
                    truncated = true;
                    break;
                }
                total_bytes_returned = total_bytes_returned.saturating_add(cost);
                matches.push(item);
            }
        }
    } else {
        let outcome = scan_candidate_chunk(
            jail,
            secrets,
            &resolved_mount,
            &candidates,
            &mode,
            context_lines,
            max_results,
            max_bytes,
            max_matches_per_file,
        );
        files_searched = outcome.files_searched;
        truncated = outcome.truncated;
        for item in outcome.matches {
            let cost = match_byte_cost(&item);
            if matches.len() >= max_results
                || total_bytes_returned.saturating_add(cost) > max_bytes
            {
                truncated = true;
                break;
            }
            total_bytes_returned = total_bytes_returned.saturating_add(cost);
            matches.push(item);
        }
    }

    matches.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line_number.cmp(&b.line_number))
    });

    Ok(SearchResponse {
        mount: resolved_mount,
        query: req.query,
        matches,
        truncated,
        files_searched,
        files_skipped_secret,
        total_bytes_returned,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_candidate_chunk(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    workspace: &str,
    candidates: &[&crate::jail::IndexedFile],
    mode: &SearchMode<'_>,
    context_lines: usize,
    max_results: usize,
    max_bytes: usize,
    max_matches_per_file: usize,
) -> ChunkOutcome {
    let mut matches = Vec::with_capacity(max_results.min(64));
    let mut byte_count = 0usize;
    let mut files_searched = 0usize;
    let mut truncated = false;
    let mut file_buf = Vec::with_capacity(16);

    for entry in candidates {
        if matches.len() >= max_results || byte_count >= max_bytes {
            truncated = true;
            break;
        }

        let remaining_global = max_results.saturating_sub(matches.len());
        let file_limit = remaining_global.min(max_matches_per_file);

        file_buf.clear();
        let (searched, file_truncated) = scan_single_file(
            jail,
            secrets,
            workspace,
            &entry.rel_display,
            &entry.abs_path,
            entry.size,
            entry.mtime_nanos,
            mode,
            context_lines,
            file_limit,
            &mut file_buf,
        );
        if searched {
            files_searched = files_searched.saturating_add(1);
        }
        if file_truncated {
            truncated = true;
        }

        for item in file_buf.drain(..) {
            let cost = match_byte_cost(&item);
            if matches.len() >= max_results || byte_count.saturating_add(cost) > max_bytes {
                truncated = true;
                break;
            }
            byte_count = byte_count.saturating_add(cost);
            matches.push(item);
        }
    }

    ChunkOutcome {
        matches,
        files_searched,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_single_file(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    workspace: &str,
    rel_path: &str,
    full_path: &Path,
    size: u64,
    mtime_nanos: u128,
    mode: &SearchMode<'_>,
    context_lines: usize,
    file_match_limit: usize,
    out: &mut Vec<SearchMatch>,
) -> (bool, bool) {
    let Ok(cached) =
        jail.content_cache()
            .get_or_read(workspace, rel_path, full_path, size, mtime_nanos)
    else {
        return (false, false);
    };

    if cached.is_binary {
        return (false, false);
    }

    let data: &[u8] = &cached.bytes;
    if data.is_empty() {
        return (true, false);
    }

    let hit_limit = match mode {
        SearchMode::LiteralSensitive(needle) => {
            let positions = crate::simd_metal::find_all_subslice_positions(data, needle, file_match_limit.saturating_mul(8).max(64));
            collect_literal_matches(
                data,
                &positions,
                rel_path,
                secrets,
                context_lines,
                file_match_limit,
                out,
            )
        }
        SearchMode::LiteralInsensitive(needle) => {
            let positions = crate::simd_metal::find_all_subslice_ascii_nocase(data, needle, file_match_limit.saturating_mul(8).max(64));
            collect_literal_matches(
                data,
                &positions,
                rel_path,
                secrets,
                context_lines,
                file_match_limit,
                out,
            )
        }
        SearchMode::Regex(re) => collect_regex_matches(
            data,
            re,
            rel_path,
            secrets,
            context_lines,
            file_match_limit,
            out,
        ),
    };

    (true, hit_limit)
}

fn collect_literal_matches(
    data: &[u8],
    positions: &[usize],
    rel_path: &str,
    secrets: &SecretGuard,
    context_lines: usize,
    file_match_limit: usize,
    out: &mut Vec<SearchMatch>,
) -> bool {
    if positions.is_empty() {
        return false;
    }

    let mut last_counted_offset = 0usize;
    let mut current_line = 1u64;
    let mut last_line_start: Option<usize> = None;
    let mut emitted = 0usize;

    for &pos in positions {
        let (line_start, line_end) = crate::simd_metal::line_bounds_at(data, pos);
        if last_line_start == Some(line_start) {
            continue;
        }
        if emitted >= file_match_limit {
            return true;
        }

        if line_start > last_counted_offset {
            current_line = current_line.saturating_add(
                crate::simd_metal::count_newlines(&data[last_counted_offset..line_start]) as u64,
            );
            last_counted_offset = line_start;
        }
        last_line_start = Some(line_start);

        let raw_line = String::from_utf8_lossy(&data[line_start..line_end]);
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        let line = secrets.redact(trimmed);

        let (context_before, context_after) = if context_lines > 0 {
            extract_context_bytes(data, line_start, line_end, context_lines, secrets)
        } else {
            (Vec::new(), Vec::new())
        };

        out.push(SearchMatch {
            path: rel_path.to_string(),
            line_number: current_line,
            line,
            context_before,
            context_after,
        });
        emitted = emitted.saturating_add(1);
    }

    false
}

fn collect_regex_matches(
    data: &[u8],
    re: &Regex,
    rel_path: &str,
    secrets: &SecretGuard,
    context_lines: usize,
    file_match_limit: usize,
    out: &mut Vec<SearchMatch>,
) -> bool {
    let text: Cow<'_, str> = match std::str::from_utf8(data) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(data),
    };

    let mut emitted = 0usize;

    if context_lines == 0 {
        for (idx, raw_line) in text.lines().enumerate() {
            if !re.is_match(raw_line) {
                continue;
            }
            if emitted >= file_match_limit {
                return true;
            }
            let line = secrets.redact(raw_line.trim_end_matches('\r'));
            out.push(SearchMatch {
                path: rel_path.to_string(),
                line_number: (idx as u64).saturating_add(1),
                line,
                context_before: Vec::new(),
                context_after: Vec::new(),
            });
            emitted = emitted.saturating_add(1);
        }
    } else {
        let lines: Vec<&str> = text.lines().collect();
        for (idx, &raw_line) in lines.iter().enumerate() {
            if !re.is_match(raw_line) {
                continue;
            }
            if emitted >= file_match_limit {
                return true;
            }

            let line = secrets.redact(raw_line.trim_end_matches('\r'));
            let before_start = idx.saturating_sub(context_lines);
            let context_before = lines[before_start..idx]
                .iter()
                .map(|l| secrets.redact(l.trim_end_matches('\r')))
                .collect();
            let after_end = (idx.saturating_add(1).saturating_add(context_lines)).min(lines.len());
            let context_after = lines[idx.saturating_add(1)..after_end]
                .iter()
                .map(|l| secrets.redact(l.trim_end_matches('\r')))
                .collect();

            out.push(SearchMatch {
                path: rel_path.to_string(),
                line_number: (idx as u64).saturating_add(1),
                line,
                context_before,
                context_after,
            });
            emitted = emitted.saturating_add(1);
        }
    }

    false
}

fn extract_context_bytes(
    data: &[u8],
    line_start: usize,
    line_end: usize,
    context_lines: usize,
    secrets: &SecretGuard,
) -> (Vec<String>, Vec<String>) {
    let mut before = Vec::with_capacity(context_lines);
    let mut cursor = line_start;
    for _ in 0..context_lines {
        if cursor == 0 {
            break;
        }
        let prev_end = cursor.saturating_sub(1);
        let prev_start = data[..prev_end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx.saturating_add(1));
        let raw = String::from_utf8_lossy(&data[prev_start..prev_end]);
        before.push(secrets.redact(raw.trim_end_matches(['\r', '\n'])));
        cursor = prev_start;
    }
    before.reverse();

    let mut after = Vec::with_capacity(context_lines);
    let mut next_cursor = if line_end > line_start && data.get(line_end - 1) == Some(&b'\n') {
        line_end
    } else {
        let mut c = line_end;
        if data.get(c) == Some(&b'\r') {
            c = c.saturating_add(1);
        }
        if data.get(c) == Some(&b'\n') {
            c = c.saturating_add(1);
        }
        c
    };

    for _ in 0..context_lines {
        if next_cursor >= data.len() {
            break;
        }
        let rel_nl = data[next_cursor..].iter().position(|&b| b == b'\n');
        let next_end = match rel_nl {
            Some(offset) => next_cursor.saturating_add(offset),
            None => data.len(),
        };
        let raw = String::from_utf8_lossy(&data[next_cursor..next_end]);
        after.push(secrets.redact(raw.trim_end_matches(['\r', '\n'])));
        next_cursor = if rel_nl.is_some() {
            next_end.saturating_add(1)
        } else {
            data.len()
        };
    }

    (before, after)
}

fn is_candidate_entry(
    entry: &crate::jail::IndexedFile,
    subpath_prefix: Option<&str>,
    glob_pattern: Option<&str>,
    secrets: &SecretGuard,
    files_skipped_secret: &mut usize,
) -> bool {
    if let Some(prefix) = subpath_prefix {
        if !matches_subpath(&entry.rel_display, prefix) {
            return false;
        }
    }
    if let Some(pat) = glob_pattern {
        if !matches_glob(pat, &entry.rel_display, subpath_prefix) {
            return false;
        }
    }
    if secrets.is_path_blocked(Path::new(&entry.rel_display), Some(&entry.abs_path)) {
        *files_skipped_secret = files_skipped_secret.saturating_add(1);
        return false;
    }
    if entry.size > MAX_FILE_SIZE_BYTES {
        return false;
    }
    true
}

fn matches_subpath(rel_path: &str, subpath_prefix: &str) -> bool {
    rel_path == subpath_prefix
        || (rel_path.len() > subpath_prefix.len()
            && rel_path.starts_with(subpath_prefix)
            && rel_path.as_bytes().get(subpath_prefix.len()) == Some(&b'/'))
}

fn matches_glob(pattern: &str, rel_path: &str, subpath_prefix: Option<&str>) -> bool {
    let (negated, pat) = match pattern.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    if pat.is_empty() {
        return true;
    }

    let sub_rel = match subpath_prefix {
        Some(prefix) => rel_path
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(rel_path),
        None => rel_path,
    };

    let matched = if pat.contains('/') {
        crate::glob::glob_match(pat, sub_rel)
            || (subpath_prefix.is_some() && crate::glob::glob_match(pat, rel_path))
    } else {
        let file_name = sub_rel.rsplit('/').next().unwrap_or(sub_rel);
        crate::glob::glob_match(pat, file_name) || crate::glob::glob_match(pat, sub_rel)
    };

    if negated { !matched } else { matched }
}

fn match_byte_cost(item: &SearchMatch) -> usize {
    item.path.len()
        + item.line.len()
        + item.context_before.iter().map(String::len).sum::<usize>()
        + item.context_after.iter().map(String::len).sum::<usize>()
        + 32
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::{MountMode, WorkspaceMount};
    use std::fs;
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
    fn search_respects_gitignore_secret_guard_and_max_results() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Initialize a minimal git repo marker so gitignore rules are honored.
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn needle_alpha() {}\npub fn needle_beta() {}\npub fn needle_gamma() {}\n",
        )
        .unwrap();

        fs::create_dir_all(root.join("ignored_dir")).unwrap();
        fs::write(root.join("ignored_dir/skip.rs"), "needle_ignored\n").unwrap();
        fs::write(root.join("debug.log"), "needle_log\n").unwrap();
        fs::write(root.join("credentials.json"), "{\"token\": \"needle_secret\"}\n").unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        let resp = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: None,
                query: "needle_".to_string(),
                is_regex: false,
                case_sensitive: true,
                glob: None,
                max_results: Some(2),
                max_bytes: None,
                context_lines: None,
            },
        )
        .unwrap();

        assert_eq!(resp.matches.len(), 2);
        assert!(resp.truncated);
        assert!(resp.matches.iter().all(|m| m.path == "src/lib.rs"));
    }

    #[test]
    fn search_case_insensitive_simd_literal_and_context() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/sample.rs"),
            "line one\nHello World and HELLO again\nline three\nAWS=AKIAIOSFODNN7EXAMPLE hello\n",
        )
        .unwrap();
        // Binary file with NUL byte should be skipped.
        fs::write(root.join("src/blob.bin"), b"hello\0world").unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        let resp = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: Some("src".to_string()),
                query: "hello".to_string(),
                is_regex: false,
                case_sensitive: false,
                glob: Some("*.rs".to_string()),
                max_results: None,
                max_bytes: None,
                context_lines: Some(1),
            },
        )
        .unwrap();

        assert!(!resp.truncated);
        assert_eq!(resp.matches.len(), 2);
        assert_eq!(resp.matches[0].path, "src/sample.rs");
        assert_eq!(resp.matches[0].line_number, 2);
        assert_eq!(resp.matches[0].line, "Hello World and HELLO again");
        assert_eq!(resp.matches[0].context_before, vec!["line one"]);
        assert_eq!(resp.matches[0].context_after, vec!["line three"]);

        assert_eq!(resp.matches[1].line_number, 4);
        assert!(resp.matches[1].line.contains("[REDACTED:AWS_KEY]"));
        assert!(!resp.matches[1].line.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn search_regex_lite_case_insensitive_and_sensitive() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/code.rs"),
            "fn alpha_123() {}\nfn BETA_456() {}\nlet other = 0;\n",
        )
        .unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);

        let ci_resp = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: None,
                query: r"fn\s+[a-z]+_\d+".to_string(),
                is_regex: true,
                case_sensitive: false,
                glob: None,
                max_results: None,
                max_bytes: None,
                context_lines: None,
            },
        )
        .unwrap();
        assert_eq!(ci_resp.matches.len(), 2);
        assert_eq!(ci_resp.matches[0].line_number, 1);
        assert_eq!(ci_resp.matches[1].line_number, 2);

        let cs_resp = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: None,
                query: r"fn\s+[a-z]+_\d+".to_string(),
                is_regex: true,
                case_sensitive: true,
                glob: None,
                max_results: None,
                max_bytes: None,
                context_lines: None,
            },
        )
        .unwrap();
        assert_eq!(cs_resp.matches.len(), 1);
        assert_eq!(cs_resp.matches[0].line_number, 1);

        let err = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: None,
                query: "[unclosed".to_string(),
                is_regex: true,
                case_sensitive: false,
                glob: None,
                max_results: None,
                max_bytes: None,
                context_lines: None,
            },
        );
        assert!(matches!(err, Err(PcError::InvalidInput(_))));
    }

    #[test]
    fn search_subpath_does_not_build_full_workspace_index() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src/sub")).unwrap();
        fs::create_dir_all(root.join("other")).unwrap();
        fs::write(root.join("src/sub/hit.rs"), "pub fn target_symbol() {}\n").unwrap();
        fs::write(root.join("other/miss.rs"), "pub fn target_symbol() {}\n").unwrap();

        let (jail, secrets) = test_jail_and_secrets(root);
        let resp = run_search(
            &jail,
            &secrets,
            SearchRequest {
                mount: "repo".to_string(),
                path: Some("src/sub".to_string()),
                query: "target_symbol".to_string(),
                is_regex: false,
                case_sensitive: true,
                glob: None,
                max_results: None,
                max_bytes: None,
                context_lines: None,
            },
        )
        .unwrap();

        assert_eq!(resp.matches.len(), 1);
        assert_eq!(resp.matches[0].path, "src/sub/hit.rs");
        assert!(
            !jail.has_cached_file_index("repo"),
            "subpath search must not trigger a full-workspace file index build"
        );
    }
}
