#![forbid(unsafe_code)]

//! Read-only workspace inspection operations: `workspace_info`, `fs_list`, `fs_read`,
//! `fs_read_batch` (max-min fair byte budgeting), and `fs_outline`.

use std::collections::HashSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use pc_core::{MountMode, PcError};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::jail::WorkspaceJail;
use crate::secrets::SecretGuard;

const DEFAULT_LIST_DEPTH: usize = 2;
const MAX_LIST_DEPTH: usize = 8;
const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 500;
const MAX_LIST_SCAN: usize = 10_000;

const DEFAULT_READ_LINES: usize = 300;
const DEFAULT_READ_MAX_BYTES: usize = 65_536;
const HARD_READ_MAX_BYTES: usize = 524_288;
const MAX_FILE_LOAD_BYTES: usize = 10 * 1024 * 1024;

const DEFAULT_BATCH_BUDGET: usize = 131_072;
const HARD_BATCH_BUDGET: usize = 524_288;
const MAX_BATCH_ITEMS: usize = 50;

const DEFAULT_OUTLINE_SYMBOLS: usize = 200;
const HARD_OUTLINE_SYMBOLS: usize = 1_000;

/// Metadata about a single mounted workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMountInfo {
    pub alias: String,
    pub path: String,
    pub mode: MountMode,
}

/// Response for `workspace_info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceInfoResponse {
    pub workspaces: Vec<WorkspaceMountInfo>,
    pub writes_paused: bool,
}

/// Request for `fs_list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsListRequest {
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub include_hidden: bool,
}

/// A single file or directory entry returned by `fs_list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsListEntry {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
}

/// Paginated response for `fs_list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsListResponse {
    pub workspace: String,
    pub root: String,
    pub entries: Vec<FsListEntry>,
    pub total_matched: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Request for `fs_read`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsReadRequest {
    #[serde(default)]
    pub workspace: Option<String>,
    pub path: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub known_etag: Option<String>,
}

/// Response for `fs_read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadResponse {
    pub workspace: String,
    pub path: String,
    pub sha256: String,
    pub unchanged: bool,
    pub total_lines: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub truncated: bool,
    pub size_bytes: u64,
    pub redacted_secrets: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// A single item inside `FsReadBatchRequest`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsReadBatchItem {
    #[serde(default)]
    pub workspace: Option<String>,
    pub path: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
    #[serde(default)]
    pub known_etag: Option<String>,
}

/// Request for `fs_read_batch`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsReadBatchRequest {
    #[serde(default)]
    pub workspace: Option<String>,
    pub items: Vec<FsReadBatchItem>,
    #[serde(default, alias = "total_budget_bytes")]
    pub total_byte_budget: Option<usize>,
}

/// Per-item outcome inside `FsReadBatchResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadBatchEntry {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<FsReadResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response for `fs_read_batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadBatchResponse {
    pub total_budget_bytes: usize,
    pub used_bytes: usize,
    pub entries: Vec<FsReadBatchEntry>,
}

/// Request for `fs_outline`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsOutlineRequest {
    #[serde(default)]
    pub workspace: Option<String>,
    pub path: String,
    #[serde(default)]
    pub max_symbols: Option<usize>,
}

/// A lightweight extracted symbol or Markdown heading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineSymbol {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub signature: String,
}

/// Response for `fs_outline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsOutlineResponse {
    pub workspace: String,
    pub path: String,
    pub language: String,
    pub total_lines: usize,
    pub symbols: Vec<OutlineSymbol>,
    pub truncated: bool,
}

struct RawListEntry {
    path: String,
    name: String,
    is_dir: bool,
    abs_path: PathBuf,
}

struct IndexedListEntry<'a> {
    path: &'a str,
    name: &'a str,
    is_dir: bool,
    size_bytes: u64,
    mtime_nanos: u128,
}

/// Returns metadata for all configured workspace mounts and current write-pause status.
#[must_use]
pub fn workspace_info(jail: &WorkspaceJail, writes_paused: bool) -> WorkspaceInfoResponse {
    let workspaces = jail
        .mounts()
        .map(|m| WorkspaceMountInfo {
            alias: m.alias().to_string(),
            path: m.root_path().display().to_string(),
            mode: m.mode(),
        })
        .collect();
    WorkspaceInfoResponse {
        workspaces,
        writes_paused,
    }
}

/// Lists directory contents with depth capping, secret filtering, and cursor pagination.
pub fn fs_list(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: FsListRequest,
) -> Result<FsListResponse, PcError> {
    let raw_path = req.path.as_deref().unwrap_or(".");
    let mount = jail.resolve_mount(req.workspace.as_deref())?;
    let start_rel = WorkspaceJail::validate_rel_path(raw_path)?;
    let candidate_abs = if start_rel == Path::new(".") {
        mount.root_path().to_path_buf()
    } else {
        mount.root_path().join(&start_rel)
    };
    secrets.check_path(&start_rel, Some(&candidate_abs))?;

    // Verify `start_rel` is confined inside the mount, exists, is a directory, and has no symlinks.
    let start_root_display = WorkspaceJail::format_rel_path(&start_rel);
    let (_, start_rel, start_abs) =
        jail.verify_dir_path(Some(mount.alias()), &start_root_display)?;

    let max_depth = req
        .max_depth
        .unwrap_or(DEFAULT_LIST_DEPTH)
        .clamp(1, MAX_LIST_DEPTH);
    let limit = req
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let offset = match req.cursor.as_deref() {
        None | Some("") => 0usize,
        Some(raw) => raw.parse::<usize>().map_err(|_| {
            PcError::InvalidInput(format!("invalid pagination cursor: '{raw}'"))
        })?,
    };

    let rel_prefix = if start_rel == Path::new(".") {
        ""
    } else {
        start_root_display.as_str()
    };

    // Fast path: serve directly from the in-memory FileIndex (zero readdir, zero stat)
    // when hidden files are not requested.
    if !req.include_hidden {
        let indexed_files = jail.get_or_build_file_index(mount.alias())?;
        let prefix_len = if rel_prefix.is_empty() {
            0
        } else {
            rel_prefix.len() + 1
        };

        let mut indexed_entries: Vec<IndexedListEntry<'_>> =
            Vec::with_capacity(indexed_files.len().min(256));
        let mut seen_dirs: HashSet<&str> = HashSet::with_capacity(64);
        let mut scan_truncated = false;

        for entry in indexed_files.iter() {
            if indexed_entries.len() >= MAX_LIST_SCAN {
                scan_truncated = true;
                break;
            }

            let sub = if rel_prefix.is_empty() {
                entry.rel_display.as_str()
            } else if entry.rel_display.len() > prefix_len
                && entry.rel_display.starts_with(rel_prefix)
                && entry.rel_display.as_bytes().get(rel_prefix.len()) == Some(&b'/')
            {
                &entry.rel_display[prefix_len..]
            } else {
                continue;
            };

            if secrets.is_path_blocked(Path::new(&entry.rel_display), Some(&entry.abs_path)) {
                continue;
            }

            let mut depth = 1usize;
            let mut scan_pos = 0usize;
            while let Some(rel_slash) = sub[scan_pos..].find('/') {
                let slash_in_sub = scan_pos + rel_slash;
                if depth <= max_depth {
                    let dir_path = &entry.rel_display[..prefix_len + slash_in_sub];
                    if seen_dirs.insert(dir_path)
                        && !secrets.is_path_blocked(Path::new(dir_path), None)
                    {
                        if indexed_entries.len() >= MAX_LIST_SCAN {
                            scan_truncated = true;
                            break;
                        }
                        let dir_name = &sub[scan_pos..slash_in_sub];
                        indexed_entries.push(IndexedListEntry {
                            path: dir_path,
                            name: dir_name,
                            is_dir: true,
                            size_bytes: 0,
                            mtime_nanos: 0,
                        });
                    }
                }
                depth += 1;
                scan_pos = slash_in_sub + 1;
                if depth > max_depth {
                    break;
                }
            }

            if scan_truncated {
                break;
            }

            if depth <= max_depth {
                if indexed_entries.len() >= MAX_LIST_SCAN {
                    scan_truncated = true;
                    break;
                }
                let file_name = &sub[scan_pos..];
                indexed_entries.push(IndexedListEntry {
                    path: entry.rel_display.as_str(),
                    name: file_name,
                    is_dir: false,
                    size_bytes: entry.size,
                    mtime_nanos: entry.mtime_nanos,
                });
            }
        }

        if !indexed_entries.is_empty() {
            let total_matched = indexed_entries.len();
            let slice_start = offset.min(total_matched);
            let slice_end = slice_start.saturating_add(limit).min(total_matched);
            let has_more = slice_end < total_matched || scan_truncated;
            let next_cursor = if slice_end < total_matched {
                Some(slice_end.to_string())
            } else {
                None
            };

            if slice_start < slice_end {
                if slice_end < total_matched {
                    indexed_entries
                        .select_nth_unstable_by(slice_end - 1, |a, b| a.path.cmp(b.path));
                    indexed_entries[..slice_end].sort_unstable_by(|a, b| a.path.cmp(b.path));
                } else {
                    indexed_entries.sort_unstable_by(|a, b| a.path.cmp(b.path));
                }
            }

            let entries = indexed_entries
                .into_iter()
                .skip(slice_start)
                .take(slice_end.saturating_sub(slice_start))
                .map(|item| FsListEntry {
                    path: item.path.to_string(),
                    name: item.name.to_string(),
                    kind: if item.is_dir {
                        "dir".to_string()
                    } else {
                        "file".to_string()
                    },
                    size_bytes: item.size_bytes,
                    modified_at: mtime_nanos_to_rfc3339(item.mtime_nanos),
                })
                .collect();

            return Ok(FsListResponse {
                workspace: mount.alias().to_string(),
                root: start_root_display,
                entries,
                total_matched,
                truncated: has_more,
                next_cursor,
            });
        }
    }

    let mut collected: Vec<RawListEntry> = Vec::with_capacity(64);
    let mut scan_truncated = false;
    collect_dir_entries(
        secrets,
        &start_rel,
        rel_prefix,
        &start_abs,
        1,
        max_depth,
        req.include_hidden,
        &mut collected,
        &mut scan_truncated,
    )?;

    let total_matched = collected.len();
    let slice_start = offset.min(total_matched);
    let slice_end = slice_start.saturating_add(limit).min(total_matched);
    let has_more = slice_end < total_matched || scan_truncated;
    let next_cursor = if slice_end < total_matched {
        Some(slice_end.to_string())
    } else {
        None
    };

    if slice_start < slice_end {
        if slice_end < total_matched {
            collected.select_nth_unstable_by(slice_end - 1, |a, b| a.path.cmp(&b.path));
            collected[..slice_end].sort_unstable_by(|a, b| a.path.cmp(&b.path));
        } else {
            collected.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        }
    }

    // Only stat non-directory entries that fall inside the returned page `[slice_start..slice_end]`.
    let entries = collected
        .into_iter()
        .skip(slice_start)
        .take(slice_end.saturating_sub(slice_start))
        .map(|raw| {
            let (size_bytes, modified_at) = if raw.is_dir {
                (0, None)
            } else {
                match std::fs::metadata(&raw.abs_path) {
                    Ok(meta) => {
                        let mtime = meta.modified().ok().map(system_time_to_rfc3339);
                        (meta.len(), mtime)
                    }
                    Err(_) => (0, None),
                }
            };
            FsListEntry {
                path: raw.path,
                name: raw.name,
                kind: if raw.is_dir {
                    "dir".to_string()
                } else {
                    "file".to_string()
                },
                size_bytes,
                modified_at,
            }
        })
        .collect();

    Ok(FsListResponse {
        workspace: mount.alias().to_string(),
        root: start_root_display,
        entries,
        total_matched,
        truncated: has_more,
        next_cursor,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_dir_entries(
    secrets: &SecretGuard,
    rel_dir: &Path,
    rel_prefix: &str,
    dir_abs: &Path,
    depth: usize,
    max_depth: usize,
    include_hidden: bool,
    out: &mut Vec<RawListEntry>,
    scan_truncated: &mut bool,
) -> Result<(), PcError> {
    if out.len() >= MAX_LIST_SCAN {
        *scan_truncated = true;
        return Ok(());
    }

    let fast_entries = crate::simd_metal::read_dir_fast(dir_abs)
        .map_err(|e| map_list_io_error(e, rel_dir))?;

    let mut subdirs: Vec<(PathBuf, String, PathBuf)> = Vec::new();

    for entry in fast_entries {
        if out.len() >= MAX_LIST_SCAN {
            *scan_truncated = true;
            break;
        }

        if entry.is_symlink || entry.name == "." || entry.name == ".." {
            continue;
        }
        if !include_hidden && entry.name.starts_with('.') {
            continue;
        }
        if !entry.is_dir && !entry.is_file {
            continue;
        }

        let child_rel = if rel_prefix.is_empty() {
            PathBuf::from(&entry.name)
        } else {
            rel_dir.join(&entry.name)
        };
        let child_abs = dir_abs.join(&entry.name);
        if secrets.is_path_blocked(&child_rel, Some(&child_abs)) {
            continue;
        }

        let is_dir = entry.is_dir;
        let path_display = if rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_prefix}/{}", entry.name)
        };
        if is_dir && depth < max_depth {
            subdirs.push((child_rel, path_display.clone(), child_abs.clone()));
        }

        out.push(RawListEntry {
            path: path_display,
            name: entry.name,
            is_dir,
            abs_path: child_abs,
        });
    }

    for (child_rel, child_prefix, child_abs) in subdirs {
        if out.len() >= MAX_LIST_SCAN {
            *scan_truncated = true;
            break;
        }
        collect_dir_entries(
            secrets,
            &child_rel,
            &child_prefix,
            &child_abs,
            depth + 1,
            max_depth,
            include_hidden,
            out,
            scan_truncated,
        )?;
    }

    Ok(())
}

fn map_list_io_error(err: io::Error, rel: &Path) -> PcError {
    let display = WorkspaceJail::format_rel_path(rel);
    match err.kind() {
        io::ErrorKind::NotFound => PcError::NotFound(format!("not found: {display}")),
        io::ErrorKind::PermissionDenied => {
            PcError::Forbidden(format!("permission denied: {display}"))
        }
        io::ErrorKind::InvalidInput => PcError::InvalidInput(format!("invalid path: {display}")),
        _ => PcError::Internal(format!("I/O error on '{display}': {err}")),
    }
}

/// Reads a bounded line slice from a confined text file with SHA-256 ETag and secret redaction.
pub fn fs_read(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: FsReadRequest,
) -> Result<FsReadResponse, PcError> {
    let max_bytes = req
        .max_bytes
        .unwrap_or(DEFAULT_READ_MAX_BYTES)
        .clamp(1, HARD_READ_MAX_BYTES);

    let prepared = prepare_file_slice(
        jail,
        secrets,
        req.workspace.as_deref(),
        &req.path,
        req.start_line,
        req.end_line,
        req.known_etag.as_deref(),
    )?;

    Ok(finalize_file_slice(prepared, max_bytes, secrets))
}

/// Reads multiple files in one call using exact max-min fair byte budgeting across items.
pub fn fs_read_batch(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: FsReadBatchRequest,
) -> Result<FsReadBatchResponse, PcError> {
    if req.items.len() > MAX_BATCH_ITEMS {
        return Err(PcError::InvalidInput(format!(
            "batch read limited to {MAX_BATCH_ITEMS} items (got {})",
            req.items.len()
        )));
    }

    let total_budget = req
        .total_byte_budget
        .unwrap_or(DEFAULT_BATCH_BUDGET)
        .clamp(1, HARD_BATCH_BUDGET);

    let mut prepared_items: Vec<Result<PreparedRead, (String, String)>> =
        Vec::with_capacity(req.items.len());

    for item in &req.items {
        let ws = item.workspace.as_deref().or(req.workspace.as_deref());
        match prepare_file_slice(
            jail,
            secrets,
            ws,
            &item.path,
            item.start_line,
            item.end_line,
            item.known_etag.as_deref(),
        ) {
            Ok(p) => prepared_items.push(Ok(p)),
            Err(e) => prepared_items.push(Err((item.path.clone(), e.to_string()))),
        }
    }

    // Collect byte demands for active (non-error, non-unchanged) items.
    let demands: Vec<usize> = prepared_items
        .iter()
        .map(|res| match res {
            Ok(p) if !p.unchanged => p.raw_slice.len(),
            _ => 0,
        })
        .collect();

    let allocations = allocate_max_min_fair(&demands, total_budget);

    let mut entries = Vec::with_capacity(prepared_items.len());
    let mut used_bytes = 0usize;

    for (res, budget) in prepared_items.into_iter().zip(allocations) {
        match res {
            Ok(p) => {
                let path = p.path.clone();
                let resp = finalize_file_slice(p, budget, secrets);
                if let Some(ref content) = resp.content {
                    used_bytes = used_bytes.saturating_add(content.len());
                }
                entries.push(FsReadBatchEntry {
                    path,
                    result: Some(resp),
                    error: None,
                });
            }
            Err((path, err_msg)) => {
                entries.push(FsReadBatchEntry {
                    path,
                    result: None,
                    error: Some(err_msg),
                });
            }
        }
    }

    Ok(FsReadBatchResponse {
        total_budget_bytes: total_budget,
        used_bytes,
        entries,
    })
}

/// Computes exact max-min fair (water-filling) byte allocations for `demands` under `total_budget`.
#[must_use]
pub fn allocate_max_min_fair(demands: &[usize], total_budget: usize) -> Vec<usize> {
    let mut alloc = vec![0usize; demands.len()];
    let mut active: Vec<usize> = demands
        .iter()
        .enumerate()
        .filter_map(|(i, &d)| if d > 0 { Some(i) } else { None })
        .collect();

    let mut remaining = total_budget;

    while !active.is_empty() && remaining > 0 {
        let fair_share = remaining / active.len();
        if fair_share == 0 {
            for idx in active.into_iter().take(remaining) {
                alloc[idx] = alloc[idx].saturating_add(1);
            }
            break;
        }

        let mut satisfied_any = false;
        let mut next_active = Vec::with_capacity(active.len());

        for idx in active {
            if demands[idx] <= fair_share {
                alloc[idx] = demands[idx];
                remaining = remaining.saturating_sub(demands[idx]);
                satisfied_any = true;
            } else {
                next_active.push(idx);
            }
        }

        if !satisfied_any {
            let count = next_active.len();
            let base = remaining / count;
            let extra = remaining % count;
            for (pos, idx) in next_active.into_iter().enumerate() {
                let grant = base + usize::from(pos < extra);
                alloc[idx] = grant.min(demands[idx]);
            }
            break;
        }

        active = next_active;
    }

    alloc
}

struct PreparedRead {
    workspace: String,
    path: String,
    sha256: String,
    unchanged: bool,
    total_lines: usize,
    start_line: usize,
    end_line: usize,
    slice_truncated_by_lines: bool,
    size_bytes: u64,
    raw_slice: String,
}

fn prepare_file_slice(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    workspace: Option<&str>,
    raw_path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    known_etag: Option<&str>,
) -> Result<PreparedRead, PcError> {
    let mount = jail.resolve_mount(workspace)?;
    let rel = WorkspaceJail::validate_rel_path(raw_path)?;
    let abs = mount.root_path().join(&rel);
    secrets.check_path(&rel, Some(&abs))?;

    let (alias, clean_rel, file) = jail.open_read(Some(mount.alias()), raw_path)?;
    let meta = file
        .metadata()
        .map_err(|e| PcError::Internal(format!("failed to stat file: {e}")))?;
    let size_bytes = meta.len();
    if size_bytes > MAX_FILE_LOAD_BYTES as u64 {
        return Err(PcError::InvalidInput(format!(
            "file '{}' exceeds maximum readable size ({} bytes > {} bytes)",
            WorkspaceJail::format_rel_path(&clean_rel),
            size_bytes,
            MAX_FILE_LOAD_BYTES
        )));
    }

    let mut bytes = Vec::with_capacity(usize::try_from(size_bytes).unwrap_or(0));
    file.take(MAX_FILE_LOAD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| PcError::Internal(format!("failed to read file: {e}")))?;

    if crate::simd_metal::contains_nul(&bytes) {
        return Err(PcError::InvalidInput(format!(
            "file '{}' appears to be binary",
            WorkspaceJail::format_rel_path(&clean_rel)
        )));
    }

    let sha256 = crate::checkpoint::sha256_hex(&bytes);
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let display_path = WorkspaceJail::format_rel_path(&clean_rel);

    if let Some(etag) = known_etag {
        if etag.eq_ignore_ascii_case(&sha256) {
            return Ok(PreparedRead {
                workspace: alias,
                path: display_path,
                sha256,
                unchanged: true,
                total_lines,
                start_line: 0,
                end_line: 0,
                slice_truncated_by_lines: false,
                size_bytes,
                raw_slice: String::new(),
            });
        }
    }

    if total_lines == 0 {
        return Ok(PreparedRead {
            workspace: alias,
            path: display_path,
            sha256,
            unchanged: false,
            total_lines: 0,
            start_line: 0,
            end_line: 0,
            slice_truncated_by_lines: false,
            size_bytes,
            raw_slice: String::new(),
        });
    }

    let req_start = start_line.unwrap_or(1).max(1);
    let req_end = end_line
        .unwrap_or_else(|| req_start.saturating_add(DEFAULT_READ_LINES - 1))
        .min(total_lines);

    if req_start > total_lines || req_end < req_start {
        return Ok(PreparedRead {
            workspace: alias,
            path: display_path,
            sha256,
            unchanged: false,
            total_lines,
            start_line: req_start,
            end_line: req_start.saturating_sub(1),
            slice_truncated_by_lines: false,
            size_bytes,
            raw_slice: String::new(),
        });
    }

    let raw_slice = lines[req_start - 1..req_end].join("\n");
    let slice_truncated_by_lines = req_end < total_lines;

    Ok(PreparedRead {
        workspace: alias,
        path: display_path,
        sha256,
        unchanged: false,
        total_lines,
        start_line: req_start,
        end_line: req_end,
        slice_truncated_by_lines,
        size_bytes,
        raw_slice,
    })
}

fn finalize_file_slice(
    prepared: PreparedRead,
    byte_budget: usize,
    secrets: &SecretGuard,
) -> FsReadResponse {
    if prepared.unchanged {
        return FsReadResponse {
            workspace: prepared.workspace,
            path: prepared.path,
            sha256: prepared.sha256,
            unchanged: true,
            total_lines: prepared.total_lines,
            start_line: 0,
            end_line: 0,
            truncated: false,
            size_bytes: prepared.size_bytes,
            redacted_secrets: 0,
            content: None,
        };
    }

    let (bounded, hit_byte_limit) = truncate_utf8_bytes(&prepared.raw_slice, byte_budget);
    let actual_end_line = if bounded.is_empty() {
        if prepared.total_lines == 0 {
            0
        } else {
            prepared.start_line.saturating_sub(1)
        }
    } else if hit_byte_limit {
        let kept_lines = bounded.lines().count().max(1);
        prepared
            .start_line
            .saturating_add(kept_lines - 1)
            .min(prepared.end_line)
    } else {
        prepared.end_line
    };

    let (redacted, redacted_secrets) = secrets.redact_text(bounded);

    FsReadResponse {
        workspace: prepared.workspace,
        path: prepared.path,
        sha256: prepared.sha256,
        unchanged: false,
        total_lines: prepared.total_lines,
        start_line: prepared.start_line,
        end_line: actual_end_line,
        truncated: prepared.slice_truncated_by_lines || hit_byte_limit,
        size_bytes: prepared.size_bytes,
        redacted_secrets,
        content: Some(redacted),
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

/// Extracts a lightweight symbol/heading outline for Rust, Python, TS/JS, Go, and Markdown files.
pub fn fs_outline(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    req: FsOutlineRequest,
) -> Result<FsOutlineResponse, PcError> {
    let mount = jail.resolve_mount(req.workspace.as_deref())?;
    let rel = WorkspaceJail::validate_rel_path(&req.path)?;
    let abs = mount.root_path().join(&rel);
    secrets.check_path(&rel, Some(&abs))?;

    let (alias, clean_rel, bytes, _) =
        jail.read_bytes(Some(mount.alias()), &req.path, MAX_FILE_LOAD_BYTES)?;

    if crate::simd_metal::contains_nul(&bytes) {
        return Err(PcError::InvalidInput(format!(
            "file '{}' appears to be binary",
            WorkspaceJail::format_rel_path(&clean_rel)
        )));
    }

    let text = String::from_utf8_lossy(&bytes);
    let total_lines = text.lines().count();
    let max_symbols = req
        .max_symbols
        .unwrap_or(DEFAULT_OUTLINE_SYMBOLS)
        .clamp(1, HARD_OUTLINE_SYMBOLS);

    let ext = clean_rel
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let (language, mut symbols, truncated) = match ext.as_str() {
        "rs" => ("rust", extract_rust_outline(&text, max_symbols), false),
        "py" | "pyi" => ("python", extract_python_outline(&text, max_symbols), false),
        "ts" | "tsx" | "mts" | "cts" => {
            ("typescript", extract_ts_js_outline(&text, max_symbols), false)
        }
        "js" | "jsx" | "mjs" | "cjs" => {
            ("javascript", extract_ts_js_outline(&text, max_symbols), false)
        }
        "go" => ("go", extract_go_outline(&text, max_symbols), false),
        "md" | "markdown" | "mdx" => {
            ("markdown", extract_markdown_outline(&text, max_symbols), false)
        }
        _ => ("unknown", Vec::new(), false),
    };

    let mut was_truncated = truncated;
    if symbols.len() > max_symbols {
        symbols.truncate(max_symbols);
        was_truncated = true;
    }

    for sym in &mut symbols {
        sym.signature = secrets.redact(&sym.signature);
    }

    Ok(FsOutlineResponse {
        workspace: alias,
        path: WorkspaceJail::format_rel_path(&clean_rel),
        language: language.to_string(),
        total_lines,
        symbols,
        truncated: was_truncated,
    })
}

fn extract_rust_outline(text: &str, max_symbols: usize) -> Vec<OutlineSymbol> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| {
            Regex::new(
                r#"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|async|const|unsafe)\s+)*(?:extern\s+(?:"[^"]*"\s+)?)?(fn|struct|enum|trait|impl|mod|type|const|static|macro_rules!)\s+([A-Za-z_][A-Za-z0-9_:<>,\s]*?)(?:\s*[({;=]|$)"#,
            )
            .ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if let Some(caps) = re.captures(line) {
            let kind = caps.get(1).map_or("symbol", |m| m.as_str()).trim_end_matches('!');
            let raw_name = caps.get(2).map_or("", |m| m.as_str()).trim();
            let name = raw_name.split(['<', '(']).next().unwrap_or(raw_name).trim();
            if !name.is_empty() {
                out.push(OutlineSymbol {
                    kind: kind.to_string(),
                    name: name.to_string(),
                    line: idx + 1,
                    signature: trim_sig(line),
                });
                if out.len() > max_symbols {
                    break;
                }
            }
        }
    }
    out
}

fn extract_python_outline(text: &str, max_symbols: usize) -> Vec<OutlineSymbol> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| {
            Regex::new(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)").ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if let Some(caps) = re.captures(line) {
            let kind = caps.get(1).map_or("def", |m| m.as_str());
            let name = caps.get(2).map_or("", |m| m.as_str());
            out.push(OutlineSymbol {
                kind: kind.to_string(),
                name: name.to_string(),
                line: idx + 1,
                signature: trim_sig(line),
            });
            if out.len() > max_symbols {
                break;
            }
        }
    }
    out
}

fn extract_ts_js_outline(text: &str, max_symbols: usize) -> Vec<OutlineSymbol> {
    static RE_DECL: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_ARROW: OnceLock<Option<Regex>> = OnceLock::new();

    let re_decl = RE_DECL
        .get_or_init(|| {
            Regex::new(
                r"^\s*(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
            )
            .ok()
        })
        .as_ref();
    let re_arrow = RE_ARROW
        .get_or_init(|| {
            Regex::new(
                r"^\s*(?:export\s+)?(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>",
            )
            .ok()
        })
        .as_ref();

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if let Some(caps) = re_decl.and_then(|r| r.captures(line)) {
            let kind = caps.get(1).map_or("function", |m| m.as_str());
            let name = caps.get(2).map_or("", |m| m.as_str());
            out.push(OutlineSymbol {
                kind: kind.to_string(),
                name: name.to_string(),
                line: idx + 1,
                signature: trim_sig(line),
            });
        } else if let Some(caps) = re_arrow.and_then(|r| r.captures(line)) {
            let name = caps.get(2).map_or("", |m| m.as_str());
            out.push(OutlineSymbol {
                kind: "function".to_string(),
                name: name.to_string(),
                line: idx + 1,
                signature: trim_sig(line),
            });
        }
        if out.len() > max_symbols {
            break;
        }
    }
    out
}

fn extract_go_outline(text: &str, max_symbols: usize) -> Vec<OutlineSymbol> {
    static RE_FUNC: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_TYPE: OnceLock<Option<Regex>> = OnceLock::new();

    let re_func = RE_FUNC
        .get_or_init(|| {
            Regex::new(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)").ok()
        })
        .as_ref();
    let re_type = RE_TYPE
        .get_or_init(|| {
            Regex::new(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface|\S+)").ok()
        })
        .as_ref();

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if let Some(caps) = re_func.and_then(|r| r.captures(line)) {
            let name = caps.get(1).map_or("", |m| m.as_str());
            out.push(OutlineSymbol {
                kind: "func".to_string(),
                name: name.to_string(),
                line: idx + 1,
                signature: trim_sig(line),
            });
        } else if let Some(caps) = re_type.and_then(|r| r.captures(line)) {
            let name = caps.get(1).map_or("", |m| m.as_str());
            let rhs = caps.get(2).map_or("type", |m| m.as_str());
            let kind = match rhs {
                "struct" => "struct",
                "interface" => "interface",
                _ => "type",
            };
            out.push(OutlineSymbol {
                kind: kind.to_string(),
                name: name.to_string(),
                line: idx + 1,
                signature: trim_sig(line),
            });
        }
        if out.len() > max_symbols {
            break;
        }
    }
    out
}

fn extract_markdown_outline(text: &str, max_symbols: usize) -> Vec<OutlineSymbol> {
    let mut out = Vec::new();
    let mut in_fence = false;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) {
            let rest = &trimmed[hashes..];
            if rest.starts_with(' ') || rest.starts_with('\t') {
                let title = rest.trim().trim_end_matches('#').trim();
                if !title.is_empty() {
                    out.push(OutlineSymbol {
                        kind: format!("h{hashes}"),
                        name: title.to_string(),
                        line: idx + 1,
                        signature: trim_sig(trimmed),
                    });
                    if out.len() > max_symbols {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn trim_sig(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 160 {
        trimmed.to_string()
    } else {
        let (prefix, _) = truncate_utf8_bytes(trimmed, 157);
        format!("{prefix}...")
    }
}

fn mtime_nanos_to_rfc3339(mtime_nanos: u128) -> Option<String> {
    if mtime_nanos == 0 {
        return None;
    }
    let secs = i64::try_from(mtime_nanos / 1_000_000_000).ok()?;
    Some(epoch_secs_to_rfc3339(secs))
}

fn system_time_to_rfc3339(time: std::time::SystemTime) -> String {
    let secs = match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(0),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(0),
    };
    epoch_secs_to_rfc3339(secs)
}

fn epoch_secs_to_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pc_core::WorkspaceMount;
    use pc_core::util::TempDir;

    fn setup_workspace() -> (TempDir, WorkspaceJail, SecretGuard) {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub struct Alpha;\npub async fn beta(x: u32) -> u32 {\n    x + 1\n}\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("README.md"),
            "# Title\n```rust\n# not a heading\n```\n## Section Two\nBody\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join(".env"), "API_KEY=supersecret123456\n").unwrap();
        std::fs::write(tmp.path().join(".env.example"), "API_KEY=changeme\n").unwrap();

        let jail = WorkspaceJail::new(&[WorkspaceMount {
            alias: "repo".to_string(),
            path: tmp.path().to_path_buf(),
            mode: MountMode::ReadWrite,
        }])
        .unwrap();
        let secrets = SecretGuard::default();
        (tmp, jail, secrets)
    }

    #[test]
    fn fs_list_paginates_and_hides_secrets() {
        let (_tmp, jail, secrets) = setup_workspace();

        let resp = fs_list(
            &jail,
            &secrets,
            FsListRequest {
                include_hidden: true,
                limit: Some(2),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(resp.workspace, "repo");
        assert!(resp.entries.iter().all(|e| e.name != ".env"));
        assert_eq!(resp.entries.len(), 2);
        assert!(resp.next_cursor.is_some());

        let page2 = fs_list(
            &jail,
            &secrets,
            FsListRequest {
                include_hidden: true,
                limit: Some(10),
                cursor: resp.next_cursor,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!page2.entries.is_empty());
        assert!(page2.next_cursor.is_none());
    }

    #[test]
    fn fs_read_returns_slice_etag_and_unchanged_receipt() {
        let (_tmp, jail, secrets) = setup_workspace();

        let first = fs_read(
            &jail,
            &secrets,
            FsReadRequest {
                path: "src/lib.rs".to_string(),
                start_line: Some(1),
                end_line: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!first.unchanged);
        assert_eq!(first.total_lines, 4);
        assert!(first.truncated);
        assert_eq!(first.sha256.len(), 64);
        assert!(first.content.as_deref().unwrap().contains("pub struct Alpha;"));

        let second = fs_read(
            &jail,
            &secrets,
            FsReadRequest {
                path: "src/lib.rs".to_string(),
                known_etag: Some(first.sha256.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(second.unchanged);
        assert!(second.content.is_none());
        assert_eq!(second.sha256, first.sha256);
    }

    #[test]
    fn max_min_fair_budget_gives_small_files_full_content() {
        let alloc = allocate_max_min_fair(&[10, 100, 100], 90);
        // Small file gets 10, remaining 80 split 40/40 between the two large files.
        assert_eq!(alloc, vec![10, 40, 40]);

        let alloc2 = allocate_max_min_fair(&[5, 15, 200], 100);
        // 5 + 15 = 20, remaining 80 goes to the 200-byte file.
        assert_eq!(alloc2, vec![5, 15, 80]);
    }

    #[test]
    fn fs_outline_extracts_rust_and_markdown_symbols() {
        let (_tmp, jail, secrets) = setup_workspace();

        let rs = fs_outline(
            &jail,
            &secrets,
            FsOutlineRequest {
                path: "src/lib.rs".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rs.language, "rust");
        assert_eq!(rs.symbols.len(), 2);
        assert_eq!(rs.symbols[0].kind, "struct");
        assert_eq!(rs.symbols[0].name, "Alpha");
        assert_eq!(rs.symbols[1].kind, "fn");
        assert_eq!(rs.symbols[1].name, "beta");

        let md = fs_outline(
            &jail,
            &secrets,
            FsOutlineRequest {
                path: "README.md".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(md.language, "markdown");
        assert_eq!(md.symbols.len(), 2);
        assert_eq!(md.symbols[0].name, "Title");
        assert_eq!(md.symbols[1].name, "Section Two");
    }
}
