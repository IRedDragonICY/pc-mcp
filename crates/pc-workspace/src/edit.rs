#![forbid(unsafe_code)]

//! Ergonomic LLM file-editing tools (`run_edit`, `run_write_file`, `run_batch_replace`)
//! backed by [`WorkspaceJail`], [`CheckpointStore`], and [`SecretGuard`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pc_core::PcError;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{sha256_hex, CheckpointManager};
use crate::jail::WorkspaceJail;
use crate::secrets::SecretGuard;

/// Public alias for the workspace checkpoint store (`CheckpointManager`).
pub type CheckpointStore = CheckpointManager;

/// Maximum file size permitted for in-memory text editing (16 MiB).
const MAX_EDIT_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum file size permitted for full-file writes and overwrite snapshots (32 MiB).
const MAX_WRITE_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum per-file size scanned during batch replace (4 MiB).
const MAX_BATCH_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum UTF-8 byte length of the unified diff preview returned by `run_edit` (8 KiB).
const MAX_DIFF_PREVIEW_BYTES: usize = 8 * 1024;
/// Maximum allowed query byte length for `run_batch_replace`.
const MAX_BATCH_QUERY_BYTES: usize = 2048;
/// Default maximum number of files modified by `run_batch_replace`.
const DEFAULT_BATCH_MAX_FILES: usize = 100;
/// Hard ceiling on files modified in a single `run_batch_replace` call.
const HARD_BATCH_MAX_FILES: usize = 500;
/// Synthetic manifest path used when snapshotting a multi-file batch replace atomically.
const BATCH_BUNDLE_REL_PATH: &str = ".pc-batch-replace-bundle.json";

fn default_true() -> bool {
    true
}

/// Request for an exact-string search-and-replace edit on a single UTF-8 file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRequest {
    #[serde(default, alias = "mount")]
    pub workspace: String,
    pub path: String,
    pub old_string: String,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// Response returned after `run_edit` completes successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditResponse {
    pub mount: String,
    pub path: String,
    pub replacements: usize,
    pub bytes_written: usize,
    pub checkpoint_id: String,
    pub diff_preview: String,
}

/// Request for creating or overwriting a UTF-8 file atomically inside a writable mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileRequest {
    #[serde(default, alias = "mount")]
    pub workspace: String,
    pub path: String,
    pub content: String,
    #[serde(default = "default_true")]
    pub create_dirs: bool,
}

/// Response returned after `run_write_file` completes successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileResponse {
    pub mount: String,
    pub path: String,
    pub created: bool,
    pub bytes_written: usize,
    pub lines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
}

/// Request for a workspace-wide (or subdirectory-scoped) literal or regex batch replace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReplaceRequest {
    #[serde(default, alias = "mount")]
    pub workspace: String,
    #[serde(default)]
    pub path: Option<String>,
    pub query: String,
    pub replacement: String,
    #[serde(default)]
    pub is_regex: bool,
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub max_files: Option<usize>,
}

/// Per-file summary entry within a [`BatchReplaceResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFileChange {
    pub path: String,
    pub replacements: usize,
}

/// Response returned after `run_batch_replace` completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReplaceResponse {
    pub mount: String,
    pub dry_run: bool,
    pub files_modified: usize,
    pub total_replacements: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub changes: Vec<BatchFileChange>,
}

#[derive(Debug, Serialize)]
struct BatchCheckpointBundle<'a> {
    mount: &'a str,
    files: Vec<BatchCheckpointEntry<'a>>,
}

#[derive(Debug, Serialize)]
struct BatchCheckpointEntry<'a> {
    path: &'a str,
    sha256: String,
    content: &'a str,
}

struct PlannedBatchEdit {
    rel_path: String,
    original_bytes: Arc<[u8]>,
    updated_text: String,
    replacements: usize,
}

/// Performs an ergonomic exact-string edit on a confined UTF-8 file, taking a pre-mutation
/// checkpoint snapshot, writing atomically, and returning a unified diff preview capped at 8 KiB.
pub fn run_edit(
    jail: &WorkspaceJail,
    checkpoints: &CheckpointStore,
    secrets: &SecretGuard,
    req: EditRequest,
) -> Result<EditResponse, PcError> {
    if req.old_string.is_empty() {
        return Err(PcError::InvalidInput(
            "old_string must not be empty".to_string(),
        ));
    }

    let ws_opt = workspace_option(&req.workspace);
    let mounted = jail.require_writable(ws_opt)?;
    let alias = mounted.alias().to_string();

    let clean_rel = WorkspaceJail::validate_rel_path(&req.path)?;
    if clean_rel == Path::new(".") {
        return Err(PcError::InvalidInput(
            "path must target a regular file, not workspace root '.'".to_string(),
        ));
    }
    let rel_str = WorkspaceJail::format_rel_path(&clean_rel);
    let abs_path = mounted.root_path().join(&clean_rel);
    secrets.check_path(&clean_rel, Some(&abs_path))?;

    let (_, _, original_bytes, truncated) =
        jail.read_bytes(Some(&alias), &rel_str, MAX_EDIT_FILE_BYTES)?;
    if truncated {
        return Err(PcError::InvalidInput(format!(
            "file '{}' exceeds maximum editable size of {} bytes",
            rel_str, MAX_EDIT_FILE_BYTES
        )));
    }

    let original_text = String::from_utf8(original_bytes.clone()).map_err(|_| {
        PcError::InvalidInput(format!(
            "file '{}' is not valid UTF-8 and cannot be text-edited",
            rel_str
        ))
    })?;

    let occurrences = original_text.matches(req.old_string.as_str()).count();
    if occurrences == 0 {
        return Err(PcError::InvalidInput(format!(
            "old_string not found in '{}'",
            rel_str
        )));
    }
    if occurrences > 1 && !req.replace_all {
        return Err(PcError::Conflict(format!(
            "old_string matched {occurrences} times in '{}'; set replace_all: true or provide more surrounding context",
            rel_str
        )));
    }

    let (updated_text, replacements) = if req.replace_all {
        (
            original_text.replace(req.old_string.as_str(), &req.new_string),
            occurrences,
        )
    } else {
        (
            original_text.replacen(req.old_string.as_str(), &req.new_string, 1),
            1,
        )
    };

    let checkpoint_id = checkpoints.snapshot_file(&alias, &rel_str, &original_bytes, "fs_edit")?;

    let new_bytes = updated_text.as_bytes();
    jail.write_atomic(Some(&alias), &rel_str, new_bytes)?;

    let diff_preview = build_diff_preview(&rel_str, &original_text, &updated_text, secrets);

    Ok(EditResponse {
        mount: alias,
        path: rel_str,
        replacements,
        bytes_written: new_bytes.len(),
        checkpoint_id,
        diff_preview,
    })
}

/// Creates or overwrites a UTF-8 file atomically inside a writable mount.
///
/// Enforces [`SecretGuard`], optionally creates missing parent directories inside the jail
/// when `create_dirs` is `true`, and snapshots any overwritten file into `checkpoints` first.
pub fn run_write_file(
    jail: &WorkspaceJail,
    checkpoints: &CheckpointStore,
    secrets: &SecretGuard,
    req: WriteFileRequest,
) -> Result<WriteFileResponse, PcError> {
    if req.content.len() > MAX_WRITE_FILE_BYTES {
        return Err(PcError::InvalidInput(format!(
            "content exceeds maximum writable size of {} bytes",
            MAX_WRITE_FILE_BYTES
        )));
    }

    let ws_opt = workspace_option(&req.workspace);
    let mounted = jail.require_writable(ws_opt)?;
    let alias = mounted.alias().to_string();

    let clean_rel = WorkspaceJail::validate_rel_path(&req.path)?;
    if clean_rel == Path::new(".") {
        return Err(PcError::InvalidInput(
            "path must target a regular file, not workspace root '.'".to_string(),
        ));
    }
    let rel_str = WorkspaceJail::format_rel_path(&clean_rel);
    let abs_path = mounted.root_path().join(&clean_rel);
    secrets.check_path(&clean_rel, Some(&abs_path))?;

    if !req.create_dirs {
        if let Some(parent) = clean_rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            let parent_str = WorkspaceJail::format_rel_path(parent);
            let (_, _, parent_meta) = jail.symlink_metadata(Some(&alias), &parent_str)?;
            if !parent_meta.is_dir() {
                return Err(PcError::InvalidInput(format!(
                    "parent path '{}' is not a directory",
                    parent_str
                )));
            }
        }
    }

    let (created, checkpoint_id) = match jail.symlink_metadata(Some(&alias), &rel_str) {
        Ok((_, _, meta)) => {
            if meta.file_type().is_symlink() {
                return Err(PcError::Forbidden(format!(
                    "symlinks are forbidden: {rel_str}"
                )));
            }
            if !meta.is_file() {
                return Err(PcError::InvalidInput(format!(
                    "target path '{}' exists and is not a regular file",
                    rel_str
                )));
            }
            let (_, _, existing_bytes, truncated) =
                jail.read_bytes(Some(&alias), &rel_str, MAX_WRITE_FILE_BYTES)?;
            if truncated {
                return Err(PcError::InvalidInput(format!(
                    "existing file '{}' exceeds maximum checkpointable size of {} bytes",
                    rel_str, MAX_WRITE_FILE_BYTES
                )));
            }
            let id =
                checkpoints.snapshot_file(&alias, &rel_str, &existing_bytes, "fs_write_file")?;
            (false, Some(id))
        }
        Err(PcError::NotFound(_)) => (true, None),
        Err(err) => return Err(err),
    };

    let bytes = req.content.as_bytes();
    jail.write_atomic(Some(&alias), &rel_str, bytes)?;

    let lines = req.content.lines().count();

    Ok(WriteFileResponse {
        mount: alias,
        path: rel_str,
        created,
        bytes_written: bytes.len(),
        lines,
        checkpoint_id,
    })
}

/// Scans the cached workspace file index respecting `.gitignore`, [`SecretGuard`], and optional
/// `glob`/`path` filtering, applying literal or regex replacements across up to `max_files`
/// non-binary UTF-8 text files.
///
/// When `dry_run` is `false` and at least one file matches, captures one atomic checkpoint
/// covering all target files before mutating any file on disk and invalidates the file index
/// once after batch mutations.
pub fn run_batch_replace(
    jail: &WorkspaceJail,
    checkpoints: &CheckpointStore,
    secrets: &SecretGuard,
    req: BatchReplaceRequest,
) -> Result<BatchReplaceResponse, PcError> {
    if req.query.is_empty() {
        return Err(PcError::InvalidInput(
            "batch replace query must not be empty".to_string(),
        ));
    }
    if req.query.len() > MAX_BATCH_QUERY_BYTES {
        return Err(PcError::InvalidInput(format!(
            "batch replace query exceeds maximum length of {} bytes",
            MAX_BATCH_QUERY_BYTES
        )));
    }

    let ws_opt = workspace_option(&req.workspace);
    let mounted = if req.dry_run {
        jail.resolve_mount(ws_opt)?
    } else {
        jail.require_writable(ws_opt)?
    };
    let alias = mounted.alias().to_string();
    let mount_root = mounted.root_path().to_path_buf();

    let rel_subpath = match req.path.as_deref() {
        Some(rel) if !rel.trim().is_empty() && rel != "." => {
            let clean = WorkspaceJail::validate_rel_path(rel)?;
            let _ = jail.symlink_metadata(
                Some(&alias),
                &WorkspaceJail::format_rel_path(&clean),
            )?;
            clean
        }
        _ => PathBuf::from("."),
    };

    let has_subpath = rel_subpath != Path::new(".");
    let walk_root = if has_subpath {
        mount_root.join(&rel_subpath)
    } else {
        mount_root
    };
    secrets.check_path(&rel_subpath, Some(&walk_root))?;

    let subpath_prefix = if has_subpath {
        Some(WorkspaceJail::format_rel_path(&rel_subpath))
    } else {
        None
    };

    let compiled_regex = if req.is_regex {
        Some(
            Regex::new(&req.query)
                .map_err(|e| PcError::InvalidInput(format!("invalid regex pattern: {e}")))?,
        )
    } else {
        None
    };

    let glob_pattern = req
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|pat| !pat.is_empty());

    let max_files = req
        .max_files
        .unwrap_or(DEFAULT_BATCH_MAX_FILES)
        .clamp(1, HARD_BATCH_MAX_FILES);

    let indexed_files = jail.get_or_build_file_index(&alias)?;
    let content_cache = jail.content_cache();
    let query_bytes = req.query.as_bytes();

    // O(1) trigram pre-filter for literal queries of length >= 3: skip non-matching cached files.
    let trigram_candidates = if !req.is_regex && query_bytes.len() >= 3 {
        content_cache.query_trigram_candidates(&alias, &indexed_files, query_bytes)
    } else {
        None
    };

    let candidate_entries: Vec<&crate::IndexedFile> = match &trigram_candidates {
        Some(indices) => indices
            .iter()
            .filter_map(|&idx| indexed_files.get(idx))
            .collect(),
        None => indexed_files.iter().collect(),
    };

    let mut planned: Vec<PlannedBatchEdit> = Vec::new();

    for entry in candidate_entries {
        if planned.len() >= max_files {
            break;
        }

        if entry.size > MAX_BATCH_FILE_BYTES as u64 {
            continue;
        }

        if let Some(prefix) = subpath_prefix.as_deref() {
            let matches_prefix = entry.rel_display == prefix
                || (entry.rel_display.starts_with(prefix)
                    && entry.rel_display.as_bytes().get(prefix.len()) == Some(&b'/'));
            if !matches_prefix {
                continue;
            }
        }

        if let Some(pat) = glob_pattern {
            let file_name = entry.rel_display.rsplit('/').next().unwrap_or(&entry.rel_display);
            let matched = crate::glob::glob_match(pat, &entry.rel_display)
                || (!pat.contains('/') && crate::glob::glob_match(pat, file_name));
            if !matched {
                continue;
            }
        }

        if secrets.is_path_blocked(Path::new(&entry.rel_display), Some(&entry.abs_path)) {
            continue;
        }

        let Ok(cached) = content_cache.get_or_read(
            &alias,
            &entry.rel_display,
            &entry.abs_path,
            entry.size,
            entry.mtime_nanos,
        ) else {
            continue;
        };

        if cached.is_binary || cached.bytes.len() > MAX_BATCH_FILE_BYTES {
            continue;
        }

        // Fast SIMD literal byte pre-filter: skip UTF-8 validation & allocation on non-matching files.
        if compiled_regex.is_none()
            && !crate::simd_metal::contains_subslice(&cached.bytes, query_bytes)
        {
            continue;
        }

        let Ok(original_text) = std::str::from_utf8(&cached.bytes) else {
            continue;
        };

        let (replacements, updated_text) = if let Some(re) = compiled_regex.as_ref() {
            let count = re.find_iter(original_text).count();
            if count == 0 {
                continue;
            }
            let replaced = re
                .replace_all(original_text, req.replacement.as_str())
                .into_owned();
            (count, replaced)
        } else {
            let count = original_text.matches(req.query.as_str()).count();
            if count == 0 {
                continue;
            }
            let replaced = original_text.replace(req.query.as_str(), &req.replacement);
            (count, replaced)
        };

        if updated_text == original_text {
            continue;
        }

        planned.push(PlannedBatchEdit {
            rel_path: entry.rel_display.clone(),
            original_bytes: Arc::clone(&cached.bytes),
            updated_text,
            replacements,
        });
    }

    planned.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let checkpoint_id = if !req.dry_run && !planned.is_empty() {
        let id = snapshot_batch(checkpoints, &alias, &planned)?;
        for item in &planned {
            jail.write_atomic(Some(&alias), &item.rel_path, item.updated_text.as_bytes())?;
        }
        jail.invalidate_file_index(&alias);
        Some(id)
    } else {
        None
    };

    let mut total_replacements = 0usize;
    let mut changes = Vec::with_capacity(planned.len());
    for item in planned {
        total_replacements = total_replacements.saturating_add(item.replacements);
        changes.push(BatchFileChange {
            path: item.rel_path,
            replacements: item.replacements,
        });
    }

    Ok(BatchReplaceResponse {
        mount: alias,
        dry_run: req.dry_run,
        files_modified: changes.len(),
        total_replacements,
        checkpoint_id,
        changes,
    })
}

/// Same as [`run_batch_replace`]; retained for compatibility with callers passing an external index.
pub fn run_batch_replace_indexed<I>(
    jail: &WorkspaceJail,
    checkpoints: &CheckpointStore,
    secrets: &SecretGuard,
    req: BatchReplaceRequest,
    _index: Option<&I>,
) -> Result<BatchReplaceResponse, PcError> {
    run_batch_replace(jail, checkpoints, secrets, req)
}

fn snapshot_batch(
    checkpoints: &CheckpointStore,
    alias: &str,
    planned: &[PlannedBatchEdit],
) -> Result<String, PcError> {
    if let [single] = planned {
        return checkpoints.snapshot_file(
            alias,
            &single.rel_path,
            &single.original_bytes,
            "fs_batch_replace",
        );
    }

    let bundle = BatchCheckpointBundle {
        mount: alias,
        files: planned
            .iter()
            .map(|item| BatchCheckpointEntry {
                path: &item.rel_path,
                sha256: sha256_hex(&item.original_bytes),
                content: std::str::from_utf8(&item.original_bytes).unwrap_or_default(),
            })
            .collect(),
    };

    let bundle_bytes = serde_json::to_vec_pretty(&bundle).map_err(|e| {
        PcError::Internal(format!("failed to serialize batch checkpoint bundle: {e}"))
    })?;
    let reason = format!("fs_batch_replace:{} files", planned.len());
    checkpoints.snapshot_file(alias, BATCH_BUNDLE_REL_PATH, &bundle_bytes, &reason)
}

fn workspace_option(workspace: &str) -> Option<&str> {
    let trimmed = workspace.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn build_diff_preview(
    rel_path: &str,
    old_text: &str,
    new_text: &str,
    secrets: &SecretGuard,
) -> String {
    let raw = pc_core::mini_diff::unified_diff(
        &format!("a/{rel_path}"),
        &format!("b/{rel_path}"),
        old_text,
        new_text,
        3,
    );
    let redacted = secrets.redact(&raw);
    truncate_utf8(&redacted, MAX_DIFF_PREVIEW_BYTES)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const SUFFIX: &str = "\n... [diff truncated]\n";
    let budget = max_bytes.saturating_sub(SUFFIX.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&s[..end]);
    out.push_str(SUFFIX);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pc_core::{MountMode, WorkspaceMount};
    use std::fs;
    use pc_core::util::TempDir;

    fn setup() -> (TempDir, WorkspaceJail, CheckpointStore, SecretGuard) {
        let dir = TempDir::new().unwrap();
        let repo_dir = dir.path().join("repo");
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&repo_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let mount = WorkspaceMount {
            alias: "repo".to_string(),
            path: repo_dir,
            mode: MountMode::ReadWrite,
        };
        let jail = WorkspaceJail::new(&[mount]).unwrap();
        let checkpoints = CheckpointStore::new(data_dir).unwrap();
        let secrets = SecretGuard::default();
        (dir, jail, checkpoints, secrets)
    }

    #[test]
    fn edit_single_replacement_creates_checkpoint_and_diff() {
        let (dir, jail, checkpoints, secrets) = setup();
        let file = dir.path().join("repo/lib.rs");
        let initial = "pub fn greet() -> &'static str {\n    \"hello\"\n}\n";
        fs::write(&file, initial).unwrap();

        let resp = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "lib.rs".to_string(),
                old_string: "\"hello\"".to_string(),
                new_string: "\"world\"".to_string(),
                replace_all: false,
            },
        )
        .unwrap();

        assert_eq!(resp.mount, "repo");
        assert_eq!(resp.path, "lib.rs");
        assert_eq!(resp.replacements, 1);
        assert!(
            resp.diff_preview.contains("-\"hello\"")
                || resp.diff_preview.contains("-    \"hello\"")
        );
        assert!(resp.diff_preview.contains("+    \"world\""));

        let updated = fs::read_to_string(&file).unwrap();
        assert_eq!(resp.bytes_written, updated.len());
        assert_eq!(
            updated,
            "pub fn greet() -> &'static str {\n    \"world\"\n}\n"
        );

        let (_, snap) = checkpoints.read_snapshot(&resp.checkpoint_id).unwrap();
        assert_eq!(snap, initial.as_bytes());
    }

    #[test]
    fn edit_validates_empty_missing_ambiguous_and_secret_paths() {
        let (dir, jail, checkpoints, secrets) = setup();
        let file = dir.path().join("repo/dup.txt");
        fs::write(&file, "foo bar foo baz foo\n").unwrap();

        // Empty old_string -> InvalidInput.
        let err = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "dup.txt".to_string(),
                old_string: String::new(),
                new_string: "x".to_string(),
                replace_all: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::InvalidInput(_)));

        // Missing old_string -> InvalidInput.
        let err = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "dup.txt".to_string(),
                old_string: "nonexistent".to_string(),
                new_string: "x".to_string(),
                replace_all: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::InvalidInput(_)));

        // Ambiguous match (>1) with replace_all=false -> Conflict with count and hint.
        let err = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "dup.txt".to_string(),
                old_string: "foo".to_string(),
                new_string: "qux".to_string(),
                replace_all: false,
            },
        )
        .unwrap_err();
        match err {
            PcError::Conflict(msg) => {
                assert!(msg.contains('3'), "expected occurrence count in: {msg}");
                assert!(
                    msg.contains("replace_all: true"),
                    "expected replace_all hint in: {msg}"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // replace_all=true replaces all 3 occurrences.
        let resp = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "dup.txt".to_string(),
                old_string: "foo".to_string(),
                new_string: "qux".to_string(),
                replace_all: true,
            },
        )
        .unwrap();
        assert_eq!(resp.replacements, 3);
        assert_eq!(fs::read_to_string(&file).unwrap(), "qux bar qux baz qux\n");

        // Secret path rejected.
        let env_file = dir.path().join("repo/.env");
        fs::write(&env_file, "API_KEY=secret\n").unwrap();
        let err = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: ".env".to_string(),
                old_string: "secret".to_string(),
                new_string: "new".to_string(),
                replace_all: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::Forbidden(_)));
    }

    #[test]
    fn edit_caps_diff_preview_at_8kb() {
        let (dir, jail, checkpoints, secrets) = setup();
        let file = dir.path().join("repo/large.txt");
        let old_block: String = (0..400)
            .map(|i| format!("old_line_{i:04}_payload_aaaa\n"))
            .collect();
        let new_block: String = (0..400)
            .map(|i| format!("new_line_{i:04}_payload_bbbb\n"))
            .collect();
        fs::write(&file, &old_block).unwrap();

        let resp = run_edit(
            &jail,
            &checkpoints,
            &secrets,
            EditRequest {
                workspace: "repo".to_string(),
                path: "large.txt".to_string(),
                old_string: old_block,
                new_string: new_block,
                replace_all: false,
            },
        )
        .unwrap();

        assert!(resp.diff_preview.len() <= MAX_DIFF_PREVIEW_BYTES);
        assert!(resp.diff_preview.contains("[diff truncated]"));
    }

    #[test]
    fn write_file_creates_with_dirs_and_snapshots_on_overwrite() {
        let (dir, jail, checkpoints, secrets) = setup();

        // Missing parent with create_dirs=false fails with NotFound.
        let err = run_write_file(
            &jail,
            &checkpoints,
            &secrets,
            WriteFileRequest {
                workspace: "repo".to_string(),
                path: "nested/dir/new.txt".to_string(),
                content: "first\nsecond\n".to_string(),
                create_dirs: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::NotFound(_)));

        // create_dirs=true creates parent directories and file with no checkpoint.
        let created = run_write_file(
            &jail,
            &checkpoints,
            &secrets,
            WriteFileRequest {
                workspace: "repo".to_string(),
                path: "nested/dir/new.txt".to_string(),
                content: "first\nsecond\n".to_string(),
                create_dirs: true,
            },
        )
        .unwrap();
        assert!(created.created);
        assert!(created.checkpoint_id.is_none());
        assert_eq!(created.lines, 2);
        assert_eq!(created.bytes_written, "first\nsecond\n".len());

        // Overwriting snapshots previous content before writing.
        let overwritten = run_write_file(
            &jail,
            &checkpoints,
            &secrets,
            WriteFileRequest {
                workspace: "repo".to_string(),
                path: "nested/dir/new.txt".to_string(),
                content: "replaced\n".to_string(),
                create_dirs: true,
            },
        )
        .unwrap();
        assert!(!overwritten.created);
        assert_eq!(overwritten.lines, 1);
        let chk_id = overwritten
            .checkpoint_id
            .expect("overwrite must produce checkpoint_id");
        let (_, snap) = checkpoints.read_snapshot(&chk_id).unwrap();
        assert_eq!(snap, b"first\nsecond\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("repo/nested/dir/new.txt")).unwrap(),
            "replaced\n"
        );

        // SecretGuard blocks writing to `.env`.
        let err = run_write_file(
            &jail,
            &checkpoints,
            &secrets,
            WriteFileRequest {
                workspace: "repo".to_string(),
                path: ".env".to_string(),
                content: "SECRET=123\n".to_string(),
                create_dirs: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::Forbidden(_)));
    }

    #[test]
    fn batch_replace_respects_gitignore_secrets_glob_binary_and_dry_run() {
        let (dir, jail, checkpoints, secrets) = setup();
        let root = dir.path().join("repo");

        // Initialize `.git` marker so the workspace file index honors `.gitignore`.
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), "ignored/\n").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("ignored")).unwrap();

        fs::write(root.join("src/a.rs"), "let old_api = 1;\nold_api();\n").unwrap();
        fs::write(root.join("src/b.rs"), "use old_api;\n").unwrap();
        fs::write(root.join("src/notes.md"), "old_api docs\n").unwrap();
        fs::write(root.join("src/bin.rs"), b"old_api\x00binary").unwrap();
        fs::write(root.join("ignored/skip.rs"), "old_api ignored\n").unwrap();
        fs::write(root.join("credentials.json"), "{\"k\": \"old_api\"}\n").unwrap();

        // Dry run reports exact matches without mutating disk or creating checkpoints.
        let dry = run_batch_replace(
            &jail,
            &checkpoints,
            &secrets,
            BatchReplaceRequest {
                workspace: "repo".to_string(),
                path: None,
                query: "old_api".to_string(),
                replacement: "new_api".to_string(),
                is_regex: false,
                glob: Some("*.rs".to_string()),
                dry_run: true,
                max_files: None,
            },
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.files_modified, 2);
        assert_eq!(dry.total_replacements, 3);
        assert!(dry.checkpoint_id.is_none());
        assert_eq!(
            dry.changes,
            vec![
                BatchFileChange {
                    path: "src/a.rs".to_string(),
                    replacements: 2,
                },
                BatchFileChange {
                    path: "src/b.rs".to_string(),
                    replacements: 1,
                },
            ]
        );
        assert!(fs::read_to_string(root.join("src/a.rs"))
            .unwrap()
            .contains("old_api"));

        // Real run captures ONE atomic checkpoint covering both files and applies changes.
        let live = run_batch_replace(
            &jail,
            &checkpoints,
            &secrets,
            BatchReplaceRequest {
                workspace: "repo".to_string(),
                path: None,
                query: "old_api".to_string(),
                replacement: "new_api".to_string(),
                is_regex: false,
                glob: Some("*.rs".to_string()),
                dry_run: false,
                max_files: None,
            },
        )
        .unwrap();
        assert!(!live.dry_run);
        assert_eq!(live.files_modified, 2);
        assert_eq!(live.total_replacements, 3);
        let chk_id = live
            .checkpoint_id
            .expect("live batch replace must create one checkpoint");

        // Only ONE checkpoint manifest was created for the batch.
        let all_checkpoints = checkpoints.list(10).unwrap();
        assert_eq!(all_checkpoints.len(), 1);
        assert_eq!(all_checkpoints[0].id, chk_id);
        let (_, bundle_bytes) = checkpoints.read_snapshot(&chk_id).unwrap();
        let bundle_text = String::from_utf8(bundle_bytes).unwrap();
        assert!(bundle_text.contains("src/a.rs"));
        assert!(bundle_text.contains("src/b.rs"));

        // Verify mutated vs untouched files.
        assert_eq!(
            fs::read_to_string(root.join("src/a.rs")).unwrap(),
            "let new_api = 1;\nnew_api();\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("src/b.rs")).unwrap(),
            "use new_api;\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("src/notes.md")).unwrap(),
            "old_api docs\n"
        );
        assert_eq!(
            fs::read(root.join("src/bin.rs")).unwrap(),
            b"old_api\x00binary"
        );
        assert_eq!(
            fs::read_to_string(root.join("ignored/skip.rs")).unwrap(),
            "old_api ignored\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("credentials.json")).unwrap(),
            "{\"k\": \"old_api\"}\n"
        );
    }

    #[test]
    fn batch_replace_supports_regex_and_max_files_cap() {
        let (dir, jail, checkpoints, secrets) = setup();
        let root = dir.path().join("repo");
        fs::write(root.join("f1.txt"), "item_1 item_2\n").unwrap();
        fs::write(root.join("f2.txt"), "item_3\n").unwrap();
        fs::write(root.join("f3.txt"), "item_4\n").unwrap();

        let resp = run_batch_replace(
            &jail,
            &checkpoints,
            &secrets,
            BatchReplaceRequest {
                workspace: "repo".to_string(),
                path: None,
                query: r"item_(\d+)".to_string(),
                replacement: "elem[$1]".to_string(),
                is_regex: true,
                glob: None,
                dry_run: false,
                max_files: Some(2),
            },
        )
        .unwrap();

        assert_eq!(resp.files_modified, 2);
        assert_eq!(resp.total_replacements, 3);
        assert!(resp.checkpoint_id.is_some());
        assert_eq!(
            fs::read_to_string(root.join("f1.txt")).unwrap(),
            "elem[1] elem[2]\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("f2.txt")).unwrap(),
            "elem[3]\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("f3.txt")).unwrap(),
            "item_4\n"
        );
    }

    #[test]
    fn serde_defaults_and_workspace_alias_work() {
        let edit_req: EditRequest = serde_json::from_str(
            r#"{"workspace":"repo","path":"a.rs","old_string":"a","new_string":"b"}"#,
        )
        .unwrap();
        assert_eq!(edit_req.workspace, "repo");
        assert!(!edit_req.replace_all);

        let write_req: WriteFileRequest =
            serde_json::from_str(r#"{"workspace":"repo","path":"a.rs","content":"hi"}"#).unwrap();
        assert_eq!(write_req.workspace, "repo");
        assert!(write_req.create_dirs);

        let batch_req: BatchReplaceRequest = serde_json::from_str(
            r#"{"workspace":"repo","query":"foo","replacement":"bar"}"#,
        )
        .unwrap();
        assert_eq!(batch_req.workspace, "repo");
        assert!(!batch_req.is_regex);
        assert!(!batch_req.dry_run);
        assert!(batch_req.path.is_none());
        assert!(batch_req.glob.is_none());
        assert!(batch_req.max_files.is_none());
    }
}
