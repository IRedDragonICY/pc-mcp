#![forbid(unsafe_code)]

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::checkpoint::{sha256_hex, unified_diff, CheckpointManager};
use crate::jail::WorkspaceJail;
use crate::secrets::SecretGuard;

/// Maximum file size permitted for in-memory text patching (16 MiB).
const MAX_PATCH_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum file size snapshotted during move/delete (32 MiB).
const MAX_CHECKPOINT_FILE_BYTES: usize = 32 * 1024 * 1024;

/// A single edit hunk within a `PatchRequest`: either exact search/replace or
/// a 1-indexed inclusive line range replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchHunk {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
    pub replace: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// Request for an atomic, conflict-checked, checkpoint-backed file patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRequest {
    #[serde(default, alias = "workspace")]
    pub mount: String,
    pub path: String,
    pub expected_sha256: String,
    pub hunks: Vec<PatchHunk>,
}

/// Response returned after an atomic patch succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchResponse {
    pub mount: String,
    pub path: String,
    pub checkpoint_id: String,
    pub previous_sha256: String,
    pub new_sha256: String,
    pub bytes_written: u64,
    pub hunks_applied: usize,
    pub diff: String,
}

/// Request for a checkpoint-backed file move within a writable mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveRequest {
    #[serde(default, alias = "workspace")]
    pub mount: String,
    pub from_path: String,
    pub to_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

/// Response returned after a checkpoint-backed file move succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveResponse {
    pub mount: String,
    pub from_path: String,
    pub to_path: String,
    pub checkpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwritten_checkpoint_id: Option<String>,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Request for a checkpoint-backed file deletion within a writable mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRequest {
    #[serde(default, alias = "workspace")]
    pub mount: String,
    pub path: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

/// Response returned after a checkpoint-backed file deletion succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResponse {
    pub mount: String,
    pub path: String,
    pub checkpoint_id: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Applies one or more patch hunks atomically to a UTF-8 file after verifying
/// `expected_sha256` and recording a pre-mutation checkpoint snapshot.
pub fn apply_patch(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    checkpoints: &CheckpointManager,
    req: PatchRequest,
) -> Result<PatchResponse, PcError> {
    if req.hunks.is_empty() {
        return Err(PcError::InvalidInput(
            "patch request must include at least one hunk".to_string(),
        ));
    }

    let expected_sha = normalize_sha256(&req.expected_sha256)?;
    let ws_opt = mount_option(&req.mount);
    let mounted = jail.require_writable(ws_opt)?;
    let alias = mounted.alias().to_string();

    let clean_rel = WorkspaceJail::validate_rel_path(&req.path)?;
    let rel_str = WorkspaceJail::format_rel_path(&clean_rel);
    let abs_path = mounted.root_path().join(&clean_rel);
    secrets.check_path(&clean_rel, Some(&abs_path))?;

    let (_, _, original_bytes, truncated) =
        jail.read_bytes(Some(&alias), &rel_str, MAX_PATCH_FILE_BYTES)?;
    if truncated {
        return Err(PcError::InvalidInput(format!(
            "file '{}' exceeds maximum patchable size of {} bytes",
            rel_str, MAX_PATCH_FILE_BYTES
        )));
    }

    let actual_sha = sha256_hex(&original_bytes);
    if actual_sha != expected_sha {
        return Err(PcError::Conflict(format!(
            "concurrent modification detected for '{}': expected sha256 {expected_sha}, found {actual_sha}",
            rel_str
        )));
    }

    let mut content = String::from_utf8(original_bytes.clone()).map_err(|_| {
        PcError::InvalidInput(format!(
            "file '{}' is not valid UTF-8 and cannot be text-patched",
            rel_str
        ))
    })?;

    for (idx, hunk) in req.hunks.iter().enumerate() {
        content = apply_single_hunk(&content, hunk, idx)?;
    }

    let new_bytes = content.as_bytes();
    let checkpoint_id =
        checkpoints.snapshot_file(&alias, &rel_str, &original_bytes, "fs_patch")?;

    // Atomic write confined by `WorkspaceJail` / `SafeDir` (same-dir temp file + sync_all + rename).
    jail.write_atomic(Some(&alias), &rel_str, new_bytes)?;

    let new_sha256 = sha256_hex(new_bytes);
    let diff = unified_diff(&rel_str, &original_bytes, new_bytes);

    Ok(PatchResponse {
        mount: alias,
        path: rel_str,
        checkpoint_id,
        previous_sha256: actual_sha,
        new_sha256,
        bytes_written: new_bytes.len() as u64,
        hunks_applied: req.hunks.len(),
        diff,
    })
}

/// Moves a file within a writable workspace mount after snapshotting the source
/// (and destination, if `overwrite` is true and destination exists).
pub fn move_file(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    checkpoints: &CheckpointManager,
    req: MoveRequest,
) -> Result<MoveResponse, PcError> {
    let ws_opt = mount_option(&req.mount);
    let mounted = jail.require_writable(ws_opt)?;
    let alias = mounted.alias().to_string();

    let from_rel = WorkspaceJail::validate_rel_path(&req.from_path)?;
    let to_rel = WorkspaceJail::validate_rel_path(&req.to_path)?;
    let from_str = WorkspaceJail::format_rel_path(&from_rel);
    let to_str = WorkspaceJail::format_rel_path(&to_rel);

    if from_str == to_str {
        return Err(PcError::InvalidInput(
            "from_path and to_path must be different".to_string(),
        ));
    }

    secrets.check_path(&from_rel, Some(&mounted.root_path().join(&from_rel)))?;
    secrets.check_path(&to_rel, Some(&mounted.root_path().join(&to_rel)))?;

    let (_, _, src_bytes, truncated) =
        jail.read_bytes(Some(&alias), &from_str, MAX_CHECKPOINT_FILE_BYTES)?;
    if truncated {
        return Err(PcError::InvalidInput(format!(
            "source file '{}' exceeds maximum checkpointable size of {} bytes",
            from_str, MAX_CHECKPOINT_FILE_BYTES
        )));
    }

    let dst_exists = match jail.symlink_metadata(Some(&alias), &to_str) {
        Ok((_, _, meta)) => {
            if !req.overwrite {
                return Err(PcError::Conflict(format!(
                    "destination '{}' already exists (set overwrite=true to replace)",
                    to_str
                )));
            }
            if !meta.is_file() {
                return Err(PcError::InvalidInput(format!(
                    "destination path '{}' exists and is not a regular file",
                    to_str
                )));
            }
            true
        }
        Err(PcError::NotFound(_)) => false,
        Err(e) => return Err(e),
    };

    let sha256 = sha256_hex(&src_bytes);
    let size_bytes = src_bytes.len() as u64;

    let checkpoint_id = checkpoints.snapshot_file(
        &alias,
        &from_str,
        &src_bytes,
        &format!("fs_move:->{to_str}"),
    )?;

    let overwritten_checkpoint_id = if dst_exists {
        let (_, _, dst_bytes, dst_trunc) =
            jail.read_bytes(Some(&alias), &to_str, MAX_CHECKPOINT_FILE_BYTES)?;
        if dst_trunc {
            return Err(PcError::InvalidInput(format!(
                "destination file '{}' exceeds maximum checkpointable size of {} bytes",
                to_str, MAX_CHECKPOINT_FILE_BYTES
            )));
        }
        let id = checkpoints.snapshot_file(
            &alias,
            &to_str,
            &dst_bytes,
            &format!("fs_move:overwritten_by:{from_str}"),
        )?;
        Some(id)
    } else {
        None
    };

    jail.rename_file(Some(&alias), &from_str, &to_str)?;

    Ok(MoveResponse {
        mount: alias,
        from_path: from_str,
        to_path: to_str,
        checkpoint_id,
        overwritten_checkpoint_id,
        sha256,
        size_bytes,
    })
}

/// Deletes a regular file within a writable workspace mount after snapshotting
/// its contents into `checkpoints` so the deletion can be undone.
pub fn delete_file(
    jail: &WorkspaceJail,
    secrets: &SecretGuard,
    checkpoints: &CheckpointManager,
    req: DeleteRequest,
) -> Result<DeleteResponse, PcError> {
    let ws_opt = mount_option(&req.mount);
    let mounted = jail.require_writable(ws_opt)?;
    let alias = mounted.alias().to_string();

    let clean_rel = WorkspaceJail::validate_rel_path(&req.path)?;
    let rel_str = WorkspaceJail::format_rel_path(&clean_rel);
    secrets.check_path(&clean_rel, Some(&mounted.root_path().join(&clean_rel)))?;

    let (_, _, bytes, truncated) =
        jail.read_bytes(Some(&alias), &rel_str, MAX_CHECKPOINT_FILE_BYTES)?;
    if truncated {
        return Err(PcError::InvalidInput(format!(
            "file '{}' exceeds maximum checkpointable size of {} bytes",
            rel_str, MAX_CHECKPOINT_FILE_BYTES
        )));
    }

    let sha256 = sha256_hex(&bytes);
    if let Some(expected_raw) = req.expected_sha256.as_deref() {
        let expected = normalize_sha256(expected_raw)?;
        if sha256 != expected {
            return Err(PcError::Conflict(format!(
                "concurrent modification detected for '{}': expected sha256 {expected}, found {sha256}",
                rel_str
            )));
        }
    }

    let checkpoint_id = checkpoints.snapshot_file(&alias, &rel_str, &bytes, "fs_delete")?;
    jail.remove_file(Some(&alias), &rel_str)?;

    Ok(DeleteResponse {
        mount: alias,
        path: rel_str,
        checkpoint_id,
        sha256,
        size_bytes: bytes.len() as u64,
    })
}

fn mount_option(mount: &str) -> Option<&str> {
    let trimmed = mount.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn apply_single_hunk(content: &str, hunk: &PatchHunk, idx: usize) -> Result<String, PcError> {
    match (&hunk.search, hunk.start_line, hunk.end_line) {
        (Some(needle), None, None) => {
            if needle.is_empty() {
                return Err(PcError::InvalidInput(format!(
                    "hunk #{idx}: search string must not be empty"
                )));
            }
            let count = content.matches(needle.as_str()).count();
            if count == 0 {
                return Err(PcError::Conflict(format!(
                    "hunk #{idx}: search text not found"
                )));
            }
            if !hunk.replace_all && count > 1 {
                return Err(PcError::Conflict(format!(
                    "hunk #{idx}: search text matched {count} times; provide more context or set replace_all=true"
                )));
            }
            if hunk.replace_all {
                Ok(content.replace(needle.as_str(), &hunk.replace))
            } else {
                Ok(content.replacen(needle.as_str(), &hunk.replace, 1))
            }
        }
        (None, Some(start_line), Some(end_line)) => {
            if start_line == 0 || end_line < start_line {
                return Err(PcError::InvalidInput(format!(
                    "hunk #{idx}: invalid 1-indexed line range {start_line}..={end_line}"
                )));
            }
            let lines: Vec<&str> = content.split_inclusive('\n').collect();
            if end_line > lines.len() {
                return Err(PcError::Conflict(format!(
                    "hunk #{idx}: line range {start_line}..={end_line} exceeds file line count ({})",
                    lines.len()
                )));
            }

            let mut out = String::with_capacity(content.len() + hunk.replace.len());
            for line in &lines[..start_line - 1] {
                out.push_str(line);
            }

            let replaced_ended_with_newline = lines[end_line - 1].ends_with('\n');
            out.push_str(&hunk.replace);
            if replaced_ended_with_newline
                && !hunk.replace.is_empty()
                && !hunk.replace.ends_with('\n')
            {
                out.push('\n');
            }

            for line in &lines[end_line..] {
                out.push_str(line);
            }
            Ok(out)
        }
        _ => Err(PcError::InvalidInput(format!(
            "hunk #{idx}: specify either 'search' OR both 'start_line' and 'end_line'"
        ))),
    }
}

fn normalize_sha256(raw: &str) -> Result<String, PcError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PcError::InvalidInput(format!(
            "invalid expected_sha256 '{raw}': must be 64 hexadecimal characters"
        )));
    }
    Ok(normalized)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::{MountMode, WorkspaceMount};
    use std::fs;
    use pc_core::util::TempDir;

    fn setup() -> (TempDir, WorkspaceJail, SecretGuard, CheckpointManager) {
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
        let secrets = SecretGuard::default();
        let checkpoints = CheckpointManager::new(data_dir).unwrap();
        (dir, jail, secrets, checkpoints)
    }

    #[test]
    fn atomic_patch_succeeds_and_detects_concurrent_conflict() {
        let (dir, jail, secrets, checkpoints) = setup();
        let file_path = dir.path().join("repo/hello.txt");
        let initial = b"alpha\nbeta\ngamma\n";
        fs::write(&file_path, initial).unwrap();
        let initial_sha = sha256_hex(initial);

        // Wrong expected_sha256 must fail with Conflict and leave file untouched.
        let stale_sha = sha256_hex(b"stale content");
        let err = apply_patch(
            &jail,
            &secrets,
            &checkpoints,
            PatchRequest {
                mount: "repo".to_string(),
                path: "hello.txt".to_string(),
                expected_sha256: stale_sha,
                hunks: vec![PatchHunk {
                    search: Some("beta".to_string()),
                    start_line: None,
                    end_line: None,
                    replace: "BETA".to_string(),
                    replace_all: false,
                }],
            },
        )
        .unwrap_err();
        assert!(matches!(err, PcError::Conflict(_)));
        assert_eq!(fs::read(&file_path).unwrap(), initial);

        // Valid multi-hunk patch (search/replace + line-range edit).
        let resp = apply_patch(
            &jail,
            &secrets,
            &checkpoints,
            PatchRequest {
                mount: "repo".to_string(),
                path: "hello.txt".to_string(),
                expected_sha256: initial_sha.clone(),
                hunks: vec![
                    PatchHunk {
                        search: Some("beta".to_string()),
                        start_line: None,
                        end_line: None,
                        replace: "BETA".to_string(),
                        replace_all: false,
                    },
                    PatchHunk {
                        search: None,
                        start_line: Some(3),
                        end_line: Some(3),
                        replace: "GAMMA".to_string(),
                        replace_all: false,
                    },
                ],
            },
        )
        .unwrap();

        assert_eq!(resp.previous_sha256, initial_sha);
        assert_eq!(resp.hunks_applied, 2);
        assert!(resp.diff.contains("-beta"));
        assert!(resp.diff.contains("+BETA"));
        assert!(resp.diff.contains("-gamma"));
        assert!(resp.diff.contains("+GAMMA"));

        let updated = fs::read_to_string(&file_path).unwrap();
        assert_eq!(updated, "alpha\nBETA\nGAMMA\n");
        assert_eq!(resp.new_sha256, sha256_hex(updated.as_bytes()));

        // Pre-mutation checkpoint contains the exact initial content.
        let (_, snap) = checkpoints.read_snapshot(&resp.checkpoint_id).unwrap();
        assert_eq!(snap, initial);
    }

    #[test]
    fn move_and_delete_are_checkpoint_backed() {
        let (dir, jail, secrets, checkpoints) = setup();
        let src = dir.path().join("repo/a.txt");
        fs::write(&src, b"payload").unwrap();

        let mv = move_file(
            &jail,
            &secrets,
            &checkpoints,
            MoveRequest {
                mount: "repo".to_string(),
                from_path: "a.txt".to_string(),
                to_path: "sub/b.txt".to_string(),
                overwrite: false,
            },
        )
        .unwrap();
        assert!(!src.exists());
        assert_eq!(
            fs::read(dir.path().join("repo/sub/b.txt")).unwrap(),
            b"payload"
        );
        let (_, mv_snap) = checkpoints.read_snapshot(&mv.checkpoint_id).unwrap();
        assert_eq!(mv_snap, b"payload");

        let del = delete_file(
            &jail,
            &secrets,
            &checkpoints,
            DeleteRequest {
                mount: "repo".to_string(),
                path: "sub/b.txt".to_string(),
                expected_sha256: Some(mv.sha256),
            },
        )
        .unwrap();
        assert!(!dir.path().join("repo/sub/b.txt").exists());
        let (_, del_snap) = checkpoints.read_snapshot(&del.checkpoint_id).unwrap();
        assert_eq!(del_snap, b"payload");
    }
}
