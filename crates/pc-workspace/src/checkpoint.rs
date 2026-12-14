#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use pc_core::PcError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Request payload for the consolidated `checkpoint` tool.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CheckpointRequest {
    pub action: String,
    #[serde(default, alias = "checkpoint_id")]
    pub id: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Metadata describing a stored pre-mutation checkpoint snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub id: String,
    pub mount: String,
    pub rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub reason: String,
    pub created_at: String,
}

/// Receipt returned when restoring a checkpoint onto disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReceipt {
    pub restored_checkpoint_id: String,
    pub backup_checkpoint_id: Option<String>,
    pub mount: String,
    pub rel_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Content-addressed checkpoint store under `<data_dir>/checkpoints/`.
#[derive(Debug, Clone)]
pub struct CheckpointManager {
    blobs_dir: PathBuf,
    manifests_dir: PathBuf,
    enabled: bool,
}

impl CheckpointManager {
    /// Creates or opens the checkpoint directory layout under `data_dir/checkpoints/`.
    pub fn new(data_dir: PathBuf) -> Result<Self, PcError> {
        let root = data_dir.join("checkpoints");
        let blobs_dir = root.join("blobs");
        let manifests_dir = root.join("manifests");

        fs::create_dir_all(&blobs_dir).map_err(|e| {
            PcError::Internal(format!(
                "failed to create checkpoint blobs directory '{}': {e}",
                blobs_dir.display()
            ))
        })?;
        fs::create_dir_all(&manifests_dir).map_err(|e| {
            PcError::Internal(format!(
                "failed to create checkpoint manifests directory '{}': {e}",
                manifests_dir.display()
            ))
        })?;

        Ok(Self {
            blobs_dir,
            manifests_dir,
            enabled: true,
        })
    }

    /// Creates a zero-overhead disabled checkpoint manager (skips disk snapshots on writes).
    #[must_use]
    pub fn disabled(data_dir: PathBuf) -> Self {
        let root = data_dir.join("checkpoints");
        Self {
            blobs_dir: root.join("blobs"),
            manifests_dir: root.join("manifests"),
            enabled: false,
        }
    }

    /// Snapshots `content` into the content-addressed store and writes its JSON manifest.
    /// Returns the newly created checkpoint ID.
    pub fn snapshot_file(
        &self,
        mount: &str,
        rel_path: &str,
        content: &[u8],
        reason: &str,
    ) -> Result<String, PcError> {
        if !self.enabled {
            return Ok(String::new());
        }
        if mount.trim().is_empty() {
            return Err(PcError::InvalidInput(
                "checkpoint mount alias must not be empty".to_string(),
            ));
        }
        if rel_path.trim().is_empty() {
            return Err(PcError::InvalidInput(
                "checkpoint relative path must not be empty".to_string(),
            ));
        }

        let sha256 = sha256_hex(content);
        let blob_path = self.blobs_dir.join(&sha256);

        if !blob_path.exists() {
            atomic_write(&self.blobs_dir, &blob_path, content)?;
        }

        let id = format!(
            "chk_{}_{}",
            pc_core::util::utc_now_unix_secs(),
            pc_core::util::uuid_v4()
        );
        let info = CheckpointInfo {
            id: id.clone(),
            mount: mount.to_string(),
            rel_path: rel_path.to_string(),
            sha256,
            size_bytes: content.len() as u64,
            reason: reason.to_string(),
            created_at: pc_core::util::utc_now_rfc3339(),
        };

        let manifest_bytes = serde_json::to_vec_pretty(&info).map_err(|e| {
            PcError::Internal(format!("failed to serialize checkpoint manifest: {e}"))
        })?;
        let manifest_path = self.manifests_dir.join(format!("{id}.json"));
        atomic_write(&self.manifests_dir, &manifest_path, &manifest_bytes)?;

        Ok(id)
    }

    /// Lists stored checkpoints ordered newest-first, capped at `limit`.
    pub fn list(&self, limit: usize) -> Result<Vec<CheckpointInfo>, PcError> {
        let entries = fs::read_dir(&self.manifests_dir).map_err(|e| {
            PcError::Internal(format!("failed to read checkpoint manifests dir: {e}"))
        })?;

        let mut items = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                PcError::Internal(format!("failed to read manifest directory entry: {e}"))
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| {
                PcError::Internal(format!(
                    "failed to read checkpoint manifest '{}': {e}",
                    path.display()
                ))
            })?;
            let info: CheckpointInfo = serde_json::from_slice(&raw).map_err(|e| {
                PcError::Internal(format!(
                    "failed to parse checkpoint manifest '{}': {e}",
                    path.display()
                ))
            })?;
            items.push(info);
        }

        // Newest first by created_at (RFC3339 lexicographic order matches chronological order),
        // breaking ties by id descending.
        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        items.truncate(limit);
        Ok(items)
    }

    /// Computes a unified diff from the stored checkpoint snapshot to `current_content`.
    pub fn diff(&self, checkpoint_id: &str, current_content: &[u8]) -> Result<String, PcError> {
        let (info, old_bytes) = self.read_snapshot(checkpoint_id)?;
        Ok(unified_diff(&info.rel_path, &old_bytes, current_content))
    }

    /// Reads the manifest and verified content blob for `checkpoint_id`.
    pub fn read_snapshot(
        &self,
        checkpoint_id: &str,
    ) -> Result<(CheckpointInfo, Vec<u8>), PcError> {
        validate_checkpoint_id(checkpoint_id)?;

        let manifest_path = self.manifests_dir.join(format!("{checkpoint_id}.json"));
        let raw = fs::read(&manifest_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                PcError::NotFound(format!("checkpoint '{checkpoint_id}' not found"))
            } else {
                PcError::Internal(format!(
                    "failed to read checkpoint manifest '{checkpoint_id}': {e}"
                ))
            }
        })?;

        let info: CheckpointInfo = serde_json::from_slice(&raw).map_err(|e| {
            PcError::Internal(format!(
                "corrupted checkpoint manifest '{checkpoint_id}': {e}"
            ))
        })?;

        if !is_valid_sha256_hex(&info.sha256) {
            return Err(PcError::Internal(format!(
                "invalid sha256 in checkpoint manifest '{checkpoint_id}'"
            )));
        }

        let blob_path = self.blobs_dir.join(&info.sha256);
        let content = fs::read(&blob_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                PcError::NotFound(format!(
                    "checkpoint blob '{}' missing for '{checkpoint_id}'",
                    info.sha256
                ))
            } else {
                PcError::Internal(format!(
                    "failed to read checkpoint blob for '{checkpoint_id}': {e}"
                ))
            }
        })?;

        let actual_sha = sha256_hex(&content);
        if actual_sha != info.sha256 {
            return Err(PcError::Internal(format!(
                "checkpoint blob integrity mismatch for '{checkpoint_id}': expected {}, got {actual_sha}",
                info.sha256
            )));
        }

        Ok((info, content))
    }

    /// Reversibly restores `checkpoint_id` to `target_path`.
    /// If `target_path` currently exists, its current contents are snapshotted first
    /// so the restore itself can be undone.
    pub fn restore_to_path(
        &self,
        checkpoint_id: &str,
        target_path: &Path,
    ) -> Result<RestoreReceipt, PcError> {
        let (info, snapshot_bytes) = self.read_snapshot(checkpoint_id)?;

        let backup_checkpoint_id = if target_path.exists() {
            let current_bytes = fs::read(target_path).map_err(|e| {
                PcError::Internal(format!(
                    "failed to read current file '{}' before restore: {e}",
                    target_path.display()
                ))
            })?;
            let backup_id = self.snapshot_file(
                &info.mount,
                &info.rel_path,
                &current_bytes,
                &format!("pre-restore:{checkpoint_id}"),
            )?;
            Some(backup_id)
        } else {
            None
        };

        let parent = target_path.parent().ok_or_else(|| {
            PcError::InvalidInput(format!(
                "target restore path '{}' has no parent directory",
                target_path.display()
            ))
        })?;
        fs::create_dir_all(parent).map_err(|e| {
            PcError::Internal(format!(
                "failed to create parent directory '{}': {e}",
                parent.display()
            ))
        })?;

        atomic_write(parent, target_path, &snapshot_bytes)?;

        Ok(RestoreReceipt {
            restored_checkpoint_id: info.id,
            backup_checkpoint_id,
            mount: info.mount,
            rel_path: info.rel_path,
            sha256: info.sha256,
            size_bytes: info.size_bytes,
        })
    }
}

/// Computes the lowercase hex SHA-256 digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Computes a unified diff between `old_bytes` and `new_bytes` labeled with `rel_path`.
pub(crate) fn unified_diff(rel_path: &str, old_bytes: &[u8], new_bytes: &[u8]) -> String {
    match (std::str::from_utf8(old_bytes), std::str::from_utf8(new_bytes)) {
        (Ok(old_text), Ok(new_text)) => pc_core::mini_diff::unified_diff(
            &format!("a/{rel_path}"),
            &format!("b/{rel_path}"),
            old_text,
            new_text,
            3,
        ),
        _ => {
            let old_sha = sha256_hex(old_bytes);
            let new_sha = sha256_hex(new_bytes);
            if old_sha == new_sha {
                String::new()
            } else {
                format!(
                    "Binary files a/{rel_path} (sha256:{old_sha}) and b/{rel_path} (sha256:{new_sha}) differ\n"
                )
            }
        }
    }
}

/// Atomically writes `bytes` to `dest_path` using a temp file in `parent_dir`,
/// calling `sync_all()` before renaming.
pub(crate) fn atomic_write(
    parent_dir: &Path,
    dest_path: &Path,
    bytes: &[u8],
) -> Result<(), PcError> {
    let pid = std::process::id();
    let mut created: Option<(PathBuf, File)> = None;
    for _ in 0..8 {
        let candidate = parent_dir.join(format!(".pc-tmp-{pid}-{}", pc_core::util::uuid_v4()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(PcError::Internal(format!(
                    "failed to create temp file in '{}': {e}",
                    parent_dir.display()
                )));
            }
        }
    }

    let (tmp_path, mut tmp_file) = created.ok_or_else(|| {
        PcError::Internal(format!(
            "failed to create unique temp file in '{}'",
            parent_dir.display()
        ))
    })?;

    let write_res = tmp_file
        .write_all(bytes)
        .map_err(|e| PcError::Internal(format!("failed to write temp file: {e}")))
        .and_then(|()| {
            tmp_file
                .sync_all()
                .map_err(|e| PcError::Internal(format!("failed to fsync temp file: {e}")))
        });

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PcError::Internal(format!(
            "failed to atomically rename temp file to '{}': {e}",
            dest_path.display()
        )));
    }

    // Best-effort parent directory sync for durability on POSIX filesystems.
    if let Ok(dir_file) = File::open(parent_dir) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

fn validate_checkpoint_id(id: &str) -> Result<(), PcError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(PcError::InvalidInput(format!(
            "invalid checkpoint id '{id}'"
        )));
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::util::TempDir;

    #[test]
    fn snapshot_list_diff_and_reversible_restore() {
        let dir = TempDir::new().unwrap();
        let mgr = CheckpointManager::new(dir.path().to_path_buf()).unwrap();

        let original = b"line1\nline2\nline3\n";
        let modified = b"line1\nline2_changed\nline3\n";

        let chk_id = mgr
            .snapshot_file("repo", "src/main.rs", original, "fs_patch")
            .unwrap();

        let list = mgr.list(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, chk_id);
        assert_eq!(list[0].mount, "repo");
        assert_eq!(list[0].rel_path, "src/main.rs");
        assert_eq!(list[0].size_bytes, original.len() as u64);

        let (info, bytes) = mgr.read_snapshot(&chk_id).unwrap();
        assert_eq!(info.id, chk_id);
        assert_eq!(bytes, original);

        let diff_text = mgr.diff(&chk_id, modified).unwrap();
        assert!(diff_text.contains("-line2"));
        assert!(diff_text.contains("+line2_changed"));
        assert!(diff_text.contains("--- a/src/main.rs"));
        assert!(diff_text.contains("+++ b/src/main.rs"));

        // Write modified file to disk, then reversibly restore original.
        let target = dir.path().join("work").join("src").join("main.rs");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, modified).unwrap();

        let receipt = mgr.restore_to_path(&chk_id, &target).unwrap();
        assert_eq!(receipt.restored_checkpoint_id, chk_id);
        let backup_id = receipt.backup_checkpoint_id.expect("backup should be created");
        assert_eq!(fs::read(&target).unwrap(), original);

        // Verify the pre-restore backup contains the modified state so restore is reversible.
        let (_, backup_bytes) = mgr.read_snapshot(&backup_id).unwrap();
        assert_eq!(backup_bytes, modified);

        // Restoring the backup brings back modified state.
        mgr.restore_to_path(&backup_id, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), modified);
    }

    #[test]
    fn rejects_invalid_checkpoint_id_path_traversal() {
        let dir = TempDir::new().unwrap();
        let mgr = CheckpointManager::new(dir.path().to_path_buf()).unwrap();

        let err = mgr.read_snapshot("../etc/passwd").unwrap_err();
        assert!(matches!(err, PcError::InvalidInput(_)));
    }
}
