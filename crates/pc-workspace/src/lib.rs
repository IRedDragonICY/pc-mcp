#![forbid(unsafe_code)]

//! Zero-trust confined workspace filesystem engine for PC.
//!
//! Combines capability-based directory confinement ([`jail::WorkspaceJail`] backed by
//! [`simd_metal::SafeDir`]), default secret path blocking and anchor-gated output redaction
//! ([`secrets::SecretGuard`]), bounded read/list/outline operations ([`fs_ops`]),
//! gitignore-aware code search ([`search`]) and file globbing ([`glob`]), targeted
//! editing/writing ([`edit`]), atomic conflict-checked patching ([`patch`]),
//! content-addressed checkpointing ([`checkpoint`]), in-memory file content caching and
//! trigram indexing ([`content_cache`]), and SIMD/mmap acceleration ([`simd_metal`]).

pub mod checkpoint;
pub mod content_cache;
pub mod edit;
pub mod fs_ops;
pub mod glob;
pub mod jail;
pub mod patch;
pub mod search;
pub mod secrets;
pub mod simd_metal;

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;
use pc_core::{PcError, PcState};

pub use checkpoint::{CheckpointInfo, CheckpointManager, CheckpointRequest, RestoreReceipt};
pub use content_cache::{CachedFile, ContentCache, TrigramIndex};
pub use edit::{
    BatchFileChange, BatchReplaceRequest, BatchReplaceResponse, EditRequest, EditResponse,
    WriteFileRequest, WriteFileResponse,
};
pub use fs_ops::{
    FsListEntry, FsListRequest, FsListResponse, FsOutlineRequest, FsOutlineResponse,
    FsReadBatchEntry, FsReadBatchItem, FsReadBatchRequest, FsReadBatchResponse, FsReadRequest,
    FsReadResponse, OutlineSymbol, WorkspaceInfoResponse, WorkspaceMountInfo,
};
pub use glob::{GlobEntry, GlobRequest, GlobResponse};
pub use jail::{MountedWorkspace, WorkspaceJail};
pub use patch::{
    DeleteRequest, DeleteResponse, MoveRequest, MoveResponse, PatchHunk, PatchRequest,
    PatchResponse,
};
pub use search::{SearchMatch, SearchRequest, SearchResponse};
pub use secrets::SecretGuard;
pub use simd_metal::{SafeDir, SafeMetadata};

/// A single indexed regular file within a confined workspace mount.
#[derive(Debug, Clone)]
pub struct IndexedFile {
    pub rel_path: PathBuf,
    pub rel_display: String,
    pub abs_path: PathBuf,
    pub size: u64,
    pub mtime_nanos: u128,
}

#[derive(Debug, Clone)]
struct CachedMountIndex {
    root_mtime: Option<SystemTime>,
    files: Arc<[IndexedFile]>,
}

/// Thread-safe, lazily built per-mount in-memory file index with root `mtime` staleness checks
/// and per-alias singleflight build locking.
#[derive(Debug, Default, Clone)]
pub struct FileIndex {
    mounts: Arc<RwLock<HashMap<String, CachedMountIndex>>>,
    build_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl FileIndex {
    /// Creates an empty `FileIndex`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the cached file slice for `alias`, lazily building or refreshing it if absent
    /// or if `mount_root`'s directory modification time changed since indexing.
    #[must_use]
    pub fn get_or_build(&self, alias: &str, mount_root: &Path) -> Arc<[IndexedFile]> {
        let current_mtime = dir_mtime(mount_root);
        {
            let guard = self.mounts.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(alias) {
                if cached.root_mtime == current_mtime {
                    return Arc::clone(&cached.files);
                }
            }
        }

        let build_lock = {
            let mut locks = self.build_locks.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                locks
                    .entry(alias.to_string())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _build_guard = build_lock.lock().unwrap_or_else(|e| e.into_inner());

        let current_mtime = dir_mtime(mount_root);
        {
            let guard = self.mounts.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(alias) {
                if cached.root_mtime == current_mtime {
                    return Arc::clone(&cached.files);
                }
            }
        }

        let files: Arc<[IndexedFile]> = Arc::from(jail::walk_workspace_files(mount_root, None));
        let mut guard = self.mounts.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            alias.to_string(),
            CachedMountIndex {
                root_mtime: current_mtime,
                files: Arc::clone(&files),
            },
        );
        files
    }

    /// Invalidates the cached index for `alias` so the next lookup rebuilds it from disk.
    pub fn invalidate(&self, alias: &str) {
        self.mounts.write().unwrap_or_else(|e| e.into_inner()).remove(alias);
    }
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

/// Unified facade wiring `WorkspaceJail`, `SecretGuard`, `CheckpointManager`,
/// `FileIndex`, `fs_ops`, `glob`, `search`, `edit`, and `patch` with global `PcState` pause controls.
#[derive(Debug)]
pub struct WorkspaceEngine {
    state: Arc<PcState>,
    jail: WorkspaceJail,
    secrets: SecretGuard,
    checkpoints: CheckpointManager,
    file_index: FileIndex,
}

impl WorkspaceEngine {
    /// Constructs a new `WorkspaceEngine` from the live `PcState` configuration.
    pub fn new(state: Arc<PcState>) -> Result<Self, PcError> {
        let cfg = state.config.load();
        let jail = WorkspaceJail::new(&cfg.workspaces)?;
        let secrets = SecretGuard::new(Some(cfg.data_dir.clone()));
        let checkpoints = CheckpointManager::disabled(cfg.data_dir.clone());
        let file_index = FileIndex::new();
        Ok(Self {
            state,
            jail,
            secrets,
            checkpoints,
            file_index,
        })
    }

    /// Returns a reference to the underlying `WorkspaceJail`.
    #[must_use]
    pub fn jail(&self) -> &WorkspaceJail {
        &self.jail
    }

    /// Returns a reference to the underlying `SecretGuard`.
    #[must_use]
    pub fn secrets(&self) -> &SecretGuard {
        &self.secrets
    }

    /// Returns a reference to the underlying `CheckpointManager`.
    #[must_use]
    pub fn checkpoints(&self) -> &CheckpointManager {
        &self.checkpoints
    }

    /// Returns a reference to the in-memory `FileIndex` cache.
    #[must_use]
    pub fn file_index(&self) -> &FileIndex {
        &self.file_index
    }

    /// Invalidates the cached file index and content cache for `alias`.
    pub fn invalidate_index(&self, alias: &str) {
        self.file_index.invalidate(alias);
        self.jail.invalidate_file_index(alias);
    }

    /// Invalidates only the cached content for a single modified file without wiping
    /// the workspace's cached file index.
    pub fn invalidate_file_content(&self, alias: &str, rel_path: &str) {
        self.jail.invalidate_file_content(alias, rel_path);
    }

    /// Returns mounted workspace metadata and write-pause status.
    #[must_use]
    pub fn workspace_info(&self) -> WorkspaceInfoResponse {
        let writes_paused = self.state.writes_paused.load(Ordering::Acquire);
        fs_ops::workspace_info(&self.jail, writes_paused)
    }

    /// Lists files and directories with depth cap, secret filtering, and cursor pagination.
    pub fn fs_list(&self, req: FsListRequest) -> Result<FsListResponse, PcError> {
        fs_ops::fs_list(&self.jail, &self.secrets, req)
    }

    /// Reads a bounded line slice with SHA-256 ETag support and secret redaction.
    pub fn fs_read(&self, req: FsReadRequest) -> Result<FsReadResponse, PcError> {
        fs_ops::fs_read(&self.jail, &self.secrets, req)
    }

    /// Reads multiple files in one call using exact max-min fair byte budgeting.
    pub fn fs_read_batch(&self, req: FsReadBatchRequest) -> Result<FsReadBatchResponse, PcError> {
        fs_ops::fs_read_batch(&self.jail, &self.secrets, req)
    }

    /// Extracts lightweight symbols/headings for Rust, Python, TS/JS, Go, and Markdown files.
    pub fn fs_outline(&self, req: FsOutlineRequest) -> Result<FsOutlineResponse, PcError> {
        fs_ops::fs_outline(&self.jail, &self.secrets, req)
    }

    /// Runs a bounded, `.gitignore`-aware, `SecretGuard`-filtered code search with output redaction.
    pub fn fs_search(&self, req: SearchRequest) -> Result<SearchResponse, PcError> {
        let mut resp =
            search::run_search_indexed(&self.jail, &self.secrets, req, Some(&self.file_index))?;
        for m in &mut resp.matches {
            m.line = self.secrets.redact(&m.line);
            for c in &mut m.context_before {
                *c = self.secrets.redact(c);
            }
            for c in &mut m.context_after {
                *c = self.secrets.redact(c);
            }
        }
        Ok(resp)
    }

    /// Runs a bounded, `.gitignore`-aware, `SecretGuard`-filtered file glob match.
    pub fn fs_glob(&self, req: GlobRequest) -> Result<GlobResponse, PcError> {
        glob::run_glob_indexed(&self.jail, &self.secrets, req, Some(&self.file_index))
    }

    /// Applies an atomic, conflict-checked, checkpoint-backed patch.
    pub fn fs_patch(&self, req: PatchRequest) -> Result<PatchResponse, PcError> {
        self.ensure_writes_enabled()?;
        let mut resp = patch::apply_patch(&self.jail, &self.secrets, &self.checkpoints, req)?;
        self.invalidate_index(&resp.mount);
        resp.diff = self.secrets.redact(&resp.diff);
        Ok(resp)
    }

    /// Applies a targeted edit to a file within a writable workspace mount with checkpointing.
    pub fn fs_edit(&self, req: EditRequest) -> Result<EditResponse, PcError> {
        self.ensure_writes_enabled()?;
        let resp = edit::run_edit(&self.jail, &self.checkpoints, &self.secrets, req)?;
        self.invalidate_file_content(&resp.mount, &resp.path);
        Ok(resp)
    }

    /// Writes or creates a file within a writable workspace mount with pre-mutation checkpointing.
    pub fn fs_write(&self, req: WriteFileRequest) -> Result<WriteFileResponse, PcError> {
        self.ensure_writes_enabled()?;
        let resp = edit::run_write_file(&self.jail, &self.checkpoints, &self.secrets, req)?;
        if resp.created {
            self.invalidate_index(&resp.mount);
        } else {
            self.invalidate_file_content(&resp.mount, &resp.path);
        }
        Ok(resp)
    }

    /// Performs a batch search-and-replace across files (checking write pause when not a dry run).
    pub fn fs_replace_batch(
        &self,
        req: BatchReplaceRequest,
    ) -> Result<BatchReplaceResponse, PcError> {
        if !req.dry_run {
            self.ensure_writes_enabled()?;
        }
        let resp = edit::run_batch_replace_indexed(
            &self.jail,
            &self.checkpoints,
            &self.secrets,
            req,
            Some(&self.file_index),
        )?;
        if !resp.dry_run {
            self.invalidate_index(&resp.mount);
        }
        Ok(resp)
    }

    /// Moves a file within a writable workspace mount with pre-mutation checkpointing.
    pub fn fs_move(&self, req: MoveRequest) -> Result<MoveResponse, PcError> {
        self.ensure_writes_enabled()?;
        let resp = patch::move_file(&self.jail, &self.secrets, &self.checkpoints, req)?;
        self.invalidate_index(&resp.mount);
        Ok(resp)
    }

    /// Deletes a regular file within a writable workspace mount with pre-mutation checkpointing.
    pub fn fs_delete(&self, req: DeleteRequest) -> Result<DeleteResponse, PcError> {
        self.ensure_writes_enabled()?;
        let resp = patch::delete_file(&self.jail, &self.secrets, &self.checkpoints, req)?;
        self.invalidate_index(&resp.mount);
        Ok(resp)
    }

    /// Lists stored pre-mutation checkpoints newest-first, capped at `limit`.
    pub fn checkpoint_list(&self, limit: usize) -> Result<Vec<CheckpointInfo>, PcError> {
        self.checkpoints.list(limit)
    }

    /// Computes a redacted unified diff between a stored checkpoint and the current file on disk.
    pub fn checkpoint_diff(&self, checkpoint_id: &str) -> Result<String, PcError> {
        let (info, _) = self.checkpoints.read_snapshot(checkpoint_id)?;
        let current_bytes = match self.jail.open_read(Some(&info.mount), &info.rel_path) {
            Ok((_, _, mut file)) => {
                let mut buf = Vec::new();
                file.read_to_end(&mut buf).map_err(|e| {
                    PcError::Internal(format!(
                        "failed to read current file '{}' for diff: {e}",
                        info.rel_path
                    ))
                })?;
                buf
            }
            Err(PcError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(e),
        };
        let raw_diff = self.checkpoints.diff(checkpoint_id, &current_bytes)?;
        Ok(self.secrets.redact(&raw_diff))
    }

    /// Reversibly restores a stored checkpoint onto its confined writable workspace path.
    pub fn checkpoint_restore(&self, checkpoint_id: &str) -> Result<RestoreReceipt, PcError> {
        self.ensure_writes_enabled()?;
        let (info, _) = self.checkpoints.read_snapshot(checkpoint_id)?;
        let target = self.jail.resolve_write(&info.mount, &info.rel_path)?;
        if self.secrets.is_denied(&target)
            || self
                .secrets
                .is_denied(std::path::Path::new(&info.rel_path))
        {
            return Err(PcError::Forbidden(format!(
                "restore target '{}' is blocked by SecretGuard",
                info.rel_path
            )));
        }
        let receipt = self.checkpoints.restore_to_path(checkpoint_id, &target)?;
        self.invalidate_index(&info.mount);
        Ok(receipt)
    }

    fn ensure_writes_enabled(&self) -> Result<(), PcError> {
        if self.state.writes_paused.load(Ordering::Acquire) {
            return Err(PcError::Locked(
                "workspace writes are currently paused".into(),
            ));
        }
        Ok(())
    }
}
