#![forbid(unsafe_code)]

//! Capability-confined workspace filesystem jail using `crate::simd_metal::SafeDir`.
//!
//! On Linux, `SafeDir` uses `openat2(RESOLVE_BENEATH)` / confined `openat` syscalls to
//! confine every path resolution beneath the mounted workspace root natively.
//! On top of kernel confinement, [`WorkspaceJail`] explicitly rejects:
//! - NUL bytes in paths
//! - Parent directory traversals (`..`) and absolute/prefixed paths
//! - Symlinks anywhere along the resolved path (including internal symlinks)
//! - Regular file hardlinks (`nlink > 1` via [`SafeMetadata::nlink`])
//! - Secret files via [`SecretGuard`]
//! - Mutations targeting `MountMode::ReadOnly` workspaces

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;
use pc_core::{MountMode, PcError, WorkspaceMount};

use crate::content_cache::ContentCache;
use crate::glob::GitIgnoreMatcher;
use crate::secrets::SecretGuard;
use crate::simd_metal::{InotifyWatcher, SafeDir, SafeMetadata, read_dir_fast};
pub use crate::IndexedFile;

/// Maximum number of directories registered on a per-workspace `InotifyWatcher`.
const MAX_INOTIFY_WATCHED_DIRS: usize = 512;

/// Hard cap on the number of files collected during a workspace index walk.
pub(crate) const MAX_INDEXED_FILES: usize = 150_000;

/// Massive generated or VCS directories skipped by default during workspace walks.
const DEFAULT_SKIP_DIRS: &[&str] = &[
    "out",
    "target",
    "node_modules",
    ".git",
    ".repo",
    ".ccache",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    ".next",
    ".cache",
    "bazel-out",
    "bazel-bin",
];

#[inline]
fn is_default_skip_dir(name: &str) -> bool {
    DEFAULT_SKIP_DIRS.contains(&name)
}

/// A single mounted workspace confined by a cached `Arc<SafeDir>` handle.
#[derive(Debug)]
pub struct MountedWorkspace {
    alias: String,
    root_path: PathBuf,
    mode: MountMode,
    dir: Arc<SafeDir>,
}

impl MountedWorkspace {
    /// Returns the workspace alias (e.g. `"repo"`).
    #[must_use]
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Returns the canonical host path of the workspace root.
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Returns the mount mode (`ReadOnly` or `ReadWrite`).
    #[must_use]
    pub fn mode(&self) -> MountMode {
        self.mode
    }

    /// Returns the underlying cached [`SafeDir`] capability handle.
    #[must_use]
    pub fn dir(&self) -> &SafeDir {
        &self.dir
    }

    /// Returns a cheap cloned `Arc` reference to the cached [`SafeDir`] handle.
    #[must_use]
    pub fn dir_handle(&self) -> Arc<SafeDir> {
        Arc::clone(&self.dir)
    }
}

#[derive(Debug)]
struct CachedWorkspaceIndex {
    root_mtime: Option<SystemTime>,
    files: Arc<Vec<IndexedFile>>,
    inotify: Option<InotifyWatcher>,
    dirty: AtomicBool,
}

/// Multi-mount capability-confined workspace jail.
#[derive(Debug)]
pub struct WorkspaceJail {
    mounts: BTreeMap<String, MountedWorkspace>,
    content_cache: ContentCache,
    file_indexes: RwLock<HashMap<String, CachedWorkspaceIndex>>,
    index_build_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl WorkspaceJail {
    /// Opens and confines all configured workspace mounts once, caching each [`SafeDir`].
    pub fn new(mounts: impl AsRef<[WorkspaceMount]>) -> Result<Self, PcError> {
        let mut map = BTreeMap::new();
        for m in mounts.as_ref() {
            let alias = m.alias.trim();
            if alias.is_empty() {
                return Err(PcError::InvalidInput(
                    "workspace mount alias must not be empty".into(),
                ));
            }
            if map.contains_key(alias) {
                return Err(PcError::InvalidInput(format!(
                    "duplicate workspace mount alias: '{alias}'"
                )));
            }

            let canonical = std::fs::canonicalize(&m.path).map_err(|e| {
                PcError::InvalidInput(format!(
                    "failed to canonicalize workspace '{}' ({}): {e}",
                    alias,
                    m.path.display()
                ))
            })?;

            let meta = std::fs::metadata(&canonical).map_err(|e| {
                PcError::InvalidInput(format!(
                    "failed to stat workspace '{}' ({}): {e}",
                    alias,
                    canonical.display()
                ))
            })?;
            if !meta.is_dir() {
                return Err(PcError::InvalidInput(format!(
                    "workspace '{}' ({}) is not a directory",
                    alias,
                    canonical.display()
                )));
            }

            let dir = SafeDir::open_ambient_dir(&canonical).map_err(|e| {
                PcError::Internal(format!(
                    "failed to open capability dir for workspace '{}': {e}",
                    alias
                ))
            })?;

            map.insert(
                alias.to_string(),
                MountedWorkspace {
                    alias: alias.to_string(),
                    root_path: canonical,
                    mode: m.mode,
                    dir: Arc::new(dir),
                },
            );
        }

        Ok(Self {
            mounts: map,
            content_cache: ContentCache::new(),
            file_indexes: RwLock::new(HashMap::new()),
            index_build_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Returns a reference to the shared in-memory file [`ContentCache`].
    #[must_use]
    pub fn content_cache(&self) -> &ContentCache {
        &self.content_cache
    }

    /// Returns a cloned `Arc` handle to the confined [`SafeDir`] for `workspace`.
    pub fn root_dir(&self, workspace: &str) -> Result<Arc<SafeDir>, PcError> {
        let mount = self.resolve_mount(Some(workspace))?;
        Ok(Arc::clone(&mount.dir))
    }

    /// Returns the canonical root `PathBuf` for `workspace`.
    pub fn root_path(&self, workspace: &str) -> Result<PathBuf, PcError> {
        let mount = self.resolve_mount(Some(workspace))?;
        Ok(mount.root_path.clone())
    }

    /// Returns the cached [`IndexedFile`] list for `workspace` in O(1) when neither its
    /// `InotifyWatcher` nor the root directory `mtime` observed changes; otherwise re-walks
    /// using `simd_metal::read_dir_fast`, `GitIgnoreMatcher`, and `SecretGuard`.
    ///
    /// Uses a per-workspace singleflight lock so concurrent cache misses build the index once.
    pub fn get_or_build_file_index(&self, workspace: &str) -> Result<Arc<Vec<IndexedFile>>, PcError> {
        let mount = self.resolve_mount(Some(workspace))?;
        let root = &mount.root_path;
        let current_mtime = dir_mtime(root);

        {
            let guard = self.file_indexes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&mount.alias) {
                let watcher_dirty = cached.dirty.load(Ordering::Acquire)
                    || cached
                        .inotify
                        .as_ref()
                        .is_some_and(InotifyWatcher::drain_has_events);
                if watcher_dirty {
                    cached.dirty.store(true, Ordering::Release);
                } else if cached.root_mtime == current_mtime {
                    return Ok(Arc::clone(&cached.files));
                }
            }
        }

        // Singleflight per-workspace build lock so only one thread walks on a cache miss.
        let build_lock = {
            let mut locks = self
                .index_build_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                locks
                    .entry(mount.alias.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _build_guard = build_lock.lock().unwrap_or_else(|e| e.into_inner());

        let current_mtime = dir_mtime(root);
        let mut events_fired = false;
        {
            let guard = self.file_indexes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&mount.alias) {
                let watcher_dirty = cached.dirty.load(Ordering::Acquire)
                    || cached
                        .inotify
                        .as_ref()
                        .is_some_and(InotifyWatcher::drain_has_events);
                if !watcher_dirty && cached.root_mtime == current_mtime {
                    return Ok(Arc::clone(&cached.files));
                }
                events_fired = watcher_dirty;
            }
        }

        if events_fired {
            self.content_cache.invalidate_workspace(&mount.alias);
        }

        let watcher = InotifyWatcher::new().ok();
        let files = Arc::new(walk_workspace_files(root, watcher.as_ref()));

        let mut guard = self.file_indexes.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            mount.alias.clone(),
            CachedWorkspaceIndex {
                root_mtime: current_mtime,
                files: Arc::clone(&files),
                inotify: watcher,
                dirty: AtomicBool::new(false),
            },
        );
        Ok(files)
    }

    /// Invalidates both the cached file index and cached file contents for `workspace`.
    pub fn invalidate_file_index(&self, workspace: &str) {
        self.file_indexes.write().unwrap_or_else(|e| e.into_inner()).remove(workspace);
        self.content_cache.invalidate_workspace(workspace);
    }

    /// Invalidates only the cached content (and workspace trigram index) for a single modified
    /// file without wiping the workspace's `file_indexes` entry.
    pub fn invalidate_file_content(&self, workspace: &str, rel_path: &str) {
        self.content_cache.invalidate_file(workspace, rel_path);
    }

    /// Returns `true` if `workspace` currently has a cached full-workspace file index.
    #[cfg(test)]
    pub(crate) fn has_cached_file_index(&self, workspace: &str) -> bool {
        self.file_indexes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(workspace)
    }

    /// Iterates over all mounted workspaces in deterministic alias order.
    pub fn mounts(&self) -> impl Iterator<Item = &MountedWorkspace> {
        self.mounts.values()
    }

    /// Resolves a workspace mount by optional alias.
    ///
    /// When `workspace` is `None`, succeeds if and only if exactly one workspace is mounted.
    pub fn resolve_mount(&self, workspace: Option<&str>) -> Result<&MountedWorkspace, PcError> {
        match workspace {
            Some(alias) => self.mounts.get(alias).ok_or_else(|| {
                PcError::NotFound(format!("unknown workspace alias: '{alias}'"))
            }),
            None => {
                if self.mounts.len() == 1 {
                    self.mounts
                        .values()
                        .next()
                        .ok_or_else(|| PcError::NotFound("no workspaces configured".into()))
                } else if self.mounts.is_empty() {
                    Err(PcError::NotFound("no workspaces configured".into()))
                } else {
                    let names: Vec<&str> = self.mounts.keys().map(String::as_str).collect();
                    Err(PcError::InvalidInput(format!(
                        "multiple workspaces mounted; specify 'workspace' (available: {})",
                        names.join(", ")
                    )))
                }
            }
        }
    }

    /// Resolves a workspace mount and ensures it is mounted `MountMode::ReadWrite`.
    pub fn require_writable(&self, workspace: Option<&str>) -> Result<&MountedWorkspace, PcError> {
        let mount = self.resolve_mount(workspace)?;
        if mount.mode != MountMode::ReadWrite {
            return Err(PcError::Forbidden(format!(
                "workspace '{}' is mounted read-only",
                mount.alias
            )));
        }
        Ok(mount)
    }

    /// Returns the canonical root `PathBuf` for the named mount alias.
    pub fn mount_root(&self, mount_alias: &str) -> Result<PathBuf, PcError> {
        self.root_path(mount_alias)
    }

    /// Returns `(alias, canonical_root_path)` for the resolved workspace.
    pub fn canonical_root(&self, workspace: Option<&str>) -> Result<(String, PathBuf), PcError> {
        let mount = self.resolve_mount(workspace)?;
        Ok((mount.alias.clone(), mount.root_path.clone()))
    }

    /// Validates that `rel_path` is an existing non-symlink directory confined within `workspace`,
    /// returning `(alias, clean_rel_path, canonical_dir_abs_path)`.
    pub fn verify_dir_path(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
    ) -> Result<(String, PathBuf, PathBuf), PcError> {
        let mount = self.resolve_mount(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        if rel != Path::new(".") {
            let meta = mount
                .dir
                .symlink_metadata(&rel)
                .map_err(|e| map_io_error(e, &rel))?;
            if !meta.is_dir() {
                return Err(PcError::InvalidInput(format!(
                    "path is not a directory: {}",
                    Self::format_rel_path(&rel)
                )));
            }
            let abs = mount.root_path.join(&rel);
            Ok((mount.alias.clone(), rel, abs))
        } else {
            Ok((mount.alias.clone(), rel, mount.root_path.clone()))
        }
    }

    /// Validates a read path beneath `mount_alias` (rejecting traversal, symlinks, and hardlinks)
    /// and returns its confined canonical host `PathBuf`.
    pub fn resolve_read(&self, mount_alias: &str, rel_path: &str) -> Result<PathBuf, PcError> {
        let mount = self.resolve_mount(Some(mount_alias))?;
        let rel = Self::validate_rel_path(rel_path)?;
        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        if rel != Path::new(".") {
            let meta = mount
                .dir
                .symlink_metadata(&rel)
                .map_err(|e| map_io_error(e, &rel))?;
            if meta.is_symlink() {
                return Err(PcError::Forbidden(format!(
                    "symlinks are forbidden: {}",
                    Self::format_rel_path(&rel)
                )));
            }
            if meta.is_file() {
                reject_safe_hardlink(&meta, &rel)?;
                let std_file = mount
                    .dir
                    .open_file(&rel)
                    .map_err(|e| map_io_error(e, &rel))?;
                let std_meta = std_file.metadata().map_err(|e| map_io_error(e, &rel))?;
                reject_hardlink(&std_meta, &rel)?;
            }
            Ok(mount.root_path.join(&rel))
        } else {
            Ok(mount.root_path.clone())
        }
    }

    /// Validates a write path beneath a `ReadWrite` `mount_alias` (rejecting read-only mounts,
    /// traversal, symlinks, and existing hardlinks) and returns its confined host `PathBuf`.
    pub fn resolve_write(&self, mount_alias: &str, rel_path: &str) -> Result<PathBuf, PcError> {
        let mount = self.require_writable(Some(mount_alias))?;
        let rel = Self::validate_rel_path(rel_path)?;
        if rel == Path::new(".") {
            return Err(PcError::InvalidInput(
                "cannot target workspace root '.' for write".into(),
            ));
        }

        reject_symlinks_along_path(&mount.dir, &rel, true)?;

        match mount.dir.symlink_metadata(&rel) {
            Ok(meta) => {
                if meta.is_symlink() {
                    return Err(PcError::Forbidden(format!(
                        "symlinks are forbidden: {}",
                        Self::format_rel_path(&rel)
                    )));
                }
                if meta.is_file() {
                    reject_safe_hardlink(&meta, &rel)?;
                    let std_file = mount
                        .dir
                        .open_file(&rel)
                        .map_err(|e| map_io_error(e, &rel))?;
                    let std_meta = std_file.metadata().map_err(|e| map_io_error(e, &rel))?;
                    reject_hardlink(&std_meta, &rel)?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(map_io_error(e, &rel)),
        }

        Ok(mount.root_path.join(&rel))
    }

    /// Validates and normalizes a workspace-relative path.
    ///
    /// Rejects NUL bytes, `..` components, absolute paths, and Windows prefixes.
    /// Returns `PathBuf::from(".")` for empty or `"."` inputs.
    pub fn validate_rel_path(raw: &str) -> Result<PathBuf, PcError> {
        if crate::simd_metal::contains_nul(raw.as_bytes()) {
            return Err(PcError::Forbidden(
                "path contains forbidden NUL byte".into(),
            ));
        }

        let mut clean = PathBuf::new();
        for comp in Path::new(raw).components() {
            match comp {
                Component::Normal(seg) => {
                    if crate::simd_metal::contains_nul(seg.as_encoded_bytes()) {
                        return Err(PcError::Forbidden(
                            "path component contains forbidden NUL byte".into(),
                        ));
                    }
                    clean.push(seg);
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(PcError::Forbidden(
                        "path traversal ('..') is forbidden".into(),
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(PcError::Forbidden(
                        "absolute paths are forbidden; use a workspace-relative path".into(),
                    ));
                }
            }
        }

        if clean.as_os_str().is_empty() {
            Ok(PathBuf::from("."))
        } else {
            Ok(clean)
        }
    }

    /// Formats a normalized relative path using POSIX `/` separators.
    #[must_use]
    pub fn format_rel_path(rel: &Path) -> String {
        if rel == Path::new(".") || rel.as_os_str().is_empty() {
            return ".".to_string();
        }
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        }
    }

    /// Opens a regular file for reading inside the confined workspace.
    ///
    /// Rejects symlinks anywhere along the path, directories, and hardlinks (`nlink > 1`).
    pub fn open_read(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
    ) -> Result<(String, PathBuf, std::fs::File), PcError> {
        let mount = self.resolve_mount(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        if rel == Path::new(".") {
            return Err(PcError::InvalidInput(
                "expected a file path, got workspace root '.'".into(),
            ));
        }

        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        let pre_meta = mount
            .dir
            .symlink_metadata(&rel)
            .map_err(|e| map_io_error(e, &rel))?;
        if pre_meta.is_symlink() {
            return Err(PcError::Forbidden(format!(
                "symlinks are forbidden: {}",
                Self::format_rel_path(&rel)
            )));
        }
        if !pre_meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "path is not a regular file: {}",
                Self::format_rel_path(&rel)
            )));
        }
        reject_safe_hardlink(&pre_meta, &rel)?;

        let std_file = mount
            .dir
            .open_file(&rel)
            .map_err(|e| map_io_error(e, &rel))?;

        let meta = std_file
            .metadata()
            .map_err(|e| map_io_error(e, &rel))?;
        if !meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "path is not a regular file: {}",
                Self::format_rel_path(&rel)
            )));
        }
        reject_hardlink(&meta, &rel)?;

        // Re-verify leaf is not a symlink after open to narrow any TOCTOU window.
        let sym_meta = mount
            .dir
            .symlink_metadata(&rel)
            .map_err(|e| map_io_error(e, &rel))?;
        if sym_meta.is_symlink() {
            return Err(PcError::Forbidden(format!(
                "symlinks are forbidden: {}",
                Self::format_rel_path(&rel)
            )));
        }

        Ok((mount.alias.clone(), rel, std_file))
    }

    /// Reads up to `max_bytes` from a confined regular file.
    ///
    /// Returns `(alias, clean_rel_path, bytes, truncated)`.
    pub fn read_bytes(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<(String, PathBuf, Vec<u8>, bool), PcError> {
        let (alias, rel, file) = self.open_read(workspace, rel_path)?;
        let hint = file
            .metadata()
            .ok()
            .and_then(|m| usize::try_from(m.len().min(max_bytes as u64)).ok())
            .unwrap_or(0);
        let limit = max_bytes.saturating_add(1) as u64;
        let mut buf = Vec::with_capacity(hint);
        file.take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| map_io_error(e, &rel))?;
        let truncated = buf.len() > max_bytes;
        if truncated {
            buf.truncate(max_bytes);
        }
        Ok((alias, rel, buf, truncated))
    }

    /// Reads directory entries beneath the confined workspace root.
    pub fn read_dir(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
    ) -> Result<(String, PathBuf, std::fs::ReadDir), PcError> {
        let mount = self.resolve_mount(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        let abs = if rel == Path::new(".") {
            mount.root_path.clone()
        } else {
            let meta = mount
                .dir
                .symlink_metadata(&rel)
                .map_err(|e| map_io_error(e, &rel))?;
            if !meta.is_dir() {
                return Err(PcError::InvalidInput(format!(
                    "path is not a directory: {}",
                    Self::format_rel_path(&rel)
                )));
            }
            mount.root_path.join(&rel)
        };

        let rd = std::fs::read_dir(&abs).map_err(|e| map_io_error(e, &rel))?;
        Ok((mount.alias.clone(), rel, rd))
    }

    /// Returns `symlink_metadata` (without following symlinks) for a confined path.
    pub fn symlink_metadata(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
    ) -> Result<(String, PathBuf, std::fs::Metadata), PcError> {
        let mount = self.resolve_mount(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        let abs = if rel == Path::new(".") {
            mount.root_path.clone()
        } else {
            // Enforce kernel-confined stat via `SafeDir` before returning `std::fs::Metadata`.
            let _ = mount
                .dir
                .symlink_metadata(&rel)
                .map_err(|e| map_io_error(e, &rel))?;
            mount.root_path.join(&rel)
        };

        let meta = std::fs::symlink_metadata(&abs).map_err(|e| map_io_error(e, &rel))?;
        Ok((mount.alias.clone(), rel, meta))
    }

    /// Atomically writes `contents` to `rel_path` inside a `ReadWrite` workspace.
    ///
    /// Creates parent directories if missing, rejects symlinks and hardlinks on any
    /// existing target, writes atomically inside the cached [`SafeDir`], and invalidates
    /// the cached file index and content cache.
    pub fn write_atomic(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(String, PathBuf), PcError> {
        let mount = self.require_writable(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        if rel == Path::new(".") {
            return Err(PcError::InvalidInput(
                "cannot write to workspace root '.'".into(),
            ));
        }

        reject_symlinks_along_path(&mount.dir, &rel, true)?;

        let mut existed = false;
        match mount.dir.symlink_metadata(&rel) {
            Ok(meta) => {
                existed = true;
                if meta.is_symlink() {
                    return Err(PcError::Forbidden(format!(
                        "symlinks are forbidden: {}",
                        Self::format_rel_path(&rel)
                    )));
                }
                if !meta.is_file() {
                    return Err(PcError::InvalidInput(format!(
                        "target path is not a regular file: {}",
                        Self::format_rel_path(&rel)
                    )));
                }
                reject_safe_hardlink(&meta, &rel)?;
                let existing = mount
                    .dir
                    .open_file(&rel)
                    .map_err(|e| map_io_error(e, &rel))?;
                let std_meta = existing.metadata().map_err(|e| map_io_error(e, &rel))?;
                reject_hardlink(&std_meta, &rel)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(map_io_error(e, &rel)),
        }

        let parent = rel.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(p) = parent {
            mount
                .dir
                .create_dir_all(p)
                .map_err(|e| map_io_error(e, p))?;
        }

        let tmp_name = format!(".pc_tmp_{}", pc_core::util::uuid_v4());
        let tmp_rel = match parent {
            Some(p) => p.join(&tmp_name),
            None => PathBuf::from(&tmp_name),
        };

        mount
            .dir
            .write_atomic(&rel, &tmp_rel, contents)
            .map_err(|e| map_io_error(e, &rel))?;

        if existed {
            self.invalidate_file_content(&mount.alias, &Self::format_rel_path(&rel));
        } else {
            self.invalidate_file_index(&mount.alias);
        }
        Ok((mount.alias.clone(), rel))
    }

    /// Renames/moves a file within the same `ReadWrite` workspace.
    pub fn rename_file(
        &self,
        workspace: Option<&str>,
        from: &str,
        to: &str,
    ) -> Result<(String, PathBuf, PathBuf), PcError> {
        let mount = self.require_writable(workspace)?;
        let from_rel = Self::validate_rel_path(from)?;
        let to_rel = Self::validate_rel_path(to)?;

        if from_rel == Path::new(".") || to_rel == Path::new(".") {
            return Err(PcError::InvalidInput(
                "cannot move workspace root '.'".into(),
            ));
        }

        reject_symlinks_along_path(&mount.dir, &from_rel, false)?;
        reject_symlinks_along_path(&mount.dir, &to_rel, true)?;

        let pre_meta = mount
            .dir
            .symlink_metadata(&from_rel)
            .map_err(|e| map_io_error(e, &from_rel))?;
        if pre_meta.is_symlink() {
            return Err(PcError::Forbidden(format!(
                "symlinks are forbidden: {}",
                Self::format_rel_path(&from_rel)
            )));
        }
        if !pre_meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "source path is not a regular file: {}",
                Self::format_rel_path(&from_rel)
            )));
        }
        reject_safe_hardlink(&pre_meta, &from_rel)?;

        let existing = mount
            .dir
            .open_file(&from_rel)
            .map_err(|e| map_io_error(e, &from_rel))?;
        let meta = existing
            .metadata()
            .map_err(|e| map_io_error(e, &from_rel))?;
        if !meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "source path is not a regular file: {}",
                Self::format_rel_path(&from_rel)
            )));
        }
        reject_hardlink(&meta, &from_rel)?;
        drop(existing);

        if let Some(parent) = to_rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            mount
                .dir
                .create_dir_all(parent)
                .map_err(|e| map_io_error(e, parent))?;
        }

        mount
            .dir
            .rename(&from_rel, &to_rel)
            .map_err(|e| map_io_error(e, &to_rel))?;

        self.invalidate_file_index(&mount.alias);
        Ok((mount.alias.clone(), from_rel, to_rel))
    }

    /// Removes a regular file inside a `ReadWrite` workspace.
    pub fn remove_file(
        &self,
        workspace: Option<&str>,
        rel_path: &str,
    ) -> Result<(String, PathBuf), PcError> {
        let mount = self.require_writable(workspace)?;
        let rel = Self::validate_rel_path(rel_path)?;
        if rel == Path::new(".") {
            return Err(PcError::InvalidInput(
                "cannot delete workspace root '.'".into(),
            ));
        }

        reject_symlinks_along_path(&mount.dir, &rel, false)?;

        let pre_meta = mount
            .dir
            .symlink_metadata(&rel)
            .map_err(|e| map_io_error(e, &rel))?;
        if pre_meta.is_symlink() {
            return Err(PcError::Forbidden(format!(
                "symlinks are forbidden: {}",
                Self::format_rel_path(&rel)
            )));
        }
        if !pre_meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "path is not a regular file: {}",
                Self::format_rel_path(&rel)
            )));
        }
        reject_safe_hardlink(&pre_meta, &rel)?;

        let existing = mount
            .dir
            .open_file(&rel)
            .map_err(|e| map_io_error(e, &rel))?;
        let meta = existing.metadata().map_err(|e| map_io_error(e, &rel))?;
        if !meta.is_file() {
            return Err(PcError::InvalidInput(format!(
                "path is not a regular file: {}",
                Self::format_rel_path(&rel)
            )));
        }
        reject_hardlink(&meta, &rel)?;
        drop(existing);

        mount
            .dir
            .remove_file(&rel)
            .map_err(|e| map_io_error(e, &rel))?;

        self.invalidate_file_index(&mount.alias);
        Ok((mount.alias.clone(), rel))
    }
}

/// Walks `root` using `simd_metal::read_dir_fast`, filtering hidden entries, symlinks,
/// default heavy directories (`DEFAULT_SKIP_DIRS`), `.gitignore` rules via [`GitIgnoreMatcher`],
/// and secret paths via [`SecretGuard`], enforcing [`MAX_INDEXED_FILES`].
///
/// Entries are pre-sorted by `mtime_nanos` DESCENDING (tie-broken by `rel_display` ASC)
/// so callers such as `fs_glob` can iterate directly in mtime-descending order without re-sorting.
///
/// When `watcher` is `Some`, registers `root` and up to 512 subdirectories on it.
pub(crate) fn walk_workspace_files(
    root: &Path,
    watcher: Option<&InotifyWatcher>,
) -> Vec<IndexedFile> {
    walk_workspace_files_with_cap(root, watcher, MAX_INDEXED_FILES)
}

pub(crate) fn walk_workspace_files_with_cap(
    root: &Path,
    watcher: Option<&InotifyWatcher>,
    max_files: usize,
) -> Vec<IndexedFile> {
    let mut watched_dirs = 0usize;
    if let Some(w) = watcher {
        let _ = w.watch_dir(root);
        watched_dirs += 1;
    }

    if max_files == 0 {
        return Vec::new();
    }

    let gitignore = GitIgnoreMatcher::from_root(root);
    let secret_guard = SecretGuard::default();

    let mut files = Vec::with_capacity(256.min(max_files));
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];

    'walk: while let Some((dir_abs, dir_rel)) = stack.pop() {
        let Ok(entries) = read_dir_fast(&dir_abs) else {
            continue;
        };
        for entry in entries {
            if files.len() >= max_files {
                break 'walk;
            }
            if entry.is_symlink || entry.name.starts_with('.') {
                continue;
            }
            if entry.is_dir && is_default_skip_dir(&entry.name) {
                continue;
            }
            let rel_display = if dir_rel.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir_rel}/{}", entry.name)
            };
            if gitignore.is_ignored(&rel_display, entry.is_dir) {
                continue;
            }
            let rel_path = PathBuf::from(&rel_display);
            let abs_path = dir_abs.join(&entry.name);
            if secret_guard.is_path_blocked(&rel_path, Some(&abs_path)) {
                continue;
            }

            if entry.is_dir {
                if watched_dirs < MAX_INOTIFY_WATCHED_DIRS {
                    if let Some(w) = watcher {
                        let _ = w.watch_dir(&abs_path);
                        watched_dirs += 1;
                    }
                }
                stack.push((abs_path, rel_display));
            } else if entry.is_file {
                let (size, mtime_nanos) = stat_size_and_mtime_nanos(&abs_path);
                files.push(IndexedFile {
                    rel_path,
                    rel_display,
                    abs_path,
                    size,
                    mtime_nanos,
                });
            }
        }
    }

    files.sort_by(|a, b| {
        b.mtime_nanos
            .cmp(&a.mtime_nanos)
            .then_with(|| a.rel_display.cmp(&b.rel_display))
    });
    files
}

/// Walks ONLY `subpath_abs` beneath `root` (using `read_dir_fast`, `GitIgnoreMatcher::from_root`,
/// `SecretGuard`, and `max_files` cap), skipping default heavy directories ONLY when they are
/// nested beneath `subpath_abs` (not blocking when the caller explicitly targeted e.g. `out/...`).
///
/// If `subpath_abs` is a single regular file, returns a 1-element list (unless blocked by
/// `SecretGuard` or symlink). Entries are sorted by `mtime_nanos` DESC, then `rel_display` ASC.
pub(crate) fn walk_subpath_files(
    root: &Path,
    subpath_abs: &Path,
    subpath_rel: &str,
    max_files: usize,
) -> Vec<IndexedFile> {
    if max_files == 0 {
        return Vec::new();
    }

    let trimmed_rel = subpath_rel.trim_matches('/');
    let start_rel = if trimmed_rel.is_empty() || trimmed_rel == "." {
        String::new()
    } else {
        trimmed_rel.to_string()
    };

    let secret_guard = SecretGuard::default();

    let Ok(meta) = std::fs::symlink_metadata(subpath_abs) else {
        return Vec::new();
    };
    if meta.is_symlink() {
        return Vec::new();
    }
    if meta.is_file() {
        let rel_path = PathBuf::from(&start_rel);
        if secret_guard.is_path_blocked(&rel_path, Some(subpath_abs)) {
            return Vec::new();
        }
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        return vec![IndexedFile {
            rel_path,
            rel_display: start_rel,
            abs_path: subpath_abs.to_path_buf(),
            size: meta.len(),
            mtime_nanos,
        }];
    }
    if !meta.is_dir() {
        return Vec::new();
    }

    let gitignore = GitIgnoreMatcher::from_root(root);

    let mut files = Vec::with_capacity(64.min(max_files));
    let mut stack: Vec<(PathBuf, String)> = vec![(subpath_abs.to_path_buf(), start_rel)];

    'walk: while let Some((dir_abs, dir_rel)) = stack.pop() {
        let Ok(entries) = read_dir_fast(&dir_abs) else {
            continue;
        };
        for entry in entries {
            if files.len() >= max_files {
                break 'walk;
            }
            if entry.is_symlink || entry.name.starts_with('.') {
                continue;
            }
            // Skip default heavy dirs only when nested beneath `subpath_abs`.
            if entry.is_dir && is_default_skip_dir(&entry.name) {
                continue;
            }
            let rel_display = if dir_rel.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir_rel}/{}", entry.name)
            };
            if gitignore.is_ignored(&rel_display, entry.is_dir) {
                continue;
            }
            let rel_path = PathBuf::from(&rel_display);
            let abs_path = dir_abs.join(&entry.name);
            if secret_guard.is_path_blocked(&rel_path, Some(&abs_path)) {
                continue;
            }

            if entry.is_dir {
                stack.push((abs_path, rel_display));
            } else if entry.is_file {
                let (size, mtime_nanos) = stat_size_and_mtime_nanos(&abs_path);
                files.push(IndexedFile {
                    rel_path,
                    rel_display,
                    abs_path,
                    size,
                    mtime_nanos,
                });
            }
        }
    }

    files.sort_by(|a, b| {
        b.mtime_nanos
            .cmp(&a.mtime_nanos)
            .then_with(|| a.rel_display.cmp(&b.rel_display))
    });
    files
}

fn stat_size_and_mtime_nanos(path: &Path) -> (u64, u128) {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (m.len(), mt)
        })
        .unwrap_or((0, 0))
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

/// Checks every path prefix beneath `dir` using `SafeDir::symlink_metadata` and rejects any symlink.
fn reject_symlinks_along_path(
    dir: &SafeDir,
    rel: &Path,
    allow_missing_leaf: bool,
) -> Result<(), PcError> {
    if rel == Path::new(".") || rel.as_os_str().is_empty() {
        return Ok(());
    }

    let mut prefix = PathBuf::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            prefix.push(seg);
            match dir.symlink_metadata(&prefix) {
                Ok(meta) => {
                    if meta.is_symlink() {
                        return Err(PcError::Forbidden(format!(
                            "symlinks are forbidden: {}",
                            WorkspaceJail::format_rel_path(&prefix)
                        )));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if allow_missing_leaf {
                        break;
                    }
                    return Err(PcError::NotFound(format!(
                        "path not found: {}",
                        WorkspaceJail::format_rel_path(&prefix)
                    )));
                }
                Err(e) => return Err(map_io_error(e, &prefix)),
            }
        }
    }

    Ok(())
}

/// Rejects regular files with hardlink count `nlink > 1` using [`SafeMetadata::nlink`].
fn reject_safe_hardlink(meta: &SafeMetadata, display_path: &Path) -> Result<(), PcError> {
    if meta.is_file() && meta.nlink() > 1 {
        return Err(PcError::Forbidden(format!(
            "hardlinks (nlink={}) are forbidden: {}",
            meta.nlink(),
            WorkspaceJail::format_rel_path(display_path)
        )));
    }
    Ok(())
}

/// Rejects regular files with hardlink count `nlink > 1` on Unix.
pub fn reject_hardlink(meta: &std::fs::Metadata, display_path: &Path) -> Result<(), PcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.is_file() && meta.nlink() > 1 {
            return Err(PcError::Forbidden(format!(
                "hardlinks (nlink={}) are forbidden: {}",
                meta.nlink(),
                WorkspaceJail::format_rel_path(display_path)
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, display_path);
    }
    Ok(())
}

fn map_io_error(err: io::Error, path: &Path) -> PcError {
    let display = WorkspaceJail::format_rel_path(path);
    match err.kind() {
        io::ErrorKind::NotFound => PcError::NotFound(format!("not found: {display}")),
        io::ErrorKind::PermissionDenied => {
            PcError::Forbidden(format!("permission denied: {display}"))
        }
        io::ErrorKind::AlreadyExists => PcError::Conflict(format!("already exists: {display}")),
        io::ErrorKind::InvalidInput => PcError::InvalidInput(format!("invalid path: {display}")),
        _ => PcError::Internal(format!("I/O error on '{display}': {err}")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pc_core::util::TempDir;

    fn make_jail(dir: &Path, mode: MountMode) -> WorkspaceJail {
        WorkspaceJail::new(vec![WorkspaceMount {
            alias: "main".to_string(),
            path: dir.to_path_buf(),
            mode,
        }])
        .unwrap()
    }

    #[test]
    fn rejects_nul_parent_and_absolute_paths() {
        assert!(matches!(
            WorkspaceJail::validate_rel_path("foo\0bar"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            WorkspaceJail::validate_rel_path("../etc/passwd"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            WorkspaceJail::validate_rel_path("a/../../b"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            WorkspaceJail::validate_rel_path("/etc/passwd"),
            Err(PcError::Forbidden(_))
        ));
        assert_eq!(
            WorkspaceJail::validate_rel_path("./src/lib.rs").unwrap(),
            PathBuf::from("src/lib.rs")
        );
        assert_eq!(
            WorkspaceJail::validate_rel_path("").unwrap(),
            PathBuf::from(".")
        );
    }

    #[test]
    fn enforces_readonly_vs_readwrite() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("hello.txt"), b"hi").unwrap();

        let ro = make_jail(tmp.path(), MountMode::ReadOnly);
        let (_, _, bytes, truncated) = ro.read_bytes(None, "hello.txt", 1024).unwrap();
        assert_eq!(bytes, b"hi");
        assert!(!truncated);
        assert!(ro.resolve_read("main", "hello.txt").is_ok());
        assert!(ro.root_dir("main").is_ok());
        assert_eq!(
            ro.root_path("main").unwrap(),
            std::fs::canonicalize(tmp.path()).unwrap()
        );
        assert!(matches!(
            ro.resolve_write("main", "hello.txt"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            ro.write_atomic(None, "hello.txt", b"new"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            ro.remove_file(None, "hello.txt"),
            Err(PcError::Forbidden(_))
        ));

        let rw = make_jail(tmp.path(), MountMode::ReadWrite);
        assert!(rw.resolve_write("main", "sub/new.txt").is_ok());
        rw.write_atomic(None, "sub/new.txt", b"created").unwrap();
        let (_, _, bytes, _) = rw.read_bytes(None, "sub/new.txt", 1024).unwrap();
        assert_eq!(bytes, b"created");
        rw.rename_file(None, "sub/new.txt", "sub/moved.txt").unwrap();
        rw.remove_file(None, "sub/moved.txt").unwrap();
        assert!(matches!(
            rw.open_read(None, "sub/moved.txt"),
            Err(PcError::NotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_hardlinks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let real_file = tmp.path().join("real.txt");
        std::fs::write(&real_file, b"secret").unwrap();

        let sym_file = tmp.path().join("link.txt");
        symlink(&real_file, &sym_file).unwrap();

        let jail = make_jail(tmp.path(), MountMode::ReadWrite);
        assert!(matches!(
            jail.open_read(None, "link.txt"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            jail.resolve_read("main", "link.txt"),
            Err(PcError::Forbidden(_))
        ));

        let hard_file = tmp.path().join("hard.txt");
        std::fs::hard_link(&real_file, &hard_file).unwrap();
        assert!(matches!(
            jail.open_read(None, "hard.txt"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            jail.open_read(None, "real.txt"),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            jail.resolve_write("main", "real.txt"),
            Err(PcError::Forbidden(_))
        ));
    }

    #[test]
    fn walk_workspace_files_presorts_by_mtime_desc_then_path_asc() {
        let tmp = TempDir::new().unwrap();
        let old_path = tmp.path().join("z_old.txt");
        let new_path = tmp.path().join("a_new.txt");
        std::fs::write(&old_path, b"old").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        std::fs::write(&new_path, b"new").unwrap();

        let files = walk_workspace_files(tmp.path(), None);
        assert_eq!(files.len(), 2);
        assert!(files[0].mtime_nanos >= files[1].mtime_nanos);
        if files[0].mtime_nanos > files[1].mtime_nanos {
            assert_eq!(files[0].rel_display, "a_new.txt");
            assert_eq!(files[1].rel_display, "z_old.txt");
        } else {
            assert_eq!(files[0].rel_display, "a_new.txt");
            assert_eq!(files[1].rel_display, "z_old.txt");
        }
    }

    #[test]
    fn singleflight_file_index_build_shares_arc_across_concurrent_threads() {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        for i in 0..20 {
            std::fs::write(tmp.path().join(format!("src/file_{i}.rs")), b"fn f() {}\n").unwrap();
        }

        let jail = Arc::new(make_jail(tmp.path(), MountMode::ReadWrite));
        let threads = 10usize;
        let barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let j = Arc::clone(&jail);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                j.get_or_build_file_index("main").unwrap()
            }));
        }

        let results: Vec<Arc<Vec<IndexedFile>>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.len(), threads);
        assert_eq!(results[0].len(), 20);
        for other in &results[1..] {
            assert!(
                Arc::ptr_eq(&results[0], other),
                "concurrent cache misses should share the singleflight-built Arc"
            );
        }
    }

    #[test]
    fn walk_workspace_files_skips_default_heavy_dirs_and_enforces_cap() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/keep.rs"), b"ok").unwrap();

        for heavy in DEFAULT_SKIP_DIRS {
            let dir = tmp.path().join(heavy);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("ignored.txt"), b"skip").unwrap();
        }

        let files = walk_workspace_files(tmp.path(), None);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_display, "src/keep.rs");

        for i in 0..12 {
            std::fs::write(tmp.path().join(format!("src/extra_{i}.rs")), b"x").unwrap();
        }
        let capped = walk_workspace_files_with_cap(tmp.path(), None, 5);
        assert_eq!(capped.len(), 5);
    }

    #[test]
    fn walk_subpath_files_allows_explicit_heavy_target_but_skips_nested_heavy_dirs() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("out/sub")).unwrap();
        std::fs::create_dir_all(tmp.path().join("out/target")).unwrap();
        std::fs::create_dir_all(tmp.path().join("out/node_modules")).unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();

        std::fs::write(tmp.path().join("out/sub/artifact.txt"), b"ok").unwrap();
        std::fs::write(tmp.path().join("out/target/nested.txt"), b"skip").unwrap();
        std::fs::write(tmp.path().join("out/node_modules/pkg.js"), b"skip").unwrap();
        std::fs::write(tmp.path().join("src/other.rs"), b"other").unwrap();

        let files = walk_subpath_files(tmp.path(), &tmp.path().join("out"), "out", MAX_INDEXED_FILES);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_display, "out/sub/artifact.txt");
    }

    #[test]
    fn write_atomic_existing_file_preserves_cached_index_while_create_invalidates() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("existing.txt"), b"v1").unwrap();

        let jail = make_jail(tmp.path(), MountMode::ReadWrite);
        let _ = jail.get_or_build_file_index("main").unwrap();
        assert!(jail.has_cached_file_index("main"));

        jail.write_atomic(Some("main"), "existing.txt", b"v2").unwrap();
        assert!(
            jail.has_cached_file_index("main"),
            "modifying an existing file must not wipe file_indexes"
        );

        jail.write_atomic(Some("main"), "brand_new.txt", b"new").unwrap();
        assert!(
            !jail.has_cached_file_index("main"),
            "creating a new file must invalidate file_indexes"
        );
    }
}
