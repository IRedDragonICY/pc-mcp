use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::PcError;
use crate::policy::{ComputerScope, SecurityProfile};

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Stored RFC 7591 dynamically registered OAuth client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub application_type: String,
    pub token_endpoint_auth_method: String,
    pub client_secret_hash: Option<String>,
    pub created_at: i64,
}

/// Stored single-use pairing code authorizing an OAuth consent flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCodeRecord {
    pub code_hash: String,
    pub max_profile: SecurityProfile,
    pub computer_scope: ComputerScope,
    pub created_at: i64,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
}

/// Stored single-use PKCE S256 OAuth authorization code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCodeRecord {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub resource: String,
    pub scope: String,
    pub max_profile: SecurityProfile,
    pub computer_scope: ComputerScope,
    pub created_at: i64,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
}

/// Stored OAuth grant binding a client to a resource and capability ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthGrantRecord {
    pub grant_id: String,
    pub client_id: String,
    pub client_name: String,
    pub resource: String,
    pub scope: String,
    pub max_profile: SecurityProfile,
    pub computer_scope: ComputerScope,
    pub is_gemini_web: bool,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

/// Stored access or refresh token record (hashed at rest) with family rotation tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenRecord {
    pub token_hash: String,
    pub grant_id: String,
    pub token_type: String,
    pub family_id: String,
    pub parent_token_hash: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// Stored workspace checkpoint metadata for atomic rollback and diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub checkpoint_id: String,
    pub workspace_alias: String,
    pub description: String,
    pub created_at: i64,
    pub files_json: String,
}

/// Complete serializable snapshot of all persisted PC state.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreData {
    pub oauth_clients: Vec<OAuthClientRecord>,
    pub pairing_codes: Vec<PairingCodeRecord>,
    pub oauth_codes: Vec<OAuthCodeRecord>,
    pub oauth_grants: Vec<OAuthGrantRecord>,
    pub oauth_tokens: Vec<OAuthTokenRecord>,
    pub checkpoints: Vec<CheckpointRecord>,
}

/// In-memory `std::sync::RwLock<StoreData>` state store with optional atomic JSON persistence.
pub struct StateStore {
    data: Arc<RwLock<StoreData>>,
    path: Option<PathBuf>,
}

impl fmt::Debug for StateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl StateStore {
    /// Opens or creates a file-backed atomic JSON state store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PcError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let data = if path_buf.exists() {
            let contents = std::fs::read_to_string(&path_buf)?;
            if contents.trim().is_empty() {
                StoreData::default()
            } else {
                serde_json::from_str::<StoreData>(&contents).map_err(|err| {
                    PcError::Internal(format!(
                        "failed to parse state store JSON at {}: {err}",
                        path_buf.display()
                    ))
                })?
            }
        } else {
            let empty = StoreData::default();
            Self::persist_atomic(&path_buf, &empty)?;
            empty
        };

        Ok(Self {
            data: Arc::new(RwLock::new(data)),
            path: Some(path_buf),
        })
    }

    /// Opens an ephemeral in-memory state store without disk persistence.
    pub fn open_in_memory() -> Result<Self, PcError> {
        Ok(Self {
            data: Arc::new(RwLock::new(StoreData::default())),
            path: None,
        })
    }

    fn persist_atomic(path: &Path, data: &StoreData) -> Result<(), PcError> {
        let serialized = serde_json::to_vec_pretty(data).map_err(|err| {
            PcError::Internal(format!("failed to serialize state store JSON: {err}"))
        })?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json");
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result: Result<(), std::io::Error> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&serialized)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PcError::from(err));
        }

        Ok(())
    }

    /// Returns the filesystem path of the JSON state file, if file-backed.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Executes a synchronous read-only closure against the in-memory `StoreData`.
    pub fn read_sync<F, T>(&self, f: F) -> Result<T, PcError>
    where
        F: FnOnce(&StoreData) -> Result<T, PcError>,
    {
        let guard = self.data.read().unwrap_or_else(|e| e.into_inner());
        f(&guard)
    }

    /// Executes a synchronous mutating closure against `StoreData` and atomically persists
    /// the updated snapshot to disk when `f` returns `Ok`.
    pub fn write_sync<F, T>(&self, f: F) -> Result<T, PcError>
    where
        F: FnOnce(&mut StoreData) -> Result<T, PcError>,
    {
        let mut guard = self.data.write().unwrap_or_else(|e| e.into_inner());
        let result = f(&mut guard)?;
        if let Some(path) = &self.path {
            Self::persist_atomic(path, &guard)?;
        }
        Ok(result)
    }

    /// Executes a read-only closure against the in-memory `StoreData`.
    pub fn read<F, T>(&self, f: F) -> Result<T, PcError>
    where
        F: FnOnce(&StoreData) -> Result<T, PcError>,
    {
        self.read_sync(f)
    }

    /// Executes a mutating closure against `StoreData` and atomically persists
    /// the updated snapshot to disk when `f` returns `Ok`.
    pub fn write<F, T>(&self, f: F) -> Result<T, PcError>
    where
        F: FnOnce(&mut StoreData) -> Result<T, PcError>,
    {
        self.write_sync(f)
    }

    // -------------------------------------------------------------------------
    // OAuth Clients (RFC 7591)
    // -------------------------------------------------------------------------

    /// Inserts a newly registered OAuth client.
    pub fn insert_oauth_client(&self, client: OAuthClientRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .oauth_clients
                .iter()
                .any(|c| c.client_id == client.client_id)
            {
                return Err(PcError::Conflict(format!(
                    "oauth client already exists: {}",
                    client.client_id
                )));
            }
            data.oauth_clients.push(client);
            Ok(())
        })
    }

    /// Fetches an OAuth client by `client_id`.
    pub fn get_oauth_client(
        &self,
        client_id: String,
    ) -> Result<Option<OAuthClientRecord>, PcError> {
        self.read(move |data| {
            Ok(data
                .oauth_clients
                .iter()
                .find(|c| c.client_id == client_id)
                .cloned())
        })
    }

    /// Lists all registered OAuth clients ordered by creation time descending.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientRecord>, PcError> {
        self.read(|data| {
            let mut clients = data.oauth_clients.clone();
            clients.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            Ok(clients)
        })
    }

    // -------------------------------------------------------------------------
    // Pairing Codes
    // -------------------------------------------------------------------------

    /// Inserts a newly generated single-use pairing code.
    pub fn insert_pairing_code(&self, record: PairingCodeRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .pairing_codes
                .iter()
                .any(|p| p.code_hash == record.code_hash)
            {
                return Err(PcError::Conflict("pairing code already exists".to_owned()));
            }
            data.pairing_codes.push(record);
            Ok(())
        })
    }

    /// Atomically consumes a pairing code if it exists, is unconsumed, and has not expired.
    pub fn consume_pairing_code(
        &self,
        code_hash: String,
        now: i64,
    ) -> Result<Option<PairingCodeRecord>, PcError> {
        self.write(move |data| {
            let Some(record) = data.pairing_codes.iter_mut().find(|p| {
                p.code_hash == code_hash && p.consumed_at.is_none() && p.expires_at >= now
            }) else {
                return Ok(None);
            };
            record.consumed_at = Some(now);
            Ok(Some(record.clone()))
        })
    }

    // -------------------------------------------------------------------------
    // OAuth Authorization Codes
    // -------------------------------------------------------------------------

    /// Inserts a newly issued single-use PKCE authorization code.
    pub fn insert_oauth_code(&self, record: OAuthCodeRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .oauth_codes
                .iter()
                .any(|c| c.code_hash == record.code_hash)
            {
                return Err(PcError::Conflict(
                    "oauth authorization code already exists".to_owned(),
                ));
            }
            data.oauth_codes.push(record);
            Ok(())
        })
    }

    /// Atomically consumes an OAuth authorization code if valid, unconsumed, and unexpired.
    pub fn consume_oauth_code(
        &self,
        code_hash: String,
        now: i64,
    ) -> Result<Option<OAuthCodeRecord>, PcError> {
        self.write(move |data| {
            let Some(record) = data.oauth_codes.iter_mut().find(|c| {
                c.code_hash == code_hash && c.consumed_at.is_none() && c.expires_at >= now
            }) else {
                return Ok(None);
            };
            record.consumed_at = Some(now);
            Ok(Some(record.clone()))
        })
    }

    // -------------------------------------------------------------------------
    // OAuth Grants
    // -------------------------------------------------------------------------

    /// Inserts a newly authorized OAuth grant.
    pub fn insert_oauth_grant(&self, grant: OAuthGrantRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .oauth_grants
                .iter()
                .any(|g| g.grant_id == grant.grant_id)
            {
                return Err(PcError::Conflict(format!(
                    "oauth grant already exists: {}",
                    grant.grant_id
                )));
            }
            data.oauth_grants.push(grant);
            Ok(())
        })
    }

    /// Retrieves an OAuth grant by `grant_id`.
    pub fn get_oauth_grant(
        &self,
        grant_id: String,
    ) -> Result<Option<OAuthGrantRecord>, PcError> {
        self.read(move |data| {
            Ok(data
                .oauth_grants
                .iter()
                .find(|g| g.grant_id == grant_id)
                .cloned())
        })
    }

    /// Lists all active (non-revoked) OAuth grants ordered by creation time descending.
    pub fn list_active_grants(&self) -> Result<Vec<OAuthGrantRecord>, PcError> {
        self.read(|data| {
            let mut grants: Vec<OAuthGrantRecord> = data
                .oauth_grants
                .iter()
                .filter(|g| g.revoked_at.is_none())
                .cloned()
                .collect();
            grants.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            Ok(grants)
        })
    }

    /// Revokes a single grant and all tokens belonging to it.
    pub fn revoke_grant(&self, grant_id: String, now: i64) -> Result<bool, PcError> {
        self.write(move |data| {
            let mut revoked = false;
            for grant in &mut data.oauth_grants {
                if grant.grant_id == grant_id && grant.revoked_at.is_none() {
                    grant.revoked_at = Some(now);
                    revoked = true;
                }
            }
            for token in &mut data.oauth_tokens {
                if token.grant_id == grant_id && token.revoked_at.is_none() {
                    token.revoked_at = Some(now);
                }
            }
            Ok(revoked)
        })
    }

    /// Revokes all active grants and all active tokens; returns the count of revoked grants.
    pub fn revoke_all_grants(&self, now: i64) -> Result<usize, PcError> {
        self.write(move |data| {
            let mut revoked_grants = 0usize;
            for grant in &mut data.oauth_grants {
                if grant.revoked_at.is_none() {
                    grant.revoked_at = Some(now);
                    revoked_grants += 1;
                }
            }
            for token in &mut data.oauth_tokens {
                if token.revoked_at.is_none() {
                    token.revoked_at = Some(now);
                }
            }
            Ok(revoked_grants)
        })
    }

    // -------------------------------------------------------------------------
    // OAuth Tokens
    // -------------------------------------------------------------------------

    /// Inserts a newly issued access or refresh token record.
    pub fn insert_oauth_token(&self, token: OAuthTokenRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .oauth_tokens
                .iter()
                .any(|t| t.token_hash == token.token_hash)
            {
                return Err(PcError::Conflict("oauth token already exists".to_owned()));
            }
            data.oauth_tokens.push(token);
            Ok(())
        })
    }

    /// Looks up a token record by its SHA-256 hex `token_hash`.
    pub fn get_oauth_token(
        &self,
        token_hash: String,
    ) -> Result<Option<OAuthTokenRecord>, PcError> {
        self.read(move |data| {
            Ok(data
                .oauth_tokens
                .iter()
                .find(|t| t.token_hash == token_hash)
                .cloned())
        })
    }

    /// Marks a refresh token as consumed during rotation; returns `true` if it was previously unconsumed.
    pub fn mark_token_consumed(
        &self,
        token_hash: String,
        now: i64,
    ) -> Result<bool, PcError> {
        self.write(move |data| {
            if let Some(token) = data.oauth_tokens.iter_mut().find(|t| {
                t.token_hash == token_hash && t.consumed_at.is_none() && t.revoked_at.is_none()
            }) {
                token.consumed_at = Some(now);
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    /// Revokes every token in a refresh-token rotation family (triggered on replay detection).
    pub fn revoke_token_family(
        &self,
        family_id: String,
        now: i64,
    ) -> Result<usize, PcError> {
        self.write(move |data| {
            let mut updated = 0usize;
            for token in &mut data.oauth_tokens {
                if token.family_id == family_id && token.revoked_at.is_none() {
                    token.revoked_at = Some(now);
                    updated += 1;
                }
            }
            Ok(updated)
        })
    }

    /// Deletes expired pairing codes, authorization codes, and tokens older than `now`.
    pub fn prune_expired(&self, now: i64) -> Result<usize, PcError> {
        self.write(move |data| {
            let before_pairing = data.pairing_codes.len();
            data.pairing_codes.retain(|p| p.expires_at >= now);
            let before_codes = data.oauth_codes.len();
            data.oauth_codes.retain(|c| c.expires_at >= now);
            let before_tokens = data.oauth_tokens.len();
            data.oauth_tokens.retain(|t| t.expires_at >= now);

            Ok((before_pairing - data.pairing_codes.len())
                + (before_codes - data.oauth_codes.len())
                + (before_tokens - data.oauth_tokens.len()))
        })
    }

    // -------------------------------------------------------------------------
    // Workspace Checkpoints
    // -------------------------------------------------------------------------

    /// Inserts a workspace checkpoint metadata record.
    pub fn insert_checkpoint(&self, checkpoint: CheckpointRecord) -> Result<(), PcError> {
        self.write(move |data| {
            if data
                .checkpoints
                .iter()
                .any(|c| c.checkpoint_id == checkpoint.checkpoint_id)
            {
                return Err(PcError::Conflict(format!(
                    "checkpoint already exists: {}",
                    checkpoint.checkpoint_id
                )));
            }
            data.checkpoints.push(checkpoint);
            Ok(())
        })
    }

    /// Retrieves a checkpoint by `checkpoint_id`.
    pub fn get_checkpoint(
        &self,
        checkpoint_id: String,
    ) -> Result<Option<CheckpointRecord>, PcError> {
        self.read(move |data| {
            Ok(data
                .checkpoints
                .iter()
                .find(|c| c.checkpoint_id == checkpoint_id)
                .cloned())
        })
    }

    /// Lists checkpoints, optionally filtered by `workspace_alias`, newest first.
    pub fn list_checkpoints(
        &self,
        workspace_alias: Option<String>,
        limit: usize,
    ) -> Result<Vec<CheckpointRecord>, PcError> {
        self.read(move |data| {
            let mut results: Vec<CheckpointRecord> = match &workspace_alias {
                Some(alias) => data
                    .checkpoints
                    .iter()
                    .filter(|c| c.workspace_alias == *alias)
                    .cloned()
                    .collect(),
                None => data.checkpoints.clone(),
            };
            results.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            results.truncate(limit);
            Ok(results)
        })
    }

    /// Deletes a checkpoint record by `checkpoint_id`.
    pub fn delete_checkpoint(&self, checkpoint_id: String) -> Result<bool, PcError> {
        self.write(move |data| {
            let before = data.checkpoints.len();
            data.checkpoints.retain(|c| c.checkpoint_id != checkpoint_id);
            Ok(data.checkpoints.len() < before)
        })
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn atomic_json_persistence_and_reload() {
        let dir = crate::util::TempDir::new().expect("temp dir");
        let state_path = dir.path().join("state.json");

        {
            let store = StateStore::open(&state_path).expect("open json state store");
            assert_eq!(store.path(), Some(state_path.as_path()));

            store
                .insert_oauth_client(OAuthClientRecord {
                    client_id: "client-1".to_owned(),
                    client_name: "Gemini Web".to_owned(),
                    redirect_uris: vec!["https://gemini.google.com/cb".to_owned()],
                    application_type: "web".to_owned(),
                    token_endpoint_auth_method: "none".to_owned(),
                    client_secret_hash: None,
                    created_at: 1_000,
                })
                .expect("insert client");

            store
                .insert_pairing_code(PairingCodeRecord {
                    code_hash: "pair-hash-1".to_owned(),
                    max_profile: SecurityProfile::Standard,
                    computer_scope: ComputerScope::Observe,
                    created_at: 1_000,
                    expires_at: 1_200,
                    consumed_at: None,
                })
                .expect("insert pairing code");

            store
                .insert_oauth_grant(OAuthGrantRecord {
                    grant_id: "grant-1".to_owned(),
                    client_id: "client-1".to_owned(),
                    client_name: "Gemini Web".to_owned(),
                    resource: "https://pc.example.com/mcp".to_owned(),
                    scope: "mcp".to_owned(),
                    max_profile: SecurityProfile::Standard,
                    computer_scope: ComputerScope::Disabled,
                    is_gemini_web: true,
                    created_at: 1_010,
                    revoked_at: None,
                })
                .expect("insert grant");

            store
                .insert_checkpoint(CheckpointRecord {
                    checkpoint_id: "chk-1".to_owned(),
                    workspace_alias: "repo".to_owned(),
                    description: "before refactor".to_owned(),
                    created_at: 1_020,
                    files_json: "[]".to_owned(),
                })
                .expect("insert checkpoint");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&state_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reopen from disk and verify all persisted records survived cleanly.
        let reopened = StateStore::open(&state_path).expect("reopen json state store");
        let client = reopened
            .get_oauth_client("client-1".to_owned())
            .expect("get client")
            .expect("client must exist");
        assert_eq!(client.client_name, "Gemini Web");

        let consumed = reopened
            .consume_pairing_code("pair-hash-1".to_owned(), 1_050)
            .expect("consume pairing code");
        assert!(consumed.is_some());
        let replay = reopened
            .consume_pairing_code("pair-hash-1".to_owned(), 1_051)
            .expect("replay consume");
        assert!(replay.is_none());

        let grants = reopened.list_active_grants().expect("list active grants");
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].grant_id, "grant-1");

        let checkpoints = reopened
            .list_checkpoints(Some("repo".to_owned()), 10)
            .expect("list checkpoints");
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].checkpoint_id, "chk-1");

        // Verify persisted consumption survives a second reopen.
        let reopened_again = StateStore::open(&state_path).expect("reopen second time");
        let replay_after_reopen = reopened_again
            .consume_pairing_code("pair-hash-1".to_owned(), 1_060)
            .expect("replay after reopen");
        assert!(replay_after_reopen.is_none());
    }
}
