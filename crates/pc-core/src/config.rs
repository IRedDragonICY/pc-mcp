use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::PcError;
use crate::policy::{ComputerScope, SecurityProfile, WorkspaceMount};

/// Default allowlisted executables for `pc-exec`.
pub const DEFAULT_EXEC_ALLOWLIST: &[&str] = &[
    "git", "cargo", "rustc", "pytest", "python3", "npm", "pnpm", "bun", "go", "make",
];

fn default_listen_mcp() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 43871))
}

fn default_listen_admin() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 43872))
}

fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("pc");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local").join("share").join("pc");
        }
    }
    PathBuf::from("./pc-data")
}

fn default_exec_allowlist() -> Vec<String> {
    DEFAULT_EXEC_ALLOWLIST
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

const fn default_true() -> bool {
    true
}

/// TOML-serializable runtime configuration for PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PcConfig {
    /// Local bind address for the MCP + OAuth HTTP server (default `127.0.0.1:43871`).
    #[serde(default = "default_listen_mcp")]
    pub listen_mcp: SocketAddr,

    /// Local bind address for the admin control plane (default `127.0.0.1:43872`).
    #[serde(default = "default_listen_admin")]
    pub listen_admin: SocketAddr,

    /// Optional public HTTPS origin exposed via tunnel/reverse proxy (e.g. `https://pc.example.com`).
    pub public_origin: Option<String>,

    /// Global security profile ceiling (default `ReadOnly`).
    pub profile: SecurityProfile,

    /// Global computer-use scope ceiling (default `Disabled`).
    pub computer_scope: ComputerScope,

    /// Allowlisted desktop application identifiers for computer-use actions.
    pub computer_app_allowlist: Vec<String>,

    /// Jailed workspace mounts accessible to MCP tools.
    pub workspaces: Vec<WorkspaceMount>,

    /// Persistent data directory holding JSON state store, audit logs, and checkpoints.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,

    /// Allowlisted command binaries permitted in `pc-exec`.
    #[serde(default = "default_exec_allowlist")]
    pub exec_allowlist: Vec<String>,

    /// Coalesce multiple text content blocks into one for Gemini Web compatibility (default `true`).
    #[serde(default = "default_true")]
    pub coalesce_text_blocks: bool,

    /// Omit `structuredContent` field for Gemini Web clients (default `true`).
    #[serde(default = "default_true")]
    pub omit_structured_content_for_web: bool,

    /// Optional idle shutdown timeout in seconds (`0` disables idle shutdown).
    pub idle_timeout_secs: u64,

    /// Enable Linux desktop / computer-use tools (default `false`).
    #[serde(default)]
    pub enable_desktop: bool,

    /// Expose all tools regardless of slim/curated defaults (default `false`).
    #[serde(default)]
    pub enable_all_tools: bool,
}

impl Default for PcConfig {
    fn default() -> Self {
        Self {
            listen_mcp: default_listen_mcp(),
            listen_admin: default_listen_admin(),
            public_origin: None,
            profile: SecurityProfile::ReadOnly,
            computer_scope: ComputerScope::Disabled,
            computer_app_allowlist: Vec::new(),
            workspaces: Vec::new(),
            data_dir: default_data_dir(),
            exec_allowlist: default_exec_allowlist(),
            coalesce_text_blocks: true,
            omit_structured_content_for_web: true,
            idle_timeout_secs: 0,
            enable_desktop: false,
            enable_all_tools: false,
        }
    }
}

impl PcConfig {
    /// Parses a `PcConfig` from a TOML string and validates it.
    pub fn from_toml_str(input: &str) -> Result<Self, PcError> {
        let value = crate::mini_toml::parse_to_value(input)?;
        let cfg: Self = serde_json::from_value(value)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes this configuration to a pretty-printed TOML string.
    pub fn to_toml_string(&self) -> Result<String, PcError> {
        let value = serde_json::to_value(self)?;
        crate::mini_toml::to_toml_string(&value)
    }

    /// Loads and validates a `PcConfig` from a TOML file on disk.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, PcError> {
        let content = std::fs::read_to_string(path.as_ref())?;
        Self::from_toml_str(&content)
    }

    /// Writes this configuration as TOML to disk, creating parent directories if needed.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), PcError> {
        self.validate()?;
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let serialized = self.to_toml_string()?;
        std::fs::write(path_ref, serialized)?;
        Ok(())
    }

    /// Validates configuration invariants (unique workspace aliases, valid origin scheme, etc.).
    pub fn validate(&self) -> Result<(), PcError> {
        let mut seen_aliases = HashSet::with_capacity(self.workspaces.len());
        for mount in &self.workspaces {
            let alias = mount.alias.trim();
            if alias.is_empty() {
                return Err(PcError::InvalidInput(
                    "workspace mount alias must not be empty".to_owned(),
                ));
            }
            if alias.contains('/') || alias.contains('\\') || alias.contains("..") {
                return Err(PcError::InvalidInput(format!(
                    "workspace mount alias contains forbidden path characters: {alias}"
                )));
            }
            if !seen_aliases.insert(alias.to_owned()) {
                return Err(PcError::Conflict(format!(
                    "duplicate workspace mount alias: {alias}"
                )));
            }
            if mount.path.as_os_str().is_empty() {
                return Err(PcError::InvalidInput(format!(
                    "workspace mount path for '{alias}' must not be empty"
                )));
            }
        }

        if let Some(origin) = &self.public_origin {
            let trimmed = origin.trim();
            if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                return Err(PcError::InvalidInput(
                    "public_origin must start with http:// or https://".to_owned(),
                ));
            }
        }

        if self.data_dir.as_os_str().is_empty() {
            return Err(PcError::InvalidInput(
                "data_dir must not be empty".to_owned(),
            ));
        }

        Ok(())
    }

    /// Returns the path to the atomic JSON state store file inside `data_dir`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    /// Returns the path to the JSONL audit log inside `data_dir`.
    #[must_use]
    pub fn audit_log_path(&self) -> PathBuf {
        self.data_dir.join("audit.jsonl")
    }

    /// Returns the directory used for workspace checkpoints inside `data_dir`.
    #[must_use]
    pub fn checkpoints_dir(&self) -> PathBuf {
        self.data_dir.join("checkpoints")
    }
}
