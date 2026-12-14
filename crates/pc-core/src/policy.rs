use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::PcError;

/// Monotonic security profile controlling workspace and execution capabilities.
///
/// Ordering is strictly monotonic: `ReadOnly < Standard < Elevated`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SecurityProfile {
    /// Read-only inspection only; no file writes or command execution.
    #[default]
    #[serde(alias = "ReadOnly", alias = "readonly", alias = "ro")]
    ReadOnly = 0,
    /// Workspace writes and allowlisted non-destructive commands.
    #[serde(alias = "Standard", alias = "std")]
    Standard = 1,
    /// Full elevated workspace and execution capabilities.
    #[serde(alias = "Elevated", alias = "admin")]
    Elevated = 2,
}

impl SecurityProfile {
    /// Returns the snake_case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Standard => "standard",
            Self::Elevated => "elevated",
        }
    }

    /// Converts the profile to its integer discriminant for SQLite storage.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Reconstructs a profile from its integer discriminant.
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::Standard),
            2 => Some(Self::Elevated),
            _ => None,
        }
    }
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecurityProfile {
    type Err = PcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "ro" => Ok(Self::ReadOnly),
            "standard" | "std" => Ok(Self::Standard),
            "elevated" | "admin" => Ok(Self::Elevated),
            other => Err(PcError::InvalidInput(format!(
                "unknown security profile: {other}"
            ))),
        }
    }
}

/// Monotonic scope controlling Linux desktop / computer-use capabilities.
///
/// Ordering is strictly monotonic: `Disabled < Observe < Act`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ComputerScope {
    /// Desktop observation and interaction are completely disabled.
    #[default]
    #[serde(alias = "Disabled", alias = "off", alias = "none")]
    Disabled = 0,
    /// Read-only desktop observation (window listing, AT-SPI2 tree, OCR/screenshot).
    #[serde(alias = "Observe", alias = "read")]
    Observe = 1,
    /// Full desktop observation plus input injection (click, type, scroll, window management).
    #[serde(alias = "Act", alias = "write")]
    Act = 2,
}

impl ComputerScope {
    /// Returns the snake_case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Observe => "observe",
            Self::Act => "act",
        }
    }

    /// Converts the scope to its integer discriminant for SQLite storage.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    /// Reconstructs a scope from its integer discriminant.
    #[must_use]
    pub const fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Disabled),
            1 => Some(Self::Observe),
            2 => Some(Self::Act),
            _ => None,
        }
    }
}

impl fmt::Display for ComputerScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ComputerScope {
    type Err = PcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "observe" | "read" | "ro" => Ok(Self::Observe),
            "act" | "write" | "rw" => Ok(Self::Act),
            other => Err(PcError::InvalidInput(format!(
                "unknown computer scope: {other}"
            ))),
        }
    }
}

/// Access mode for a mounted workspace directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    /// Workspace files can only be read.
    #[default]
    #[serde(alias = "ReadOnly", alias = "readonly", alias = "ro")]
    ReadOnly,
    /// Workspace files can be read and modified (subject to effective `SecurityProfile`).
    #[serde(alias = "ReadWrite", alias = "readwrite", alias = "rw")]
    ReadWrite,
}

impl MountMode {
    /// Returns `true` if the mount permits writes.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns the snake_case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadWrite => "read_write",
        }
    }
}

impl fmt::Display for MountMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for a single jailed workspace root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMount {
    /// Short human-readable alias used in MCP tool calls (e.g., `"repo"`).
    pub alias: String,
    /// Absolute or resolvable host path to the workspace root directory.
    pub path: PathBuf,
    /// Whether the workspace is mounted read-only or read-write.
    #[serde(default)]
    pub mode: MountMode,
}

/// Zeroize-on-drop secret string wrapper whose `Debug`, `Display`, and `Serialize`
/// implementations always emit `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(pub String);

impl SecretString {
    /// Wraps a sensitive string in a zeroizing container.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly accesses the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the byte length of the underlying secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(raw))
    }
}

/// Verified caller identity attached to every authenticated MCP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    /// OAuth grant identifier (`oauth_grants.grant_id`).
    pub grant_id: String,
    /// Human-readable OAuth client name.
    pub client_name: String,
    /// Maximum security profile authorized for this grant.
    pub max_profile: SecurityProfile,
    /// Maximum computer-use scope authorized for this grant.
    pub computer_scope: ComputerScope,
    /// RFC 8707 resource URI bound to this token.
    pub resource: String,
    /// Whether the client is Gemini Web (triggers text block coalescing & structuredContent omission).
    pub is_gemini_web: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct SampleCfg {
        profile: SecurityProfile,
        computer_scope: ComputerScope,
        mode: MountMode,
    }

    #[test]
    fn deserializes_both_snake_case_and_pascal_case_enums() {
        let snake: SampleCfg = serde_json::from_str(
            r#"{"profile":"read_only","computer_scope":"disabled","mode":"read_write"}"#,
        )
        .expect("snake_case should deserialize");
        assert_eq!(snake.profile, SecurityProfile::ReadOnly);
        assert_eq!(snake.computer_scope, ComputerScope::Disabled);
        assert_eq!(snake.mode, MountMode::ReadWrite);

        let pascal: SampleCfg = serde_json::from_str(
            r#"{"profile":"ReadOnly","computer_scope":"Disabled","mode":"ReadWrite"}"#,
        )
        .expect("PascalCase aliases should deserialize");
        assert_eq!(pascal.profile, SecurityProfile::ReadOnly);
        assert_eq!(pascal.computer_scope, ComputerScope::Disabled);
        assert_eq!(pascal.mode, MountMode::ReadWrite);
    }
}
