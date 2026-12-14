use std::fmt;

/// Convenience result alias for PC operations.
pub type PcResult<T> = Result<T, PcError>;

/// Unified error type shared across all PC crates.
#[derive(Debug)]
pub enum PcError {
    /// Missing, invalid, expired, or revoked credentials (HTTP 401).
    Unauthorized(String),

    /// Authenticated caller lacks required profile, scope, or allowlist permission (HTTP 403).
    Forbidden(String),

    /// Operation is currently paused or locked by a kill-switch (HTTP 423).
    Locked(String),

    /// Caller or peer IP exceeded rate limits or triggered Fail2Ban (HTTP 429).
    RateLimited(String),

    /// Requested resource, file, grant, or checkpoint was not found (HTTP 404).
    NotFound(String),

    /// Resource state conflict, duplicate identifier, or replay detection (HTTP 409).
    Conflict(String),

    /// Malformed parameters, invalid path, or schema violation (HTTP 400).
    InvalidInput(String),

    /// Unexpected internal, storage, or I/O failure (HTTP 500).
    Internal(String),
}

impl fmt::Display for PcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::Forbidden(msg) => write!(f, "forbidden: {msg}"),
            Self::Locked(msg) => write!(f, "locked: {msg}"),
            Self::RateLimited(msg) => write!(f, "rate limited: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for PcError {}

impl PcError {
    /// Returns the canonical HTTP status code for this error variant.
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::Locked(_) => 423,
            Self::RateLimited(_) => 429,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::InvalidInput(_) => 400,
            Self::Internal(_) => 500,
        }
    }

    /// Returns a stable machine-readable error code string.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::Locked(_) => "locked",
            Self::RateLimited(_) => "rate_limited",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::InvalidInput(_) => "invalid_input",
            Self::Internal(_) => "internal",
        }
    }
}

impl From<std::io::Error> for PcError {
    fn from(err: std::io::Error) -> Self {
        Self::Internal(format!("I/O error: {err}"))
    }
}

impl From<serde_json::Error> for PcError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(format!("JSON error: {err}"))
    }
}
