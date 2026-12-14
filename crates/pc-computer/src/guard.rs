use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pc_core::{PcError, PcState, CallerIdentity, ComputerScope};
use std::sync::Mutex;
use serde::{Deserialize, Serialize};

use crate::detect::PhysicalRect;

/// Maximum desktop actions allowed per rolling 1-second window.
pub const MAX_ACTIONS_PER_SEC: usize = 2;

/// Replacement title used when blanking sensitive windows.
pub const REDACTED_WINDOW_TITLE: &str = "[REDACTED SENSITIVE WINDOW]";

/// Hard-blocked sensitive window identifiers (case-insensitive substring matches).
/// These windows are ALWAYS blocked from observation and actuation regardless of allowlist.
pub const SENSITIVE_WINDOW_PATTERNS: &[&str] = &[
    "keepassxc",
    "bitwarden",
    "1password",
    "kwallet",
    "polkit",
    "pinentry",
    "ssh-askpass",
    "127.0.0.1:43872",
    "localhost:43872",
    "127.0.0.1:8788",
    "localhost:8788",
];

/// Metadata describing an open desktop window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMeta {
    pub window_id: String,
    pub app_id: String,
    pub title: String,
    pub focused: bool,
    pub geometry: Option<PhysicalRect>,
    /// True if this window matched the sensitive-window hard-block list.
    pub is_sensitive: bool,
}

/// Sliding-window rate limiter enforcing at most `max_per_sec` actions per second.
#[derive(Debug)]
pub struct ActionRateLimiter {
    max_per_sec: usize,
    window: Duration,
    timestamps: Mutex<VecDeque<Instant>>,
}

impl ActionRateLimiter {
    /// Creates a new rate limiter with the specified per-second cap.
    #[must_use]
    pub fn new(max_per_sec: usize) -> Self {
        Self {
            max_per_sec: max_per_sec.max(1),
            window: Duration::from_secs(1),
            timestamps: Mutex::new(VecDeque::with_capacity(max_per_sec.max(1) + 1)),
        }
    }

    /// Checks and records an action at `Instant::now()`.
    pub fn check_and_record(&self) -> Result<(), PcError> {
        self.check_and_record_at(Instant::now())
    }

    /// Checks and records an action at an explicit timestamp (for deterministic tests).
    pub fn check_and_record_at(&self, now: Instant) -> Result<(), PcError> {
        let mut guard = self.timestamps.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&oldest) = guard.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                guard.pop_front();
            } else {
                break;
            }
        }

        if guard.len() >= self.max_per_sec {
            return Err(PcError::RateLimited(format!(
                "computer action rate limit exceeded (max {} actions/sec)",
                self.max_per_sec
            )));
        }

        guard.push_back(now);
        Ok(())
    }
}

impl Default for ActionRateLimiter {
    fn default() -> Self {
        Self::new(MAX_ACTIONS_PER_SEC)
    }
}

/// Zero-trust policy guard for Linux Computer Use.
///
/// Enforces:
/// - `ComputerScope::Observe` vs `ComputerScope::Act`
/// - `state.computer_paused` panic kill-switch (and `writes_paused` for `Act`)
/// - `computer_app_allowlist`
/// - Hard-block on sensitive windows (password managers, polkit, pinentry, ssh-askpass, admin console)
/// - 2 actions/sec sliding-window rate limiter
#[derive(Debug)]
pub struct ComputerGuard {
    state: Arc<PcState>,
    rate_limiter: ActionRateLimiter,
}

impl ComputerGuard {
    /// Creates a new guard backed by the shared [`PcState`].
    #[must_use]
    pub fn new(state: Arc<PcState>) -> Self {
        Self {
            state,
            rate_limiter: ActionRateLimiter::default(),
        }
    }

    /// Verifies that the caller is authorized to observe the desktop and the panic kill-switch is off.
    pub fn check_observe(&self, caller: &CallerIdentity) -> Result<(), PcError> {
        if self.state.computer_paused.load(Ordering::Acquire) {
            return Err(PcError::Locked(
                "computer use is paused via panic kill-switch".to_string(),
            ));
        }

        let effective = self.state.effective_computer_scope(caller);
        if effective < ComputerScope::Observe {
            return Err(PcError::Forbidden(
                "computer observe scope is disabled for this caller or gateway".to_string(),
            ));
        }

        Ok(())
    }

    /// Verifies that the caller is authorized to perform desktop input actions.
    pub fn check_act(&self, caller: &CallerIdentity) -> Result<(), PcError> {
        if self.state.computer_paused.load(Ordering::Acquire) {
            return Err(PcError::Locked(
                "computer use is paused via panic kill-switch".to_string(),
            ));
        }

        if self.state.writes_paused.load(Ordering::Acquire) {
            return Err(PcError::Locked(
                "writes are paused; computer actuation is locked".to_string(),
            ));
        }

        let effective = self.state.effective_computer_scope(caller);
        if effective < ComputerScope::Act {
            return Err(PcError::Forbidden(
                "computer act scope is required for desktop input actions".to_string(),
            ));
        }

        Ok(())
    }

    /// Enforces the 2 actions/sec rate limiter for mutating desktop actions.
    pub fn check_rate_limit(&self) -> Result<(), PcError> {
        self.rate_limiter.check_and_record()
    }

    /// Enforces the rate limiter at a specific timestamp (for deterministic tests).
    pub fn check_rate_limit_at(&self, now: Instant) -> Result<(), PcError> {
        self.rate_limiter.check_and_record_at(now)
    }

    /// Returns true if the window matches any hard-blocked sensitive application or admin console.
    #[must_use]
    pub fn is_sensitive_window(&self, app_id: &str, title: &str) -> bool {
        let app_lower = app_id.to_ascii_lowercase();
        let title_lower = title.to_ascii_lowercase();

        for pattern in SENSITIVE_WINDOW_PATTERNS {
            if app_lower.contains(pattern) || title_lower.contains(pattern) {
                return true;
            }
        }

        // Dynamically block the configured admin console address as well.
        let cfg = self.state.config.load();
        let admin_addr = cfg.listen_admin.to_string().to_ascii_lowercase();
        let admin_localhost = format!("localhost:{}", cfg.listen_admin.port());
        if app_lower.contains(&admin_addr)
            || title_lower.contains(&admin_addr)
            || app_lower.contains(&admin_localhost)
            || title_lower.contains(&admin_localhost)
        {
            return true;
        }

        false
    }

    /// Redacts title and marks `is_sensitive = true` if the window is hard-blocked.
    #[must_use]
    pub fn sanitize_window_meta(&self, mut window: WindowMeta) -> WindowMeta {
        if self.is_sensitive_window(&window.app_id, &window.title) {
            window.is_sensitive = true;
            window.title = REDACTED_WINDOW_TITLE.to_string();
        }
        window
    }

    /// Validates that a target window is neither hard-blocked nor excluded by `computer_app_allowlist`.
    pub fn check_window_allowed(&self, app_id: &str, title: &str) -> Result<(), PcError> {
        if self.is_sensitive_window(app_id, title) {
            return Err(PcError::Forbidden(
                "target window is a hard-blocked sensitive window".to_string(),
            ));
        }

        let cfg = self.state.config.load();
        check_allowlist(&cfg.computer_app_allowlist, app_id, title)
    }

    /// Returns true if any window in the provided list is focused and sensitive.
    #[must_use]
    pub fn focused_sensitive_window<'a>(&self, windows: &'a [WindowMeta]) -> Option<&'a WindowMeta> {
        windows
            .iter()
            .find(|w| w.focused && self.is_sensitive_window(&w.app_id, &w.title))
    }
}

/// Checks `app_id` / `title` against `computer_app_allowlist`.
///
/// - When `allowlist` is empty, non-sensitive applications are permitted.
/// - When `allowlist` is non-empty, `app_id` or `title` must match at least one allowlist entry
///   (case-insensitive exact match or substring/desktop-id match).
pub fn check_allowlist(allowlist: &[String], app_id: &str, title: &str) -> Result<(), PcError> {
    if allowlist.is_empty() {
        return Ok(());
    }

    let app_lower = app_id.trim().to_ascii_lowercase();
    let title_lower = title.trim().to_ascii_lowercase();

    for allowed in allowlist {
        let pattern = allowed.trim().to_ascii_lowercase();
        if pattern.is_empty() {
            continue;
        }
        if app_lower == pattern
            || app_lower.contains(&pattern)
            || (!title_lower.is_empty() && title_lower.contains(&pattern))
        {
            return Ok(());
        }
    }

    Err(PcError::Forbidden(format!(
        "application '{app_id}' is not in computer_app_allowlist"
    )))
}
