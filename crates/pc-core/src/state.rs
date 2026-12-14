use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::audit::{AuditLogger, ToolCallLog};
use crate::config::PcConfig;
use crate::error::PcError;
use crate::policy::{CallerIdentity, ComputerScope, SecurityProfile};
use crate::store::StateStore;

/// Thread-safe swappable configuration cell replacing `arc_swap::ArcSwap<PcConfig>`.
#[derive(Debug)]
pub struct ConfigCell(RwLock<Arc<PcConfig>>);

impl ConfigCell {
    /// Wraps an initial `PcConfig` inside a `ConfigCell`.
    #[must_use]
    pub fn new(config: PcConfig) -> Self {
        Self(RwLock::new(Arc::new(config)))
    }

    /// Returns a cloned `Arc<PcConfig>` snapshot of the active configuration.
    #[must_use]
    pub fn load(&self) -> Arc<PcConfig> {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replaces the active configuration with `cfg`.
    pub fn store(&self, cfg: Arc<PcConfig>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    }
}

/// Shared runtime state passed across all PC subsystems.
pub struct PcState {
    /// Hot-reloadable runtime configuration (`ConfigCell`).
    pub config: ConfigCell,
    /// Global kill-switch pausing all write operations and `ComputerScope::Act`.
    pub writes_paused: AtomicBool,
    /// Global kill-switch disabling all computer-use operations (`Observe` and `Act`).
    pub computer_paused: AtomicBool,
    /// In-memory + atomic JSON state store for OAuth credentials, grants, tokens, and checkpoints.
    pub store: Arc<StateStore>,
    /// Bounded non-blocking JSONL audit logger.
    pub audit: Arc<AuditLogger>,
    /// In-memory ring buffer of recent redacted MCP tool calls for the live TUI inspector.
    pub tool_logs: Arc<ToolCallLog>,
}

impl fmt::Debug for PcState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcState")
            .field("config", &self.config.load())
            .field("writes_paused", &self.writes_paused.load(Ordering::Acquire))
            .field(
                "computer_paused",
                &self.computer_paused.load(Ordering::Acquire),
            )
            .field("store", &self.store)
            .field("audit", &self.audit)
            .field("tool_logs", &self.tool_logs)
            .finish()
    }
}

impl PcState {
    /// Constructs a new `PcState` with both kill-switches initially disengaged (`false`).
    #[must_use]
    pub fn new(config: PcConfig, store: Arc<StateStore>, audit: Arc<AuditLogger>) -> Self {
        Self {
            config: ConfigCell::new(config),
            writes_paused: AtomicBool::new(false),
            computer_paused: AtomicBool::new(false),
            store,
            audit,
            tool_logs: Arc::new(ToolCallLog::default()),
        }
    }

    /// Opens `state.json` inside `config.data_dir` and constructs a new `PcState`.
    pub fn open(config: PcConfig, audit: Arc<AuditLogger>) -> Result<Self, PcError> {
        let store_path = config.data_dir.join("state.json");
        let store = Arc::new(StateStore::open(store_path)?);
        Ok(Self::new(config, store, audit))
    }

    /// Returns a snapshot of the currently active `PcConfig`.
    #[must_use]
    pub fn current_config(&self) -> Arc<PcConfig> {
        self.config.load()
    }

    /// Atomically replaces the active runtime configuration.
    pub fn reload_config(&self, new_config: PcConfig) {
        self.config.store(Arc::new(new_config));
    }

    /// Returns `true` if the global writes kill-switch is active.
    #[must_use]
    pub fn is_writes_paused(&self) -> bool {
        self.writes_paused.load(Ordering::Acquire)
    }

    /// Sets the global writes kill-switch state.
    pub fn set_writes_paused(&self, paused: bool) {
        self.writes_paused.store(paused, Ordering::Release);
    }

    /// Returns `true` if the global computer-use kill-switch is active.
    #[must_use]
    pub fn is_computer_paused(&self) -> bool {
        self.computer_paused.load(Ordering::Acquire)
    }

    /// Sets the global computer-use kill-switch state.
    pub fn set_computer_paused(&self, paused: bool) {
        self.computer_paused.store(paused, Ordering::Release);
    }

    /// Computes the strictly monotonic effective security profile:
    /// `min(global_config.profile, caller.max_profile, endpoint_cap)`,
    /// capped to `SecurityProfile::ReadOnly` when `writes_paused` is active.
    #[must_use]
    pub fn effective_profile(
        &self,
        caller: &CallerIdentity,
        endpoint_cap: SecurityProfile,
    ) -> SecurityProfile {
        let global = self.config.load().profile;
        let effective = global.min(caller.max_profile).min(endpoint_cap);
        if self.writes_paused.load(Ordering::Acquire) {
            effective.min(SecurityProfile::ReadOnly)
        } else {
            effective
        }
    }

    /// Computes the effective computer-use scope:
    /// returns `ComputerScope::Disabled` if `computer_paused` is active or if `writes_paused`
    /// is active for an `Act` scope; otherwise returns `min(global_config.computer_scope, caller.computer_scope)`.
    #[must_use]
    pub fn effective_computer_scope(&self, caller: &CallerIdentity) -> ComputerScope {
        if self.computer_paused.load(Ordering::Acquire) {
            return ComputerScope::Disabled;
        }
        let global = self.config.load().computer_scope;
        let effective = global.min(caller.computer_scope);
        if effective == ComputerScope::Act && self.writes_paused.load(Ordering::Acquire) {
            return ComputerScope::Disabled;
        }
        effective
    }
}
