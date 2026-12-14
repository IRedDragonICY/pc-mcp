use std::collections::VecDeque;
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::PcError;
use crate::policy::CallerIdentity;

/// Replacement marker emitted whenever sensitive data is redacted.
pub const REDACTED_MARKER: &str = "[REDACTED]";

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "api_key",
    "apikey",
    "cookie",
    "credential",
    "private_key",
    "bearer",
    "code_verifier",
    "pairing_code",
    "client_secret",
    "access_token",
    "refresh_token",
];

const SENSITIVE_VALUE_PREFIXES: &[&str] = &[
    "Bearer ",
    "bearer ",
    "Basic ",
    "basic ",
    "eyJ",
    "ghp_",
    "gho_",
    "github_pat_",
    "sk-",
    "AIza",
    "xoxb-",
    "xoxp-",
    "AKIA",
];

/// Structured audit event serialized as a single JSONL line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// RFC 3339 UTC timestamp when the event was recorded.
    pub timestamp: String,
    /// High-level event category (e.g. `"oauth.token"`, `"mcp.tool_call"`, `"admin.kill_switch"`).
    pub event_type: String,
    /// Optional OAuth grant identifier associated with the caller.
    pub grant_id: Option<String>,
    /// Optional OAuth client display name.
    pub client_name: Option<String>,
    /// Optional RFC 8707 resource URI.
    pub resource: Option<String>,
    /// Specific action or tool name invoked.
    pub action: String,
    /// Decision or result outcome (e.g. `"allow"`, `"deny"`, `"error"`).
    pub outcome: String,
    /// Arbitrary structured metadata (recursively redacted before queuing/writing).
    pub details: serde_json::Value,
}

impl AuditEvent {
    /// Creates a new `AuditEvent` timestamped with [`crate::util::utc_now_rfc3339`].
    #[must_use]
    pub fn new(
        event_type: impl Into<String>,
        action: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: crate::util::utc_now_rfc3339(),
            event_type: event_type.into(),
            grant_id: None,
            client_name: None,
            resource: None,
            action: action.into(),
            outcome: outcome.into(),
            details: serde_json::Value::Null,
        }
    }

    /// Attaches caller identity metadata to this audit event.
    #[must_use]
    pub fn with_caller(mut self, caller: &CallerIdentity) -> Self {
        self.grant_id = Some(caller.grant_id.clone());
        self.client_name = Some(caller.client_name.clone());
        self.resource = Some(caller.resource.clone());
        self
    }

    /// Attaches structured JSON details to this audit event.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = details;
        self
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
}

fn looks_like_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    SENSITIVE_VALUE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

/// Redacts a string if it matches known secret/token prefixes.
#[must_use]
pub fn redact_str(input: &str) -> String {
    if looks_like_secret_value(input) {
        REDACTED_MARKER.to_owned()
    } else {
        input.to_owned()
    }
}

/// Recursively redacts sensitive keys and secret-like values in a `serde_json::Value`.
pub fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = serde_json::Value::String(REDACTED_MARKER.to_owned());
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(s) => {
            if looks_like_secret_value(s) {
                *s = REDACTED_MARKER.to_owned();
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Applies secret redaction across all free-form fields of an `AuditEvent`.
pub fn redact_event(event: &mut AuditEvent) {
    if looks_like_secret_value(&event.action) {
        event.action = REDACTED_MARKER.to_owned();
    }
    if looks_like_secret_value(&event.outcome) {
        event.outcome = REDACTED_MARKER.to_owned();
    }
    redact_json_value(&mut event.details);
}

/// Bounded background JSONL audit logger with zero blocking on request threads.
pub struct AuditLogger {
    tx: Option<SyncSender<AuditEvent>>,
    dropped_events: Arc<AtomicU64>,
    log_path: Option<PathBuf>,
}

impl fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLogger")
            .field("log_path", &self.log_path)
            .field(
                "dropped_events",
                &self.dropped_events.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl AuditLogger {
    /// Spawns a dedicated OS thread (`pc-audit`) writing redacted `AuditEvent` JSON lines to `log_path`.
    pub fn spawn(log_path: PathBuf, capacity: usize) -> Result<Self, PcError> {
        if let Some(parent) = log_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let (tx, rx) = mpsc::sync_channel::<AuditEvent>(capacity.max(1));
        let writer_path = log_path.clone();

        std::thread::Builder::new()
            .name("pc-audit".into())
            .spawn(move || {
                let mut file = match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&writer_path)
                {
                    Ok(f) => f,
                    Err(err) => {
                        crate::pc_error!(
                            "failed to open audit log file {}: {err}; audit writer exiting",
                            writer_path.display()
                        );
                        return;
                    }
                };

                while let Ok(mut event) = rx.recv() {
                    redact_event(&mut event);
                    match serde_json::to_string(&event) {
                        Ok(mut line) => {
                            line.push('\n');
                            if let Err(err) = file.write_all(line.as_bytes()) {
                                crate::pc_error!("failed to write audit log line: {err}");
                                continue;
                            }
                            if let Err(err) = file.flush() {
                                crate::pc_error!("failed to flush audit log file: {err}");
                            }
                        }
                        Err(err) => {
                            crate::pc_error!("failed to serialize audit event: {err}");
                        }
                    }
                }
            })?;

        Ok(Self {
            tx: Some(tx),
            dropped_events: Arc::new(AtomicU64::new(0)),
            log_path: Some(log_path),
        })
    }

    /// Creates an in-memory channel-backed `AuditLogger` for deterministic testing.
    #[must_use]
    pub fn channel_only(capacity: usize) -> (Self, Receiver<AuditEvent>) {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        let logger = Self {
            tx: Some(tx),
            dropped_events: Arc::new(AtomicU64::new(0)),
            log_path: None,
        };
        (logger, rx)
    }

    /// Creates a no-op `AuditLogger` that performs no disk I/O.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            tx: None,
            dropped_events: Arc::new(AtomicU64::new(0)),
            log_path: None,
        }
    }

    /// Enqueues an audit event without blocking the calling request thread.
    ///
    /// Sensitive fields are redacted immediately before enqueueing. If the bounded
    /// channel is full or closed, the event is dropped and `dropped_count()` increments.
    pub fn record(&self, mut event: AuditEvent) {
        redact_event(&mut event);
        if let Some(tx) = &self.tx {
            if tx.try_send(event).is_err() {
                let total_dropped = self.dropped_events.fetch_add(1, Ordering::Relaxed) + 1;
                crate::pc_warn!(
                    "audit channel full or closed; dropped audit event (total_dropped={total_dropped})"
                );
            }
        }
    }

    /// Alias for [`Self::record`].
    pub fn log(&self, event: AuditEvent) {
        self.record(event);
    }

    /// Returns the cumulative number of audit events dropped due to backpressure.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Returns the configured JSONL log file path, if file-backed.
    #[must_use]
    pub fn log_path(&self) -> Option<&PathBuf> {
        self.log_path.as_ref()
    }
}

/// Maximum number of recent tool calls retained in the in-memory live inspector ring buffer.
pub const DEFAULT_TOOL_LOG_CAPACITY: usize = 200;
const MAX_ARGS_PREVIEW_BYTES: usize = 4 * 1024;
const MAX_OUTPUT_PREVIEW_BYTES: usize = 8 * 1024;

/// A single redacted live MCP tool invocation captured for the local TUI inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRecord {
    /// Monotonically increasing sequence ID for stable selection/expand tracking.
    pub id: u64,
    /// Short wall-clock time (`HH:MM:SS` UTC) for compact single-line rendering.
    pub time_short: String,
    /// Full RFC 3339 UTC timestamp.
    pub timestamp: String,
    /// Caller display name (e.g. `"Gemini Web"`, `"stdio"`).
    pub client_name: String,
    /// MCP tool name (e.g. `"shell_run"`, `"fs_read"`, `"fs_search"`).
    pub tool_name: String,
    /// Single-line human-readable summary of the primary argument (command, path, pattern).
    pub summary: String,
    /// Redacted pretty-printed JSON arguments (capped at 4 KiB).
    pub args_pretty: String,
    /// Redacted output/response text preview (capped at 8 KiB).
    pub output_preview: String,
    /// `true` when the tool succeeded without `isError`.
    pub ok: bool,
    /// Short status label (`"ok"`, `"error"`, `"denied"`, `"locked"`).
    pub status_label: String,
    /// End-to-end tool execution duration in microseconds.
    pub duration_us: u64,
    /// Total uncompressed output size in bytes before preview truncation.
    pub output_bytes: usize,
}

/// Thread-safe bounded ring buffer of recent MCP tool calls for live local TUI inspection.
pub struct ToolCallLog {
    capacity: usize,
    next_id: AtomicU64,
    entries: RwLock<VecDeque<ToolCallRecord>>,
}

impl fmt::Debug for ToolCallLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolCallLog")
            .field("capacity", &self.capacity)
            .field("total_calls", &self.next_id.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for ToolCallLog {
    fn default() -> Self {
        Self::new(DEFAULT_TOOL_LOG_CAPACITY)
    }
}

impl ToolCallLog {
    /// Creates a new bounded ring buffer retaining up to `capacity` recent tool calls.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            next_id: AtomicU64::new(0),
            entries: RwLock::new(VecDeque::with_capacity(cap)),
        }
    }

    /// Records a completed tool invocation (automatically redacting secrets and bounding size).
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        client_name: &str,
        tool_name: &str,
        summary: &str,
        args_pretty: &str,
        output_preview: &str,
        ok: bool,
        status_label: &str,
        duration_us: u64,
        output_bytes: usize,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp = crate::util::utc_now_rfc3339();
        let time_short = extract_hhmmss(&timestamp);

        let record = ToolCallRecord {
            id,
            time_short,
            timestamp,
            client_name: client_name.to_owned(),
            tool_name: tool_name.to_owned(),
            summary: truncate_utf8(&redact_inline_secrets(summary), 200),
            args_pretty: truncate_utf8(&redact_inline_secrets(args_pretty), MAX_ARGS_PREVIEW_BYTES),
            output_preview: truncate_utf8(
                &redact_inline_secrets(output_preview),
                MAX_OUTPUT_PREVIEW_BYTES,
            ),
            ok,
            status_label: status_label.to_owned(),
            duration_us,
            output_bytes,
        };

        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(record);
        id
    }

    /// Returns `(total_calls, recent_records_newest_first)` up to `limit` entries.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> (u64, Vec<ToolCallRecord>) {
        let total = self.next_id.load(Ordering::Relaxed);
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let records = guard.iter().rev().take(limit).cloned().collect();
        (total, records)
    }

    /// Clears all buffered tool call entries from memory.
    pub fn clear(&self) {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

fn extract_hhmmss(rfc3339: &str) -> String {
    if let Some(t_pos) = rfc3339.find('T') {
        let rest = &rfc3339[t_pos + 1..];
        if rest.len() >= 8 {
            return rest[..8].to_owned();
        }
    }
    rfc3339.to_owned()
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 16);
    out.push_str(&input[..end]);
    out.push_str("… [truncated]");
    out
}

/// Redacts common inline bearer/API tokens inside free-form command or output previews.
#[must_use]
pub fn redact_inline_secrets(input: &str) -> String {
    if !SENSITIVE_VALUE_PREFIXES.iter().any(|p| input.contains(p)) {
        return input.to_owned();
    }
    let mut out = input.to_owned();
    for prefix in SENSITIVE_VALUE_PREFIXES {
        while let Some(start) = out.find(prefix) {
            let after = start + prefix.len();
            let end = out[after..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ';'))
                .map_or(out.len(), |off| after + off);
            out.replace_range(start..end, REDACTED_MARKER);
        }
    }
    out
}
