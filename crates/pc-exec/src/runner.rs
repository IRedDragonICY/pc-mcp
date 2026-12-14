use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use pc_core::{MountMode, PcError, SecurityProfile};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};

/// Safe environment variable allowlist passed to spawned child processes.
pub const SAFE_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "LANG", "TERM", "USER"];

/// Shell interpreters strictly blocked in Standard (and ReadOnly) security profiles.
const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "ash", "mksh", "pwsh", "cmd",
    "cmd.exe",
];

/// Default wall-clock timeout for foreground command execution (seconds).
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Maximum permitted wall-clock timeout for foreground command execution (seconds).
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// Default maximum compacted output budget per stream (bytes).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;

/// Hard cap on raw bytes captured per stream in memory before draining the remainder.
pub const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum permitted output budget configurable by a caller per stream.
pub const MAX_CALLER_OUTPUT_BYTES: usize = 256 * 1024;

fn default_mutating() -> bool {
    true
}

fn default_profile() -> SecurityProfile {
    SecurityProfile::Standard
}

/// Request payload for `exec_run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRunRequest {
    /// Optional workspace mount alias. Uses the default workspace if omitted.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Allowlisted binary name (bare executable name only; no path separators).
    pub program: String,
    /// Literal argument vector passed directly via `Command::args` (never through a shell).
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional relative subdirectory inside the workspace.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional wall-clock timeout in seconds (clamped to `1..=MAX_TIMEOUT_SECS`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional compacted output budget per stream in bytes.
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// If true, launch as a tracked background job and return immediately with `job_id`.
    #[serde(default)]
    pub background: bool,
    /// Whether this invocation may mutate workspace state. Defaults to `true` (fail-closed).
    #[serde(default = "default_mutating")]
    pub mutating: bool,
    /// Effective security profile for this invocation. Defaults to `Standard`.
    #[serde(default = "default_profile")]
    pub profile: SecurityProfile,
}

/// Result of a foreground or background `exec_run` invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRunResponse {
    /// Workspace alias where the command ran.
    pub workspace: String,
    /// Executed program name.
    pub program: String,
    /// Populated when `background: true`; use with `exec_manage` to poll or cancel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Process exit code, if completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// True if the command hit the hard wall-clock timeout and was terminated.
    pub timed_out: bool,
    /// Elapsed wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Compacted, secret-redacted stdout.
    pub stdout: String,
    /// Compacted, secret-redacted stderr.
    pub stderr: String,
    /// True if stdout or stderr was compacted or truncated.
    pub truncated: bool,
}

/// Result of head+tail output compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactedOutput {
    pub text: String,
    pub truncated: bool,
    pub omitted_bytes: usize,
}

/// Internal raw command execution output before workspace metadata is attached.
#[derive(Debug, Clone)]
pub(crate) struct RawExecOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Validates security profile, `writes_paused` gate, and workspace mount mode for `exec_run`.
pub fn validate_exec_policy(
    profile: SecurityProfile,
    mutating: bool,
    writes_paused: bool,
    mount_mode: MountMode,
    workspace_alias: &str,
) -> Result<(), PcError> {
    if profile < SecurityProfile::Standard {
        return Err(PcError::Forbidden(
            "exec_run requires at least Standard security profile".to_owned(),
        ));
    }
    if mutating && writes_paused {
        return Err(PcError::Locked(
            "writes are currently paused; mutating exec_run is blocked".to_owned(),
        ));
    }
    if mutating && mount_mode == MountMode::ReadOnly {
        return Err(PcError::Forbidden(format!(
            "workspace '{workspace_alias}' is mounted read-only; mutating exec_run is blocked"
        )));
    }
    Ok(())
}

/// Validates `program` and `args` against the configured allowlist and Standard-mode shell ban.
///
/// Enforces:
/// - Non-empty bare program name (no `/`, `\`, NUL, or whitespace).
/// - Strict block on shell interpreters (`sh`, `bash`, etc.) in `Standard` (or lower) mode.
/// - Exact membership in `allowlist`.
/// - No NUL bytes in any argument.
pub fn validate_program_allowlist(
    program: &str,
    args: &[String],
    allowlist: &[String],
    profile: SecurityProfile,
) -> Result<(), PcError> {
    if program.is_empty() {
        return Err(PcError::InvalidInput(
            "program name must not be empty".to_owned(),
        ));
    }
    if program.contains('/')
        || program.contains('\\')
        || program.contains('\0')
        || program.chars().any(char::is_whitespace)
    {
        return Err(PcError::Forbidden(format!(
            "program '{program}' must be a bare allowlisted binary name without path separators or whitespace"
        )));
    }

    let lower = program.to_ascii_lowercase();
    if profile <= SecurityProfile::Standard && SHELL_INTERPRETERS.contains(&lower.as_str()) {
        return Err(PcError::Forbidden(format!(
            "shell interpreter '{program}' is forbidden in Standard security profile"
        )));
    }

    let wildcard_allowed =
        profile >= SecurityProfile::Elevated && allowlist.iter().any(|allowed| allowed == "*");
    if !wildcard_allowed && !allowlist.iter().any(|allowed| allowed == program) {
        return Err(PcError::Forbidden(format!(
            "program '{program}' is not in exec_allowlist"
        )));
    }

    for (idx, arg) in args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(PcError::InvalidInput(format!(
                "argument at index {idx} contains a NUL byte"
            )));
        }
    }

    Ok(())
}

/// Clears the child environment and copies only the safe allowlist (`PATH`, `HOME`, `LANG`, `TERM`, `USER`).
pub fn apply_safe_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in SAFE_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

/// Constructs a hardened `std::process::Command` directly from `(program, args)` with zero shell involvement.
pub fn build_safe_command(program: &str, args: &[String], workspace_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args);
    apply_safe_env(&mut cmd);
    cmd.current_dir(workspace_dir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd
}

/// Drains all currently available bytes from a non-blocking `Read` pipe into `captured`
/// (up to `max_capture`, counting any excess in `dropped`).
/// Returns `true` when the pipe has reached EOF or an unrecoverable read error.
pub(crate) fn drain_nonblocking_bounded<R: Read>(
    reader: &mut R,
    captured: &mut Vec<u8>,
    dropped: &mut usize,
    max_capture: usize,
) -> bool {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                let remaining = max_capture.saturating_sub(captured.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    captured.extend_from_slice(&buf[..take]);
                    *dropped = dropped.saturating_add(n.saturating_sub(take));
                } else {
                    *dropped = dropped.saturating_add(n);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

/// Computes remaining milliseconds until `deadline` clamped to `1..=i32::MAX`, or `None` if expired.
pub(crate) fn remaining_timeout_ms(deadline: Instant) -> Option<i32> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        return None;
    }
    let ms = rem.as_millis().min(i32::MAX as u128);
    Some(i32::try_from(ms).unwrap_or(i32::MAX).max(1))
}

/// Executes a pre-configured `Command` with a hard wall-clock timeout, bounded non-blocking pipe
/// capture via `pc_metal::epoll_rt::poll_two_fds`, head+tail compaction, and post-execution secret
/// redaction.
pub(crate) fn execute_bounded_command(
    mut cmd: Command,
    timeout_secs: u64,
    max_output_bytes: usize,
) -> Result<RawExecOutcome, PcError> {
    let clamped_timeout = timeout_secs.clamp(1, MAX_TIMEOUT_SECS);
    let clamped_budget = max_output_bytes.clamp(256, MAX_CALLER_OUTPUT_BYTES);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(clamped_timeout);

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PcError::NotFound(format!("executable not found: {err}"))
        } else {
            PcError::Internal(format!("failed to spawn command: {err}"))
        }
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref pipe) = stdout_pipe {
        pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true).map_err(|err| {
            let _ = child.kill();
            let _ = child.wait();
            PcError::Internal(format!("failed to set stdout nonblocking: {err}"))
        })?;
    }
    if let Some(ref pipe) = stderr_pipe {
        pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true).map_err(|err| {
            let _ = child.kill();
            let _ = child.wait();
            PcError::Internal(format!("failed to set stderr nonblocking: {err}"))
        })?;
    }

    let mut raw_stdout = Vec::new();
    let mut dropped_stdout: usize = 0;
    let mut raw_stderr = Vec::new();
    let mut dropped_stderr: usize = 0;
    let mut timed_out = false;

    while stdout_pipe.is_some() || stderr_pipe.is_some() {
        let Some(rem_ms) = remaining_timeout_ms(deadline) else {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        };

        let out_fd: Option<RawFd> = stdout_pipe.as_ref().map(AsRawFd::as_raw_fd);
        let err_fd: Option<RawFd> = stderr_pipe.as_ref().map(AsRawFd::as_raw_fd);

        match pc_metal::epoll_rt::poll_two_fds(out_fd, err_fd, rem_ms) {
            Ok((out_ready, err_ready)) => {
                if out_ready {
                    if let Some(ref mut pipe) = stdout_pipe {
                        if drain_nonblocking_bounded(
                            pipe,
                            &mut raw_stdout,
                            &mut dropped_stdout,
                            MAX_CAPTURE_BYTES,
                        ) {
                            stdout_pipe = None;
                        }
                    }
                }
                if err_ready {
                    if let Some(ref mut pipe) = stderr_pipe {
                        if drain_nonblocking_bounded(
                            pipe,
                            &mut raw_stderr,
                            &mut dropped_stderr,
                            MAX_CAPTURE_BYTES,
                        ) {
                            stderr_pipe = None;
                        }
                    }
                }
                if !out_ready && !err_ready && Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PcError::Internal(format!(
                    "failed polling child process pipes: {err}"
                )));
            }
        }
    }

    let exit_code = if timed_out {
        None
    } else {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PcError::Internal(format!(
                        "failed waiting for child process: {err}"
                    )));
                }
            }
        }
    };

    let stdout_str = String::from_utf8_lossy(&raw_stdout);
    let stderr_str = String::from_utf8_lossy(&raw_stderr);

    let redacted_stdout = redact_secrets(&stdout_str);
    let redacted_stderr = redact_secrets(&stderr_str);

    let compacted_stdout = compact_output(&redacted_stdout, clamped_budget, dropped_stdout);
    let compacted_stderr = compact_output(&redacted_stderr, clamped_budget, dropped_stderr);

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(RawExecOutcome {
        exit_code,
        timed_out,
        duration_ms,
        stdout: compacted_stdout.text,
        stderr: compacted_stderr.text,
        truncated: compacted_stdout.truncated || compacted_stderr.truncated,
    })
}

/// Finds the largest byte index `<= index` that lies on a valid UTF-8 character boundary.
fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Finds the smallest byte index `>= index` that lies on a valid UTF-8 character boundary.
fn ceil_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Compacts text using a bounded head+tail strategy that preserves an explicit omission marker.
///
/// - If `input.len() <= max_bytes` and `extra_dropped_bytes == 0`, returns `input` unchanged.
/// - Otherwise preserves ~40% head and ~60% tail (so final errors/exit summaries remain intact)
///   with an explicit `\n... [PC truncated N bytes] ...\n` marker between them.
pub fn compact_output(
    input: &str,
    max_bytes: usize,
    extra_dropped_bytes: usize,
) -> CompactedOutput {
    if input.len() <= max_bytes && extra_dropped_bytes == 0 {
        return CompactedOutput {
            text: input.to_owned(),
            truncated: false,
            omitted_bytes: 0,
        };
    }

    if max_bytes == 0 {
        let omitted = input.len().saturating_add(extra_dropped_bytes);
        return CompactedOutput {
            text: format!("... [PC truncated {omitted} bytes] ..."),
            truncated: true,
            omitted_bytes: omitted,
        };
    }

    if input.len() <= max_bytes && extra_dropped_bytes > 0 {
        let marker = format!("\n... [PC truncated {extra_dropped_bytes} bytes] ...\n");
        let keep = max_bytes.saturating_sub(marker.len());
        let head_end = floor_char_boundary(input, keep);
        let omitted = extra_dropped_bytes.saturating_add(input.len().saturating_sub(head_end));
        let mut out = String::with_capacity(head_end.saturating_add(marker.len()));
        out.push_str(&input[..head_end]);
        out.push_str(&format!("\n... [PC truncated {omitted} bytes] ...\n"));
        return CompactedOutput {
            text: out,
            truncated: true,
            omitted_bytes: omitted,
        };
    }

    // Reserve space for the omission marker itself.
    let marker_reserve = 64usize;
    if max_bytes <= marker_reserve {
        let head_end = floor_char_boundary(input, max_bytes / 2);
        let omitted = input
            .len()
            .saturating_sub(head_end)
            .saturating_add(extra_dropped_bytes);
        let text = format!(
            "{}\n... [PC truncated {omitted} bytes] ...",
            &input[..head_end]
        );
        return CompactedOutput {
            text,
            truncated: true,
            omitted_bytes: omitted,
        };
    }

    let content_budget = max_bytes.saturating_sub(marker_reserve);
    let head_budget = (content_budget * 2) / 5;
    let tail_budget = content_budget.saturating_sub(head_budget);

    let head_end = floor_char_boundary(input, head_budget);
    let raw_tail_start = input.len().saturating_sub(tail_budget).max(head_end);
    let tail_start = ceil_char_boundary(input, raw_tail_start);

    let omitted = tail_start
        .saturating_sub(head_end)
        .saturating_add(extra_dropped_bytes);
    let marker = format!("\n... [PC truncated {omitted} bytes] ...\n");

    let mut out = String::with_capacity(
        head_end
            .saturating_add(marker.len())
            .saturating_add(input.len().saturating_sub(tail_start)),
    );
    out.push_str(&input[..head_end]);
    out.push_str(&marker);
    out.push_str(&input[tail_start..]);

    CompactedOutput {
        text: out,
        truncated: true,
        omitted_bytes: omitted,
    }
}

/// Compiles and caches secret-redaction regex patterns without ever panicking.
fn secret_patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // PEM private key blocks
            (
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY]",
            ),
            // AWS Access Key IDs
            (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
            // Google API keys
            (r"\bAIza[0-9A-Za-z\-_]{35}\b", "[REDACTED_GOOGLE_API_KEY]"),
            // GitHub personal access tokens / fine-grained tokens
            (
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b",
                "[REDACTED_GITHUB_TOKEN]",
            ),
            (
                r"\bgithub_pat_[0-9A-Za-z_]{22,}\b",
                "[REDACTED_GITHUB_TOKEN]",
            ),
            // GitLab personal access tokens
            (r"\bglpat-[0-9A-Za-z\-_]{20,}\b", "[REDACTED_GITLAB_TOKEN]"),
            // Slack tokens
            (r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b", "[REDACTED_SLACK_TOKEN]"),
            // OpenAI / Stripe style secret keys
            (
                r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b",
                "[REDACTED_API_KEY]",
            ),
            (
                r"\bsk-(?:proj-)?[0-9A-Za-z\-_]{20,}\b",
                "[REDACTED_API_KEY]",
            ),
            // Authorization: Bearer <token>
            (
                r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*",
                "${1}[REDACTED_TOKEN]",
            ),
            // URL credentials (scheme://user:password@host)
            (
                r"(https?://[^/\s:@]+:)[^/\s@]+@",
                "${1}[REDACTED]@",
            ),
            // Key-value secret assignments (PASSWORD=..., API_KEY=..., etc.)
            (
                r#"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET)\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)"#,
                "${1}[REDACTED]",
            ),
        ];

        specs
            .iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern).ok().map(|re| (re, *replacement))
            })
            .collect()
    })
}

/// Applies post-execution secret redaction to command output.
pub fn redact_secrets(input: &str) -> String {
    let mut current = input.to_owned();
    for (re, replacement) in secret_patterns() {
        if re.is_match(&current) {
            current = re.replace_all(&current, *replacement).into_owned();
        }
    }
    current
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn default_allowlist() -> Vec<String> {
        vec![
            "git".to_owned(),
            "cargo".to_owned(),
            "rustc".to_owned(),
            "pytest".to_owned(),
            "python3".to_owned(),
            "npm".to_owned(),
            "echo".to_owned(),
        ]
    }

    #[test]
    fn allowlist_rejects_unlisted_and_path_binaries() {
        let allowlist = default_allowlist();

        // Unlisted binary is rejected
        let res = validate_program_allowlist("curl", &[], &allowlist, SecurityProfile::Standard);
        assert!(matches!(res, Err(PcError::Forbidden(_))));

        // Path traversal / absolute path is rejected even if basename matches
        let res = validate_program_allowlist(
            "/usr/bin/git",
            &[],
            &allowlist,
            SecurityProfile::Standard,
        );
        assert!(matches!(res, Err(PcError::Forbidden(_))));

        let res = validate_program_allowlist("./cargo", &[], &allowlist, SecurityProfile::Standard);
        assert!(matches!(res, Err(PcError::Forbidden(_))));

        // Allowed bare binary succeeds
        let res = validate_program_allowlist(
            "cargo",
            &["test".to_owned()],
            &allowlist,
            SecurityProfile::Standard,
        );
        assert!(res.is_ok());
    }

    #[test]
    fn standard_mode_blocks_shell_even_if_in_allowlist() {
        let mut allowlist = default_allowlist();
        allowlist.push("sh".to_owned());
        allowlist.push("bash".to_owned());

        let res_sh = validate_program_allowlist(
            "sh",
            &["-c".to_owned(), "echo pwned".to_owned()],
            &allowlist,
            SecurityProfile::Standard,
        );
        assert!(matches!(res_sh, Err(PcError::Forbidden(_))));

        let res_bash = validate_program_allowlist(
            "bash",
            &["-c".to_owned(), "id".to_owned()],
            &allowlist,
            SecurityProfile::Standard,
        );
        assert!(matches!(res_bash, Err(PcError::Forbidden(_))));

        // Elevated profile may invoke an explicitly allowlisted shell
        let res_elevated = validate_program_allowlist(
            "sh",
            &["-c".to_owned(), "echo ok".to_owned()],
            &allowlist,
            SecurityProfile::Elevated,
        );
        assert!(res_elevated.is_ok());
    }

    #[test]
    fn writes_paused_blocks_mutating_exec_run() {
        let res = validate_exec_policy(
            SecurityProfile::Standard,
            true,
            true,
            MountMode::ReadWrite,
            "main",
        );
        assert!(matches!(res, Err(PcError::Locked(_))));

        // Non-mutating exec_run is allowed while writes are paused
        let res_ro = validate_exec_policy(
            SecurityProfile::Standard,
            false,
            true,
            MountMode::ReadOnly,
            "main",
        );
        assert!(res_ro.is_ok());

        // ReadOnly profile cannot use exec_run
        let res_profile = validate_exec_policy(
            SecurityProfile::ReadOnly,
            false,
            false,
            MountMode::ReadWrite,
            "main",
        );
        assert!(matches!(res_profile, Err(PcError::Forbidden(_))));
    }

    #[test]
    fn shell_metacharacters_are_passed_literally_without_shell() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let dangerous_arg = "hello; echo INJECTED && $(uname -a) | cat `id` > /tmp/should_not_exist";
        let args = vec![dangerous_arg.to_owned()];

        let cmd = build_safe_command("echo", &args, dir.path());
        let outcome = execute_bounded_command(cmd, 10, 4096).unwrap();

        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, Some(0));
        // Because Command::new("echo").args(argv) bypasses /bin/sh, the metacharacters
        // are echoed verbatim as a single literal string rather than executed.
        assert_eq!(outcome.stdout.trim_end_matches('\n'), dangerous_arg);
        assert!(outcome.stderr.is_empty());
    }

    #[test]
    fn head_tail_compaction_preserves_marker_and_utf8_boundaries() {
        let head_part = "HEADER_START_".repeat(40);
        let middle_part = "ミドル".repeat(300); // multi-byte UTF-8
        let tail_part = "_TAIL_SUMMARY_END".repeat(40);
        let full = format!("{head_part}{middle_part}{tail_part}");

        let compacted = compact_output(&full, 512, 0);
        assert!(compacted.truncated);
        assert!(compacted.omitted_bytes > 0);
        assert!(compacted.text.starts_with("HEADER_START_"));
        assert!(compacted.text.ends_with("_TAIL_SUMMARY_END"));
        assert!(compacted.text.contains("... [PC truncated "));
        assert!(compacted.text.contains(" bytes] ..."));
    }

    #[test]
    fn secret_redaction_scrubs_tokens_and_keys() {
        let sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\n\
                      API_KEY=super_secret_value_123\n\
                      ghp_abcdefghijklmnopqrstuvwxyz123456\n\
                      https://alice:hunter2@example.com/repo.git";
        let redacted = redact_secrets(sample);
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!redacted.contains("super_secret_value_123"));
        assert!(!redacted.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(!redacted.contains("hunter2"));
        assert!(redacted.contains("[REDACTED_TOKEN]"));
        assert!(redacted.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(redacted.contains("https://alice:[REDACTED]@example.com/repo.git"));
    }
}

#[cfg(test)]
mod wildcard_tests {
    use super::*;

    #[test]
    fn elevated_wildcard_allowlist_permits_arbitrary_programs_and_shells() {
        let allowlist = vec!["*".to_owned()];
        assert!(validate_program_allowlist(
            "bash",
            &["-c".to_owned(), "echo ok".to_owned()],
            &allowlist,
            SecurityProfile::Elevated
        )
        .is_ok());
        assert!(validate_program_allowlist(
            "bash",
            &["-c".to_owned(), "echo ok".to_owned()],
            &allowlist,
            SecurityProfile::Standard
        )
        .is_err());
    }
}
