use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use pc_core::{MountMode, PcError, SecurityProfile};
use serde::{Deserialize, Serialize};

use crate::ExecRunResponse;
use crate::runner::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_SECS, MAX_CALLER_OUTPUT_BYTES, MAX_CAPTURE_BYTES,
    MAX_TIMEOUT_SECS, compact_output, execute_bounded_command, redact_secrets,
    remaining_timeout_ms,
};

/// Safe environment variable allowlist passed to spawned shell child processes,
/// including desktop/session variables so Linux/KDE tooling works smoothly.
pub const SHELL_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "USER",
    "SHELL",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// Maximum wall-clock timeout (seconds) eligible for the warm persistent shell fast path.
pub const WARM_SHELL_MAX_TIMEOUT_SECS: u64 = 30;

/// Maximum command length (bytes) sent over the warm persistent shell fast path.
const MAX_WARM_COMMAND_BYTES: usize = 32 * 1024;

/// Global lazily initialized warm persistent shell worker.
static GLOBAL_WARM_SHELL_WORKER: OnceLock<WarmShellWorker> = OnceLock::new();

fn default_elevated_profile() -> SecurityProfile {
    SecurityProfile::Elevated
}

/// Request payload for ergonomic `shell_run` (`bash -c`) execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellRunRequest {
    /// Optional workspace mount alias. Uses the default workspace if omitted.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Shell command string executed via `bash -c <command>`.
    pub command: String,
    /// Optional relative subdirectory within the workspace (rejects `..` and paths outside workspace).
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional wall-clock timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional compacted output budget per stream in bytes.
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// If true, launch as a tracked background job and return immediately with `job_id`.
    #[serde(default)]
    pub background: bool,
    /// Effective security profile for this invocation. Defaults to `Elevated`.
    #[serde(default = "default_elevated_profile")]
    pub profile: SecurityProfile,
}

#[derive(Debug)]
struct WarmShellProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr: ChildStderr,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    last_workdir: Option<PathBuf>,
}

impl Drop for WarmShellProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Thread-safe, lazily spawned persistent POSIX shell worker (`/bin/dash` on Linux when available,
/// otherwise `/bin/sh`) that amortizes shell process startup across foreground `shell_run` calls.
#[derive(Debug, Clone, Default)]
pub struct WarmShellWorker {
    inner: Arc<Mutex<Option<WarmShellProcess>>>,
}

enum RoundTripError {
    Io,
    Protocol,
    TimedOut,
}

enum WarmShellOutcome {
    Completed {
        exit_code: i32,
        raw_stdout: Vec<u8>,
        dropped_stdout: usize,
        raw_stderr: Vec<u8>,
        dropped_stderr: usize,
    },
    TimedOut,
    FallbackToOneShot,
}

/// Returns the process-wide shared warm persistent shell worker.
#[must_use]
pub fn global_warm_shell_worker() -> &'static WarmShellWorker {
    GLOBAL_WARM_SHELL_WORKER.get_or_init(WarmShellWorker::new)
}

impl WarmShellWorker {
    /// Creates a new `WarmShellWorker` (spawns lazily on the first eligible shell invocation).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    fn execute(
        &self,
        command: &str,
        workdir: &Path,
        timeout_secs: u64,
    ) -> Result<WarmShellOutcome, PcError> {
        let Some(cwd_str) = workdir.to_str() else {
            return Ok(WarmShellOutcome::FallbackToOneShot);
        };

        let sentinel = generate_sentinel();
        let nofork = is_nofork_safe(command);
        let stdout_prefix = format!("\n{sentinel}:");
        let stderr_marker = format!("\n{sentinel}\n");

        let mut guard = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(WarmShellOutcome::FallbackToOneShot);
            }
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
        };

        let needs_evict = match guard.as_mut() {
            Some(proc) => !matches!(proc.child.try_wait(), Ok(None)),
            None => false,
        };
        if needs_evict {
            drop(guard.take());
        }

        let mut reused = guard.is_some();

        for attempt in 0..2 {
            if guard.is_none() {
                let spawned = spawn_warm_shell_process(workdir)?;
                *guard = Some(spawned);
                reused = false;
            }

            let Some(proc) = guard.as_mut() else {
                return Ok(WarmShellOutcome::FallbackToOneShot);
            };
            let needs_cd = proc.last_workdir.as_deref() != Some(workdir);
            let script =
                build_warm_wrapper_script(cwd_str, command, &sentinel, needs_cd, nofork);
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);

            let round_trip_res = worker_round_trip(
                proc,
                script.as_bytes(),
                stdout_prefix.as_bytes(),
                stderr_marker.as_bytes(),
                deadline,
            );

            match round_trip_res {
                Ok((raw_stdout, dropped_stdout, exit_code, raw_stderr, dropped_stderr)) => {
                    if needs_cd {
                        if let Some(proc) = guard.as_mut() {
                            proc.last_workdir = if exit_code == 0 {
                                Some(workdir.to_path_buf())
                            } else {
                                None
                            };
                        }
                    }
                    return Ok(WarmShellOutcome::Completed {
                        exit_code,
                        raw_stdout,
                        dropped_stdout,
                        raw_stderr,
                        dropped_stderr,
                    });
                }
                Err(RoundTripError::TimedOut) => {
                    drop(guard.take());
                    return Ok(WarmShellOutcome::TimedOut);
                }
                Err(err) => {
                    drop(guard.take());
                    if attempt == 0 && reused && matches!(err, RoundTripError::Io) {
                        continue;
                    }
                    return Ok(WarmShellOutcome::FallbackToOneShot);
                }
            }
        }

        Ok(WarmShellOutcome::FallbackToOneShot)
    }
}

fn resolve_warm_shell_bin() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/bin/dash").is_file() {
            return "/bin/dash";
        }
    }
    "/bin/sh"
}

fn generate_sentinel() -> String {
    let mut bytes = [0u8; 8];
    let hex = if pc_core::util::csprng_fill(&mut bytes).is_ok() {
        pc_core::util::hex_encode(&bytes)
    } else {
        pc_core::util::uuid_v4()
            .chars()
            .filter(|&c| c != '-')
            .take(16)
            .collect()
    };
    format!("__PC_SH_DONE_{hex}__")
}

fn shell_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Returns `true` when a shell command is safe to execute directly inside the warm
/// persistent shell worker without `( ... )` subshell wrapping (avoiding a kernel `fork()`).
///
/// Conservatively returns `false` for any command that could mutate persistent shell state
/// (working directory, environment/shell variables, options, traps, aliases, umask,
/// positional parameters, functions, or background jobs) or has unbalanced quoting.
fn is_nofork_safe(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }

    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut expecting_cmd = true;

    while i < len {
        let b = bytes[i];

        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if in_double {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' => {
                if expecting_cmd {
                    return false;
                }
                in_single = true;
                i += 1;
            }
            b'"' => {
                if expecting_cmd {
                    return false;
                }
                in_double = true;
                i += 1;
            }
            b'\\' => {
                if expecting_cmd {
                    return false;
                }
                i += if i + 1 < len { 2 } else { 1 };
            }
            b'#' => {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' | b';' => {
                expecting_cmd = true;
                i += 1;
            }
            b'|' => {
                if i + 1 < len && bytes[i + 1] == b'&' {
                    return false;
                }
                expecting_cmd = true;
                i += if i + 1 < len && bytes[i + 1] == b'|' {
                    2
                } else {
                    1
                };
            }
            b'&' => {
                if i + 1 < len && bytes[i + 1] == b'&' {
                    if i + 2 < len && bytes[i + 2] == b'&' {
                        return false;
                    }
                    expecting_cmd = true;
                    i += 2;
                } else {
                    return false;
                }
            }
            b'>' | b'<' => {
                if expecting_cmd {
                    return false;
                }
                if b == b'<' && i + 1 < len && bytes[i + 1] == b'<' {
                    return false;
                }
                if i + 1 < len && matches!(bytes[i + 1], b'&' | b'>' | b'|') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'(' => {
                if i + 1 < len && bytes[i + 1] == b')' {
                    return false;
                }
                expecting_cmd = true;
                i += 1;
            }
            b')' | b'{' | b'}' => {
                expecting_cmd = true;
                i += 1;
            }
            _ => {
                let start = i;
                while i < len {
                    let ch = bytes[i];
                    if ch == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if matches!(
                        ch,
                        b' ' | b'\t'
                            | b'\r'
                            | b'\n'
                            | b';'
                            | b'|'
                            | b'&'
                            | b'>'
                            | b'<'
                            | b'('
                            | b')'
                            | b'{'
                            | b'}'
                            | b'\''
                            | b'"'
                            | b'#'
                    ) {
                        break;
                    }
                    i += 1;
                }
                let word = &trimmed[start..i];
                if expecting_cmd {
                    if i < len && matches!(bytes[i], b'>' | b'<') {
                        return false;
                    }
                    if is_state_mutating_command(word) || is_shell_var_assignment(word) {
                        return false;
                    }
                    if !is_command_prefix_keyword(word) {
                        expecting_cmd = false;
                    }
                }
            }
        }
    }

    !in_single && !in_double
}

fn is_state_mutating_command(word: &str) -> bool {
    matches!(
        word,
        "exit"
            | "exec"
            | "cd"
            | "export"
            | "unset"
            | "set"
            | "trap"
            | "alias"
            | "unalias"
            | "umask"
            | "shift"
            | "return"
            | "eval"
            | "source"
            | "."
            | "readonly"
            | "ulimit"
            | "read"
            | "local"
            | "declare"
            | "typeset"
            | "function"
    )
}

fn is_command_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "then"
            | "elif"
            | "else"
            | "do"
            | "while"
            | "until"
            | "!"
            | "time"
            | "command"
            | "builtin"
    )
}

fn is_shell_var_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn build_warm_wrapper_script(
    cwd: &str,
    command: &str,
    sentinel: &str,
    needs_cd: bool,
    nofork: bool,
) -> String {
    let (open_grp, close_grp) = if nofork { ("{", "}") } else { ("(", ")") };
    if needs_cd {
        let quoted_cwd = shell_single_quote(cwd);
        format!(
            "cd -- {quoted_cwd}\n\
             __pc_cd_rc=$?\n\
             if [ \"$__pc_cd_rc\" -eq 0 ]; then\n\
             {open_grp}\n\
             {command}\n\
             {close_grp} </dev/null\n\
             __pc_rc=$?\n\
             else\n\
             __pc_rc=$__pc_cd_rc\n\
             fi\n\
             printf '\\n{sentinel}:%d\\n' \"$__pc_rc\"\n\
             printf '\\n{sentinel}\\n' >&2\n"
        )
    } else {
        format!(
            "{open_grp}\n\
             {command}\n\
             {close_grp} </dev/null\n\
             __pc_rc=$?\n\
             printf '\\n{sentinel}:%d\\n' \"$__pc_rc\"\n\
             printf '\\n{sentinel}\\n' >&2\n"
        )
    }
}

fn spawn_warm_shell_process(workdir: &Path) -> Result<WarmShellProcess, PcError> {
    let shell_bin = resolve_warm_shell_bin();
    let mut cmd = Command::new(shell_bin);
    cmd.env_clear();
    for key in SHELL_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.current_dir(workdir);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        PcError::Internal(format!("failed to spawn warm shell '{shell_bin}': {err}"))
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| PcError::Internal("failed to capture warm shell stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PcError::Internal("failed to capture warm shell stdout".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| PcError::Internal("failed to capture warm shell stderr".to_owned()))?;

    pc_metal::epoll_rt::set_nonblocking(stdout.as_raw_fd(), true).map_err(|err| {
        let _ = child.kill();
        let _ = child.wait();
        PcError::Internal(format!("failed to set warm shell stdout nonblocking: {err}"))
    })?;
    pc_metal::epoll_rt::set_nonblocking(stderr.as_raw_fd(), true).map_err(|err| {
        let _ = child.kill();
        let _ = child.wait();
        PcError::Internal(format!("failed to set warm shell stderr nonblocking: {err}"))
    })?;

    Ok(WarmShellProcess {
        child,
        stdin,
        stdout,
        stderr,
        stdout_buf: Vec::new(),
        stderr_buf: Vec::new(),
        last_workdir: Some(workdir.to_path_buf()),
    })
}

fn read_nonblocking_into<R: Read>(reader: &mut R, dst: &mut Vec<u8>) -> Result<(), RoundTripError> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Err(RoundTripError::Io),
            Ok(n) => dst.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(_) => return Err(RoundTripError::Io),
        }
    }
}

fn consume_stdout_pending(
    pending: &mut Vec<u8>,
    prefix: &[u8],
    captured: &mut Vec<u8>,
    dropped: &mut usize,
    max_capture: usize,
) -> Result<Option<i32>, RoundTripError> {
    const MAX_EXIT_SUFFIX: usize = 32;

    if let Some(pos) = find_subslice(pending, prefix) {
        let after_prefix = pos + prefix.len();
        if let Some(nl_rel) = pending[after_prefix..].iter().position(|&b| b == b'\n') {
            let end_in_pending = after_prefix + nl_rel + 1;
            let code_bytes = &pending[after_prefix..after_prefix + nl_rel];
            let code_str =
                std::str::from_utf8(code_bytes).map_err(|_| RoundTripError::Protocol)?;
            let exit_code = code_str
                .trim()
                .parse::<i32>()
                .map_err(|_| RoundTripError::Protocol)?;

            push_bounded(captured, dropped, max_capture, &pending[..pos]);
            pending.drain(..end_in_pending);
            return Ok(Some(exit_code));
        }

        if pos > 0 {
            push_bounded(captured, dropped, max_capture, &pending[..pos]);
            pending.drain(..pos);
        }
        if pending.len() > prefix.len() + MAX_EXIT_SUFFIX {
            return Err(RoundTripError::Protocol);
        }
        return Ok(None);
    }

    let keep = prefix.len().saturating_sub(1);
    if pending.len() > keep {
        let flush_len = pending.len() - keep;
        push_bounded(captured, dropped, max_capture, &pending[..flush_len]);
        pending.drain(..flush_len);
    }
    Ok(None)
}

fn consume_stderr_pending(
    pending: &mut Vec<u8>,
    marker: &[u8],
    captured: &mut Vec<u8>,
    dropped: &mut usize,
    max_capture: usize,
) -> bool {
    if let Some(pos) = find_subslice(pending, marker) {
        let end_in_pending = pos + marker.len();
        push_bounded(captured, dropped, max_capture, &pending[..pos]);
        pending.drain(..end_in_pending);
        return true;
    }

    let keep = marker.len().saturating_sub(1);
    if pending.len() > keep {
        let flush_len = pending.len() - keep;
        push_bounded(captured, dropped, max_capture, &pending[..flush_len]);
        pending.drain(..flush_len);
    }
    false
}

fn worker_round_trip(
    proc: &mut WarmShellProcess,
    script_bytes: &[u8],
    stdout_prefix: &[u8],
    stderr_marker: &[u8],
    deadline: Instant,
) -> Result<(Vec<u8>, usize, i32, Vec<u8>, usize), RoundTripError> {
    proc.stdin
        .write_all(script_bytes)
        .map_err(|_| RoundTripError::Io)?;
    proc.stdin.flush().map_err(|_| RoundTripError::Io)?;

    let mut raw_stdout = Vec::new();
    let mut dropped_stdout: usize = 0;
    let mut raw_stderr = Vec::new();
    let mut dropped_stderr: usize = 0;

    let mut exit_code: Option<i32> = consume_stdout_pending(
        &mut proc.stdout_buf,
        stdout_prefix,
        &mut raw_stdout,
        &mut dropped_stdout,
        MAX_CAPTURE_BYTES,
    )?;
    let mut stderr_done: bool = consume_stderr_pending(
        &mut proc.stderr_buf,
        stderr_marker,
        &mut raw_stderr,
        &mut dropped_stderr,
        MAX_CAPTURE_BYTES,
    );

    while exit_code.is_none() || !stderr_done {
        let Some(rem_ms) = remaining_timeout_ms(deadline) else {
            return Err(RoundTripError::TimedOut);
        };

        let out_fd: Option<RawFd> = if exit_code.is_none() {
            Some(proc.stdout.as_raw_fd())
        } else {
            None
        };
        let err_fd: Option<RawFd> = if !stderr_done {
            Some(proc.stderr.as_raw_fd())
        } else {
            None
        };

        match pc_metal::epoll_rt::poll_two_fds(out_fd, err_fd, rem_ms) {
            Ok((out_ready, err_ready)) => {
                if out_ready && exit_code.is_none() {
                    read_nonblocking_into(&mut proc.stdout, &mut proc.stdout_buf)?;
                    exit_code = consume_stdout_pending(
                        &mut proc.stdout_buf,
                        stdout_prefix,
                        &mut raw_stdout,
                        &mut dropped_stdout,
                        MAX_CAPTURE_BYTES,
                    )?;
                }
                if err_ready && !stderr_done {
                    read_nonblocking_into(&mut proc.stderr, &mut proc.stderr_buf)?;
                    stderr_done = consume_stderr_pending(
                        &mut proc.stderr_buf,
                        stderr_marker,
                        &mut raw_stderr,
                        &mut dropped_stderr,
                        MAX_CAPTURE_BYTES,
                    );
                }
                if !out_ready && !err_ready && Instant::now() >= deadline {
                    return Err(RoundTripError::TimedOut);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(RoundTripError::Io),
        }
    }

    let code = exit_code.ok_or(RoundTripError::Protocol)?;
    Ok((
        raw_stdout,
        dropped_stdout,
        code,
        raw_stderr,
        dropped_stderr,
    ))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn push_bounded(captured: &mut Vec<u8>, dropped: &mut usize, max_capture: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let remaining = max_capture.saturating_sub(captured.len());
    if remaining > 0 {
        let take = data.len().min(remaining);
        captured.extend_from_slice(&data[..take]);
        *dropped = dropped.saturating_add(data.len().saturating_sub(take));
    } else {
        *dropped = dropped.saturating_add(data.len());
    }
}

fn looks_like_background_or_interactive(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.ends_with('&')
        && !trimmed.ends_with("&&")
        && !trimmed.ends_with(">&")
        && !trimmed.ends_with("&>")
        && !trimmed.ends_with("|&")
    {
        return true;
    }

    for segment in trimmed.split(['\n', ';']) {
        let first = segment.split_whitespace().next().unwrap_or("");
        if matches!(
            first,
            "nohup" | "disown" | "setsid" | "tmux" | "screen" | "exec"
        ) {
            return true;
        }
    }
    false
}

fn uses_bash_only_syntax(command: &str) -> bool {
    command.contains("[[")
        || command.contains("<<<")
        || command.contains("<(")
        || command.contains(">(")
        || command.contains("pipefail")
        || command.contains("shopt")
}

/// Returns `true` when a foreground shell invocation is eligible for the warm persistent worker.
#[must_use]
pub fn is_warm_shell_eligible(
    command: &str,
    timeout_secs: u64,
    custom_env: &[(&str, &str)],
    custom_shell: Option<&str>,
) -> bool {
    if !custom_env.is_empty() || timeout_secs > WARM_SHELL_MAX_TIMEOUT_SECS {
        return false;
    }
    if let Some(shell) = custom_shell {
        if !matches!(shell, "/bin/sh" | "/bin/dash" | "sh" | "dash") {
            return false;
        }
    }
    if command.len() > MAX_WARM_COMMAND_BYTES {
        return false;
    }
    !looks_like_background_or_interactive(command) && !uses_bash_only_syntax(command)
}

/// Validates security profile, `writes_paused` gate, and workspace mount mode for `shell_run`.
pub fn validate_shell_policy(
    profile: SecurityProfile,
    writes_paused: bool,
    mount_mode: MountMode,
    workspace_alias: &str,
) -> Result<(), PcError> {
    if profile < SecurityProfile::Standard {
        return Err(PcError::Forbidden(
            "shell_run requires at least Standard security profile".to_owned(),
        ));
    }
    if writes_paused {
        return Err(PcError::Locked(
            "writes are currently paused; shell_run is blocked".to_owned(),
        ));
    }
    if mount_mode == MountMode::ReadOnly {
        return Err(PcError::Forbidden(format!(
            "workspace '{workspace_alias}' is mounted read-only; shell_run is blocked"
        )));
    }
    Ok(())
}

/// Validates that a shell command string is non-empty and free of NUL bytes.
pub fn validate_shell_command(command: &str) -> Result<(), PcError> {
    if command.trim().is_empty() {
        return Err(PcError::InvalidInput(
            "shell command must not be empty".to_owned(),
        ));
    }
    if command.contains('\0') {
        return Err(PcError::InvalidInput(
            "shell command must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Resolves an optional subdirectory `rel_cwd` within `workspace_root`, rejecting `..`
/// traversal, absolute paths outside the workspace, symlinks escaping the workspace,
/// and non-directory targets.
pub fn resolve_shell_cwd(
    workspace_root: &Path,
    rel_cwd: Option<&str>,
) -> Result<PathBuf, PcError> {
    let canonical_root = std::fs::canonicalize(workspace_root).map_err(|err| {
        PcError::NotFound(format!("workspace root could not be resolved: {err}"))
    })?;

    let Some(raw) = rel_cwd else {
        return Ok(canonical_root);
    };

    if raw.is_empty() || raw == "." {
        return Ok(canonical_root);
    }

    if raw.contains('\0') {
        return Err(PcError::InvalidInput(
            "cwd must not contain NUL bytes".to_owned(),
        ));
    }

    let rel_path = Path::new(raw);
    for component in rel_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(PcError::Forbidden(
                "cwd must not contain parent directory traversal ('..')".to_owned(),
            ));
        }
    }

    let candidate = if rel_path.is_absolute() {
        let canonical_abs = match std::fs::canonicalize(rel_path) {
            Ok(path) => path,
            Err(_) => {
                if !rel_path.starts_with(&canonical_root) && !rel_path.starts_with(workspace_root) {
                    return Err(PcError::Forbidden(format!(
                        "cwd '{raw}' is an absolute path outside the workspace"
                    )));
                }
                return Err(PcError::NotFound(format!(
                    "cwd '{raw}' does not exist in workspace"
                )));
            }
        };

        if !canonical_abs.starts_with(&canonical_root) {
            return Err(PcError::Forbidden(format!(
                "cwd '{raw}' is an absolute path outside the workspace"
            )));
        }
        canonical_abs
    } else {
        let joined = canonical_root.join(rel_path);
        let canonical_target = std::fs::canonicalize(&joined).map_err(|err| {
            PcError::NotFound(format!("cwd '{raw}' does not exist in workspace: {err}"))
        })?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(PcError::Forbidden(format!(
                "cwd '{raw}' resolves outside the workspace"
            )));
        }
        canonical_target
    };

    if !candidate.is_dir() {
        return Err(PcError::InvalidInput(format!(
            "cwd '{raw}' is not a directory"
        )));
    }

    Ok(candidate)
}

/// Constructs a `std::process::Command` executing `bash -c <command>` in `workdir`
/// with a curated safe environment including Linux/KDE session variables.
pub fn build_shell_command(command: &str, workdir: &Path) -> Command {
    build_shell_command_with_options(command, workdir, &[], None)
}

fn build_shell_command_with_options(
    command: &str,
    workdir: &Path,
    custom_env: &[(&str, &str)],
    custom_shell: Option<&str>,
) -> Command {
    let shell_bin = custom_shell.unwrap_or("bash");
    let mut cmd = Command::new(shell_bin);
    cmd.args(["-c", command]);
    cmd.env_clear();
    for key in SHELL_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, val) in custom_env {
        cmd.env(key, val);
    }
    cmd.current_dir(workdir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd
}

/// Executes a foreground shell command using the global warm persistent shell worker when
/// eligible, transparently falling back to one-shot `bash -c` execution otherwise.
pub fn run_shell(
    workspace_alias: String,
    workspace_root: &Path,
    mount_mode: MountMode,
    writes_paused: bool,
    req: ShellRunRequest,
) -> Result<ExecRunResponse, PcError> {
    run_shell_with_options(
        workspace_alias,
        workspace_root,
        mount_mode,
        writes_paused,
        req,
        &[],
        None,
        Some(global_warm_shell_worker()),
    )
}

/// Executes a foreground shell command using an optional explicit `WarmShellWorker`,
/// falling back to one-shot `bash -c` execution when ineligible or on worker fallback.
pub fn run_shell_with_worker(
    workspace_alias: String,
    workspace_root: &Path,
    mount_mode: MountMode,
    writes_paused: bool,
    req: ShellRunRequest,
    worker: Option<&WarmShellWorker>,
) -> Result<ExecRunResponse, PcError> {
    run_shell_with_options(
        workspace_alias,
        workspace_root,
        mount_mode,
        writes_paused,
        req,
        &[],
        None,
        worker,
    )
}

/// Executes a foreground shell command with optional custom environment overrides, custom shell
/// binary, and warm persistent worker.
#[allow(clippy::too_many_arguments)]
pub fn run_shell_with_options(
    workspace_alias: String,
    workspace_root: &Path,
    mount_mode: MountMode,
    writes_paused: bool,
    req: ShellRunRequest,
    custom_env: &[(&str, &str)],
    custom_shell: Option<&str>,
    worker: Option<&WarmShellWorker>,
) -> Result<ExecRunResponse, PcError> {
    validate_shell_policy(req.profile, writes_paused, mount_mode, &workspace_alias)?;
    validate_shell_command(&req.command)?;
    let workdir = resolve_shell_cwd(workspace_root, req.cwd.as_deref())?;

    let clamped_timeout = req
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let clamped_budget = req
        .max_output_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .clamp(256, MAX_CALLER_OUTPUT_BYTES);

    let started = Instant::now();

    if !req.background
        && is_warm_shell_eligible(&req.command, clamped_timeout, custom_env, custom_shell)
    {
        if let Some(warm_worker) = worker {
            match warm_worker.execute(&req.command, &workdir, clamped_timeout)? {
                WarmShellOutcome::Completed {
                    exit_code,
                    raw_stdout,
                    dropped_stdout,
                    raw_stderr,
                    dropped_stderr,
                } => {
                    let stdout_str = String::from_utf8_lossy(&raw_stdout);
                    let stderr_str = String::from_utf8_lossy(&raw_stderr);
                    let compact_out = compact_output(
                        &redact_secrets(&stdout_str),
                        clamped_budget,
                        dropped_stdout,
                    );
                    let compact_err = compact_output(
                        &redact_secrets(&stderr_str),
                        clamped_budget,
                        dropped_stderr,
                    );
                    return Ok(ExecRunResponse {
                        workspace: workspace_alias,
                        program: "sh".to_owned(),
                        job_id: None,
                        exit_code: Some(exit_code),
                        timed_out: false,
                        duration_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        stdout: compact_out.text,
                        stderr: compact_err.text,
                        truncated: compact_out.truncated || compact_err.truncated,
                    });
                }
                WarmShellOutcome::TimedOut => {
                    return Ok(ExecRunResponse {
                        workspace: workspace_alias,
                        program: "sh".to_owned(),
                        job_id: None,
                        exit_code: None,
                        timed_out: true,
                        duration_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        stdout: String::new(),
                        stderr: String::new(),
                        truncated: false,
                    });
                }
                WarmShellOutcome::FallbackToOneShot => {}
            }
        }
    }

    let cmd = build_shell_command_with_options(&req.command, &workdir, custom_env, custom_shell);
    let outcome = execute_bounded_command(cmd, clamped_timeout, clamped_budget)?;
    let program = custom_shell.unwrap_or("bash").to_owned();

    Ok(ExecRunResponse {
        workspace: workspace_alias,
        program,
        job_id: None,
        exit_code: outcome.exit_code,
        timed_out: outcome.timed_out,
        duration_ms: outcome.duration_ms,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        truncated: outcome.truncated,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn shell_run_request_defaults_to_elevated_profile() {
        let req: ShellRunRequest = serde_json::from_str(r#"{"command": "echo hi"}"#).unwrap();
        assert_eq!(req.profile, SecurityProfile::Elevated);
        assert!(!req.background);
        assert!(req.workspace.is_none());
        assert!(req.cwd.is_none());
        assert!(req.timeout_secs.is_none());
        assert!(req.max_output_bytes.is_none());
    }

    #[test]
    fn validate_shell_policy_enforces_standard_unpaused_rw() {
        // ReadOnly profile is rejected
        assert!(matches!(
            validate_shell_policy(
                SecurityProfile::ReadOnly,
                false,
                MountMode::ReadWrite,
                "main"
            ),
            Err(PcError::Forbidden(_))
        ));

        // Standard + unpaused + ReadWrite succeeds
        assert!(validate_shell_policy(
            SecurityProfile::Standard,
            false,
            MountMode::ReadWrite,
            "main"
        )
        .is_ok());

        // writes_paused returns Locked
        assert!(matches!(
            validate_shell_policy(
                SecurityProfile::Standard,
                true,
                MountMode::ReadWrite,
                "main"
            ),
            Err(PcError::Locked(_))
        ));

        // ReadOnly workspace mount returns Forbidden
        assert!(matches!(
            validate_shell_policy(
                SecurityProfile::Standard,
                false,
                MountMode::ReadOnly,
                "main"
            ),
            Err(PcError::Forbidden(_))
        ));

        // Elevated + unpaused + ReadWrite succeeds
        assert!(validate_shell_policy(
            SecurityProfile::Elevated,
            false,
            MountMode::ReadWrite,
            "main"
        )
        .is_ok());
    }

    #[test]
    fn resolve_shell_cwd_allows_subdirs_and_rejects_escapes() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let sub = dir.path().join("nested").join("dir");
        std::fs::create_dir_all(&sub).unwrap();
        let file_path = dir.path().join("file.txt");
        std::fs::write(&file_path, "hello").unwrap();

        let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
        let canonical_sub = std::fs::canonicalize(&sub).unwrap();

        assert_eq!(resolve_shell_cwd(dir.path(), None).unwrap(), canonical_root);
        assert_eq!(
            resolve_shell_cwd(dir.path(), Some(".")).unwrap(),
            canonical_root
        );
        assert_eq!(
            resolve_shell_cwd(dir.path(), Some("nested/dir")).unwrap(),
            canonical_sub
        );
        assert_eq!(
            resolve_shell_cwd(dir.path(), Some(canonical_sub.to_str().unwrap())).unwrap(),
            canonical_sub
        );

        // Parent traversal is rejected
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("../outside")),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("nested/../../outside")),
            Err(PcError::Forbidden(_))
        ));

        // Absolute path outside workspace is rejected
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("/etc")),
            Err(PcError::Forbidden(_))
        ));
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("/nonexistent_outside_dir_pc")),
            Err(PcError::Forbidden(_))
        ));

        // Missing relative dir returns NotFound; regular file returns InvalidInput
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("does_not_exist")),
            Err(PcError::NotFound(_))
        ));
        assert!(matches!(
            resolve_shell_cwd(dir.path(), Some("file.txt")),
            Err(PcError::InvalidInput(_))
        ));
    }

    #[test]
    fn build_shell_command_runs_bash_pipeline_in_workdir() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let sub = dir.path().join("work");
        std::fs::create_dir_all(&sub).unwrap();
        let resolved = resolve_shell_cwd(dir.path(), Some("work")).unwrap();

        let cmd = build_shell_command("pwd && echo hello | tr a-z A-Z", &resolved);
        let outcome = execute_bounded_command(cmd, 10, 4096).unwrap();

        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.stdout.contains("HELLO"));
        assert!(outcome.stdout.contains(resolved.to_str().unwrap()));
    }

    #[test]
    fn nofork_safety_allows_simple_commands_and_isolates_state_mutators() {
        assert!(is_nofork_safe("echo hello"));
        assert!(is_nofork_safe("echo hello_warm && echo warn_msg >&2"));
        assert!(is_nofork_safe("pwd && printf '%s' \"${PC_LEAK_CHECK:-clean}\""));
        assert!(is_nofork_safe("git status --porcelain=v1"));
        assert!(is_nofork_safe("./run_check.sh 2>&1"));
        assert!(is_nofork_safe("echo 'do not exit or cd & stay safe'"));

        assert!(!is_nofork_safe("cd sub && pwd"));
        assert!(!is_nofork_safe("export FOO=bar"));
        assert!(!is_nofork_safe("unset FOO"));
        assert!(!is_nofork_safe("set -e && echo hi"));
        assert!(!is_nofork_safe("echo hi; exit 42"));
        assert!(!is_nofork_safe("exec echo hi"));
        assert!(!is_nofork_safe("trap '' INT"));
        assert!(!is_nofork_safe("alias ll='ls -la'"));
        assert!(!is_nofork_safe("unalias ll"));
        assert!(!is_nofork_safe("umask 027"));
        assert!(!is_nofork_safe("shift"));
        assert!(!is_nofork_safe("return 1"));
        assert!(!is_nofork_safe("eval 'echo hi'"));
        assert!(!is_nofork_safe("source ./env.sh"));
        assert!(!is_nofork_safe(". ./env.sh"));
        assert!(!is_nofork_safe("foo() { echo hi; }"));
        assert!(!is_nofork_safe("sleep 1 & echo hi"));
        assert!(!is_nofork_safe("FOO=bar"));
        assert!(!is_nofork_safe("if true; then exit 1; fi"));
        assert!(!is_nofork_safe("echo \"unclosed"));
    }

    #[test]
    fn warm_shell_eligibility_filters_env_timeout_and_daemons() {
        assert!(is_warm_shell_eligible("echo hi && pwd", 10, &[], None));
        assert!(is_warm_shell_eligible("cd sub && exit 42", 30, &[], None));
        assert!(!is_warm_shell_eligible("echo hi", 31, &[], None));
        assert!(!is_warm_shell_eligible(
            "echo hi",
            10,
            &[("FOO", "BAR")],
            None
        ));
        assert!(!is_warm_shell_eligible("echo hi", 10, &[], Some("zsh")));
        assert!(!is_warm_shell_eligible("sleep 10 &", 10, &[], None));
        assert!(!is_warm_shell_eligible("nohup sleep 10", 10, &[], None));
    }

    #[test]
    fn warm_shell_worker_isolates_state_propagates_exit_codes_and_recovers_from_timeout() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let canonical_root = std::fs::canonicalize(dir.path()).unwrap();
        let canonical_sub = std::fs::canonicalize(&sub).unwrap();
        let worker = WarmShellWorker::new();

        // 1. Consecutive call #1: captures both stdout and stderr cleanly.
        let r1 = run_shell_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "echo hello_warm && echo warn_msg >&2".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert!(!r1.timed_out);
        assert_eq!(r1.exit_code, Some(0));
        assert_eq!(r1.stdout, "hello_warm\n");
        assert_eq!(r1.stderr, "warn_msg\n");

        // 2. Call #2 mutates cwd, exports env var, enables set -e, and exits with 42.
        let r2 = run_shell_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "cd sub && export PC_LEAK_CHECK=leaked && set -e && exit 42".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert!(!r2.timed_out);
        assert_eq!(r2.exit_code, Some(42));

        // 3. Call #3 verifies neither cd, export, set -e, nor exit 42 leaked into the worker.
        let r3 = run_shell_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "pwd && printf '%s' \"${PC_LEAK_CHECK:-clean}\"".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert!(!r3.timed_out);
        assert_eq!(r3.exit_code, Some(0));
        assert_eq!(r3.stdout, format!("{}\nclean", canonical_root.display()));

        // 4. Call #4 hits wall-clock timeout and terminates the worker cleanly.
        let r4 = run_shell_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "sleep 5".to_owned(),
                cwd: None,
                timeout_secs: Some(1),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert!(r4.timed_out);
        assert_eq!(r4.exit_code, None);

        // 5. Call #5 transparently spawns a fresh warm worker in subdir after timeout recovery.
        let r5 = run_shell_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "pwd && echo recovered".to_owned(),
                cwd: Some("sub".to_owned()),
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert!(!r5.timed_out);
        assert_eq!(r5.exit_code, Some(0));
        assert_eq!(
            r5.stdout,
            format!("{}\nrecovered\n", canonical_sub.display())
        );

        // 6. Custom env override transparently falls back to one-shot execution.
        let r6 = run_shell_with_options(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            ShellRunRequest {
                workspace: None,
                command: "printf '%s' \"$PC_CUSTOM_ENV_TEST\"".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                background: false,
                profile: SecurityProfile::Elevated,
            },
            &[("PC_CUSTOM_ENV_TEST", "oneshot_ok")],
            None,
            Some(&worker),
        )
        .unwrap();
        assert!(!r6.timed_out);
        assert_eq!(r6.exit_code, Some(0));
        assert_eq!(r6.stdout, "oneshot_ok");
    }
}
