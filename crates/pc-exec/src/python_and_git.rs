use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use pc_core::{MountMode, PcError, SecurityProfile};
use serde::{Deserialize, Serialize};

use crate::ExecRunResponse;
use crate::runner::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_SECS, MAX_CALLER_OUTPUT_BYTES, MAX_CAPTURE_BYTES,
    MAX_TIMEOUT_SECS, compact_output, drain_nonblocking_bounded, redact_secrets,
    remaining_timeout_ms,
};
use crate::shell::{resolve_shell_cwd, validate_shell_policy};

const READONLY_GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "ls-tree",
    "describe",
    "blame",
    "shortlog",
    "grep",
    "cat-file",
    "rev-list",
    "merge-base",
    "for-each-ref",
];

const PYTHON_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "USER",
    "SHELL",
    "VIRTUAL_ENV",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// Hard upper bound on a single JSON response line read from the warm Python worker.
const MAX_WORKER_LINE_BYTES: usize = MAX_CAPTURE_BYTES * 6 + 64 * 1024;

/// Inline persistent Python worker loop communicating via compact JSON lines over stdin/stdout.
const WARM_PYTHON_WORKER_SCRIPT: &str = r#"import io, json, os, sys, traceback
_MAX = 2097152
_in, _out, _err = sys.stdin, sys.stdout, sys.stderr
while True:
    _line = _in.readline()
    if not _line:
        break
    _req = json.loads(_line)
    _bo = io.StringIO()
    _be = io.StringIO()
    _code = 0
    _ns = {"__name__": "__main__"}
    sys.argv = ["-"]
    sys.stdin = io.StringIO("")
    sys.stdout = _bo
    sys.stderr = _be
    try:
        os.chdir(_req["cwd"])
        exec(compile(_req["code"], "<pc>", "exec"), _ns)
    except SystemExit as _e:
        if _e.code is None:
            _code = 0
        elif isinstance(_e.code, int):
            _code = int(_e.code)
        else:
            _be.write(str(_e.code) + "\n")
            _code = 1
    except BaseException:
        traceback.print_exc(file=_be)
        _code = 1
    finally:
        sys.stdin, sys.stdout, sys.stderr = _in, _out, _err
    _so = _bo.getvalue()
    _se = _be.getvalue()
    _tr = False
    if len(_so) > _MAX:
        _so = _so[:_MAX]
        _tr = True
    if len(_se) > _MAX:
        _se = _se[:_MAX]
        _tr = True
    _out.write(json.dumps({"exit_code": _code, "stdout": _so, "stderr": _se, "truncated": _tr}, separators=(",", ":")) + "\n")
    _out.flush()
"#;

fn default_elevated_profile() -> SecurityProfile {
    SecurityProfile::Elevated
}

#[derive(Debug)]
struct WarmPythonProcess {
    python_bin: PathBuf,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for WarmPythonProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Thread-safe, lazily spawned persistent Python worker that amortizes interpreter startup
/// across `python_run` invocations.
#[derive(Debug, Clone, Default)]
pub struct WarmPythonWorker {
    inner: Arc<Mutex<Option<WarmPythonProcess>>>,
}

#[derive(Serialize)]
struct WorkerRequest<'a> {
    code: &'a str,
    cwd: &'a str,
}

#[derive(Deserialize)]
struct WorkerResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
    #[serde(default)]
    truncated: bool,
}

enum RoundTripError {
    Io,
    Protocol,
    TimedOut,
}

enum WarmExecOutcome {
    Completed {
        exit_code: i32,
        stdout: String,
        stderr: String,
        truncated: bool,
    },
    TimedOut,
    FallbackToOneShot,
}

impl WarmPythonWorker {
    /// Creates a new `WarmPythonWorker` (spawns lazily on the first `python_run` call).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    fn execute(
        &self,
        python_bin: &Path,
        workdir: &Path,
        code: &str,
        timeout_secs: u64,
    ) -> Result<WarmExecOutcome, PcError> {
        let mut guard = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(err)) => err.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(WarmExecOutcome::FallbackToOneShot),
        };

        let Some(cwd_str) = workdir.to_str() else {
            return Ok(WarmExecOutcome::FallbackToOneShot);
        };

        let mut req_line = serde_json::to_string(&WorkerRequest { code, cwd: cwd_str })
            .map_err(|err| PcError::Internal(format!("failed to encode python request: {err}")))?;
        req_line.push('\n');
        let req_bytes = req_line.as_bytes();

        let needs_evict = match guard.as_mut() {
            Some(proc) => {
                proc.python_bin != python_bin || !matches!(proc.child.try_wait(), Ok(None))
            }
            None => false,
        };
        if needs_evict {
            drop(guard.take());
        }

        let mut reused = guard.is_some();

        for attempt in 0..2 {
            if guard.is_none() {
                let spawned = spawn_warm_python_process(python_bin, workdir)?;
                *guard = Some(spawned);
                reused = false;
            }

            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            let round_trip_res = if let Some(proc) = guard.as_mut() {
                worker_round_trip(proc, req_bytes, deadline)
            } else {
                return Ok(WarmExecOutcome::FallbackToOneShot);
            };

            match round_trip_res {
                Ok(resp) => {
                    return Ok(WarmExecOutcome::Completed {
                        exit_code: resp.exit_code,
                        stdout: resp.stdout,
                        stderr: resp.stderr,
                        truncated: resp.truncated,
                    });
                }
                Err(RoundTripError::TimedOut) => {
                    drop(guard.take());
                    return Ok(WarmExecOutcome::TimedOut);
                }
                Err(err) => {
                    drop(guard.take());
                    if attempt == 0 && reused && matches!(err, RoundTripError::Io) {
                        continue;
                    }
                    return Ok(WarmExecOutcome::FallbackToOneShot);
                }
            }
        }

        Ok(WarmExecOutcome::FallbackToOneShot)
    }
}

fn spawn_warm_python_process(
    python_bin: &Path,
    workdir: &Path,
) -> Result<WarmPythonProcess, PcError> {
    let mut cmd = Command::new(python_bin);
    cmd.args(["-u", "-c", WARM_PYTHON_WORKER_SCRIPT]);
    cmd.env_clear();
    for key in PYTHON_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("PYTHONUNBUFFERED", "1");
    cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    cmd.current_dir(workdir);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|err| PcError::Internal(format!("failed to spawn python interpreter: {err}")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| PcError::Internal("failed to capture python stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PcError::Internal("failed to capture python stdout".to_owned()))?;

    pc_metal::epoll_rt::set_nonblocking(stdout.as_raw_fd(), true).map_err(|err| {
        let _ = child.kill();
        let _ = child.wait();
        PcError::Internal(format!("failed to set python stdout nonblocking: {err}"))
    })?;

    Ok(WarmPythonProcess {
        python_bin: python_bin.to_path_buf(),
        child,
        stdin,
        stdout: BufReader::new(stdout),
    })
}

fn worker_round_trip(
    proc: &mut WarmPythonProcess,
    req_bytes: &[u8],
    deadline: Instant,
) -> Result<WorkerResponse, RoundTripError> {
    proc.stdin
        .write_all(req_bytes)
        .map_err(|_| RoundTripError::Io)?;
    proc.stdin.flush().map_err(|_| RoundTripError::Io)?;

    let Some(line) = read_bounded_line(&mut proc.stdout, MAX_WORKER_LINE_BYTES, deadline)? else {
        return Err(RoundTripError::Io);
    };

    serde_json::from_slice::<WorkerResponse>(&line).map_err(|_| RoundTripError::Protocol)
}

fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, RoundTripError> {
    let mut out = Vec::new();
    let fd: RawFd = reader.get_ref().as_raw_fd();

    loop {
        match reader.fill_buf() {
            Ok(available) => {
                if available.is_empty() {
                    if out.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(out));
                }
                if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                    let take = pos + 1;
                    if out.len().saturating_add(take) > max_bytes {
                        return Err(RoundTripError::Protocol);
                    }
                    out.extend_from_slice(&available[..take]);
                    reader.consume(take);
                    return Ok(Some(out));
                }
                let len = available.len();
                if out.len().saturating_add(len) > max_bytes {
                    return Err(RoundTripError::Protocol);
                }
                out.extend_from_slice(available);
                reader.consume(len);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let Some(rem_ms) = remaining_timeout_ms(deadline) else {
                    return Err(RoundTripError::TimedOut);
                };
                match pc_metal::epoll_rt::poll_two_fds(Some(fd), None, rem_ms) {
                    Ok((true, _)) => continue,
                    Ok((false, _)) => {
                        if Instant::now() >= deadline {
                            return Err(RoundTripError::TimedOut);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(RoundTripError::Io),
                }
            }
            Err(_) => return Err(RoundTripError::Io),
        }
    }
}

/// Request payload for the unified `git` tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitRequest {
    /// Optional workspace mount alias. Uses the default workspace if omitted.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Git arguments passed directly without a shell (e.g. `["status", "--short"]` or `["commit", "-m", "fix"]`).
    pub args: Vec<String>,
    /// Optional relative subdirectory inside the workspace.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional timeout in seconds (clamped to `1..=MAX_TIMEOUT_SECS`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional output byte budget per stream.
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// Effective security profile injected by the MCP dispatcher.
    #[serde(default = "default_elevated_profile")]
    pub profile: SecurityProfile,
}

/// Request payload for the ergonomic `python_run` tool (pipes script directly to `python3 -` stdin).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonRunRequest {
    /// Optional workspace mount alias. Uses the default workspace if omitted.
    #[serde(default)]
    pub workspace: Option<String>,
    /// Full Python source code to execute (supports multi-line scripts, quotes, regex without bash escaping).
    pub code: String,
    /// Optional relative subdirectory inside the workspace.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional wall-clock timeout in seconds (clamped to `1..=MAX_TIMEOUT_SECS`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional output byte budget per stream.
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Effective security profile injected by the MCP dispatcher.
    #[serde(default = "default_elevated_profile")]
    pub profile: SecurityProfile,
}

/// Returns `true` when `args` starts with a strictly read-only git subcommand.
#[must_use]
pub fn is_readonly_git_call(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    if first.starts_with('-') {
        return false;
    }
    READONLY_GIT_SUBCOMMANDS.contains(&first.as_str())
}

/// Validates git arguments and enforces read-only vs mutating policy.
pub fn validate_git_request(
    req: &GitRequest,
    writes_paused: bool,
    mount_mode: MountMode,
    workspace_alias: &str,
) -> Result<bool, PcError> {
    if req.args.is_empty() {
        return Err(PcError::InvalidInput(
            "git args must not be empty (e.g. [\"status\"])".to_owned(),
        ));
    }
    for (idx, arg) in req.args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(PcError::InvalidInput(format!(
                "git arg at index {idx} contains a NUL byte"
            )));
        }
    }

    let readonly = is_readonly_git_call(&req.args);
    if !readonly {
        if req.profile < SecurityProfile::Standard {
            return Err(PcError::Forbidden(
                "mutating git commands require at least Standard security profile".to_owned(),
            ));
        }
        if writes_paused {
            return Err(PcError::Locked(
                "writes are currently paused; mutating git command is blocked".to_owned(),
            ));
        }
        if mount_mode == MountMode::ReadOnly {
            return Err(PcError::Forbidden(format!(
                "workspace '{workspace_alias}' is mounted read-only; mutating git command is blocked"
            )));
        }
    }

    Ok(readonly)
}

/// Builds a `git` command in `workdir`, adding read-only safety hardening when `readonly` is true.
pub fn build_git_command(args: &[String], workdir: &Path, readonly: bool) -> Command {
    let mut cmd = Command::new("git");
    if readonly {
        cmd.args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.ext.allow=never",
            "--no-pager",
        ]);
    } else {
        cmd.arg("--no-pager");
    }
    cmd.args(args);
    cmd.env_clear();
    for key in PYTHON_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.current_dir(workdir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd
}

/// Resolves the best Python interpreter for `workdir` / `workspace_root`, preferring a local `.venv`.
#[must_use]
pub fn resolve_python_bin(workdir: &Path, workspace_root: &Path) -> PathBuf {
    let candidates = [
        workdir.join(".venv").join("bin").join("python"),
        workdir.join(".venv").join("bin").join("python3"),
        workdir.join("venv").join("bin").join("python"),
        workspace_root.join(".venv").join("bin").join("python"),
        workspace_root.join(".venv").join("bin").join("python3"),
        workspace_root.join("venv").join("bin").join("python"),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("python3")
}

/// Executes a multi-line Python script via one-shot `stdin` (`<python> -`) with zero bash escaping.
pub fn execute_python_script(
    workspace_alias: String,
    workspace_root: &Path,
    mount_mode: MountMode,
    writes_paused: bool,
    req: PythonRunRequest,
) -> Result<ExecRunResponse, PcError> {
    execute_python_script_with_worker(
        workspace_alias,
        workspace_root,
        mount_mode,
        writes_paused,
        req,
        None,
    )
}

/// Executes a multi-line Python script, using `worker` when supplied (and falling back to one-shot
/// `<python> -` if the warm worker encounters a protocol error or non-UTF-8 cwd).
pub fn execute_python_script_with_worker(
    workspace_alias: String,
    workspace_root: &Path,
    mount_mode: MountMode,
    writes_paused: bool,
    req: PythonRunRequest,
    worker: Option<&WarmPythonWorker>,
) -> Result<ExecRunResponse, PcError> {
    validate_shell_policy(req.profile, writes_paused, mount_mode, &workspace_alias)?;
    if req.code.trim().is_empty() {
        return Err(PcError::InvalidInput(
            "python_run code must not be empty".to_owned(),
        ));
    }
    if req.code.contains('\0') {
        return Err(PcError::InvalidInput(
            "python_run code must not contain NUL bytes".to_owned(),
        ));
    }

    let workdir = resolve_shell_cwd(workspace_root, req.cwd.as_deref())?;
    let py_bin = resolve_python_bin(&workdir, workspace_root);
    let program_label = py_bin.display().to_string();

    let timeout_secs = req
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let max_output_bytes = req
        .max_output_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .clamp(256, MAX_CALLER_OUTPUT_BYTES);

    let started = Instant::now();

    if let Some(warm_worker) = worker {
        match warm_worker.execute(&py_bin, &workdir, &req.code, timeout_secs)? {
            WarmExecOutcome::Completed {
                exit_code,
                stdout,
                stderr,
                truncated,
            } => {
                let compact_out = compact_output(&redact_secrets(&stdout), max_output_bytes, 0);
                let compact_err = compact_output(&redact_secrets(&stderr), max_output_bytes, 0);
                return Ok(ExecRunResponse {
                    workspace: workspace_alias,
                    program: program_label,
                    job_id: None,
                    exit_code: Some(exit_code),
                    timed_out: false,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    stdout: compact_out.text,
                    stderr: compact_err.text,
                    truncated: truncated || compact_out.truncated || compact_err.truncated,
                });
            }
            WarmExecOutcome::TimedOut => {
                return Ok(ExecRunResponse {
                    workspace: workspace_alias,
                    program: program_label,
                    job_id: None,
                    exit_code: None,
                    timed_out: true,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                });
            }
            WarmExecOutcome::FallbackToOneShot => {}
        }
    }

    execute_python_oneshot(
        workspace_alias,
        &workdir,
        &py_bin,
        program_label,
        req.code,
        timeout_secs,
        max_output_bytes,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_python_oneshot(
    workspace_alias: String,
    workdir: &Path,
    py_bin: &Path,
    program_label: String,
    code: String,
    timeout_secs: u64,
    max_output_bytes: usize,
    started: Instant,
) -> Result<ExecRunResponse, PcError> {
    let mut cmd = Command::new(py_bin);
    cmd.arg("-");
    cmd.env_clear();
    for key in PYTHON_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("PYTHONUNBUFFERED", "1");
    cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    cmd.current_dir(workdir);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| PcError::Internal(format!("failed to spawn python interpreter: {err}")))?;

    let stdin_writer_thread = if let Some(mut stdin) = child.stdin.take() {
        let code_bytes = code.into_bytes();
        if code_bytes.len() <= 32 * 1024 {
            let _ = stdin.write_all(&code_bytes);
            drop(stdin);
            None
        } else {
            std::thread::Builder::new()
                .name("pc-py-stdin".to_owned())
                .spawn(move || {
                    let _ = stdin.write_all(&code_bytes);
                })
                .ok()
        }
    } else {
        None
    };

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref pipe) = stdout_pipe {
        pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true).map_err(|err| {
            let _ = child.kill();
            let _ = child.wait();
            PcError::Internal(format!("failed to set python stdout nonblocking: {err}"))
        })?;
    }
    if let Some(ref pipe) = stderr_pipe {
        pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true).map_err(|err| {
            let _ = child.kill();
            let _ = child.wait();
            PcError::Internal(format!("failed to set python stderr nonblocking: {err}"))
        })?;
    }

    let deadline = started + Duration::from_secs(timeout_secs);
    let mut raw_out = Vec::new();
    let mut dropped_out: usize = 0;
    let mut raw_err = Vec::new();
    let mut dropped_err: usize = 0;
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
                            &mut raw_out,
                            &mut dropped_out,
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
                            &mut raw_err,
                            &mut dropped_err,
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
                    "failed polling python process pipes: {err}"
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
                        "failed waiting for python process: {err}"
                    )));
                }
            }
        }
    };

    if let Some(handle) = stdin_writer_thread {
        let _ = handle.join();
    }

    let compact_out = compact_output(
        &redact_secrets(&String::from_utf8_lossy(&raw_out)),
        max_output_bytes,
        dropped_out,
    );
    let compact_err = compact_output(
        &redact_secrets(&String::from_utf8_lossy(&raw_err)),
        max_output_bytes,
        dropped_err,
    );

    Ok(ExecRunResponse {
        workspace: workspace_alias,
        program: program_label,
        job_id: None,
        exit_code,
        timed_out,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        stdout: compact_out.text,
        stderr: compact_err.text,
        truncated: dropped_out > 0
            || dropped_err > 0
            || compact_out.truncated
            || compact_err.truncated,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn classifies_readonly_vs_mutating_git_subcommands() {
        assert!(is_readonly_git_call(&["status".to_owned()]));
        assert!(is_readonly_git_call(&[
            "diff".to_owned(),
            "--staged".to_owned()
        ]));
        assert!(is_readonly_git_call(&[
            "log".to_owned(),
            "-n".to_owned(),
            "5".to_owned()
        ]));
        assert!(!is_readonly_git_call(&[
            "commit".to_owned(),
            "-m".to_owned(),
            "msg".to_owned()
        ]));
        assert!(!is_readonly_git_call(&["push".to_owned()]));
        assert!(!is_readonly_git_call(&[]));
    }

    #[test]
    fn validates_git_policy_for_readonly_and_mutating() {
        let ro_req = GitRequest {
            workspace: None,
            args: vec!["status".to_owned()],
            cwd: None,
            timeout_secs: None,
            max_bytes: None,
            profile: SecurityProfile::ReadOnly,
        };
        assert_eq!(
            validate_git_request(&ro_req, true, MountMode::ReadOnly, "repo").unwrap(),
            true
        );

        let mut_req = GitRequest {
            workspace: None,
            args: vec!["commit".to_owned(), "-m".to_owned(), "hi".to_owned()],
            cwd: None,
            timeout_secs: None,
            max_bytes: None,
            profile: SecurityProfile::ReadOnly,
        };
        assert!(matches!(
            validate_git_request(&mut_req, false, MountMode::ReadWrite, "repo"),
            Err(PcError::Forbidden(_))
        ));
    }

    #[test]
    fn python_run_executes_multiline_script_with_quotes_and_regex() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let req = PythonRunRequest {
            workspace: None,
            code: "import json, re\ns = 'hello \"world\" $100'\nprint(json.dumps({'ok': bool(re.search(r'world', s)), 'len': len(s)}))\n".to_owned(),
            cwd: None,
            timeout_secs: Some(10),
            max_output_bytes: Some(4096),
            profile: SecurityProfile::Elevated,
        };
        let resp = execute_python_script(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            req,
        )
        .unwrap();

        assert_eq!(resp.exit_code, Some(0));
        assert!(!resp.timed_out);
        assert!(resp.stdout.contains("\"ok\": true"));
    }

    #[test]
    fn warm_python_worker_reuses_process_isolates_namespace_and_handles_errors() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let worker = WarmPythonWorker::new();

        // First call spawns the worker and sets a global variable.
        let r1 = execute_python_script_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            PythonRunRequest {
                workspace: None,
                code: "import os\nx = 42\nprint(os.getpid())\n".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert_eq!(r1.exit_code, Some(0));
        let pid1 = r1.stdout.trim().to_owned();

        // Second call reuses the same PID, switches cwd, and gets a fresh namespace.
        let r2 = execute_python_script_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            PythonRunRequest {
                workspace: None,
                code: "import os\nprint(os.getpid(), os.path.basename(os.getcwd()), 'x' in globals())\n".to_owned(),
                cwd: Some("sub".to_owned()),
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert_eq!(r2.exit_code, Some(0));
        assert_eq!(r2.stdout.trim(), format!("{pid1} sub False"));

        // SystemExit preserves exit code without killing the worker.
        let r3 = execute_python_script_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            PythonRunRequest {
                workspace: None,
                code: "import sys\nsys.exit(7)\n".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert_eq!(r3.exit_code, Some(7));

        // Unhandled exception formats traceback to stderr with exit_code=1.
        let r4 = execute_python_script_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            PythonRunRequest {
                workspace: None,
                code: "raise ValueError('boom')\n".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert_eq!(r4.exit_code, Some(1));
        assert!(r4.stderr.contains("ValueError: boom"));
    }

    #[test]
    fn warm_python_worker_falls_back_to_parallel_oneshot_when_busy() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let worker = Arc::new(WarmPythonWorker::new());

        // Pre-warm the worker so the first concurrent call acquires it immediately.
        let warm_resp = execute_python_script_with_worker(
            "test".to_owned(),
            dir.path(),
            MountMode::ReadWrite,
            false,
            PythonRunRequest {
                workspace: None,
                code: "print('ready')\n".to_owned(),
                cwd: None,
                timeout_secs: Some(10),
                max_output_bytes: Some(4096),
                profile: SecurityProfile::Elevated,
            },
            Some(&worker),
        )
        .unwrap();
        assert_eq!(warm_resp.exit_code, Some(0));

        let started = Instant::now();
        let mut handles = Vec::new();
        for idx in 0..3 {
            let worker_ref = Arc::clone(&worker);
            let root = dir.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                execute_python_script_with_worker(
                    "test".to_owned(),
                    &root,
                    MountMode::ReadWrite,
                    false,
                    PythonRunRequest {
                        workspace: None,
                        code: format!(
                            "import os, time\ntime.sleep(0.35)\nprint(f'{{os.getpid()}}:{idx}')\n"
                        ),
                        cwd: None,
                        timeout_secs: Some(10),
                        max_output_bytes: Some(4096),
                        profile: SecurityProfile::Elevated,
                    },
                    Some(&worker_ref),
                )
            }));
        }

        let mut pids = std::collections::HashSet::new();
        for handle in handles {
            let resp = handle.join().unwrap().unwrap();
            assert_eq!(resp.exit_code, Some(0));
            assert!(!resp.timed_out);
            let pid = resp.stdout.trim().split(':').next().unwrap().to_owned();
            pids.insert(pid);
        }

        let elapsed = started.elapsed();
        assert!(
            pids.len() >= 2,
            "expected concurrent calls to fan out to parallel one-shot python processes, got pids: {pids:?}"
        );
        assert!(
            elapsed < Duration::from_millis(950),
            "expected 3x 350ms python calls to execute in parallel (<950ms), took {elapsed:?}"
        );
    }
}
