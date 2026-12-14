#![forbid(unsafe_code)]

pub mod git;
pub mod jobs;
pub mod python_and_git;
pub mod runner;
pub mod shell;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use pc_core::{PcError, PcState, WorkspaceMount};

pub use git::{GitCommandOutput, GitDiffRequest, GitLogRequest, GitStatusRequest};
pub use jobs::{
    ExecManageAction, ExecManageRequest, ExecManageResponse, JobMonitorEntry, JobPollResult,
    JobRegistry, JobStatus, JobSummary,
};
pub use python_and_git::{GitRequest, PythonRunRequest, WarmPythonWorker};
pub use runner::{
    CompactedOutput, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_SECS, ExecRunRequest,
    ExecRunResponse, compact_output, redact_secrets,
};
pub use shell::ShellRunRequest;

use jobs::SyncSemaphore;

/// Default upper bound on concurrent subprocesses managed by `ExecEngine`.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;

/// Zero-trust execution engine providing bounded concurrency, hardened read-only git,
/// allowlisted shell-free command execution, ergonomic shell execution,
/// a warm persistent Python worker, and a bounded background job registry.
#[derive(Debug)]
pub struct ExecEngine {
    state: Arc<PcState>,
    semaphore: Arc<SyncSemaphore>,
    jobs: Arc<JobRegistry>,
    python_worker: WarmPythonWorker,
}

impl ExecEngine {
    /// Creates a new `ExecEngine` with default bounded concurrency (`DEFAULT_MAX_CONCURRENCY`).
    pub fn new(state: Arc<PcState>) -> Self {
        Self::with_max_concurrency(state, DEFAULT_MAX_CONCURRENCY)
    }

    /// Creates a new `ExecEngine` with an explicit concurrency bound.
    pub fn with_max_concurrency(state: Arc<PcState>, max_concurrent: usize) -> Self {
        Self {
            state,
            semaphore: Arc::new(SyncSemaphore::new(max_concurrent.max(1))),
            jobs: Arc::new(JobRegistry::new()),
            python_worker: WarmPythonWorker::new(),
        }
    }

    /// Resolves a workspace mount by optional alias and validates that its directory exists.
    fn resolve_workspace(&self, workspace_alias: Option<&str>) -> Result<WorkspaceMount, PcError> {
        let cfg = self.state.config.load();
        let mount = match workspace_alias {
            Some(alias) => cfg
                .workspaces
                .iter()
                .find(|m| m.alias == alias)
                .cloned()
                .ok_or_else(|| {
                    PcError::NotFound(format!("workspace alias '{alias}' not found"))
                })?,
            None => cfg.workspaces.first().cloned().ok_or_else(|| {
                PcError::NotFound("no workspaces are configured".to_owned())
            })?,
        };

        if !mount.path.is_dir() {
            return Err(PcError::NotFound(format!(
                "workspace '{}' directory does not exist",
                mount.alias
            )));
        }

        Ok(mount)
    }

    /// Hardened read-only `git status` (remains allowed when `writes_paused` is true).
    pub fn git_status(&self, req: GitStatusRequest) -> Result<GitCommandOutput, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let args = git::build_git_status_args(&req)?;
        let _permit = self.semaphore.acquire_owned();

        git::run_hardened_git(mount.alias, "status", args, &mount.path, req.max_bytes)
    }

    /// Hardened read-only `git diff` (remains allowed when `writes_paused` is true).
    pub fn git_diff(&self, req: GitDiffRequest) -> Result<GitCommandOutput, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let args = git::build_git_diff_args(&req)?;
        let _permit = self.semaphore.acquire_owned();

        git::run_hardened_git(mount.alias, "diff", args, &mount.path, req.max_bytes)
    }

    /// Hardened read-only `git log` (remains allowed when `writes_paused` is true).
    pub fn git_log(&self, req: GitLogRequest) -> Result<GitCommandOutput, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let args = git::build_git_log_args(&req)?;
        let _permit = self.semaphore.acquire_owned();

        git::run_hardened_git(mount.alias, "log", args, &mount.path, req.max_bytes)
    }

    /// Allowlisted, shell-free command execution (foreground or tracked background job).
    pub fn exec_run(&self, req: ExecRunRequest) -> Result<ExecRunResponse, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let writes_paused = self.state.writes_paused.load(Ordering::Acquire);

        runner::validate_exec_policy(
            req.profile,
            req.mutating,
            writes_paused,
            mount.mode,
            &mount.alias,
        )?;

        let cfg = self.state.config.load();
        runner::validate_program_allowlist(
            &req.program,
            &req.args,
            &cfg.exec_allowlist,
            req.profile,
        )?;

        let workdir = shell::resolve_shell_cwd(&mount.path, req.cwd.as_deref())?;
        let cmd = runner::build_safe_command(&req.program, &req.args, &workdir);

        if req.background {
            let permit = self.semaphore.try_acquire_owned().ok_or_else(|| {
                PcError::RateLimited(
                    "execution concurrency limit reached; retry or cancel an active job".to_owned(),
                )
            })?;

            let summary = self.jobs.spawn_job(
                mount.alias.clone(),
                req.program.clone(),
                cmd,
                req.timeout_secs,
                permit,
            )?;

            return Ok(ExecRunResponse {
                workspace: mount.alias,
                program: req.program,
                job_id: Some(summary.job_id),
                exit_code: None,
                timed_out: false,
                duration_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
            });
        }

        let _permit = self.semaphore.acquire_owned();

        let timeout = req.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
        let budget = req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        let outcome = runner::execute_bounded_command(cmd, timeout, budget)?;

        Ok(ExecRunResponse {
            workspace: mount.alias,
            program: req.program,
            job_id: None,
            exit_code: outcome.exit_code,
            timed_out: outcome.timed_out,
            duration_ms: outcome.duration_ms,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            truncated: outcome.truncated,
        })
    }

    /// Ergonomic shell command execution via `bash -c` (requires `Standard` or higher security profile).
    pub fn shell_run(&self, req: ShellRunRequest) -> Result<ExecRunResponse, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let writes_paused = self.state.writes_paused.load(Ordering::Acquire);

        shell::validate_shell_policy(req.profile, writes_paused, mount.mode, &mount.alias)?;
        shell::validate_shell_command(&req.command)?;

        let workdir = shell::resolve_shell_cwd(&mount.path, req.cwd.as_deref())?;
        let cmd = shell::build_shell_command(&req.command, &workdir);

        if req.background {
            let permit = self.semaphore.try_acquire_owned().ok_or_else(|| {
                PcError::RateLimited(
                    "execution concurrency limit reached; retry or cancel an active job".to_owned(),
                )
            })?;

            let summary = self.jobs.spawn_job(
                mount.alias.clone(),
                "bash".to_owned(),
                cmd,
                req.timeout_secs,
                permit,
            )?;

            return Ok(ExecRunResponse {
                workspace: mount.alias,
                program: "bash".to_owned(),
                job_id: Some(summary.job_id),
                exit_code: None,
                timed_out: false,
                duration_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
            });
        }

        let _permit = self.semaphore.acquire_owned();

        let _ = cmd;
        shell::run_shell(mount.alias, &mount.path, mount.mode, writes_paused, req)
    }

    /// Unified real `git` tool (read-only subcommands allowed at ReadOnly; mutating commands require Standard+ and RW mount).
    pub fn git_run(&self, req: GitRequest) -> Result<ExecRunResponse, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let writes_paused = self.state.writes_paused.load(Ordering::Acquire);
        let readonly = python_and_git::validate_git_request(
            &req,
            writes_paused,
            mount.mode,
            &mount.alias,
        )?;
        let workdir = shell::resolve_shell_cwd(&mount.path, req.cwd.as_deref())?;

        let _permit = self.semaphore.acquire_owned();

        if readonly && req.args.first().map(String::as_str) == Some("status") {
            let out = git::run_hardened_git(
                mount.alias,
                "status",
                req.args,
                &workdir,
                req.max_bytes,
            )?;
            return Ok(ExecRunResponse {
                workspace: out.workspace,
                program: "git".to_owned(),
                job_id: None,
                exit_code: out.exit_code,
                timed_out: out.timed_out,
                duration_ms: out.duration_ms,
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated,
            });
        }

        let cmd = python_and_git::build_git_command(&req.args, &workdir, readonly);

        let timeout = req.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
        let budget = req.max_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        let outcome = runner::execute_bounded_command(cmd, timeout, budget)?;

        Ok(ExecRunResponse {
            workspace: mount.alias,
            program: "git".to_owned(),
            job_id: None,
            exit_code: outcome.exit_code,
            timed_out: outcome.timed_out,
            duration_ms: outcome.duration_ms,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            truncated: outcome.truncated,
        })
    }

    /// Executes a multi-line Python script via the warm persistent Python worker
    /// (auto-detecting `.venv` and falling back to one-shot `python3 -` if needed).
    pub fn python_run(&self, req: PythonRunRequest) -> Result<ExecRunResponse, PcError> {
        let mount = self.resolve_workspace(req.workspace.as_deref())?;
        let writes_paused = self.state.writes_paused.load(Ordering::Acquire);
        let _permit = self.semaphore.acquire_owned();

        python_and_git::execute_python_script_with_worker(
            mount.alias,
            &mount.path,
            mount.mode,
            writes_paused,
            req,
            Some(&self.python_worker),
        )
    }

    /// Manages background jobs (`list`, `poll` with monotonic byte offsets, `cancel`).
    pub fn exec_manage(&self, req: ExecManageRequest) -> Result<ExecManageResponse, PcError> {
        self.jobs.manage(req)
    }

    /// Returns live monitoring snapshots for all tracked background jobs
    /// (`Running` jobs first, then newest started first).
    pub fn snapshot_jobs(&self, tail_bytes: usize) -> Vec<JobMonitorEntry> {
        self.jobs.snapshot_jobs(tail_bytes)
    }

    /// Requests graceful cancellation of a tracked background job by ID.
    pub fn cancel_job(&self, job_id: &str) -> Result<JobSummary, PcError> {
        self.jobs.cancel(job_id)
    }
}
