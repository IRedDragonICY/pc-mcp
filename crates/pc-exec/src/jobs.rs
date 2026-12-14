use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use pc_core::PcError;
use serde::{Deserialize, Serialize};

use crate::runner::{
    DEFAULT_MAX_OUTPUT_BYTES, MAX_CALLER_OUTPUT_BYTES, compact_output, redact_secrets,
};

/// Default maximum number of tracked background jobs in the registry.
pub const DEFAULT_MAX_JOBS: usize = 32;

/// Maximum buffered bytes retained per stream (stdout/stderr) for a background job.
pub const MAX_JOB_STREAM_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum wall-clock duration for a background job (seconds).
pub const DEFAULT_BACKGROUND_TIMEOUT_SECS: u64 = 1800;

/// Hard upper limit on background job wall-clock duration (seconds).
pub const MAX_BACKGROUND_TIMEOUT_SECS: u64 = 3600;

/// Grace period after `SIGTERM` before escalating to `SIGKILL` during cancellation.
const CANCEL_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Maximum character length for a background job's human-readable command preview.
const MAX_COMMAND_PREVIEW_CHARS: usize = 160;

/// Pure-std bounded counting semaphore replacing `tokio::sync::Semaphore`.
#[derive(Debug)]
pub(crate) struct SyncSemaphore {
    state: Mutex<usize>,
    cvar: Condvar,
}

/// RAII concurrency permit released on drop.
#[derive(Debug)]
pub(crate) struct OwnedPermit {
    sem: Arc<SyncSemaphore>,
}

impl Drop for OwnedPermit {
    fn drop(&mut self) {
        let mut avail = self.sem.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.sem.cvar.notify_one();
    }
}

impl SyncSemaphore {
    pub(crate) fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(permits.max(1)),
            cvar: Condvar::new(),
        }
    }

    pub(crate) fn acquire_owned(self: &Arc<Self>) -> OwnedPermit {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            avail = self.cvar.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
        *avail -= 1;
        OwnedPermit {
            sem: Arc::clone(self),
        }
    }

    pub(crate) fn try_acquire_owned(self: &Arc<Self>) -> Option<OwnedPermit> {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *avail == 0 {
            return None;
        }
        *avail -= 1;
        Some(OwnedPermit {
            sem: Arc::clone(self),
        })
    }
}

/// Lifecycle status of a background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
}

impl JobStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Supported actions for `exec_manage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecManageAction {
    List,
    Poll,
    Cancel,
}

/// Request payload for `exec_manage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecManageRequest {
    pub action: ExecManageAction,
    #[serde(default)]
    pub job_id: Option<String>,
    /// Monotonic stdout byte offset to read from (used by `poll`).
    #[serde(default)]
    pub stdout_offset: u64,
    /// Monotonic stderr byte offset to read from (used by `poll`).
    #[serde(default)]
    pub stderr_offset: u64,
    /// Maximum bytes to return per stream on `poll`.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Concise metadata summary for a tracked background job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: String,
    pub workspace: String,
    pub program: String,
    pub status: JobStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
}

/// Live monitoring snapshot for a tracked background job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobMonitorEntry {
    pub job_id: String,
    pub workspace: String,
    pub program: String,
    pub command_preview: String,
    pub pid: Option<u32>,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub started_at: String,
    pub elapsed_ms: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub output_tail: String,
}

/// Incremental poll result using monotonic byte offsets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobPollResult {
    pub summary: JobSummary,
    pub stdout: String,
    pub stderr: String,
    pub next_stdout_offset: u64,
    pub next_stderr_offset: u64,
    pub stdout_skipped_bytes: u64,
    pub stderr_skipped_bytes: u64,
    pub truncated: bool,
}

/// Response payload for `exec_manage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecManageResponse {
    pub action: ExecManageAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jobs: Option<Vec<JobSummary>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poll: Option<JobPollResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancelled: Option<JobSummary>,
}

/// Bounded ring-like byte buffer tracking a monotonic byte offset for incremental polling.
#[derive(Debug)]
pub struct MonotonicLogBuffer {
    buf: VecDeque<u8>,
    base_offset: u64,
    total_bytes: u64,
    max_bytes: usize,
}

/// Result of reading a slice from `MonotonicLogBuffer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogReadChunk {
    pub bytes: Vec<u8>,
    pub next_offset: u64,
    pub skipped_bytes: u64,
}

impl MonotonicLogBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            base_offset: 0,
            total_bytes: 0,
            max_bytes: max_bytes.max(1024),
        }
    }

    /// Appends raw bytes, trimming the oldest bytes if the bounded buffer cap is exceeded.
    pub fn append(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));

        if data.len() >= self.max_bytes {
            self.buf.clear();
            let keep_start = data.len().saturating_sub(self.max_bytes);
            self.buf.extend(&data[keep_start..]);
            self.base_offset = self
                .total_bytes
                .saturating_sub(u64::try_from(self.buf.len()).unwrap_or(u64::MAX));
            return;
        }

        self.buf.extend(data);
        if self.buf.len() > self.max_bytes {
            let overflow = self.buf.len().saturating_sub(self.max_bytes);
            self.buf.drain(..overflow);
            self.base_offset = self
                .base_offset
                .saturating_add(u64::try_from(overflow).unwrap_or(u64::MAX));
        }
    }

    /// Reads up to `max_len` bytes starting at `requested_offset`.
    pub fn read_from(&self, requested_offset: u64, max_len: usize) -> LogReadChunk {
        let effective_offset = requested_offset.max(self.base_offset);
        let skipped_bytes = effective_offset.saturating_sub(requested_offset);

        if effective_offset >= self.total_bytes || max_len == 0 {
            return LogReadChunk {
                bytes: Vec::new(),
                next_offset: effective_offset.min(self.total_bytes),
                skipped_bytes,
            };
        }

        let rel_start = usize::try_from(effective_offset.saturating_sub(self.base_offset))
            .unwrap_or(self.buf.len());
        let available = self.buf.len().saturating_sub(rel_start);
        let take = available.min(max_len);

        let mut bytes = Vec::with_capacity(take);
        for b in self.buf.iter().skip(rel_start).take(take) {
            bytes.push(*b);
        }

        let next_offset = effective_offset
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));

        LogReadChunk {
            bytes,
            next_offset,
            skipped_bytes,
        }
    }

    /// Reads up to the last `max_len` bytes currently retained in the buffer.
    pub fn read_tail(&self, max_len: usize) -> Vec<u8> {
        if max_len == 0 || self.buf.is_empty() {
            return Vec::new();
        }
        let take = self.buf.len().min(max_len);
        let skip = self.buf.len().saturating_sub(take);
        let mut bytes = Vec::with_capacity(take);
        for b in self.buf.iter().skip(skip) {
            bytes.push(*b);
        }
        bytes
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

struct JobState {
    seq: u64,
    job_id: String,
    workspace: String,
    program: String,
    command_preview: String,
    pid: Option<u32>,
    status: JobStatus,
    exit_code: Option<i32>,
    started_at: String,
    finished_at: Option<String>,
    started_instant: Instant,
    finished_instant: Option<Instant>,
    stdout: MonotonicLogBuffer,
    stderr: MonotonicLogBuffer,
    cancel_flag: Arc<AtomicBool>,
}

impl std::fmt::Debug for JobState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobState")
            .field("job_id", &self.job_id)
            .field("workspace", &self.workspace)
            .field("program", &self.program)
            .field("command_preview", &self.command_preview)
            .field("pid", &self.pid)
            .field("status", &self.status)
            .field("exit_code", &self.exit_code)
            .field("started_at", &self.started_at)
            .field("finished_at", &self.finished_at)
            .field("stdout_bytes", &self.stdout.total_bytes())
            .field("stderr_bytes", &self.stderr.total_bytes())
            .finish()
    }
}

impl JobState {
    fn summary(&self) -> JobSummary {
        JobSummary {
            job_id: self.job_id.clone(),
            workspace: self.workspace.clone(),
            program: self.program.clone(),
            status: self.status,
            exit_code: self.exit_code,
            started_at: self.started_at.clone(),
            finished_at: self.finished_at.clone(),
            stdout_bytes: self.stdout.total_bytes(),
            stderr_bytes: self.stderr.total_bytes(),
        }
    }

    fn monitor_entry(&self, tail_bytes: usize) -> JobMonitorEntry {
        let elapsed = match self.finished_instant {
            Some(finished) => finished.saturating_duration_since(self.started_instant),
            None => self.started_instant.elapsed(),
        };
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);

        let output_tail = if tail_bytes == 0 {
            String::new()
        } else {
            let out_raw = self.stdout.read_tail(tail_bytes);
            let err_raw = self.stderr.read_tail(tail_bytes);
            let out_text = redact_secrets(&String::from_utf8_lossy(&out_raw));
            let err_text = redact_secrets(&String::from_utf8_lossy(&err_raw));
            let combined = match (out_text.is_empty(), err_text.is_empty()) {
                (true, true) => String::new(),
                (false, true) => out_text,
                (true, false) => err_text,
                (false, false) => {
                    if out_text.ends_with('\n') {
                        format!("{out_text}{err_text}")
                    } else {
                        format!("{out_text}\n{err_text}")
                    }
                }
            };
            tail_utf8_bytes(&combined, tail_bytes)
        };

        JobMonitorEntry {
            job_id: self.job_id.clone(),
            workspace: self.workspace.clone(),
            program: self.program.clone(),
            command_preview: self.command_preview.clone(),
            pid: self.pid,
            status: self.status,
            exit_code: self.exit_code,
            timed_out: matches!(self.status, JobStatus::TimedOut),
            started_at: self.started_at.clone(),
            elapsed_ms,
            stdout_bytes: self.stdout.total_bytes(),
            stderr_bytes: self.stderr.total_bytes(),
            output_tail,
        }
    }
}

/// Bounded registry of background jobs for long-running builds and tests.
#[derive(Debug)]
pub struct JobRegistry {
    jobs: RwLock<HashMap<String, Arc<Mutex<JobState>>>>,
    max_jobs: usize,
    next_seq: AtomicU64,
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JobRegistry {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_JOBS)
    }

    pub fn with_capacity(max_jobs: usize) -> Self {
        Self {
            jobs: RwLock::new(HashMap::new()),
            max_jobs: max_jobs.max(1),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Evicts the oldest finished job if at capacity; returns `RateLimited` if all slots are active.
    fn ensure_capacity(&self) -> Result<(), PcError> {
        let mut jobs = self.jobs.write().unwrap_or_else(|e| e.into_inner());
        if jobs.len() < self.max_jobs {
            return Ok(());
        }

        let mut oldest_terminal: Option<(String, String)> = None;
        for (job_id, state) in jobs.iter() {
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.status.is_terminal() {
                let ts = guard.finished_at.as_deref().unwrap_or(&guard.started_at);
                let replace = match &oldest_terminal {
                    None => true,
                    Some((_, prev_ts)) => ts < prev_ts.as_str(),
                };
                if replace {
                    oldest_terminal = Some((job_id.clone(), ts.to_owned()));
                }
            }
        }

        if let Some((evict_id, _)) = oldest_terminal {
            jobs.remove(&evict_id);
            Ok(())
        } else {
            Err(PcError::RateLimited(format!(
                "background job registry is full ({} active jobs); cancel or wait for a job to finish",
                self.max_jobs
            )))
        }
    }

    /// Spawns a pre-configured `Command` as a tracked background job holding `permit` until completion.
    pub(crate) fn spawn_job(
        &self,
        workspace: String,
        program: String,
        mut cmd: Command,
        timeout_secs: Option<u64>,
        permit: OwnedPermit,
    ) -> Result<JobSummary, PcError> {
        self.ensure_capacity()?;

        let clamped_timeout = timeout_secs
            .unwrap_or(DEFAULT_BACKGROUND_TIMEOUT_SECS)
            .clamp(1, MAX_BACKGROUND_TIMEOUT_SECS);

        let command_preview = build_command_preview(&program, &cmd);

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                PcError::NotFound(format!("executable not found: {err}"))
            } else {
                PcError::Internal(format!("failed to spawn background job: {err}"))
            }
        })?;

        let pid = Some(child.id());
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        if let Some(ref pipe) = stdout_pipe {
            let _ = pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true);
        }
        if let Some(ref pipe) = stderr_pipe {
            let _ = pc_metal::epoll_rt::set_nonblocking(pipe.as_raw_fd(), true);
        }

        let job_id = pc_core::util::uuid_v4();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);

        let state = Arc::new(Mutex::new(JobState {
            seq,
            job_id: job_id.clone(),
            workspace,
            program,
            command_preview,
            pid,
            status: JobStatus::Running,
            exit_code: None,
            started_at: pc_core::util::utc_now_rfc3339(),
            finished_at: None,
            started_instant: Instant::now(),
            finished_instant: None,
            stdout: MonotonicLogBuffer::new(MAX_JOB_STREAM_BYTES),
            stderr: MonotonicLogBuffer::new(MAX_JOB_STREAM_BYTES),
            cancel_flag: Arc::clone(&cancel_flag),
        }));

        let summary = state.lock().unwrap_or_else(|e| e.into_inner()).summary();
        self.jobs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job_id.clone(), Arc::clone(&state));

        let state_supervisor = Arc::clone(&state);
        let spawn_res = std::thread::Builder::new()
            .name("pc-job".to_owned())
            .spawn(move || {
                // Keep concurrency permit alive for the duration of the background process.
                let _permit = permit;
                supervise_background_job(
                    child,
                    stdout_pipe,
                    stderr_pipe,
                    state_supervisor,
                    cancel_flag,
                    Duration::from_secs(clamped_timeout),
                );
            });

        if let Err(err) = spawn_res {
            self.jobs
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&job_id);
            return Err(PcError::Internal(format!(
                "failed to spawn background job supervisor thread: {err}"
            )));
        }

        Ok(summary)
    }

    /// Lists all tracked background jobs ordered by most recently started first.
    pub fn list(&self) -> Vec<JobSummary> {
        let mut summaries: Vec<JobSummary> = self
            .jobs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|state| state.lock().unwrap_or_else(|e| e.into_inner()).summary())
            .collect();
        summaries.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        summaries
    }

    /// Returns live monitoring snapshots for all tracked background jobs,
    /// sorted with `Running` jobs first, then newest started first.
    pub fn snapshot_jobs(&self, tail_bytes: usize) -> Vec<JobMonitorEntry> {
        let mut rows: Vec<(u64, JobMonitorEntry)> = self
            .jobs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|state| {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                (guard.seq, guard.monitor_entry(tail_bytes))
            })
            .collect();

        rows.sort_by(|(seq_a, a), (seq_b, b)| {
            let a_running = a.status == JobStatus::Running;
            let b_running = b.status == JobStatus::Running;
            b_running
                .cmp(&a_running)
                .then_with(|| b.started_at.cmp(&a.started_at))
                .then_with(|| seq_b.cmp(seq_a))
        });

        rows.into_iter().map(|(_, entry)| entry).collect()
    }

    /// Polls a background job's incremental output from monotonic byte offsets.
    pub fn poll(
        &self,
        job_id: &str,
        stdout_offset: u64,
        stderr_offset: u64,
        max_bytes: Option<usize>,
    ) -> Result<JobPollResult, PcError> {
        let state = self
            .jobs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .cloned()
            .ok_or_else(|| PcError::NotFound(format!("background job '{job_id}' not found")))?;

        let budget = max_bytes
            .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
            .clamp(256, MAX_CALLER_OUTPUT_BYTES);

        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let summary = guard.summary();
        let out_chunk = guard.stdout.read_from(stdout_offset, budget);
        let err_chunk = guard.stderr.read_from(stderr_offset, budget);
        drop(guard);

        let out_text = redact_secrets(&String::from_utf8_lossy(&out_chunk.bytes));
        let err_text = redact_secrets(&String::from_utf8_lossy(&err_chunk.bytes));

        let compacted_out = compact_output(&out_text, budget, 0);
        let compacted_err = compact_output(&err_text, budget, 0);

        Ok(JobPollResult {
            summary,
            stdout: compacted_out.text,
            stderr: compacted_err.text,
            next_stdout_offset: out_chunk.next_offset,
            next_stderr_offset: err_chunk.next_offset,
            stdout_skipped_bytes: out_chunk.skipped_bytes,
            stderr_skipped_bytes: err_chunk.skipped_bytes,
            truncated: compacted_out.truncated
                || compacted_err.truncated
                || out_chunk.skipped_bytes > 0
                || err_chunk.skipped_bytes > 0,
        })
    }

    /// Requests graceful termination of a running background job.
    pub fn cancel(&self, job_id: &str) -> Result<JobSummary, PcError> {
        let state = self
            .jobs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .cloned()
            .ok_or_else(|| PcError::NotFound(format!("background job '{job_id}' not found")))?;

        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.cancel_flag.store(true, Ordering::Release);
        Ok(guard.summary())
    }

    /// Dispatches an `ExecManageRequest` (`list`, `poll`, or `cancel`).
    pub fn manage(&self, req: ExecManageRequest) -> Result<ExecManageResponse, PcError> {
        match req.action {
            ExecManageAction::List => Ok(ExecManageResponse {
                action: ExecManageAction::List,
                jobs: Some(self.list()),
                poll: None,
                cancelled: None,
            }),
            ExecManageAction::Poll => {
                let job_id = req.job_id.as_deref().ok_or_else(|| {
                    PcError::InvalidInput("job_id is required for exec_manage poll".to_owned())
                })?;
                let poll = self.poll(job_id, req.stdout_offset, req.stderr_offset, req.max_bytes)?;
                Ok(ExecManageResponse {
                    action: ExecManageAction::Poll,
                    jobs: None,
                    poll: Some(poll),
                    cancelled: None,
                })
            }
            ExecManageAction::Cancel => {
                let job_id = req.job_id.as_deref().ok_or_else(|| {
                    PcError::InvalidInput("job_id is required for exec_manage cancel".to_owned())
                })?;
                let cancelled = self.cancel(job_id)?;
                Ok(ExecManageResponse {
                    action: ExecManageAction::Cancel,
                    jobs: None,
                    poll: None,
                    cancelled: Some(cancelled),
                })
            }
        }
    }
}

fn drain_job_pipe<R: Read>(
    reader: &mut R,
    state: &Arc<Mutex<JobState>>,
    is_stdout: bool,
) -> bool {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                if is_stdout {
                    guard.stdout.append(&buf[..n]);
                } else {
                    guard.stderr.append(&buf[..n]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn supervise_background_job(
    mut child: Child,
    mut stdout_pipe: Option<std::process::ChildStdout>,
    mut stderr_pipe: Option<std::process::ChildStderr>,
    state: Arc<Mutex<JobState>>,
    cancel_flag: Arc<AtomicBool>,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;

    let (final_status, exit_code) = loop {
        if cancel_flag.load(Ordering::Acquire) {
            graceful_terminate(&mut child);
            break (JobStatus::Cancelled, None);
        }

        let now = Instant::now();
        if now >= deadline {
            graceful_terminate(&mut child);
            break (JobStatus::TimedOut, None);
        }

        if stdout_pipe.is_some() || stderr_pipe.is_some() {
            let rem_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .min(50);
            let poll_ms = i32::try_from(rem_ms).unwrap_or(50).max(1);
            let out_fd: Option<RawFd> = stdout_pipe.as_ref().map(AsRawFd::as_raw_fd);
            let err_fd: Option<RawFd> = stderr_pipe.as_ref().map(AsRawFd::as_raw_fd);

            if let Ok((out_ready, err_ready)) =
                pc_metal::epoll_rt::poll_two_fds(out_fd, err_fd, poll_ms)
            {
                if out_ready {
                    if let Some(ref mut pipe) = stdout_pipe {
                        if drain_job_pipe(pipe, &state, true) {
                            stdout_pipe = None;
                        }
                    }
                }
                if err_ready {
                    if let Some(ref mut pipe) = stderr_pipe {
                        if drain_job_pipe(pipe, &state, false) {
                            stderr_pipe = None;
                        }
                    }
                }
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                // Drain any remaining buffered pipe bytes after process exit.
                if let Some(ref mut pipe) = stdout_pipe {
                    let _ = drain_job_pipe(pipe, &state, true);
                }
                if let Some(ref mut pipe) = stderr_pipe {
                    let _ = drain_job_pipe(pipe, &state, false);
                }
                let code = status.code();
                let st = if code == Some(0) {
                    JobStatus::Completed
                } else {
                    JobStatus::Failed
                };
                break (st, code);
            }
            Ok(None) => {
                if stdout_pipe.is_none() && stderr_pipe.is_none() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Err(_) => break (JobStatus::Failed, None),
        }
    };

    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    guard.status = final_status;
    guard.exit_code = exit_code;
    guard.finished_at = Some(pc_core::util::utc_now_rfc3339());
    guard.finished_instant = Some(Instant::now());
}

fn build_command_preview(program: &str, cmd: &Command) -> String {
    let mut parts = Vec::new();
    let prog = program.trim();
    if !prog.is_empty() {
        parts.push(prog.to_owned());
    }
    for arg in cmd.get_args() {
        let piece = arg.to_string_lossy();
        let collapsed: String = piece.split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            parts.push(collapsed);
        }
    }
    let joined = redact_secrets(&parts.join(" "));
    truncate_chars(&joined, MAX_COMMAND_PREVIEW_CHARS)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn tail_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s.get(start..).unwrap_or_default().to_owned()
}

/// Sends graceful `SIGTERM` on Unix without `unsafe`, waiting briefly before falling back to `SIGKILL`.
fn graceful_terminate(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let grace_deadline = Instant::now() + CANCEL_GRACE_PERIOD;
        while Instant::now() < grace_deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::runner::build_safe_command;

    #[test]
    fn monotonic_log_buffer_tracks_offsets_and_trims_oldest() {
        let mut buf = MonotonicLogBuffer::new(1024);
        buf.append(b"hello ");
        buf.append(b"world");

        let c1 = buf.read_from(0, 6);
        assert_eq!(c1.bytes, b"hello ");
        assert_eq!(c1.next_offset, 6);
        assert_eq!(c1.skipped_bytes, 0);

        let c2 = buf.read_from(c1.next_offset, 64);
        assert_eq!(c2.bytes, b"world");
        assert_eq!(c2.next_offset, 11);
        assert_eq!(c2.skipped_bytes, 0);

        // Overflow the 1024-byte cap and verify monotonic offset accounting
        let big = vec![b'x'; 1500];
        buf.append(&big);
        assert_eq!(buf.total_bytes(), 1511);

        let c3 = buf.read_from(0, 10);
        assert_eq!(c3.skipped_bytes, 1511 - 1024);
        assert_eq!(c3.bytes.len(), 10);
        assert_eq!(c3.next_offset, (1511 - 1024) + 10);
    }

    #[test]
    fn job_registry_list_poll_and_cancel_work_end_to_end() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let registry = JobRegistry::with_capacity(4);
        let sem = Arc::new(SyncSemaphore::new(2));

        let permit = sem.acquire_owned();
        let cmd = build_safe_command("echo", &["job_output_line".to_owned()], dir.path());
        let summary = registry
            .spawn_job("main".to_owned(), "echo".to_owned(), cmd, Some(10), permit)
            .unwrap();

        // Wait briefly for echo to finish
        std::thread::sleep(Duration::from_millis(150));

        let list = registry.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].job_id, summary.job_id);

        let poll1 = registry.poll(&summary.job_id, 0, 0, Some(4096)).unwrap();
        assert!(poll1.stdout.contains("job_output_line"));
        assert!(poll1.next_stdout_offset > 0);

        // Second poll from next_stdout_offset returns no duplicate bytes
        let poll2 = registry
            .poll(
                &summary.job_id,
                poll1.next_stdout_offset,
                poll1.next_stderr_offset,
                Some(4096),
            )
            .unwrap();
        assert!(poll2.stdout.is_empty());
        assert_eq!(poll2.next_stdout_offset, poll1.next_stdout_offset);
    }

    #[test]
    fn job_registry_snapshot_jobs_tracks_preview_tail_and_sorts_running_first() {
        let dir = pc_core::util::TempDir::new().unwrap();
        let registry = JobRegistry::with_capacity(4);
        let sem = Arc::new(SyncSemaphore::new(4));

        // 1. Oldest completed job (also tests command_preview truncation to <= 160 chars).
        let long_arg = "a".repeat(220);
        let cmd_old = build_safe_command("echo", &[long_arg, "old_tail_marker".to_owned()], dir.path());
        let job_old = registry
            .spawn_job("main".to_owned(), "echo".to_owned(), cmd_old, Some(10), sem.acquire_owned())
            .unwrap();

        // Wait until job_old finishes.
        for _ in 0..50 {
            let snap = registry.snapshot_jobs(128);
            if snap
                .iter()
                .any(|j| j.job_id == job_old.job_id && j.status == JobStatus::Completed)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        // 2. Active running job (started BEFORE job_new, must still sort FIRST because it is Running).
        let cmd_running = build_safe_command(
            "sh",
            &["-c".to_owned(), "echo live_progress_tail; sleep 5".to_owned()],
            dir.path(),
        );
        let job_running = registry
            .spawn_job(
                "main".to_owned(),
                "sh".to_owned(),
                cmd_running,
                Some(10),
                sem.acquire_owned(),
            )
            .unwrap();

        // 3. Newest completed job (started AFTER job_running).
        let cmd_new = build_safe_command("echo", &["newest_done_tail".to_owned()], dir.path());
        let job_new = registry
            .spawn_job("main".to_owned(), "echo".to_owned(), cmd_new, Some(10), sem.acquire_owned())
            .unwrap();

        // Wait for job_new to finish and job_running to flush its live stdout line.
        for _ in 0..50 {
            let snap = registry.snapshot_jobs(128);
            let new_done = snap
                .iter()
                .any(|j| j.job_id == job_new.job_id && j.status == JobStatus::Completed);
            let running_has_tail = snap
                .iter()
                .any(|j| j.job_id == job_running.job_id && j.output_tail.contains("live_progress_tail"));
            if new_done && running_has_tail {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let snap = registry.snapshot_jobs(64);
        assert_eq!(snap.len(), 3);

        // Running job must be first, followed by newest completed, then oldest completed.
        assert_eq!(snap[0].job_id, job_running.job_id);
        assert_eq!(snap[0].status, JobStatus::Running);
        assert!(snap[0].pid.is_some());
        assert!(!snap[0].timed_out);
        assert!(!snap[0].started_at.is_empty());
        assert!(snap[0].command_preview.contains("sh -c"));
        assert!(snap[0].output_tail.contains("live_progress_tail"));

        assert_eq!(snap[1].job_id, job_new.job_id);
        assert_eq!(snap[1].status, JobStatus::Completed);
        assert_eq!(snap[1].exit_code, Some(0));
        assert_eq!(snap[1].command_preview, "echo newest_done_tail");
        assert!(snap[1].output_tail.contains("newest_done_tail"));

        assert_eq!(snap[2].job_id, job_old.job_id);
        assert_eq!(snap[2].status, JobStatus::Completed);
        assert!(snap[2].command_preview.chars().count() <= MAX_COMMAND_PREVIEW_CHARS);
        assert!(snap[2].command_preview.ends_with("..."));
        assert!(snap[2].output_tail.contains("old_tail_marker"));

        // Verify tail_bytes cap is respected strictly.
        let tiny_snap = registry.snapshot_jobs(10);
        for entry in &tiny_snap {
            assert!(entry.output_tail.len() <= 10);
        }

        // Clean up the sleeping background job.
        let _ = registry.cancel(&job_running.job_id);
    }
}
