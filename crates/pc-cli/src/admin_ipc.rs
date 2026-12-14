use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pc_auth::AuthService;
use pc_core::{
    ComputerScope, MountMode, PcError, PcState, SecurityProfile, ShutdownSignal, ToolCallRecord,
};
use pc_exec::{ExecEngine, JobMonitorEntry, JobStatus};
use serde::{Deserialize, Serialize};

use crate::CliResult;

const IPC_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_ADMIN_REQUEST_BYTES: usize = 64 * 1024;
const MAX_IPC_RESPONSE_BYTES: usize = 1024 * 1024;

/// Exact proxy/tunnel/browser header names that trigger the local-admin 404 kill-switch.
const FORBIDDEN_EXACT_ADMIN_HEADERS: &[&str] = &[
    "forwarded",
    "via",
    "x-real-ip",
    "true-client-ip",
    "cdn-loop",
    "origin",
];

/// Header name prefixes that trigger the local-admin 404 kill-switch.
const FORBIDDEN_ADMIN_PREFIXES: &[&str] = &["x-forwarded-", "cf-", "tailscale-"];

/// Shared state for the loopback-only admin control plane.
#[derive(Clone, Debug)]
pub struct AdminContext {
    pub state: Arc<PcState>,
    pub auth: Arc<AuthService>,
    pub tunnel: Arc<crate::tunnel::TunnelController>,
    pub exec: Option<Arc<ExecEngine>>,
    pub shutdown: ShutdownSignal,
    pub started_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceSummary {
    pub alias: String,
    pub path: String,
    pub mode: MountMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminStatusResponse {
    pub running: bool,
    pub listen_mcp: String,
    pub listen_admin: String,
    pub public_origin: Option<String>,
    pub profile: SecurityProfile,
    pub computer_scope: ComputerScope,
    pub writes_paused: bool,
    pub computer_paused: bool,
    pub workspaces: Vec<WorkspaceSummary>,
    pub uptime_secs: u64,
    #[serde(default)]
    pub tunnel_active: bool,
    #[serde(default)]
    pub tunnel_status: String,
    #[serde(default)]
    pub enable_desktop: bool,
    #[serde(default)]
    pub enable_all_tools: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelToggleResponse {
    pub active: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairRequest {
    pub profile: SecurityProfile,
    pub computer_scope: ComputerScope,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PauseRequest {
    pub computer_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetSwitchesRequest {
    pub writes_paused: Option<bool>,
    pub computer_paused: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PauseResponse {
    pub writes_paused: bool,
    pub computer_paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeResponse {
    pub revoked_sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopResponse {
    pub stopping: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminLogsResponse {
    pub total_calls: u64,
    pub logs: Vec<ToolCallRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClearLogsResponse {
    pub cleared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminJobEntry {
    pub job_id: String,
    pub workspace: String,
    pub program: String,
    pub command_preview: String,
    pub pid: Option<u32>,
    pub status: String, // e.g. "running", "completed", "failed", "timed_out", "cancelled"
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub started_at: String,
    pub elapsed_ms: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub output_tail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminJobsResponse {
    pub running_count: usize,
    pub total_count: usize,
    pub jobs: Vec<AdminJobEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CancelJobRequest {
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CancelJobResponse {
    pub ok: bool,
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorPayload {
    error: String,
}

#[derive(Debug, Clone)]
struct AdminHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct AdminHttpResponse {
    status: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}

impl AdminHttpResponse {
    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: None,
            body: Vec::new(),
        }
    }

    fn json<T: Serialize>(status: u16, reason: &'static str, payload: &T) -> Self {
        match serde_json::to_vec(payload) {
            Ok(body) => Self {
                status,
                reason,
                content_type: Some("application/json"),
                body,
            },
            Err(err) => Self::error(
                500,
                "Internal Server Error",
                format!("failed to serialize response: {err}"),
            ),
        }
    }

    fn error(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        let payload = ErrorPayload {
            error: message.into(),
        };
        let body = serde_json::to_vec(&payload)
            .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
        Self {
            status,
            reason,
            content_type: Some("application/json"),
            body,
        }
    }

    fn to_http_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.body.len());
        out.extend_from_slice(
            format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).as_bytes(),
        );
        if let Some(ct) = self.content_type {
            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                self.body.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&self.body);
        out
    }
}

/// Validates that an admin bind/target address is strictly loopback.
pub fn ensure_loopback(addr: SocketAddr) -> CliResult<()> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing to use non-loopback address {addr} for admin control plane; bind to 127.0.0.1 or [::1]"
        ));
    }
    Ok(())
}

/// Strict zero-trust guard: returns `true` if any header is a reverse-proxy,
/// CDN, tunnel forwarding header, or browser `Origin` header.
fn has_forbidden_admin_headers(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        FORBIDDEN_EXACT_ADMIN_HEADERS.contains(&lower.as_str())
            || FORBIDDEN_ADMIN_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
    })
}

/// Serves the loopback-only admin HTTP/1.1 control plane synchronously until `ctx.shutdown` fires.
pub fn serve_admin(listener: TcpListener, ctx: AdminContext) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !ctx.shutdown.is_triggered() {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let conn_ctx = ctx.clone();
                let _ = std::thread::Builder::new()
                    .name("pc-admin-conn".to_string())
                    .spawn(move || {
                        handle_admin_connection(stream, conn_ctx);
                    });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(err) if is_transient_accept_error(&err) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

fn handle_admin_connection(mut stream: TcpStream, ctx: AdminContext) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));

    let response = match read_http_request(&mut stream) {
        Ok(Some(req)) => dispatch_admin_request(&ctx, &req),
        Ok(None) => return,
        Err(err_resp) => err_resp,
    };

    let bytes = response.to_http_bytes();
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn read_http_request(
    stream: &mut TcpStream,
) -> Result<Option<AdminHttpRequest>, AdminHttpResponse> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_ADMIN_REQUEST_BYTES {
            return Err(AdminHttpResponse::empty(413, "Payload Too Large"));
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(None),
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(AdminHttpResponse::error(
                400,
                "Bad Request",
                "incomplete HTTP request headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let (method, path, headers, content_length, is_chunked) =
        parse_http_head(&buf[..header_end])?;
    let body_start = header_end + 4;

    if is_chunked {
        return Err(AdminHttpResponse::error(
            400,
            "Bad Request",
            "chunked request bodies are not supported on admin plane",
        ));
    }

    if content_length > MAX_ADMIN_REQUEST_BYTES
        || body_start.saturating_add(content_length) > MAX_ADMIN_REQUEST_BYTES
    {
        return Err(AdminHttpResponse::empty(413, "Payload Too Large"));
    }

    let total_needed = body_start + content_length;
    while buf.len() < total_needed {
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(AdminHttpResponse::error(
                    408,
                    "Request Timeout",
                    "timed out reading request body",
                ));
            }
        };
        if n == 0 {
            return Err(AdminHttpResponse::error(
                400,
                "Bad Request",
                "truncated request body",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_ADMIN_REQUEST_BYTES {
            return Err(AdminHttpResponse::empty(413, "Payload Too Large"));
        }
    }

    let body = buf[body_start..total_needed].to_vec();
    Ok(Some(AdminHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

#[allow(clippy::type_complexity)]
fn parse_http_head(
    head: &[u8],
) -> Result<(String, String, Vec<(String, String)>, usize, bool), AdminHttpResponse> {
    let head_str = std::str::from_utf8(head).map_err(|_| {
        AdminHttpResponse::error(400, "Bad Request", "non-UTF-8 HTTP request headers")
    })?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| {
        AdminHttpResponse::error(400, "Bad Request", "empty HTTP request line")
    })?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| AdminHttpResponse::error(400, "Bad Request", "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| AdminHttpResponse::error(400, "Bad Request", "missing request target"))?;
    let _version = parts
        .next()
        .ok_or_else(|| AdminHttpResponse::error(400, "Bad Request", "missing HTTP version"))?;
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(AdminHttpResponse::error(
                400,
                "Bad Request",
                "malformed HTTP header line",
            ));
        };
        let lower_name = name.trim().to_ascii_lowercase();
        let trimmed_value = value.trim().to_string();
        if lower_name == "content-length" {
            content_length = trimmed_value.parse::<usize>().map_err(|_| {
                AdminHttpResponse::error(400, "Bad Request", "invalid Content-Length header")
            })?;
        } else if lower_name == "transfer-encoding"
            && trimmed_value.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        headers.push((lower_name, trimmed_value));
    }

    Ok((method, path, headers, content_length, is_chunked))
}

fn dispatch_admin_request(ctx: &AdminContext, req: &AdminHttpRequest) -> AdminHttpResponse {
    if has_forbidden_admin_headers(&req.headers) {
        return AdminHttpResponse::empty(404, "Not Found");
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/admin/status") => handle_status(ctx),
        ("POST", "/admin/pair") => match parse_json_body::<PairRequest>(&req.body) {
            Ok(payload) => handle_pair(ctx, payload),
            Err(resp) => resp,
        },
        ("POST", "/admin/pause") => match parse_json_body::<PauseRequest>(&req.body) {
            Ok(payload) => handle_pause(ctx, payload),
            Err(resp) => resp,
        },
        ("POST", "/admin/resume") => handle_resume(ctx),
        ("POST", "/admin/switches") => match parse_json_body::<SetSwitchesRequest>(&req.body) {
            Ok(payload) => handle_switches(ctx, payload),
            Err(resp) => resp,
        },
        ("POST", "/admin/revoke") => handle_revoke(ctx),
        ("POST", "/admin/stop") => handle_stop(ctx),
        ("POST", "/admin/tunnel/toggle") => handle_tunnel_toggle(ctx),
        ("GET", "/admin/logs") => handle_logs(ctx),
        ("POST", "/admin/logs/clear") => handle_logs_clear(ctx),
        ("GET", "/admin/jobs") => handle_jobs(ctx),
        ("POST", "/admin/jobs/cancel") => match parse_json_body::<CancelJobRequest>(&req.body) {
            Ok(payload) => handle_jobs_cancel(ctx, payload),
            Err(resp) => resp,
        },
        (
            _,
            "/admin/status"
            | "/admin/pair"
            | "/admin/pause"
            | "/admin/resume"
            | "/admin/switches"
            | "/admin/revoke"
            | "/admin/stop"
            | "/admin/tunnel/toggle"
            | "/admin/logs"
            | "/admin/logs/clear"
            | "/admin/jobs"
            | "/admin/jobs/cancel",
        ) => AdminHttpResponse::empty(405, "Method Not Allowed"),
        _ => AdminHttpResponse::empty(404, "Not Found"),
    }
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, AdminHttpResponse> {
    serde_json::from_slice(body).map_err(|err| {
        AdminHttpResponse::error(400, "Bad Request", format!("invalid JSON payload: {err}"))
    })
}

fn handle_status(ctx: &AdminContext) -> AdminHttpResponse {
    let (tunnel_active, tunnel_status) = ctx.tunnel.status_snapshot();
    let cfg = ctx.state.current_config();
    let workspaces = cfg
        .workspaces
        .iter()
        .map(|w| WorkspaceSummary {
            alias: w.alias.clone(),
            path: w.path.display().to_string(),
            mode: w.mode,
        })
        .collect();

    AdminHttpResponse::json(
        200,
        "OK",
        &AdminStatusResponse {
            running: true,
            listen_mcp: cfg.listen_mcp.to_string(),
            listen_admin: cfg.listen_admin.to_string(),
            public_origin: cfg.public_origin.clone(),
            profile: cfg.profile,
            computer_scope: cfg.computer_scope,
            writes_paused: ctx.state.writes_paused.load(Ordering::SeqCst),
            computer_paused: ctx.state.computer_paused.load(Ordering::SeqCst),
            workspaces,
            uptime_secs: ctx.started_at.elapsed().as_secs(),
            tunnel_active,
            tunnel_status,
            enable_desktop: cfg.enable_desktop,
            enable_all_tools: cfg.enable_all_tools,
        },
    )
}

fn handle_pair(ctx: &AdminContext, req: PairRequest) -> AdminHttpResponse {
    match ctx.auth.issue_pairing_code(req.profile, req.computer_scope) {
        Ok(receipt) => AdminHttpResponse::json(200, "OK", &receipt),
        Err(err) => AdminHttpResponse::error(500, "Internal Server Error", err.to_string()),
    }
}

fn handle_pause(ctx: &AdminContext, req: PauseRequest) -> AdminHttpResponse {
    ctx.state.computer_paused.store(true, Ordering::SeqCst);
    if !req.computer_only {
        ctx.state.writes_paused.store(true, Ordering::SeqCst);
    }

    AdminHttpResponse::json(
        200,
        "OK",
        &PauseResponse {
            writes_paused: ctx.state.writes_paused.load(Ordering::SeqCst),
            computer_paused: ctx.state.computer_paused.load(Ordering::SeqCst),
        },
    )
}

fn handle_resume(ctx: &AdminContext) -> AdminHttpResponse {
    ctx.state.writes_paused.store(false, Ordering::SeqCst);
    ctx.state.computer_paused.store(false, Ordering::SeqCst);

    AdminHttpResponse::json(
        200,
        "OK",
        &PauseResponse {
            writes_paused: false,
            computer_paused: false,
        },
    )
}

fn handle_switches(ctx: &AdminContext, req: SetSwitchesRequest) -> AdminHttpResponse {
    if let Some(writes) = req.writes_paused {
        ctx.state.writes_paused.store(writes, Ordering::SeqCst);
    }
    if let Some(computer) = req.computer_paused {
        ctx.state.computer_paused.store(computer, Ordering::SeqCst);
    }

    AdminHttpResponse::json(
        200,
        "OK",
        &PauseResponse {
            writes_paused: ctx.state.writes_paused.load(Ordering::SeqCst),
            computer_paused: ctx.state.computer_paused.load(Ordering::SeqCst),
        },
    )
}

fn handle_revoke(ctx: &AdminContext) -> AdminHttpResponse {
    match ctx.auth.revoke_all_sessions() {
        Ok(revoked_sessions) => {
            AdminHttpResponse::json(200, "OK", &RevokeResponse { revoked_sessions })
        }
        Err(err) => AdminHttpResponse::error(500, "Internal Server Error", err.to_string()),
    }
}

fn handle_stop(ctx: &AdminContext) -> AdminHttpResponse {
    ctx.shutdown.trigger();
    AdminHttpResponse::json(200, "OK", &StopResponse { stopping: true })
}

fn handle_tunnel_toggle(ctx: &AdminContext) -> AdminHttpResponse {
    let mcp_port = ctx.state.current_config().listen_mcp.port();
    match ctx.tunnel.toggle(mcp_port) {
        Ok((active, message)) => {
            AdminHttpResponse::json(200, "OK", &TunnelToggleResponse { active, message })
        }
        Err(err) => AdminHttpResponse::error(400, "Bad Request", err),
    }
}

fn handle_logs(ctx: &AdminContext) -> AdminHttpResponse {
    let (total_calls, logs) = ctx.state.tool_logs.snapshot(200);
    AdminHttpResponse::json(200, "OK", &AdminLogsResponse { total_calls, logs })
}

fn handle_logs_clear(ctx: &AdminContext) -> AdminHttpResponse {
    ctx.state.tool_logs.clear();
    AdminHttpResponse::json(200, "OK", &ClearLogsResponse { cleared: true })
}

fn job_status_str(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Running => "running",
        JobStatus::Completed => "completed",
        JobStatus::Failed => "failed",
        JobStatus::TimedOut => "timed_out",
        JobStatus::Cancelled => "cancelled",
    }
}

fn to_admin_job_entry(entry: JobMonitorEntry) -> AdminJobEntry {
    AdminJobEntry {
        job_id: entry.job_id,
        workspace: entry.workspace,
        program: entry.program,
        command_preview: entry.command_preview,
        pid: entry.pid,
        status: job_status_str(entry.status).to_string(),
        exit_code: entry.exit_code,
        timed_out: entry.timed_out,
        started_at: entry.started_at,
        elapsed_ms: entry.elapsed_ms,
        stdout_bytes: entry.stdout_bytes,
        stderr_bytes: entry.stderr_bytes,
        output_tail: entry.output_tail,
    }
}

fn handle_jobs(ctx: &AdminContext) -> AdminHttpResponse {
    let jobs: Vec<AdminJobEntry> = ctx
        .exec
        .as_ref()
        .map(|exec| {
            exec.snapshot_jobs(1024)
                .into_iter()
                .map(to_admin_job_entry)
                .collect()
        })
        .unwrap_or_default();
    let running_count = jobs.iter().filter(|job| job.status == "running").count();
    let total_count = jobs.len();
    AdminHttpResponse::json(
        200,
        "OK",
        &AdminJobsResponse {
            running_count,
            total_count,
            jobs,
        },
    )
}

fn handle_jobs_cancel(ctx: &AdminContext, req: CancelJobRequest) -> AdminHttpResponse {
    let job_id = req.job_id.trim();
    if job_id.is_empty() {
        return AdminHttpResponse::error(400, "Bad Request", "job_id must not be empty");
    }

    let Some(exec) = ctx.exec.as_ref() else {
        return AdminHttpResponse::error(400, "Bad Request", "exec engine is not available");
    };

    match exec.cancel_job(job_id) {
        Ok(summary) => AdminHttpResponse::json(
            200,
            "OK",
            &CancelJobResponse {
                ok: true,
                job_id: summary.job_id,
            },
        ),
        Err(PcError::NotFound(msg)) => {
            AdminHttpResponse::error(404, "Not Found", PcError::NotFound(msg).to_string())
        }
        Err(err) => AdminHttpResponse::error(400, "Bad Request", err.to_string()),
    }
}

/// Minimal zero-dependency loopback HTTP/1.1 client for talking to the running daemon.
#[derive(Debug, Clone)]
pub struct AdminClient {
    addr: SocketAddr,
}

impl AdminClient {
    pub fn new(addr: SocketAddr) -> CliResult<Self> {
        ensure_loopback(addr)?;
        Ok(Self { addr })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn status(&self) -> CliResult<AdminStatusResponse> {
        let (status, body) = self.request("GET", "/admin/status", None)?;
        parse_json_response(status, &body, "status")
    }

    pub fn logs(&self) -> CliResult<AdminLogsResponse> {
        let (status, body) = self.request("GET", "/admin/logs", None)?;
        parse_json_response(status, &body, "logs")
    }

    pub fn clear_logs(&self) -> CliResult<ClearLogsResponse> {
        let (status, body) = self.request("POST", "/admin/logs/clear", Some(b"{}"))?;
        parse_json_response(status, &body, "clear_logs")
    }

    pub fn jobs(&self) -> CliResult<AdminJobsResponse> {
        let (status, body) = self.request("GET", "/admin/jobs", None)?;
        parse_json_response(status, &body, "jobs")
    }

    pub fn cancel_job(&self, job_id: &str) -> CliResult<String> {
        let payload = serde_json::to_vec(&CancelJobRequest {
            job_id: job_id.to_string(),
        })
        .map_err(|err| format!("failed to serialize cancel_job request: {err}"))?;
        let (status, body) = self.request("POST", "/admin/jobs/cancel", Some(&payload))?;
        let resp: CancelJobResponse = parse_json_response(status, &body, "cancel_job")?;
        Ok(resp.job_id)
    }

    pub fn pair(
        &self,
        profile: SecurityProfile,
        computer_scope: ComputerScope,
    ) -> CliResult<serde_json::Value> {
        let payload = serde_json::to_vec(&PairRequest {
            profile,
            computer_scope,
        })
        .map_err(|err| format!("failed to serialize pair request: {err}"))?;
        let (status, body) = self.request("POST", "/admin/pair", Some(&payload))?;
        parse_json_response(status, &body, "pair")
    }

    pub fn pause(&self, computer_only: bool) -> CliResult<PauseResponse> {
        let payload = serde_json::to_vec(&PauseRequest { computer_only })
            .map_err(|err| format!("failed to serialize pause request: {err}"))?;
        let (status, body) = self.request("POST", "/admin/pause", Some(&payload))?;
        parse_json_response(status, &body, "pause")
    }

    pub fn resume(&self) -> CliResult<PauseResponse> {
        let (status, body) = self.request("POST", "/admin/resume", Some(b"{}"))?;
        parse_json_response(status, &body, "resume")
    }

    pub fn set_switches(
        &self,
        writes_paused: Option<bool>,
        computer_paused: Option<bool>,
    ) -> CliResult<PauseResponse> {
        let payload = serde_json::to_vec(&SetSwitchesRequest {
            writes_paused,
            computer_paused,
        })
        .map_err(|err| format!("failed to serialize switches request: {err}"))?;
        let (status, body) = self.request("POST", "/admin/switches", Some(&payload))?;
        parse_json_response(status, &body, "switches")
    }

    pub fn revoke(&self) -> CliResult<RevokeResponse> {
        let (status, body) = self.request("POST", "/admin/revoke", Some(b"{}"))?;
        parse_json_response(status, &body, "revoke")
    }

    pub fn stop(&self) -> CliResult<StopResponse> {
        let (status, body) = self.request("POST", "/admin/stop", Some(b"{}"))?;
        parse_json_response(status, &body, "stop")
    }

    pub fn toggle_tunnel(&self) -> CliResult<TunnelToggleResponse> {
        let (status, body) = self.request("POST", "/admin/tunnel/toggle", Some(b"{}"))?;
        parse_json_response(status, &body, "tunnel toggle")
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> CliResult<(u16, Vec<u8>)> {
        let mut stream = TcpStream::connect_timeout(&self.addr, IPC_TIMEOUT).map_err(|err| {
            format!(
                "could not connect to running pc daemon at {} (is `pc` running?): {err}",
                self.addr
            )
        })?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(IPC_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_TIMEOUT));

        let mut req_bytes = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
        let host = self.addr.to_string();
        req_bytes.extend_from_slice(
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n")
                .as_bytes(),
        );
        if let Some(payload) = body {
            req_bytes.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    payload.len()
                )
                .as_bytes(),
            );
        }
        req_bytes.extend_from_slice(b"\r\n");
        if let Some(payload) = body {
            req_bytes.extend_from_slice(payload);
        }

        stream
            .write_all(&req_bytes)
            .map_err(|err| format!("failed to write admin IPC request: {err}"))?;
        let _ = stream.flush();

        let mut raw = Vec::new();
        let mut limited = stream.take((MAX_IPC_RESPONSE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut raw)
            .map_err(|err| format!("failed to read admin IPC response: {err}"))?;

        if raw.len() > MAX_IPC_RESPONSE_BYTES {
            return Err("admin IPC response exceeded maximum size limit".to_string());
        }

        parse_http_response(&raw)
    }
}

fn parse_http_response(raw: &[u8]) -> CliResult<(u16, Vec<u8>)> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            "malformed HTTP response from admin plane (missing header terminator)".to_string()
        })?;

    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|err| format!("admin plane returned non-UTF-8 HTTP headers: {err}"))?;
    let status_line = header_text
        .lines()
        .next()
        .ok_or_else(|| "admin plane returned empty HTTP response".to_string())?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "missing HTTP status code in admin response".to_string())?
        .parse()
        .map_err(|err| format!("invalid HTTP status code in admin response: {err}"))?;

    let is_chunked = header_text.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else {
        body_slice.to_vec()
    };

    Ok((status_code, body))
}

fn decode_chunked_body(mut input: &[u8]) -> CliResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                "malformed chunked response (missing chunk size terminator)".to_string()
            })?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|err| format!("invalid UTF-8 in chunk size: {err}"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|err| format!("invalid hex chunk size '{size_str}': {err}"))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err("truncated chunked response body".to_string());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

fn parse_json_response<T: for<'de> Deserialize<'de>>(
    status: u16,
    body: &[u8],
    op: &str,
) -> CliResult<T> {
    if !(200..300).contains(&status) {
        let detail = serde_json::from_slice::<ErrorPayload>(body)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(body).trim().to_string());
        return Err(format!("admin {op} failed with HTTP {status}: {detail}"));
    }
    serde_json::from_slice(body)
        .map_err(|err| format!("failed to parse JSON response for admin {op}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn rejects_non_loopback_admin_address() {
        let public_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8788);
        assert!(ensure_loopback(public_addr).is_err());

        let lan_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 8788);
        assert!(ensure_loopback(lan_addr).is_err());

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8788);
        assert!(ensure_loopback(loopback).is_ok());
    }

    #[test]
    fn parses_plain_and_chunked_http_responses() -> CliResult<()> {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";
        let (status, body) = parse_http_response(plain)?;
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"ok\":true}");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"ok\r\n7\r\n\":true}\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(chunked)?;
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"ok\":true}");
        Ok(())
    }

    #[test]
    fn rejects_proxy_and_origin_headers() {
        let clean = vec![
            ("host".to_string(), "127.0.0.1:43872".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        assert!(!has_forbidden_admin_headers(&clean));

        for forbidden in [
            "x-forwarded-for",
            "X-Forwarded-Proto",
            "cf-connecting-ip",
            "tailscale-user-login",
            "forwarded",
            "via",
            "x-real-ip",
            "true-client-ip",
            "cdn-loop",
            "origin",
        ] {
            let headers = vec![(forbidden.to_string(), "1.2.3.4".to_string())];
            assert!(
                has_forbidden_admin_headers(&headers),
                "expected header {forbidden} to be rejected"
            );
        }
    }

    #[test]
    fn parses_http_head_and_roundtrips_response() -> CliResult<()> {
        let head = b"POST /admin/pause?ignored=1 HTTP/1.1\r\nHost: 127.0.0.1:43872\r\nContent-Length: 22";
        let (method, path, headers, content_length, is_chunked) =
            parse_http_head(head).map_err(|r| format!("unexpected HTTP {}", r.status))?;
        assert_eq!(method, "POST");
        assert_eq!(path, "/admin/pause");
        assert_eq!(content_length, 22);
        assert!(!is_chunked);
        assert_eq!(headers.len(), 2);

        let resp = AdminHttpResponse::json(
            200,
            "OK",
            &PauseResponse {
                writes_paused: true,
                computer_paused: true,
            },
        );
        let raw = resp.to_http_bytes();
        let (status, body) = parse_http_response(&raw)?;
        assert_eq!(status, 200);
        let parsed: PauseResponse = parse_json_response(status, &body, "pause")?;
        assert!(parsed.writes_paused);
        assert!(parsed.computer_paused);
        Ok(())
    }

    #[test]
    fn roundtrips_admin_jobs_and_cancel_payloads() -> CliResult<()> {
        assert_eq!(job_status_str(JobStatus::Running), "running");
        assert_eq!(job_status_str(JobStatus::Completed), "completed");
        assert_eq!(job_status_str(JobStatus::Failed), "failed");
        assert_eq!(job_status_str(JobStatus::TimedOut), "timed_out");
        assert_eq!(job_status_str(JobStatus::Cancelled), "cancelled");

        let jobs_resp = AdminHttpResponse::json(
            200,
            "OK",
            &AdminJobsResponse {
                running_count: 1,
                total_count: 1,
                jobs: vec![AdminJobEntry {
                    job_id: "job-1".to_string(),
                    workspace: "home".to_string(),
                    program: "bash".to_string(),
                    command_preview: "sleep 30".to_string(),
                    pid: Some(4242),
                    status: "running".to_string(),
                    exit_code: None,
                    timed_out: false,
                    started_at: "2026-12-14T09:00:00Z".to_string(),
                    elapsed_ms: 1250,
                    stdout_bytes: 12,
                    stderr_bytes: 0,
                    output_tail: "hello world\n".to_string(),
                }],
            },
        );
        let raw = jobs_resp.to_http_bytes();
        let (status, body) = parse_http_response(&raw)?;
        assert_eq!(status, 200);
        let parsed: AdminJobsResponse = parse_json_response(status, &body, "jobs")?;
        assert_eq!(parsed.running_count, 1);
        assert_eq!(parsed.total_count, 1);
        assert_eq!(parsed.jobs.len(), 1);
        assert_eq!(parsed.jobs[0].job_id, "job-1");

        let cancel_resp = AdminHttpResponse::json(
            200,
            "OK",
            &CancelJobResponse {
                ok: true,
                job_id: "job-1".to_string(),
            },
        );
        let raw_cancel = cancel_resp.to_http_bytes();
        let (cancel_status, cancel_body) = parse_http_response(&raw_cancel)?;
        assert_eq!(cancel_status, 200);
        let parsed_cancel: CancelJobResponse =
            parse_json_response(cancel_status, &cancel_body, "cancel_job")?;
        assert!(parsed_cancel.ok);
        assert_eq!(parsed_cancel.job_id, "job-1");
        Ok(())
    }
}
