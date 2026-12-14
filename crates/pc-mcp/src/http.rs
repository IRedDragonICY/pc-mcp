//! Native zero-dependency Streamable HTTP/1.1 transport for PC MCP
//! (`/mcp`, `/mcp/ro`, `/healthz`) plus delegated OAuth 2.1 endpoints
//! (`/.well-known/*`, `/oauth/*`).
//!
//! Security & compatibility layers:
//! - DNS rebinding protection (`Host` + `Origin` validation -> `403 Forbidden`,
//!   allowing `Origin: null` ONLY on OAuth discovery/browser endpoints)
//! - Optional proxy-header kill-switch (`404 Not Found`)
//! - 4 MiB request body size cap (`MAX_HTTP_BODY_BYTES` / `MAX_MCP_BODY_BYTES`)
//! - Compression and HTTP/2 handled at the edge (e.g., Tailscale Funnel)
//! - `GET /mcp` and `GET /mcp/ro` -> `405 Method Not Allowed` (`allow: POST`)
//! - RFC 9728 `WWW-Authenticate` challenge on `401 Unauthorized`
//! - `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` headers

use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Instant;

use pc_core::mini_http::{Request, Response, StatusCode, serve_http1};
use pc_core::util::{url_host_and_port, url_scheme_host_port};
use pc_core::{PcError, SecurityProfile, ShutdownSignal};
use serde_json::json;

use crate::McpServer;
use crate::protocol::{
    HEADER_MCP_METHOD, HEADER_MCP_NAME, HEADER_MCP_PROTOCOL_VERSION, PROTOCOL_VERSION_LATEST,
    negotiate_protocol_version,
};

/// Maximum permitted HTTP request body size on MCP endpoints (4 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted HTTP request body size (alias of [`MAX_MCP_BODY_BYTES`]).
pub const MAX_HTTP_BODY_BYTES: usize = MAX_MCP_BODY_BYTES;

/// Alias for [`McpServer`] used as HTTP router state.
pub type McpHttpState = McpServer;

/// Exact proxy/tunnel header names that trigger the proxy-header 404 kill-switch.
const FORBIDDEN_EXACT_PROXY_HEADERS: &[&str] = &[
    "forwarded",
    "via",
    "x-real-ip",
    "true-client-ip",
    "cdn-loop",
];

/// Header name prefixes that trigger the proxy-header 404 kill-switch.
const FORBIDDEN_PROXY_PREFIXES: &[&str] = &["x-forwarded-", "cf-", "tailscale-"];

/// Zero-overhead native HTTP/1.1 router for PC:
/// - `/mcp` (POST full profile bounded by global & caller; GET -> 405)
/// - `/mcp/ro` (POST capped at `SecurityProfile::ReadOnly`; GET -> 405)
/// - `/healthz` (GET liveness probe)
/// - `/.well-known/*` and `/oauth/*` (delegated to `pc_auth::handle_oauth_request`)
#[derive(Debug, Clone)]
pub struct PcRouter {
    state: Arc<McpHttpState>,
    reject_proxy_headers: bool,
}

/// Builds a [`PcRouter`] backed by `state`.
#[must_use]
pub fn build_router(state: Arc<McpHttpState>) -> PcRouter {
    PcRouter {
        state,
        reject_proxy_headers: false,
    }
}

/// Backward-compatible alias for [`build_router`].
#[must_use]
pub fn build_http_router(server: Arc<McpServer>) -> PcRouter {
    build_router(server)
}

impl PcRouter {
    /// Constructs a new [`PcRouter`] backed by `state`.
    #[must_use]
    pub fn new(state: Arc<McpHttpState>) -> Self {
        build_router(state)
    }

    /// Enables or disables the proxy-header `404 Not Found` kill-switch.
    #[must_use]
    pub fn with_proxy_header_kill_switch(mut self, enabled: bool) -> Self {
        self.reject_proxy_headers = enabled;
        self
    }

    /// Serves HTTP/1.1 connections on `listener` until `shutdown` triggers.
    pub fn serve(
        self,
        listener: TcpListener,
        shutdown: ShutdownSignal,
    ) -> std::io::Result<()> {
        serve_http1(listener, MAX_HTTP_BODY_BYTES, shutdown, move |req| {
            self.handle(req)
        })
    }

    /// Dispatches a single native HTTP/1.1 [`Request`] and returns a [`Response`].
    pub fn handle(&self, req: Request) -> Response {
        let started = Instant::now();
        let method = req.method.clone();
        let path_owned = req.path.clone();
        let host_hdr = req.header("host").unwrap_or("-").to_owned();
        let ua_hdr = req.header("user-agent").unwrap_or("-").to_owned();

        // 1. Optional proxy-header kill-switch (returns 404 to hide local endpoints).
        if self.reject_proxy_headers && request_has_proxy_headers(&req) {
            return Response::json(
                StatusCode::NOT_FOUND,
                &json!({
                    "error": "not_found",
                    "message": "route not found",
                }),
            );
        }

        let path = req.path.as_str();
        let is_oauth_or_discovery =
            path.starts_with("/.well-known/") || path.starts_with("/oauth/");

        // 2. Enforce DNS-rebinding Host + Origin checks.
        //    `Origin: null` is allowed ONLY on OAuth discovery/browser endpoints.
        let allowed = allowed_hosts_for_server(&self.state);
        if let Err(err) = validate_request_host_and_origin(&req, &allowed, is_oauth_or_discovery) {
            let err_msg = err.to_string();
            let dur_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.state.state.tool_logs.record(
                detect_connector_label(&ua_hdr, is_oauth_or_discovery),
                &format!("{method} {path_owned}"),
                &format!("403 forbidden: {err_msg}"),
                &format!("host={host_hdr}\nuser-agent={ua_hdr}"),
                &err_msg,
                false,
                "403",
                dur_us,
                err_msg.len(),
            );
            return Response::json(
                StatusCode::FORBIDDEN,
                &json!({
                    "error": "forbidden",
                    "message": err_msg,
                }),
            );
        }

        // 3. Route dispatch.
        let resp = match (req.method.as_str(), path) {
            ("GET", "/healthz") => return handle_healthz(),
            ("GET", "/mcp") | ("GET", "/mcp/ro") => handle_mcp_get_405(),
            ("POST", "/mcp") => {
                handle_mcp_request(&self.state, &req, SecurityProfile::Elevated, "/mcp")
            }
            ("POST", "/mcp/ro") => {
                handle_mcp_request(&self.state, &req, SecurityProfile::ReadOnly, "/mcp/ro")
            }
            (_, p) if p.starts_with("/.well-known/") || p.starts_with("/oauth/") => {
                pc_auth::handle_oauth_request(&self.state.auth, &req).unwrap_or_else(|| {
                    Response::json(
                        StatusCode::NOT_FOUND,
                        &serde_json::json!({"error":"not_found","message":"route not found"}),
                    )
                })
            }
            _ => Response::json(
                StatusCode::NOT_FOUND,
                &json!({
                    "error": "not_found",
                    "message": "route not found",
                }),
            ),
        };

        let dur_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        record_http_event(
            &self.state,
            &method,
            &path_owned,
            &host_hdr,
            &ua_hdr,
            is_oauth_or_discovery,
            &resp,
            dur_us,
        );
        resp
    }
}


/// Records live OAuth discovery/handshake and non-`tools/call` MCP protocol HTTP events
/// into the local TUI ring buffer without ever logging tokens, authorization codes, or secrets.
#[allow(clippy::too_many_arguments)]
fn record_http_event(
    server: &McpServer,
    method: &str,
    path: &str,
    host: &str,
    user_agent: &str,
    is_oauth_or_discovery: bool,
    resp: &Response,
    duration_us: u64,
) {
    // Avoid duplicating `tools/call` entries (already recorded in full detail by dispatch.rs).
    if resp.header(HEADER_MCP_METHOD) == Some("tools/call") {
        return;
    }
    // Skip standard MCP stateless Streamable HTTP SSE probe (`GET /mcp` -> 405).
    if method == "GET" && (path == "/mcp" || path == "/mcp/ro") && resp.status().as_u16() == 405 {
        return;
    }

    let status_u16 = resp.status().as_u16();
    let ok = status_u16 < 400;
    let status_label = status_u16.to_string();

    let (client_label, summary, output_preview) = if is_oauth_or_discovery {
        let short_reason = if ok {
            if status_u16 == 303 || status_u16 == 302 {
                "redirect (consent approved/denied)".to_owned()
            } else {
                format!("{status_u16} OK")
            }
        } else {
            extract_safe_http_error(&resp.body)
                .map(|e| format!("{status_u16} {e}"))
                .unwrap_or_else(|| format!("{status_u16} error"))
        };
        let preview = if ok {
            format!("HTTP {status_u16} (OAuth payload redacted for security)")
        } else {
            extract_safe_http_error(&resp.body)
                .unwrap_or_else(|| format!("HTTP {status_u16} error"))
        };
        (detect_connector_label(user_agent, true), short_reason, preview)
    } else if path == "/mcp" || path == "/mcp/ro" {
        let rpc_method = resp.header(HEADER_MCP_METHOD).unwrap_or("");
        let proto = resp.header(HEADER_MCP_PROTOCOL_VERSION).unwrap_or("");
        let summary = if !rpc_method.is_empty() {
            if proto.is_empty() {
                format!("{rpc_method} ({status_u16})")
            } else {
                format!("{rpc_method} [{proto}] ({status_u16})")
            }
        } else if ok {
            format!("{status_u16} OK")
        } else {
            extract_safe_http_error(&resp.body)
                .map(|e| format!("{status_u16} {e}"))
                .unwrap_or_else(|| format!("{status_u16} error"))
        };
        let preview = if ok {
            if rpc_method.is_empty() {
                format!("HTTP {status_u16} OK")
            } else {
                format!("MCP {rpc_method} -> HTTP {status_u16} (protocol {proto})")
            }
        } else {
            extract_safe_http_error(&resp.body)
                .unwrap_or_else(|| format!("HTTP {status_u16} error"))
        };
        (detect_connector_label(user_agent, false), summary, preview)
    } else {
        return;
    };

    let req_meta = format!("host: {host}\nuser-agent: {user_agent}");
    server.state.tool_logs.record(
        client_label,
        &format!("{method} {path}"),
        &summary,
        &req_meta,
        &output_preview,
        ok,
        &status_label,
        duration_us,
        resp.body.len(),
    );
}


/// Infers a clean connector label from the HTTP `User-Agent` header so multi-connector
/// setups (e.g. Gemini + ChatGPT + Codex + Claude) can be inspected individually in the TUI.
fn detect_connector_label(user_agent: &str, is_oauth: bool) -> &'static str {
    let ua = user_agent.to_ascii_lowercase();
    if ua.contains("codex") {
        "Codex"
    } else if ua.contains("chatgpt") || ua.contains("openai") {
        "ChatGPT"
    } else if ua.contains("gemini") || ua.contains("google") {
        "Gemini"
    } else if ua.contains("claude") || ua.contains("anthropic") {
        "Claude"
    } else if is_oauth {
        "OAuth"
    } else {
        "MCP"
    }
}

/// Extracts a safe, non-secret error summary from a JSON error response body.
fn extract_safe_http_error(body: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let err = val.get("error").and_then(|v| v.as_str()).unwrap_or("");
    let desc = val
        .get("error_description")
        .or_else(|| val.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match (err.is_empty(), desc.is_empty()) {
        (false, false) => Some(format!("{err}: {desc}")),
        (false, true) => Some(err.to_owned()),
        (true, false) => Some(desc.to_owned()),
        (true, true) => None,
    }
}

/// Computes the allowed `Host` / `Origin` hostnames from live config.
fn allowed_hosts_for_server(server: &McpServer) -> Vec<String> {
    let cfg = server.state.config.load();
    let port = cfg.listen_mcp.port();
    let mut hosts = vec![
        "localhost".to_owned(),
        format!("localhost:{port}"),
        "127.0.0.1".to_owned(),
        format!("127.0.0.1:{port}"),
        "[::1]".to_owned(),
        format!("[::1]:{port}"),
        "::1".to_owned(),
        cfg.listen_mcp.to_string(),
        cfg.listen_mcp.ip().to_string(),
    ];

    if let Some(ref origin) = cfg.public_origin {
        if let Some((host, origin_port)) = url_host_and_port(origin) {
            let host_lower = host.to_ascii_lowercase();
            if !host_lower.is_empty() {
                hosts.push(host_lower.clone());
                if let Some(p) = origin_port {
                    hosts.push(format!("{host_lower}:{p}"));
                }
            }
        }
    }

    hosts
}

fn request_has_proxy_headers(req: &Request) -> bool {
    req.headers.iter().any(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        FORBIDDEN_EXACT_PROXY_HEADERS.contains(&lower.as_str())
            || FORBIDDEN_PROXY_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
    })
}

fn normalize_host_spec(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn strip_port(authority: &str) -> &str {
    let s = authority.trim();
    if s.starts_with('[') {
        if let Some(end_bracket) = s.find(']') {
            return &s[..=end_bracket];
        }
        return s;
    }
    if let Some((host, _port)) = s.rsplit_once(':') {
        if !host.contains(':') {
            return host;
        }
    }
    s
}

fn host_matches_allowlist(authority: &str, normalized_allowed: &[String]) -> bool {
    let candidate = normalize_host_spec(authority);
    if candidate.is_empty() || candidate.contains('/') || candidate.contains('@') {
        return false;
    }
    if candidate
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }

    let candidate_host_only = strip_port(&candidate);

    normalized_allowed.iter().any(|allowed| {
        if allowed == &candidate {
            return true;
        }
        let allowed_has_port = allowed != strip_port(allowed);
        if !allowed_has_port && allowed == candidate_host_only {
            return true;
        }
        let unbracketed_candidate = candidate_host_only
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(candidate_host_only);
        let unbracketed_allowed = allowed
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(allowed);
        !allowed_has_port && unbracketed_allowed == unbracketed_candidate
    })
}

/// Validates mandatory `Host` and optional `Origin` headers against `allowed_hosts`.
///
/// `Origin: null` is permitted ONLY when `allow_null_origin` is `true`
/// (OAuth discovery / browser consent endpoints). Any other untrusted `Origin`
/// or `Host` is rejected with `PcError::Forbidden` (`403 Forbidden`).
fn validate_request_host_and_origin(
    req: &Request,
    allowed_hosts: &[String],
    allow_null_origin: bool,
) -> Result<(), PcError> {
    let normalized_allowed: Vec<String> = allowed_hosts
        .iter()
        .map(|h| normalize_host_spec(h))
        .filter(|h| !h.is_empty())
        .collect();

    if normalized_allowed.is_empty() {
        return Err(PcError::Forbidden(
            "no allowed hosts configured for DNS-rebinding guard".to_owned(),
        ));
    }

    // 1. Validate mandatory Host header.
    let host_raw = req
        .header("host")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PcError::Forbidden("missing or invalid Host header".to_owned()))?;

    if !host_matches_allowlist(host_raw, &normalized_allowed) {
        return Err(PcError::Forbidden(format!(
            "Host header '{host_raw}' is not in the allowed host list"
        )));
    }

    // 2. Validate optional Origin header.
    if let Some(origin_val) = req.header("origin") {
        let origin_raw = origin_val.trim();
        if origin_raw.eq_ignore_ascii_case("null") {
            if allow_null_origin {
                return Ok(());
            }
            return Err(PcError::Forbidden(
                "null Origin header rejected".to_owned(),
            ));
        }

        if origin_raw.is_empty() {
            return Err(PcError::Forbidden(
                "empty Origin header rejected".to_owned(),
            ));
        }

        let (scheme, origin_host, origin_port) = url_scheme_host_port(origin_raw)
            .ok_or_else(|| PcError::Forbidden("invalid Origin URL".to_owned()))?;

        match scheme.as_str() {
            "http" | "https" => {}
            _ => {
                return Err(PcError::Forbidden(
                    "Origin header must use http or https scheme".to_owned(),
                ));
            }
        }

        if origin_host.is_empty() {
            return Err(PcError::Forbidden("Origin URL missing host".to_owned()));
        }

        let origin_authority = match origin_port {
            Some(port) => format!("{origin_host}:{port}"),
            None => origin_host,
        };

        if !host_matches_allowlist(&origin_authority, &normalized_allowed) {
            return Err(PcError::Forbidden(format!(
                "Origin '{origin_raw}' is not in the allowed host list"
            )));
        }
    }

    Ok(())
}

/// `GET /healthz` liveness endpoint.
fn handle_healthz() -> Response {
    Response::json(
        StatusCode::OK,
        &json!({
            "status": "ok",
            "service": "pc-mcp",
            "protocolVersion": PROTOCOL_VERSION_LATEST,
        }),
    )
}

/// `GET /mcp` and `GET /mcp/ro` -> `405 Method Not Allowed` (stateless Streamable HTTP).
fn handle_mcp_get_405() -> Response {
    Response::json(
        StatusCode::METHOD_NOT_ALLOWED,
        &json!({
            "error": "method_not_allowed",
            "message": "PC MCP is stateless Streamable HTTP; use POST /mcp or POST /mcp/ro",
        }),
    )
    .with_header("allow", "POST")
    .with_header(HEADER_MCP_PROTOCOL_VERSION, PROTOCOL_VERSION_LATEST)
}

fn resolve_origin(server: &McpServer, req: &Request) -> String {
    let cfg = server.state.config.load();
    if let Some(ref public_origin) = cfg.public_origin {
        return public_origin.trim_end_matches('/').to_owned();
    }
    if let Some(host) = req.header("host") {
        return format!("http://{host}");
    }
    format!("http://{}", cfg.listen_mcp)
}

fn extract_bearer_token(req: &Request) -> Option<&str> {
    let raw = req.header("authorization")?;
    let mut parts = raw.splitn(2, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn unauthorized_response(origin: &str, endpoint_path: &str, reason: &str) -> Response {
    let metadata_suffix = if endpoint_path == "/mcp/ro" {
        "/.well-known/oauth-protected-resource/mcp/ro"
    } else {
        "/.well-known/oauth-protected-resource"
    };
    let challenge = format!(
        "Bearer realm=\"pc\", resource_metadata=\"{origin}{metadata_suffix}\", error=\"invalid_token\""
    );
    Response::json(
        StatusCode::UNAUTHORIZED,
        &json!({
            "error": "unauthorized",
            "message": reason,
        }),
    )
    .with_header("www-authenticate", challenge)
}

fn handle_mcp_request(
    server: &McpServer,
    req: &Request,
    endpoint_cap: SecurityProfile,
    endpoint_path: &str,
) -> Response {
    let origin = resolve_origin(server, req);
    let expected_resource = format!("{origin}{endpoint_path}");
    let peer_ip = req
        .remote_addr
        .map(|addr| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let Some(token) = extract_bearer_token(req) else {
        return unauthorized_response(&origin, endpoint_path, "missing Bearer token");
    };

    let caller = match server
        .auth
        .verify_bearer(token, &expected_resource, peer_ip)
    {
        Ok(identity) => identity,
        Err(PcError::RateLimited(msg)) => {
            return Response::json(
                StatusCode::TOO_MANY_REQUESTS,
                &json!({ "error": "rate_limited", "message": msg }),
            );
        }
        Err(PcError::Forbidden(msg)) => {
            return Response::json(
                StatusCode::FORBIDDEN,
                &json!({ "error": "forbidden", "message": msg }),
            );
        }
        Err(err) => {
            return unauthorized_response(&origin, endpoint_path, &err.to_string());
        }
    };

    let requested_version = req.header(HEADER_MCP_PROTOCOL_VERSION);
    let negotiated_version = negotiate_protocol_version(requested_version);

    let outcome = server.handle_jsonrpc_bytes(
        &req.body,
        &caller,
        endpoint_cap,
        Some(negotiated_version),
    );

    let mut resp = match outcome.body {
        Some(resp_bytes) => {
            Response::json_bytes(StatusCode(outcome.status.as_u16()), resp_bytes.to_vec())
        }
        None => Response::empty(StatusCode(202)).with_header("content-type", "application/json"),
    };

    resp = resp.with_header(HEADER_MCP_PROTOCOL_VERSION, outcome.protocol_version);

    if let Some(ref method) = outcome.method {
        resp = resp.with_header(HEADER_MCP_METHOD, method.as_str());
    }
    if let Some(ref tool_name) = outcome.tool_name {
        resp = resp.with_header(HEADER_MCP_NAME, tool_name.as_str());
    }

    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use pc_auth::AuthService;
    use pc_computer::ComputerEngine;
    use pc_core::mini_http::{Request, StatusCode};
    use pc_core::util::TempDir;
    use pc_core::{
        AuditLogger, CallerIdentity, ComputerScope, MountMode, PcConfig, PcState, SecurityProfile,
        StateStore, WorkspaceMount,
    };
    use pc_exec::ExecEngine;
    use pc_workspace::WorkspaceEngine;
    use serde_json::{Value, json};

    use crate::{McpServer, build_router};

    fn build_test_server() -> (TempDir, Arc<McpServer>) {
        let dir = TempDir::new().expect("tempdir");
        let ws_dir = dir.path().join("repo");
        std::fs::create_dir_all(&ws_dir).expect("create repo");
        std::fs::write(ws_dir.join("hello.txt"), "hello world\n").expect("write fixture");

        let mut cfg = PcConfig::default();
        cfg.profile = SecurityProfile::Elevated;
        cfg.computer_scope = ComputerScope::Act;
        cfg.data_dir = dir.path().join("data");
        std::fs::create_dir_all(&cfg.data_dir).expect("create data dir");
        cfg.workspaces = vec![WorkspaceMount {
            alias: "repo".to_owned(),
            path: ws_dir,
            mode: MountMode::ReadWrite,
        }];

        let store = Arc::new(StateStore::open_in_memory().expect("in-memory store"));
        let audit = Arc::new(AuditLogger::noop());
        let state = Arc::new(PcState::new(cfg, store, audit));
        let auth = Arc::new(AuthService::new(Arc::clone(&state)));
        let workspace = Arc::new(WorkspaceEngine::new(Arc::clone(&state)).expect("workspace"));
        let exec = Arc::new(ExecEngine::new(Arc::clone(&state)));
        let computer = Arc::new(ComputerEngine::new(Arc::clone(&state)));
        let server = Arc::new(McpServer::new(state, auth, workspace, exec, computer));

        (dir, server)
    }

    fn elevated_caller(is_gemini_web: bool) -> CallerIdentity {
        CallerIdentity {
            grant_id: "grant-test".to_owned(),
            client_name: if is_gemini_web {
                "Gemini Web".to_owned()
            } else {
                "Gemini CLI".to_owned()
            },
            max_profile: SecurityProfile::Elevated,
            computer_scope: ComputerScope::Act,
            resource: "http://127.0.0.1:8787/mcp".to_owned(),
            is_gemini_web,
        }
    }

    #[test]
    fn get_mcp_returns_405_method_not_allowed() {
        let (_dir, server) = build_test_server();
        let router = build_router(server);

        let req = Request::new("GET", "/mcp").with_header("host", "127.0.0.1:8787");
        let resp = router.handle(req);

        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.header("allow"), Some("POST"));
    }

    #[test]
    fn get_mcp_ro_returns_405_and_healthz_returns_200() {
        let (_dir, server) = build_test_server();
        let router = server.http_router();

        let req_ro = Request::new("GET", "/mcp/ro").with_header("host", "127.0.0.1:8787");
        let resp_ro = router.handle(req_ro);
        assert_eq!(resp_ro.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp_ro.header("allow"), Some("POST"));

        let req_hz = Request::new("GET", "/healthz").with_header("host", "127.0.0.1:8787");
        let resp_hz = router.handle(req_hz);
        assert_eq!(resp_hz.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&resp_hz.body).expect("valid json");
        assert_eq!(body["status"], "ok");
    }

    #[test]
    fn oauth_discovery_allows_null_origin_while_host_remains_enforced() {
        let (_dir, server) = build_test_server();
        let router = server.http_router();

        // OAuth discovery with Origin: null and valid Host is allowed (browser redirect / popup flow).
        let ok_req = Request::new("GET", "/.well-known/oauth-authorization-server")
            .with_header("host", "127.0.0.1:43871")
            .with_header("origin", "null");
        let ok_resp = router.handle(ok_req);
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // DNS rebinding with evil Host is STILL rejected with 403 even on OAuth routes.
        let evil_req = Request::new("GET", "/.well-known/oauth-authorization-server")
            .with_header("host", "evil.attacker.tld");
        let evil_resp = router.handle(evil_req);
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn untrusted_and_null_origin_on_non_oauth_are_rejected_with_403() {
        let (_dir, server) = build_test_server();
        let router = server.http_router();

        let evil_req = Request::new("GET", "/healthz")
            .with_header("host", "127.0.0.1:8787")
            .with_header("origin", "https://evil.attacker.example");
        let evil_resp = router.handle(evil_req);
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        let null_req = Request::new("GET", "/healthz")
            .with_header("host", "127.0.0.1:8787")
            .with_header("origin", "null");
        let null_resp = router.handle(null_req);
        assert_eq!(null_resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn unknown_route_and_proxy_kill_switch_return_404() {
        let (_dir, server) = build_test_server();
        let router = build_router(Arc::clone(&server));

        let not_found_req = Request::new("GET", "/does-not-exist")
            .with_header("host", "127.0.0.1:8787");
        let not_found_resp = router.handle(not_found_req);
        assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);

        let guarded = build_router(server).with_proxy_header_kill_switch(true);
        let proxied_req = Request::new("GET", "/healthz")
            .with_header("host", "127.0.0.1:8787")
            .with_header("x-forwarded-for", "203.0.113.10");
        let proxied_resp = guarded.handle(proxied_req);
        assert_eq!(proxied_resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn post_mcp_without_bearer_returns_401_with_www_authenticate() {
        let (_dir, server) = build_test_server();
        let router = server.http_router();

        let req = Request::new("POST", "/mcp")
            .with_header("host", "127.0.0.1:8787")
            .with_body(b"{}".to_vec());
        let resp = router.handle(req);

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp.header("www-authenticate").expect("www-authenticate");
        assert!(challenge.contains("resource_metadata="));
    }

    #[test]
    fn mcp_ro_rejects_write_tools_even_for_elevated_caller() {
        let (_dir, server) = build_test_server();
        let caller = elevated_caller(true);

        // /mcp/ro sets endpoint_cap = SecurityProfile::ReadOnly.
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": {
                    "workspace": "repo",
                    "path": "hello.txt",
                    "content": "mutated"
                }
            }
        });

        let outcome = server.handle_jsonrpc_bytes(
            payload.to_string().as_bytes(),
            &caller,
            SecurityProfile::ReadOnly,
            Some("2026-07-28"),
        );

        assert_eq!(outcome.status.as_u16(), 200);
        let body_bytes = outcome.body.expect("response body");
        let parsed: Value = serde_json::from_slice(&body_bytes).expect("json");
        assert_eq!(parsed["result"]["isError"], json!(true));
        let msg = parsed["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(msg.contains("read_only"));
        // Gemini Web caller should have duplicate structuredContent omitted.
        assert!(parsed["result"].get("structuredContent").is_none());
    }

    #[test]
    fn writes_paused_returns_423_locked_and_is_error() {
        let (_dir, server) = build_test_server();
        server.state.writes_paused.store(true, Ordering::Release);
        let caller = elevated_caller(false);

        let payload = json!({
            "jsonrpc": "2.0",
            "id": "w-1",
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": {
                    "workspace": "repo",
                    "path": "hello.txt",
                    "content": "mutated"
                }
            }
        });

        let outcome = server.handle_jsonrpc_bytes(
            payload.to_string().as_bytes(),
            &caller,
            SecurityProfile::Elevated,
            Some("2026-07-28"),
        );

        assert_eq!(outcome.status.as_u16(), 423);
        let parsed: Value =
            serde_json::from_slice(&outcome.body.expect("body")).expect("valid json");
        assert_eq!(parsed["result"]["isError"], json!(true));
    }

    #[test]
    fn discover_2026_and_initialize_2025_both_work() {
        let (_dir, server) = build_test_server();
        let caller = elevated_caller(false);

        let discover_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "server/discover"
        });
        let d_out = server.handle_jsonrpc_bytes(
            discover_req.to_string().as_bytes(),
            &caller,
            SecurityProfile::Elevated,
            Some("2026-07-28"),
        );
        let d_json: Value =
            serde_json::from_slice(&d_out.body.expect("discover body")).expect("json");
        assert_eq!(d_json["result"]["protocolVersion"], "2026-07-28");
        assert_eq!(d_json["result"]["stateless"], true);
        assert_eq!(d_json["result"]["_meta"]["ttlMs"], 60_000);
        assert_eq!(d_json["result"]["_meta"]["cacheScope"], "caller");

        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        });
        let i_out = server.handle_jsonrpc_bytes(
            init_req.to_string().as_bytes(),
            &caller,
            SecurityProfile::Elevated,
            Some("2025-11-25"),
        );
        let i_json: Value =
            serde_json::from_slice(&i_out.body.expect("init body")).expect("json");
        assert_eq!(i_json["result"]["protocolVersion"], "2025-11-25");
    }
}
