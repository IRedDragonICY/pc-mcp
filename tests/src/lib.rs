//! Shared integration test fixtures and helpers for PC security & protocol test suites.
//!
//! Wire into the root workspace by adding `"tests"` to `[workspace].members` in `Cargo.toml`,
//! then run `cargo test -p pc-integration-tests`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use pc_auth::AuthService;
use pc_computer::ComputerEngine;
use pc_core::mini_http::{Request, StatusCode};
use pc_core::util::TempDir;
use pc_core::{
    AuditLogger, CallerIdentity, ComputerScope, MountMode, PcConfig, PcState, SecurityProfile,
    StateStore, WorkspaceMount,
};
use pc_exec::ExecEngine;
use pc_mcp::{McpServer, PcRouter};
use pc_workspace::WorkspaceEngine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Maximum response body size read in test assertions (4 MiB).
pub const MAX_TEST_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default public origin used across OAuth & MCP integration tests.
pub const TEST_PUBLIC_ORIGIN: &str = "https://pc.example";

/// Full in-memory/tempdir PC test stack with isolated state store, audit log,
/// read-write workspace mount, read-only workspace mount, and all engines wired into `McpServer`.
pub struct TestHarness {
    pub _root: TempDir,
    pub data_dir: PathBuf,
    pub rw_workspace: PathBuf,
    pub ro_workspace: PathBuf,
    pub outside_dir: PathBuf,
    pub state: Arc<PcState>,
    pub auth: Arc<AuthService>,
    pub workspace: Arc<WorkspaceEngine>,
    pub exec: Arc<ExecEngine>,
    pub computer: Arc<ComputerEngine>,
    pub mcp: Arc<McpServer>,
}

/// Optional overrides for constructing a [`TestHarness`].
#[derive(Debug, Clone)]
pub struct HarnessOptions {
    pub profile: SecurityProfile,
    pub computer_scope: ComputerScope,
    pub computer_app_allowlist: Vec<String>,
    pub coalesce_text_blocks: bool,
    pub omit_structured_content_for_web: bool,
    pub public_origin: Option<String>,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            profile: SecurityProfile::Standard,
            computer_scope: ComputerScope::Disabled,
            computer_app_allowlist: vec!["firefox".to_string(), "code".to_string()],
            coalesce_text_blocks: true,
            omit_structured_content_for_web: true,
            public_origin: Some(TEST_PUBLIC_ORIGIN.to_string()),
        }
    }
}

impl TestHarness {
    /// Builds a fresh isolated PC test environment using default options.
    pub fn new() -> Self {
        Self::with_options(HarnessOptions::default())
    }

    /// Builds a fresh isolated PC test environment with custom [`HarnessOptions`].
    pub fn with_options(opts: HarnessOptions) -> Self {
        let root = TempDir::new().expect("create tempdir for PC test harness");
        let data_dir = root.path().join("data");
        let rw_workspace = root.path().join("ws_rw");
        let ro_workspace = root.path().join("ws_ro");
        let outside_dir = root.path().join("outside");

        std::fs::create_dir_all(&data_dir).expect("create data_dir");
        std::fs::create_dir_all(&rw_workspace).expect("create rw_workspace");
        std::fs::create_dir_all(&ro_workspace).expect("create ro_workspace");
        std::fs::create_dir_all(&outside_dir).expect("create outside_dir");

        let config = PcConfig {
            listen_mcp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787),
            listen_admin: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8788),
            public_origin: opts.public_origin,
            profile: opts.profile,
            computer_scope: opts.computer_scope,
            computer_app_allowlist: opts.computer_app_allowlist,
            workspaces: vec![
                WorkspaceMount {
                    alias: "repo".to_string(),
                    path: rw_workspace.clone(),
                    mode: MountMode::ReadWrite,
                },
                WorkspaceMount {
                    alias: "docs".to_string(),
                    path: ro_workspace.clone(),
                    mode: MountMode::ReadOnly,
                },
            ],
            data_dir: data_dir.clone(),
            exec_allowlist: vec![
                "git".to_string(),
                "cargo".to_string(),
                "rustc".to_string(),
                "pytest".to_string(),
                "python3".to_string(),
            ],
            coalesce_text_blocks: opts.coalesce_text_blocks,
            omit_structured_content_for_web: opts.omit_structured_content_for_web,
            idle_timeout_secs: 0,
            enable_desktop: false,
            enable_all_tools: false,
        };

        let store = Arc::new(
            StateStore::open(&data_dir.join("pc.sqlite")).expect("open state store"),
        );
        let audit = Arc::new(AuditLogger::noop());

        let state = Arc::new(PcState::new(config, store, audit));

        let auth = Arc::new(AuthService::new(Arc::clone(&state)));
        let workspace =
            Arc::new(WorkspaceEngine::new(Arc::clone(&state)).expect("init WorkspaceEngine"));
        let exec = Arc::new(ExecEngine::new(Arc::clone(&state)));
        let computer = Arc::new(ComputerEngine::new(Arc::clone(&state)));
        let mcp = Arc::new(McpServer::new(
            Arc::clone(&state),
            Arc::clone(&auth),
            Arc::clone(&workspace),
            Arc::clone(&exec),
            Arc::clone(&computer),
        ));

        Self {
            _root: root,
            data_dir,
            rw_workspace,
            ro_workspace,
            outside_dir,
            state,
            auth,
            workspace,
            exec,
            computer,
            mcp,
        }
    }

    /// Returns a fresh [`PcRouter`] serving MCP and OAuth endpoints.
    pub fn router(&self) -> PcRouter {
        self.mcp.http_router()
    }
}

/// Computes RFC 7636 PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(verifier)))`).
pub fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    pc_core::util::base64url_encode(&digest)
}

/// Builds a synthetic [`CallerIdentity`] for unit-level policy and state verification.
pub fn make_caller(
    max_profile: SecurityProfile,
    computer_scope: ComputerScope,
    resource: &str,
    is_gemini_web: bool,
) -> CallerIdentity {
    CallerIdentity {
        grant_id: "grant-test-001".to_string(),
        client_name: if is_gemini_web {
            "Gemini Web".to_string()
        } else {
            "Test MCP Client".to_string()
        },
        max_profile,
        computer_scope,
        resource: resource.to_string(),
        is_gemini_web,
    }
}

/// Tokens returned by a full OAuth 2.1 DCR + Pairing + PKCE S256 token exchange.
#[derive(Debug, Clone)]
pub struct IssuedTokenSet {
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub redirect_uri: String,
    pub resource: String,
}

/// Runs a complete OAuth 2.1 Dynamic Client Registration (RFC 7591), pairing code issuance,
/// consent authorization (with RFC 9207 `iss`), and PKCE S256 token exchange (with RFC 8707 `resource`).
pub fn obtain_oauth_token(
    harness: &TestHarness,
    client_name: &str,
    application_type: &str,
    max_profile: SecurityProfile,
    computer_scope: ComputerScope,
    resource: &str,
) -> IssuedTokenSet {
    let redirect_uri = "https://gemini.google.com/oauth/callback";

    // 1. Dynamic Client Registration (RFC 7591 + SEP-837 application_type)
    let reg_body = json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": application_type,
    });

    let (status, reg_json) = send_json_request(
        harness.router(),
        "POST",
        "/oauth/register",
        None,
        &[],
        reg_body,
    );
    assert!(
        status == StatusCode(201) || status == StatusCode::OK,
        "DCR failed with {status}: {reg_json}"
    );
    let client_id = reg_json["client_id"]
        .as_str()
        .expect("client_id in DCR response")
        .to_string();

    // 2. Issue a 2-minute pairing code
    let pairing = harness
        .auth
        .issue_pairing_code(max_profile, computer_scope)
        .expect("issue pairing code");

    // 3. PKCE S256 authorization consent
    let verifier =
        "pc-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let challenge = pkce_s256(verifier);
    let state_nonce = "csrf-state-xyz-123";

    let form_body = pc_core::util::form_urlencoded_encode(&[
        ("client_id", &client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", state_nonce),
        ("resource", resource),
        ("pairing_code", &pairing.code),
        ("decision", "approve"),
    ]);

    let auth_req = Request::new("POST", "/oauth/authorize")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("host", "127.0.0.1:8787")
        .with_body(form_body.into_bytes());

    let router = harness.router();
    let auth_resp = router.handle(auth_req);
    assert!(
        (300..400).contains(&auth_resp.status.as_u16()),
        "expected redirect from POST /oauth/authorize, got {}",
        auth_resp.status
    );

    let location = auth_resp
        .header("location")
        .expect("Location header on authorize redirect");
    let query = location
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q))
        .unwrap_or("");
    let auth_code = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == "code")
        .map(|(_, v)| v.to_owned())
        .expect("authorization code in redirect query");

    // 4. Token exchange (RFC 6749 + PKCE S256 + RFC 8707 resource)
    let token_form = pc_core::util::form_urlencoded_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &auth_code),
        ("redirect_uri", redirect_uri),
        ("client_id", &client_id),
        ("code_verifier", verifier),
        ("resource", resource),
    ]);

    let token_req = Request::new("POST", "/oauth/token")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("host", "127.0.0.1:8787")
        .with_body(token_form.into_bytes());

    let token_resp = router.handle(token_req);
    let token_status = token_resp.status;
    let token_json: Value =
        serde_json::from_slice(&token_resp.body).expect("parse token response JSON");
    assert_eq!(
        token_status,
        StatusCode::OK,
        "token exchange failed: {token_json}"
    );

    IssuedTokenSet {
        client_id,
        access_token: token_json["access_token"]
            .as_str()
            .expect("access_token in token response")
            .to_string(),
        refresh_token: token_json["refresh_token"].as_str().map(ToOwned::to_owned),
        redirect_uri: redirect_uri.to_string(),
        resource: resource.to_string(),
    }
}

/// Sends a JSON HTTP request to a [`PcRouter`] and returns `(StatusCode, parsed JSON Value)`.
pub fn send_json_request(
    router: PcRouter,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::new(method, uri)
        .with_header("content-type", "application/json")
        .with_header("accept", "application/json, text/event-stream")
        .with_header("host", "127.0.0.1:8787");

    if let Some(tok) = bearer {
        req = req.with_header("authorization", format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        req = req.with_header(k, *v);
    }

    req = req.with_body(serde_json::to_vec(&body).expect("serialize JSON request body"));

    let resp = router.handle(req);
    let status = resp.status;
    let value = if resp.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&resp.body) }))
    };
    (status, value)
}

/// Convenience helper for sending an MCP JSON-RPC 2.0 `tools/call` request.
pub fn call_mcp_tool(
    router: PcRouter,
    endpoint: &str,
    bearer: &str,
    tool_name: &str,
    arguments: Value,
) -> (StatusCode, Value) {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });
    send_json_request(
        router,
        "POST",
        endpoint,
        Some(bearer),
        &[("MCP-Protocol-Version", "2026-07-28")],
        payload,
    )
}

/// Returns true if an MCP JSON-RPC response indicates an error (either JSON-RPC `error`
/// object or `result.isError == true`).
pub fn is_mcp_error(body: &Value) -> bool {
    body.get("error").is_some_and(|e| !e.is_null())
        || body
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}
