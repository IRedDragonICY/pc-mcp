//! OAuth 2.1 Authorization Server and Protected Resource metadata for PC.
//!
//! Implements:
//! - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `/mcp/ro`)
//! - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
//! - RFC 7591 Dynamic Client Registration (`/oauth/register`) with SEP-837 `application_type`
//! - Static pre-registered client support (e.g. Gemini Dev Mode)
//! - Zero-JS HTML `/oauth/authorize` consent requiring a 2-minute single-use pairing code
//! - RFC 9207 `iss` authorization response parameter
//! - RFC 7636 mandatory PKCE `S256` verification
//! - RFC 8707 `resource` audience binding & validation
//! - OAuth 2.1 refresh token rotation with automatic token-family replay revocation
//! - RFC 7009 token revocation (`/oauth/revoke`)

use std::collections::HashSet;

use pc_core::mini_http::{Request, Response, StatusCode};
use pc_core::util::{
    append_query_params, base64_std_decode, base64url_encode, form_get, hex_encode,
    parse_form_urlencoded, url_host_and_port, url_scheme_host_port, utc_now_unix_secs, uuid_v4,
};
use pc_core::{
    CallerIdentity, ComputerScope, OAuthClientRecord, OAuthCodeRecord, OAuthGrantRecord,
    OAuthTokenRecord, PcError, SecurityProfile, StoreData,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AuthService;
use crate::pairing::consume_pairing_code_in_data;
use crate::tokens::{
    ACCESS_TOKEN_TTL_SECS, BearerCache, REFRESH_TOKEN_TTL_SECS, constant_time_eq_str,
    generate_opaque_token, sha256_bytes, sha256_hex,
};

/// Authorization code lifetime in seconds (2 minutes).
pub const AUTH_CODE_TTL_SECS: i64 = 120;

/// Full MCP scope list advertised by the primary `/mcp` resource.
const MCP_SCOPES: &[&str] = &["mcp:read", "mcp:write", "computer:observe", "computer:act"];

/// Read-only MCP scope list advertised by `/mcp/ro`.
const MCP_RO_SCOPES: &[&str] = &["mcp:read"];

/// Computes the PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`).
#[must_use]
pub fn compute_pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64url_encode(&digest)
}

/// Verifies a PKCE `S256` `code_verifier` against `expected_challenge` in constant time.
///
/// Enforces RFC 7636 verifier length (`43..=128`) and unreserved character set.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !(43..=128).contains(&code_verifier.len()) || !(43..=128).contains(&expected_challenge.len()) {
        return false;
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let computed = compute_pkce_s256_challenge(code_verifier);
    constant_time_eq_str(&computed, expected_challenge)
}

/// RFC 9728 OAuth Protected Resource Metadata document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedResourceMetadata {
    /// Canonical resource URI (e.g. `https://pc.example/mcp`).
    pub resource: String,
    /// List of authorization server issuer URLs protecting this resource.
    pub authorization_servers: Vec<String>,
    /// Supported bearer token transport methods.
    pub bearer_methods_supported: Vec<String>,
    /// Supported scopes for this resource.
    pub scopes_supported: Vec<String>,
}

/// RFC 8414 OAuth Authorization Server Metadata document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationServerMetadata {
    /// Canonical issuer identifier.
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// Dynamic client registration endpoint URL (RFC 7591).
    pub registration_endpoint: String,
    /// Supported OAuth response types (`["code"]`).
    pub response_types_supported: Vec<String>,
    /// Supported OAuth grant types (`["authorization_code", "refresh_token"]`).
    pub grant_types_supported: Vec<String>,
    /// Supported PKCE code challenge methods (`["S256"]`).
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported client authentication methods at the token endpoint.
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// RFC 9207 `iss` parameter support indicator.
    pub authorization_response_iss_parameter_supported: bool,
    /// Advertised scopes.
    pub scopes_supported: Vec<String>,
}

/// RFC 7591 Dynamic Client Registration request payload (including SEP-837 `application_type`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcrRequest {
    /// Human-readable client name.
    pub client_name: Option<String>,
    /// Exact redirect URIs allowed for this client.
    pub redirect_uris: Vec<String>,
    /// SEP-837 / RFC 7591 application type (`"web"` or `"native"`).
    pub application_type: Option<String>,
    /// Token endpoint authentication method (`"none"`, `"client_secret_post"`, `"client_secret_basic"`).
    pub token_endpoint_auth_method: Option<String>,
    /// Requested grant types.
    pub grant_types: Option<Vec<String>>,
    /// Requested response types.
    pub response_types: Option<Vec<String>>,
}

/// RFC 7591 Dynamic Client Registration response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcrResponse {
    /// Assigned client identifier.
    pub client_id: String,
    /// Issued client secret (omitted for public `"none"` clients).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Unix timestamp when the client identifier was issued.
    pub client_id_issued_at: i64,
    /// Client display name.
    pub client_name: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Registered `application_type` (`"web"` or `"native"`).
    pub application_type: String,
    /// Registered token endpoint auth method.
    pub token_endpoint_auth_method: String,
    /// Allowed grant types.
    pub grant_types: Vec<String>,
    /// Allowed response types.
    pub response_types: Vec<String>,
}

/// Specification for pre-registering a static OAuth client (e.g. Gemini Dev Mode).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticClientSpec {
    /// Pre-configured client identifier.
    pub client_id: String,
    /// Optional client secret (hashed with SHA-256 at rest).
    pub client_secret: Option<String>,
    /// Human-readable client name.
    pub client_name: String,
    /// Allowed redirect URIs.
    pub redirect_uris: Vec<String>,
    /// `"web"` or `"native"`.
    pub application_type: String,
    /// Whether this client is Gemini Web (applies web compatibility behavior).
    pub is_gemini_web: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredClient {
    pub(crate) client_id: String,
    pub(crate) client_secret_hash: Option<String>,
    pub(crate) client_name: String,
    pub(crate) redirect_uris: Vec<String>,
    pub(crate) application_type: String,
    pub(crate) is_gemini_web: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    pub(crate) token_type: String,
    pub(crate) expires_in: i64,
    pub(crate) refresh_token: String,
    pub(crate) scope: String,
}

#[derive(Debug, Serialize)]
struct OAuthErrorBody {
    error: &'static str,
    error_description: String,
}

/// Dispatches all OAuth 2.1 and discovery HTTP routes (`/.well-known/*` and `/oauth/*`).
///
/// Returns `None` if `req.path` is not an OAuth or discovery endpoint.
#[must_use]
pub fn handle_oauth_request(auth: &AuthService, req: &Request) -> Option<Response> {
    let method = req.method.as_str();
    match req.path.as_str() {
        "/.well-known/oauth-protected-resource"
        | "/.well-known/oauth-protected-resource/mcp" => Some(if method == "GET" {
            protected_resource_handler(auth)
        } else {
            method_not_allowed("GET")
        }),
        "/.well-known/oauth-protected-resource/mcp/ro" => Some(if method == "GET" {
            protected_resource_ro_handler(auth)
        } else {
            method_not_allowed("GET")
        }),
        "/.well-known/oauth-authorization-server" => Some(if method == "GET" {
            authorization_server_handler(auth)
        } else {
            method_not_allowed("GET")
        }),
        "/oauth/register" => Some(if method == "POST" {
            dcr_register_handler(auth, req)
        } else {
            method_not_allowed("POST")
        }),
        "/oauth/authorize" => Some(match method {
            "GET" => authorize_get_handler(auth, req),
            "POST" => authorize_post_handler(auth, req),
            _ => method_not_allowed("GET, POST"),
        }),
        "/oauth/token" => Some(if method == "POST" {
            token_handler(auth, req)
        } else {
            method_not_allowed("POST")
        }),
        "/oauth/revoke" => Some(if method == "POST" {
            revoke_handler(auth, req)
        } else {
            method_not_allowed("POST")
        }),
        _ => None,
    }
}

fn method_not_allowed(allow: &str) -> Response {
    oauth_error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_request",
        format!("method not allowed; expected {allow}"),
    )
    .with_header("allow", allow)
}

/// Builds the RFC 9728 Protected Resource Metadata for `/mcp` or `/mcp/ro`.
#[must_use]
pub fn protected_resource_metadata(origin: &str, read_only: bool) -> ProtectedResourceMetadata {
    let base = origin.trim_end_matches('/');
    let (resource, scopes) = if read_only {
        (
            format!("{base}/mcp/ro"),
            MCP_RO_SCOPES.iter().map(|s| (*s).to_string()).collect(),
        )
    } else {
        (
            format!("{base}/mcp"),
            MCP_SCOPES.iter().map(|s| (*s).to_string()).collect(),
        )
    };
    ProtectedResourceMetadata {
        resource,
        authorization_servers: vec![base.to_string()],
        bearer_methods_supported: vec!["header".to_string()],
        scopes_supported: scopes,
    }
}

/// Builds the RFC 8414 Authorization Server Metadata for `origin`.
#[must_use]
pub fn authorization_server_metadata(origin: &str) -> AuthorizationServerMetadata {
    let base = origin.trim_end_matches('/');
    AuthorizationServerMetadata {
        issuer: base.to_string(),
        authorization_endpoint: format!("{base}/oauth/authorize"),
        token_endpoint: format!("{base}/oauth/token"),
        registration_endpoint: format!("{base}/oauth/register"),
        response_types_supported: vec!["code".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        code_challenge_methods_supported: vec!["S256".to_string()],
        token_endpoint_auth_methods_supported: vec![
            "none".to_string(),
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
        ],
        authorization_response_iss_parameter_supported: true,
        scopes_supported: MCP_SCOPES.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn protected_resource_handler(auth: &AuthService) -> Response {
    let origin = auth.canonical_origin();
    Response::json(StatusCode::OK, &protected_resource_metadata(&origin, false))
}

fn protected_resource_ro_handler(auth: &AuthService) -> Response {
    let origin = auth.canonical_origin();
    Response::json(StatusCode::OK, &protected_resource_metadata(&origin, true))
}

fn authorization_server_handler(auth: &AuthService) -> Response {
    let origin = auth.canonical_origin();
    Response::json(StatusCode::OK, &authorization_server_metadata(&origin))
}

fn dcr_register_handler(auth: &AuthService, req: &Request) -> Response {
    let dcr_req: DcrRequest = match serde_json::from_slice(&req.body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                format!("invalid JSON body: {err}"),
            );
        }
    };

    let now = utc_now_unix_secs();
    let result = auth
        .state()
        .store
        .write_sync(|data| register_dcr_client_in_data(data, &dcr_req, now));

    match result {
        Ok(resp) => with_no_store(Response::json(StatusCode(201), &resp)),
        Err(PcError::InvalidInput(msg)) => {
            oauth_error_response(StatusCode::BAD_REQUEST, "invalid_client_metadata", msg)
        }
        Err(err) => oauth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            err.to_string(),
        ),
    }
}

fn authorize_get_handler(auth: &AuthService, req: &Request) -> Response {
    let origin = auth.canonical_origin();
    let pairs = parse_form_urlencoded(req.query.as_deref().unwrap_or(""));

    let validated = validate_authorize_params(
        auth,
        &origin,
        form_get(&pairs, "response_type"),
        form_get(&pairs, "client_id"),
        form_get(&pairs, "redirect_uri"),
        form_get(&pairs, "code_challenge"),
        form_get(&pairs, "code_challenge_method"),
        form_get(&pairs, "resource"),
    );

    let (client, redirect_uri, code_challenge, resource) = match validated {
        Ok(v) => v,
        Err(msg) => {
            return with_html_security_headers(Response::html(
                StatusCode::BAD_REQUEST,
                render_error_html(&msg),
            ));
        }
    };

    let scope = form_get(&pairs, "scope")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp:read")
        .to_string();

    let html = render_consent_html(
        &client,
        &redirect_uri,
        &code_challenge,
        form_get(&pairs, "state").unwrap_or(""),
        &scope,
        &resource,
        None,
    );

    with_html_security_headers(Response::html(StatusCode::OK, html))
}

fn authorize_post_handler(auth: &AuthService, req: &Request) -> Response {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return with_html_security_headers(Response::html(
                StatusCode::BAD_REQUEST,
                render_error_html("invalid UTF-8 form body"),
            ));
        }
    };
    let pairs = parse_form_urlencoded(body_str);

    let origin = auth.canonical_origin();
    let validated = validate_authorize_params(
        auth,
        &origin,
        Some("code"),
        form_get(&pairs, "client_id"),
        form_get(&pairs, "redirect_uri"),
        form_get(&pairs, "code_challenge"),
        form_get(&pairs, "code_challenge_method"),
        form_get(&pairs, "resource"),
    );

    let (client, redirect_uri, code_challenge, resource) = match validated {
        Ok(v) => v,
        Err(msg) => {
            return with_html_security_headers(Response::html(
                StatusCode::BAD_REQUEST,
                render_error_html(&msg),
            ));
        }
    };

    let state_param = form_get(&pairs, "state").unwrap_or("").to_string();
    let scope = form_get(&pairs, "scope")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp:read")
        .to_string();

    // User explicitly denied consent -> redirect with access_denied + RFC 9207 `iss`.
    if form_get(&pairs, "decision") != Some("approve") {
        return build_oauth_redirect(
            &redirect_uri,
            &[("error", "access_denied"), ("iss", &origin)],
            &state_param,
        );
    }

    let raw_pairing = form_get(&pairs, "pairing_code").unwrap_or("");
    let now = utc_now_unix_secs();

    let issued = auth.state().store.write_sync(|data| {
        let pairing = consume_pairing_code_in_data(data, raw_pairing, now)?;
        issue_authorization_code_in_data(
            data,
            &client.client_id,
            &redirect_uri,
            &code_challenge,
            &resource,
            &scope,
            pairing.max_profile,
            pairing.computer_scope,
            now,
        )
    });

    match issued {
        Ok(code) => build_oauth_redirect(
            &redirect_uri,
            &[("code", &code), ("iss", &origin)],
            &state_param,
        ),
        Err(PcError::Unauthorized(msg)) | Err(PcError::InvalidInput(msg)) => {
            let html = render_consent_html(
                &client,
                &redirect_uri,
                &code_challenge,
                &state_param,
                &scope,
                &resource,
                Some(&msg),
            );
            with_html_security_headers(Response::html(StatusCode::BAD_REQUEST, html))
        }
        Err(err) => with_html_security_headers(Response::html(
            StatusCode::INTERNAL_SERVER_ERROR,
            render_error_html(&err.to_string()),
        )),
    }
}

fn token_handler(auth: &AuthService, req: &Request) -> Response {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid UTF-8 form body".to_string(),
            );
        }
    };
    let pairs = parse_form_urlencoded(body_str);

    let Some(grant_type) = form_get(&pairs, "grant_type").filter(|s| !s.is_empty()) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing grant_type".to_string(),
        );
    };

    let basic_creds = parse_basic_auth(req);
    let client_id = form_get(&pairs, "client_id")
        .or_else(|| basic_creds.as_ref().map(|(id, _)| id.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let client_secret = form_get(&pairs, "client_secret")
        .or_else(|| basic_creds.as_ref().map(|(_, sec)| sec.as_str()))
        .map(str::to_string);

    let Some(client_id) = client_id else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "missing client_id".to_string(),
        );
    };

    let requested_resource = form_get(&pairs, "resource");
    let now = utc_now_unix_secs();

    match grant_type {
        "authorization_code" => {
            let Some(code) = form_get(&pairs, "code").filter(|s| !s.is_empty()) else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing authorization code".to_string(),
                );
            };
            let Some(redirect_uri) = form_get(&pairs, "redirect_uri").filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing redirect_uri".to_string(),
                );
            };
            let Some(code_verifier) = form_get(&pairs, "code_verifier").filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing mandatory PKCE code_verifier".to_string(),
                );
            };

            let res = auth.state().store.write_sync(|data| {
                Ok(exchange_authorization_code_in_data(
                    data,
                    auth.bearer_cache(),
                    &client_id,
                    client_secret.as_deref(),
                    code,
                    redirect_uri,
                    code_verifier,
                    requested_resource,
                    now,
                ))
            });

            match res {
                Ok(Ok(tok)) => with_no_store(Response::json(StatusCode::OK, &tok)),
                Ok(Err(OAuthTokenError {
                    status,
                    error,
                    description,
                })) => oauth_error_response(status, error, description),
                Err(err) => oauth_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    err.to_string(),
                ),
            }
        }
        "refresh_token" => {
            let Some(refresh_token) = form_get(&pairs, "refresh_token").filter(|s| !s.is_empty())
            else {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing refresh_token".to_string(),
                );
            };

            let res = auth.state().store.write_sync(|data| {
                Ok(exchange_refresh_token_in_data(
                    data,
                    auth.bearer_cache(),
                    &client_id,
                    client_secret.as_deref(),
                    refresh_token,
                    requested_resource,
                    now,
                ))
            });

            match res {
                Ok(Ok(tok)) => with_no_store(Response::json(StatusCode::OK, &tok)),
                Ok(Err(OAuthTokenError {
                    status,
                    error,
                    description,
                })) => oauth_error_response(status, error, description),
                Err(err) => oauth_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    err.to_string(),
                ),
            }
        }
        other => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            format!("unsupported grant_type '{other}'"),
        ),
    }
}

fn revoke_handler(auth: &AuthService, req: &Request) -> Response {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid UTF-8 form body".to_string(),
            );
        }
    };
    let pairs = parse_form_urlencoded(body_str);

    let Some(token) = form_get(&pairs, "token").filter(|s| !s.is_empty()) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing token".to_string(),
        );
    };

    let basic_creds = parse_basic_auth(req);
    let client_id = form_get(&pairs, "client_id")
        .or_else(|| basic_creds.as_ref().map(|(id, _)| id.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let client_secret = form_get(&pairs, "client_secret")
        .or_else(|| basic_creds.as_ref().map(|(_, sec)| sec.as_str()))
        .map(str::to_string);

    let now = utc_now_unix_secs();
    let res = auth.state().store.write_sync(|data| {
        Ok(revoke_token_in_data(
            data,
            auth.bearer_cache(),
            token,
            client_id.as_deref(),
            client_secret.as_deref(),
            now,
        ))
    });

    match res {
        Ok(Ok(())) => with_no_store(Response::empty(StatusCode::OK)),
        Ok(Err(OAuthTokenError {
            status,
            error,
            description,
        })) => oauth_error_response(status, error, description),
        Err(err) => oauth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            err.to_string(),
        ),
    }
}

fn revoke_token_in_data(
    data: &mut StoreData,
    bearer_cache: &BearerCache,
    token: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    now: i64,
) -> Result<(), OAuthTokenError> {
    if let Some(cid) = client_id {
        let client = load_client_in_data(data, cid).ok_or_else(|| {
            OAuthTokenError::new(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client_id")
        })?;
        verify_client_secret(&client, client_secret)?;
    }

    let token_hash_bytes = sha256_bytes(token);
    let token_hash_hex = hex_encode(&token_hash_bytes);

    let found = data
        .oauth_tokens
        .iter()
        .position(|t| constant_time_eq_str(&t.token_hash, &token_hash_hex));

    let Some(idx) = found else {
        // RFC 7009 §2.2: unknown tokens return 200 OK without leaking validity.
        return Ok(());
    };

    let (grant_id, family_id, token_type) = {
        let t = &data.oauth_tokens[idx];
        (
            t.grant_id.clone(),
            t.family_id.clone(),
            t.token_type.clone(),
        )
    };

    if let Some(cid) = client_id {
        let belongs_to_client = data
            .oauth_grants
            .iter()
            .any(|g| g.grant_id == grant_id && g.client_id == cid);
        if !belongs_to_client {
            return Ok(());
        }
    }

    if token_type == "refresh" {
        let _ = revoke_family_in_data(data, bearer_cache, &family_id, now);
    } else {
        if data.oauth_tokens[idx].revoked_at.is_none() {
            data.oauth_tokens[idx].revoked_at = Some(now);
        }
        bearer_cache.revoke_token(&token_hash_bytes);
    }

    Ok(())
}

#[derive(Debug)]
pub(crate) struct OAuthTokenError {
    pub(crate) status: StatusCode,
    pub(crate) error: &'static str,
    pub(crate) description: String,
}

impl OAuthTokenError {
    fn new(status: StatusCode, error: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            error,
            description: description.into(),
        }
    }
}

impl From<PcError> for OAuthTokenError {
    fn from(err: PcError) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            err.to_string(),
        )
    }
}

fn uuid_v4_simple() -> String {
    uuid_v4().replace('-', "")
}

/// Validates and registers a dynamic OAuth client (RFC 7591 + SEP-837 `application_type`).
pub(crate) fn register_dcr_client_in_data(
    data: &mut StoreData,
    req: &DcrRequest,
    now: i64,
) -> Result<DcrResponse, PcError> {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return Err(PcError::InvalidInput(
            "redirect_uris must contain between 1 and 16 URIs".to_string(),
        ));
    }

    for uri in &req.redirect_uris {
        validate_redirect_uri(uri)?;
    }

    let app_type = req
        .application_type
        .as_deref()
        .unwrap_or("web")
        .trim()
        .to_ascii_lowercase();
    if app_type != "web" && app_type != "native" {
        return Err(PcError::InvalidInput(
            "application_type must be 'web' or 'native'".to_string(),
        ));
    }

    let auth_method = req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return Err(PcError::InvalidInput(
            "token_endpoint_auth_method must be 'none', 'client_secret_post', or 'client_secret_basic'"
                .to_string(),
        ));
    }

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client")
        .chars()
        .take(128)
        .collect::<String>();

    let client_id = format!("pc_cli_{}", uuid_v4_simple());
    let (client_secret, client_secret_hash) = if auth_method == "none" {
        (None, None)
    } else {
        let secret = generate_opaque_token("pc_cs_")?;
        let hash = sha256_hex(&secret);
        (Some(secret), Some(hash))
    };

    data.oauth_clients.push(OAuthClientRecord {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
        application_type: app_type.clone(),
        token_endpoint_auth_method: auth_method.clone(),
        client_secret_hash,
        created_at: now,
    });

    Ok(DcrResponse {
        client_id,
        client_secret,
        client_id_issued_at: now,
        client_name,
        redirect_uris: req.redirect_uris.clone(),
        application_type: app_type,
        token_endpoint_auth_method: auth_method,
        grant_types: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        response_types: vec!["code".to_string()],
    })
}

/// Registers or updates a static pre-registered OAuth client (e.g., Gemini Dev Mode).
pub(crate) fn register_static_client_in_data(
    data: &mut StoreData,
    spec: &StaticClientSpec,
    now: i64,
) -> Result<(), PcError> {
    let client_id = spec.client_id.trim();
    if client_id.is_empty() {
        return Err(PcError::InvalidInput(
            "static client_id cannot be empty".to_string(),
        ));
    }
    if spec.redirect_uris.is_empty() {
        return Err(PcError::InvalidInput(
            "static client must define at least one redirect_uri".to_string(),
        ));
    }
    for uri in &spec.redirect_uris {
        validate_redirect_uri(uri)?;
    }

    let app_type = spec.application_type.trim().to_ascii_lowercase();
    if app_type != "web" && app_type != "native" {
        return Err(PcError::InvalidInput(
            "application_type must be 'web' or 'native'".to_string(),
        ));
    }

    let (secret_hash, auth_method) = match spec.client_secret.as_deref() {
        Some(sec) if !sec.is_empty() => (Some(sha256_hex(sec)), "client_secret_post"),
        _ => (None, "none"),
    };

    if let Some(existing) = data
        .oauth_clients
        .iter_mut()
        .find(|c| c.client_id == client_id)
    {
        existing.client_name = spec.client_name.trim().to_string();
        existing.redirect_uris = spec.redirect_uris.clone();
        existing.application_type = app_type;
        existing.token_endpoint_auth_method = auth_method.to_string();
        existing.client_secret_hash = secret_hash;
    } else {
        data.oauth_clients.push(OAuthClientRecord {
            client_id: client_id.to_string(),
            client_name: spec.client_name.trim().to_string(),
            redirect_uris: spec.redirect_uris.clone(),
            application_type: app_type,
            token_endpoint_auth_method: auth_method.to_string(),
            client_secret_hash: secret_hash,
            created_at: now,
        });
    }

    Ok(())
}

pub(crate) fn load_client_in_data(data: &StoreData, client_id: &str) -> Option<RegisteredClient> {
    let client = data
        .oauth_clients
        .iter()
        .find(|c| c.client_id == client_id)?;

    let is_gemini_web = infer_gemini_web(
        &client.application_type,
        &client.client_name,
        &client.redirect_uris,
    );

    Some(RegisteredClient {
        client_id: client.client_id.clone(),
        client_secret_hash: client.client_secret_hash.clone(),
        client_name: client.client_name.clone(),
        redirect_uris: client.redirect_uris.clone(),
        application_type: client.application_type.clone(),
        is_gemini_web,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_authorization_code_in_data(
    data: &mut StoreData,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    resource: &str,
    scope: &str,
    max_profile: SecurityProfile,
    computer_scope: ComputerScope,
    now: i64,
) -> Result<String, PcError> {
    let code = generate_opaque_token("pc_ac_")?;
    let code_hash = sha256_hex(&code);
    let expires_ts = now.saturating_add(AUTH_CODE_TTL_SECS);

    data.oauth_codes.push(OAuthCodeRecord {
        code_hash,
        client_id: client_id.to_string(),
        redirect_uri: redirect_uri.to_string(),
        code_challenge: code_challenge.to_string(),
        code_challenge_method: "S256".to_string(),
        resource: resource.to_string(),
        scope: scope.to_string(),
        max_profile,
        computer_scope,
        created_at: now,
        expires_at: expires_ts,
        consumed_at: None,
    });

    Ok(code)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange_authorization_code_in_data(
    data: &mut StoreData,
    _bearer_cache: &BearerCache,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    requested_resource: Option<&str>,
    now: i64,
) -> Result<TokenResponse, OAuthTokenError> {
    let client = load_client_in_data(data, client_id).ok_or_else(|| {
        OAuthTokenError::new(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client_id")
    })?;

    verify_client_secret(&client, client_secret)?;

    let code_hash = sha256_hex(code);

    // Atomically mark code as consumed while holding the store write lock.
    let consumed = {
        let Some(rec) = data.oauth_codes.iter_mut().find(|rec| {
            constant_time_eq_str(&rec.code_hash, &code_hash)
                && rec.consumed_at.is_none()
                && rec.expires_at > now
        }) else {
            return Err(OAuthTokenError::new(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "authorization code is invalid, expired, or already used",
            ));
        };
        rec.consumed_at = Some(now);
        (
            rec.client_id.clone(),
            rec.redirect_uri.clone(),
            rec.code_challenge.clone(),
            rec.code_challenge_method.clone(),
            rec.resource.clone(),
            rec.scope.clone(),
            rec.max_profile,
            rec.computer_scope,
        )
    };

    let (
        stored_client_id,
        stored_redirect_uri,
        stored_challenge,
        stored_method,
        stored_resource,
        stored_scope,
        max_profile,
        computer_scope,
    ) = consumed;

    if stored_client_id != client_id || stored_redirect_uri != redirect_uri {
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id or redirect_uri does not match authorization code",
        ));
    }

    if stored_method != "S256" {
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "only PKCE S256 is permitted",
        ));
    }

    // RFC 8707 resource audience validation.
    if let Some(req_res) = requested_resource.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = req_res.trim_end_matches('/');
        if !constant_time_eq_str(normalized, &stored_resource) {
            return Err(OAuthTokenError::new(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "requested resource does not match authorized resource audience",
            ));
        }
    }

    // Mandatory PKCE S256 verification.
    if !verify_pkce_s256(code_verifier, &stored_challenge) {
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE S256 verification failed",
        ));
    }

    let grant_id = format!("grant_{}", uuid_v4_simple());
    let family_id = format!("fam_{}", uuid_v4_simple());

    data.oauth_grants.push(OAuthGrantRecord {
        grant_id: grant_id.clone(),
        client_id: client.client_id,
        client_name: client.client_name,
        resource: stored_resource,
        scope: stored_scope.clone(),
        max_profile,
        computer_scope,
        is_gemini_web: client.is_gemini_web,
        created_at: now,
        revoked_at: None,
    });

    issue_token_pair_in_data(data, &grant_id, &family_id, None, &stored_scope, now)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange_refresh_token_in_data(
    data: &mut StoreData,
    bearer_cache: &BearerCache,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    requested_resource: Option<&str>,
    now: i64,
) -> Result<TokenResponse, OAuthTokenError> {
    let client = load_client_in_data(data, client_id).ok_or_else(|| {
        OAuthTokenError::new(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client_id")
    })?;
    verify_client_secret(&client, client_secret)?;

    let token_hash = sha256_hex(refresh_token);

    let token_idx = data
        .oauth_tokens
        .iter()
        .position(|t| t.token_type == "refresh" && constant_time_eq_str(&t.token_hash, &token_hash))
        .ok_or_else(|| {
            OAuthTokenError::new(StatusCode::BAD_REQUEST, "invalid_grant", "invalid refresh token")
        })?;

    let (grant_id, family_id, expires_at, consumed_at, token_revoked_at) = {
        let t = &data.oauth_tokens[token_idx];
        (
            t.grant_id.clone(),
            t.family_id.clone(),
            t.expires_at,
            t.consumed_at,
            t.revoked_at,
        )
    };

    let (grant_client_id, grant_resource, grant_scope, grant_revoked_at) = data
        .oauth_grants
        .iter()
        .find(|g| g.grant_id == grant_id)
        .map(|g| {
            (
                g.client_id.clone(),
                g.resource.clone(),
                g.scope.clone(),
                g.revoked_at,
            )
        })
        .ok_or_else(|| {
            OAuthTokenError::new(StatusCode::BAD_REQUEST, "invalid_grant", "invalid refresh token")
        })?;

    if grant_client_id != client_id {
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token does not belong to client",
        ));
    }

    // REPLAY DETECTION: If this refresh token was already rotated (consumed) or revoked,
    // immediately revoke the entire token family and synchronously evict cached bearer tokens.
    if consumed_at.is_some() || token_revoked_at.is_some() || grant_revoked_at.is_some() {
        let _ = revoke_family_in_data(data, bearer_cache, &family_id, now);
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token replay detected; entire token family revoked",
        ));
    }

    if expires_at <= now {
        return Err(OAuthTokenError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token expired",
        ));
    }

    // RFC 8707 resource audience check on refresh.
    if let Some(req_res) = requested_resource.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = req_res.trim_end_matches('/');
        if !constant_time_eq_str(normalized, &grant_resource) {
            return Err(OAuthTokenError::new(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "requested resource does not match grant resource audience",
            ));
        }
    }

    // Mark the presented refresh token as consumed (rotated) under the exclusive write lock.
    data.oauth_tokens[token_idx].consumed_at = Some(now);

    issue_token_pair_in_data(
        data,
        &grant_id,
        &family_id,
        Some(&token_hash),
        &grant_scope,
        now,
    )
}

fn issue_token_pair_in_data(
    data: &mut StoreData,
    grant_id: &str,
    family_id: &str,
    parent_refresh_hash: Option<&str>,
    scope: &str,
    now: i64,
) -> Result<TokenResponse, OAuthTokenError> {
    let access_token = generate_opaque_token("pc_at_")?;
    let refresh_token = generate_opaque_token("pc_rt_")?;
    let access_hash = sha256_hex(&access_token);
    let refresh_hash = sha256_hex(&refresh_token);

    let access_exp = now.saturating_add(ACCESS_TOKEN_TTL_SECS);
    let refresh_exp = now.saturating_add(REFRESH_TOKEN_TTL_SECS);
    let parent = parent_refresh_hash.map(str::to_string);

    data.oauth_tokens.push(OAuthTokenRecord {
        token_hash: access_hash,
        grant_id: grant_id.to_string(),
        token_type: "access".to_string(),
        family_id: family_id.to_string(),
        parent_token_hash: parent.clone(),
        created_at: now,
        expires_at: access_exp,
        consumed_at: None,
        revoked_at: None,
    });

    data.oauth_tokens.push(OAuthTokenRecord {
        token_hash: refresh_hash,
        grant_id: grant_id.to_string(),
        token_type: "refresh".to_string(),
        family_id: family_id.to_string(),
        parent_token_hash: parent,
        created_at: now,
        expires_at: refresh_exp,
        consumed_at: None,
        revoked_at: None,
    });

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ACCESS_TOKEN_TTL_SECS,
        refresh_token,
        scope: scope.to_string(),
    })
}

/// Revokes an entire token family in the store and synchronously evicts all grants
/// belonging to that family from the in-memory [`BearerCache`].
pub(crate) fn revoke_family_in_data(
    data: &mut StoreData,
    bearer_cache: &BearerCache,
    family_id: &str,
    now: i64,
) -> usize {
    let mut grant_ids: HashSet<String> = HashSet::new();
    for token in &mut data.oauth_tokens {
        if token.family_id == family_id {
            grant_ids.insert(token.grant_id.clone());
            if token.revoked_at.is_none() {
                token.revoked_at = Some(now);
            }
        }
    }

    let mut revoked_grants = 0usize;
    for gid in &grant_ids {
        for grant in &mut data.oauth_grants {
            if grant.grant_id == *gid && grant.revoked_at.is_none() {
                grant.revoked_at = Some(now);
                revoked_grants += 1;
            }
        }
        bearer_cache.revoke_grant(gid);
    }

    revoked_grants
}

/// Revokes a single grant and all its tokens in the store and synchronously in [`BearerCache`].
pub(crate) fn revoke_grant_in_data(
    data: &mut StoreData,
    bearer_cache: &BearerCache,
    grant_id: &str,
    now: i64,
) -> bool {
    for token in &mut data.oauth_tokens {
        if token.grant_id == grant_id && token.revoked_at.is_none() {
            token.revoked_at = Some(now);
        }
    }

    let mut affected = false;
    for grant in &mut data.oauth_grants {
        if grant.grant_id == grant_id && grant.revoked_at.is_none() {
            grant.revoked_at = Some(now);
            affected = true;
        }
    }

    bearer_cache.revoke_grant(grant_id);
    affected
}

/// Revokes all active grants and tokens globally, clearing [`BearerCache`] synchronously.
pub(crate) fn revoke_all_sessions_in_data(
    data: &mut StoreData,
    bearer_cache: &BearerCache,
    now: i64,
) -> usize {
    for token in &mut data.oauth_tokens {
        if token.revoked_at.is_none() {
            token.revoked_at = Some(now);
        }
    }

    let mut revoked_grants = 0usize;
    for grant in &mut data.oauth_grants {
        if grant.revoked_at.is_none() {
            grant.revoked_at = Some(now);
            revoked_grants += 1;
        }
    }

    bearer_cache.clear();
    revoked_grants
}

/// Looks up and verifies an access token in the store, checking expiration, revocation,
/// constant-time hash equality, and RFC 8707 `expected_resource` audience binding.
pub(crate) fn lookup_access_token_in_data(
    data: &StoreData,
    token_hash_bytes: &[u8; 32],
    expected_resource: &str,
    now: i64,
) -> Result<(CallerIdentity, i64), PcError> {
    let token_hash_hex = hex_encode(token_hash_bytes);

    let Some(token) = data.oauth_tokens.iter().find(|t| {
        t.token_type == "access"
            && t.revoked_at.is_none()
            && t.expires_at > now
            && constant_time_eq_str(&t.token_hash, &token_hash_hex)
    }) else {
        return Err(PcError::Unauthorized(
            "invalid, expired, or revoked bearer token".to_string(),
        ));
    };

    let Some(grant) = data
        .oauth_grants
        .iter()
        .find(|g| g.grant_id == token.grant_id && g.revoked_at.is_none())
    else {
        return Err(PcError::Unauthorized(
            "invalid, expired, or revoked bearer token".to_string(),
        ));
    };

    // Constant-time verification of RFC 8707 resource audience.
    let expected_norm = expected_resource.trim().trim_end_matches('/');
    let stored_norm = grant.resource.trim().trim_end_matches('/');
    if !constant_time_eq_str(stored_norm, expected_norm) {
        return Err(PcError::Unauthorized(
            "bearer token audience does not match target resource".to_string(),
        ));
    }

    let identity = CallerIdentity {
        grant_id: grant.grant_id.clone(),
        client_name: grant.client_name.clone(),
        max_profile: grant.max_profile,
        computer_scope: grant.computer_scope,
        resource: stored_norm.to_string(),
        is_gemini_web: grant.is_gemini_web,
    };

    Ok((identity, token.expires_at))
}

#[allow(clippy::too_many_arguments)]
fn validate_authorize_params(
    auth: &AuthService,
    origin: &str,
    response_type: Option<&str>,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
    requested_resource: Option<&str>,
) -> Result<(RegisteredClient, String, String, String), String> {
    if response_type != Some("code") {
        return Err("response_type must be 'code'".to_string());
    }

    if code_challenge_method != Some("S256") {
        return Err("PKCE code_challenge_method must be 'S256'".to_string());
    }

    let challenge = code_challenge
        .map(str::trim)
        .filter(|c| (43..=128).contains(&c.len()))
        .ok_or_else(|| "missing or invalid PKCE S256 code_challenge".to_string())?;

    let client_id_clean = client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing client_id".to_string())?;

    let redirect_uri = redirect_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing redirect_uri".to_string())?;

    let client = auth
        .state()
        .store
        .read_sync(|data| Ok(load_client_in_data(data, client_id_clean)))
        .map_err(|e| format!("failed to load client: {e}"))?
        .ok_or_else(|| "unknown OAuth client_id".to_string())?;

    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err("redirect_uri is not registered for this client".to_string());
    }

    let resource = normalize_and_validate_resource(origin, requested_resource)
        .map_err(|e| e.to_string())?;

    Ok((
        client,
        redirect_uri.to_string(),
        challenge.to_string(),
        resource,
    ))
}

pub(crate) fn normalize_and_validate_resource(
    origin: &str,
    requested: Option<&str>,
) -> Result<String, PcError> {
    let base = origin.trim_end_matches('/');
    let mcp = format!("{base}/mcp");
    let mcp_ro = format!("{base}/mcp/ro");

    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(mcp);
    };

    let candidate = raw.trim_end_matches('/');
    if candidate == mcp || candidate == mcp_ro {
        Ok(candidate.to_string())
    } else {
        Err(PcError::InvalidInput(format!(
            "unsupported RFC 8707 resource '{raw}'; expected '{mcp}' or '{mcp_ro}'"
        )))
    }
}

fn verify_client_secret(
    client: &RegisteredClient,
    provided_secret: Option<&str>,
) -> Result<(), OAuthTokenError> {
    let Some(expected_hash) = client.client_secret_hash.as_deref() else {
        return Ok(());
    };
    let Some(secret) = provided_secret.filter(|s| !s.is_empty()) else {
        return Err(OAuthTokenError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client authentication required",
        ));
    };
    let provided_hash = sha256_hex(secret);
    if !constant_time_eq_str(&provided_hash, expected_hash) {
        return Err(OAuthTokenError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "invalid client_secret",
        ));
    }
    Ok(())
}

fn validate_redirect_uri(uri: &str) -> Result<(), PcError> {
    if uri.contains('#') {
        return Err(PcError::InvalidInput(
            "redirect_uri must not contain a URI fragment".to_string(),
        ));
    }

    let (scheme, host, _port) = url_scheme_host_port(uri)
        .ok_or_else(|| PcError::InvalidInput(format!("invalid redirect_uri '{uri}'")))?;

    if host.is_empty() {
        return Err(PcError::InvalidInput(format!(
            "invalid redirect_uri '{uri}'"
        )));
    }

    match scheme.as_str() {
        "https" => Ok(()),
        "http" => {
            let host_lower = host.to_ascii_lowercase();
            let is_loopback = matches!(
                host_lower.as_str(),
                "localhost" | "127.0.0.1" | "[::1]" | "::1"
            );
            if is_loopback {
                Ok(())
            } else {
                Err(PcError::InvalidInput(
                    "http redirect_uri is only permitted for loopback hosts".to_string(),
                ))
            }
        }
        _ => Err(PcError::InvalidInput(
            "redirect_uri must use https or loopback http".to_string(),
        )),
    }
}

fn infer_gemini_web(app_type: &str, client_name: &str, redirect_uris: &[String]) -> bool {
    if app_type != "web" {
        return false;
    }
    if client_name.to_ascii_lowercase().contains("gemini") {
        return true;
    }
    redirect_uris.iter().any(|u| {
        url_host_and_port(u)
            .map(|(host, _)| host.to_ascii_lowercase())
            .is_some_and(|h| {
                h == "gemini.google.com"
                    || h.ends_with(".google.com")
                    || h.ends_with(".googleusercontent.com")
            })
    })
}

fn parse_basic_auth(req: &Request) -> Option<(String, String)> {
    let auth_hdr = req.header("authorization")?;
    let b64 = auth_hdr.strip_prefix("Basic ")?.trim();
    let decoded = base64_std_decode(b64).ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (id, secret) = creds.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

fn build_oauth_redirect(
    redirect_uri: &str,
    params: &[(&str, &str)],
    state_param: &str,
) -> Response {
    if url_scheme_host_port(redirect_uri).is_none() {
        return with_html_security_headers(Response::html(
            StatusCode::BAD_REQUEST,
            render_error_html("invalid redirect_uri"),
        ));
    }

    let mut all_params: Vec<(&str, &str)> = Vec::with_capacity(params.len() + 1);
    all_params.extend_from_slice(params);
    if !state_param.is_empty() {
        all_params.push(("state", state_param));
    }
    let target = append_query_params(redirect_uri, &all_params);
    with_no_store(Response::redirect(StatusCode::SEE_OTHER, target))
}

fn oauth_error_response(status: StatusCode, error: &'static str, description: String) -> Response {
    let body = OAuthErrorBody {
        error,
        error_description: description,
    };
    with_no_store(Response::json(status, &body))
}

fn with_no_store(resp: Response) -> Response {
    resp.with_header("cache-control", "no-store")
        .with_header("pragma", "no-cache")
}

fn with_html_security_headers(resp: Response) -> Response {
    with_no_store(resp)
        .with_header(
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'",
        )
        .with_header("x-frame-options", "DENY")
        .with_header("referrer-policy", "no-referrer")
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the zero-JavaScript HTML5 OAuth consent page requiring a 2-minute pairing code.
fn render_consent_html(
    client: &RegisteredClient,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
    scope: &str,
    resource: &str,
    error_message: Option<&str>,
) -> String {
    let error_banner = match error_message {
        Some(msg) => format!(
            "<div class=\"err\" role=\"alert\">{}</div>",
            html_escape(msg)
        ),
        None => String::new(),
    };

    format!(
        "<!DOCTYPE html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>PC — Local Linux MCP</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;display:flex;justify-content:center}}
main{{max-width:480px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px}}
h1{{margin:0 0 12px;font-size:1.25rem;color:#f8fafc}}
dl{{display:grid;grid-template-columns:120px 1fr;gap:8px 12px;font-size:.9rem;margin:16px 0}}
dt{{color:#94a3b8}}dd{{margin:0;word-break:break-all;color:#f1f5f9}}
label{{display:block;margin-top:16px;font-weight:600;font-size:.9rem}}
input[type=text]{{width:100%;box-sizing:border-box;margin-top:6px;padding:10px 12px;font-size:1.1rem;letter-spacing:.12em;text-transform:uppercase;background:#0f172a;color:#f8fafc;border:1px solid #475569;border-radius:8px}}
.actions{{display:flex;gap:12px;margin-top:20px}}
button{{flex:1;padding:10px 14px;border-radius:8px;border:0;font-weight:600;cursor:pointer}}
.approve{{background:#22c55e;color:#052e16}}
.deny{{background:#475569;color:#f8fafc}}
.err{{background:#7f1d1d;color:#fecaca;border:1px solid #dc2626;padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:.9rem}}
</style>
</head>
<body>
<main>
<h1>PC Pairing</h1>
{error_banner}
<p>Enter the single-use 2-minute pairing code from your local PC terminal to authorize this client.</p>
<dl>
<dt>Client</dt><dd>{client_name}</dd>
<dt>Type</dt><dd>{app_type}</dd>
<dt>Resource</dt><dd>{resource}</dd>
<dt>Scope</dt><dd>{scope}</dd>
<dt>Redirect URI</dt><dd>{redirect_uri}</dd>
</dl>
<form method=\"post\" action=\"/oauth/authorize\">
<input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">
<input type=\"hidden\" name=\"redirect_uri\" value=\"{redirect_uri}\">
<input type=\"hidden\" name=\"code_challenge\" value=\"{code_challenge}\">
<input type=\"hidden\" name=\"code_challenge_method\" value=\"S256\">
<input type=\"hidden\" name=\"state\" value=\"{state}\">
<input type=\"hidden\" name=\"scope\" value=\"{scope}\">
<input type=\"hidden\" name=\"resource\" value=\"{resource}\">
<label for=\"pairing_code\">Pairing Code (XXXX-XXXX)</label>
<input id=\"pairing_code\" name=\"pairing_code\" type=\"text\" autocomplete=\"one-time-code\" placeholder=\"XXXX-XXXX\" maxlength=\"12\">
<div class=\"actions\">
<button class=\"approve\" type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>
<button class=\"deny\" type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>
</div>
</form>
</main>
</body>
</html>",
        error_banner = error_banner,
        client_name = html_escape(&client.client_name),
        app_type = html_escape(&client.application_type),
        resource = html_escape(resource),
        scope = html_escape(scope),
        redirect_uri = html_escape(redirect_uri),
        client_id = html_escape(&client.client_id),
        code_challenge = html_escape(code_challenge),
        state = html_escape(state),
    )
}

fn render_error_html(message: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>PC — Local Linux MCP | Authorization Error</title></head><body><h1>Authorization Error</h1><p>{}</p></body></html>",
        html_escape(message)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::pairing::issue_pairing_code_in_data;
    use pc_core::StateStore;
    use std::time::Duration as StdDuration;

    #[test]
    fn pkce_s256_verifies_rfc7636_test_vector_and_rejects_mismatch() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_pkce_s256_challenge(verifier), expected);
        assert!(verify_pkce_s256(verifier, expected));

        // Wrong verifier or short verifier MUST fail.
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            expected
        ));
        assert!(!verify_pkce_s256("too-short", expected));
        assert!(!verify_pkce_s256(
            "invalid spaces in verifier string 12345678901234567890",
            expected
        ));
    }

    #[test]
    fn dcr_and_static_client_registration_and_metadata_match_rfcs() {
        let store = StateStore::open_in_memory().unwrap();
        let now = utc_now_unix_secs();

        let prm = protected_resource_metadata("https://pc.example.com/", false);
        assert_eq!(prm.resource, "https://pc.example.com/mcp");
        assert_eq!(prm.authorization_servers, vec!["https://pc.example.com"]);

        let prm_ro = protected_resource_metadata("https://pc.example.com", true);
        assert_eq!(prm_ro.resource, "https://pc.example.com/mcp/ro");
        assert_eq!(prm_ro.scopes_supported, vec!["mcp:read"]);

        let asm = authorization_server_metadata("https://pc.example.com");
        assert_eq!(asm.issuer, "https://pc.example.com");
        assert_eq!(asm.code_challenge_methods_supported, vec!["S256"]);
        assert!(asm.authorization_response_iss_parameter_supported);

        let dcr = store
            .write_sync(|data| {
                register_dcr_client_in_data(
                    data,
                    &DcrRequest {
                        client_name: Some("Gemini Web".to_string()),
                        redirect_uris: vec!["https://gemini.google.com/oauth/callback".to_string()],
                        application_type: Some("web".to_string()),
                        token_endpoint_auth_method: Some("none".to_string()),
                        grant_types: None,
                        response_types: None,
                    },
                    now,
                )
            })
            .unwrap();
        assert_eq!(dcr.application_type, "web");
        assert!(dcr.client_secret.is_none());

        let loaded = store
            .read_sync(|data| Ok(load_client_in_data(data, &dcr.client_id)))
            .unwrap()
            .unwrap();
        assert!(loaded.is_gemini_web);

        // Static pre-registered client for Gemini Dev Mode.
        store
            .write_sync(|data| {
                register_static_client_in_data(
                    data,
                    &StaticClientSpec {
                        client_id: "gemini-dev-static".to_string(),
                        client_secret: Some("dev-secret-123".to_string()),
                        client_name: "Gemini Dev Mode".to_string(),
                        redirect_uris: vec!["http://127.0.0.1:9999/callback".to_string()],
                        application_type: "native".to_string(),
                        is_gemini_web: false,
                    },
                    now,
                )
            })
            .unwrap();
        let static_cli = store
            .read_sync(|data| Ok(load_client_in_data(data, "gemini-dev-static")))
            .unwrap()
            .unwrap();
        assert!(static_cli.client_secret_hash.is_some());
        assert_eq!(static_cli.application_type, "native");
    }

    #[test]
    fn refresh_token_rotation_and_family_replay_revocation() {
        let store = StateStore::open_in_memory().unwrap();
        let cache = BearerCache::new(64, StdDuration::from_secs(300));
        let now = utc_now_unix_secs();

        store
            .write_sync(|data| {
                let dcr = register_dcr_client_in_data(
                    data,
                    &DcrRequest {
                        client_name: Some("CLI Client".to_string()),
                        redirect_uris: vec!["http://127.0.0.1:8888/cb".to_string()],
                        application_type: Some("native".to_string()),
                        token_endpoint_auth_method: Some("none".to_string()),
                        grant_types: None,
                        response_types: None,
                    },
                    now,
                )?;

                let pairing = issue_pairing_code_in_data(
                    data,
                    SecurityProfile::Standard,
                    ComputerScope::Observe,
                    now,
                )?;
                let consumed = consume_pairing_code_in_data(data, &pairing.code, now)?;

                let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
                let challenge = compute_pkce_s256_challenge(verifier);
                let resource = "https://pc.example.com/mcp";

                let auth_code = issue_authorization_code_in_data(
                    data,
                    &dcr.client_id,
                    "http://127.0.0.1:8888/cb",
                    &challenge,
                    resource,
                    "mcp:read mcp:write",
                    consumed.max_profile,
                    consumed.computer_scope,
                    now,
                )?;

                // Exchange code -> token pair #1.
                let tok1 = exchange_authorization_code_in_data(
                    data,
                    &cache,
                    &dcr.client_id,
                    None,
                    &auth_code,
                    "http://127.0.0.1:8888/cb",
                    verifier,
                    Some(resource),
                    now,
                )
                .unwrap();

                // Verify access token #1 works and gets cached.
                let h1 = sha256_bytes(&tok1.access_token);
                let (id1, exp1) = lookup_access_token_in_data(data, &h1, resource, now)?;
                assert_eq!(id1.max_profile, SecurityProfile::Standard);
                assert_eq!(id1.computer_scope, ComputerScope::Observe);
                cache.insert(h1, id1, exp1);

                // Wrong resource audience MUST be rejected (RFC 8707).
                assert!(matches!(
                    lookup_access_token_in_data(
                        data,
                        &h1,
                        "https://pc.example.com/mcp/ro",
                        now
                    ),
                    Err(PcError::Unauthorized(_))
                ));

                // Rotate refresh token #1 -> token pair #2.
                let tok2 = exchange_refresh_token_in_data(
                    data,
                    &cache,
                    &dcr.client_id,
                    None,
                    &tok1.refresh_token,
                    Some(resource),
                    now + 5,
                )
                .unwrap();
                assert_ne!(tok2.refresh_token, tok1.refresh_token);

                let h2 = sha256_bytes(&tok2.access_token);
                let (id2, exp2) = lookup_access_token_in_data(data, &h2, resource, now + 5)?;
                cache.insert(h2, id2, exp2);

                // REPLAY ATTACK: presenting already-rotated refresh_token #1 MUST revoke the entire family!
                let replay_err = exchange_refresh_token_in_data(
                    data,
                    &cache,
                    &dcr.client_id,
                    None,
                    &tok1.refresh_token,
                    Some(resource),
                    now + 10,
                )
                .unwrap_err();
                assert_eq!(replay_err.error, "invalid_grant");

                // Both the cached bearer tokens AND tok2's refresh/access tokens MUST now be revoked!
                assert!(cache.get(&h1, resource).is_none());
                assert!(cache.get(&h2, resource).is_none());
                assert!(matches!(
                    lookup_access_token_in_data(data, &h2, resource, now + 11),
                    Err(PcError::Unauthorized(_))
                ));
                let tok2_refresh_after_revoke = exchange_refresh_token_in_data(
                    data,
                    &cache,
                    &dcr.client_id,
                    None,
                    &tok2.refresh_token,
                    Some(resource),
                    now + 11,
                );
                assert!(tok2_refresh_after_revoke.is_err());

                Ok(())
            })
            .unwrap();
    }
}
