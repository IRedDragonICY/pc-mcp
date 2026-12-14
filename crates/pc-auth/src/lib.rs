#![forbid(unsafe_code)]

//! OAuth 2.1, mandatory PKCE `S256`, single-use Crockford Base32 pairing codes,
//! constant-time bearer verification with bounded 300s LRU caching, Fail2Ban,
//! DNS-rebinding `Origin`/`Host` guard, and proxy-header kill-switch for PC.

pub mod fail2ban;
pub mod oauth;
pub mod pairing;
pub mod tokens;

use std::net::IpAddr;
use std::sync::Arc;

use pc_core::mini_http::{Request, Response};
use pc_core::util::utc_now_unix_secs;
use pc_core::{CallerIdentity, ComputerScope, PcError, PcState, SecurityProfile};

pub use fail2ban::{
    DEFAULT_BAN_DURATION, DEFAULT_FAILURE_WINDOW, DEFAULT_MAX_FAILURES, Fail2Ban,
    allowed_hosts_for_listener, has_proxy_headers, validate_origin_and_host,
};
pub use oauth::{
    AUTH_CODE_TTL_SECS, AuthorizationServerMetadata, DcrRequest, DcrResponse,
    ProtectedResourceMetadata, StaticClientSpec, authorization_server_metadata,
    compute_pkce_s256_challenge, handle_oauth_request, protected_resource_metadata,
    verify_pkce_s256,
};
pub use pairing::{
    ConsumedPairing, PAIRING_CODE_TTL_SECS, PairingCodeReceipt, consume_pairing_code,
    generate_pairing_code, hash_pairing_code, normalize_pairing_code,
};
pub use tokens::{
    ACCESS_TOKEN_TTL_SECS, BearerCache, DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL,
    REFRESH_TOKEN_TTL_SECS, constant_time_eq_bytes, constant_time_eq_str, generate_opaque_token,
    sha256_bytes, sha256_hex,
};

use crate::oauth::{
    lookup_access_token_in_data, register_static_client_in_data, revoke_all_sessions_in_data,
    revoke_grant_in_data,
};
use crate::tokens::SingleFlight;

#[derive(Debug)]
struct AuthServiceInner {
    state: Arc<PcState>,
    bearer_cache: BearerCache,
    single_flight: SingleFlight,
    fail2ban: Fail2Ban,
}

/// Primary authentication & OAuth 2.1 service for PC.
///
/// Cheaply cloneable (`Arc`-backed) so it can be shared between HTTP handlers,
/// MCP bearer verification, and the local admin server.
#[derive(Debug, Clone)]
pub struct AuthService {
    inner: Arc<AuthServiceInner>,
}

impl AuthService {
    /// Constructs a new [`AuthService`] backed by `state`.
    #[must_use]
    pub fn new(state: Arc<PcState>) -> Self {
        Self {
            inner: Arc::new(AuthServiceInner {
                state,
                bearer_cache: BearerCache::new(DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL),
                single_flight: SingleFlight::new(),
                fail2ban: Fail2Ban::new(),
            }),
        }
    }

    /// Dispatches RFC 9728, RFC 8414, RFC 7591 DCR, zero-JS `/oauth/authorize`,
    /// `/oauth/token`, and RFC 7009 `/oauth/revoke` requests.
    ///
    /// Returns `None` if `req.path` is not an OAuth or discovery route.
    #[must_use]
    pub fn handle_oauth_request(&self, req: &Request) -> Option<Response> {
        oauth::handle_oauth_request(self, req)
    }

    /// Issues a single-use 8-character Crockford Base32 (`XXXX-XXXX`) pairing code
    /// valid for 120 seconds, bound to `max_profile` and `computer_scope`.
    pub fn issue_pairing_code(
        &self,
        max_profile: SecurityProfile,
        computer_scope: ComputerScope,
    ) -> Result<PairingCodeReceipt, PcError> {
        pairing::issue_pairing_code(&self.inner.state.store, max_profile, computer_scope)
    }

    /// Verifies a raw bearer token against `expected_resource` (RFC 8707 audience),
    /// using the bounded 300s in-memory LRU cache, single-flight store deduplication,
    /// constant-time `subtle` comparisons, and per-IP [`Fail2Ban`] protection.
    pub fn verify_bearer(
        &self,
        token: &str,
        expected_resource: &str,
        peer_ip: IpAddr,
    ) -> Result<CallerIdentity, PcError> {
        // 1. Fail2Ban gate before any cryptographic or store work.
        self.inner.fail2ban.check_allowed(peer_ip)?;

        let trimmed = token.trim();
        if trimmed.is_empty() {
            self.inner.fail2ban.record_failure(peer_ip);
            return Err(PcError::Unauthorized("missing bearer token".to_string()));
        }

        let expected_norm = expected_resource.trim().trim_end_matches('/');
        let token_hash = sha256_bytes(trimmed);

        // 2. Fast path: bounded in-memory LRU cache (300s TTL, constant-time verified).
        if let Some(identity) = self.inner.bearer_cache.get(&token_hash, expected_norm) {
            self.inner.fail2ban.record_success(peer_ip);
            return Ok(identity);
        }

        // 3. Single-flight store lookup so concurrent misses for the same token
        //    only hit the store once.
        let result = self.inner.single_flight.run(token_hash, || {
            if let Some(identity) = self.inner.bearer_cache.get(&token_hash, expected_norm) {
                return Ok(identity);
            }

            let now = utc_now_unix_secs();
            let (identity, expires_at) = self.inner.state.store.read_sync(|data| {
                lookup_access_token_in_data(data, &token_hash, expected_norm, now)
            })?;

            self.inner
                .bearer_cache
                .insert(token_hash, identity.clone(), expires_at);
            Ok(identity)
        });

        match result {
            Ok(identity) => {
                self.inner.fail2ban.record_success(peer_ip);
                Ok(identity)
            }
            Err(err) => {
                if matches!(err, PcError::Unauthorized(_)) {
                    self.inner.fail2ban.record_failure(peer_ip);
                }
                Err(err)
            }
        }
    }

    /// Revokes all active OAuth grants and tokens in the store and synchronously
    /// clears the in-memory bearer cache. Returns the count of revoked grants.
    pub fn revoke_all_sessions(&self) -> Result<usize, PcError> {
        let now = utc_now_unix_secs();
        self.inner.state.store.write_sync(|data| {
            Ok(revoke_all_sessions_in_data(
                data,
                &self.inner.bearer_cache,
                now,
            ))
        })
    }

    /// Revokes a single OAuth grant by `grant_id` and synchronously evicts its
    /// tokens from the in-memory bearer cache.
    pub fn revoke_grant(&self, grant_id: &str) -> Result<bool, PcError> {
        let now = utc_now_unix_secs();
        self.inner.state.store.write_sync(|data| {
            Ok(revoke_grant_in_data(
                data,
                &self.inner.bearer_cache,
                grant_id,
                now,
            ))
        })
    }

    /// Pre-registers or updates a static OAuth client (e.g. for Gemini Dev Mode).
    pub fn register_static_client(&self, spec: &StaticClientSpec) -> Result<(), PcError> {
        let now = utc_now_unix_secs();
        self.inner
            .state
            .store
            .write_sync(|data| register_static_client_in_data(data, spec, now))
    }

    /// Returns a reference to the underlying [`Fail2Ban`] tracker.
    #[must_use]
    pub fn fail2ban(&self) -> &Fail2Ban {
        &self.inner.fail2ban
    }

    /// Returns the allowed `Host`/`Origin` list derived from the current [`PcState`] config.
    #[must_use]
    pub fn allowed_hosts(&self) -> Vec<String> {
        let cfg = self.inner.state.config.load();
        allowed_hosts_for_listener(cfg.listen_mcp, cfg.public_origin.as_deref())
    }

    /// Returns the canonical issuer origin (configured `public_origin` or `http://<listen_mcp>`).
    #[must_use]
    pub fn canonical_origin(&self) -> String {
        let cfg = self.inner.state.config.load();
        if let Some(origin) = cfg
            .public_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            origin.trim_end_matches('/').to_string()
        } else {
            format!("http://{}", cfg.listen_mcp)
        }
    }

    pub(crate) fn state(&self) -> &Arc<PcState> {
        &self.inner.state
    }

    pub(crate) fn bearer_cache(&self) -> &BearerCache {
        &self.inner.bearer_cache
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::mini_http::{Request, StatusCode};
    use pc_core::util::{form_get, form_urlencoded_encode, parse_form_urlencoded};
    use pc_core::{AuditLogger, PcConfig, StateStore};
    use std::net::Ipv4Addr;

    fn make_test_auth() -> AuthService {
        let mut cfg = PcConfig::default();
        cfg.public_origin = Some("https://pc.test.local".to_string());
        let store = Arc::new(StateStore::open_in_memory().unwrap());
        let audit = Arc::new(AuditLogger::noop());
        let state = Arc::new(PcState::new(cfg, store, audit));
        AuthService::new(state)
    }

    fn parse_query_params(raw_url: &str) -> Vec<(String, String)> {
        let query = raw_url
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
            .unwrap_or("");
        parse_form_urlencoded(query)
    }

    #[test]
    fn full_oauth_2_1_flow_verify_bearer_fail2ban_and_revoke() {
        let auth = make_test_auth();

        // Non-OAuth path returns None.
        assert!(handle_oauth_request(&auth, &Request::new("GET", "/healthz")).is_none());

        // Unsupported method on OAuth route returns 405 Method Not Allowed.
        let res_405 = handle_oauth_request(&auth, &Request::new("DELETE", "/oauth/token")).unwrap();
        assert_eq!(res_405.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 1. RFC 9728 Protected Resource Metadata (/mcp & /mcp/ro).
        let res = handle_oauth_request(
            &auth,
            &Request::new("GET", "/.well-known/oauth-protected-resource"),
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let prm: ProtectedResourceMetadata = serde_json::from_slice(&res.body).unwrap();
        assert_eq!(prm.resource, "https://pc.test.local/mcp");

        let res_ro = handle_oauth_request(
            &auth,
            &Request::new("GET", "/.well-known/oauth-protected-resource/mcp/ro"),
        )
        .unwrap();
        assert_eq!(res_ro.status(), StatusCode::OK);
        let prm_ro: ProtectedResourceMetadata = serde_json::from_slice(&res_ro.body).unwrap();
        assert_eq!(prm_ro.resource, "https://pc.test.local/mcp/ro");

        // 2. RFC 8414 Authorization Server Metadata.
        let res_as = handle_oauth_request(
            &auth,
            &Request::new("GET", "/.well-known/oauth-authorization-server"),
        )
        .unwrap();
        assert_eq!(res_as.status(), StatusCode::OK);
        let asm: AuthorizationServerMetadata = serde_json::from_slice(&res_as.body).unwrap();
        assert_eq!(asm.issuer, "https://pc.test.local");
        assert!(asm.authorization_response_iss_parameter_supported);

        // 3. RFC 7591 Dynamic Client Registration.
        let dcr_body = serde_json::json!({
            "client_name": "Gemini Web Client",
            "redirect_uris": ["https://gemini.google.com/callback"],
            "application_type": "web",
            "token_endpoint_auth_method": "none"
        });
        let req_dcr = Request::new("POST", "/oauth/register")
            .with_header("content-type", "application/json")
            .with_body(dcr_body.to_string().into_bytes());
        let res_dcr = handle_oauth_request(&auth, &req_dcr).unwrap();
        assert_eq!(res_dcr.status(), StatusCode(201));
        let dcr: DcrResponse = serde_json::from_slice(&res_dcr.body).unwrap();

        // 4. GET /oauth/authorize returns zero-JS HTML with strict CSP.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256_challenge(verifier);
        let authorize_uri = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fgemini.google.com%2Fcallback&code_challenge={}&code_challenge_method=S256&state=xyz123&resource=https%3A%2F%2Fpc.test.local%2Fmcp",
            dcr.client_id, challenge
        );
        let res_get =
            handle_oauth_request(&auth, &Request::new("GET", &authorize_uri)).unwrap();
        assert_eq!(res_get.status(), StatusCode::OK);
        let csp = res_get.header("content-security-policy").unwrap();
        assert!(csp.contains("default-src 'none'"));
        let html = String::from_utf8(res_get.body).unwrap();
        assert!(!html.contains("<script"));
        assert!(html.contains("pairing_code"));

        // 5. Issue 2-min single-use pairing code and POST /oauth/authorize.
        let pairing = auth
            .issue_pairing_code(SecurityProfile::Standard, ComputerScope::Observe)
            .unwrap();
        let form_body = form_urlencoded_encode(&[
            ("decision", "approve"),
            ("pairing_code", &pairing.code),
            ("client_id", &dcr.client_id),
            ("redirect_uri", "https://gemini.google.com/callback"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "xyz123"),
            ("scope", "mcp:read mcp:write"),
            ("resource", "https://pc.test.local/mcp"),
        ]);

        let req_post = Request::new("POST", "/oauth/authorize")
            .with_header("content-type", "application/x-www-form-urlencoded")
            .with_body(form_body.into_bytes());
        let res_post = handle_oauth_request(&auth, &req_post).unwrap();
        assert_eq!(res_post.status(), StatusCode::SEE_OTHER);
        let loc = res_post.header("location").unwrap();
        let params = parse_query_params(loc);
        assert_eq!(form_get(&params, "iss"), Some("https://pc.test.local"));
        assert_eq!(form_get(&params, "state"), Some("xyz123"));
        let auth_code = form_get(&params, "code").unwrap().to_string();

        // 6. Exchange authorization code + PKCE verifier at POST /oauth/token.
        let token_form = form_urlencoded_encode(&[
            ("grant_type", "authorization_code"),
            ("code", &auth_code),
            ("redirect_uri", "https://gemini.google.com/callback"),
            ("client_id", &dcr.client_id),
            ("code_verifier", verifier),
            ("resource", "https://pc.test.local/mcp"),
        ]);

        let req_tok = Request::new("POST", "/oauth/token")
            .with_header("content-type", "application/x-www-form-urlencoded")
            .with_body(token_form.into_bytes());
        let res_tok = handle_oauth_request(&auth, &req_tok).unwrap();
        assert_eq!(res_tok.status(), StatusCode::OK);
        let tok: serde_json::Value = serde_json::from_slice(&res_tok.body).unwrap();
        let access_token = tok["access_token"].as_str().unwrap();

        // 7. Verify bearer token (store hit -> LRU cache hit) and audience binding.
        let peer_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let caller = auth
            .verify_bearer(access_token, "https://pc.test.local/mcp", peer_ip)
            .unwrap();
        assert_eq!(caller.max_profile, SecurityProfile::Standard);
        assert_eq!(caller.computer_scope, ComputerScope::Observe);
        assert!(caller.is_gemini_web);

        // Cached hit.
        let caller_cached = auth
            .verify_bearer(access_token, "https://pc.test.local/mcp", peer_ip)
            .unwrap();
        assert_eq!(caller_cached.grant_id, caller.grant_id);

        // Wrong audience fails.
        assert!(matches!(
            auth.verify_bearer(access_token, "https://pc.test.local/mcp/ro", peer_ip),
            Err(PcError::Unauthorized(_))
        ));

        // 8. Fail2Ban triggers after 5 failures from an attacker IP.
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        for _ in 0..5 {
            assert!(matches!(
                auth.verify_bearer("bad_token", "https://pc.test.local/mcp", attacker_ip),
                Err(PcError::Unauthorized(_))
            ));
        }
        assert!(matches!(
            auth.verify_bearer(access_token, "https://pc.test.local/mcp", attacker_ip),
            Err(PcError::RateLimited(_))
        ));

        // 9. RFC 7009 POST /oauth/revoke immediately invalidates the access token & cache.
        let revoke_form = form_urlencoded_encode(&[
            ("token", access_token),
            ("client_id", &dcr.client_id),
        ]);
        let req_revoke = Request::new("POST", "/oauth/revoke")
            .with_header("content-type", "application/x-www-form-urlencoded")
            .with_body(revoke_form.into_bytes());
        let res_revoke = handle_oauth_request(&auth, &req_revoke).unwrap();
        assert_eq!(res_revoke.status(), StatusCode::OK);
        assert!(matches!(
            auth.verify_bearer(access_token, "https://pc.test.local/mcp", peer_ip),
            Err(PcError::Unauthorized(_))
        ));

        // 10. Global revocation revokes remaining active grant.
        let revoked = auth.revoke_all_sessions().unwrap();
        assert_eq!(revoked, 1);
    }
}
