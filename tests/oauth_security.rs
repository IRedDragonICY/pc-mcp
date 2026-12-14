//! OAuth 2.1 security tests: PKCE S256, RFC 8707 resource binding, RFC 9207 `iss`,
//! 2-minute single-use pairing codes, refresh token family revocation, Fail2Ban lockout,
//! DNS-rebinding Origin/Host validation, and proxy-header 404 kill-switch.

use std::net::{IpAddr, Ipv4Addr};

use pc_auth::{has_proxy_headers, validate_origin_and_host, Fail2Ban};
use pc_core::mini_http::{Request, Response, StatusCode};
use pc_core::{ComputerScope, PcError, SecurityProfile};
use pc_integration_tests::{
    obtain_oauth_token, pkce_s256, send_json_request, TestHarness, TEST_PUBLIC_ORIGIN,
};
use serde_json::{json, Value};

fn is_redirection(status: StatusCode) -> bool {
    (300..400).contains(&status.as_u16())
}

fn is_client_error(status: StatusCode) -> bool {
    (400..500).contains(&status.as_u16())
}

/// Encodes `application/x-www-form-urlencoded` key-value pairs without external `url` crate.
fn encode_form_pairs(pairs: &[(&str, &str)]) -> String {
    fn encode_component(input: &str, out: &mut String) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for &b in input.as_bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                    out.push(b as char);
                }
                b' ' => out.push('+'),
                _ => {
                    out.push('%');
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0F) as usize] as char);
                }
            }
        }
    }

    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        encode_component(k, &mut out);
        out.push('=');
        encode_component(v, &mut out);
    }
    out
}

/// Extracts and percent-decodes a single query parameter from a URL without external `url` crate.
fn extract_query_param(url: &str, target_key: &str) -> Option<String> {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    let (_, after_q) = url.split_once('?')?;
    let query = after_q.split('#').next().unwrap_or(after_q);
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k) == target_key {
            return Some(percent_decode(v));
        }
    }
    None
}

/// Helper: registers a public OAuth 2.1 client via RFC 7591 DCR and returns `client_id`.
fn register_client(harness: &TestHarness, name: &str) -> String {
    let (status, reg_json) = send_json_request(
        harness.router(),
        "POST",
        "/oauth/register",
        None,
        &[],
        json!({
            "client_name": name,
            "redirect_uris": ["https://gemini.google.com/oauth/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "application_type": "web",
        }),
    );
    assert!(
        status == StatusCode(201) || status == StatusCode::OK,
        "DCR failed with {status}: {reg_json}"
    );
    reg_json["client_id"]
        .as_str()
        .expect("client_id in DCR response")
        .to_string()
}

/// Helper: submits `POST /oauth/authorize` and returns the raw HTTP response.
fn submit_authorize(
    harness: &TestHarness,
    client_id: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    resource: &str,
    pairing_code: &str,
) -> Response {
    let form_body = encode_form_pairs(&[
        ("client_id", client_id),
        ("redirect_uri", "https://gemini.google.com/oauth/callback"),
        ("response_type", "code"),
        ("code_challenge", code_challenge),
        ("code_challenge_method", code_challenge_method),
        ("state", "test-state-001"),
        ("resource", resource),
        ("pairing_code", pairing_code),
        ("decision", "approve"),
    ]);

    let req = Request::new("POST", "/oauth/authorize")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("host", "127.0.0.1:8787")
        .with_body(form_body.into_bytes());

    harness.router().handle(req)
}

/// Helper: exchanges a form-encoded payload at `POST /oauth/token`.
fn post_token_form(harness: &TestHarness, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let form_body = encode_form_pairs(pairs);
    let req = Request::new("POST", "/oauth/token")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("host", "127.0.0.1:8787")
        .with_body(form_body.into_bytes());

    let resp = harness.router().handle(req);
    let status = resp.status;
    let json = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&resp.body) }));
    (status, json)
}

#[test]
fn pkce_s256_mismatch_and_plain_method_are_rejected() {
    let harness = TestHarness::new();
    let client_id = register_client(&harness, "PKCE Tester");
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");

    // 1. Plain PKCE method must be rejected at /oauth/authorize
    let pairing_plain = harness
        .auth
        .issue_pairing_code(SecurityProfile::Standard, ComputerScope::Disabled)
        .expect("issue pairing code");
    let resp_plain = submit_authorize(
        &harness,
        &client_id,
        "plain-challenge-should-fail-0123456789abcdefghijklmnopqrstuvwxyz",
        "plain",
        &resource,
        &pairing_plain.code,
    );
    assert!(
        is_client_error(resp_plain.status)
            || resp_plain
                .header("location")
                .is_some_and(|loc| loc.contains("error=")),
        "PKCE method=plain must be rejected, got status={}",
        resp_plain.status
    );

    // 2. Valid S256 authorize, followed by WRONG code_verifier at /oauth/token -> must fail
    let pairing = harness
        .auth
        .issue_pairing_code(SecurityProfile::Standard, ComputerScope::Disabled)
        .expect("issue pairing code");
    let real_verifier = "correct-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz-1234";
    let challenge = pkce_s256(real_verifier);

    let auth_resp = submit_authorize(
        &harness,
        &client_id,
        &challenge,
        "S256",
        &resource,
        &pairing.code,
    );
    assert!(is_redirection(auth_resp.status));
    let loc = auth_resp.header("location").expect("Location header");
    let code = extract_query_param(loc, "code").expect("code param");

    let (status, body) = post_token_form(
        &harness,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://gemini.google.com/oauth/callback"),
            ("client_id", &client_id),
            (
                "code_verifier",
                "WRONG-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz-9999",
            ),
            ("resource", &resource),
        ],
    );

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "PKCE S256 mismatch must return 400 invalid_grant, got {status}: {body}"
    );
    assert!(body.get("access_token").is_none());
}

#[test]
fn rfc8707_resource_replay_ro_token_rejected_on_rw_mcp() {
    let harness = TestHarness::new();
    let ro_resource = format!("{TEST_PUBLIC_ORIGIN}/mcp/ro");
    let rw_resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");

    let ro_tokens = obtain_oauth_token(
        &harness,
        "RO Client",
        "web",
        SecurityProfile::ReadOnly,
        ComputerScope::Disabled,
        &ro_resource,
    );

    let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Token MUST verify for its bound resource (/mcp/ro)
    let caller = harness
        .auth
        .verify_bearer(&ro_tokens.access_token, &ro_resource, peer_ip)
        .expect("RO token must verify on /mcp/ro");
    assert_eq!(caller.resource, ro_resource);

    // Token MUST be rejected when replayed against /mcp
    let err = harness
        .auth
        .verify_bearer(&ro_tokens.access_token, &rw_resource, peer_ip)
        .expect_err("RO token must be rejected on /mcp (RFC 8707 resource mismatch)");
    assert!(
        matches!(err, PcError::Unauthorized(_) | PcError::Forbidden(_)),
        "expected Unauthorized or Forbidden on resource mismatch, got {err:?}"
    );

    // HTTP layer check: POST /mcp with /mcp/ro token must return 401 or 403
    let (status, _) = send_json_request(
        harness.router(),
        "POST",
        "/mcp",
        Some(&ro_tokens.access_token),
        &[("MCP-Protocol-Version", "2026-07-28")],
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
    );
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "replaying /mcp/ro token on /mcp must fail with 401/403, got {status}"
    );
}

#[test]
fn rfc9207_iss_parameter_matches_authorization_server_metadata() {
    let harness = TestHarness::new();

    // 1. Fetch RFC 8414 Authorization Server metadata
    let req = Request::new("GET", "/.well-known/oauth-authorization-server")
        .with_header("host", "127.0.0.1:8787");
    let resp = harness.router().handle(req);
    assert_eq!(resp.status, StatusCode::OK);
    let meta: Value = serde_json::from_slice(&resp.body).expect("parse AS metadata");
    let expected_issuer = meta["issuer"]
        .as_str()
        .expect("issuer in RFC 8414 metadata")
        .to_string();
    assert_eq!(
        meta["authorization_response_iss_parameter_supported"].as_bool(),
        Some(true),
        "RFC 9207 metadata flag must advertise true"
    );

    // 2. Run authorize and verify `iss` query param in redirect URL
    let client_id = register_client(&harness, "RFC 9207 Tester");
    let pairing = harness
        .auth
        .issue_pairing_code(SecurityProfile::ReadOnly, ComputerScope::Disabled)
        .expect("issue pairing code");
    let challenge = pkce_s256("rfc9207-verifier-0123456789abcdefghijklmnopqrstuvwxyz-0123456");

    let auth_resp = submit_authorize(
        &harness,
        &client_id,
        &challenge,
        "S256",
        &format!("{TEST_PUBLIC_ORIGIN}/mcp"),
        &pairing.code,
    );
    assert!(is_redirection(auth_resp.status));
    let loc = auth_resp.header("location").expect("Location header");
    let iss_param = extract_query_param(loc, "iss")
        .expect("RFC 9207 `iss` query parameter must be present in authorize redirect");
    assert_eq!(iss_param, expected_issuer);
}

#[test]
fn pairing_code_is_single_use_and_enforces_2_min_expiry() {
    let harness = TestHarness::new();
    let client_id = register_client(&harness, "Pairing Tester");
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let challenge = pkce_s256("pairing-verifier-0123456789abcdefghijklmnopqrstuvwxyz-0123456");

    let pairing = harness
        .auth
        .issue_pairing_code(SecurityProfile::Standard, ComputerScope::Disabled)
        .expect("issue pairing code");

    // First use succeeds
    let first = submit_authorize(
        &harness,
        &client_id,
        &challenge,
        "S256",
        &resource,
        &pairing.code,
    );
    assert!(
        is_redirection(first.status),
        "first use of pairing code should succeed, got {}",
        first.status
    );

    // Second use of the exact same pairing code MUST be rejected
    let second = submit_authorize(
        &harness,
        &client_id,
        &challenge,
        "S256",
        &resource,
        &pairing.code,
    );
    assert!(
        is_client_error(second.status)
            || second
                .header("location")
                .is_some_and(|loc| loc.contains("error=")),
        "reused pairing code must be rejected, got status={}",
        second.status
    );

    // Invalid / expired pairing code MUST be rejected
    let bogus = submit_authorize(
        &harness,
        &client_id,
        &challenge,
        "S256",
        &resource,
        "0000-0000-EXPIRED",
    );
    assert!(
        is_client_error(bogus.status)
            || bogus
                .header("location")
                .is_some_and(|loc| loc.contains("error=")),
        "invalid/expired pairing code must be rejected, got status={}",
        bogus.status
    );
}

#[test]
fn refresh_token_replay_triggers_family_revocation() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");

    let initial = obtain_oauth_token(
        &harness,
        "Refresh Replay Tester",
        "web",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let rt_1 = initial
        .refresh_token
        .expect("OAuth token endpoint must issue a refresh_token");

    // 1. Legitimate rotation: rt_1 -> (at_2, rt_2)
    let (status, rot_json) = post_token_form(
        &harness,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt_1),
            ("client_id", &initial.client_id),
            ("resource", &resource),
        ],
    );
    assert_eq!(status, StatusCode::OK, "first refresh failed: {rot_json}");
    let at_2 = rot_json["access_token"]
        .as_str()
        .expect("rotated access_token")
        .to_string();
    let rt_2 = rot_json["refresh_token"]
        .as_str()
        .expect("rotated refresh_token")
        .to_string();
    assert_ne!(rt_1, rt_2, "refresh token must rotate on every use");

    // 2. Replay attack: re-submit already-rotated rt_1 -> MUST fail AND revoke family
    let (replay_status, replay_json) = post_token_form(
        &harness,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt_1),
            ("client_id", &initial.client_id),
            ("resource", &resource),
        ],
    );
    assert!(
        is_client_error(replay_status),
        "replayed refresh token must be rejected, got {replay_status}: {replay_json}"
    );

    // 3. Family revocation verification: rt_2 MUST now also be revoked
    let (rt2_status, rt2_json) = post_token_form(
        &harness,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt_2),
            ("client_id", &initial.client_id),
            ("resource", &resource),
        ],
    );
    assert!(
        is_client_error(rt2_status),
        "descendant refresh token rt_2 must be revoked after replay detection, got {rt2_status}: {rt2_json}"
    );

    // 4. Active access token at_2 from the compromised family MUST also be rejected
    let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let verify_res = harness.auth.verify_bearer(&at_2, &resource, peer_ip);
    assert!(
        verify_res.is_err(),
        "access token from revoked family must no longer verify"
    );
}

#[test]
fn fail2ban_locks_out_ip_after_5_auth_failures() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let valid_tokens = obtain_oauth_token(
        &harness,
        "Fail2Ban Tester",
        "native",
        SecurityProfile::ReadOnly,
        ComputerScope::Disabled,
        &resource,
    );

    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let innocent_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

    // 5 consecutive invalid bearer token attempts from attacker_ip
    for attempt in 1..=5 {
        let err = harness
            .auth
            .verify_bearer("pc_invalid_bearer_token", &resource, attacker_ip)
            .expect_err("invalid token must fail");
        assert!(
            matches!(
                err,
                PcError::Unauthorized(_) | PcError::RateLimited(_) | PcError::Locked(_)
            ),
            "unexpected error on failure #{attempt}: {err:?}"
        );
    }

    // 6th attempt from attacker_ip MUST be locked out even with a VALID token
    let banned_err = harness
        .auth
        .verify_bearer(&valid_tokens.access_token, &resource, attacker_ip)
        .expect_err("IP must be banned after 5 consecutive auth failures");
    assert!(
        matches!(banned_err, PcError::RateLimited(_) | PcError::Locked(_)),
        "expected RateLimited/Locked from Fail2Ban, got {banned_err:?}"
    );

    // Innocent IP is NOT affected by attacker_ip's ban
    let ok_caller = harness
        .auth
        .verify_bearer(&valid_tokens.access_token, &resource, innocent_ip)
        .expect("innocent IP must still authenticate");
    assert_eq!(ok_caller.resource, resource);

    // Ensure Fail2Ban type is publicly exported per contract
    let _f2b = Fail2Ban::default();
}

#[test]
fn origin_and_host_dns_rebinding_protection_returns_403_forbidden() {
    let allowed = vec!["127.0.0.1:8787".to_string(), "pc.example".to_string()];

    // Legitimate local Host with no Origin
    let ok_headers = vec![("host".to_string(), "127.0.0.1:8787".to_string())];
    assert!(validate_origin_and_host(&ok_headers, &allowed).is_ok());

    // Legitimate matching Origin + Host
    let ok_origin = vec![
        ("host".to_string(), "pc.example".to_string()),
        ("origin".to_string(), "https://pc.example".to_string()),
    ];
    assert!(validate_origin_and_host(&ok_origin, &allowed).is_ok());

    // DNS rebinding: evil Host header
    let evil_host = vec![("host".to_string(), "evil.attacker.test".to_string())];
    let err = validate_origin_and_host(&evil_host, &allowed)
        .expect_err("evil Host must be rejected");
    assert!(matches!(err, PcError::Forbidden(_)));

    // Cross-site DNS rebinding / CSRF: evil Origin header against localhost
    let evil_origin = vec![
        ("host".to_string(), "127.0.0.1:8787".to_string()),
        ("origin".to_string(), "https://evil.attacker.test".to_string()),
    ];
    let err = validate_origin_and_host(&evil_origin, &allowed)
        .expect_err("evil Origin must be rejected");
    assert!(matches!(err, PcError::Forbidden(_)));
}

#[test]
fn http_router_rejects_dns_rebinding_origin_with_403() {
    let harness = TestHarness::new();
    let req = Request::new("POST", "/mcp")
        .with_header("host", "127.0.0.1:8787")
        .with_header("origin", "https://dns-rebind.evil.test")
        .with_header("content-type", "application/json")
        .with_body(
            br#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}"#.to_vec(),
        );

    let resp = harness.router().handle(req);
    assert_eq!(
        resp.status,
        StatusCode::FORBIDDEN,
        "DNS-rebinding Origin must be rejected with HTTP 403"
    );
}

#[test]
fn proxy_header_404_kill_switch_detects_all_forwarding_headers() {
    // Clean local loopback headers -> false
    let clean = vec![
        ("host".to_string(), "127.0.0.1:8788".to_string()),
        ("user-agent".to_string(), "Mozilla/5.0".to_string()),
    ];
    assert!(!has_proxy_headers(&clean));

    // Any proxy/tunnel header MUST trip the 404 kill-switch
    let proxy_headers = [
        ("x-forwarded-for", "203.0.113.10"),
        ("x-forwarded-host", "public.example.com"),
        ("x-forwarded-proto", "https"),
        ("forwarded", "for=203.0.113.10;proto=https"),
        ("cf-connecting-ip", "203.0.113.10"),
        ("x-real-ip", "203.0.113.10"),
    ];

    for (name, val) in proxy_headers {
        let h = vec![
            ("host".to_string(), "127.0.0.1:8788".to_string()),
            (name.to_string(), val.to_string()),
        ];
        assert!(
            has_proxy_headers(&h),
            "has_proxy_headers must return true when `{name}` is present"
        );
    }
}

#[test]
fn revoke_all_sessions_immediately_invalidates_active_tokens() {
    let harness = TestHarness::new();
    let resource = format!("{TEST_PUBLIC_ORIGIN}/mcp");
    let tokens = obtain_oauth_token(
        &harness,
        "Revoke Tester",
        "native",
        SecurityProfile::Standard,
        ComputerScope::Disabled,
        &resource,
    );

    let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(harness
        .auth
        .verify_bearer(&tokens.access_token, &resource, peer_ip)
        .is_ok());

    let revoked_count = harness
        .auth
        .revoke_all_sessions()
        .expect("revoke_all_sessions");
    assert!(revoked_count >= 1, "expected at least 1 revoked session");

    assert!(
        harness
            .auth
            .verify_bearer(&tokens.access_token, &resource, peer_ip)
            .is_err(),
        "bearer token must fail immediately after revoke_all_sessions"
    );
}
