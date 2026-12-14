//! IP-based Fail2Ban rate limiting, strict `Origin`/`Host` DNS-rebinding guard,
//! and proxy-header 404 kill-switch for local administrative routes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, Instant};
use pc_core::PcError;
use pc_core::util::{url_host_and_port, url_scheme_host_port};

/// Default number of authentication failures before an IP is banned.
pub const DEFAULT_MAX_FAILURES: u32 = 5;

/// Default ban duration after hitting [`DEFAULT_MAX_FAILURES`] (15 minutes).
pub const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(15 * 60);

/// Default sliding window for counting authentication failures (15 minutes).
pub const DEFAULT_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Maximum number of tracked IP records to bound memory usage under spoofed floods.
const MAX_TRACKED_IPS: usize = 16_384;

#[derive(Debug, Clone)]
struct FailureRecord {
    failures: u32,
    window_start: Instant,
    banned_until: Option<Instant>,
}

/// Thread-safe, bounded Fail2Ban tracker that bans an IP for 15 minutes after
/// 5 consecutive authentication failures within the tracking window.
#[derive(Debug)]
pub struct Fail2Ban {
    records: RwLock<HashMap<IpAddr, FailureRecord>>,
    max_failures: u32,
    ban_duration: Duration,
    failure_window: Duration,
}

impl Default for Fail2Ban {
    fn default() -> Self {
        Self::new()
    }
}

impl Fail2Ban {
    /// Creates a new [`Fail2Ban`] instance with default limits (5 failures -> 15 min ban).
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_FAILURES,
            DEFAULT_BAN_DURATION,
            DEFAULT_FAILURE_WINDOW,
        )
    }

    /// Creates a new [`Fail2Ban`] instance with custom thresholds and durations.
    #[must_use]
    pub fn with_config(
        max_failures: u32,
        ban_duration: Duration,
        failure_window: Duration,
    ) -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            max_failures: max_failures.max(1),
            ban_duration,
            failure_window,
        }
    }

    /// Returns `true` if `ip` is currently banned.
    #[must_use]
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.remaining_ban(ip).is_some()
    }

    /// Returns the remaining ban duration for `ip`, or `None` if not banned.
    #[must_use]
    pub fn remaining_ban(&self, ip: IpAddr) -> Option<Duration> {
        let now = Instant::now();
        let mut expired = false;
        let remaining = {
            let records = self.records.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = records.get(&ip) {
                if let Some(until) = entry.banned_until {
                    if now < until {
                        Some(until.saturating_duration_since(now))
                    } else {
                        expired = true;
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if expired {
            let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());
            if records
                .get(&ip)
                .is_some_and(|e| e.banned_until.is_some_and(|u| now >= u))
            {
                records.remove(&ip);
            }
        }
        remaining
    }

    /// Checks whether `ip` is permitted to attempt authentication.
    ///
    /// Returns [`PcError::RateLimited`] if the IP is currently banned.
    pub fn check_allowed(&self, ip: IpAddr) -> Result<(), PcError> {
        if let Some(rem) = self.remaining_ban(ip) {
            return Err(PcError::RateLimited(format!(
                "too many authentication failures; retry after {}s",
                rem.as_secs().max(1)
            )));
        }
        Ok(())
    }

    /// Records a single authentication failure for `ip`.
    ///
    /// Returns `true` if this failure triggered (or maintained) an active ban.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());

        if records.len() >= MAX_TRACKED_IPS && !records.contains_key(&ip) {
            Self::purge_expired_in_map(&mut records, now, self.failure_window);
            // If still at capacity, refuse unbounded growth by evicting one arbitrary key.
            if records.len() >= MAX_TRACKED_IPS {
                let victim = records.keys().next().copied();
                if let Some(v) = victim {
                    records.remove(&v);
                }
            }
        }

        let entry = records.entry(ip).or_insert_with(|| FailureRecord {
            failures: 0,
            window_start: now,
            banned_until: None,
        });

        // If a previous ban already expired, reset the record.
        if let Some(until) = entry.banned_until {
            if now < until {
                return true;
            }
            entry.failures = 0;
            entry.window_start = now;
            entry.banned_until = None;
        }

        // If the failure window elapsed, start a fresh window.
        if now.saturating_duration_since(entry.window_start) > self.failure_window {
            entry.failures = 0;
            entry.window_start = now;
        }

        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            entry.banned_until = Some(now + self.ban_duration);
            true
        } else {
            false
        }
    }

    /// Clears any failure history for `ip` upon successful authentication.
    pub fn record_success(&self, ip: IpAddr) {
        self.records.write().unwrap_or_else(|e| e.into_inner()).remove(&ip);
    }

    /// Removes expired failure windows and expired bans from memory.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        let mut records = self.records.write().unwrap_or_else(|e| e.into_inner());
        Self::purge_expired_in_map(&mut records, now, self.failure_window);
    }

    fn purge_expired_in_map(
        records: &mut HashMap<IpAddr, FailureRecord>,
        now: Instant,
        failure_window: Duration,
    ) {
        records.retain(|_, record| {
            if let Some(until) = record.banned_until {
                now < until
            } else {
                now.saturating_duration_since(record.window_start) <= failure_window
            }
        });
    }
}

/// Validates HTTP `Host` and (if present) `Origin` headers against `allowed_hosts`
/// to prevent DNS-rebinding and cross-origin browser attacks.
///
/// Returns [`PcError::Forbidden`] (HTTP 403) when:
/// - `Host` is missing, malformed, or not in `allowed_hosts`.
/// - `Origin` is present and is `"null"`, malformed, uses a non-HTTP(S) scheme,
///   or has a host not in `allowed_hosts`.
pub fn validate_origin_and_host(
    headers: &[(String, String)],
    allowed_hosts: &[String],
) -> Result<(), PcError> {
    let normalized_allowed: Vec<String> = allowed_hosts
        .iter()
        .map(|h| normalize_host_spec(h))
        .filter(|h| !h.is_empty())
        .collect();

    if normalized_allowed.is_empty() {
        return Err(PcError::Forbidden(
            "no allowed hosts configured for DNS-rebinding guard".to_string(),
        ));
    }

    // 1. Validate mandatory Host header.
    let host_raw = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PcError::Forbidden("missing or invalid Host header".to_string()))?;

    if !host_matches_allowlist(host_raw, &normalized_allowed) {
        return Err(PcError::Forbidden(format!(
            "Host header '{host_raw}' is not in the allowed host list"
        )));
    }

    // 2. Validate optional Origin header (browsers always send it on cross-origin requests).
    if let Some((_, origin_val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
    {
        let origin_raw = origin_val.trim();

        if origin_raw.is_empty() || origin_raw.eq_ignore_ascii_case("null") {
            return Err(PcError::Forbidden(
                "null or empty Origin header rejected".to_string(),
            ));
        }

        let (scheme, origin_host, origin_port) = url_scheme_host_port(origin_raw)
            .ok_or_else(|| PcError::Forbidden("invalid Origin URL".to_string()))?;

        match scheme.as_str() {
            "http" | "https" => {}
            _ => {
                return Err(PcError::Forbidden(
                    "Origin header must use http or https scheme".to_string(),
                ));
            }
        }

        if origin_host.is_empty() {
            return Err(PcError::Forbidden("Origin URL missing host".to_string()));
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

/// Builds the default allowed-host list from a listen address and optional `public_origin`.
#[must_use]
pub fn allowed_hosts_for_listener(
    listen: SocketAddr,
    public_origin: Option<&str>,
) -> Vec<String> {
    let mut hosts = vec![
        "localhost".to_string(),
        format!("localhost:{}", listen.port()),
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{}", listen.port()),
        "[::1]".to_string(),
        format!("[::1]:{}", listen.port()),
        "::1".to_string(),
    ];

    let ip_str = match listen.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let listen_authority = format!("{ip_str}:{}", listen.port());
    if !hosts.contains(&ip_str) {
        hosts.push(ip_str);
    }
    if !hosts.contains(&listen_authority) {
        hosts.push(listen_authority);
    }

    if let Some(origin) = public_origin {
        if let Some((host, port)) = url_host_and_port(origin) {
            let host_lower = host.to_ascii_lowercase();
            if !host_lower.is_empty() {
                if !hosts.contains(&host_lower) {
                    hosts.push(host_lower.clone());
                }
                if let Some(port) = port {
                    let with_port = format!("{host_lower}:{port}");
                    if !hosts.contains(&with_port) {
                        hosts.push(with_port);
                    }
                }
            }
        }
    }

    hosts
}

fn normalize_host_spec(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn strip_port(authority: &str) -> &str {
    let s = authority.trim();
    if s.starts_with('[') {
        // IPv6 literal, e.g. `[::1]:8787` or `[::1]`
        if let Some(end_bracket) = s.find(']') {
            return &s[..=end_bracket];
        }
        return s;
    }
    if let Some((host, _port)) = s.rsplit_once(':') {
        // Only strip if there's a single colon (IPv4 or hostname with port, not bare IPv6).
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

    // Reject whitespace or control characters in Host/Origin authority.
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
        // If the allowlist entry has no port, allow matching the candidate's bare host.
        let allowed_has_port = allowed != strip_port(allowed);
        if !allowed_has_port && allowed == candidate_host_only {
            return true;
        }
        // Also normalize `[::1]` vs `::1` when comparing bare IPv6 loopback.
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

/// Exact proxy/tunnel header names that trigger the local-admin 404 kill-switch.
const FORBIDDEN_EXACT_PROXY_HEADERS: &[&str] = &[
    "forwarded",
    "via",
    "x-real-ip",
    "true-client-ip",
    "cdn-loop",
];

/// Header name prefixes that trigger the local-admin 404 kill-switch.
const FORBIDDEN_PROXY_PREFIXES: &[&str] = &["x-forwarded-", "cf-", "tailscale-"];

/// Returns `true` if `headers` contains any reverse-proxy, CDN, or tunnel header
/// (`X-Forwarded-*`, `CF-*`, `Tailscale-*`, `Forwarded`, `Via`, `X-Real-IP`,
/// `True-Client-IP`, `CDN-Loop`).
///
/// Local admin routes MUST return HTTP 404 when this returns `true` so an
/// accidental reverse-proxy exposure cannot reach local-only administrative controls.
#[must_use]
pub fn has_proxy_headers(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        FORBIDDEN_EXACT_PROXY_HEADERS.contains(&lower.as_str())
            || FORBIDDEN_PROXY_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_ascii_lowercase(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn fail2ban_bans_after_five_failures_and_resets_on_success() {
        let f2b = Fail2Ban::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        for attempt in 1..=4 {
            assert!(
                !f2b.record_failure(ip),
                "attempt {attempt} should not ban yet"
            );
            assert!(!f2b.is_banned(ip));
            assert!(f2b.check_allowed(ip).is_ok());
        }

        // 5th failure triggers 15-minute ban.
        assert!(f2b.record_failure(ip));
        assert!(f2b.is_banned(ip));
        let err = f2b.check_allowed(ip).unwrap_err();
        assert!(matches!(err, PcError::RateLimited(_)));
        let rem = f2b.remaining_ban(ip).unwrap();
        assert!(rem <= DEFAULT_BAN_DURATION);
        assert!(rem > Duration::from_secs(14 * 60));

        // Different IP is unaffected.
        let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
        assert!(f2b.check_allowed(other_ip).is_ok());

        // Recording success clears state.
        f2b.record_success(ip);
        assert!(!f2b.is_banned(ip));
        assert!(f2b.check_allowed(ip).is_ok());
    }

    #[test]
    fn fail2ban_ban_expires_after_duration() {
        let f2b = Fail2Ban::with_config(
            2,
            Duration::from_millis(25),
            Duration::from_secs(60),
        );
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);

        assert!(!f2b.record_failure(ip));
        assert!(f2b.record_failure(ip));
        assert!(f2b.is_banned(ip));

        std::thread::sleep(Duration::from_millis(40));
        assert!(!f2b.is_banned(ip));
        assert!(f2b.check_allowed(ip).is_ok());
    }

    #[test]
    fn origin_and_host_guard_blocks_dns_rebinding() {
        let allowed = vec![
            "127.0.0.1:8787".to_string(),
            "localhost:8787".to_string(),
            "pc.example.com".to_string(),
        ];

        // Valid Host without Origin (non-browser client).
        let mut h = hdrs(&[("host", "127.0.0.1:8787")]);
        assert!(validate_origin_and_host(&h, &allowed).is_ok());

        // Valid Host + valid Origin.
        h.push(("origin".to_string(), "https://pc.example.com".to_string()));
        assert!(validate_origin_and_host(&h, &allowed).is_ok());

        // Evil DNS-rebinding Host -> 403 Forbidden.
        let evil_host = hdrs(&[("host", "evil.attacker.tld:8787")]);
        assert!(matches!(
            validate_origin_and_host(&evil_host, &allowed),
            Err(PcError::Forbidden(_))
        ));

        // Missing Host -> 403 Forbidden.
        let empty = Vec::new();
        assert!(matches!(
            validate_origin_and_host(&empty, &allowed),
            Err(PcError::Forbidden(_))
        ));

        // Valid Host + evil Origin -> 403 Forbidden.
        let evil_origin = hdrs(&[
            ("host", "127.0.0.1:8787"),
            ("origin", "https://attacker.invalid"),
        ]);
        assert!(matches!(
            validate_origin_and_host(&evil_origin, &allowed),
            Err(PcError::Forbidden(_))
        ));

        // Null Origin -> 403 Forbidden.
        let null_origin = hdrs(&[("host", "127.0.0.1:8787"), ("origin", "null")]);
        assert!(matches!(
            validate_origin_and_host(&null_origin, &allowed),
            Err(PcError::Forbidden(_))
        ));
    }

    #[test]
    fn proxy_header_kill_switch_detects_all_required_headers() {
        let clean = Vec::new();
        assert!(!has_proxy_headers(&clean));

        let normal = hdrs(&[("host", "127.0.0.1:8788"), ("user-agent", "pc-cli/0.1")]);
        assert!(!has_proxy_headers(&normal));

        let trigger_headers = [
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "cf-connecting-ip",
            "cf-ray",
            "tailscale-user-login",
            "forwarded",
            "via",
            "x-real-ip",
            "true-client-ip",
            "cdn-loop",
        ];

        for hdr in trigger_headers {
            let m = hdrs(&[(hdr, "test")]);
            assert!(
                has_proxy_headers(&m),
                "expected proxy header '{hdr}' to trigger kill-switch"
            );
        }
    }
}
