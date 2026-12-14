//! Zero-dependency utility functions for CSPRNG, UUID v4, hex/base64 encoding,
//! RFC 3339 timestamps, URL/query parsing & encoding, and RAII temporary files/directories.

use std::fmt::Write as _;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::PcError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static FALLBACK_UUID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Fills `buf` with cryptographically secure random bytes from `/dev/urandom`.
pub fn csprng_fill(buf: &mut [u8]) -> Result<(), PcError> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|err| PcError::Internal(format!("failed to open /dev/urandom: {err}")))?;
    file.read_exact(buf)
        .map_err(|err| PcError::Internal(format!("failed to read /dev/urandom: {err}")))
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Generates `num_bytes` of random bytes encoded as a lowercase hexadecimal string
/// (length `2 * num_bytes`). Uses `/dev/urandom` with a deterministic fallback if unavailable.
#[must_use]
pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if csprng_fill(&mut buf).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let mut seed = (nanos as u64) ^ pid.rotate_left(19);
        for chunk in buf.chunks_mut(8) {
            let seq = FALLBACK_UUID_COUNTER.fetch_add(1, Ordering::Relaxed);
            seed = splitmix64(seed ^ seq.wrapping_mul(0x517c_c1b7_2722_0a95));
            let bytes = seed.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
    hex_encode(&buf)
}

/// RAII temporary file created with mode `0600` in `std::env::temp_dir()` and unlinked on `Drop`.
#[derive(Debug)]
pub struct NamedTempFile {
    path: PathBuf,
}

impl NamedTempFile {
    /// Creates a new uniquely named temporary file in `std::env::temp_dir()`.
    pub fn new() -> io::Result<Self> {
        Self::with_suffix("")
    }

    /// Creates a new uniquely named temporary file ending with `suffix` in `std::env::temp_dir()`.
    pub fn with_suffix(suffix: &str) -> io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();

        for _ in 0..32 {
            let name = format!("pc-tmp-{pid}-{}{suffix}", random_hex(12));
            let path = base.join(name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(_file) => return Ok(Self { path }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        ))
    }

    /// Returns the filesystem path of this temporary file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for NamedTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// RAII temporary directory created in `std::env::temp_dir()` and recursively removed on `Drop`.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a new uniquely named temporary directory in `std::env::temp_dir()`.
    pub fn new() -> io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();

        for _ in 0..32 {
            let name = format!("pc-tmpdir-{pid}-{}", random_hex(12));
            let path = base.join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        let _ = std::fs::set_permissions(
                            &path,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary directory",
        ))
    }

    /// Returns the filesystem path of this temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Generates an RFC 4122 version 4 UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
///
/// Uses `/dev/urandom` via [`csprng_fill`], falling back to `SystemTime` and an atomic
/// counter only if `/dev/urandom` is unavailable. Never panics.
#[must_use]
pub fn uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if csprng_fill(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = FALLBACK_UUID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let lo = splitmix64((nanos as u64) ^ seq.wrapping_mul(0x517c_c1b7_2722_0a95));
        let hi = splitmix64(((nanos >> 64) as u64) ^ pid.rotate_left(17) ^ lo);
        bytes[..8].copy_from_slice(&lo.to_le_bytes());
        bytes[8..].copy_from_slice(&hi.to_le_bytes());
    }

    // Set RFC 4122 version 4 and variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut out = String::with_capacity(36);
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes `bytes` as a lowercase hexadecimal string.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64_encode_inner(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let cap = bytes.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(cap);
    let mut chunks = bytes.chunks_exact(3);

    for chunk in &mut chunks {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk[1]);
        let b2 = u32::from(chunk[2]);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((n >> 12) & 0x3f) as usize] as char);
        out.push(alphabet[((n >> 6) & 0x3f) as usize] as char);
        out.push(alphabet[(n & 0x3f) as usize] as char);
    }

    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let b0 = u32::from(rem[0]);
            out.push(alphabet[((b0 >> 2) & 0x3f) as usize] as char);
            out.push(alphabet[((b0 & 0x03) << 4) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        2 => {
            let b0 = u32::from(rem[0]);
            let b1 = u32::from(rem[1]);
            let n = (b0 << 8) | b1;
            out.push(alphabet[((n >> 10) & 0x3f) as usize] as char);
            out.push(alphabet[((n >> 4) & 0x3f) as usize] as char);
            out.push(alphabet[((n & 0x0f) << 2) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }

    out
}

const fn b64_std_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const fn b64_url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Encodes `bytes` using standard Base64 (`+`, `/`) with `=` padding.
#[must_use]
pub fn base64_std_encode(bytes: &[u8]) -> String {
    base64_encode_inner(bytes, B64_STD_ALPHABET, true)
}

/// Decodes a standard Base64 string (with `=` padding).
pub fn base64_std_decode(input: &str) -> Result<Vec<u8>, PcError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(PcError::InvalidInput(
            "invalid standard base64 length".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;

    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let v0 = b64_std_val(chunk[0]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in standard base64".to_owned())
        })?;
        let v1 = b64_std_val(chunk[1]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in standard base64".to_owned())
        })?;

        if chunk[2] == b'=' && chunk[3] == b'=' {
            if !is_last {
                return Err(PcError::InvalidInput(
                    "unexpected padding in standard base64".to_owned(),
                ));
            }
            if (v1 & 0x0f) != 0 {
                return Err(PcError::InvalidInput(
                    "non-zero trailing bits in standard base64".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(PcError::InvalidInput(
                    "unexpected padding in standard base64".to_owned(),
                ));
            }
            let v2 = b64_std_val(chunk[2]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in standard base64".to_owned())
            })?;
            if (v2 & 0x03) != 0 {
                return Err(PcError::InvalidInput(
                    "non-zero trailing bits in standard base64".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else {
            let v2 = b64_std_val(chunk[2]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in standard base64".to_owned())
            })?;
            let v3 = b64_std_val(chunk[3]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in standard base64".to_owned())
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }

    Ok(out)
}

/// Encodes `bytes` using URL-safe Base64 (`-`, `_`) without `=` padding.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    base64_encode_inner(bytes, B64_URL_ALPHABET, false)
}

/// Decodes a URL-safe Base64 string without `=` padding.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, PcError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err(PcError::InvalidInput(
            "invalid base64url length".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = bytes.chunks_exact(4);

    for chunk in &mut chunks {
        let v0 = b64_url_val(chunk[0]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in base64url".to_owned())
        })?;
        let v1 = b64_url_val(chunk[1]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in base64url".to_owned())
        })?;
        let v2 = b64_url_val(chunk[2]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in base64url".to_owned())
        })?;
        let v3 = b64_url_val(chunk[3]).ok_or_else(|| {
            PcError::InvalidInput("invalid character in base64url".to_owned())
        })?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        out.push(((v2 & 0x03) << 6) | v3);
    }

    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => {
            let v0 = b64_url_val(rem[0]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in base64url".to_owned())
            })?;
            let v1 = b64_url_val(rem[1]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in base64url".to_owned())
            })?;
            if (v1 & 0x0f) != 0 {
                return Err(PcError::InvalidInput(
                    "non-zero trailing bits in base64url".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = b64_url_val(rem[0]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in base64url".to_owned())
            })?;
            let v1 = b64_url_val(rem[1]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in base64url".to_owned())
            })?;
            let v2 = b64_url_val(rem[2]).ok_or_else(|| {
                PcError::InvalidInput("invalid character in base64url".to_owned())
            })?;
            if (v2 & 0x03) != 0 {
                return Err(PcError::InvalidInput(
                    "non-zero trailing bits in base64url".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        }
        _ => {
            return Err(PcError::InvalidInput(
                "invalid base64url length".to_owned(),
            ));
        }
    }

    Ok(out)
}

/// Returns the current UTC timestamp in whole Unix seconds.
#[must_use]
pub fn utc_now_unix_secs() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(err) => -(i64::try_from(err.duration().as_secs()).unwrap_or(i64::MAX)),
    }
}

/// Converts a Unix timestamp in seconds to an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's `civil_from_days` algorithm.
#[must_use]
pub fn unix_secs_to_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn utc_now_rfc3339() -> String {
    unix_secs_to_rfc3339(utc_now_unix_secs())
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+HH:MM|-HH:MM)`)
/// into whole Unix seconds.
#[must_use]
pub fn parse_rfc3339_unix_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    // Minimum valid length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }

    let year = i64::from(parse_ascii_digits(&b[0..4])?);
    let month = parse_ascii_digits(&b[5..7])?;
    let day = parse_ascii_digits(&b[8..10])?;
    let hour = parse_ascii_digits(&b[11..13])?;
    let minute = parse_ascii_digits(&b[14..16])?;
    let second = parse_ascii_digits(&b[17..19])?;

    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let clamped_second = second.min(59);

    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while let Some(&ch) = b.get(pos) {
            if ch.is_ascii_digit() {
                pos += 1;
            } else {
                break;
            }
        }
        if pos == frac_start {
            return None;
        }
    }

    let tz_offset_secs: i64 = match b.get(pos)? {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            if pos + 6 != b.len() || b.get(pos + 3) != Some(&b':') {
                return None;
            }
            let tz_hour = parse_ascii_digits(&b[pos + 1..pos + 3])?;
            let tz_min = parse_ascii_digits(&b[pos + 4..pos + 6])?;
            if tz_hour > 23 || tz_min > 59 {
                return None;
            }
            let total = i64::from(tz_hour) * 3_600 + i64::from(tz_min) * 60;
            if *sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    // Howard Hinnant's days_from_civil algorithm.
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_u64 = u64::from(month);
    let d_u64 = u64::from(day);
    let doy = (153 * (if m_u64 > 2 { m_u64 - 3 } else { m_u64 + 9 }) + 2) / 5 + d_u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;

    let day_secs = days.checked_mul(86_400)?;
    let time_secs =
        i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(clamped_second);
    day_secs.checked_add(time_secs)?.checked_sub(tz_offset_secs)
}

/// Parses an `http://` or `https://` URL and returns `(scheme, lowercased_host, optional_port)`.
///
/// Supports IPv6 bracketed literals such as `[::1]`.
#[must_use]
pub fn url_scheme_host_port(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    let scheme_end = trimmed.find("://")?;
    let scheme = trimmed[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }

    let after_scheme = &trimmed[scheme_end + 3..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }

    let hostport = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }

    if hostport.starts_with('[') {
        let close = hostport.find(']')?;
        if close <= 1 {
            return None;
        }
        let host = hostport[..=close].to_ascii_lowercase();
        let rest = &hostport[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        } else {
            return None;
        };
        Some((scheme, host, port))
    } else {
        if hostport.contains('[') || hostport.contains(']') {
            return None;
        }
        let (host_part, port) = match hostport.find(':') {
            Some(colon) => {
                let host_slice = &hostport[..colon];
                let port_slice = &hostport[colon + 1..];
                if host_slice.is_empty()
                    || port_slice.is_empty()
                    || !port_slice.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                (host_slice, Some(port_slice.parse::<u16>().ok()?))
            }
            None => (hostport, None),
        };
        if host_part.is_empty() {
            return None;
        }
        Some((scheme, host_part.to_ascii_lowercase(), port))
    }
}

/// Parses an `http://` or `https://` URL and returns `(lowercased_host, optional_port)`.
///
/// Supports IPv6 bracketed literals such as `[::1]`.
#[must_use]
pub fn url_host_and_port(raw: &str) -> Option<(String, Option<u16>)> {
    url_scheme_host_port(raw).map(|(_, host, port)| (host, port))
}

const fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Percent-encodes `input` according to RFC 3986 (leaving `A-Za-z0-9-_.~` unencoded).
#[must_use]
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Appends percent-encoded query parameters to `base`, preserving existing `?` vs `&`
/// and re-attaching any `#fragment` after the query string.
#[must_use]
pub fn append_query_params(base: &str, params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return base.to_owned();
    }

    let (before_frag, frag) = match base.split_once('#') {
        Some((head, tail)) => (head, Some(tail)),
        None => (base, None),
    };

    let mut out = String::with_capacity(base.len() + params.len() * 16);
    out.push_str(before_frag);

    let has_query = before_frag.contains('?');
    let trailing_delim = before_frag.ends_with('?') || before_frag.ends_with('&');

    for (idx, &(key, val)) in params.iter().enumerate() {
        if idx == 0 {
            if !has_query {
                out.push('?');
            } else if !trailing_delim {
                out.push('&');
            }
        } else {
            out.push('&');
        }
        let _ = write!(out, "{}={}", percent_encode(key), percent_encode(val));
    }

    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }

    out
}

fn form_urlencode_component(input: &str, out: &mut String) {
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX_UPPER[(b >> 4) as usize] as char);
                out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
            }
        }
    }
}

/// Encodes key-value pairs in `application/x-www-form-urlencoded` format.
#[must_use]
pub fn form_urlencoded_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, &(key, val)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        form_urlencode_component(key, &mut out);
        out.push('=');
        form_urlencode_component(val, &mut out);
    }
    out
}

const fn hex_digit_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn form_urldecode_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) =
                    (hex_digit_val(bytes[i + 1]), hex_digit_val(bytes[i + 2]))
                {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes an `application/x-www-form-urlencoded` string (`+` -> space and `%XX`
/// percent-decoding, UTF-8 lossy safe) into key-value pairs.
#[must_use]
pub fn parse_form_urlencoded(input: &str) -> Vec<(String, String)> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for segment in input.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (k, v) = match segment.split_once('=') {
            Some((raw_k, raw_v)) => (
                form_urldecode_component(raw_k),
                form_urldecode_component(raw_v),
            ),
            None => (form_urldecode_component(segment), String::new()),
        };
        out.push((k, v));
    }
    out
}

/// Returns the first value matching `key` in a parsed form-urlencoded pair slice.
#[must_use]
pub fn form_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn named_temp_file_and_temp_dir_cleanup_on_drop() {
        let file_path = {
            let tmp = NamedTempFile::with_suffix(".png").expect("create temp file");
            assert!(tmp.path().exists());
            assert!(tmp.path().to_string_lossy().ends_with(".png"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(tmp.path())
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
            tmp.path().to_path_buf()
        };
        assert!(!file_path.exists());

        let dir_path = {
            let dir = TempDir::new().expect("create temp dir");
            assert!(dir.path().is_dir());
            std::fs::write(dir.path().join("hello.txt"), b"ok").expect("write child");
            dir.path().to_path_buf()
        };
        assert!(!dir_path.exists());
    }

    #[test]
    fn csprng_and_uuid_v4_work() {
        let mut buf = [0u8; 32];
        csprng_fill(&mut buf).expect("csprng_fill");
        assert!(buf.iter().any(|&b| b != 0));

        let id1 = uuid_v4();
        let id2 = uuid_v4();
        assert_eq!(id1.len(), 36);
        assert_ne!(id1, id2);
        assert_eq!(&id1[14..15], "4");
        assert!(matches!(&id1[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn hex_and_base64_round_trips() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");

        for input in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0xfb, 0xff, 0xfe, 0x00, 0x01, 0x7f, 0x80],
        ] {
            let std_enc = base64_std_encode(input);
            assert_eq!(base64_std_decode(&std_enc).expect("std decode"), input);

            let url_enc = base64url_encode(input);
            assert!(!url_enc.contains('='));
            assert_eq!(base64url_decode(&url_enc).expect("url decode"), input);
        }

        assert_eq!(base64_std_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_std_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_std_encode(b"foob"), "Zm9vYg==");
        assert!(base64_std_decode("abc").is_err());
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("Zm9vYg==").is_err());
    }

    #[test]
    fn rfc3339_format_and_parse_round_trip() {
        assert_eq!(unix_secs_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_secs_to_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(unix_secs_to_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");

        assert_eq!(parse_rfc3339_unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_unix_secs("2023-11-14T22:13:20.123456Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_rfc3339_unix_secs("2023-11-15T05:13:20+07:00"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_rfc3339_unix_secs("2023-11-14T17:13:20-05:00"),
            Some(1_700_000_000)
        );
        assert_eq!(parse_rfc3339_unix_secs("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix_secs("not-a-timestamp"), None);

        let now_str = utc_now_rfc3339();
        let parsed = parse_rfc3339_unix_secs(&now_str).expect("parse now");
        assert!((parsed - utc_now_unix_secs()).abs() <= 2);
    }

    #[test]
    fn url_parsing_and_encoding() {
        assert_eq!(
            url_scheme_host_port("HTTPS://Example.COM:8443/mcp?a=1#frag"),
            Some(("https".to_owned(), "example.com".to_owned(), Some(8443)))
        );
        assert_eq!(
            url_host_and_port("http://[::1]:43871/callback"),
            Some(("[::1]".to_owned(), Some(43871)))
        );
        assert_eq!(
            url_host_and_port("http://[::1]/callback"),
            Some(("[::1]".to_owned(), None))
        );
        assert_eq!(url_host_and_port("ftp://example.com"), None);
        assert_eq!(url_host_and_port("http://"), None);

        assert_eq!(percent_encode("a b/c~d-e_f.g"), "a%20b%2Fc~d-e_f.g");
        assert_eq!(
            append_query_params("https://example.com/cb#top", &[("code", "a b")]),
            "https://example.com/cb?code=a%20b#top"
        );
        assert_eq!(
            append_query_params(
                "https://example.com/cb?existing=1",
                &[("code", "xyz"), ("state", "1+2")]
            ),
            "https://example.com/cb?existing=1&code=xyz&state=1%2B2"
        );
        assert_eq!(
            form_urlencoded_encode(&[("grant_type", "authorization_code"), ("scope", "a b/c")]),
            "grant_type=authorization_code&scope=a+b%2Fc"
        );
    }

    #[test]
    fn form_urlencoded_parsing_and_lookup() {
        assert!(parse_form_urlencoded("").is_empty());

        let pairs = parse_form_urlencoded(
            "grant_type=authorization_code&scope=a+b%2Fc&plus=%2B&flag&utf8=%E2%9C%93&bad=%FF%2&eq=a=b",
        );
        assert_eq!(form_get(&pairs, "grant_type"), Some("authorization_code"));
        assert_eq!(form_get(&pairs, "scope"), Some("a b/c"));
        assert_eq!(form_get(&pairs, "plus"), Some("+"));
        assert_eq!(form_get(&pairs, "flag"), Some(""));
        assert_eq!(form_get(&pairs, "utf8"), Some("\u{2713}"));
        assert_eq!(form_get(&pairs, "bad"), Some("\u{FFFD}%2"));
        assert_eq!(form_get(&pairs, "eq"), Some("a=b"));
        assert_eq!(form_get(&pairs, "missing"), None);

        // Round-trip with form_urlencoded_encode
        let encoded = form_urlencoded_encode(&[("code", "abc 123+xyz/=?&"), ("state", "ok")]);
        let decoded = parse_form_urlencoded(&encoded);
        assert_eq!(form_get(&decoded, "code"), Some("abc 123+xyz/=?&"));
        assert_eq!(form_get(&decoded, "state"), Some("ok"));
    }
}
