//! Single-use 8-character Crockford Base32 (`XXXX-XXXX`) pairing codes with
//! 120-second TTL, SHA-256 hashed storage, and per-grant capability caps.

use pc_core::util::{csprng_fill, hex_encode, unix_secs_to_rfc3339, utc_now_unix_secs};
use pc_core::{
    ComputerScope, PairingCodeRecord, PcError, SecurityProfile, StateStore, StoreData,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::tokens::constant_time_eq_str;

/// Pairing code lifetime in seconds (2 minutes).
pub const PAIRING_CODE_TTL_SECS: i64 = 120;

/// Crockford Base32 alphabet (32 unambiguous characters; omits I, L, O, U).
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Receipt returned to the local operator when a new pairing code is issued.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingCodeReceipt {
    /// Human-readable 8-character Crockford Base32 code formatted as `XXXX-XXXX`.
    pub code: String,
    /// RFC 3339 UTC timestamp after which the code is no longer valid.
    pub expires_at: String,
    /// Unix epoch seconds after which the code is no longer valid.
    pub expires_at_unix: i64,
    /// Maximum [`SecurityProfile`] ceiling granted to the session paired with this code.
    pub max_profile: SecurityProfile,
    /// Maximum [`ComputerScope`] ceiling granted to the session paired with this code.
    pub computer_scope: ComputerScope,
}

/// Verified capability ceilings yielded upon consuming a valid single-use pairing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsumedPairing {
    /// Maximum [`SecurityProfile`] ceiling for the new OAuth grant.
    pub max_profile: SecurityProfile,
    /// Maximum [`ComputerScope`] ceiling for the new OAuth grant.
    pub computer_scope: ComputerScope,
}

/// Generates a cryptographically random 8-character Crockford Base32 pairing code
/// formatted as `XXXX-XXXX` (40 bits of uniform entropy from the OS CSPRNG).
pub fn generate_pairing_code() -> Result<String, PcError> {
    let mut entropy = [0u8; 5];
    csprng_fill(&mut entropy)?;

    // Pack 5 bytes (40 bits) into a u64 and extract eight 5-bit indices with zero modulo bias.
    let bits: u64 = ((u64::from(entropy[0])) << 32)
        | ((u64::from(entropy[1])) << 24)
        | ((u64::from(entropy[2])) << 16)
        | ((u64::from(entropy[3])) << 8)
        | u64::from(entropy[4]);

    let mut out = String::with_capacity(9);
    for idx in 0..8 {
        let shift = 35 - (idx * 5);
        let symbol_idx = ((bits >> shift) & 0x1F) as usize;
        if idx == 4 {
            out.push('-');
        }
        out.push(char::from(CROCKFORD_ALPHABET[symbol_idx]));
    }
    Ok(out)
}

/// Normalizes a user-supplied pairing code to its canonical 8-character uppercase
/// Crockford Base32 form (without hyphen).
///
/// Accepts optional hyphens/spaces, lower- or upper-case input, and Crockford
/// visual-confusion mappings (`I`/`L` -> `1`, `O` -> `0`).
pub fn normalize_pairing_code(raw: &str) -> Result<String, PcError> {
    let mut canonical = String::with_capacity(8);
    for ch in raw.chars() {
        if ch == '-' || ch == '_' || ch.is_ascii_whitespace() {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let mapped = match upper {
            'I' | 'L' => '1',
            'O' => '0',
            c if c.is_ascii() && CROCKFORD_ALPHABET.contains(&(c as u8)) => c,
            _ => {
                return Err(PcError::InvalidInput(
                    "pairing code contains invalid Crockford Base32 characters".to_string(),
                ));
            }
        };
        canonical.push(mapped);
    }

    if canonical.len() != 8 {
        return Err(PcError::InvalidInput(
            "pairing code must be exactly 8 Crockford Base32 characters (XXXX-XXXX)".to_string(),
        ));
    }

    Ok(canonical)
}

/// Computes the hex-encoded SHA-256 digest of a canonical pairing code.
#[must_use]
pub fn hash_pairing_code(canonical_code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pc-pairing-v1:");
    hasher.update(canonical_code.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Issues a new 120-second single-use pairing code and stores its SHA-256 hash.
pub fn issue_pairing_code(
    store: &StateStore,
    max_profile: SecurityProfile,
    computer_scope: ComputerScope,
) -> Result<PairingCodeReceipt, PcError> {
    let now = utc_now_unix_secs();
    store.write_sync(|data| issue_pairing_code_in_data(data, max_profile, computer_scope, now))
}

pub(crate) fn issue_pairing_code_in_data(
    data: &mut StoreData,
    max_profile: SecurityProfile,
    computer_scope: ComputerScope,
    now: i64,
) -> Result<PairingCodeReceipt, PcError> {
    let code = generate_pairing_code()?;
    let canonical = normalize_pairing_code(&code)?;
    let code_hash = hash_pairing_code(&canonical);
    let expires_at_unix = now.saturating_add(PAIRING_CODE_TTL_SECS);
    let expires_at = unix_secs_to_rfc3339(expires_at_unix);

    // Opportunistically purge expired rows.
    data.pairing_codes.retain(|rec| rec.expires_at > now);

    data.pairing_codes.push(PairingCodeRecord {
        code_hash,
        max_profile,
        computer_scope,
        created_at: now,
        expires_at: expires_at_unix,
        consumed_at: None,
    });

    Ok(PairingCodeReceipt {
        code,
        expires_at,
        expires_at_unix,
        max_profile,
        computer_scope,
    })
}

/// Atomically verifies and consumes a single-use pairing code.
///
/// Fails with [`PcError::Unauthorized`] if the code does not exist, has expired,
/// or has already been consumed.
pub fn consume_pairing_code(
    store: &StateStore,
    raw_code: &str,
) -> Result<ConsumedPairing, PcError> {
    let now = utc_now_unix_secs();
    store.write_sync(|data| consume_pairing_code_in_data(data, raw_code, now))
}

pub(crate) fn consume_pairing_code_in_data(
    data: &mut StoreData,
    raw_code: &str,
    now: i64,
) -> Result<ConsumedPairing, PcError> {
    let canonical = normalize_pairing_code(raw_code)
        .map_err(|_| PcError::Unauthorized("invalid pairing code format".to_string()))?;
    let code_hash = hash_pairing_code(&canonical);

    let record = data
        .pairing_codes
        .iter_mut()
        .find(|rec| {
            constant_time_eq_str(&rec.code_hash, &code_hash)
                && rec.consumed_at.is_none()
                && rec.expires_at > now
        })
        .ok_or_else(|| {
            PcError::Unauthorized("invalid, expired, or already used pairing code".to_string())
        })?;

    record.consumed_at = Some(now);

    Ok(ConsumedPairing {
        max_profile: record.max_profile,
        computer_scope: record.computer_scope,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn generated_pairing_code_matches_crockford_format() {
        for _ in 0..64 {
            let code = generate_pairing_code().unwrap();
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes()[4], b'-');
            for (idx, b) in code.bytes().enumerate() {
                if idx == 4 {
                    continue;
                }
                assert!(
                    CROCKFORD_ALPHABET.contains(&b),
                    "unexpected char '{}' in {code}",
                    char::from(b)
                );
                assert!(!matches!(b, b'I' | b'L' | b'O' | b'U'));
            }
            let norm = normalize_pairing_code(&code).unwrap();
            assert_eq!(norm.len(), 8);
        }
    }

    #[test]
    fn normalize_accepts_crockford_aliases_and_rejects_invalid() {
        assert_eq!(normalize_pairing_code("abcd-efgh").unwrap(), "ABCDEFGH");
        assert_eq!(normalize_pairing_code("iIlLoO23").unwrap(), "11110023");
        assert_eq!(normalize_pairing_code("  2345 6789 ").unwrap(), "23456789");
        assert!(normalize_pairing_code("ABCD-EFG").is_err());
        assert!(normalize_pairing_code("ABCD-EFGU").is_err());
    }

    #[test]
    fn pairing_code_is_single_use_and_hashed_at_rest() {
        let store = StateStore::open_in_memory().unwrap();
        let now = utc_now_unix_secs();

        let receipt = store
            .write_sync(|data| {
                issue_pairing_code_in_data(
                    data,
                    SecurityProfile::Standard,
                    ComputerScope::Observe,
                    now,
                )
            })
            .unwrap();

        // Raw code must NEVER appear in the store.
        let stored_hash: String = store
            .read_sync(|data| Ok(data.pairing_codes[0].code_hash.clone()))
            .unwrap();
        assert_ne!(stored_hash, receipt.code);
        assert_eq!(stored_hash.len(), 64);

        // First consumption succeeds with exact capability ceilings.
        let consumed = store
            .write_sync(|data| {
                consume_pairing_code_in_data(
                    data,
                    &receipt.code.to_ascii_lowercase(),
                    now + 10,
                )
            })
            .unwrap();
        assert_eq!(consumed.max_profile, SecurityProfile::Standard);
        assert_eq!(consumed.computer_scope, ComputerScope::Observe);

        // Second consumption MUST fail (single-use).
        let replay = store
            .write_sync(|data| consume_pairing_code_in_data(data, &receipt.code, now + 15));
        assert!(matches!(replay, Err(PcError::Unauthorized(_))));
    }

    #[test]
    fn pairing_code_expires_after_120_seconds() {
        let store = StateStore::open_in_memory().unwrap();
        let now = utc_now_unix_secs();

        let receipt = store
            .write_sync(|data| {
                issue_pairing_code_in_data(
                    data,
                    SecurityProfile::Elevated,
                    ComputerScope::Act,
                    now,
                )
            })
            .unwrap();

        assert_eq!(receipt.expires_at_unix, now + PAIRING_CODE_TTL_SECS);
        assert_eq!(
            receipt.expires_at,
            unix_secs_to_rfc3339(now + PAIRING_CODE_TTL_SECS)
        );

        // At exact expiry (120s) or after, consumption MUST fail.
        let expired = store.write_sync(|data| {
            consume_pairing_code_in_data(data, &receipt.code, now + PAIRING_CODE_TTL_SECS)
        });
        assert!(matches!(expired, Err(PcError::Unauthorized(_))));
    }
}
