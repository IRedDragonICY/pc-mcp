//! Cryptographic token generation, constant-time `subtle` verification,
//! bounded in-memory LRU bearer cache with 300s TTL and synchronous revocation,
//! and single-flight cache-miss deduplication.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use pc_core::util::{base64url_encode, csprng_fill, hex_encode, utc_now_unix_secs};
use pc_core::{CallerIdentity, PcError};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Default maximum number of cached bearer identities in [`BearerCache`].
pub const DEFAULT_CACHE_CAPACITY: usize = 1024;

/// Default TTL for cached bearer identities (5 minutes = 300s).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);

/// Default OAuth access token lifetime (1 hour).
pub const ACCESS_TOKEN_TTL_SECS: i64 = 3600;

/// Default OAuth refresh token lifetime (30 days).
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

/// Generates a 256-bit cryptographically random opaque token with the given prefix
/// (e.g., `"pc_at_"`, `"pc_rt_"`, `"pc_ac_"`).
pub fn generate_opaque_token(prefix: &str) -> Result<String, PcError> {
    let mut raw = [0u8; 32];
    csprng_fill(&mut raw)?;
    let encoded = base64url_encode(&raw);
    Ok(format!("{prefix}{encoded}"))
}

/// Computes the raw 32-byte SHA-256 digest of `input`.
#[must_use]
pub fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the lowercase hex-encoded SHA-256 digest of `input`.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    hex_encode(&sha256_bytes(input))
}

/// Constant-time byte-slice comparison powered by [`subtle::ConstantTimeEq`].
#[must_use]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Constant-time string comparison powered by [`subtle::ConstantTimeEq`].
#[must_use]
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    constant_time_eq_bytes(a.as_bytes(), b.as_bytes())
}

#[derive(Debug, Clone)]
struct CacheEntry {
    token_hash: [u8; 32],
    identity: CallerIdentity,
    expires_at: Instant,
    last_accessed: u64,
}

#[derive(Debug)]
struct LruInner {
    entries: HashMap<[u8; 32], CacheEntry>,
    capacity: usize,
    ttl: Duration,
    tick: u64,
}

/// Bounded in-memory LRU cache for verified bearer tokens with 300s TTL,
/// constant-time hash & resource verification, and synchronous revocation.
#[derive(Debug)]
pub struct BearerCache {
    inner: Mutex<LruInner>,
}

impl Default for BearerCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL)
    }
}

impl BearerCache {
    /// Creates a new bounded [`BearerCache`] with the given `capacity` and `ttl`.
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(LruInner {
                entries: HashMap::with_capacity(cap.min(256)),
                capacity: cap,
                ttl,
                tick: 0,
            }),
        }
    }

    /// Looks up a cached [`CallerIdentity`] by `token_hash`, verifying both the
    /// token hash and `expected_resource` in constant time.
    ///
    /// Expired entries are evicted lazily on read.
    #[must_use]
    pub fn get(&self, token_hash: &[u8; 32], expected_resource: &str) -> Option<CallerIdentity> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let is_expired = inner
            .entries
            .get(token_hash)
            .is_some_and(|entry| now >= entry.expires_at);
        if is_expired {
            inner.entries.remove(token_hash);
            return None;
        }

        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;

        let entry = inner.entries.get_mut(token_hash)?;
        if !constant_time_eq_bytes(&entry.token_hash, token_hash) {
            return None;
        }
        if !constant_time_eq_str(&entry.identity.resource, expected_resource) {
            return None;
        }
        entry.last_accessed = tick;
        Some(entry.identity.clone())
    }

    /// Inserts a verified bearer token into the cache, clamping its cache TTL
    /// to the lesser of the cache's configured TTL and the token's remaining lifetime
    /// (where `token_expires_at` is in Unix epoch seconds).
    pub fn insert(
        &self,
        token_hash: [u8; 32],
        identity: CallerIdentity,
        token_expires_at: i64,
    ) {
        let remaining_secs = token_expires_at.saturating_sub(utc_now_unix_secs());
        let Ok(remaining_u64) = u64::try_from(remaining_secs) else {
            return;
        };
        if remaining_u64 == 0 {
            return;
        }

        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let effective_ttl = inner.ttl.min(Duration::from_secs(remaining_u64));
        let expires_at = now + effective_ttl;

        // Evict expired entries if at capacity before performing LRU eviction.
        if inner.entries.len() >= inner.capacity && !inner.entries.contains_key(&token_hash) {
            inner.entries.retain(|_, v| now < v.expires_at);
        }

        if inner.entries.len() >= inner.capacity && !inner.entries.contains_key(&token_hash) {
            let lru_key = inner
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_accessed)
                .map(|(k, _)| *k);
            if let Some(key) = lru_key {
                inner.entries.remove(&key);
            }
        }

        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        inner.entries.insert(
            token_hash,
            CacheEntry {
                token_hash,
                identity,
                expires_at,
                last_accessed: tick,
            },
        );
    }

    /// Synchronously revokes a single cached token by its SHA-256 hash.
    pub fn revoke_token(&self, token_hash: &[u8; 32]) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.remove(token_hash);
    }

    /// Synchronously revokes all cached tokens associated with `grant_id`.
    pub fn revoke_grant(&self, grant_id: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .entries
            .retain(|_, entry| entry.identity.grant_id != grant_id);
    }

    /// Synchronously clears all cached bearer tokens (used on global session revocation).
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.clear();
    }

    /// Returns the current number of entries stored in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).entries.len()
    }

    /// Returns `true` if the cache currently contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).entries.is_empty()
    }
}

/// Per-key single-flight lock table preventing thundering-herd store lookups
/// when multiple concurrent requests present the same uncached bearer token.
#[derive(Debug, Default)]
pub(crate) struct SingleFlight {
    locks: RwLock<HashMap<[u8; 32], Arc<Mutex<()>>>>,
}

impl SingleFlight {
    pub(crate) fn new() -> Self {
        Self {
            locks: RwLock::new(HashMap::new()),
        }
    }

    /// Runs `f` while holding a per-`key` mutex so only one caller queries
    /// the store at a time for the same token hash.
    pub(crate) fn run<T, F>(&self, key: [u8; 32], f: F) -> T
    where
        F: FnOnce() -> T,
    {
        let lock = {
            let mut map = self.locks.write().unwrap_or_else(|e| e.into_inner());
            map.entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let result = f();
        drop(_guard);

        // Clean up map entry if no other thread holds a clone of this lock.
        if Arc::strong_count(&lock) <= 2 {
            let mut map = self.locks.write().unwrap_or_else(|e| e.into_inner());
            if map
                .get(&key)
                .is_some_and(|v| Arc::ptr_eq(v, &lock) && Arc::strong_count(v) <= 2)
            {
                map.remove(&key);
            }
        }

        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pc_core::{ComputerScope, SecurityProfile};

    fn sample_identity(grant_id: &str, resource: &str) -> CallerIdentity {
        CallerIdentity {
            grant_id: grant_id.to_string(),
            client_name: "test-client".to_string(),
            max_profile: SecurityProfile::Standard,
            computer_scope: ComputerScope::Observe,
            resource: resource.to_string(),
            is_gemini_web: false,
        }
    }

    #[test]
    fn constant_time_comparisons_work_correctly() {
        assert!(constant_time_eq_str("abc123", "abc123"));
        assert!(!constant_time_eq_str("abc123", "abc124"));
        assert!(!constant_time_eq_str("abc", "abcd"));
    }

    #[test]
    fn bearer_cache_enforces_lru_eviction_resource_binding_and_revocation() {
        let cache = BearerCache::new(2, Duration::from_secs(300));
        let exp = utc_now_unix_secs() + 600;

        let h1 = sha256_bytes("tok_1");
        let h2 = sha256_bytes("tok_2");
        let h3 = sha256_bytes("tok_3");

        cache.insert(h1, sample_identity("g1", "https://pc.local/mcp"), exp);
        cache.insert(h2, sample_identity("g2", "https://pc.local/mcp"), exp);
        assert_eq!(cache.len(), 2);

        // Touch h1 so h2 becomes LRU.
        let id1 = cache.get(&h1, "https://pc.local/mcp").unwrap();
        assert_eq!(id1.grant_id, "g1");

        // Wrong resource audience MUST miss.
        assert!(cache.get(&h1, "https://pc.local/mcp/ro").is_none());

        // Inserting h3 evicts h2 (LRU), keeping h1 and h3.
        cache.insert(h3, sample_identity("g3", "https://pc.local/mcp"), exp);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&h2, "https://pc.local/mcp").is_none());
        assert!(cache.get(&h1, "https://pc.local/mcp").is_some());
        assert!(cache.get(&h3, "https://pc.local/mcp").is_some());

        // Synchronous grant revocation removes only that grant.
        cache.revoke_grant("g1");
        assert!(cache.get(&h1, "https://pc.local/mcp").is_none());
        assert!(cache.get(&h3, "https://pc.local/mcp").is_some());

        // Global clear removes everything.
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn bearer_cache_expires_entries_after_ttl() {
        let cache = BearerCache::new(4, Duration::from_millis(25));
        let exp = utc_now_unix_secs() + 600;
        let h = sha256_bytes("short_lived");

        cache.insert(h, sample_identity("g_ttl", "https://pc.local/mcp"), exp);
        assert!(cache.get(&h, "https://pc.local/mcp").is_some());

        std::thread::sleep(Duration::from_millis(40));
        assert!(cache.get(&h, "https://pc.local/mcp").is_none());
    }
}
