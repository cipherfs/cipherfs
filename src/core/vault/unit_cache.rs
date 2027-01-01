//! Bounded in-memory cache of authenticated unit plaintext for range reads.
//!
//! Small range requests (such as 1 MiB FUSE reads) inside one large unit
//! decrypt that unit once instead of once per request. Entries are keyed by
//! the packed unit's hash together with its full authentication context
//! (epoch, subtree and AAD), so a hit is only possible for a reference that
//! would have authenticated the same plaintext. Plaintext buffers zeroize when
//! the last reader releases an evicted entry. Sealing, locking or dropping the
//! owner closes the cache; an unsealed generation gets a fresh one.
//!
//! Only a read that stops inside a unit retains it, because a later request
//! will need the rest. A read that consumes a unit through its end takes the
//! entry out, so sequential whole-file reads never accumulate plaintext.

use super::{ContentBody, Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Default plaintext budget: one maximum-size unit, so the cache never adds
/// more than one unit window to the memory bound.
pub const DEFAULT_PLAINTEXT_UNIT_CACHE_MAX_BYTES: usize =
    super::write_options::FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES;

pub(super) type UnitPlaintext = Arc<Zeroizing<Vec<u8>>>;

/// Operational counters of the current generation's plaintext unit cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaintextUnitCacheStats {
    /// Range unit reads served without decryption.
    pub hit_count: u64,
    /// Range unit reads that fetched and decrypted the unit.
    pub miss_count: u64,
    /// Units currently held.
    pub entry_count: u64,
    /// Plaintext bytes currently held.
    pub used_bytes: u64,
    /// Configured plaintext budget; zero disables caching.
    pub max_bytes: u64,
}

struct Entry {
    plaintext: UnitPlaintext,
    tick: u64,
}

#[derive(Default)]
struct State {
    max_bytes: usize,
    used_bytes: usize,
    closed: bool,
    tick: u64,
    entries: HashMap<[u8; 32], Entry>,
    order: BTreeMap<u64, [u8; 32]>,
}

impl State {
    fn evict_to(&mut self, budget_bytes: usize) {
        while self.used_bytes > budget_bytes {
            let Some((_, key)) = self.order.pop_first() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&key) {
                self.used_bytes -= entry.plaintext.len();
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

pub(super) struct UnitPlaintextCache {
    state: Mutex<State>,
    hit_count: AtomicU64,
    miss_count: AtomicU64,
}

impl UnitPlaintextCache {
    pub(super) fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                max_bytes,
                ..State::default()
            }),
            hit_count: AtomicU64::new(0),
            miss_count: AtomicU64::new(0),
        })
    }

    /// A cache that never holds plaintext, for sealed generations.
    pub(super) fn closed() -> Arc<Self> {
        let cache = Self::new(0);
        cache.close();
        cache
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drop every entry and refuse future inserts for this generation.
    pub(super) fn close(&self) {
        let mut state = self.state();
        state.closed = true;
        state.clear();
    }

    pub(super) fn set_max_bytes(&self, max_bytes: usize) {
        let mut state = self.state();
        state.max_bytes = max_bytes;
        state.evict_to(max_bytes);
    }

    pub(super) fn stats(&self) -> PlaintextUnitCacheStats {
        let state = self.state();
        PlaintextUnitCacheStats {
            hit_count: self.hit_count.load(Ordering::Relaxed),
            miss_count: self.miss_count.load(Ordering::Relaxed),
            entry_count: state.entries.len() as u64,
            used_bytes: state.used_bytes as u64,
            max_bytes: state.max_bytes as u64,
        }
    }

    /// Return the authenticated plaintext of `body.units[index]`, decrypting
    /// with `decrypt` only on a miss. Decryption runs outside the cache lock.
    /// `retain` keeps the unit for later reads; otherwise a cached entry is
    /// taken out and a fresh decryption is not inserted.
    pub(super) fn get_or_decrypt(
        &self,
        body: &ContentBody,
        index: usize,
        retain: bool,
        decrypt: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<UnitPlaintext> {
        let key = cache_key(body, index)?;
        {
            let mut state = self.state();
            if !retain {
                if let Some(entry) = state.entries.remove(&key) {
                    state.order.remove(&entry.tick);
                    state.used_bytes -= entry.plaintext.len();
                    self.hit_count.fetch_add(1, Ordering::Relaxed);
                    crate::core::performance::PLAINTEXT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                    return Ok(entry.plaintext);
                }
            }
            state.tick += 1;
            let tick = state.tick;
            if let Some(entry) = state.entries.get_mut(&key) {
                let previous = std::mem::replace(&mut entry.tick, tick);
                let plaintext = entry.plaintext.clone();
                state.order.remove(&previous);
                state.order.insert(tick, key);
                self.hit_count.fetch_add(1, Ordering::Relaxed);
                crate::core::performance::PLAINTEXT_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                return Ok(plaintext);
            }
        }
        self.miss_count.fetch_add(1, Ordering::Relaxed);
        crate::core::performance::PLAINTEXT_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
        let plaintext = Arc::new(decrypt()?);
        let mut state = self.state();
        let length = plaintext.len();
        if !retain || state.closed || length == 0 || length > state.max_bytes {
            return Ok(plaintext);
        }
        if state.entries.contains_key(&key) {
            // A concurrent reader inserted it first; both copies are identical.
            return Ok(plaintext);
        }
        let budget = state.max_bytes - length;
        state.evict_to(budget);
        state.tick += 1;
        let tick = state.tick;
        state.used_bytes += length;
        state.order.insert(tick, key);
        state.entries.insert(
            key,
            Entry {
                plaintext: plaintext.clone(),
                tick,
            },
        );
        Ok(plaintext)
    }
}

impl Drop for UnitPlaintextCache {
    fn drop(&mut self) {
        self.close();
    }
}

/// The unit identity and the subtree whose key named it: together they
/// determine the plaintext, whatever ciphertext it was read from.
fn cache_key(body: &ContentBody, index: usize) -> Result<[u8; 32]> {
    let unit = body
        .units
        .get(index)
        .ok_or_else(|| Error::Corrupted("Content unit index is missing".into()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cipherfs plaintext unit cache key");
    hasher.update(&unit.id);
    hasher.update(&u64::from(unit.plain_len).to_le_bytes());
    hasher.update(&body.subtree.0);
    Ok(*hasher.finalize().as_bytes())
}

impl super::Vault {
    /// Counters of the current generation's range-read plaintext unit cache.
    /// This operational query reveals no file, key or content metadata and
    /// works while sealed (a sealed generation holds nothing).
    pub fn plaintext_unit_cache_stats(&self) -> Result<PlaintextUnitCacheStats> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        Ok(inner.unit_cache.stats())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{SubtreeId, UnitRef};

    #[test]
    fn plaintext_cache_key_binds_subtree() -> Result<()> {
        let mut body = ContentBody {
            size: 1,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: vec![UnitRef {
                id: [2; 32],
                plain_len: 1,
            }],
            content_type: crate::core::attributes::OCTET_STREAM.into(),
            attributes: vec![],
        };
        let root_key = cache_key(&body, 0)?;
        body.subtree = SubtreeId([3; 16]);
        assert_ne!(cache_key(&body, 0)?, root_key);
        Ok(())
    }
}
