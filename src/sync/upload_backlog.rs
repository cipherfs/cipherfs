//! Objects this process wrote to a store that requires provider upload
//! confirmation, while the provider has not confirmed them yet.
//!
//! The record is process-local and in memory only. It never acknowledges
//! data: confirmed store frontiers still come from exact provider checks. It
//! bounds how far upload work may run ahead of confirmation (by size and
//! count), remembers how far each device's index and content logs have
//! already been written, and dates every pending object so a stuck one can be
//! re-created once the provider demonstrably confirms newer objects.
//!
//! After a restart the record starts empty. Offering resumes from the
//! confirmed frontiers, re-observes already-written objects cheaply and
//! re-dates still-pending ones from that moment.
use crate::sync::object_store::ObjectName;
use cipherfs::core::index::{DeviceId, StoreId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// Limits on upload work that the provider has not confirmed yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadBacklogPolicy {
    /// Written-but-unconfirmed bytes above which no further segment is staged.
    pub unconfirmed_max_size_bytes: u64,
    /// Written-but-unconfirmed objects above which no further segment is staged.
    pub unconfirmed_max_count: usize,
    /// Age after which a pending object is re-created, provided the provider
    /// confirmed an object written after it.
    pub stuck_after: Duration,
    /// Re-creations per object; the wait doubles after each one.
    pub recreate_max_count: u32,
    /// Provider state probes per round; the least recently probed go first.
    pub probe_max_count: usize,
}

impl Default for UploadBacklogPolicy {
    fn default() -> Self {
        Self {
            unconfirmed_max_size_bytes: 4 * 1024 * 1024 * 1024,
            unconfirmed_max_count: 16_384,
            stuck_after: Duration::from_secs(15 * 60),
            recreate_max_count: 6,
            probe_max_count: 512,
        }
    }
}

/// Snapshot of one store's written-but-unconfirmed objects.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UploadBacklogSummary {
    pub unconfirmed_count: u64,
    pub unconfirmed_size_bytes: u64,
    pub oldest_unconfirmed_age_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::sync) struct Pending {
    pub(in crate::sync) size_bytes: u64,
    pub(in crate::sync) first_seen: Instant,
    pub(in crate::sync) probed: Option<Instant>,
    pub(in crate::sync) recreated_count: u32,
    pub(in crate::sync) recreated: Option<Instant>,
    /// Written as a new object by this process, rather than found pending.
    pub(in crate::sync) created: bool,
}

/// The small run of segments not yet uploaded because they are below the target.
#[derive(Debug, Clone, Copy)]
pub(in crate::sync) struct IndexStub {
    pub(in crate::sync) first_seq: u64,
    pub(in crate::sync) last_seq: u64,
    pub(in crate::sync) first_seen: Instant,
    pub(in crate::sync) last_changed: Instant,
}

#[derive(Debug, Default)]
pub(in crate::sync) struct StoreBacklog {
    pub(in crate::sync) pending: BTreeMap<ObjectName, Pending>,
    /// Immutable retention objects written for the open anchor generation.
    pub(in crate::sync) retention_base: Option<[u8; 32]>,
    pub(in crate::sync) retention_written: BTreeSet<ObjectName>,
    /// Latest write time among objects the provider has confirmed.
    pub(in crate::sync) newest_confirmed: Option<Instant>,
    /// Contiguous per-device prefixes whose index segments were written.
    pub(in crate::sync) index_written: BTreeMap<DeviceId, u64>,
    /// Size and last sequence last read from each index tail file, so an
    /// unchanged tail is not read again.
    pub(in crate::sync) index_tail_seen: BTreeMap<(DeviceId, u64), (u64, u64)>,
    /// Index containers that downloaded but did not decode; listing skips them
    /// so a tail or another container supplies their sequences.
    pub(in crate::sync) invalid_index_containers: BTreeSet<ObjectName>,
    /// Index containers known to be in the store with exactly the bytes this
    /// device would build, by author and first sequence.
    pub(in crate::sync) index_containers: BTreeMap<DeviceId, BTreeMap<u64, ObjectName>>,
    /// Segments waiting for enough company to go out as one container.
    pub(in crate::sync) index_stub: BTreeMap<DeviceId, IndexStub>,
    /// Containers below the target size known to be in the store, by author
    /// and first sequence: candidates for merging into larger containers.
    pub(in crate::sync) index_small: BTreeMap<DeviceId, BTreeMap<u64, ObjectName>>,
    /// Authors whose earlier small containers this process has looked up in
    /// the store, so merging continues across restarts.
    pub(in crate::sync) index_small_seeded: BTreeSet<DeviceId>,
    /// A merged container and the smaller ones it covers, deleted once the
    /// merged container is confirmed in the store.
    pub(in crate::sync) index_cleanup: Vec<(ObjectName, Vec<ObjectName>)>,
    /// The store refused a deletion; covered containers wait for `prune-index`
    /// instead of being retried every round.
    pub(in crate::sync) index_cleanup_refused: bool,
    /// A checkpoint deletion was refused; the owner stops retrying automatically.
    pub(in crate::sync) checkpoint_cleanup_refused: bool,
    unconfirmed_size_bytes: u64,
}

impl StoreBacklog {
    /// Remember a written object until the provider confirms it. `created`:
    /// this process wrote it now; otherwise its confirmation is no evidence
    /// that the provider picks up new objects.
    pub(in crate::sync) fn record(&mut self, name: ObjectName, created: bool, now: Instant) {
        if self.pending.contains_key(&name) {
            return;
        }
        let size_bytes = name.expected_content().map_or(0, |(_, len)| len);
        self.unconfirmed_size_bytes = self.unconfirmed_size_bytes.saturating_add(size_bytes);
        self.pending.insert(
            name,
            Pending {
                size_bytes,
                first_seen: now,
                probed: None,
                recreated_count: 0,
                recreated: None,
                created,
            },
        );
    }

    pub(in crate::sync) fn confirm(&mut self, name: &ObjectName) {
        if let Some(entry) = self.pending.remove(name) {
            self.unconfirmed_size_bytes =
                self.unconfirmed_size_bytes.saturating_sub(entry.size_bytes);
            if entry.created {
                self.newest_confirmed = self.newest_confirmed.max(Some(entry.first_seen));
            }
        }
    }

    /// Forget an object that no longer exists; it is not evidence of progress.
    pub(in crate::sync) fn forget(&mut self, name: &ObjectName) {
        // Every root sharing a missing page must retry its dependencies.
        if self.retention_written.contains(name) {
            self.retention_written.clear();
        }
        if let Some(entry) = self.pending.remove(name) {
            self.unconfirmed_size_bytes =
                self.unconfirmed_size_bytes.saturating_sub(entry.size_bytes);
        }
    }

    pub(in crate::sync) fn full(&self, policy: &UploadBacklogPolicy) -> bool {
        self.unconfirmed_size_bytes >= policy.unconfirmed_max_size_bytes
            || self.pending.len() >= policy.unconfirmed_max_count
    }

    /// Index segments are tiny and bounded per round; only the object count
    /// limits them, so metadata never waits behind a full content budget.
    pub(in crate::sync) fn count_full(&self, policy: &UploadBacklogPolicy) -> bool {
        self.pending.len() >= policy.unconfirmed_max_count
    }

    /// Least recently probed pending objects, never-probed first.
    pub(in crate::sync) fn probe_page(&self, limit: usize) -> Vec<ObjectName> {
        let mut names: Vec<_> = self
            .pending
            .iter()
            .map(|(name, entry)| (entry.probed, *name))
            .collect();
        names.sort();
        names
            .into_iter()
            .take(limit)
            .map(|(_, name)| name)
            .collect()
    }

    /// Whether a still-pending object is due for a re-creation now.
    pub(in crate::sync) fn recreate_due(
        &self,
        name: &ObjectName,
        policy: &UploadBacklogPolicy,
        now: Instant,
    ) -> bool {
        let Some(entry) = self.pending.get(name) else {
            return false;
        };
        if entry.recreated_count >= policy.recreate_max_count
            || now.saturating_duration_since(entry.first_seen) < policy.stuck_after
            // The provider must be confirming objects written after this one.
            || self.newest_confirmed.is_none_or(|newest| newest <= entry.first_seen)
        {
            return false;
        }
        entry.recreated.is_none_or(|last| {
            let wait = policy
                .stuck_after
                .saturating_mul(1u32 << entry.recreated_count.min(16));
            now.saturating_duration_since(last) >= wait
        })
    }

    pub(in crate::sync) fn summary(&self, now: Instant) -> UploadBacklogSummary {
        UploadBacklogSummary {
            unconfirmed_count: self.pending.len() as u64,
            unconfirmed_size_bytes: self.unconfirmed_size_bytes,
            oldest_unconfirmed_age_ms: self
                .pending
                .values()
                .map(|entry| entry.first_seen)
                .min()
                .map(|first| now.saturating_duration_since(first).as_millis() as u64),
        }
    }
}

type Backlogs = BTreeMap<(DeviceId, StoreId), StoreBacklog>;

fn backlogs() -> MutexGuard<'static, Backlogs> {
    static BACKLOGS: OnceLock<Mutex<Backlogs>> = OnceLock::new();
    BACKLOGS
        .get_or_init(Mutex::default)
        .lock()
        // The record holds only hints; a panic elsewhere leaves it usable.
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run `f` on one device's record for one store. Never call I/O inside `f`.
pub(in crate::sync) fn with<T>(
    device: DeviceId,
    store: StoreId,
    f: impl FnOnce(&mut StoreBacklog) -> T,
) -> T {
    f(backlogs().entry((device, store)).or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(seed: u8, len: u64) -> ObjectName {
        ObjectName::Recovery {
            hash: [seed; 32],
            len,
        }
    }

    #[test]
    fn re_creation_waits_for_newer_confirmations_and_backs_off() {
        let policy = UploadBacklogPolicy {
            stuck_after: Duration::from_secs(10),
            recreate_max_count: 2,
            ..Default::default()
        };
        let start = Instant::now();
        let mut backlog = StoreBacklog::default();
        backlog.record(name(1, 5), true, start);
        backlog.record(name(2, 7), true, start + Duration::from_secs(1));
        assert_eq!(backlog.summary(start).unconfirmed_size_bytes, 12);
        let late = start + Duration::from_secs(60);
        // Old enough, but nothing newer is confirmed yet.
        assert!(!backlog.recreate_due(&name(1, 5), &policy, late));
        backlog.confirm(&name(2, 7));
        assert!(backlog.recreate_due(&name(1, 5), &policy, late));
        backlog
            .pending
            .get_mut(&name(1, 5))
            .unwrap()
            .recreated_count = 1;
        backlog.pending.get_mut(&name(1, 5)).unwrap().recreated = Some(late);
        assert!(!backlog.recreate_due(&name(1, 5), &policy, late + Duration::from_secs(19)));
        assert!(backlog.recreate_due(&name(1, 5), &policy, late + Duration::from_secs(20)));
        backlog
            .pending
            .get_mut(&name(1, 5))
            .unwrap()
            .recreated_count = 2;
        assert!(!backlog.recreate_due(&name(1, 5), &policy, late + Duration::from_secs(999)));
        let summary = backlog.summary(late);
        assert_eq!(summary.unconfirmed_count, 1);
        assert_eq!(summary.unconfirmed_size_bytes, 5);
        assert_eq!(summary.oldest_unconfirmed_age_ms, Some(60_000));
    }

    #[test]
    fn budget_counts_bytes_and_objects() {
        let policy = UploadBacklogPolicy {
            unconfirmed_max_size_bytes: 10,
            unconfirmed_max_count: 2,
            ..Default::default()
        };
        let now = Instant::now();
        let mut backlog = StoreBacklog::default();
        assert!(!backlog.full(&policy));
        backlog.record(name(1, 10), true, now);
        assert!(backlog.full(&policy));
        backlog.forget(&name(1, 10));
        backlog.record(name(2, 4), true, now);
        assert!(!backlog.full(&policy));
        backlog.record(name(3, 1), true, now);
        assert!(backlog.full(&policy));
        backlog.forget(&name(3, 1));
        assert!(!backlog.full(&policy));
        assert_eq!(backlog.newest_confirmed, None);
    }
}
