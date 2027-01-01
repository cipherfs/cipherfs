//! Fetching content into this device and evicting a partial device's cache.
//!
//! A full device fetches every unretired version it does not hold, newest
//! first. The queue is rebuilt from local presence each round, starting at
//! each device's content mark, so an interrupted fetch resumes where it
//! stopped. A partial device fetches only the current content of pinned
//! directories and evicts the least recently used read content beyond its
//! budget; it never evicts pinned content or content no other holder has.

use super::*;
use crate::core::storage::EvictionReport;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// Choices for one content fetch round.
#[derive(Clone, Debug)]
pub struct ContentFetchOptions {
    /// Ciphertext requested from sources per batch, counted by each unit's
    /// stored length bound (a copy may be shorter). Batches follow the
    /// newest-first version order and close at unit boundaries. A unit that
    /// crosses the budget closes the batch, so at most one unit exceeds it.
    /// Zero requests one unit per batch.
    pub batch_bytes: u64,
    /// Stops the round between batches when set.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for ContentFetchOptions {
    fn default() -> Self {
        Self {
            batch_bytes: 8 * 1024 * 1024,
            cancel: None,
        }
    }
}

/// Outcome of one content fetch round.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ContentFetchReport {
    /// Versions with content missing when the round started.
    pub queued_versions: u64,
    /// Units fetched and stored locally.
    pub fetched_units: u64,
    /// Ciphertext bytes fetched.
    pub fetched_bytes: u64,
    /// Queued units still missing, including units not attempted after cancellation.
    pub missing_units: u64,
    /// Bytes a partial device evicted afterwards.
    pub evicted_bytes: u64,
}

impl ContentFetchReport {
    /// Whether everything queued is now held locally.
    pub fn is_complete(&self) -> bool {
        self.missing_units == 0
    }
}

struct Queued {
    time_ms: u64,
    file: FileId,
    version: VersionId,
    size_bytes: u64,
    units: Vec<([u8; 32], u64)>,
}

/// Units not held locally, each with the most bytes a copy of it may take.
fn missing_units(
    cas: &ContentAddressedStorage,
    body: &ContentBody,
) -> Result<Vec<([u8; 32], u64)>> {
    let mut missing = Vec::new();
    for unit in &body.units {
        if !cas.has_cached_chunk(&unit.id)? {
            missing.push((unit.id, unit.stored_len_bound()));
        }
    }
    Ok(missing)
}

impl VaultInner {
    /// Versions whose content this device should hold and does not.
    fn content_queue(&self) -> Result<Vec<Queued>> {
        let tx = self.db.read()?;
        let mut queue = Vec::new();
        let mut queued_versions = HashSet::new();
        let mut push = |version: &StoredVersion| -> Result<()> {
            if tx.retired(&version.record.id)?.is_some()
                || !queued_versions.insert(version.record.id)
            {
                return Ok(());
            }
            if let Some(body) = version.record.content() {
                let units = missing_units(&self.cas, body)?;
                if !units.is_empty() {
                    queue.push(Queued {
                        time_ms: version.time_ms,
                        file: version.record.file,
                        version: version.record.id,
                        size_bytes: body.size,
                        units,
                    });
                }
            }
            Ok(())
        };
        match self.own_role() {
            Role::Full => {
                let marks = positions::content_marks(&tx)?;
                for (device, entry) in tx.all_frontiers()? {
                    let mark = marks.get(&device).copied().unwrap_or(0);
                    for seq in tx.version_seqs(&device, mark, entry.applied_seq)? {
                        for id in tx.seg_versions(&device, seq)? {
                            if let Some(version) = tx.version(&id)? {
                                push(&version)?;
                            }
                        }
                    }
                }
            }
            Role::Partial => {
                let policy = self.db.local_content_policy()?;
                let server = self.db.server_cache_policy()?;
                for path in positions::pinned_file_paths(&tx, &policy)? {
                    if let Some(live) = live_file(&tx, &path)? {
                        push(&live.current)?;
                    }
                }
                for file in &server.pinned_files {
                    if let Some(state) = tx
                        .file_state(file)?
                        .filter(|state| !state.deleted && !state.directory)
                    {
                        if let Some(version) = tx.version(&state.current)? {
                            push(&version)?;
                        }
                    }
                }
                let mut remaining_bytes =
                    server.prefetch_max_bytes.min(policy.read_cache_max_bytes);
                for file in self.server_hot_files(&server) {
                    let Some(state) = tx
                        .file_state(&file)?
                        .filter(|state| !state.deleted && !state.directory)
                    else {
                        continue;
                    };
                    let Some(version) = tx.version(&state.current)? else {
                        continue;
                    };
                    let Some(body) = version.record.content() else {
                        continue;
                    };
                    // Skip a file that cannot fit. Unlike required pins, heat
                    // prefetch never exceeds its explicit byte budget.
                    let size_bytes = missing_units(&self.cas, body)?
                        .iter()
                        .try_fold(0u64, |total, (_, bytes)| total.checked_add(*bytes))
                        .ok_or_else(|| Error::Corrupted("Prefetch size overflow".into()))?;
                    if size_bytes > remaining_bytes
                        || server.pinned_files.binary_search(&file).is_ok()
                    {
                        continue;
                    }
                    remaining_bytes -= size_bytes;
                    push(&version)?;
                }
            }
        }
        queue.sort_by(|left, right| {
            (right.time_ms, right.version).cmp(&(left.time_ms, left.version))
        });
        Ok(queue)
    }

    fn evict_locked(&mut self) -> Result<EvictionReport> {
        handles::collect_closed_locked(self);
        if self.own_role() == Role::Full {
            return Ok(EvictionReport::default());
        }
        self.release_peer_confirmed_staging()?;
        let policy = self.db.local_content_policy()?;
        let protected = self.protected_units(&policy)?;
        let report = self
            .cas
            .evict_located_cache(policy.read_cache_max_bytes, protected)?;
        if report.evicted_units > 0 {
            self.revalidate_content_marks()?;
            if !self.own_closed_dormant(&self.db.read()?)?
                && !super::policy::has_verified_dormant_replacement(&self.db.read()?)?
            {
                self.publish_sync_position()?;
            }
        }
        Ok(report)
    }
}

impl Vault {
    /// Fetch the content this device should hold from every connected
    /// source, newest version first. See [`ContentFetchOptions`].
    pub fn fetch_missing_content(&self) -> Result<ContentFetchReport> {
        self.fetch_missing_content_with(&ContentFetchOptions::default())
    }

    /// [`Vault::fetch_missing_content`] with explicit options.
    pub fn fetch_missing_content_with(
        &self,
        options: &ContentFetchOptions,
    ) -> Result<ContentFetchReport> {
        use crate::core::audit::{AuditOperation, scope::work_found};
        // A background round is idle, and leaves no audit event, when it
        // queued no version, found no peer pack to copy and evicted nothing.
        self.audited_round(AuditOperation::Prefetch, || {
            let (queue, cas) = {
                let inner = self.lock_inner()?;
                if inner.own_role() == Role::Full {
                    inner.cas.reconcile_missing_cached()?;
                }
                (inner.content_queue()?, Arc::clone(&inner.cas))
            };
            if !queue.is_empty() {
                work_found(AuditOperation::Prefetch);
            }
            let mut report = ContentFetchReport {
                queued_versions: queue.len() as u64,
                ..ContentFetchReport::default()
            };
            let cancelled = || {
                options
                    .cancel
                    .as_ref()
                    .is_some_and(|cancel| cancel.load(Ordering::Acquire))
            };
            let mut wanted: Vec<([u8; 32], u64)> = Vec::new();
            let mut seen = HashSet::new();
            for queued in &queue {
                for unit in &queued.units {
                    if seen.insert(unit.0) {
                        wanted.push(*unit);
                    }
                }
            }
            let mut batch: Vec<([u8; 32], u64)> = Vec::new();
            let mut batch_bytes = 0u64;
            let flush = |batch: &mut Vec<([u8; 32], u64)>, batch_bytes: &mut u64| {
                if batch.is_empty() {
                    return;
                }
                // Sources are never called under the vault lock.
                if let Err(_error) = cas.prefetch_chunks(batch) {
                    tracing::debug!(
                        error_code = "content_fetch_failed",
                        "Content fetch batch failed"
                    );
                }
                batch.clear();
                *batch_bytes = 0;
            };
            for unit in &wanted {
                if cancelled() {
                    break;
                }
                batch.push(*unit);
                batch_bytes = batch_bytes.saturating_add(unit.1);
                if batch_bytes >= options.batch_bytes {
                    flush(&mut batch, &mut batch_bytes);
                }
            }
            if !cancelled() {
                flush(&mut batch, &mut batch_bytes);
                self.replicate_full_peer_packs(cancelled)?;
            }
            for (hash, len) in &wanted {
                if cas.has_cached_chunk(hash)? {
                    report.fetched_units += 1;
                    report.fetched_bytes += len;
                }
            }
            report.missing_units = (wanted.len() as u64).saturating_sub(report.fetched_units);
            // The parent intent covers the network/cache-fill round. These bounded
            // sequential children observe each captured version whose cache this
            // round actually filled; a version still waiting for every unit adds
            // no event, so an idle backlog costs one parent attempt per wake.
            // Ciphertext presence is never an application read.
            if crate::core::audit::scope::captured().is_some() {
                for queued in &queue {
                    let mut available = 0;
                    for (hash, _) in &queued.units {
                        if cas.has_cached_chunk(hash)? {
                            available += 1;
                        }
                    }
                    if available == 0 {
                        continue;
                    }
                    let result = crate::core::audit::scope::reentrant(|| {
                        self.audited(crate::core::audit::AuditOperation::Prefetch, || {
                            crate::core::audit::scope::observe(
                                Some(queued.file),
                                Some(queued.version),
                                None,
                                Some(queued.size_bytes),
                            );
                            crate::core::audit::scope::results(available);
                            if available < queued.units.len() as u64 {
                                Err(Error::ContentUnavailable)
                            } else {
                                Ok(())
                            }
                        })
                    });
                    match result {
                        Ok(()) | Err(Error::ContentUnavailable) => {}
                        Err(error) => return Err(error),
                    }
                }
                crate::core::audit::scope::results(report.fetched_units);
            }
            let mut inner = self.lock_inner()?;
            inner.advance_content_marks()?;
            let evicted = inner.evict_locked()?;
            if evicted.evicted_units > 0 {
                work_found(AuditOperation::Prefetch);
            }
            report.evicted_bytes = evicted.evicted_bytes;
            Ok(report)
        })
    }

    /// Evict a partial device's least recently read content beyond its
    /// budget. Full devices never evict.
    pub fn evict_read_cache(&self) -> Result<EvictionReport> {
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            self.lock_inner()?.evict_locked()
        })
    }

    /// Filesystem bytes allocated to the evictable sparse ciphertext cache.
    pub fn cached_content_bytes(&self) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let cas = Arc::clone(&self.lock_inner()?.cas);
            cas.allocated_cache_bytes()
        })
    }
}
