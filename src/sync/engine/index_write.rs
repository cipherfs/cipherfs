//! Offering this device's index to a store that holds containers.
//!
//! An appendable store (a local disk) takes every new segment into a tail file
//! at once. An immutable store (cloud folder, S3, WebDAV) receives complete
//! containers, and the remainder below a container's target as a small
//! container once writing pauses (briefly on S3 and WebDAV, minutes on a cloud
//! folder, whose provider would otherwise upload every small file). Small
//! containers are later merged into larger ones, and the small containers a
//! confirmed merged one covers are deleted as duplicates of the same signed
//! segments. A store that refuses deletion, such as S3 with writer
//! credentials, keeps them for `cipherfs store prune-index`.
use super::*;
use crate::sync::object_store::IndexLayout;
use crate::sync::upload_backlog::IndexStub;
use cipherfs::core::index::container;
use std::time::{Duration, Instant};

/// When a remainder below the target goes out as a small container.
struct StubPolicy {
    target_bytes: u64,
    quiet: Duration,
    max_wait: Duration,
}

impl StubPolicy {
    /// `cloud_folder`: a store whose provider uploads each file on its own
    /// schedule, recognised by its need for upload confirmation.
    fn new(
        role: Role,
        store_target_bytes: u64,
        options: &cipherfs::core::RemotePackOptions,
        cloud_folder: bool,
    ) -> Self {
        let (quiet_ms, max_wait_ms) = if cloud_folder {
            (
                options.index_stub_cloud_folder_quiet_ms,
                options.index_stub_cloud_folder_max_wait_ms,
            )
        } else {
            (options.index_stub_quiet_ms, options.index_stub_max_wait_ms)
        };
        Self {
            target_bytes: match role {
                // Partial devices wait for their metadata to reach the store
                // before they may evict local content.
                Role::Partial => store_target_bytes.min(1024 * 1024),
                _ => store_target_bytes,
            },
            quiet: Duration::from_millis(quiet_ms),
            max_wait: Duration::from_millis(max_wait_ms),
        }
    }
}

/// Containers of one size tier merged together. Each merge moves a segment up
/// a tier, so a segment is rewritten about once per tier before it reaches a
/// full container, and an author keeps at most this many minus one small
/// containers per tier.
const MERGE_FAN_IN: usize = 8;
/// Merges per author in one round, so a round stays bounded.
const MERGE_MAX_PER_ROUND: usize = 4;

/// Size tier of a container: containers within a factor of the fan-in share one.
/// Tiny containers below `MERGE_FAN_IN^3` (512 B) share tier 3 with 512..4095 B
/// containers so compact Format-1 control segments (e.g. relative `SyncPosition`)
/// merge smoothly with small file-write segments instead of alternating tiers.
fn size_tier(len_bytes: u64) -> u32 {
    len_bytes.max(512).ilog(MERGE_FAN_IN as u64)
}

/// Bounds of one small container: first and last sequence and byte length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Small {
    first: u64,
    last: u64,
    len: u64,
}

impl Small {
    fn of(name: &ObjectName) -> Option<Self> {
        match *name {
            ObjectName::SegmentContainer {
                first, last, len, ..
            } => Some(Self { first, last, len }),
            _ => None,
        }
    }
}

/// The next merge among small containers sorted by first sequence: either the
/// shortest adjacent run that reaches the target, or the first `MERGE_FAN_IN`
/// adjacent containers of one size tier. Returns a range into `smalls`.
fn plan_merge(smalls: &[Small], target_bytes: u64) -> Option<std::ops::Range<usize>> {
    let header = container::CONTAINER_HEADER_BYTES as u64;
    let fits = |run: &[Small]| {
        let bytes: u64 = header + run.iter().map(|small| small.len - header).sum::<u64>();
        let segments: u64 = run.iter().map(|small| small.last - small.first + 1).sum();
        (
            bytes,
            bytes <= container::CONTAINER_MAX_BYTES as u64
                && segments <= container::CONTAINER_MAX_SEGMENTS_COUNT as u64,
        )
    };
    let mut start = 0;
    while start < smalls.len() {
        let mut end = start + 1;
        while end < smalls.len() && smalls[end].first == smalls[end - 1].last + 1 {
            end += 1;
        }
        let run = &smalls[start..end];
        // A run reaching the target, or the container limits, makes a full container.
        for lead in 0..run.len() {
            for count in 2..=run.len() - lead {
                let (bytes, fits) = fits(&run[lead..lead + count]);
                if !fits {
                    if count > 2 {
                        return Some(start + lead..start + lead + count - 1);
                    }
                    break;
                }
                if bytes >= target_bytes {
                    return Some(start + lead..start + lead + count);
                }
            }
        }
        for offset in 0..run.len().saturating_sub(MERGE_FAN_IN - 1) {
            let window = &run[offset..offset + MERGE_FAN_IN];
            let tier = size_tier(window[0].len);
            if window.iter().all(|small| size_tier(small.len) == tier) && fits(window).1 {
                return Some(start + offset..start + offset + MERGE_FAN_IN);
            }
        }
        start = end;
    }
    None
}

/// Segments cut into containers and the remainder that stays below the target.
struct Cut {
    containers: Vec<std::ops::Range<usize>>,
    stub: std::ops::Range<usize>,
}

fn cut_containers(sizes: &[usize], target_bytes: u64) -> Cut {
    let mut containers = Vec::new();
    let mut begin = 0;
    let mut bytes = container::CONTAINER_HEADER_BYTES as u64;
    for (index, size) in sizes.iter().enumerate() {
        let entry = 4 + *size as u64;
        if index > begin && bytes + entry > container::CONTAINER_MAX_BYTES as u64 {
            containers.push(begin..index);
            begin = index;
            bytes = container::CONTAINER_HEADER_BYTES as u64;
        }
        bytes += entry;
        if bytes >= target_bytes || index + 1 - begin == container::CONTAINER_MAX_SEGMENTS_COUNT {
            containers.push(begin..index + 1);
            begin = index + 1;
            bytes = container::CONTAINER_HEADER_BYTES as u64;
        }
    }
    Cut {
        containers,
        stub: begin..sizes.len(),
    }
}

impl VaultSyncEngine<'_> {
    /// Offer the held segments through `local` to a container-layout store and return the
    /// provider-confirmed contiguous prefix per device.
    pub(super) fn offer_metadata_containers(
        &self,
        store_id: &StoreId,
        local: &BTreeMap<DeviceId, u64>,
        start: &BTreeMap<DeviceId, u64>,
        remote: &RemoteIndex,
        report: &mut SyncReport,
    ) -> Result<BTreeMap<DeviceId, u64>, SyncEngineError> {
        debug_assert_eq!(self.store.index_layout(), IndexLayout::Containers);
        let appendable = self.store.index_appendable();
        let tracked = self.store.requires_upload_confirmation();
        let backlog_full =
            tracked && self.backlog(store_id, |backlog| backlog.count_full(&self.upload_policy))?;
        let mut marks = BTreeMap::new();
        for (device, top) in local {
            let floor = start.get(device).copied().unwrap_or(0);
            let closed = self.vault.closed_member_position(*device)?;
            let written = if backlog_full || *top <= floor {
                floor
            } else if appendable {
                let through = closed
                    .filter(|position| floor < position.seq)
                    .map_or(*top, |position| (*top).min(position.seq));
                let return_start = closed
                    .filter(|position| floor >= position.seq && *top > position.seq)
                    .and_then(|position| position.seq.checked_add(1));
                self.append_device(*store_id, device, through, return_start, report)?
                    .min(through)
                    .max(floor)
            } else {
                self.upload_device_containers(store_id, device, floor, *top, remote, report)?
                    .max(floor)
            };
            // Small containers become mergeable once the store confirms them,
            // which is usually a round after they were written.
            if !appendable && !backlog_full {
                self.tidy_device_containers(store_id, device, floor);
            }
            let mut mark = floor;
            while mark < written && mark - floor < SYNC_INDEX_CONFIRMATION_MAX_COUNT {
                if !self.index_upload_confirmed(store_id, device, mark + 1)? {
                    break;
                }
                mark += 1;
            }
            marks.insert(*device, mark);
        }
        if !appendable && !backlog_full {
            self.clean_merged_containers(store_id);
        }
        if self.index_frontier_uploads_confirmed(store_id)? {
            Ok(marks)
        } else {
            Ok(BTreeMap::new())
        }
    }

    /// Content admission for the files of a segment, as before a segment put.
    fn admit_segment_units(
        &self,
        round: &mut Option<ContentPush<'_>>,
        device: &DeviceId,
        seq: u64,
    ) -> Result<(), SyncEngineError> {
        if let Some(round) = round.as_mut() {
            self.admit_segment_placements(round, round.store_id, device, seq)?;
        }
        Ok(())
    }

    fn append_device(
        &self,
        store_id: StoreId,
        device: &DeviceId,
        top: u64,
        return_start: Option<u64>,
        report: &mut SyncReport,
    ) -> Result<u64, SyncEngineError> {
        let mut cache = ContentRoundCache::default();
        let mut round = match self.store.volume_store_id() {
            Some(store_id) => Some(self.content_round(store_id, &mut cache)?),
            None => None,
        };
        let mut failure = None;
        let mut load = |seq| {
            let step = (|| -> Result<Option<Vec<u8>>, SyncEngineError> {
                let Some((_, bytes)) = self.vault.segment(device, seq)? else {
                    return Ok(None);
                };
                self.admit_segment_units(&mut round, device, seq)?;
                Ok(Some(bytes))
            })();
            step.map_err(|error| {
                failure = Some(error);
                ObjectStoreError::Transport("index segment unavailable")
            })
        };
        let mut appended = self
            .store
            .append_index(device, top, return_start, &mut load);
        if matches!(appended, Err(ObjectStoreError::Integrity))
            && return_start.is_none()
            && let Some(head) = self.vault.finality_head()?
            && let Some(covered) = head.frontier.iter().find(|tip| tip.device == *device)
            && self.verify_archived_head_in_store(store_id, &head)?
        {
            appended = self.store.append_index_after_checkpoint(
                device,
                top,
                return_start,
                covered.seq.min(top),
                &mut load,
            );
        }
        if let Some(error) = failure {
            return Err(error);
        }
        let appended = appended.inspect_err(|error| {
            tracing::warn!(phase = "index_tail_append", %error);
        })?;
        report.uploaded_segments += appended.appended_segments_count;
        report.uploaded_size_bytes += appended.appended_bytes;
        Ok(appended.stored_through_seq)
    }

    /// Whether the listed container is exactly what this device would build
    /// from the segments it holds.
    fn container_matches_local(&self, name: &ObjectName) -> Result<bool, SyncEngineError> {
        let ObjectName::SegmentContainer {
            device,
            first,
            last,
            ..
        } = *name
        else {
            return Ok(false);
        };
        let Some(rebuilt) = self.local_container(&device, first, last)? else {
            return Ok(false);
        };
        Ok(ObjectName::segment_container(device, first, last, &rebuilt).ok() == Some(*name))
    }

    /// Learn which listed containers are verifiably present, then upload what is
    /// missing above them. Returns the contiguous prefix now in the store.
    fn upload_device_containers(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        floor: u64,
        top: u64,
        remote: &RemoteIndex,
        report: &mut SyncReport,
    ) -> Result<u64, SyncEngineError> {
        let tracked = self.store.requires_upload_confirmation();
        let policy = self.stub_policy()?;
        let known = self.backlog(store_id, |backlog| {
            backlog
                .index_containers
                .get(device)
                .map(|containers| containers.values().copied().collect::<BTreeSet<_>>())
                .unwrap_or_default()
        })?;
        let listed: BTreeSet<ObjectName> = remote
            .get(device)
            .into_iter()
            .flat_map(|segments| segments.values())
            .filter_map(|source| match source {
                IndexSource::Container(name) => Some(*name),
                _ => None,
            })
            .filter(|name| !known.contains(name))
            .collect();
        for name in listed {
            if !self.container_matches_local(&name)? {
                continue;
            }
            if let ObjectName::SegmentContainer { first, len, .. } = name {
                self.backlog(store_id, |backlog| {
                    backlog
                        .index_containers
                        .entry(*device)
                        .or_default()
                        .insert(first, name);
                    if len < policy.target_bytes {
                        backlog
                            .index_small
                            .entry(*device)
                            .or_default()
                            .insert(first, name);
                    }
                })?;
            }
            if tracked {
                // Rediscovered after a restart: pending, but not evidence of progress.
                self.record_upload(store_id, name, false)?;
            }
        }
        let mut written = self.stored_prefix(store_id, device, floor)?;
        if written >= top {
            return Ok(written);
        }
        // Gather the missing segments of this round; a container, not a
        // single-segment object, bounds how many fit.
        let mut segments: Vec<Vec<u8>> = Vec::new();
        let mut gathered_bytes = container::CONTAINER_HEADER_BYTES;
        for seq in written + 1..=top {
            if segments.len() >= container::CONTAINER_MAX_SEGMENTS_COUNT {
                break;
            }
            let Some((_, bytes)) = self.vault.segment(device, seq)? else {
                break;
            };
            if gathered_bytes + 4 + bytes.len() > container::CONTAINER_MAX_BYTES {
                break;
            }
            gathered_bytes += 4 + bytes.len();
            segments.push(bytes);
        }
        if segments.is_empty() {
            return Ok(written);
        }
        let sizes: Vec<usize> = segments.iter().map(Vec::len).collect();
        let cut = cut_containers(&sizes, policy.target_bytes);
        let mut ranges = cut.containers;
        if !cut.stub.is_empty() && self.stub_due(store_id, device, written, &cut.stub, &policy)? {
            ranges.push(cut.stub.clone());
        }
        if cut.stub.is_empty() {
            self.backlog(store_id, |backlog| backlog.index_stub.remove(device))?;
        }
        let mut cache = ContentRoundCache::default();
        let mut round = match self.store.volume_store_id() {
            Some(volume_store_id) => Some(self.content_round(volume_store_id, &mut cache)?),
            None => None,
        };
        for range in ranges {
            let first = written + 1;
            let last = written + range.len() as u64;
            for seq in first..=last {
                self.admit_segment_units(&mut round, device, seq)?;
            }
            let slices: Vec<&[u8]> = segments[range.clone()].iter().map(Vec::as_slice).collect();
            let bytes = container::encode(&slices).map_err(SyncEngineError::from)?;
            let name = ObjectName::segment_container(*device, first, last, &bytes)?;
            let result = self.store.put(&name, &mut bytes.as_slice())?;
            if result == PutResult::Deferred {
                break;
            }
            if result == PutResult::Created {
                report.uploaded_segments += last - first + 1;
                report.uploaded_size_bytes += bytes.len() as u64;
            }
            self.record_upload(store_id, name, result == PutResult::Created)?;
            let small = (bytes.len() as u64) < policy.target_bytes;
            self.backlog(store_id, |backlog| {
                backlog
                    .index_containers
                    .entry(*device)
                    .or_default()
                    .insert(first, name);
                if small {
                    backlog
                        .index_small
                        .entry(*device)
                        .or_default()
                        .insert(first, name);
                }
            })?;
            written = last;
        }
        Ok(written)
    }

    fn stub_policy(&self) -> Result<StubPolicy, SyncEngineError> {
        Ok(StubPolicy::new(
            self.vault.role()?,
            self.store.index_container_target_bytes(),
            &self.vault.write_options()?.remote_packs,
            self.store.requires_upload_confirmation(),
        ))
    }

    /// The container this device would build from the segments it holds for
    /// `first..=last` of `device`, or `None` when one is not held.
    fn local_container(
        &self,
        device: &DeviceId,
        first: u64,
        last: u64,
    ) -> Result<Option<Vec<u8>>, SyncEngineError> {
        let mut held = Vec::new();
        for seq in first..=last {
            let Some((_, bytes)) = self.vault.segment(device, seq)? else {
                return Ok(None);
            };
            held.push(bytes);
        }
        let slices: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
        Ok(container::encode(&slices).ok())
    }

    /// Merge small containers of `device` whose sequences the store already
    /// confirms. Merging is not needed for correctness, so a failure only
    /// postpones it.
    pub(super) fn tidy_device_containers(&self, store_id: &StoreId, device: &DeviceId, floor: u64) {
        if let Err(error) = self.merge_small_containers(store_id, device, floor) {
            tracing::warn!(
                error_code = "index_container_merge_deferred",
                error = %error,
                "Merging small index containers was deferred"
            );
        }
    }

    fn merge_small_containers(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        floor: u64,
    ) -> Result<(), SyncEngineError> {
        let policy = self.stub_policy()?;
        self.seed_small_containers(store_id, device, floor, &policy)?;
        for _ in 0..MERGE_MAX_PER_ROUND {
            let smalls: Vec<Small> = self.backlog(store_id, |backlog| {
                backlog
                    .index_small
                    .get(device)
                    .map(|held| {
                        held.values()
                            .filter_map(Small::of)
                            .filter(|small| small.last <= floor)
                            .collect()
                    })
                    .unwrap_or_default()
            })?;
            let Some(range) = plan_merge(&smalls, policy.target_bytes) else {
                return Ok(());
            };
            let (first, last) = (smalls[range.start].first, smalls[range.end - 1].last);
            let forget = |backlog: &mut crate::sync::upload_backlog::StoreBacklog| {
                let mut removed = Vec::new();
                if let Some(held) = backlog.index_small.get_mut(device) {
                    for small in &smalls[range.clone()] {
                        removed.extend(held.remove(&small.first));
                    }
                }
                removed
            };
            let Some(bytes) = self.local_container(device, first, last)? else {
                // A device that still holds every segment merges these.
                self.backlog(store_id, forget)?;
                continue;
            };
            let name = ObjectName::segment_container(*device, first, last, &bytes)?;
            let result = self.store.put(&name, &mut bytes.as_slice())?;
            if result == PutResult::Deferred {
                return Ok(());
            }
            self.record_upload(store_id, name, result == PutResult::Created)?;
            let still_small = (bytes.len() as u64) < policy.target_bytes;
            self.backlog(store_id, |backlog| {
                let covered = forget(backlog);
                if still_small {
                    backlog
                        .index_small
                        .entry(*device)
                        .or_default()
                        .insert(first, name);
                }
                if !covered.is_empty() {
                    backlog.index_cleanup.push((name, covered));
                }
            })?;
        }
        Ok(())
    }

    /// Once per process and author, find the containers an earlier process
    /// left at or below `floor`. Small ones that no wider container covers
    /// become merge candidates; covered ones whose widest cover is the
    /// container this device would build are queued for cleanup.
    fn seed_small_containers(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        floor: u64,
        policy: &StubPolicy,
    ) -> Result<(), SyncEngineError> {
        if !self.backlog(store_id, |backlog| {
            backlog.index_small_seeded.insert(*device)
        })? {
            return Ok(());
        }
        let prefix = ObjectName::device_segment_prefix(device);
        let mut after = Some(ObjectName::segment_cursor_after(
            device,
            floor.saturating_sub(super::index_read::CONTAINER_LOOKBEHIND),
        ));
        let mut listed: Vec<(ObjectName, Small)> = Vec::new();
        'listing: loop {
            let page = self.store.list(&prefix, after.as_deref(), self.page_size)?;
            for entry in &page.entries {
                let Some(name @ ObjectName::SegmentContainer { device: named, .. }) =
                    supported_object_name(&entry.name)
                else {
                    continue;
                };
                let Some(small) = Small::of(&name) else {
                    continue;
                };
                if small.first > floor {
                    break 'listing;
                }
                if named == *device && small.last <= floor {
                    listed.push((name, small));
                }
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let mut candidates = Vec::new();
        let mut cleanup: BTreeMap<ObjectName, Vec<ObjectName>> = BTreeMap::new();
        for (name, small) in &listed {
            let covering = listed
                .iter()
                .filter(|(other, wider)| {
                    other != name
                        && wider.first <= small.first
                        && wider.last >= small.last
                        && (wider.last - wider.first) > (small.last - small.first)
                })
                .max_by_key(|(_, wider)| wider.last - wider.first);
            if let Some((wider, _)) = covering {
                if self.container_matches_local(wider)? {
                    cleanup.entry(*wider).or_default().push(*name);
                }
                continue;
            }
            if small.len < policy.target_bytes && self.container_matches_local(name)? {
                candidates.push((small.first, *name));
            }
        }
        self.backlog(store_id, |backlog| {
            let held = backlog.index_small.entry(*device).or_default();
            for (first, name) in candidates {
                held.entry(first).or_insert(name);
            }
            backlog.index_cleanup.extend(cleanup);
        })?;
        Ok(())
    }

    /// Delete the small containers that a confirmed merged container covers,
    /// so few of them stay in the store (on a cloud folder, often before the
    /// provider uploads them). A store that refuses deletion, such as S3 with
    /// writer credentials, keeps them for `cipherfs store prune-index`, and
    /// this process stops asking.
    pub(super) fn clean_merged_containers(&self, store_id: &StoreId) {
        let Ok(entries) = self.backlog(store_id, |backlog| {
            if backlog.index_cleanup_refused {
                backlog.index_cleanup.clear();
            }
            std::mem::take(&mut backlog.index_cleanup)
        }) else {
            return;
        };
        let tracked = self.store.requires_upload_confirmation();
        let mut kept = Vec::new();
        let mut refused = false;
        for (merged, covered) in entries {
            if refused {
                break;
            }
            let confirmed = !tracked
                || matches!(
                    self.store
                        .upload_state(crate::sync::UploadTarget::Object(&merged)),
                    Ok(crate::sync::UploadState::Uploaded)
                );
            if !confirmed {
                kept.push((merged, covered));
                continue;
            }
            for small in covered {
                match self.store.delete_duplicate_index_container(&small) {
                    Ok(()) => {}
                    Err(ObjectStoreError::Io(error))
                        if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        tracing::info!(
                            error_code = "index_duplicate_deletion_refused",
                            error = %error,
                            "The store refused deleting a duplicate index container; \
                             covered containers wait for prune-index"
                        );
                        refused = true;
                        break;
                    }
                }
            }
        }
        let _ = self.backlog(store_id, |backlog| {
            if refused {
                backlog.index_cleanup_refused = true;
            } else {
                backlog.index_cleanup.extend(kept);
            }
        });
    }

    /// Greatest sequence below which the store holds a verified, contiguous run
    /// of containers starting after `floor`.
    fn stored_prefix(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        floor: u64,
    ) -> Result<u64, SyncEngineError> {
        self.backlog(store_id, |backlog| {
            let Some(containers) = backlog.index_containers.get_mut(device) else {
                return floor;
            };
            // Containers wholly at or below the confirmed floor are no longer needed.
            containers.retain(|_, name| {
                matches!(name, ObjectName::SegmentContainer { last, .. } if *last > floor)
            });
            let mut written = floor;
            loop {
                let next = containers
                    .iter()
                    .filter_map(|(first, name)| match name {
                        ObjectName::SegmentContainer { last, .. }
                            if *first <= written + 1 && *last > written =>
                        {
                            Some(*last)
                        }
                        _ => None,
                    })
                    .max();
                match next {
                    Some(last) => written = last,
                    None => return written,
                }
            }
        })
    }

    /// Track how long the small remainder has waited and decide whether it
    /// goes out now: an explicit barrier, the longest wait, or enough quiet.
    fn stub_due(
        &self,
        store_id: &StoreId,
        device: &DeviceId,
        written: u64,
        stub: &std::ops::Range<usize>,
        policy: &StubPolicy,
    ) -> Result<bool, SyncEngineError> {
        let (first_seq, last_seq) = (written + 1 + stub.start as u64, written + stub.end as u64);
        let now = Instant::now();
        let (waited, quiet) = self.backlog(store_id, |backlog| {
            let entry = backlog.index_stub.entry(*device).or_insert(IndexStub {
                first_seq,
                last_seq,
                first_seen: now,
                last_changed: now,
            });
            if entry.first_seq != first_seq {
                *entry = IndexStub {
                    first_seq,
                    last_seq,
                    first_seen: now,
                    last_changed: now,
                };
            } else if entry.last_seq != last_seq {
                entry.last_seq = last_seq;
                entry.last_changed = now;
            }
            (
                now.saturating_duration_since(entry.first_seen),
                now.saturating_duration_since(entry.last_changed),
            )
        })?;
        // After the upgrade stop no later segment joins this stub.
        Ok(self.publication_barrier
            || waited >= policy.max_wait
            || quiet >= policy.quiet
            || self.vault.check_publication_format().is_err())
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    /// Adjacent small containers of `len` bytes, one segment each, from `first`.
    fn run(first: u64, count: u64, len: u64) -> Vec<Small> {
        (first..first + count)
            .map(|seq| Small {
                first: seq,
                last: seq,
                len,
            })
            .collect()
    }

    #[test]
    fn eight_adjacent_containers_of_one_tier_merge() {
        assert_eq!(plan_merge(&run(1, 7, 700), 1 << 20), None);
        assert_eq!(plan_merge(&run(1, 8, 700), 1 << 20), Some(0..8));
    }

    #[test]
    fn containers_of_different_tiers_wait_for_their_own_kind() {
        let mut smalls = run(1, 1, 40_000);
        smalls.extend(run(2, 7, 700));
        assert_eq!(plan_merge(&smalls, 1 << 20), None);
        smalls.extend(run(9, 1, 700));
        assert_eq!(plan_merge(&smalls, 1 << 20), Some(1..9));
    }

    #[test]
    fn a_gap_in_sequences_separates_runs() {
        let mut smalls = run(1, 4, 700);
        smalls.extend(run(10, 4, 700));
        assert_eq!(plan_merge(&smalls, 1 << 20), None);
    }

    #[test]
    fn a_run_reaching_the_target_becomes_one_full_container() {
        let smalls = run(1, 3, 400_000);
        assert_eq!(plan_merge(&smalls, 1 << 20), Some(0..3));
    }

    #[test]
    fn a_merge_never_exceeds_the_container_segment_limit() {
        let half = container::CONTAINER_MAX_SEGMENTS_COUNT as u64 / 2 + 1;
        let smalls = vec![
            Small {
                first: 1,
                last: half,
                len: 4_000,
            },
            Small {
                first: half + 1,
                last: 2 * half,
                len: 4_000,
            },
        ];
        assert_eq!(plan_merge(&smalls, 1 << 20), None);
    }
}
