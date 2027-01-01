//! Reading the index of a store: single-segment objects, containers and tails.
use super::*;
use crate::sync::object_store::{IndexLayout, IndexTail};
use cipherfs::core::index::container;

/// Where one remote segment can be read from.
#[derive(Clone, Debug)]
pub(in crate::sync) enum IndexSource {
    /// A one-segment object.
    Segment(ObjectName),
    /// A sealed container holding the segment.
    Container(ObjectName),
    /// An unsealed tail file holding the segment.
    Tail(IndexTail),
    /// Distinct immutable sources at a position above an admitted closure.
    Alternatives(Vec<IndexSource>),
}

pub(in crate::sync) type RemoteIndex = BTreeMap<DeviceId, BTreeMap<u64, IndexSource>>;

/// Containers are listed starting this many sequences before a device's floor,
/// so the container that spans the floor is not skipped.
pub(super) const CONTAINER_LOOKBEHIND: u64 = 4096;

#[derive(PartialEq, Eq)]
enum CacheKey {
    Container(ObjectName),
    Tail(DeviceId, u64, u64),
}

struct Cached {
    key: CacheKey,
    bytes: Vec<u8>,
    entries: Vec<container::Entry>,
}

/// The container or tail read most recently in this round.
#[derive(Default)]
pub(in crate::sync) struct IndexCache {
    slot: Option<Cached>,
    /// Containers that failed to decode this round; the engine moves them to the
    /// backlog so later listings skip them.
    pub(in crate::sync) invalid: BTreeSet<ObjectName>,
}

impl IndexCache {
    fn segment(&self, device: &DeviceId, seq: u64) -> Option<Vec<u8>> {
        let cached = self.slot.as_ref()?;
        let first = cached.entries.first()?;
        let entry = cached
            .entries
            .get(usize::try_from(seq.checked_sub(first.seq)?).ok()?)?;
        (entry.seq == seq && entry.device == *device)
            .then(|| cached.bytes[entry.offset..entry.offset + entry.len].to_vec())
    }
}

fn tail_key(tail: &IndexTail) -> CacheKey {
    CacheKey::Tail(tail.device, tail.first_seq, tail.size_bytes)
}

impl VaultSyncEngine<'_> {
    /// Compare two overlapping sources for `(device, seq)`.
    /// Returns `Ok(true)` if `candidate` is valid to replace `existing` (when
    /// wider), or `Ok(false)` if `candidate` is unverified / unavailable and
    /// must not shadow `existing`.
    fn check_index_overlap(
        &self,
        existing: &IndexSource,
        candidate: &IndexSource,
        device: &DeviceId,
        seq: u64,
        cache: &mut IndexCache,
    ) -> Result<bool, SyncEngineError> {
        if self
            .vault
            .closed_member_position(*device)?
            .is_some_and(|closed| seq > closed.seq)
        {
            return Ok(true);
        }
        let first = self.fetch_index_segment(existing, device, seq, cache)?;
        let second = self.fetch_index_segment(candidate, device, seq, cache)?;
        let first_valid = matches!(
            &first,
            Fetch::Found(bytes) if cipherfs::core::index::segment::verify_signature(bytes).is_ok()
        );
        let second_valid = matches!(
            &second,
            Fetch::Found(bytes) if cipherfs::core::index::segment::verify_signature(bytes).is_ok()
        );
        if let (Fetch::Found(first), Fetch::Found(second)) = (&first, &second) {
            if first != second && first_valid && second_valid {
                tracing::error!(
                    error_code = "conflicting_index_segments",
                    ?device,
                    seq,
                    "Different authenticated segments occupy one author sequence"
                );
                return Err(SyncEngineError::Transport(ObjectStoreError::Integrity));
            }
        }
        // Never let an unverified or unknown-algorithm sibling shadow a
        // signature-valid container.
        if first_valid && !second_valid {
            return Ok(false);
        }
        Ok(second_valid || !first_valid)
    }

    /// Read a tail file into the cache and return the last sequence it holds.
    fn load_tail(
        &self,
        tail: &IndexTail,
        cache: &mut IndexCache,
    ) -> Result<Option<u64>, SyncEngineError> {
        let Fetch::Found(bytes) = self.store.read_index_tail(tail)? else {
            return Ok(None);
        };
        let scanned = match container::scan(&bytes) {
            Ok(scanned) => scanned,
            Err(cipherfs::core::Error::Unsupported(_)) => {
                tracing::warn!(
                    error_code = "unsupported_index_container",
                    "Ignoring an index container of a later container format"
                );
                return Ok(None);
            }
            Err(_) => return Ok(None),
        };
        if scanned.residue != container::Residue::None {
            tracing::warn!(
                error_code = "index_tail_stopped",
                device = ?tail.device,
                first_seq = tail.first_seq,
                residue = ?scanned.residue,
                "Index tail stopped at its first damaged entry"
            );
        }
        let valid = scanned
            .entries
            .first()
            .is_some_and(|first| first.device == tail.device && first.seq == tail.first_seq);
        if !valid {
            return Ok(None);
        }
        let last = scanned.entries.last().map(|entry| entry.seq);
        cache.slot = Some(Cached {
            key: tail_key(tail),
            bytes,
            entries: scanned.entries,
        });
        Ok(last)
    }

    /// Every segment a store holds above each device's floor in `start`.
    pub(in crate::sync) fn remote_segments(
        &self,
        store_id: &StoreId,
        start: &BTreeMap<DeviceId, u64>,
        cache: &mut IndexCache,
    ) -> Result<RemoteIndex, SyncEngineError> {
        self.remote_segments_with_alternatives(store_id, start, cache, false)
    }

    pub(super) fn remote_segments_with_alternatives(
        &self,
        store_id: &StoreId,
        start: &BTreeMap<DeviceId, u64>,
        cache: &mut IndexCache,
        preserve_alternatives: bool,
    ) -> Result<RemoteIndex, SyncEngineError> {
        match self.store.index_layout() {
            IndexLayout::Segments => {
                let mut result = RemoteIndex::new();
                for (device, segments) in self.remote_single_segments(start)? {
                    let closed = self.vault.closed_member_position(device)?;
                    for (seq, names) in segments {
                        let mut sources: Vec<_> =
                            names.into_iter().map(IndexSource::Segment).collect();
                        let source = if sources.len() > 1
                            && (preserve_alternatives
                                || closed.is_some_and(|position| seq > position.seq))
                        {
                            IndexSource::Alternatives(sources)
                        } else {
                            let Some(source) = sources.pop() else {
                                continue;
                            };
                            source
                        };
                        result.entry(device).or_default().insert(seq, source);
                    }
                }
                Ok(result)
            }
            IndexLayout::Containers => {
                self.remote_containers(store_id, start, cache, preserve_alternatives)
            }
        }
    }

    fn remote_containers(
        &self,
        store_id: &StoreId,
        start: &BTreeMap<DeviceId, u64>,
        cache: &mut IndexCache,
        preserve_alternatives: bool,
    ) -> Result<RemoteIndex, SyncEngineError> {
        let mut remote: RemoteIndex = BTreeMap::new();
        let mut after: Option<String> = None;
        let mut jumped = BTreeSet::new();
        let own = self.vault.device_id()?;
        let invalid = crate::sync::upload_backlog::with(own, *store_id, |backlog| {
            backlog.invalid_index_containers.clone()
        });
        loop {
            let page = self
                .store
                .list(SEGMENT_PREFIX, after.as_deref(), self.page_size)?;
            let mut jump = None;
            for entry in &page.entries {
                let Some(
                    name @ ObjectName::SegmentContainer {
                        device,
                        first,
                        last,
                        ..
                    },
                ) = supported_object_name(&entry.name)
                else {
                    continue;
                };
                if invalid.contains(&name) {
                    continue;
                }
                let floor = start.get(&device).copied().unwrap_or(0);
                let target = floor.saturating_sub(CONTAINER_LOOKBEHIND);
                if target > 0 && first <= target && jumped.insert(device) {
                    jump = Some(ObjectName::segment_cursor_after(&device, target));
                    break;
                }
                if last <= floor {
                    continue;
                }
                // A merged container and the small ones it covers can both be
                // listed; read from the widest, so fewer objects are fetched.
                let segments = remote.entry(device).or_default();
                let closed = self.vault.closed_member_position(device)?;
                for seq in first.max(floor + 1)..=last {
                    if preserve_alternatives || closed.is_some_and(|closed| seq > closed.seq) {
                        let candidate = IndexSource::Container(name);
                        match segments.get_mut(&seq) {
                            Some(IndexSource::Alternatives(sources)) => sources.push(candidate),
                            Some(existing) => {
                                *existing =
                                    IndexSource::Alternatives(vec![existing.clone(), candidate]);
                            }
                            None => {
                                segments.insert(seq, candidate);
                            }
                        }
                        continue;
                    }
                    let mut may_replace = true;
                    if let Some(existing) = segments.get(&seq) {
                        may_replace = self.check_index_overlap(
                            existing,
                            &IndexSource::Container(name),
                            &device,
                            seq,
                            cache,
                        )?;
                    }
                    if cache.invalid.contains(&name) || !may_replace {
                        continue;
                    }
                    let existing_invalid = matches!(
                        segments.get(&seq),
                        Some(IndexSource::Container(old)) if cache.invalid.contains(old)
                    );
                    let wider_listed = !existing_invalid
                        && matches!(
                            segments.get(&seq),
                            Some(IndexSource::Container(ObjectName::SegmentContainer {
                                first: listed_first,
                                last: listed_last,
                                ..
                            })) if listed_last - listed_first >= last - first
                        );
                    if !wider_listed {
                        segments.insert(seq, IndexSource::Container(name));
                    }
                }
            }
            if let Some(cursor) = jump {
                after = Some(cursor);
                continue;
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        for tail in self.store.list_index_tails()? {
            let floor = start.get(&tail.device).copied().unwrap_or(0);
            let seen = crate::sync::upload_backlog::with(own, *store_id, |backlog| {
                backlog
                    .index_tail_seen
                    .get(&(tail.device, tail.first_seq))
                    .copied()
            });
            let last = match seen {
                Some((size_bytes, last)) if size_bytes == tail.size_bytes => last,
                _ => match self.load_tail(&tail, cache)? {
                    Some(last) => {
                        crate::sync::upload_backlog::with(own, *store_id, |backlog| {
                            backlog
                                .index_tail_seen
                                .insert((tail.device, tail.first_seq), (tail.size_bytes, last))
                        });
                        last
                    }
                    // Only a tail that parsed is remembered: one that was
                    // damaged or unreadable is read again next round, even if
                    // it is repaired in place at the same size.
                    None => 0,
                },
            };
            if last <= floor {
                continue;
            }
            let segments = remote.entry(tail.device).or_default();
            let closed = self.vault.closed_member_position(tail.device)?;
            for seq in tail.first_seq.max(floor + 1)..=last {
                if preserve_alternatives || closed.is_some_and(|closed| seq > closed.seq) {
                    let candidate = IndexSource::Tail(tail.clone());
                    match segments.get_mut(&seq) {
                        Some(IndexSource::Alternatives(sources)) => sources.push(candidate),
                        Some(existing) => {
                            *existing =
                                IndexSource::Alternatives(vec![existing.clone(), candidate]);
                        }
                        None => {
                            segments.insert(seq, candidate);
                        }
                    }
                    continue;
                }
                if let Some(existing) = segments.get(&seq) {
                    let may_replace = self.check_index_overlap(
                        existing,
                        &IndexSource::Tail(tail.clone()),
                        &tail.device,
                        seq,
                        cache,
                    )?;
                    let existing_invalid = matches!(
                        existing,
                        IndexSource::Container(old) if cache.invalid.contains(old)
                    );
                    if may_replace && existing_invalid {
                        segments.insert(seq, IndexSource::Tail(tail.clone()));
                    }
                } else {
                    segments.insert(seq, IndexSource::Tail(tail.clone()));
                }
            }
        }
        Ok(remote)
    }

    /// The bytes of one listed segment, or `NotArrived`.
    pub(in crate::sync) fn fetch_index_segment(
        &self,
        source: &IndexSource,
        device: &DeviceId,
        seq: u64,
        cache: &mut IndexCache,
    ) -> Result<Fetch, SyncEngineError> {
        match source {
            IndexSource::Alternatives(sources) => {
                for source in sources {
                    if let Fetch::Found(bytes) =
                        self.fetch_index_segment(source, device, seq, cache)?
                    {
                        return Ok(Fetch::Found(bytes));
                    }
                }
                Ok(Fetch::NotArrived)
            }
            IndexSource::Segment(name) => Ok(self.store.get(name)?),
            IndexSource::Container(name) => {
                let key = CacheKey::Container(*name);
                if cache.slot.as_ref().is_none_or(|cached| cached.key != key) {
                    let Fetch::Found(bytes) = self.store.get(name)? else {
                        return Ok(Fetch::NotArrived);
                    };
                    let entries = match container::decode_sealed(&bytes) {
                        Ok(entries) => entries,
                        Err(cipherfs::core::Error::Unsupported(_)) => {
                            tracing::warn!(
                                error_code = "unsupported_index_container",
                                "Ignoring an index container of a later container format"
                            );
                            cache.invalid.insert(*name);
                            return Ok(Fetch::NotArrived);
                        }
                        Err(_) => {
                            let closed = self.vault.closed_member_position(*device)?;
                            let scan = container::scan(&bytes).ok().filter(|scan| {
                                let ObjectName::SegmentContainer { first, last, .. } = name else {
                                    return false;
                                };
                                scan.residue == container::Residue::Torn
                                    && closed.is_some_and(|position| *last >= position.seq)
                                    && scan.entries.first().is_some_and(|entry| {
                                        entry.seq == *first && entry.device == *device
                                    })
                                    && scan.entries.last().is_some_and(|entry| entry.seq == *last)
                            });
                            let Some(scan) = scan else {
                                tracing::warn!(
                                    error_code = "invalid_index_container",
                                    "Ignoring an invalid index container"
                                );
                                cache.invalid.insert(*name);
                                return Ok(Fetch::NotArrived);
                            };
                            scan.entries
                        }
                    };
                    cache.slot = Some(Cached {
                        key,
                        bytes,
                        entries,
                    });
                }
                Ok(cache
                    .segment(device, seq)
                    .map_or(Fetch::NotArrived, Fetch::Found))
            }
            IndexSource::Tail(tail) => {
                if cache
                    .slot
                    .as_ref()
                    .is_none_or(|cached| cached.key != tail_key(tail))
                {
                    self.load_tail(tail, cache)?;
                }
                Ok(cache
                    .segment(device, seq)
                    .map_or(Fetch::NotArrived, Fetch::Found))
            }
        }
    }

    /// The original bytes of segment `seq` of `device` from a container layout:
    /// the container spanning it, or else a tail. The caller checks hashes.
    pub(in crate::sync) fn container_original(
        &self,
        device: &DeviceId,
        seq: u64,
        expected: Option<[u8; 32]>,
    ) -> Result<Option<Vec<u8>>, SyncEngineError> {
        let mut originals = self.container_originals(device, seq, expected)?;
        Ok(if originals.len() == 1 {
            originals.pop()
        } else {
            None
        })
    }

    pub(super) fn container_originals(
        &self,
        device: &DeviceId,
        seq: u64,
        expected: Option<[u8; 32]>,
    ) -> Result<Vec<Vec<u8>>, SyncEngineError> {
        let mut cache = IndexCache::default();
        let mut found = Vec::new();
        let mut after = Some(ObjectName::segment_cursor_after(
            device,
            seq.saturating_sub(CONTAINER_LOOKBEHIND),
        ));
        let prefix = ObjectName::device_segment_prefix(device);
        'listing: loop {
            let page = self.store.list(&prefix, after.as_deref(), self.page_size)?;
            for entry in &page.entries {
                let Some(
                    name @ ObjectName::SegmentContainer {
                        device: named,
                        first,
                        last,
                        ..
                    },
                ) = supported_object_name(&entry.name)
                else {
                    continue;
                };
                if first > seq {
                    break 'listing;
                }
                if named == *device && last >= seq {
                    if let Fetch::Found(bytes) = self.fetch_index_segment(
                        &IndexSource::Container(name),
                        device,
                        seq,
                        &mut cache,
                    )? {
                        if expected.is_some_and(|hash| {
                            cipherfs::core::index::segment::segment_hash(&bytes) != hash
                        }) {
                            continue;
                        }
                        if !found.contains(&bytes) {
                            found.push(bytes);
                            if found.len() == 3 {
                                return Ok(found);
                            }
                        }
                    }
                }
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        for tail in self.store.list_index_tails()? {
            if tail.device == *device && tail.first_seq <= seq {
                if let Fetch::Found(bytes) =
                    self.fetch_index_segment(&IndexSource::Tail(tail), device, seq, &mut cache)?
                {
                    if expected.is_some_and(|hash| {
                        cipherfs::core::index::segment::segment_hash(&bytes) != hash
                    }) {
                        continue;
                    }
                    if !found.contains(&bytes) {
                        found.push(bytes);
                        if found.len() == 3 {
                            return Ok(found);
                        }
                    }
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod overlap_tests {
    use super::*;
    use crate::sync::{DirectoryObjectStore, ObjectStoreLimits};
    use cipherfs::core::crypto::DeviceKey;
    use cipherfs::core::index::segment::{Segment, SegmentCausality, encode, index_key};
    use cipherfs::core::index::{KeyEpoch, SourceBase, VaultId, encode_record_bodies};

    #[test]
    fn two_authenticated_containers_at_one_position_are_a_conflict() {
        let scratch = tempfile::tempdir().unwrap();
        let vault = Vault::create(&scratch.path().join("vault"), "pw").unwrap();
        std::fs::create_dir(scratch.path().join("store")).unwrap();
        let directory =
            DirectoryObjectStore::open(&scratch.path().join("store"), ObjectStoreLimits::default())
                .unwrap();
        let signer = DeviceKey::from_seed(&[7; 32]).unwrap();
        let device = signer.device_id();
        let mut sources = Vec::new();
        for time_ms in [1, 2] {
            let segment = Segment {
                causality: SegmentCausality {
                    base: SourceBase::Anchor([7; 32]),
                    ..Default::default()
                },
                format: cipherfs::core::wire::LOCAL_MAX_FORMAT,
                vault_id: VaultId([7; 16]),
                device,
                seq: 1,
                prev: None,
                epoch: KeyEpoch([1; 32]),
                time_ms,
                batch: None,
                record_commits: vec![],
                record_bodies: encode_record_bodies(&[], device).unwrap(),
                records: vec![],
            };
            let wire = encode(&segment, &index_key(&[3; 32]), &signer).unwrap();
            let container = container::encode(&[&wire]).unwrap();
            let name = ObjectName::segment_container(device, 1, 1, &container).unwrap();
            directory.put(&name, &mut container.as_slice()).unwrap();
            sources.push(IndexSource::Container(name));
        }
        let engine = VaultSyncEngine::new(&vault, &directory);
        let mut cache = IndexCache::default();
        assert!(matches!(
            engine.check_index_overlap(&sources[0], &sources[1], &device, 1, &mut cache),
            Err(SyncEngineError::Transport(ObjectStoreError::Integrity))
        ));
    }
}
